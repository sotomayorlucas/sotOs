#include "bootstrap.h"
#include <orch/proto.h>   /* ORCH_CNODE_BITS */
#include <lucas/rtc.h>
#include <sot/io.h>

#include "start.h"
#include <stdio.h>
#include <sot/cpio.h>
#include <sot/spawn.h>
#include <stdlib.h>
#include <string.h>

extern char _cpio_archive[];
extern char _cpio_archive_end[];

/* libsot's own bookkeeping: the free list of recycled slots and the table of address ranges it hands out in this space. */
static uint64_t native_freelist[256];
static sot_va_range_t native_va[64];

#define NATIVE_SELFTEST_VA 0x700000000000ULL	/* far above anything else in root's space */

/* Prove libsot works: a page from root's share, written, read back, returned. */
static int native_selftest(sotos_env_t *env)
{
    uint64_t slot[1];
    volatile uint64_t *p = (volatile uint64_t *)NATIVE_SELFTEST_VA;

    if (sot_map_new(&env->native, NATIVE_SELFTEST_VA, 1, SOT_R | SOT_W, slot) != 0)
        return -1;
    p[0] = 0x5e1f7e57;
    int ok = p[0] == 0x5e1f7e57 && p[1] == 0;
    sot_unmap_free(&env->native, NATIVE_SELFTEST_VA, 1, slot);
    return ok ? 0 : -1;
}

/* How the memory pool is split (transitional sizes, as orch was built around them): root keeps NATIVE_PAGES of it for its own objects (the
 * images and CNodes of the children it spawns), and hands orch NRAM untypeds -- a few small ones, the rest large; orch takes eight of
 * them as arenas and keeps the rest for the heavy ones. */
/* 27 untypeds de 64 MiB EXACTOS: (pool 2 GiB - NATIVE_PAGES) / 16384 paginas = 27.  Eran 3 chicos + 12 grandes de ~117 MiB,
 * y el orquestador los usa como potencias de dos: de cada uno aprovechaba 64 MiB y perdia el resto (960 de 1728 MiB).  Con
 * 27 alcanzan 16 arenas de proceso (sotbox.h) y 11 para las pesadas (CPython, apt, apk), contra 8 + 7. */
#define NSMALL 0
#define NRAM 27
#define NATIVE_PAGES 81920
#define SOTOS_FIRST_FREE_SLOT 1006		/* above the kernel's SOT_ROOT_* slots (1000..1005) */

static unsigned ilog2(uint64_t v)
{
    unsigned n = 0;

    while (v > 1) {
        v >>= 1;
        n++;
    }
    return n;
}

int sotos_bootstrap(sotos_env_t *env)
{
    const struct sot_bootinfo *kbi = root_kbi();
    uint64_t pool_copy;

    if (!kbi || kbi->magic != SOT_BOOTINFO_MAGIC) {
        printf("[root] no boot information from the kernel\n");
        return -1;
    }
    memset(env, 0, sizeof *env);
    env->tsc_mhz = (uint32_t)(kbi->tsc_hz / 1000000);

    /* mappings in this space may be writable and executable at once (the images root builds for its children go through it) */
    (void)sot_obj(SOT_OBJ_VS_ALLOW_WX, SOT_ROOT_VSPACE_SLOT, 1, 0, 0);

    sot_slots_init(&env->native.slots, SOTOS_FIRST_FREE_SLOT, kbi->root_slots - 1, native_freelist, 256);
    sot_vareserve_init(&env->native.va, native_va, 64);

    /* libsot's share: a copy of the pool capability, taken BEFORE it is split (the copy shares the budget) */
    if (sot_slots_alloc(&env->native.slots, &pool_copy) != 0)
        return -1;
    {
        struct sot_cnode_op co = { SOT_CNODE_SELF, pool_copy, SOT_CNODE_SELF, SOT_ROOT_UNTYPED_SLOT, 15, SOT_KEEP_BADGE };

        if (sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&co, 0, 0, 0) < 0)
            return -1;
    }
    env->native.ut = pool_copy;
    printf("[root] libsot share: %lu slots, untyped in slot %lu · selftest %s\n",
           (unsigned long)(kbi->root_slots - 1 - SOTOS_FIRST_FREE_SLOT - 1), (unsigned long)pool_copy,
           native_selftest(env) == 0 ? "OK" : "FAILED");

    /* what orch gets: the rest of the pool in NRAM untypeds, then the right to name device memory */
    {
        uint64_t total = kbi->pool_pages - NATIVE_PAGES, small = total / 16;
        uint64_t large = (total - NSMALL * small) / (NRAM - NSMALL);

        for (unsigned i = 0; i < NRAM; i++) {
            uint64_t pages = (int)i < NSMALL ? small : large, slot;	/* NSMALL is 0 today: compared signed, so that a count of none is not a warning */

            if (sot_slots_alloc(&env->native.slots, &slot) != 0 || sot_obj(SOT_OBJ_UT_SPLIT, SOT_ROOT_UNTYPED_SLOT, pages, slot, 0) < 0) {
                printf("[root] pool split %u failed\n", i);
                return -1;
            }
            env->uts[env->nuts++] = (root_ut_t){ .slot = slot, .paddr = kbi->pool_paddr, .bits = (uint8_t)(ilog2(pages) + 12), .device = false };
        }
        env->uts[env->nuts++] = (root_ut_t){ .slot = SOT_ROOT_DEVMEM_SLOT, .paddr = 0, .bits = 47, .device = true };
    }

    printf("[root] bootstrap OK · root task environment ready\n");
    return 0;
}

int sotos_ep_new(sotos_env_t *env, uint64_t *slot)  { return sot_obj_new(&env->native, SOT_T_ENDPOINT, 1, slot); }
int sotos_ntf_new(sotos_env_t *env, uint64_t *slot) { return sot_obj_new(&env->native, SOT_T_NOTIFICATION, 1, slot); }

int sotos_cap_mint(sotos_env_t *env, uint64_t src, uint64_t badge, uint64_t *dst)
{
    uint64_t t;

    if (sot_slots_alloc(&env->native.slots, &t) != 0)
        return -1;
    if (sot_obj(SOT_OBJ_COPY, src, t, SOT_R | SOT_W | SOT_X | SOT_GRANT, badge) < 0) {
        (void)sot_slots_free(&env->native.slots, t);
        return -1;
    }
    *dst = t;
    return 0;
}

sot_cap_t sotos_give(sotos_proc_t *proc, uint64_t src, uint64_t badge)
{
    if (!proc || !proc->np)
        return 0;
    return (sot_cap_t)sot_cs_give(proc->np, src, SOT_R | SOT_W | SOT_X | SOT_GRANT, badge);
}

/* ---- spawning (sotos_proc_configure / sotos_proc_launch) ---- */
#define SOTOS_MAX_NATIVE_PROCS 16
static sot_proc_t g_np[SOTOS_MAX_NATIVE_PROCS];
static sot_va_range_t g_np_va[SOTOS_MAX_NATIVE_PROCS][32];
static unsigned g_nnp;
static uint64_t g_spawn_frames[SOTOS_SPAWN_MAX_PAGES], g_spawn_fva[SOTOS_SPAWN_MAX_PAGES];	/* configure-time scratch, shared */

int sotos_proc_configure(sotos_env_t *env, sotos_proc_t *out, const char *elf_name, unsigned cs_bits)
{
    unsigned long cpio_len = _cpio_archive_end - _cpio_archive;
    unsigned long img_len = 0;
    const char *img = cpio_get_file(_cpio_archive, cpio_len, elf_name, &img_len);
    memset(out, 0, sizeof *out);
    if (!img) {
        printf("[root] spawn(%s): not in the CPIO archive\n", elf_name);
        return -1;
    }
    if (g_nnp >= SOTOS_MAX_NATIVE_PROCS) {
        printf("[root] spawn(%s): native process table full\n", elf_name);
        return -1;
    }
    uint64_t fault_ep;
    if (sotos_ep_new(env, &fault_ep) != 0) {	/* a fault endpoint nobody listens on */
        printf("[root] spawn(%s): fault endpoint alloc failed\n", elf_name);
        return -1;
    }
    sot_proc_t *np = &g_np[g_nnp];
    struct sot_spawn_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cs_slots = (uint64_t)1 << cs_bits;
    cfg.stack_pages = 16;
    cfg.prio = 20;
    cfg.fault_src = fault_ep;
    cfg.elf_flags = SOT_ELF_ALLOW_WX;
    cfg.scratch_va = SOTOS_SPAWN_SCRATCH_VA;
    cfg.frames = g_spawn_frames;
    cfg.fva = g_spawn_fva;
    cfg.frames_cap = SOTOS_SPAWN_MAX_PAGES;
    int err = sot_spawn_configure(&env->native, np, g_np_va[g_nnp], 32, (const uint8_t *)img, img_len, &cfg);
    if (err) {
        printf("[root] spawn(%s): sot_spawn_configure failed (image %lu bytes)\n", elf_name, img_len);
        return err;
    }
    g_nnp++;
    out->np = np;
    out->cs_bits = cs_bits;
    return 0;
}

/* Split `pages` pages off root's libsot untyped and put the new untyped into the child's CNode at slot `dst_idx`. 0 or -1. */
int sotos_give_native_untyped(sotos_env_t *env, sotos_proc_t *proc, uint64_t dst_idx, uint64_t pages)
{
    sot_proc_t *np = proc ? proc->np : NULL;
    uint64_t tmp;
    struct sot_cnode_op op;

    if (!np || sot_slots_alloc(&env->native.slots, &tmp) != 0)
        return -1;
    if (sot_obj(SOT_OBJ_UT_SPLIT, env->native.ut, pages, tmp, 0) < 0) {
        (void)sot_slots_free(&env->native.slots, tmp);
        return -1;
    }
    op.dst_cnode = np->cnode;
    op.dst_idx = dst_idx;
    op.src_cnode = SOT_CNODE_SELF;
    op.src_idx = tmp;
    op.rights = SOT_R | SOT_W | SOT_X | SOT_GRANT;
    op.badge = SOT_KEEP_BADGE;
    if (sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&op, 0, 0, 0) < 0)
        return -1;
    return 0;
}

int sotos_proc_launch(sotos_env_t *env, sotos_proc_t *proc, int argc, char **argv, int resume)
{
    if (!proc || !proc->np)
        return -1;
    return sot_spawn_launch(&env->native, proc->np, SOTOS_SPAWN_SCRATCH_VA, 20, argc, (const char *const *)argv, 0, NULL, resume);
}

sot_cap_t sotos_spawn_child(sotos_env_t *env, const char *elf_name, const char *child_name, sot_cap_t ep, sot_word_t badge)
{
    (void)child_name;

    /* If the caller provided an endpoint, use it (client pattern). Otherwise allocate a new one and return it (server pattern). */
    sot_cap_t listen_ep = ep;
    if (listen_ep == 0) {
        uint64_t slot;
        if (sotos_ep_new(env, &slot) != 0) {
            printf("[root] spawn(%s): endpoint alloc failed\n", elf_name);
            return 0;
        }
        listen_ep = (sot_cap_t)slot;
    }

    /* Children run at root's priority: equal priorities rotate on yield, lower ones starve (measured). */
    sotos_proc_t process;
    if (sotos_proc_configure(env, &process, elf_name, 12) != 0)
        return 0;

    sot_cap_t child_slot = sotos_give(&process, listen_ep, badge);
    if (child_slot == 0) {
        printf("[root] spawn(%s): giving the endpoint failed\n", elf_name);
        return 0;
    }

    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_slot);
    char *argv[] = { (char *)elf_name, slot_str };

    if (sotos_proc_launch(env, &process, 2, argv, 1 /* resume */) != 0) {
        printf("[root] spawn(%s): launch failed\n", elf_name);
        return 0;
    }

    printf("[root] spawned %s (badge=%lu, child_slot=%lu, ep=%lu)\n",
           elf_name, (unsigned long)badge, (unsigned long)child_slot, (unsigned long)listen_ep);
    return listen_ep;
}

int sotos_spawn_orch(sotos_env_t *env, const char *elf_name, const char *child_name, sotos_proc_t *out_proc, sot_cap_t *out_ep, sot_word_t badge)
{
/* The MC146818 behind 0x70/0x71.  Bit 7 of register A is "about to change": wait it out, then read twice
 * until both agree, which is how every PC kernel avoids a torn date.  An absent chip reads 0xFF and
 * rtc_epoch() refuses it. */
static uint8_t cmos(uint8_t reg)
{
    if (sot_io_out8(SOT_ROOT_IOPORT_SLOT, 0x70, reg) != 0) return 0xFF;
    sot_io_in_t r = sot_io_in8(SOT_ROOT_IOPORT_SLOT, 0x71);
    return r.error ? 0xFF : (uint8_t)r.result;
}

static uint64_t rtc_read_epoch(void)
{
    uint64_t last = 0;
    for (int tries = 0; tries < 8; ++tries) {
        for (int i = 0; i < 100000 && (cmos(0x0A) & 0x80); ++i) { }
        const struct rtc_regs r = { cmos(0x00), cmos(0x02), cmos(0x04), cmos(0x07), cmos(0x08), cmos(0x09), cmos(0x0B) };
        const uint64_t now = rtc_epoch(&r);
        if (now && now == last) return now;
        last = now;
    }
    return 0;
}

    (void)child_name;

    /* Always allocate a fresh endpoint for the orchestrator. */
    uint64_t ep_slot;
    if (sotos_ep_new(env, &ep_slot) != 0) {
        printf("[root] spawn_orch(%s): endpoint alloc failed\n", elf_name);
        return -1;
    }

    /* A CNode of 18 bits (262144 slots): `apt-get update` over the full index holds a ~156 MiB package cache, ~40k frame slots borrowed from
     * this CNode, and the forked child eager-copies ~30k more; 131072 exhausts. The 4 MiB CNode needs a -m 4096 baseline. The CNode size is
     * also fixed in orch/bootstrap.c (the free_end of its slot region) and in orch/proto.h (ORCH_NATIVE_SLOTS): all must agree. */
    int err = sotos_proc_configure(env, out_proc, elf_name, ORCH_CNODE_BITS);   /* proto.h · 2^19: 16 arenas de proceso */
    if (err) {
        printf("[root] spawn_orch(%s): sotos_proc_configure failed\n", elf_name);
        return err;
    }
    sot_cap_t child_slot = sotos_give(out_proc, ep_slot, badge);
    if (child_slot == 0) {
        printf("[root] spawn_orch(%s): giving the endpoint failed\n", elf_name);
        return -1;
    }

    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_slot);
    char tsc_str[32];
    uint32_t tsc_mhz = env->tsc_mhz;
    snprintf(tsc_str, sizeof(tsc_str), "%u", (unsigned)tsc_mhz);
    /* argv[3] · the board's wall clock, or 0.  Read here and handed over as a number: orch does not get the CMOS
     * ports (H1, src/root/main.c), and it needs the date once. */
    char wall_str[24];
    const uint64_t wall = rtc_read_epoch();
    snprintf(wall_str, sizeof(wall_str), "%lu", (unsigned long)wall);
    printf("[root] board clock: epoch %s%s\n", wall_str, wall ? "" : " (not a date · orch keeps the build's floor)");
    char *argv[] = { (char *)elf_name, slot_str, tsc_str, wall_str };
    printf("[root] kernel TSC calibration: %u MHz%s\n", (unsigned)tsc_mhz,
           tsc_mhz ? "" : " (absent · orch will fall back to CPUID)");

    err = sotos_proc_launch(env, out_proc, 4, argv, 1 /* resume */);
    if (err) {
        printf("[root] spawn_orch(%s): launch failed\n", elf_name);
        return err;
    }

    printf("[root] spawned orch %s (badge=%lu, child_slot=%lu, ep=%lu, cnode_bits=18, libsot)\n",
           elf_name, (unsigned long)badge, (unsigned long)child_slot, (unsigned long)ep_slot);
    *out_ep = (sot_cap_t)ep_slot;
    return 0;
}
