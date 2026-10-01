#include "bootstrap.h"

#include <sotplatsupport/bootinfo.h>
#include <simple-default/simple-default.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <vka/capops.h>
#include <sotutils/vspace.h>
#include <sotutils/process.h>
#include <sotutils/process_config.h>
#include <sotapi/constants.h>
#include <stdio.h>
#include <cpio/cpio.h>
#include <sot/spawn.h>
#include <stdlib.h>
#include <string.h>

/* L11--2 · Option C probe · bump from 1 MiB → 16 MiB so root can track
 * the ~6500 frame caps needed to load sotOs-lucas-orch.elf (26 MiB after
 * embedding CPython 3.12 static into its CPIO archive).
 * Untyped memory itself is plenty (QEMU gives ~1 GB); the bottleneck was
 * allocman's metadata pool, not the actual frame backing store.
 *
 * ── Y POR QUE BAJO DE 16 A 12 MiB ────────────────────────────────────────
 *
 * Este pool es BSS del root task, y el cargador de seL4 lo respalda con
 * frames FISICOS al arrancar.  O sea que no es metadato gratis: son
 * dieciseis megabytes de memoria que el root task se queda y que despues no
 * puede repartir como untyped.
 *
 * El arranque estaba corriendo con MENOS DE UNA PAGINA de margen.  Se midio:
 * agregando 600 bytes de relleno MUERTO en `dave/nt_table.c` —un
 * `volatile char[600]` que nadie lee— la region reservada del kernel pasaba
 * de `..022b7000` a `..022b8000`, una pagina mas, y el arranque se COLGABA en
 * un demo de red que no tiene nada que ver.  Reproducible, y con el tiempo de
 * espera en 900 s seguia colgado.
 *
 * El sintoma no se parecia en nada a la causa: `udp_send.bin` arrancaba, no
 * fallaba y no terminaba nunca, y la corrida de daVE ni empezaba.  Y en el
 * arranque que SI funcionaba ya salian `vka_alloc_object ... error 1`, o sea
 * que la memoria ya se estaba acabando — la pagina de mas solo movia CUAL
 * asignacion era la que fallaba.
 *
 * Cuatro megabytes menos son MIL VEINTICUATRO paginas de margen, y el margen
 * se comprueba: con el relleno de 600 bytes puesto, el arranque completa.
 * Ese es el numero que hay que volver a medir el dia que esto se vuelva a
 * ajustar. */
#define ALLOCATOR_STATIC_POOL_SIZE (12 << 20)
extern char _cpio_archive[];
extern char _cpio_archive_end[];

static char allocator_mem_pool[ALLOCATOR_STATIC_POOL_SIZE] __attribute__((aligned(4096)));

/* libsot's own bookkeeping: the free list of recycled slots and the table of address ranges it hands out in this space. */
static uint64_t native_freelist[256];
static sot_va_range_t native_va[64];

/* Spawning through libsot (sotos_proc_configure).  Room for the image's frames and a staging address of ours. */
#ifndef SOTOS_NATIVE_SPAWN
#define SOTOS_NATIVE_SPAWN 1
#endif

#define NATIVE_SELFTEST_VA 0x700000000000ULL	/* far above anything allocman's vspace hands out */

/* Prove libsot and allocman live side by side: a page from libsot's share, written, read back, returned. */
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

int sotos_bootstrap(sotos_env_t *env)
{
    env->boot_info = platsupport_get_bootinfo();
    if (!env->boot_info) {
        printf("[root] platsupport_get_bootinfo failed\n");
        return -1;
    }

    simple_default_init_bootinfo(&env->simple, env->boot_info);

    env->allocman = bootstrap_use_current_simple(
        &env->simple,
        ALLOCATOR_STATIC_POOL_SIZE,
        allocator_mem_pool);
    if (!env->allocman) {
        printf("[root] allocator bootstrap failed\n");
        return -1;
    }

    allocman_make_vka(&env->vka, env->allocman);

    int err = sotutils_bootstrap_vspace_with_bootinfo_leaky(
        &env->vspace, &env->vspace_data,
        simple_get_pd(&env->simple),
        &env->vka, env->boot_info);
    if (err) {
        printf("[root] vspace bootstrap failed (err=%d)\n", err);
        return -1;
    }

    {   /* libsot: slots [empty.end + 1, CNode size - 1), the pool capability in slot empty.end */
        uint64_t first = env->boot_info->empty.end;
        uint64_t last = ((uint64_t)1 << env->boot_info->initThreadCNodeSizeBits) - 1;

        sot_slots_init(&env->native.slots, first + 1, last, native_freelist, 256);
        sot_vareserve_init(&env->native.va, native_va, 64);
        env->native.ut = first;
        printf("[root] libsot share: %lu slots, untyped in slot %lu · selftest %s\n",
               (unsigned long)(last - first - 1), (unsigned long)first,
               native_selftest(env) == 0 ? "OK" : "FAILED");
    }

    printf("[root] bootstrap OK · root task environment ready\n");
    return 0;
}

/* ---- libsot process spawning for the rest of root (anomaly, synth, procd, units, sotinit, sotcron, wayland, canary, orch) ----
 * sotos_proc_configure replaces process_config_default_simple + process_config_mcp [+ create_cnode] + sotutils_configure_process_custom;
 * sotos_proc_launch replaces sotutils_spawn_process_v.  The sotutils_process_t the callers keep is a BRIDGE: the fields the rest of
 * root reads (the child's CNode and VSpace slots, its next free CSpace slot, its TCB) are filled from the libsot descriptor, so
 * sotutils_mint_cap_to_process and friends keep working until those callers move too. */
#define SOTOS_MAX_NATIVE_PROCS 16
static sot_proc_t g_np[SOTOS_MAX_NATIVE_PROCS];
static sot_va_range_t g_np_va[SOTOS_MAX_NATIVE_PROCS][32];
static unsigned g_np_cs_bits[SOTOS_MAX_NATIVE_PROCS];
static unsigned g_nnp;
static uint64_t g_spawn_frames[SOTOS_SPAWN_MAX_PAGES], g_spawn_fva[SOTOS_SPAWN_MAX_PAGES];	/* configure-time scratch, shared */

static sot_proc_t *np_of(const sotutils_process_t *proc)
{
    for (unsigned i = 0; i < g_nnp; i++)
        if (g_np[i].vspace == proc->pd.cptr)
            return &g_np[i];
    return NULL;
}

int sotos_proc_configure(sotos_env_t *env, sotutils_process_t *out, const char *elf_name, unsigned cs_bits)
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
    vka_object_t fault_obj;
    if (vka_alloc_endpoint(&env->vka, &fault_obj) != 0) {	/* a fault endpoint nobody listens on, as sotutils created */
        printf("[root] spawn(%s): fault endpoint alloc failed\n", elf_name);
        return -1;
    }
    sot_proc_t *np = &g_np[g_nnp];
    struct sot_spawn_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cs_slots = (uint64_t)1 << cs_bits;
    cfg.stack_pages = 16;
    cfg.prio = 20;						/* sot_MaxPrio through the compat's 1..20 scale */
    cfg.fault_src = fault_obj.cptr;
    cfg.asid_src = sot_CapInitThreadASIDPool;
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
    g_np_cs_bits[g_nnp] = cs_bits;
    g_nnp++;
    out->cspace.cptr = np->cnode;
    out->cspace_size = cs_bits;
    out->cspace_next_free = np->next_slot;
    out->pd.cptr = np->vspace;
    out->thread.tcb.cptr = np->tcb;
    out->dest_tcb_cptr = SOT_CS_TCB;
    return 0;
}

/* Split `pages` pages off root's libsot untyped and put the new untyped into the child's CNode at slot `dst_idx`. 0 or -1. */
int sotos_give_native_untyped(sotos_env_t *env, sotutils_process_t *proc, uint64_t dst_idx, uint64_t pages)
{
    sot_proc_t *np = np_of(proc);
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

int sotos_proc_launch(sotos_env_t *env, sotutils_process_t *proc, int argc, char **argv, int resume)
{
    sot_proc_t *np = np_of(proc);
    if (!np)
        return -1;
    return sot_spawn_launch(&env->native, np, SOTOS_SPAWN_SCRATCH_VA, 20, argc, (const char *const *)argv, 0, NULL, resume);
}

sot_cap_t sotos_spawn_child(sotos_env_t *env, const char *elf_name,
                            const char *child_name,
                            sot_cap_t ep, sot_word_t badge)
{
    (void)child_name;

    /* If caller provided an endpoint, use it (client pattern). Otherwise
     * allocate a new one and return it (server pattern). */
    sot_cap_t listen_ep = ep;
    if (listen_ep == 0) {
        vka_object_t ep_obj;
        int err_ep = vka_alloc_endpoint(&env->vka, &ep_obj);
        if (err_ep) {
            printf("[root] spawn(%s): vka_alloc_endpoint failed (err=%d)\n",
                   elf_name, err_ep);
            return 0;
        }
        listen_ep = ep_obj.cptr;
    }

    /* Configure the child with priority sot_MaxPrio (same as root).
     * Round-robin scheduling kicks in for threads of equal priority, so
     * sot_Yield() from root effectively cedes to children. Setting
     * children below root's priority means root preempts them and they
     * never run (we measured this: prio=0 or prio=254 both starve). */
    sotutils_process_config_t config = process_config_default_simple(
        &env->simple, elf_name, sot_MaxPrio);
    config = process_config_mcp(config, sot_MaxPrio);

    sotutils_process_t process;
    int err = sotutils_configure_process_custom(&process, &env->vka, &env->vspace,
                                                 config);
    if (err) {
        printf("[root] spawn(%s): configure_process_custom failed (err=%d)\n",
               elf_name, err);
        return 0;
    }

    cspacepath_t ep_path;
    vka_cspace_make_path(&env->vka, listen_ep, &ep_path);
    sot_cap_t child_slot = sotutils_mint_cap_to_process(
        &process, ep_path,
        sot_AllRights,
        badge);
    if (child_slot == 0) {
        printf("[root] spawn(%s): mint_cap_to_process failed\n", elf_name);
        return 0;
    }

    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_slot);
    char *argv[] = { (char *)elf_name, slot_str };

    err = sotutils_spawn_process_v(&process, &env->vka, &env->vspace,
                                     2, argv, 1 /* resume */);
    if (err) {
        printf("[root] spawn(%s): spawn_process_v failed (err=%d)\n",
               elf_name, err);
        return 0;
    }

    printf("[root] spawned %s (badge=%lu, child_slot=%lu, prio=%d, ep=%lu)\n",
           elf_name, (unsigned long)badge, (unsigned long)child_slot,
           sot_MaxPrio, (unsigned long)listen_ep);
    return listen_ep;
}

/* The kernel's own TSC calibration, in MHz, or 0 if the chunk is absent.
 *
 * seL4 measures the TSC against a PIT wraparound at boot (see
 * src/plat/pc99/machine/hardware.c) and publishes the answer in the extra
 * bootinfo region, which is mapped immediately after the bootinfo frame.  This
 * matters because the alternatives do not work here: CPUID leaves 0x15 and 0x16
 * both return zeros under Hyper-V, which is what QEMU runs inside on the
 * development host, and QEMU does not extend the KVM leaf range as far as
 * 0x40000010.  Every CPUID path came back empty; the kernel had the number the
 * whole time.
 *
 * Passed to orch as argv[2] because orch is a spawned process, not the root
 * task -- it has no bootinfo of its own to read. */
static uint32_t sotos_tsc_mhz_from_bootinfo(sot_BootInfo *bi)
{
    if (!bi || bi->extraLen == 0) return 0;
    uintptr_t base = (uintptr_t)bi + (1u << sot_PageBits);
    uintptr_t off  = 0;
    while (off + sizeof(sot_BootInfoHeader) <= bi->extraLen) {
        sot_BootInfoHeader *hdr = (sot_BootInfoHeader *)(base + off);
        if (hdr->len < sizeof(sot_BootInfoHeader)) break;   /* malformed · stop */
        if (hdr->id == SOT_BOOTINFO_HEADER_X86_TSC_FREQ &&
            hdr->len >= sizeof(sot_BootInfoHeader) + 4 &&
            off + hdr->len <= bi->extraLen)
            return *(uint32_t *)(base + off + sizeof(sot_BootInfoHeader));
        off += hdr->len;
    }
    return 0;
}

int sotos_spawn_orch(sotos_env_t *env, const char *elf_name,
                      const char *child_name,
                      sotutils_process_t *out_proc,
                      sot_cap_t *out_ep, sot_word_t badge)
{
    (void)child_name;

    /* Always allocate a fresh endpoint for the orchestrator. */
    vka_object_t ep_obj;
    int err_ep = vka_alloc_endpoint(&env->vka, &ep_obj);
    if (err_ep) {
        printf("[root] spawn_orch(%s): vka_alloc_endpoint failed (err=%d)\n",
               elf_name, err_ep);
        return err_ep;
    }

    /* L11--2 · Configure with a larger CNode.  17 bits (131072 slots) held
     * Python, but `apt-get update` over the FULL trixie index is the heavy-tail
     * consumer: its 256 MiB arena holds a ~156 MiB pkgCache = ~40k frame cslots
     * BORROWED from this CNode (arena.c heavy_cspace_alloc → orch allocman), and
     * when apt fork()s, the child eager-copies ~30k more cache pages = ~30k more
     * borrowed cslots → 131072 exhausts ("heavy cspace_alloc failed · allocman
     * cslots exhausted" → orch abort in perform_reservation).  18 bits = 262144
     * slots covers apt + a forking child + orch base.  COST: the 4 MiB CNode
     * needs a -m 4096 baseline (the -m 2048 headless boot wedges into "orch
     * shell-loop captive").  All three CNode-size sites must agree (this,
     * orch/spawn.c orch_simple_cnode_size, orch/bootstrap.c free_end + allocman). */
#if SOTOS_NATIVE_SPAWN
    int err = sotos_proc_configure(env, out_proc, elf_name, 18);
    if (err) {
        printf("[root] spawn_orch(%s): sotos_proc_configure failed\n", elf_name);
        return err;
    }
    sot_cap_t child_slot = (sot_cap_t)sot_cs_give(np_of(out_proc), ep_obj.cptr, SOT_R | SOT_W | SOT_X | SOT_GRANT, badge);
    if (child_slot == 0) {
        printf("[root] spawn_orch(%s): giving the endpoint failed\n", elf_name);
        return -1;
    }
    out_proc->cspace_next_free = np_of(out_proc)->next_slot;

    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_slot);
    char tsc_str[32];
    uint32_t tsc_mhz = sotos_tsc_mhz_from_bootinfo(env->boot_info);
    snprintf(tsc_str, sizeof(tsc_str), "%u", (unsigned)tsc_mhz);
    char *argv[] = { (char *)elf_name, slot_str, tsc_str };
    printf("[root] kernel TSC calibration: %u MHz%s\n", (unsigned)tsc_mhz,
           tsc_mhz ? "" : " (absent · orch will fall back to CPUID)");

    err = sotos_proc_launch(env, out_proc, 3, argv, 1 /* resume */);
    if (err) {
        printf("[root] spawn_orch(%s): launch failed\n", elf_name);
        return err;
    }

    printf("[root] spawned orch %s (badge=%lu, child_slot=%lu, prio=%d, ep=%lu, cnode_bits=18, libsot)\n",
           elf_name, (unsigned long)badge, (unsigned long)child_slot,
           sot_MaxPrio, (unsigned long)ep_obj.cptr);
    *out_ep = ep_obj.cptr;
    return 0;
#else
    sotutils_process_config_t config = process_config_default_simple(
        &env->simple, elf_name, sot_MaxPrio);
    config = process_config_mcp(config, sot_MaxPrio);
    config = process_config_create_cnode(config, 18);

    sotutils_process_t process;
    int err = sotutils_configure_process_custom(&process, &env->vka, &env->vspace,
                                                 config);
    if (err) {
        printf("[root] spawn_orch(%s): configure_process_custom failed (err=%d)\n",
               elf_name, err);
        return err;
    }

    cspacepath_t ep_path;
    vka_cspace_make_path(&env->vka, ep_obj.cptr, &ep_path);
    sot_cap_t child_slot = sotutils_mint_cap_to_process(
        &process, ep_path,
        sot_AllRights,
        badge);
    if (child_slot == 0) {
        printf("[root] spawn_orch(%s): mint_cap_to_process failed\n", elf_name);
        return -1;
    }

    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_slot);
    char tsc_str[32];
    uint32_t tsc_mhz = sotos_tsc_mhz_from_bootinfo(env->boot_info);
    snprintf(tsc_str, sizeof(tsc_str), "%u", (unsigned)tsc_mhz);
    char *argv[] = { (char *)elf_name, slot_str, tsc_str };
    printf("[root] kernel TSC calibration: %u MHz%s\n", (unsigned)tsc_mhz,
           tsc_mhz ? "" : " (absent · orch will fall back to CPUID)");

    err = sotutils_spawn_process_v(&process, &env->vka, &env->vspace,
                                     3, argv, 1 /* resume */);
    if (err) {
        printf("[root] spawn_orch(%s): spawn_process_v failed (err=%d)\n",
               elf_name, err);
        return err;
    }

    printf("[root] spawned orch %s (badge=%lu, child_slot=%lu, prio=%d, ep=%lu, cnode_bits=18)\n",
           elf_name, (unsigned long)badge, (unsigned long)child_slot,
           sot_MaxPrio, (unsigned long)ep_obj.cptr);

    *out_proc = process;
    *out_ep   = ep_obj.cptr;
    return 0;
#endif
}
