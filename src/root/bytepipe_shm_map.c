/* sotOs · root · byte-channel cross-vspace SHM mapping.  See header.
 * Recipe copied from src/root/procd_shm_map.c (vka_alloc_frame +
 * vka_cnode_copy for the RO view + sotutils_map_page on the child PD caps);
 * sotutils_map_page never touches root's leaky bookkeeping, so a genuine
 * collision surfaces as a clean error, not a rootserver fault. */
#include "bytepipe_shm_map.h"

#include <stdio.h>
#include <string.h>
#include <sot/proc.h>
#include <sotapi/sotapi.h>
#include <sotutils/process.h>
#include <sotnet/bytepipe.h>

/* Lifetime = system: the rings are never torn down. */
/* Frames are libsot frame slots; nothing here is ever reclaimed (the rings live as long as the system).  Each mapping into a child
 * goes through a derived capability carrying only that side's rights (sot/proc.h), so a ring needs no separate "ro copy" step. */
typedef uint64_t ring_t[BYTEPIPE_REGION_PAGES];

static ring_t g_c2p_frames, g_p2c_frames;
static ring_t g_in_c2p_frames, g_in_p2c_frames;
static ring_t g_shell_in_frames[BYTEPIPE_SHELL_SLOTS];
static ring_t g_shell_out_frames[BYTEPIPE_SHELL_SLOTS];

/* the derived capabilities of every mapping made: 2 (outbound) + 2 (inbound) + 2 x slots (shell), two sides each */
#define NMAPS (2 * (2 + 2 + 2 * BYTEPIPE_SHELL_SLOTS))
static ring_t g_derived[NMAPS];
static unsigned g_nderived;

static int alloc_ring(sotos_env_t *env, uint64_t *frames, unsigned pages, const char *tag)
{
    for (unsigned i = 0; i < pages; ++i) {
        if (sot_frame_new(&env->native, &frames[i]) != 0) {
            printf("[root] bytepipe %s · frame %u alloc failed\n", tag, i);
            return -2;
        }
    }
    return 0;
}

static int map_ring(sotos_env_t *env, sotutils_process_t *proc,
                    const uint64_t *frames, uintptr_t base, uint64_t rights,
                    unsigned pages, const char *tag)
{
    sot_va_range_t va[4];
    sot_proc_t p;

    if (g_nderived >= NMAPS) {
        printf("[root] bytepipe %s · derived-cap table full\n", tag);
        return -5;
    }
    memset(&p, 0, sizeof p);
    p.vspace = proc->pd.cptr;
    sot_vareserve_init(&p.va, va, 4);
    if (sot_proc_map_frames(&env->native, &p, base, frames, pages, rights, g_derived[g_nderived]) != 0) {
        printf("[root] bytepipe %s · map @0x%lx failed\n", tag, (unsigned long)base);
        return -5;
    }
    g_nderived++;
    return 0;
}

int root_map_bytepipe_shm(sotos_env_t *env,
                          sotutils_process_t *orch,
                          sotutils_process_t *responder)
{
    if (!env || !orch || !responder) return -1;

    if (alloc_ring(env, g_c2p_frames, BYTEPIPE_REGION_PAGES, "c2p") != 0) return -2;
    if (alloc_ring(env, g_p2c_frames, BYTEPIPE_REGION_PAGES, "p2c") != 0) return -3;

    /* c2p: RW originals -> orch, RO copies -> responder. */
    if (map_ring(env, orch, g_c2p_frames, BYTEPIPE_C2P_VADDR,
                 SOT_R | SOT_W, BYTEPIPE_REGION_PAGES, "c2p->orch(rw)") != 0)
        return -4;
    if (map_ring(env, responder, g_c2p_frames, BYTEPIPE_C2P_VADDR,
                 SOT_R, BYTEPIPE_REGION_PAGES, "c2p->resp(ro)") != 0)
        return -5;

    /* p2c: RW originals -> responder, RO copies -> orch. */
    if (map_ring(env, responder, g_p2c_frames, BYTEPIPE_P2C_VADDR,
                 SOT_R | SOT_W, BYTEPIPE_REGION_PAGES, "p2c->resp(rw)") != 0)
        return -6;
    if (map_ring(env, orch, g_p2c_frames, BYTEPIPE_P2C_VADDR,
                 SOT_R, BYTEPIPE_REGION_PAGES, "p2c->orch(ro)") != 0)
        return -7;

    printf("[root] bytepipe SHM mapped · c2p@0x%lx p2c@0x%lx · %u+%u frames\n",
           (unsigned long)BYTEPIPE_C2P_VADDR, (unsigned long)BYTEPIPE_P2C_VADDR,
           BYTEPIPE_REGION_PAGES, BYTEPIPE_REGION_PAGES);
    return 0;
}

/* N2-T · inbound framed transport · a SECOND ring pair mapped exactly like the
 * outbound pair (reuses alloc_ring/map_ring verbatim · SAME RW/RO direction):
 *   in_c2p (orch -> synth): RW originals -> orch, RO copies -> responder.
 *   in_p2c (synth -> orch): RW originals -> responder, RO copies -> orch. */
int root_map_bytepipe_shm2(sotos_env_t *env,
                           sotutils_process_t *orch,
                           sotutils_process_t *responder)
{
    if (!env || !orch || !responder) return -1;
    if (alloc_ring(env, g_in_c2p_frames, BYTEPIPE_REGION_PAGES, "in_c2p") != 0) return -2;
    if (alloc_ring(env, g_in_p2c_frames, BYTEPIPE_REGION_PAGES, "in_p2c") != 0) return -3;
    /* in_c2p: RW -> orch (producer), RO -> responder. */
    if (map_ring(env, orch, g_in_c2p_frames, BYTEPIPE_IN_C2P_VADDR,
                 SOT_R | SOT_W, BYTEPIPE_REGION_PAGES, "in_c2p->orch(rw)") != 0) return -4;
    if (map_ring(env, responder, g_in_c2p_frames, BYTEPIPE_IN_C2P_VADDR,
                 SOT_R, BYTEPIPE_REGION_PAGES, "in_c2p->resp(ro)") != 0) return -5;
    /* in_p2c: RW -> responder (producer), RO -> orch. */
    if (map_ring(env, responder, g_in_p2c_frames, BYTEPIPE_IN_P2C_VADDR,
                 SOT_R | SOT_W, BYTEPIPE_REGION_PAGES, "in_p2c->resp(rw)") != 0) return -6;
    if (map_ring(env, orch, g_in_p2c_frames, BYTEPIPE_IN_P2C_VADDR,
                 SOT_R, BYTEPIPE_REGION_PAGES, "in_p2c->orch(ro)") != 0) return -7;
    printf("[root] inbound bytepipe SHM mapped · in_c2p@0x%lx in_p2c@0x%lx\n",
           (unsigned long)BYTEPIPE_IN_C2P_VADDR, (unsigned long)BYTEPIPE_IN_P2C_VADDR);
    return 0;
}

/* SSH canary shell (Phase B) · a THIRD ring pair carrying the decrypted shell
 * stream, mapped exactly like the inbound pair (reuses alloc_ring/map_ring).
 *   shell_in  (net-synth -> orch/busybox): RW originals -> responder, RO -> orch.
 *   shell_out (orch/busybox -> net-synth): RW originals -> orch,      RO -> responder. */
int root_map_bytepipe_shm3(sotos_env_t *env,
                           sotutils_process_t *orch,
                           sotutils_process_t *responder)
{
    if (!env || !orch || !responder) return -1;
    /* One pair PER CONCURRENT SESSION.  The rings carry untagged bytes, so a
     * pair serves exactly one live shell; slot 0 keeps the original addresses.
     * See BYTEPIPE_SHELL_SLOTS in include/sotnet/bytepipe.h. */
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i) {
        char n_in[24], n_out[24];
        snprintf(n_in,  sizeof n_in,  "shell_in[%u]",  i);
        snprintf(n_out, sizeof n_out, "shell_out[%u]", i);
        if (alloc_ring(env, g_shell_in_frames[i], BYTEPIPE_REGION_PAGES, n_in) != 0) return -2;
        if (alloc_ring(env, g_shell_out_frames[i], BYTEPIPE_REGION_PAGES, n_out) != 0) return -3;
        /* shell_in: RW -> responder (net-synth is the producer), RO -> orch. */
        if (map_ring(env, responder, g_shell_in_frames[i], BYTEPIPE_SHELL_IN_VADDR_N(i),
                     SOT_R | SOT_W, BYTEPIPE_REGION_PAGES, n_in) != 0) return -4;
        if (map_ring(env, orch, g_shell_in_frames[i], BYTEPIPE_SHELL_IN_VADDR_N(i),
                     SOT_R, BYTEPIPE_REGION_PAGES, n_in) != 0) return -5;
        /* shell_out: RW -> orch (busybox is the producer), RO -> responder. */
        if (map_ring(env, orch, g_shell_out_frames[i], BYTEPIPE_SHELL_OUT_VADDR_N(i),
                     SOT_R | SOT_W, BYTEPIPE_REGION_PAGES, n_out) != 0) return -6;
        if (map_ring(env, responder, g_shell_out_frames[i], BYTEPIPE_SHELL_OUT_VADDR_N(i),
                     SOT_R, BYTEPIPE_REGION_PAGES, n_out) != 0) return -7;
        printf("[root] shell bytepipe SHM mapped · slot=%u in@0x%lx out@0x%lx\n",
               i, (unsigned long)BYTEPIPE_SHELL_IN_VADDR_N(i),
               (unsigned long)BYTEPIPE_SHELL_OUT_VADDR_N(i));
    }
    return 0;
}
