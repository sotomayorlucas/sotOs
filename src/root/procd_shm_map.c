/* sotOs · root · procd↔orch shared-memory cross-vspace mapping.  See header. */
#include "procd_shm_map.h"

#include <stdio.h>
#include <string.h>
#include <sot/proc.h>
#include <sotapi/sotapi.h>
#include <sotutils/process.h>    /* sotutils_process_t.pd */
#include <procd/shm.h>            /* PROCD_SHM_BYTES */

#define PROCD_SHM_PAGES   (PROCD_SHM_BYTES / 4096u)   /* 256 */

/* Fixed, 2 MiB-aligned vaddrs for the SHM region in each child.  Chosen far
 * above every ELF image, muslc morecore, orch's client-vspace bump range
 * (0x20000000-0x28000000) and the 0x40000000 mmap area — collision-free by
 * construction.  We map via the child's PD cap with libsot (raw cap ops, nothing
 * of root's vspace_t bookkeeping), so it cannot fault the rootserver.  A genuine collision would surface as a clean map error
 * (caller falls back to NTF-only), not a fault. */
#define PROCD_SHM_RW_VADDR   0x800000000UL   /* procd's RW view (argv[4])          */
#define PROCD_SHM_RO_VADDR   0x900000000UL   /* orch's RO view  (bs.procd_shm_base) */

/* Lifetime = system: the SHM is never torn down, so the frames and the derived caps are never reclaimed.  Static storage in root.
 * libsot (sot/proc.h): our frames are mapped into each child through derived capabilities carrying only the rights that view needs
 * (procd read-write, orch read-only); our own frame capabilities are untouched. */
static uint64_t g_shm_frames[PROCD_SHM_PAGES];
static uint64_t g_shm_procd_caps[PROCD_SHM_PAGES];
static uint64_t g_shm_orch_caps[PROCD_SHM_PAGES];
static sot_va_range_t g_procd_va[4], g_orch_va[4];

int root_map_procd_shm(sotos_env_t *env,
                       sotutils_process_t *procd,
                       sotutils_process_t *orch,
                       uintptr_t *out_procd_rw,
                       uintptr_t *out_orch_ro)
{
    if (!env || !procd || !orch || !out_procd_rw || !out_orch_ro) return -1;
    *out_procd_rw = 0;
    *out_orch_ro  = 0;

    sot_proc_t procd_p, orch_p;
    memset(&procd_p, 0, sizeof procd_p);
    memset(&orch_p, 0, sizeof orch_p);
    procd_p.vspace = procd->pd.cptr;
    orch_p.vspace  = orch->pd.cptr;
    sot_vareserve_init(&procd_p.va, g_procd_va, 4);
    sot_vareserve_init(&orch_p.va, g_orch_va, 4);

    /* Phase A · all 256 frames BEFORE any mapping. */
    for (unsigned i = 0; i < PROCD_SHM_PAGES; ++i) {
        if (sot_frame_new(&env->native, &g_shm_frames[i]) != 0) {
            printf("[root] procd SHM · frame %u alloc failed\n", i);
            return -2;
        }
    }

    /* Phase B · procd's RW view (a derived capability per frame, mapped in procd's space). */
    if (sot_proc_map_frames(&env->native, &procd_p, PROCD_SHM_RW_VADDR, g_shm_frames,
                            PROCD_SHM_PAGES, SOT_R | SOT_W, g_shm_procd_caps) != 0) {
        printf("[root] procd SHM · procd map @0x%lx failed\n", (unsigned long)PROCD_SHM_RW_VADDR);
        return -5;
    }

    /* Phase C · orch's RO view. */
    if (sot_proc_map_frames(&env->native, &orch_p, PROCD_SHM_RO_VADDR, g_shm_frames,
                            PROCD_SHM_PAGES, SOT_R, g_shm_orch_caps) != 0) {
        printf("[root] procd SHM · orch map @0x%lx failed\n", (unsigned long)PROCD_SHM_RO_VADDR);
        return -6;
    }

    *out_procd_rw = PROCD_SHM_RW_VADDR;
    *out_orch_ro  = PROCD_SHM_RO_VADDR;
    printf("[root] procd SHM mapped · rw=0x%lx (procd) ro=0x%lx (orch) · %u frames\n",
           (unsigned long)*out_procd_rw, (unsigned long)*out_orch_ro,
           PROCD_SHM_PAGES);
    return 0;
}
