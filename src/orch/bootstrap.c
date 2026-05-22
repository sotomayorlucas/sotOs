/*
 * sotOs · lucas-orchestrator · build allocman/vka from delegated untypeds.
 *
 * T3 had root copy N untypeds into the orchestrator's CSpace at slots
 * [bs.cnode_slot_first .. bs.cnode_slot_first + bs.untyped_count - 1].
 *
 * Here we:
 *   1. bootstrap_use_current_1level over our existing 14-bit CNode,
 *      reserving slots from (cnode_slot_first + untyped_count) onward
 *      as the free pool the allocman can hand out.
 *   2. allocman_utspace_add_uts with our delegated untypeds.
 *   3. allocman_make_vka so the rest of the orchestrator has a vka_t.
 *   4. Sanity-check by allocating one endpoint.
 */

#include <orch/proto.h>
#include <orch/sotbox.h>
#include <stdio.h>
#include <string.h>
#include <sel4/sel4.h>
#include <sel4utils/process.h>           /* SEL4UTILS_CNODE_SLOT */
#include <allocman/allocman.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <allocman/utspace/utspace.h>    /* ALLOCMAN_UT_KERNEL */
#include <vka/object.h>
#include <vka/capops.h>

#define ORCH_ALLOCMAN_POOL_BYTES  (256u << 10)  /* 256 KiB metadata pool.
 * Bumping caused root's allocman to fail loading orch's now-larger
 * binary.  The right fix is to allocate this pool DYNAMICALLY from
 * the delegated untypeds rather than as a static BSS array (so it
 * doesn't bloat orch's binary).  Deferred to a future allocman
 * rework.  See L7-Phase-B notes. */
static char allocman_pool[ORCH_ALLOCMAN_POOL_BYTES] __attribute__((aligned(4096)));

/* Singletons accessed via orch_vka() / orch_allocman(). */
static allocman_t *g_allocman = NULL;
static vka_t       g_vka;

int orch_bootstrap_init(const orch_bootstrap_info_t *bs)
{
    if (bs->untyped_count == 0) {
        printf("[orch] BOOTSTRAP: zero untypeds delegated · cannot build allocman\n");
        return -1;
    }

    seL4_CPtr free_start = bs->cnode_slot_first + bs->untyped_count;
    seL4_CPtr free_end   = (seL4_CPtr)1u << 14;   /* T3 created a 14-bit cnode */

    g_allocman = bootstrap_use_current_1level(
        SEL4UTILS_CNODE_SLOT,    /* root_cnode cap is at slot 1 in our cspace */
        14,                       /* cnode_size_bits */
        free_start,               /* start_slot · first free slot */
        free_end,                 /* end_slot · one past last */
        sizeof(allocman_pool),
        allocman_pool);

    if (!g_allocman) {
        printf("[orch] bootstrap_use_current_1level returned NULL\n");
        return -1;
    }

    /* Build the parallel arrays for add_uts. */
    cspacepath_t paths[ORCH_MAX_DELEGATED_UNTYPEDS];
    size_t       sizes[ORCH_MAX_DELEGATED_UNTYPEDS];
    uintptr_t    paddrs[ORCH_MAX_DELEGATED_UNTYPEDS];

    for (uint32_t i = 0; i < bs->untyped_count; ++i) {
        seL4_CPtr ut_slot = (seL4_CPtr)bs->cnode_slot_first + i;
        paths[i]  = allocman_cspace_make_path(g_allocman, ut_slot);
        sizes[i]  = (size_t)bs->ut_size_bits[i];
        paddrs[i] = (uintptr_t)bs->ut_paddr[i];
    }

    int err = allocman_utspace_add_uts(g_allocman,
                                         (size_t)bs->untyped_count,
                                         paths, sizes, paddrs,
                                         ALLOCMAN_UT_KERNEL);
    if (err) {
        printf("[orch] allocman_utspace_add_uts failed (err=%d)\n", err);
        return -1;
    }

    allocman_make_vka(&g_vka, g_allocman);

    /* Sanity check: allocate one endpoint via the vka.  Proves we can
     * carve from the delegated untypeds. */
    vka_object_t ep_obj;
    err = vka_alloc_endpoint(&g_vka, &ep_obj);
    if (err) {
        printf("[orch] sanity vka_alloc_endpoint failed (err=%d)\n", err);
        return err;
    }
    printf("[orch] vka ready · sanity EP cap=%lu (from delegated untypeds)\n",
           (unsigned long)ep_obj.cptr);

    /* L3b-T1: allocate the shared fault EP (one EP services ALL sotBoxes,
     * dispatched by badge = slot_index + 1). */
    vka_object_t fault_ep_obj;
    err = vka_alloc_endpoint(&g_vka, &fault_ep_obj);
    if (err) {
        printf("[orch] shared fault EP alloc failed (err=%d)\n", err);
        return err;
    }
    orch_set_fault_ep(fault_ep_obj.cptr);
    printf("[orch] shared fault EP cap=%lu\n",
           (unsigned long)fault_ep_obj.cptr);

    return 0;
}

vka_t       *orch_vka(void)       { return &g_vka; }
allocman_t  *orch_allocman(void)  { return g_allocman; }
