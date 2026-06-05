#include <orch/arena.h>
#include <orch/sotbox.h>
#include <vka/capops.h>
#include <sel4/sel4.h>
#include <stdio.h>
#include <string.h>

extern vka_t *orch_vka(void);   /* global allocman vka — used only for path-building + revoke */

#define SOTBOX_ARENA_MAX  SOTBOX_MAX_SLOTS

static sotbox_arena_t g_arenas[SOTBOX_ARENA_MAX];
static int            g_arena_count = 0;

/* --- the custom vka function table (data = sotbox_arena_t*) --- */

static int arena_cspace_alloc(void *data, seL4_CPtr *res)
{
    sotbox_arena_t *a = data;
    /* Reuse a reclaimed slot first (in-life churn from dup_and_map etc.). */
    if (a->cslot_free_n > 0) {
        *res = a->cslot_base + a->cslot_free[--a->cslot_free_n];
        return 0;
    }
    if (a->cslot_bump >= a->cslot_n) {
        printf("[arena] cspace exhausted (%lu/%lu)\n",
               (unsigned long)a->cslot_bump, (unsigned long)a->cslot_n);
        return -1;
    }
    *res = a->cslot_base + a->cslot_bump;
    a->cslot_bump++;
    return 0;
}

static void arena_cspace_make_path(void *data, seL4_CPtr slot, cspacepath_t *res)
{
    (void)data;
    /* cslots live in orch's CNode — delegate path construction to the global vka
     * so root/depth/guard match exactly. */
    vka_cspace_make_path(orch_vka(), slot, res);
}

static void arena_cspace_free(void *data, seL4_CPtr slot)
{
    sotbox_arena_t *a = data;
    /* Ignore slots outside this arena's range (defensive). */
    if (slot < a->cslot_base || slot >= a->cslot_base + a->cslot_n) return;
    /* Delete whatever cap occupies the slot BEFORE reclaiming it, so a future
     * SaveCaller/CNode_Copy/retype into the reused slot always lands empty.
     * Delete on an already-empty slot is a harmless no-op, so this is correct
     * for callers that delete-then-free AND callers that relied on the old
     * no-op (which leaked the cap until the wholesale revoke). */
    cspacepath_t cp;
    vka_cspace_make_path(orch_vka(), slot, &cp);
    seL4_CNode_Delete(cp.root, cp.capPtr, cp.capDepth);
    /* Reclaim the slot for in-life reuse (LIFO of offsets). */
    if (a->cslot_free_n < a->cslot_n)
        a->cslot_free[a->cslot_free_n++] = (uint16_t)(slot - a->cslot_base);
}

/* ARENA-DBG · per-box trace of retyped FRAME paddrs to catch a physical frame
 * being handed out twice within one sotbox's life (the suspected chocodoom
 * text-clobber root cause). Reset on acquire; one box loads at a time. */
#define ARENA_TRACE_MAX 4096
static uint64_t g_atrace_pa[ARENA_TRACE_MAX];
static seL4_Word g_atrace_cslot[ARENA_TRACE_MAX];
static int g_atrace_n = 0;
static int g_atrace_on = 0;
void sotbox_arena_trace(int on) { g_atrace_on = on; g_atrace_n = 0; }

static int arena_utspace_alloc(void *data, const cspacepath_t *dest,
                               seL4_Word type, seL4_Word size_bits, seL4_Word *res)
{
    sotbox_arena_t *a = data;
    int e = seL4_Untyped_Retype(a->ut, type, size_bits,
                                dest->root, dest->dest, dest->destDepth,
                                dest->offset, 1);
    if (e != seL4_NoError) {
        printf("[arena] retype failed type=%lu szbits=%lu err=%d (arena ut exhausted?)\n",
               (unsigned long)type, (unsigned long)size_bits, e);
        return -1;
    }
    /* cookie: any non-zero token (free is a no-op, so its value is irrelevant). */
    if (res) *res = (seL4_Word)(a->cslot_bump);

    if (g_atrace_on) {
        seL4_X86_Page_GetAddress_t pa = seL4_X86_Page_GetAddress(dest->capPtr);
        if (!pa.error) {   /* only page/frame caps answer; PT/TCB/etc error out */
            for (int i = 0; i < g_atrace_n; ++i) {
                if (g_atrace_pa[i] == (uint64_t)pa.paddr) {
                    printf("[arena-dbg] DUP paddr=0x%lx · new cslot=%lu prev cslot=%lu\n",
                           (unsigned long)pa.paddr,
                           (unsigned long)dest->capPtr,
                           (unsigned long)g_atrace_cslot[i]);
                }
            }
            if (g_atrace_n < ARENA_TRACE_MAX) {
                g_atrace_pa[g_atrace_n]    = (uint64_t)pa.paddr;
                g_atrace_cslot[g_atrace_n] = dest->capPtr;
                g_atrace_n++;
            }
        }
    }
    return 0;
}

static int arena_utspace_alloc_maybe_device(void *data, const cspacepath_t *dest,
                                            seL4_Word type, seL4_Word size_bits,
                                            bool can_use_dev, seL4_Word *res)
{
    (void)can_use_dev;   /* sotboxes never need device untyped */
    return arena_utspace_alloc(data, dest, type, size_bits, res);
}

static int arena_utspace_alloc_at(void *data, const cspacepath_t *dest,
                                  seL4_Word type, seL4_Word size_bits,
                                  uintptr_t paddr, seL4_Word *cookie)
{
    (void)data; (void)dest; (void)type; (void)size_bits; (void)paddr; (void)cookie;
    printf("[arena] utspace_alloc_at unsupported (sotbox needs no fixed paddr)\n");
    return -1;
}

static void arena_utspace_free(void *data, seL4_Word type, seL4_Word size_bits,
                               seL4_Word target)
{
    (void)data; (void)type; (void)size_bits; (void)target;   /* no-op · revoke reclaims */
}

static uintptr_t arena_utspace_paddr(void *data, seL4_Word target, seL4_Word type,
                                     seL4_Word size_bits)
{
    (void)data; (void)target; (void)type; (void)size_bits;
    return 0;   /* unsupported · sotbox objects don't query paddr */
}

static void arena_vka_init(sotbox_arena_t *a)
{
    a->vka.data                       = a;
    a->vka.cspace_alloc               = arena_cspace_alloc;
    a->vka.cspace_make_path           = arena_cspace_make_path;
    a->vka.cspace_free                = arena_cspace_free;
    a->vka.utspace_alloc              = arena_utspace_alloc;
    a->vka.utspace_alloc_maybe_device = arena_utspace_alloc_maybe_device;
    a->vka.utspace_alloc_at           = arena_utspace_alloc_at;
    a->vka.utspace_free               = arena_utspace_free;
    a->vka.utspace_paddr              = arena_utspace_paddr;
}

/* --- pool management --- */

void sotbox_arena_pool_add(seL4_CPtr ut, size_t ut_size_bits, seL4_CPtr cslot_base)
{
    if (g_arena_count >= SOTBOX_ARENA_MAX) return;
    sotbox_arena_t *a = &g_arenas[g_arena_count++];
    memset(a, 0, sizeof(*a));
    a->ut           = ut;
    a->ut_size_bits = ut_size_bits;
    a->cslot_base   = cslot_base;
    a->cslot_n      = SOTBOX_ARENA_CSLOTS;
    a->cslot_bump   = 0;
    a->in_use       = false;
    arena_vka_init(a);
    printf("[arena] pool+ ut=%lu szbits=%zu cslots=[%lu..%lu)\n",
           (unsigned long)ut, ut_size_bits,
           (unsigned long)cslot_base, (unsigned long)(cslot_base + SOTBOX_ARENA_CSLOTS));
}

sotbox_arena_t *sotbox_arena_acquire(void)
{
    for (int i = 0; i < g_arena_count; ++i) {
        if (!g_arenas[i].in_use) {
            g_arenas[i].in_use       = true;
            g_arenas[i].cslot_bump   = 0;
            g_arenas[i].cslot_free_n = 0;   /* fresh life · no reclaimed slots yet */
            return &g_arenas[i];
        }
    }
    printf("[arena] acquire FAILED · pool exhausted (%d arenas all in use)\n", g_arena_count);
    return NULL;
}

/* --- heavy arena · ONE large guest (CPython) at a time ---
 * Unlike regular arenas (bump over a bootstrap-reserved contiguous cslot
 * range), the heavy arena BORROWS cslots from orch's allocman ON DEMAND, so it
 * needs NO bootstrap reservation (which would permanently shrink orch's budget)
 * and NO CNode growth (a 4 MiB CNode breaks the root's untyped delegation). The
 * borrowed slots are tracked in g_heavy_alloc[] and returned to the allocman at
 * revoke; the 64 MiB untyped is allocman-allocated + freed too. orch keeps its
 * full cslot budget except transiently while python runs (never concurrent with
 * the demo). */
#include <vka/object.h>

static sotbox_arena_t g_heavy;
static vka_object_t   g_heavy_ut;                        /* the on-demand 64 MiB untyped */
static seL4_CPtr      g_heavy_alloc[SOTBOX_HEAVY_CSLOTS]; /* live borrowed allocman cslots */
static int            g_heavy_nalloc;

static int heavy_cspace_alloc(void *data, seL4_CPtr *res)
{
    (void)data;
    int e = vka_cspace_alloc(orch_vka(), res);
    if (e) {
        printf("[arena] heavy cspace_alloc failed err=%d (allocman cslots exhausted)\n", e);
        return -1;
    }
    if (g_heavy_nalloc < SOTBOX_HEAVY_CSLOTS) g_heavy_alloc[g_heavy_nalloc++] = *res;
    return 0;
}

static void heavy_cspace_free(void *data, seL4_CPtr slot)
{
    (void)data;
    cspacepath_t cp;
    vka_cspace_make_path(orch_vka(), slot, &cp);
    seL4_CNode_Delete(cp.root, cp.capPtr, cp.capDepth);
    vka_cspace_free(orch_vka(), slot);          /* return the borrowed slot to the allocman */
    for (int i = 0; i < g_heavy_nalloc; ++i) {  /* drop from the live list (swap-with-last) */
        if (g_heavy_alloc[i] == slot) { g_heavy_alloc[i] = g_heavy_alloc[--g_heavy_nalloc]; break; }
    }
}

static void heavy_vka_init(sotbox_arena_t *a)
{
    a->vka.data                       = a;
    a->vka.cspace_alloc               = heavy_cspace_alloc;
    a->vka.cspace_make_path           = arena_cspace_make_path;   /* shared · orch CNode */
    a->vka.cspace_free                = heavy_cspace_free;
    a->vka.utspace_alloc              = arena_utspace_alloc;       /* retype from a->ut */
    a->vka.utspace_alloc_maybe_device = arena_utspace_alloc_maybe_device;
    a->vka.utspace_alloc_at           = arena_utspace_alloc_at;
    a->vka.utspace_free               = arena_utspace_free;
    a->vka.utspace_paddr              = arena_utspace_paddr;
}

sotbox_arena_t *sotbox_heavy_acquire(void)
{
    if (g_heavy.in_use) {
        printf("[arena] heavy acquire FAILED · already in use (1 heavy box at a time)\n");
        return NULL;
    }
    int e = vka_alloc_untyped(orch_vka(), SOTBOX_HEAVY_MIN_BITS, &g_heavy_ut);
    if (e) {
        printf("[arena] heavy acquire FAILED · vka_alloc_untyped(64MiB) err=%d\n", e);
        return NULL;
    }
    memset(&g_heavy, 0, sizeof(g_heavy));
    g_heavy.ut           = g_heavy_ut.cptr;
    g_heavy.ut_size_bits = SOTBOX_HEAVY_MIN_BITS;
    g_heavy.in_use       = true;
    g_heavy.is_heavy     = true;
    g_heavy_nalloc       = 0;
    heavy_vka_init(&g_heavy);
    printf("[arena] heavy acquire · ut=%lu (64 MiB) · cslots borrowed from allocman on-demand\n",
           (unsigned long)g_heavy.ut);
    return &g_heavy;
}

void sotbox_arena_revoke(sotbox_arena_t *a)
{
    if (!a) return;
    cspacepath_t p;
    vka_cspace_make_path(orch_vka(), a->ut, &p);
    int e = seL4_CNode_Revoke(p.root, p.capPtr, p.capDepth);   /* delete untyped children + reset freeIndex */
    if (e != seL4_NoError) {
        printf("[arena] FATAL revoke ut=%lu FAILED err=%d · arena NOT returned to pool\n",
               (unsigned long)a->ut, e);
        return;   /* leave in_use=true so the corrupt arena is never re-acquired */
    }
    /* Heavy arena · its cslots are BORROWED allocman slots (not a contiguous
     * reserved range), tracked in g_heavy_alloc[]. The Revoke above already
     * deleted the frame/object caps; return each borrowed slot + the 64 MiB
     * untyped to the allocman. */
    if (a->is_heavy) {
        for (int i = 0; i < g_heavy_nalloc; ++i)
            vka_cspace_free(orch_vka(), g_heavy_alloc[i]);
        int freed = g_heavy_nalloc;
        g_heavy_nalloc = 0;
        a->in_use = false;
        vka_free_object(orch_vka(), &g_heavy_ut);   /* return the 64 MiB to the allocman */
        printf("[arena] heavy revoke ut=%lu · freed %d borrowed cslots + 64 MiB ut\n",
               (unsigned long)a->ut, freed);
        return;
    }
    /* P2b · SWEEP the cslot range: delete any FOREIGN cap left behind — caps that are
     * NOT children of this untyped and so survive the Revoke: the badged-EP mint
     * (client_setup), parked kernel reply caps, and a fork child's shared-TEXT cap-copies
     * (share_region_ro). seL4_CNode_Delete on an already-empty (revoked) slot is a harmless
     * no-op. This makes revoke uniformly correct for primary + forked sotboxes. */
    seL4_Word n = a->cslot_bump;
    for (seL4_Word i = 0; i < n; ++i) {
        cspacepath_t cp;
        vka_cspace_make_path(orch_vka(), a->cslot_base + i, &cp);
        seL4_CNode_Delete(cp.root, cp.capPtr, cp.capDepth);
    }
    a->cslot_bump   = 0;
    a->cslot_free_n = 0;   /* drop reclaimed-slot list · whole range is fresh post-revoke */
    a->in_use       = false;
    printf("[arena] revoke ut=%lu · reclaimed (+swept %lu cslots)\n",
           (unsigned long)a->ut, (unsigned long)n);
}

int sotbox_arena_pool_count_free(void)
{
    int n = 0;
    for (int i = 0; i < g_arena_count; ++i) if (!g_arenas[i].in_use) ++n;
    return n;
}
