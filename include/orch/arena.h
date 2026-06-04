#ifndef SOTOS_ORCH_ARENA_H
#define SOTOS_ORCH_ARENA_H

#include <sel4/sel4.h>
#include <vka/vka.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Per-sotbox arena: one WHOLE delegated untyped + a contiguous cslot range in
 * orch's CNode.  A custom minimal vka allocates the sotbox's objects from here;
 * sotbox_arena_revoke() reclaims everything in O(1) via seL4_CNode_Revoke. */
typedef struct sotbox_arena {
    seL4_CPtr  ut;            /* the whole arena untyped cap (orch cspace) */
    size_t     ut_size_bits;  /* its size_bits (>= SOTBOX_ARENA_MIN_BITS) */
    seL4_CPtr  cslot_base;    /* base of this arena's reserved contiguous cslot range */
    seL4_Word  cslot_n;       /* range size (SOTBOX_ARENA_CSLOTS) */
    seL4_Word  cslot_bump;    /* high-water mark of allocated cslots; reset to 0 on revoke.
                               * The revoke sweep deletes [base, base+bump), so this stays the
                               * max-ever-used even with free-list reuse below. */
    vka_t      vka;           /* the vka_t handed to the sotbox (data = this struct) */
    bool       in_use;
    /* In-life cslot reuse · without this, cspace_free was a no-op and every
     * sel4utils_dup_and_map (write/copy/mmap) permanently consumed a slot —
     * a long-lived sotbox (e.g. an interactive shell writing a prompt per
     * keystroke) exhausted the 768-slot range during startup. The LIFO holds
     * freed cslot OFFSETS (relative to cslot_base) for re-handout. */
    seL4_Word  cslot_free_n;
    uint16_t   cslot_free[4096 /* SOTBOX_ARENA_CSLOTS */];
} sotbox_arena_t;

#define SOTBOX_ARENA_MIN_BITS  23     /* 8 MiB floor · the delegated untypeds picked are 24-29 bits */
/* 4096 (was 768): Doom's ~6 MiB zone heap + 1 MiB framebuffer + ELF + stack =
 * ~2000 mapped pages, each needing a frame cslot; 768 exhausted mid-Z_Init.
 * 8 arenas × 4096 = 32768 cslots, well within orch's 1<<17 CNode. */
#define SOTBOX_ARENA_CSLOTS    4096   /* per-sotbox cslot range (frames + ELF + PTs + objects) */

/* Register one reserved arena (called by bootstrap once per reserved untyped).
 * ut = the delegated untyped cap; cslot_base = first cslot of its reserved range. */
void sotbox_arena_pool_add(seL4_CPtr ut, size_t ut_size_bits, seL4_CPtr cslot_base);

/* Pop a free arena (sets up its vka) or NULL if the pool is exhausted. */
sotbox_arena_t *sotbox_arena_acquire(void);

/* Reclaim EVERYTHING the arena holds: explicit caller must have already deleted
 * any NON-child caps living in the cslot range (e.g. the minted fault-EP copy),
 * then this revokes the untyped (deletes all children, resets freeIndex),
 * resets the cslot bump, and returns the arena to the free-list. */
void sotbox_arena_revoke(sotbox_arena_t *a);

int  sotbox_arena_pool_count_free(void);   /* diagnostics */

/* NOTE (adversarial review): we deliberately do NOT introduce a g_active_arena_vka
 * to route orch_parent_new_pages/map_pages through the arena.  Doing so would pull
 * orch's OWN persistent staging region (g_stage_base, 28 MiB) and orch-PML4
 * page-table intermediates (mapped at the monotonic, never-reset bump range) into
 * the arena untyped — revoke would then delete memory orch's own address space
 * references (blockers 1 & 2).  Only the CLIENT's own objects (allocated via
 * st->vka and mapped into the CLIENT vspace) are arena-backed.  orch's parent-vspace
 * bookkeeping + staging stay on orch_vka() (a small per-vspace bookkeeping residual
 * — NOT the K=104 frame leak; documented follow-up). */

#endif
