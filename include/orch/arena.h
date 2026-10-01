#ifndef SOTOS_ORCH_ARENA_H
#define SOTOS_ORCH_ARENA_H

#include <sotapi/sotapi.h>
#include <sot/guest.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Per-sotbox arena: one WHOLE delegated untyped + a contiguous range of orch's CNode slots, as a libsot guest (sot/guest.h): the guest's
 * memory (frames and kernel objects retyped from the untyped into those slots), its address space, and the frames it gave back.
 * sotbox_arena_revoke() reclaims everything in O(1): the untyped is reset (every object made from it dies) and the slots swept. */
typedef struct sotbox_arena {
    sot_cap_t  ut;            /* the whole arena untyped cap (orch cspace) */
    size_t     ut_size_bits;  /* its size_bits (>= SOTBOX_ARENA_MIN_BITS) */
    bool       in_use;
    bool       is_heavy;      /* heavy arena: bigger, slots taken from the native heavy region and given back at revoke */
    uint64_t   slot_first;    /* first slot of its range (a regular arena's range is fixed at bootstrap) */
    uint64_t   slot_n;        /* how many */
    sot_guest_t guest;        /* its memory and address space */
    /* its page records and reservations: caller-provided storage of the guest's address space */
    struct sot_pg   *pg_tab;
    size_t           pg_cap;
    sot_va_range_t  *va_tab;
    size_t           va_cap;
    uint64_t        *free_slots;   /* freelist of the slot allocator */
    size_t           free_cap;
} sotbox_arena_t;

/* 25 (was 23 = 8 MiB): Chocolate Doom + SDL2 needs a ~16 MiB zone + 2.2 MiB
 * binary + SDL surfaces + stacks + client-vspace bookkeeping = ~24 MiB, which
 * overflowed a 16 MiB (24-bit) arena untyped → "Untyped Retype: 0 bytes
 * available" → libsotutils perform_reservation ASSERT → root abort. A 32 MiB
 * floor leaves comfortable headroom. The delegated untypeds are 24-29 bits;
 * floor 25 strands only the lone 24-bit (16 MiB) block to the allocman, which
 * keeps a 29-bit (512 MiB) block — plenty for orch's 28 MiB staging. */
#define SOTBOX_ARENA_MIN_BITS  25     /* 32 MiB floor */
/* 8192 (was 4096): Chocolate's 16 MiB default zone alone is 4096 frames = the
 * whole old range; +binary +SDL +stacks +PTs ~ 6000 cslots → "cspace exhausted
 * (4096/4096)". 8 arenas × 8192 = 65536 cslots, still half of orch's 1<<17
 * CNode (allocman keeps ~65k). */
#define SOTBOX_ARENA_CSLOTS    8192   /* per-sotbox cslot range (frames + ELF + PTs + objects) */

/* HEAVY arena · for a large guest (CPython · python3.12-static is 24 MiB ≈ 6000+
 * frame-cslots + heap + 2.6 MiB stdlib) that exceeds a regular arena.  ONE at a
 * time.  BORROWS cslots from orch's allocman on demand (no bootstrap reservation
 * → orch keeps its full budget during the demo; growing the CNode instead breaks
 * the root's untyped delegation) + an on-demand 64 MiB untyped; both returned to
 * the allocman at revoke.  CSLOTS caps the borrowed-slot tracking array. */
#define SOTBOX_HEAVY_CSLOTS    65536  /* 256 MiB / 4 KiB · one cslot per frame */
#define SOTBOX_HEAVY_MIN_BITS  28     /* 256 MiB · 128 MiB held GTK/wine but `apt-get
                                       * update` over the FULL trixie main index is the
                                       * heavy-tail consumer: pkgCacheGenerator mmaps
                                       * the 54 MB Packages file AND grows a ~50 MB
                                       * DynamicMMap cache by mremap-copy (transient ~2x)
                                       * → peak ~170 MB, which exhausted a 128 MiB arena
                                       * mid-MergeList ("arena ut exhausted").  256 MiB
                                       * covers it; heavy_acquire falls back 256->128->64
                                       * MiB under memory pressure so lighter method
                                       * forks (http/gpgv) still get a workable arena. */

/* Register one reserved arena (called by bootstrap once per reserved untyped).
 * ut = the delegated untyped cap; cslot_base = first cslot of its reserved range. */
void sotbox_arena_pool_add(sot_cap_t ut, size_t ut_size_bits, sot_cap_t cslot_base);

/* Pop a free arena (sets up its vka) or NULL if the pool is exhausted. */
sotbox_arena_t *sotbox_arena_acquire(void);

/* Heavy arena · acquire borrows cslots + a 64 MiB untyped from orch's allocman
 * on demand (NULL if busy / OOM).  Reaped via sotbox_arena_revoke (is_heavy). */
sotbox_arena_t *sotbox_heavy_acquire(void);

/* Reclaim EVERYTHING the arena holds: explicit caller must have already deleted
 * any NON-child caps living in the cslot range (e.g. the minted fault-EP copy),
 * then this revokes the untyped (deletes all children, resets freeIndex),
 * resets the cslot bump, and returns the arena to the free-list. */
/* `pid` va a la LINEA DE LOG del revoke. Sin el, esa linea no se puede
 * atribuir a ningun sotbox y hay que adivinarlo por lo que este al lado
 * en el serial · que es justo lo que rompio el gate (known-gaps 9y). */
void sotbox_arena_revoke(sotbox_arena_t *a, int pid);

int  sotbox_arena_pool_count_free(void);   /* diagnostics */

/* Is this arena a heavy one?  fork checks parent-is-heavy to route a heavy guest's fork children into the heavy pool too (apt's transport
 * method, whose library closure would exhaust a regular arena). */
int  sotbox_arena_is_heavy(const sotbox_arena_t *a);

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
