/* sotOs · orch · sotbox arenas, natively (M3).
 *
 * A regular arena is one delegated untyped plus a contiguous slot range reserved at bootstrap; a heavy arena (one large guest at a time:
 * CPython, wine, apt) takes an untyped and a slot range on demand.  Either way the arena IS a libsot guest (sot/guest.h): the slots of its
 * range are the guest's slot allocator, its untyped is where frames and kernel objects are retyped from, and its page records and
 * reservations live in storage owned by the arena.  Reclaim is wholesale: the untyped is reset (every object made from it dies and its
 * memory is free again) and the slot range swept. */
#include <orch/arena.h>
#include <orch/sotbox.h>
#include "oblob.h"
#include <sot/mem.h>
#include <sot/types.h>
#include <stdio.h>
#include <string.h>


#define SOTBOX_ARENA_MAX  SOTBOX_MAX_SLOTS

/* Page records and reservations per arena.  A regular arena can map at most as many pages as it has slots (8192), so 16384 entries keep the
 * table at most half full; a heavy arena up to SOTBOX_HEAVY_CSLOTS (65536) pages, so 131072. */
#define ARENA_PG_CAP        16384
/* 1024 rangos no alcanzaban, ni 4096: apk parseando el APKINDEX (24 mil
 * paquetes) mantiene miles de mmap chicos VIVOS, cada uno con su pagina de guarda
 * (no se fusionan), y al agotar la tabla vspace_reserve fallaba → malloc devolvia
 * NULL → SIGSEGV a mitad de `apk update` (medido: «rangos 4096/4096»).  Linux
 * deja 65530 (vm.max_map_count).  16384 · 16 arenas (SOTBOX_MAX_SLOTS) · 24 B ≈ 6 MiB
 * de BSS.  Insertar es O(n) (la tabla esta ordenada): costo de tiempo, no de correccion. */
#define ARENA_VA_CAP        16384
#define HEAVY_PG_CAP        131072
#define HEAVY_VA_CAP        16384   /* apk (en el pool heavy) llegaba a 4096/4096 rangos vivos parseando el APKINDEX · ver ARENA_VA_CAP */

static sotbox_arena_t   g_arenas[SOTBOX_ARENA_MAX];
static int              g_arena_count = 0;
static struct sot_pg    g_arena_pg[SOTBOX_ARENA_MAX][ARENA_PG_CAP];
static sot_va_range_t   g_arena_va[SOTBOX_ARENA_MAX][ARENA_VA_CAP];
static uint64_t         g_arena_free[SOTBOX_ARENA_MAX][SOTBOX_ARENA_CSLOTS];

/* ARENA-DBG hook kept for the callers that switch it off; the per-frame trace it drove is gone with the allocator it traced. */
void sotbox_arena_trace(int on) { (void)on; }

/* (Re)start an arena's guest: fresh slot allocator over its range, fresh address space, nothing recycled. */
static void arena_guest_reset(sotbox_arena_t *a)
{
    sot_slots_init(&a->guest.mem.slots, a->slot_first, a->slot_first + a->slot_n, a->free_slots, a->free_cap);
    a->guest.mem.ut = a->ut;
    sot_vareserve_init(&a->guest.mem.va, a->va_tab, 0);          /* the guest does not use orch's own range table */
    sot_space_init(&a->guest.own, 0, a->pg_tab, a->pg_cap, a->va_tab, a->va_cap);
    a->guest.space = &a->guest.own;
    a->guest.nrecycle = 0;
    a->guest.fresh = a->guest.reused = 0;
}

/* Bytes of RAM handed to arenas in use: what an honest /proc/meminfo has to subtract from MemTotal.  Counted from the SAME table that hands
 * them out, not from a counter that could drift. */
unsigned long long orch_ram_in_use_bytes(void)
{
    unsigned long long n = 0;
    for (int i = 0; i < SOTBOX_ARENA_MAX; ++i)
        if (g_arenas[i].in_use) n += 1ULL << g_arenas[i].ut_size_bits;
    return n;
}

/* RAM COMMITTED: everything the arena pool took, assigned to a box or not.  A different fact from the above and so another function:
 *   in_use     -> what a box consumes   -> memory.current (cgroup)
 *   committed  -> what stopped being available -> MemFree (machine)
 * Mixing them gave MemFree == MemTotal on a booted system, as telling as the constant it replaced: there is no Linux where all RAM is free.
 * A reserved arena with no box is no longer available to anyone else. */
unsigned long long orch_ram_committed_bytes(void)
{
    unsigned long long n = 0;
    for (int i = 0; i < g_arena_count && i < SOTBOX_ARENA_MAX; ++i)
        n += 1ULL << g_arenas[i].ut_size_bits;
    return n;
}

void sotbox_arena_pool_add(sot_cap_t ut, size_t ut_size_bits, sot_cap_t cslot_base)
{
    if (g_arena_count >= SOTBOX_ARENA_MAX) return;
    int i = g_arena_count++;
    sotbox_arena_t *a = &g_arenas[i];
    memset(a, 0, sizeof(*a));
    a->ut           = ut;
    a->ut_size_bits = ut_size_bits;
    a->slot_first   = cslot_base;
    a->slot_n       = SOTBOX_ARENA_CSLOTS;
    a->in_use       = false;
    a->pg_tab = g_arena_pg[i];     a->pg_cap = ARENA_PG_CAP;
    a->va_tab = g_arena_va[i];     a->va_cap = ARENA_VA_CAP;
    a->free_slots = g_arena_free[i]; a->free_cap = SOTBOX_ARENA_CSLOTS;
    printf("[arena] pool+ ut=%lu szbits=%zu cslots=[%lu..%lu)\n",
           (unsigned long)ut, ut_size_bits,
           (unsigned long)cslot_base, (unsigned long)(cslot_base + SOTBOX_ARENA_CSLOTS));
}

sotbox_arena_t *sotbox_arena_acquire(void)
{
    for (int i = 0; i < g_arena_count; ++i) {
        if (!g_arenas[i].in_use) {
            g_arenas[i].in_use = true;
            arena_guest_reset(&g_arenas[i]);          /* fresh life: no reclaimed slots, nothing recycled, an empty address space */
            return &g_arenas[i];
        }
    }
    printf("[arena] acquire FAILED · pool exhausted (%d arenas all in use)\n", g_arena_count);
    return NULL;
}

int sotbox_arena_pool_count_free(void)
{
    int n = 0;
    for (int i = 0; i < g_arena_count; ++i) if (!g_arenas[i].in_use) ++n;
    return n;
}

int sotbox_arena_is_heavy(const sotbox_arena_t *a) { return (a && a->is_heavy) ? 1 : 0; }

/* --- heavy arena · ONE large guest (CPython, wine, apt) at a time ---
 * It needs neither a bootstrap reservation (which would shrink what orch has for everything else) nor a bigger CNode: its untyped is taken
 * on demand and its slots come from the HEAVY region at the top of orch's CNode (ORCH_HEAVY_SLOTS), handed out first-fit and returned at
 * revoke.  An untyped and a slot range are held per pool entry; a box that needs less than the full size gets a smaller pair (256, 128, 64 MiB).
 *
 * WINE-M1 · the pool: wine's wineboot bootstrap is MULTI-PROCESS (launcher -> wineboot -> services.exe -> its children each load ntdll+kernel32+
 * kernelbase and each needs a heavy arena).  A small pool lets the concurrent deep wine processes coexist. */
#define SOTBOX_HEAVY_POOL 4

static sotbox_arena_t g_heavy[SOTBOX_HEAVY_POOL];
/* The untypeds a heavy arena is made from: the delegated ones that are neither an arena's nor a device's (sotbox_heavy_ut_add), each used whole
 * and handed back (reset) at revoke.  An entry is one untyped; an arena in the pool holds one entry. */
#define HEAVY_UT_MAX 16
static struct { sot_cap_t cap; uint8_t bits; bool taken; } g_heavy_uts[HEAVY_UT_MAX];
static int            g_heavy_ut_n;
static int            g_heavy_ut_of[SOTBOX_HEAVY_POOL];             /* the entry each pool entry holds */

void sotbox_heavy_ut_add(sot_cap_t cap, size_t bits)
{
    if (g_heavy_ut_n >= HEAVY_UT_MAX || bits < 26 || bits > SOTBOX_HEAVY_MIN_BITS) return;   /* below 64 MiB there is no win; above 256 MiB the slot region cannot hold it */
    g_heavy_uts[g_heavy_ut_n].cap = cap;
    g_heavy_uts[g_heavy_ut_n].bits = (uint8_t)bits;
    g_heavy_uts[g_heavy_ut_n].taken = false;
    g_heavy_ut_n++;
}
/* A heavy arena's page records, reservations and slot freelist are big (3.6 MiB): they live in frames of orch's own, taken when the arena is
 * acquired and given back when it is revoked, so a heavy pool that is idle costs nothing. */
#define HEAVY_META_BYTES (HEAVY_PG_CAP * sizeof(struct sot_pg) + HEAVY_VA_CAP * sizeof(sot_va_range_t) + SOTBOX_HEAVY_CSLOTS * sizeof(uint64_t))
#define HEAVY_META_VA(i) (0x6a0000000000ULL + (uint64_t)(i) * 0x1000000ULL)
static oblob_t        g_heavy_meta[SOTBOX_HEAVY_POOL];
static uint64_t       g_heavy_meta_frames[SOTBOX_HEAVY_POOL][(HEAVY_META_BYTES + 4095) / 4096];

/* The heavy slot region: [ORCH_HEAVY_SLOT_FIRST, +ORCH_HEAVY_SLOTS), carved into 4096-slot units so a first-fit range table can hand it out. */
#define HEAVY_UNIT 4096u
static sot_vareserve_t g_heavy_slots;
static sot_va_range_t  g_heavy_slot_ranges[SOTBOX_HEAVY_POOL + 1];
static int             g_heavy_slots_ready;

static void heavy_slots_init(void)
{
    if (g_heavy_slots_ready) return;
    sot_vareserve_init(&g_heavy_slots, g_heavy_slot_ranges, SOTBOX_HEAVY_POOL + 1);
    g_heavy_slots_ready = 1;
}

/* n slots (a multiple of HEAVY_UNIT) from the heavy region: the first slot, or 0 if there is no room. */
static uint64_t heavy_slots_get(uint64_t n)
{
    uint64_t at;
    heavy_slots_init();
    if (sot_vareserve_any(&g_heavy_slots, 0, (uint64_t)ORCH_HEAVY_SLOTS * 4096, n * 4096, &at) != 0) return 0;
    return ORCH_HEAVY_SLOT_FIRST + at / 4096;
}

static void heavy_slots_put(uint64_t first)
{
    (void)sot_vareserve_free(&g_heavy_slots, (first - ORCH_HEAVY_SLOT_FIRST) * 4096);
}

sotbox_arena_t *sotbox_heavy_acquire(void)
{
    for (int i = 0; i < SOTBOX_HEAVY_POOL; ++i) {
        if (g_heavy[i].in_use) continue;
        /* Prefer the full size (GTK, wine and `apt-get update` over the whole index genuinely need 256 MiB); under memory pressure fall back
         * 128 -> 64 MiB so a lighter method (http, gpgv) still gets a workable arena instead of the regular one.  Floor at 64 MiB: below
         * that there is no win over a regular arena. */
        uint8_t bits = 0;
        uint64_t first = 0, n = 0;
        int u = -1;
        for (int k = 0; k < g_heavy_ut_n; ++k) {                  /* the biggest free untyped that has a slot range */
            if (g_heavy_uts[k].taken || (u >= 0 && g_heavy_uts[k].bits <= g_heavy_uts[u].bits)) continue;
            uint64_t want = (1ULL << g_heavy_uts[k].bits) / 4096;   /* one slot per frame */
            uint64_t f = heavy_slots_get(want);
            if (!f) continue;
            if (u >= 0) heavy_slots_put(first);
            u = k; first = f; n = want; bits = g_heavy_uts[k].bits;
        }
        if (u < 0) {
            printf("[arena] heavy acquire FAILED · no untyped or no slot range for 256..64 MiB (pool entry %d)\n", i);
            return NULL;
        }
        g_heavy_uts[u].taken = true;
        g_heavy_ut_of[i] = u;
        sotbox_arena_t *a = &g_heavy[i];
        memset(a, 0, sizeof(*a));
        a->ut = g_heavy_uts[u].cap;
        a->ut_size_bits = bits;
        a->in_use = true;
        a->is_heavy = true;
        a->slot_first = first;
        a->slot_n = n;
        if (oblob_init(&g_heavy_meta[i], g_heavy_meta_frames[i], (HEAVY_META_BYTES + 4095) / 4096, HEAVY_META_VA(i), HEAVY_META_BYTES) != 0) {
            printf("[arena] heavy acquire FAILED · no frames for the page records (pool entry %d)\n", i);
            heavy_slots_put(first);
            g_heavy_uts[u].taken = false;
            return NULL;
        }
        {
            uint8_t *m = (uint8_t *)HEAVY_META_VA(i);
            a->pg_tab = (struct sot_pg *)m;                                   a->pg_cap = HEAVY_PG_CAP;
            a->va_tab = (sot_va_range_t *)(m + HEAVY_PG_CAP * sizeof(struct sot_pg));   a->va_cap = HEAVY_VA_CAP;
            a->free_slots = (uint64_t *)(m + HEAVY_PG_CAP * sizeof(struct sot_pg) + HEAVY_VA_CAP * sizeof(sot_va_range_t));
            a->free_cap = SOTBOX_HEAVY_CSLOTS;
        }
        arena_guest_reset(a);
        printf("[arena] heavy acquire · pool entry %d/%d · ut=%lu (%u MiB) · slots [%lu..%lu)\n",
               i, SOTBOX_HEAVY_POOL, (unsigned long)a->ut, 1u << (bits - 20),
               (unsigned long)first, (unsigned long)(first + n));
        return a;
    }
    printf("[arena] heavy acquire FAILED · all %d heavy boxes in use\n", SOTBOX_HEAVY_POOL);
    return NULL;
}

void sotbox_arena_revoke(sotbox_arena_t *a, int pid)
{
    if (!a) return;
    /* Reset the untyped: every object made from it (TCB, CNode, VSpace, frames, endpoints) dies and its memory is free again. */
    if (SOT_OBJ_FN(SOT_OBJ_UT_RESET, a->ut, 0, 0, 0) < 0) {
        printf("[arena] FATAL reset ut=%lu FAILED · arena NOT returned to pool\n", (unsigned long)a->ut);
        return;   /* leave in_use=true so a corrupt arena is never re-acquired */
    }
    /* SWEEP the slot range: delete any FOREIGN capability left behind, one that is not an object of this untyped and so survives the reset
     * (the badged endpoint mint, parked kernel reply caps, a fork child's shared-TEXT copies).  Deleting an already-empty slot is a harmless
     * no-op, so this is uniformly correct for primary and forked sotboxes, regular and heavy. */
    uint64_t used = a->guest.mem.slots.next - a->slot_first;
    for (uint64_t i = 0; i < used; ++i)
        (void)SOT_OBJ_FN(SOT_OBJ_DELETE, a->slot_first + i, 0, 0, 0);
    uint32_t fresh = a->guest.fresh, reused = a->guest.reused;
    a->guest.nrecycle = 0;                    /* recycled frames are gone with the reset */
    if (a->is_heavy) {
        heavy_slots_put(a->slot_first);
        oblob_free(&g_heavy_meta[a - g_heavy]);
        g_heavy_uts[g_heavy_ut_of[a - g_heavy]].taken = false;     /* the (reset) untyped is free again */
    }
    a->in_use = false;
    /* pid IN THIS LINE: it is what makes it attributable without depending on another line landing beside it in an interleaved serial. */
    printf("[arena] %srevoke pid=%d ut=%lu · reclaimed (+swept %lu slots) · DIAG peak retyped=%u (=%uMiB) reused=%u\n",
           a->is_heavy ? "heavy " : "", pid, (unsigned long)a->ut, (unsigned long)used,
           fresh, (fresh * 4u) / 1024u, reused);
}
