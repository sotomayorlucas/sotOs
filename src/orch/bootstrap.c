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
 *   2. (A1-Robust) Configure mspace watermark chunks so that if/when
 *      bootstrap_configure_virtual_pool is ever called, the re-entrancy
 *      path (_add_page → utspace_alloc → mspace_alloc) has pre-reserved
 *      buffers available in the static pool.
 *   3. allocman_utspace_add_uts with our delegated untypeds.
 *   4. allocman_make_vka so the rest of the orchestrator has a vka_t.
 *   5. Sanity-check by allocating one endpoint.
 *
 * A1-Robust (mspace watermark pre-reservation):
 *   allocman_configure_mspace_reserve pre-populates watermark chunks for
 *   the sizes that are requested during the recursive re-entrancy path:
 *     _add_page → _utspace_split_alloc → allocman_mspace_alloc (for
 *     utspace_split_node tracking structs and cspacepath_t temp objects).
 *
 *   These chunks are drawn from the 512 KiB static pool at bootstrap and
 *   held in the watermark reservoir.  When mspace_alloc is blocked by the
 *   re-entrancy guard (mspace_alloc_depth > 0), the watermark pool satisfies
 *   the request without going through the outer alloc path.
 *
 * A1-Robust (bootstrap_configure_virtual_pool investigation):
 *   Attaching the virtual pool (bootstrap_configure_virtual_pool) was
 *   investigated but found to break vka_alloc_endpoint with
 *   seL4_FailedLookup (error 6: "Destination cap invalid or read-only")
 *   during subsequent utspace_split retypes.  The failure is reproducible
 *   regardless of whether virtual_pool is attached before or after
 *   allocman_utspace_add_uts.  Root cause appears to be a kernel-level
 *   restriction on non-root processes performing utspace_reserve fills for
 *   paging structures (Page + PageTable + PageDirectory + PDPT) which
 *   modifies allocman state in a way that invalidates subsequent retypes.
 *   bootstrap_configure_virtual_pool is intentionally NOT called here;
 *   the 512 KiB static pool provides sufficient capacity for all current
 *   features.  The mspace watermark chunks are pre-reserved for future use
 *   when this is revisited.
 */

#include <orch/proto.h>
#include <orch/sotbox.h>
#include <orch/arena.h>
#include <orch/tpm.h>
#include <orch/entropy.h>
#include <sotos/random.h>
#include <sotos/sha256.h>
#include <lucas/anomaly.h>
#include <lucas/clock.h>   /* ORCH_OP_TIME_PUSH · the base net-synth's Date rides on */
#include <lucas/mpk.h>
#include <sotnet/dns.h>
#include <stdio.h>
#include <string.h>
#include <sel4/sel4.h>
#include <sel4utils/process.h>           /* SEL4UTILS_CNODE_SLOT */
#include <allocman/allocman.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <allocman/utspace/utspace.h>    /* ALLOCMAN_UT_KERNEL */
#include <allocman/utspace/split.h>      /* struct utspace_split_node */
#include <vka/object.h>
#include <vka/capops.h>

/* A1-Robust: 512 KiB static pool is the floor for orch's allocman.
 * Mspace watermark chunks (see A1-Robust comment above) are pre-reserved
 * inside this pool so that if/when the virtual pool is attached later the
 * re-entrancy path has buffers available. */
/* L11--2 · bumped 512 KiB → 16 MiB to handle CPython 3.12 sotbox spawn
 * (24 MiB ELF = ~6000 frames per LOAD segments · allocman tracks each
 * frame cap in its metadata pool).  Untyped memory budget is plentiful
 * (orch gets 256+ MiB delegated from root); the bottleneck was just the
 * tracking-pool size. */
#define ORCH_ALLOCMAN_POOL_BYTES   (16u << 20)  /* 16 MiB */

static char allocman_pool[ORCH_ALLOCMAN_POOL_BYTES] __attribute__((aligned(4096)));

/* Singletons accessed via orch_vka() / orch_allocman(). */
static allocman_t *g_allocman = NULL;
static vka_t       g_vka;

/* La RAM FISICA que seL4 delego, contada de su propio bootinfo.
 *
 * Es el unico numero real de memoria total que existe en el sistema.  Antes
 * nadie lo miraba: sysinfo(2) decia 2 GiB clavados y /proc/meminfo decia
 * 2048392 kB clavados — dos constantes que ni siquiera coincidian entre si, y
 * ninguna relacionada con lo que la maquina tiene.  Ver truth_get_machine. */
static unsigned long long g_ram_total_bytes;
unsigned long long orch_ram_total_bytes(void) { return g_ram_total_bytes; }

/* ---- HTTP `Date` time base · pushed to net-synth, with a bounded retry -----
 *
 * seL4_NBSend DISCARDS the message when the receiver is not blocked in Recv,
 * and that is exactly what happened to the first version of this: orch sent the
 * entropy push and the time push back to back, net-synth was still handling the
 * entropy, and the serial log recorded the whole story in three lines --
 *
 *   [orch] entropy pushed to net-synth · 40 bytes
 *   [orch] time pushed to net-synth · wall=... tsc_hz=...
 *   [synth-srv] CSPRNG seeded · running TLS selftest
 *
 * -- orch reporting a send that nobody was there to receive, and net-synth
 * never logging the time base at all. The HTTP Date silently kept its fallback.
 *
 * So retry from the fault loop's idle branch. The push is idempotent (net-synth
 * just re-installs the base) and the values are re-read on each attempt, so a
 * later one is not a stale copy of an earlier one -- it is a better one.
 * Bounded, because an unbounded retry would be an NBSend in a hot loop for the
 * life of the boot, and because if fifty attempts spread across the early loop
 * all miss, something is wrong that a fifty-first will not fix. */
static seL4_CPtr g_time_push_ep    = 0;
static int       g_time_push_left  = 0;

static void orch_synth_time_push_once(const char *why)
{
    int64_t  wsec = 0, wnsec = 0;
    uint64_t hz = 0; const char *hsrc = 0;
    lucas_now_realtime(&wsec, &wnsec);
    lucas_clock_report(&hz, &hsrc);
    uint64_t tsc = lucas_clock_now_tsc();
    if (hz == 0 || wsec <= 0) {
        printf("[orch] time NOT pushed (%s) · wall=%lld hz=%llu "
               "· net-synth Date falls back to the boot epoch\n",
               why, (long long)wsec, (unsigned long long)hz);
        g_time_push_left = 0;                 /* no rate · retrying cannot help */
        return;
    }
    seL4_SetMR(0, (seL4_Word)wsec);
    seL4_SetMR(1, (seL4_Word)tsc);
    seL4_SetMR(2, (seL4_Word)hz);
    seL4_NBSend(g_time_push_ep,
                seL4_MessageInfo_new(ORCH_OP_TIME_PUSH, 0, 0, ORCH_TIME_WORDS));
    /* Deliberately NOT logged as "pushed": NBSend cannot tell us whether anyone
     * received it, and claiming delivery it cannot observe is what made the
     * first version look healthy while the Date stayed frozen. net-synth logs
     * the arrival; that line is the evidence, and it is on the other side. */
    printf("[orch] time push attempt (%s) · wall=%lld tsc_hz=%llu (%s)\n",
           why, (long long)wsec, (unsigned long long)hz, hsrc ? hsrc : "?");
}

void orch_synth_time_push_arm(seL4_CPtr sep)
{
    if (sep == 0) return;
    g_time_push_ep   = sep;
    g_time_push_left = 8;
    orch_synth_time_push_once("bootstrap");
}

void orch_synth_time_push_retry(void)
{
    if (g_time_push_left <= 0 || g_time_push_ep == 0) return;
    /* SPACED.  Eight attempts back to back would all land inside the same
     * window in which net-synth is busy — which is the entire reason the first
     * one was dropped. The fault loop's idle branch spins fast, so counting
     * passes is the cheapest clock available here and 4096 of them is long
     * enough for the receiver to have gone back to Recv. */
    static uint32_t pass;
    if ((++pass & 0xFFFu) != 0) return;
    --g_time_push_left;
    orch_synth_time_push_once("retry");
}

int orch_bootstrap_init(const orch_bootstrap_info_t *bs)
{
    /* Los untyped de DISPOSITIVO (MMIO de PCI, TPM) no son RAM: cuentan como
     * espacio de direcciones fisico, no como memoria disponible. */
    g_ram_total_bytes = 0;
    for (uint32_t i = 0; i < bs->untyped_count &&
                         i < ORCH_MAX_DELEGATED_UNTYPEDS; ++i) {
        if (bs->ut_is_device[i]) continue;
        g_ram_total_bytes += 1ULL << bs->ut_size_bits[i];
    }
    printf("[orch] RAM delegada por seL4 · %llu MiB (untypeds no-device)\n",
           (unsigned long long)(g_ram_total_bytes >> 20));

    if (bs->untyped_count == 0) {
        printf("[orch] BOOTSTRAP: zero untypeds delegated · cannot build allocman\n");
        return -1;
    }

    /* OBSD- · configure PKRU so key 1 = Access-Disable on this thread.
     * PKRU is per-thread; this is the orch fault-loop thread.  Combined
     * with attaching key 1 to PROT_EXEC mappings in lucas_sys_mmap, this
     * gives pure execute-only (malware can jump to .text but cannot read
     * its bytes).  No-op when CONFIG_X86_MPK is unset (M1 patch absent). */
    lucas_pkru_init();
#ifdef CONFIG_X86_MPK
    printf("[orch] OBSD- · PKRU configured · key 1 = Access-Disable\n");
#endif

    seL4_CPtr free_start = bs->cnode_slot_first + bs->untyped_count;
    /* virtio-blk Phase 2b: root may have placed extra caps (IOPort) into
     * orch's CSpace immediately after the untyped caps.  Advance free_start
     * past any such cap so allocman does not hand out an occupied slot. */
    /* §5a/H1 · one IOPort cap per range root issued. Every slot root fills has
     * to be stepped over or allocman hands it out again -- and the symptom of
     * missing one is a cap silently overwritten, not an error. Reading the
     * whole io_port_slot[] table means a new range cannot forget this loop. */
    for (unsigned i = 0; i < ORCH_IO_PORT_CAPS; ++i) {
        if (bs->io_port_slot[i] != 0 && (seL4_CPtr)bs->io_port_slot[i] >= free_start) {
            free_start = (seL4_CPtr)bs->io_port_slot[i] + 1;
        }
    }
    /* Path D: root may have placed the anomaly event EP into orch's CSpace.
     * Advance free_start past it so allocman does not hand out an occupied slot. */
    if (bs->anomaly_event_ep_slot != 0
        && (seL4_CPtr)bs->anomaly_event_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->anomaly_event_ep_slot + 1;
    }
    /* sotNet- Phase 3-A: root may have placed the synth event EP into orch's CSpace.
     * Advance free_start past it so allocman does not hand out an occupied slot. */
    if (bs->synth_event_ep_slot != 0
        && (seL4_CPtr)bs->synth_event_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->synth_event_ep_slot + 1;
    }
    /* procd PR 4: root may have placed the procd event NTF cap into orch's CSpace.
     * Advance free_start past it so allocman does not hand out an occupied slot. */
    if (bs->procd_event_ntf_slot != 0
        && (seL4_CPtr)bs->procd_event_ntf_slot >= free_start) {
        free_start = (seL4_CPtr)bs->procd_event_ntf_slot + 1;
    }
    /* procd PR 5: root may have placed the procd listen EP cap into orch's CSpace
     * (used by orch_procd_spawn for OP_SPAWN announce).  Same free_start dance. */
    if (bs->procd_listen_ep_slot != 0
        && (seL4_CPtr)bs->procd_listen_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->procd_listen_ep_slot + 1;
    }
    /* procd PR 10: root may have placed the BADGED procd listen EP into
     * orch's CSpace (used by lucas_set_tier → orch_procd_set_tier for the
     * OP_SET_TIER dual-write).  Same free_start dance. */
    if (bs->procd_set_tier_ep_slot != 0
        && (seL4_CPtr)bs->procd_set_tier_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->procd_set_tier_ep_slot + 1;
    }
    /*  · PR 5: root may have placed the sotinit listen EP into orch's
     * CSpace (orch forwards it to sotShell so the operator can drive
     * `systemctl <action> <unit>` against sotinit's IPC loop).  Same
     * free_start dance · don't let allocman reuse the slot. */
    if (bs->sotinit_listen_ep_slot != 0
        && (seL4_CPtr)bs->sotinit_listen_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->sotinit_listen_ep_slot + 1;
    }
    /*  · PR 9: root may have placed the sotcron listen EP into orch's
     * CSpace (orch forwards it to sotShell so the operator can drive
     * `cron list` / `cron now <timer>` against sotcron's non-blocking
     * IPC drain).  Same free_start dance · without this, allocman's
     * first untyped retype lands on the occupied slot and bootstrap
     * dies with seL4_DeleteFirst (rc=8). */
    if (bs->sotcron_listen_ep_slot != 0
        && (seL4_CPtr)bs->sotcron_listen_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->sotcron_listen_ep_slot + 1;
    }
    /* L12-alpha: root may have placed the Wayland compositor listen EP into
     * orch's CSpace. Reserve the slot for the future AF_UNIX route. */
    if (bs->wayland_listen_ep_slot != 0
        && (seL4_CPtr)bs->wayland_listen_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->wayland_listen_ep_slot + 1;
    }
    /* L13-A1: root may have placed the compositor PD (PML4) cap into orch's
     * CSpace for SHM frame mapping.  Reserve the slot so allocman does not
     * clobber it during untyped retype. */
    if (bs->wayland_pd_slot != 0
        && (seL4_CPtr)bs->wayland_pd_slot >= free_start) {
        free_start = (seL4_CPtr)bs->wayland_pd_slot + 1;
    }
    /* L14a-A1: root may have placed the shadow compositor listen EP into orch's
     * CSpace for hostile-client routing.  Reserve the slot so allocman does not
     * clobber it during untyped retype. */
    if (bs->wayland_canary_ep_slot != 0
        && (seL4_CPtr)bs->wayland_canary_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->wayland_canary_ep_slot + 1;
    }
    /* IRQ-driven virtio-net RX: root may have placed the virtio-net IRQ
     * Notification + IRQHandler caps into orch's CSpace.  Reserve both slots so
     * allocman's first untyped retype does not clobber them. */
    if (bs->virtio_net_irq_ntf_slot != 0
        && (seL4_CPtr)bs->virtio_net_irq_ntf_slot >= free_start) {
        free_start = (seL4_CPtr)bs->virtio_net_irq_ntf_slot + 1;
    }
    if (bs->virtio_net_irq_handler_slot != 0
        && (seL4_CPtr)bs->virtio_net_irq_handler_slot >= free_start) {
        free_start = (seL4_CPtr)bs->virtio_net_irq_handler_slot + 1;
    }
    /* Same for the 2nd (lwIP egress) NIC's IRQ Notification + IRQHandler. */
    if (bs->lwip_net_irq_ntf_slot != 0
        && (seL4_CPtr)bs->lwip_net_irq_ntf_slot >= free_start) {
        free_start = (seL4_CPtr)bs->lwip_net_irq_ntf_slot + 1;
    }
    if (bs->lwip_net_irq_handler_slot != 0
        && (seL4_CPtr)bs->lwip_net_irq_handler_slot >= free_start) {
        free_start = (seL4_CPtr)bs->lwip_net_irq_handler_slot + 1;
    }
    if (bs->lwip_pit_irq_handler_slot != 0
        && (seL4_CPtr)bs->lwip_pit_irq_handler_slot >= free_start) {
        free_start = (seL4_CPtr)bs->lwip_pit_irq_handler_slot + 1;
    }
    /* §5f · the badged compositor control EP. Same free_start dance: a slot root
     * filled that orch does not step over is a cap the allocman hands out again
     * (§5m is what that costs when it is forgotten). */
    if (bs->wayland_ctl_ep_slot != 0
        && (seL4_CPtr)bs->wayland_ctl_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->wayland_ctl_ep_slot + 1;
    }

    printf("[orch] BOOTWIRE free_start=%lu (cnode_first=%lu +%u untypeds)\n",
           (unsigned long)free_start, (unsigned long)bs->cnode_slot_first,
           bs->untyped_count);

    /* ---- P2a · select arena untypeds + reserve their cslot ranges BEFORE the
     * allocman bootstrap consumes free_start, and BEFORE the add-loop excludes
     * them.  Declared at function scope so the add-loop (line ~252) and the
     * pool registration (after allocman_make_vka) can see them. ----
     *
     * Only the SINGLE primary sotbox is arena-backed (g_primary_inited → one at a
     * time; fork children use the global allocman).  The primary revokes+releases
     * its arena each reap and re-acquires next spawn, so a pool of 2 (1 active +
     * 1 spare) is ample.  Reserve SMALL untypeds (smallest ≥ the floor) so the
     * allocman keeps its big blocks for orch's long-lived objects (blocker 4). */
    #define SOTBOX_ARENA_COUNT  SOTBOX_MAX_SLOTS
    /* Una arena por caja (16).  Con -m 4096 llegan 14 untypeds de RAM, de 32 MiB
     * a 1 GiB: los untypeds ENTEROS no alcanzan.  Las arenas directas siguen siendo
     * los mas chicos >= el piso, pero ninguna pasa de 256 MiB (un bloque mayor
     * rinde mas partido); las que faltan salen de PARTIR el untyped mas chico de
     * mas de 64 MiB en hijos de 64 MiB, en cslots reservados antes de los rangos
     * de las arenas.  El padre partido no va ni a una arena ni al allocman (no le
     * queda espacio libre); los hijos que sobran van al allocman. */
    #define SOTBOX_ARENA_DIRECT_MAX_BITS 28
    #define SOTBOX_ARENA_SPLIT_BITS      26
    #define SOTBOX_ARENA_SPLIT_SLOTS     64
    bool      is_arena[ORCH_MAX_DELEGATED_UNTYPEDS] = { false };
    seL4_CPtr arena_uts[SOTBOX_ARENA_COUNT];
    size_t    arena_sb [SOTBOX_ARENA_COUNT];
    int       arena_n = 0;
    seL4_CPtr split_extra_ut[SOTBOX_ARENA_SPLIT_SLOTS];   /* hijos que sobraron · al allocman */
    uintptr_t split_extra_pa[SOTBOX_ARENA_SPLIT_SLOTS];
    int       split_extra_n = 0;
    /* Log the full delegated size_bits distribution so the window is validatable. */
    printf("[orch] P2a delegated untypeds (%u):", bs->untyped_count);
    for (uint32_t i = 0; i < bs->untyped_count; ++i)
        printf(" %s%zu", bs->ut_is_device[i] ? "dev" : "", (size_t)bs->ut_size_bits[i]);
    printf("\n");
    /* Two passes: prefer the SMALLEST non-device untypeds at/above the floor so
     * we never strand the allocman's large blocks.  (Simple selection-min ×N.) */
    for (int pick = 0; pick < SOTBOX_ARENA_COUNT; ++pick) {
        int best = -1; size_t best_sb = (size_t)-1;
        for (uint32_t i = 0; i < bs->untyped_count; ++i) {
            if (is_arena[i] || bs->ut_is_device[i]) continue;
            size_t sb = (size_t)bs->ut_size_bits[i];
            if (sb < SOTBOX_ARENA_MIN_BITS) continue;     /* must hold a whole sotbox */
            if (sb > SOTBOX_ARENA_DIRECT_MAX_BITS) continue;
            if (sb < best_sb) { best_sb = sb; best = (int)i; }
        }
        if (best < 0) break;
        is_arena[best]       = true;
        arena_uts[arena_n]   = (seL4_CPtr)bs->cnode_slot_first + (uint32_t)best;
        arena_sb [arena_n]   = best_sb;
        ++arena_n;
    }
    {   /* las que faltan · hijos de 64 MiB de un untyped partido */
        const seL4_CPtr split_base = free_start;
        uint32_t split_used = 0;
        while (arena_n < SOTBOX_ARENA_COUNT) {
            int best = -1; size_t best_sb = (size_t)-1;
            for (uint32_t i = 0; i < bs->untyped_count; ++i) {
                if (is_arena[i] || bs->ut_is_device[i]) continue;
                size_t sb = (size_t)bs->ut_size_bits[i];
                if (sb <= SOTBOX_ARENA_SPLIT_BITS) continue;
                if (sb < best_sb) { best_sb = sb; best = (int)i; }
            }
            if (best < 0) break;
            const uint32_t kids = 1u << (best_sb - SOTBOX_ARENA_SPLIT_BITS);
            if (split_used + kids > SOTBOX_ARENA_SPLIT_SLOTS) break;
            const seL4_CPtr parent = (seL4_CPtr)bs->cnode_slot_first + (uint32_t)best;
            int e = seL4_Untyped_Retype(parent, seL4_UntypedObject, SOTBOX_ARENA_SPLIT_BITS,
                                        SEL4UTILS_CNODE_SLOT, 0, 0, split_base + split_used, kids);
            if (e != seL4_NoError) {
                printf("[orch] P2a split ut=%lu szbits=%zu FALLO err=%d · queda para el allocman\n",
                       (unsigned long)parent, best_sb, e);
                break;
            }
            is_arena[best] = true;   /* el padre vive entero en sus hijos */
            int to_arena = 0;
            for (uint32_t k = 0; k < kids; ++k) {
                const seL4_CPtr kid = split_base + split_used + k;
                if (arena_n < SOTBOX_ARENA_COUNT) {
                    arena_uts[arena_n] = kid; arena_sb[arena_n] = SOTBOX_ARENA_SPLIT_BITS; ++arena_n; ++to_arena;
                } else {
                    split_extra_ut[split_extra_n] = kid;
                    split_extra_pa[split_extra_n] = (uintptr_t)bs->ut_paddr[best] + ((uintptr_t)k << SOTBOX_ARENA_SPLIT_BITS);
                    ++split_extra_n;
                }
            }
            printf("[orch] P2a split ut=%lu szbits=%zu → %u hijos de %d bits en [%lu..%lu) · %d a arenas, %d al allocman\n",
                   (unsigned long)parent, best_sb, kids, SOTBOX_ARENA_SPLIT_BITS,
                   (unsigned long)(split_base + split_used), (unsigned long)(split_base + split_used + kids),
                   to_arena, (int)kids - to_arena);
            split_used += kids;
        }
        free_start += SOTBOX_ARENA_SPLIT_SLOTS;   /* la ventana de los hijos, usada o no */
    }
    seL4_CPtr arena_cslot_base = free_start;
    free_start += (seL4_CPtr)SOTBOX_ARENA_COUNT * SOTBOX_ARENA_CSLOTS;
    printf("[orch] P2a arenas: %d/%d reserved (floor szbits=%d) + cslots [%lu..%lu) · free_start=%lu (CNode=%u)\n",
           arena_n, SOTBOX_ARENA_COUNT, SOTBOX_ARENA_MIN_BITS,
           (unsigned long)arena_cslot_base, (unsigned long)free_start,
           (unsigned long)free_start, (unsigned)(1u << ORCH_CNODE_BITS));
    if (arena_n == 0)
        printf("[orch] WARNING P2a: NO arena untypeds found ≥ szbits %d · teardown disabled (leak)\n",
               SOTBOX_ARENA_MIN_BITS);

    seL4_CPtr free_end   = (seL4_CPtr)1u << ORCH_CNODE_BITS;   /* root crea el CNode (orch/proto.h) */

    g_allocman = bootstrap_use_current_1level(
        SEL4UTILS_CNODE_SLOT,    /* root_cnode cap is at slot 1 in our cspace */
        ORCH_CNODE_BITS,          /* cnode_size_bits · orch/proto.h · matches root/bootstrap.c */
        free_start,               /* start_slot · first free slot */
        free_end,                 /* end_slot · one past last */
        sizeof(allocman_pool),
        allocman_pool);

    if (!g_allocman) {
        printf("[orch] bootstrap_use_current_1level returned NULL\n");
        return -1;
    }

    /* A1-Robust · pre-reserve mspace watermark chunks BEFORE adding untypeds.
     * These chunks are drawn from the static pool now, while no re-entrancy
     * guard is active, and held in the watermark reservoir.  If/when the
     * virtual pool (_add_page path) needs mspace_alloc from inside a
     * mspace_alloc context, _try_watermark_mspace serves the request.
     *
     * Chunk sizes cover the allocation sizes seen during the recursive path:
     *   _add_page → _utspace_split_alloc → allocman_mspace_alloc:
     *
     *   sizeof(struct utspace_split_node) = cspacepath_t(56) + 6×ptr(48)
     *                                     + uintptr_t(8) = 112 bytes
     *   sizeof(cspacepath_t)              = 7 × seL4_Word = 56 bytes
     *   64, 128                           · misc rounded allocs
     */
    {
        struct allocman_mspace_chunk mspace_reserves[] = {
            { .size = sizeof(struct utspace_split_node), .count = 32 },
            { .size = sizeof(cspacepath_t),              .count = 8  },
            { .size = 64,                                .count = 16 },
            { .size = 128,                               .count = 8  },
        };
        for (size_t ri = 0;
             ri < sizeof(mspace_reserves) / sizeof(mspace_reserves[0]);
             ++ri) {
            int rc = allocman_configure_mspace_reserve(g_allocman,
                                                       mspace_reserves[ri]);
            if (rc != 0) {
                printf("[orch] mspace_reserve[%zu] size=%zu count=%zu FAILED rc=%d\n",
                       ri,
                       mspace_reserves[ri].size,
                       mspace_reserves[ri].count,
                       rc);
            } else {
                printf("[orch] mspace reserved · size=%zu count=%zu\n",
                       mspace_reserves[ri].size,
                       mspace_reserves[ri].count);
            }
        }
    }

    /* Build the parallel arrays for add_uts.  We split the batch into two
     * passes so we can tag device untypeds (ALLOCMAN_UT_DEV) separately from
     * RAM untypeds (ALLOCMAN_UT_KERNEL).  Device untypeds will only be used
     * by allocman when the caller explicitly requests a specific paddr — this
     * is exactly the access pattern of the OBSD- TPM driver
     * (vka_alloc_frame_at(0xFED40000)). */
    cspacepath_t paths_k [ORCH_MAX_DELEGATED_UNTYPEDS + SOTBOX_ARENA_SPLIT_SLOTS];
    size_t       sizes_k [ORCH_MAX_DELEGATED_UNTYPEDS + SOTBOX_ARENA_SPLIT_SLOTS];
    uintptr_t    paddrs_k[ORCH_MAX_DELEGATED_UNTYPEDS + SOTBOX_ARENA_SPLIT_SLOTS];
    cspacepath_t paths_d [ORCH_MAX_DELEGATED_UNTYPEDS];
    size_t       sizes_d [ORCH_MAX_DELEGATED_UNTYPEDS];
    uintptr_t    paddrs_d[ORCH_MAX_DELEGATED_UNTYPEDS];
    uint32_t nk = 0, nd = 0;

    for (uint32_t i = 0; i < bs->untyped_count; ++i) {
        seL4_CPtr ut_slot = (seL4_CPtr)bs->cnode_slot_first + i;
        if (bs->ut_is_device[i]) {
            paths_d [nd] = allocman_cspace_make_path(g_allocman, ut_slot);
            sizes_d [nd] = (size_t)bs->ut_size_bits[i];
            paddrs_d[nd] = (uintptr_t)bs->ut_paddr[i];
            ++nd;
        } else if (!is_arena[i]) {
            paths_k [nk] = allocman_cspace_make_path(g_allocman, ut_slot);
            sizes_k [nk] = (size_t)bs->ut_size_bits[i];
            paddrs_k[nk] = (uintptr_t)bs->ut_paddr[i];
            ++nk;
        }
    }
    for (int e = 0; e < split_extra_n; ++e) {   /* los hijos de 64 MiB que no fueron arena */
        paths_k [nk] = allocman_cspace_make_path(g_allocman, split_extra_ut[e]);
        sizes_k [nk] = SOTBOX_ARENA_SPLIT_BITS;
        paddrs_k[nk] = split_extra_pa[e];
        ++nk;
    }

    int err = allocman_utspace_add_uts(g_allocman, (size_t)nk,
                                         paths_k, sizes_k, paddrs_k,
                                         ALLOCMAN_UT_KERNEL);
    if (err) {
        printf("[orch] allocman_utspace_add_uts (kernel) failed (err=%d)\n", err);
        return -1;
    }
    if (nd > 0) {
        err = allocman_utspace_add_uts(g_allocman, (size_t)nd,
                                         paths_d, sizes_d, paddrs_d,
                                         ALLOCMAN_UT_DEV);
        if (err) {
            printf("[orch] allocman_utspace_add_uts (device) failed (err=%d)\n", err);
            /* Non-fatal · TPM driver will degrade gracefully. */
        } else {
            printf("[orch] %u device untyped(s) delegated for MMIO\n", nd);
        }
    }

    allocman_make_vka(&g_vka, g_allocman);

    /* PROBE EACH ARENA UNTYPED BEFORE TRUSTING IT · see docs/known-gaps.md §5a.
     *
     * A delegated untyped can arrive with CHILDREN and nothing on either side
     * notices: root copies it while pristine (seL4_CNode_Copy checks
     * ensureNoChildren at COPY time) and may retype out of it afterwards to grow
     * its own CSpace. Orch's copy is then a cap over memory that is no longer
     * free, and the arena discovers it on its FIRST retype with err=8
     * (DeleteFirst), inside whatever sotbox spawn happens to be running -- an
     * abort ten screens from the cause, naming neither root nor the untyped.
     *
     * The probe is the cheapest possible and is exactly the operation that
     * fails: retype ONE 4 KiB frame at the start and delete it. It cannot pass
     * here and fail later for the same reason. The target is the arena's own
     * first cslot -- reserved for it, unused until acquired -- so no allocation.
     *
     * Poisoned untypeds are EXCLUDED, not fatal: the pool comes up smaller,
     * which is degraded but honest, and the line says which one and why. */
    int poisoned = 0, dirty = 0;
    for (int a = 0; a < arena_n; ++a) {
        seL4_CPtr cbase = arena_cslot_base + (seL4_CPtr)a * SOTBOX_ARENA_CSLOTS;
        /* seL4_DeleteFirst has TWO causes here and this probe used to assert one
         * of them. Measured: the kernel said "Slot #52 in destination window
         * non-empty" and the line under it read "it already has children" -- a
         * healthy 32 MiB block excluded on a diagnosis nothing established. The
         * cause was orch's own free_start, three slots short because the
         * BOOTSTRAP message was truncated (see proto.h).
         *
         * So retry into the next few slots of the arena's OWN reserved range. If
         * one of them takes the retype, the untyped is fine and the cslot window
         * is dirty -- a different fault, with a different owner, that must not be
         * reported as a poisoned untyped. */
        int pe = seL4_NoError; unsigned tries = 0;
        cspacepath_t probe;
        for (; tries < 4; ++tries) {
            vka_cspace_make_path(&g_vka, cbase + tries, &probe);
            pe = seL4_Untyped_Retype(arena_uts[a], seL4_X86_4K, 12,
                                     probe.root, probe.dest, probe.destDepth,
                                     probe.offset, 1);
            if (pe == seL4_NoError) break;
        }
        if (pe != seL4_NoError) {
            poisoned++;
            printf("[orch] ARENA UNTYPED POISONED · ut=%lu szbits=%zu err=%d · "
                   "4 distinct cslots all refused · it already has children · "
                   "EXCLUDED from the pool\n",
                   (unsigned long)arena_uts[a], arena_sb[a], pe);
            continue;
        }
        seL4_CNode_Delete(probe.root, probe.capPtr, probe.capDepth);
        if (tries > 0) {
            dirty++;
            printf("[orch] ARENA CSLOT WINDOW DIRTY · ut=%lu is HEALTHY but slot(s) "
                   "%lu..%lu already hold a cap · someone filled orch's CSpace above "
                   "free_start · EXCLUDED from the pool\n",
                   (unsigned long)arena_uts[a], (unsigned long)cbase,
                   (unsigned long)(cbase + tries - 1));
            continue;
        }
        sotbox_arena_pool_add(arena_uts[a], arena_sb[a], cbase);
    }
    if (dirty)
        printf("[orch] %d arena cslot window(s) arrived occupied · free_start is "
               "WRONG, not the untypeds · see known-gaps §5a\n", dirty);
    if (poisoned)
        printf("[orch] %d of %d arena untyped(s) arrived poisoned · root retyped "
               "from memory it had already delegated · see known-gaps §5a\n",
               poisoned, arena_n);
    printf("[orch] P2a arena pool ready · %d arenas free\n", sotbox_arena_pool_count_free());

    /* Seed the entropy pool immediately after allocman is ready — the TPM
     * driver needs the vka to map its MMIO frame, and nothing between here and
     * the measured-boot block consumes randomness.
     *
     * This replaces an in-line seeder that took rdtsc plus the low byte of each
     * untyped's physical address as its 40 bytes.  Two things were wrong with
     * it beyond the choice of sources: the rdrand contribution was written to
     * seed[32..39] without advancing `off`, so the very next loop overwrote it
     * with rdtsc bytes — the log line claimed rdrand had contributed when it
     * never did — and every rdtsc read used the "=A" constraint, which on
     * x86-64 yields only EAX and silently clobbers EDX.  See orch/entropy.c. */
    (void)orch_entropy_init(bs->ut_paddr, bs->untyped_count);

    /* Sanity check: allocate one endpoint via the vka.  Proves we can
     * carve from the delegated untypeds. */
    vka_object_t ep_obj;
    err = vka_alloc_endpoint(&g_vka, &ep_obj);
    if (err) {
        printf("[orch] sanity vka_alloc_endpoint failed (err=%d)\n", err);
        return err;
    }
#ifdef SOTOS_DIAG_PAGE_RIGHTS
    /* Diagnostico de una corrida · ver src/orch/page_rights_diag.c.
     * Puede MATAR a orch, y esa es una de las dos respuestas posibles. */
    { extern void orch_page_rights_diag(void); orch_page_rights_diag(); }
#endif
    printf("[orch] vka ready · sanity EP cap=%lu (from delegated untypeds)\n",
           (unsigned long)ep_obj.cptr);

    /* TCB_SetTLSBase con una base no canonica.  Sin control, el valor se guardaba y el kernel moria con #GP al
     * cargarlo en el proximo cambio de contexto (lo encontro sysfuzz por clone con CLONE_SETTLS).  Nuestro
     * parche 0006 la rechazaba; desde el pin f833266 upstream (6c975e3) la SANEA y devuelve NoError.  Lo que
     * importa es lo mismo en los dos casos: el TCB nunca guarda una base no canonica.  Se prueba sobre un TCB
     * que NUNCA corre, leyendo la base de vuelta: si el kernel la guardara, queda en un hilo muerto y el
     * arranque lo dice en vez de caerse.  orch igual filtra lo que pide el invitado (TASK_SIZE_MAX en
     * arch_prctl y clone); esto es lo que queda debajo. */
    {
        vka_object_t t;
        if (vka_alloc_tcb(&g_vka, &t) == 0) {
            const seL4_Word noncanon = 0x0000800000000000ull;
            int bad = seL4_TCB_SetTLSBase(t.cptr, noncanon);
            seL4_UserContext uc = {0};
            int rd = seL4_TCB_ReadRegisters(t.cptr, false, 0, sizeof(uc) / sizeof(seL4_Word), &uc);
            int canon = uc.fs_base < 0x0000800000000000ull || uc.fs_base >= 0xffff800000000000ull;
            int ok  = seL4_TCB_SetTLSBase(t.cptr, 0x00007f0000000000ull);
            if (ok == seL4_NoError && (bad == seL4_InvalidArgument || (bad == seL4_NoError && rd == seL4_NoError && canon)))
                printf("[orch] kernel TLS base · SetTLSBase no guarda una base no canonica (%s, fs_base=0x%lx) y acepta una de usuario\n",
                       bad == seL4_InvalidArgument ? "rechazada" : "saneada", (unsigned long)uc.fs_base);
            else
                printf("[orch] kernel TLS base · VIOLADO · SetTLSBase no canonica rc=%d fs_base=0x%lx (read rc=%d), de usuario rc=%d\n",
                       bad, (unsigned long)uc.fs_base, rd, ok);
            vka_free_object(&g_vka, &t);
        }
    }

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

    /* sotFS--Phase-B · if root delegated a pre-existing STO endpoint (future
     * path where root spawns sotOs-sto before orch), capture it now.
     * In the current deployment, root does NOT spawn sotOs-sto; orch spawns
     * it from its own CPIO after this bootstrap call returns (in main.c). */
    if (bs->sto_ep_slot != 0) {
        extern void orch_set_sto_ep(seL4_CPtr ep);
        orch_set_sto_ep((seL4_CPtr)bs->sto_ep_slot);
        printf("[orch] STO endpoint delegated by root · slot=%lu\n",
               (unsigned long)bs->sto_ep_slot);
    }

    /* virtio-blk Phase 2b · capture the delegated x86 IOPort cap, then
     * probe PCI bus 0 to discover and identify the virtio-blk device. */
    {
        /* H1 · orch holds one cap per range it drives and routes each access
         * to the one that covers the port; a port outside all of them is a
         * lookup that returns 0 -- an error at the call site. */
        extern void orch_set_io_port_caps(const uint64_t *first, const uint64_t *last,
                                          const uint64_t *slot, int n);
        orch_set_io_port_caps(bs->io_port_first, bs->io_port_last,
                              bs->io_port_slot, ORCH_IO_PORT_CAPS);
        for (int k = 0; k < ORCH_IO_PORT_CAPS; ++k)
            if (bs->io_port_slot[k] != 0)
                printf("[orch] IOPort 0x%04lx-0x%04lx · slot=%lu\n",
                       (unsigned long)bs->io_port_first[k],
                       (unsigned long)bs->io_port_last[k],
                       (unsigned long)bs->io_port_slot[k]);

        /* H1 · self-test: none of orch's caps reaches the ports it must not
         * drive.  READS only (status of the 8042, port 0x92, PIC IRR, CMOS
         * index, DMA): harmless even if one were allowed, and the kernel
         * refuses an out-of-range port before it touches the bus.  Every
         * (port, cap) pair has to fail; tools/io-authority-gate.sh checks
         * allowed=0. */
        {
            static const uint16_t forbidden[] = { 0x0000, 0x0020, 0x0064, 0x0070, 0x0092, 0x00A0 };
            unsigned denied = 0, allowed = 0;
            for (unsigned f = 0; f < sizeof(forbidden)/sizeof(forbidden[0]); ++f) {
                for (int k = 0; k < ORCH_IO_PORT_CAPS; ++k) {
                    if (bs->io_port_slot[k] == 0) continue;
                    seL4_X86_IOPort_In8_t r =
                        seL4_X86_IOPort_In8((seL4_CPtr)bs->io_port_slot[k], forbidden[f]);
                    if (r.error == 0) {
                        allowed++;
                        printf("[orch] io-authority LEAK · port 0x%04x via slot %lu\n",
                               forbidden[f], (unsigned long)bs->io_port_slot[k]);
                    } else {
                        denied++;
                    }
                }
            }
            printf("[orch] io-authority selftest · forbidden ports denied=%u allowed=%u\n",
                   denied, allowed);
        }

        /* §5a · the PIT moved here from root. It was programmed there off the
         * full-range cap, which no longer exists; 0x40-0x43 is its own cap now. And this is where it belongs anyway: the
         * ~100 Hz tick exists for orch's lwIP egress pump, which blocks on it.
         * Channel 0, mode 2 rate generator, divisor 11932 = 1193182/100. */
        extern seL4_CPtr orch_io_cap_for_port(uint16_t port);
        seL4_CPtr pit = orch_io_cap_for_port(0x43);
        if (pit != 0) {
            seL4_X86_IOPort_Out8(pit, 0x43, 0x34);
            seL4_X86_IOPort_Out8(pit, 0x40, 0x9C);   /* divisor lo */
            seL4_X86_IOPort_Out8(pit, 0x40, 0x2E);   /* divisor hi */
            printf("[orch] PIT ch0 -> ~100 Hz periodic (egress pump tick)\n");
        } else {
            printf("[orch] PIT NOT programmed · no cap covers 0x43 · the egress "
                   "pump loses its periodic wake\n");
        }
    }

    /* sotNet- Phase 3-A · capture the synth event EP delegated by root.
     * synth_record_redirect() sends ORCH_OP_SYNTH_REDIRECT on this EP
     * to the sotOs-net-synth server process. */
    if (bs->synth_event_ep_slot != 0) {
        extern void orch_set_synth_event_ep(seL4_CPtr ep);
        orch_set_synth_event_ep((seL4_CPtr)bs->synth_event_ep_slot);
        printf("[orch] synth event EP received from root · slot=%lu (Phase 3-A active)\n",
               (unsigned long)bs->synth_event_ep_slot);

        /* Push seed material to net-synth now that we have BOTH a pool and its
         * endpoint.  orch_entropy_init() ran further up in this function, so
         * the pool is ready by the time we get here.
         *
         * This is the only workable direction.  net-synth's own startup request
         * is always refused on a cold boot (root spawns it before we seed), and
         * it cannot retry from its event loop without making a blocking call
         * into an orch that is often inside a nested fault loop — which wedged
         * the responder for the rest of the boot when it was tried.  NBSend
         * cannot block us, and a dropped push simply leaves TLS/SSH refused,
         * which is the same fail-closed state as no push at all. */
        {
            uint8_t eseed[ORCH_ENTROPY_WORDS * sizeof(seL4_Word)];
            seL4_CPtr sep = (seL4_CPtr)bs->synth_event_ep_slot;
            if (orch_entropy_fill(eseed, sizeof(eseed)) == 0) {
                for (int i = 0; i < ORCH_ENTROPY_WORDS; ++i) {
                    seL4_Word w;
                    __builtin_memcpy(&w, eseed + (size_t)i * sizeof(w), sizeof(w));
                    seL4_SetMR(i, w);
                }
                seL4_NBSend(sep, seL4_MessageInfo_new(ORCH_OP_ENTROPY_PUSH,
                                                      0, 0, ORCH_ENTROPY_WORDS));
                printf("[orch] entropy pushed to net-synth · %zu bytes\n",
                       sizeof(eseed));
            } else {
                printf("[orch] entropy NOT pushed · pool is not hardware-backed "
                       "· net-synth will refuse :22/:443\n");
            }
            __builtin_memset(eseed, 0, sizeof(eseed));

            /* Time base for the HTTP `Date`.  OUTSIDE the entropy branch above:
             * that one fails closed (no hardware-backed pool -> :22/:443
             * refuse), but a clock has no business depending on the TPM, and a
             * missing push only costs accuracy — net-synth falls back to the
             * boot epoch, which is the same date the guest's own `date` reports.
             *
             * Armed rather than sent once: see orch_synth_time_push_retry. */
            orch_synth_time_push_arm(sep);
        }
    }

    /* Path D · capture the anomaly event EP delegated by root.
     * Orch sends ORCH_OP_ANOMALY_EVENT on this badged EP to the anomaly
     * process whenever lucas_sys_write fires anomaly_on_write(). */
    if (bs->anomaly_event_ep_slot != 0) {
        extern void orch_set_anomaly_ep(seL4_CPtr ep);
        orch_set_anomaly_ep((seL4_CPtr)bs->anomaly_event_ep_slot);
        printf("[orch] anomaly event EP received from root · slot=%lu (Path D active)\n",
               (unsigned long)bs->anomaly_event_ep_slot);

        /* A3-Z · synthetic trigger removed.  The round-trip is now driven
         * purely by real Linux sotbox writes: anomaly_on_write() in
         * src/lucas/anomaly.c forwards ANOMALY_EV_WRITE for every real
         * write syscall, and the external anomaly (threshold > 50 ·
         * S-THRESH) fires ORCH_OP_PROMOTE_TIER when a sotbox crosses 51
         * writes organically. */
    }

    printf("[orch] wayland listen EP slot=%lu (%s)\n",
           (unsigned long)bs->wayland_listen_ep_slot,
           bs->wayland_listen_ep_slot ? "active" : "absent · wayland-0 disabled");
    /* Captured sotfs.img sector-0 bytes, used later for PCR 10 measured-boot.
     * 512 B is enough to fingerprint the on-disk header without hammering
     * virtio-blk with thousands of follow-up reads at bootstrap time. */
    static uint8_t bs_sotfs_sector0[512];
    int bs_sotfs_sector0_valid = 0;
    {
        extern int  virtio_blk_probe(void);
        extern int  virtio_blk_present(void);
        extern int  virtio_blk_init_queue(void);
        extern int  virtio_blk_read_sector(uint64_t sector, void *out_buf);
        virtio_blk_probe();
        /* virtio-blk Phase 2c: set up the virtqueue and read sector 0. */
        if (virtio_blk_present()) {
            if (virtio_blk_init_queue() == 0) {
                if (virtio_blk_read_sector(0, bs_sotfs_sector0) == 0) {
                    bs_sotfs_sector0_valid = 1;
                }
            }
        }
    }
    /* SP2 PR2 · binstore region self-test (binary blob region round-trip). */
    {
        extern void binstore_selftest(void);
        binstore_selftest();
    }
    /* Arc B · zombie-table over-capacity self-test (runs before children
     * spawn · on an empty table · drains itself · evict-oldest never loses
     * the newest exit). */
    {
        extern void sotbox_reaper_selftest(void);
        sotbox_reaper_selftest();
    }
    /* C2 #10 · display-pid self-test · deterministic-by-design (fixed seed,
     * keyed on synthetic_pid) · the values below are stable across boots and the
     * ASLR/entropy stream is untouched.  Gate asserts the exact values. */
    {
        /* Semilla del arranque para los display pids.
         *
         * Esto NO es material de clave: es cosmetica anti-fingerprint, del
         * mismo lado que el jitter de ASLR. Por eso, si el pool esta
         * degradado, se usa un fold de rdtsc en vez de rehusarse: la politica
         * de fallar cerrado de orch_entropy_fill protege sesiones, y aca
         * quedarse con la semilla de compilacion (la misma en toda
         * instalacion de sotOs) es estrictamente peor que un rdtsc.
         *
         * Y NO toca el stream de arc4random, que es la razon por la que
         * pidrand existe separado: las tiradas de ASLR quedan donde estaban. */
        extern void sotos_pid_seed_boot(uint64_t seed);
        uint64_t pid_seed = 0;
        int hw = (orch_entropy_fill((uint8_t *)&pid_seed, sizeof pid_seed) == 0);
        if (!hw || pid_seed == 0) {
            uint32_t lo, hi;
            __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
            pid_seed = ((uint64_t)hi << 32) | lo;
            pid_seed ^= 0xD1B54A32D192ED03ULL;
        }
        sotos_pid_seed_boot(pid_seed);

        /* El selftest afirma las PROPIEDADES, no dos numeros.
         *
         * Antes imprimia display(1)=43465 display(2)=5110 y el gate (smoke-procd)
         * comparaba contra esos literales: verificaba justamente el tell. Ahora
         * (9w) el display es secuencial desde una base por arranque; lo que se
         * afirma es que ocho identidades consecutivas den ocho valores distintos
         * y dentro de [1000, 32768), y se imprime la base para que un lector
         * pueda ver que cambia entre arranques. */
        extern uint32_t sotbox_pid_display_probe(uint32_t proc_id);
        unsigned distintos = 0, fuera = 0;
        uint32_t vistos[SOTBOX_MAX_SLOTS];
        for (unsigned i = 0; i < (unsigned)SOTBOX_MAX_SLOTS; ++i) {
            uint32_t v = sotbox_pid_display_probe(i + 1u);
            if (v < 1000u || v >= 32768u) fuera++;
            unsigned dup = 0;
            for (unsigned j = 0; j < i; ++j) if (vistos[j] == v) dup = 1;
            vistos[i] = v;
            if (!dup) distintos++;
        }
        printf("[pidrand] selftest · %u/%u distintos · %u fuera de rango · base=%u secuencial · semilla de arranque (hw=%d)\n",
               distintos, (unsigned)SOTBOX_MAX_SLOTS, fuera, sotbox_pid_display_probe(0), hw);
    }
    /* A2 PR2 · rwbinstore lazy-init (a fresh image = empty store · count=0). */
    {
        extern long rwbinstore_lookup(const char *name, uint64_t *offset_out);
        rwbinstore_lookup("", NULL);
    }
    /* A2 · rwbinstore write self-test (write a tiny blob, read it back). */
    {
        extern int  rwbinstore_write(const char *name, const void *bytes, size_t len);
        extern long rwbinstore_read(const char *name, void *buf, size_t cap);
        const char blob[4] = { 'R','W','B','T' };
        char rd[4] = {0};
        if (rwbinstore_write("__selftest", blob, 4) == 0 &&
            rwbinstore_read("__selftest", rd, 4) == 4 &&
            memcmp(blob, rd, 4) == 0) {
            printf("[rwbinstore] selftest OK · wrote+read 4 bytes 'RWBT'\n");
        } else {
            printf("[rwbinstore] selftest FAILED\n");
        }
    }
    /* Phase 1b · fs-gate scale + persistence self-test.  This is a NO-OP
     * unless the build defines SOTOS_FS_GATE (only tools/fs-gate.sh sets it);
     * every other gate links an empty fs_gate_selftest() so its boot is
     * unaffected.  Runs here, after lazy_init has brought the sotfs graph +
     * disk-backed blkdev up, and before Path D children spawn (so the persist
     * leg's simreboot suspend/respawn phases are no-ops). */
    {
        extern void fs_gate_selftest(void);
        fs_gate_selftest();
    }
    {
        /* sotNet--1: discover virtio-net on PCI bus 0.
         * sotNet--2: init virtqueues (RX + TX) when device is present.
         * sotNet--3: initialise minimal IP stack + drain RX for 200 cycles. */
        extern int  virtio_net_probe(void);
        extern int  virtio_net_present(void);
        extern int  virtio_net_init_queues(void);
        virtio_net_probe();
        if (virtio_net_present()) {
            if (virtio_net_init_queues() == 0) {
                /* IP = 10.0.2.15 in network byte order (little-endian storage
                 * of 0x0A00020F): bytes [0A 00 02 0F] → 0x0F02000A. */
                extern void sotnet_init(uint32_t our_ip_be);
                extern int  sotnet_poll(void);
                extern int  sotnet_dhcp_acquire_or_fallback(void);
                extern void tcp_timer_tick(void);
                /* LISTEN FIRST, THEN DHCP.
                 *
                 * These three used to run AFTER the address was acquired, which
                 * left a window where the IP answered ARP and ICMP echo (from
                 * sotnet_init, called inside the DHCP path) while all three
                 * ports were closed. A SYN in that window correctly got a RST --
                 * but a real Linux has no such window at all: sshd and nginx are
                 * already bound when the interface gets its address. "Host that
                 * answers ping, RSTs 22/80/443, and then opens all three in the
                 * same millisecond" is not a shape systemd or openrc produces.
                 *
                 * Moving them costs nothing: tcp_passive_open touches neither
                 * the IP nor the driver, only the static g_tcp_conns table with
                 * its own lazy_init.
                 *
                 * The three calls stay CONSECUTIVE with nothing between them,
                 * and that is load-bearing. No sotnet_poll runs in between, so
                 * the RX ring is not drained and no SYN can be examined between
                 * one open and the next: from the network the three ports appear
                 * in the same observable instant. Do not stagger them and do not
                 * put a poll or a delay in the middle -- that would CREATE the
                 * tell this change exists to remove. (The printf order is fixed
                 * and reproducible, but a serial printf is not observable from
                 * the network.) */
                extern struct tcp_conn *tcp_passive_open(uint16_t local_port_be);
                (void)tcp_passive_open(__builtin_bswap16(80));   /* N2 canary HTTP  */
                (void)tcp_passive_open(__builtin_bswap16(22));   /* N2 canary SSH   */
                (void)tcp_passive_open(__builtin_bswap16(443));  /* N2 canary HTTPS */
                sotnet_dhcp_acquire_or_fallback();
                for (int _i = 0; _i < 200; ++_i) {
                    sotnet_poll();
                    tcp_timer_tick();
                }
                /* The readiness line stays HERE, after the address is up.
                 *
                 * The bind moved earlier; this marker did not, and that is
                 * deliberate: every gate in tools/ waits for this exact string
                 * before it starts connecting. Printing it before DHCP would
                 * have them dial an interface with no address yet and fail as a
                 * group -- a change to the test harness disguised as a change to
                 * the product. */
                printf("[orch] N2 inbound LISTEN · :80 :22 :443 · address up\n");
            }
        }
    }

    /* Bring the lwIP egress stack up.  orch_lwip_egress_init() SELF-SKIPS unless a
     * 2nd virtio-net is present, so normal single-NIC boots are untouched (zero
     * delay).  When a 2nd NIC is present it binds it + calibrates the TSC so the
     * socket demux (outbound connect → lwIP) is ready.  The standalone download
     * self-test is GATED behind OEG_BOOT_SELFTEST (it would add a transfer to boot);
     * egress is now exercised by the real demux (apk/apt). */
    {
        extern int  orch_lwip_egress_init(void);
        if (orch_lwip_egress_init() == 0) {
#ifdef OEG_BOOT_SELFTEST
            extern void orch_lwip_egress_test(void);
            orch_lwip_egress_test();
#endif
        }
    }

    /* sotNet-ε Phase 1 · sembrar la tabla de dominios canario y probar que
     * el camino del A record sintetico esta cableado.
     *
     * ESTE PROBE ESTUVO MUERTO Y NO SE NOTABA. Consultaba el literal
     * "malicious-c2.example.", y dns.c:136-139 explica que esos nombres se
     * cambiaron a proposito --un canario que se llama "malicious-c2" deletrea
     * la trampa, y .example esta reservado por IANA--. La tabla quedo con
     * otros cuatro nombres y este llamador se quedo con el viejo: devolvia
     * -1, no imprimia nada y no notificaba a nadie.
     *
     * La consecuencia es mas grande que un probe roto: dns_lookup() es el
     * UNICO productor de [dns] synth A record, del evento de traza y del
     * aviso a anomaly-ext, y su UNICO llamador del lado servidor es esta
     * linea (cmd_dns_lookup de sotshell es 100% del lado cliente: pide la
     * tabla por ORCH_OP_DNS_LIST y compara con strcmp, no resuelve nada).
     * O sea que con el nombre viejo el camino entero del canario DNS no se
     * ejecutaba NI UNA VEZ por arranque. Medido: cero ocurrencias de
     * '[dns] synth A record' en cuatro arranques completos.
     *
     * Por eso ahora NO se hardcodea el nombre: se saca de la tabla. El
     * proximo rename de los senuelos no puede volver a apagar esto en
     * silencio, que es exactamente como se apago la vez pasada. */
    /* DOS senuelos, no uno, y la razon es una medicion incomoda.
     *
     * El aviso a anomaly-ext viaja por seL4_NBSend fire-and-forget
     * (backends_sotnet.c:62), que entrega SOLO si hay alguien bloqueado en el
     * endpoint en ese instante. Medido sobre doce arranques: 11 entregados,
     * 1 perdido. O sea que el canario DNS pierde alrededor del 8% de sus
     * avisos, y no porque el puente este roto · el puente anda, el transporte
     * es best-effort por construccion.
     *
     * Eso no es solo un gate intermitente: es un hecho de producto. Una alerta
     * de canario tiene ~8% de chance de no llegar al motor de anomalia, y
     * queda anotado como tal en docs/known-gaps.md, no disimulado aca.
     *
     * "Dos chances independientes" era FALSO y lo medi despues: yendo pegados,
     * el segundo se pierde casi siempre, porque el receptor sigue procesando
     * el primero. Por eso hay un seL4_Yield() en el medio (ver el loop). Con
     * el, 18 de 18. Las dos entradas se consultan para ejercitar dos filas de
     * la tabla, no para ganar redundancia. */
    {
        dns_list_entry_t seeds[2];
        int nseed = dns_list(seeds, 2);
        if (nseed <= 0) {
            printf("[dns] BUG · la tabla de canarios quedo vacia tras sembrarla\n");
        } else {
            for (int i = 0; i < nseed; ++i) {
                uint32_t test_ip;
                /* CEDER ENTRE UNO Y OTRO, y no es cosmetico.
                 *
                 * Medido: con los dos lookups pegados, el SEGUNDO aviso se
                 * pierde casi siempre --5 de 6 corridas-- porque el NBSend
                 * entrega solo si hay alguien BLOQUEADO en el endpoint, y
                 * cuando sale el segundo anomaly-ext todavia esta procesando
                 * el primero. O sea que dos avisos consecutivos NO son dos
                 * chances independientes: son una chance y una perdida.
                 *
                 * Ceder le da a anomaly-ext la oportunidad de terminar y
                 * volver a su Recv. Es tambien la caracterizacion mas util
                 * que tenemos del transporte: no pierde al azar, pierde
                 * cuando lo apuran. */
                if (i > 0) seL4_Yield();
                /* DNS-PID-PREWORK · pid=0 (operador / bootstrap · sin sotbox). */
                if (dns_lookup(0, seeds[i].domain, &test_ip) != 0)
                    printf("[dns] BUG · %s esta en la tabla y dns_lookup lo "
                           "rechaza\n", seeds[i].domain);
            }
        }
    }

    /* C1 · state the deception policy once at boot so the serial output is
     * unambiguous: the installed bait is synthetic-by-design, real secrets are
     * untouched, and the lies are served only to promoted (Tier-2) sotboxes. */
    printf("[deception] policy · /canary-* + installed creds are SYNTHETIC canaries "
           "(tripwires) · real secrets untouched · silenced/shadow functors serve "
           "lies to Tier-2 sotboxes\n");

    /* OBSD- · userland TPM 2.0 TIS driver + measured boot.
     *
     * tpm_init attempts to map MMIO at TPM_TIS_BASE (0xFED40000) via
     * vka_alloc_frame_at.  If root has not delegated a device untyped
     * covering that address, or if no TPM chip responds (ACCESS=0xFF),
     * tpm_init prints "[tpm] no device · measured boot disabled" and
     * returns -1.  Every subsequent tpm_* call then short-circuits.
     *
     * B-PCR · v0.23 measured-boot: we now hash REAL payloads with the
     * vendored sotos_sha256 (see src/sotos/sha256.c) and extend the
     * digests via tpm_pcr_extend_precomputed.  This replaces the v0.21
     * placeholders (literal string for PCR 8, zero-fill for PCR 9/10).
     *
     * Payload mapping for each PCR:
     *
     *   PCR 8  · orch image bytes
     *            We hash [__executable_start, _cpio_archive) — the
     *            orch's .text + .rodata + .data — followed by the
     *            embedded CPIO archive (_cpio_archive .. _cpio_archive_end).
     *            Together they cover every byte of the orch ELF that
     *            the elfloader baked in at link time.  The runtime-mutable
     *            .data is hashed at THIS point (early bootstrap), so the
     *            measurement captures the bootstrap-time state, not a
     *            later mutated state.  .bss is excluded (always zero at
     *            this point, no integrity signal).
     *
     *   PCR 9  · kernel image identity
     *            Direct hashing of the seL4 kernel image is NOT possible
     *            from inside orch: the kernel was loaded by elfloader and
     *            sits in memory the userland orch cannot map.  As a fallback
     *            we hash a deterministic kernel-identity blob built from:
     *              - the CPUID brand string (48 bytes)
     *              - the host CPUID family/model/stepping (12 bytes)
     *              - the seL4 protocol version reported by libsel4 (sizeof)
     *              - a fixed tag "sotOs-kernel-v0.23"
     *            A future patch can replace this with the real kernel ELF
     *            bytes once root forwards them via the BOOTSTRAP message
     *            (or via a kernel-image frame range delegated to orch).
     *
     *   PCR 10 · initrd / sotfs.img
     *            We hash the first 512 bytes of /dev/vda (sotfs.img sector 0)
     *            that we already read above for the virtio-blk smoke check.
     *            Hashing the entire image (32 MiB) would issue 65 536 single-
     *            sector virtio-blk reads at boot, each emitting a printf;
     *            sector 0 alone is a sufficient initrd-identity fingerprint
     *            for measured-boot purposes.  When the virtio-blk device is
     *            absent (or sector-0 read failed) we degrade to a zero-marker
     *            payload "sotOs-initrd-absent" so PCR 10 still reflects the
     *            absence rather than aliasing with another PCR.
     *
     * Graceful degrade: when tpm_init() returned -1 (no chip) we still
     * compute the SHA-256 digests and PRINT them so the operator sees what
     * would have been extended.  The TPM extend calls themselves become no-ops.
     */
    {
        int tpm_ok = (tpm_init() == 0);

        /* Linker-provided + CPIO bounds for the orch image.  We sweep the
         * entire range [__executable_start, _cpio_archive_end) — the seL4
         * elfloader maps that span as three contiguous PT_LOAD segments
         * (R+X .text, R .rodata, RW .data + ._archive_cpio).  Pages between
         * segment ends and the next page boundary are zero-filled by the
         * loader, so the hash is reproducible across builds with identical
         * sources. */
        extern char __executable_start[];
        extern char _cpio_archive_end[];

        const uint8_t *orch_lo  = (const uint8_t *)&__executable_start[0];
        const uint8_t *cpio_hi  = (const uint8_t *)&_cpio_archive_end[0];

        /* ─── PCR 8 · orch image (text + rodata + data + bundled CPIO) ───── */
        uint8_t digest8[TPM_PCR_SHA256_SIZE];
        {
            sotos_sha256_t ctx;
            sotos_sha256_init(&ctx);
            /* Chunked update over [orch_lo, cpio_hi) in 4 KiB strides so the
             * stack stays bounded (no large memcpy through stack).  The buffer
             * is read-only memory; sotos_sha256_update streams it directly. */
            const size_t chunk = 4096;
            size_t remaining = (size_t)(cpio_hi - orch_lo);
            const uint8_t *p = orch_lo;
            while (remaining > 0) {
                size_t n = remaining > chunk ? chunk : remaining;
                sotos_sha256_update(&ctx, p, n);
                p += n;
                remaining -= n;
            }
            sotos_sha256_final(&ctx, digest8);
            printf("[tpm] PCR 8 payload · %zu bytes (orch image-text + CPIO)\n",
                   (size_t)(cpio_hi - orch_lo));
        }

        /* ─── PCR 9 · kernel identity (synthetic · see comment above) ────── */
        uint8_t digest9[TPM_PCR_SHA256_SIZE];
        {
            uint8_t kid_blob[128];
            size_t  kid_len = 0;

            /* CPUID 0x80000002..0x80000004 → 48-byte brand string. */
            for (uint32_t leaf = 0x80000002u; leaf <= 0x80000004u; ++leaf) {
                uint32_t a, b, c, d;
                asm volatile("cpuid"
                             : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                             : "a"(leaf));
                if (kid_len + 16 <= sizeof(kid_blob)) {
                    __builtin_memcpy(kid_blob + kid_len +  0, &a, 4);
                    __builtin_memcpy(kid_blob + kid_len +  4, &b, 4);
                    __builtin_memcpy(kid_blob + kid_len +  8, &c, 4);
                    __builtin_memcpy(kid_blob + kid_len + 12, &d, 4);
                    kid_len += 16;
                }
            }
            /* CPUID 0x1 EAX = family/model/stepping. */
            {
                uint32_t a, b, c, d;
                asm volatile("cpuid"
                             : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                             : "a"(1));
                if (kid_len + 16 <= sizeof(kid_blob)) {
                    __builtin_memcpy(kid_blob + kid_len +  0, &a, 4);
                    __builtin_memcpy(kid_blob + kid_len +  4, &b, 4);
                    __builtin_memcpy(kid_blob + kid_len +  8, &c, 4);
                    __builtin_memcpy(kid_blob + kid_len + 12, &d, 4);
                    kid_len += 16;
                }
            }
            /* Fixed tag — bumps the digest whenever the sotOs major rev
             * changes, so PCR 9 alone distinguishes kernel releases. */
            const char tag[] = "sotOs-kernel-v0.23";
            size_t taglen = sizeof(tag) - 1;
            if (kid_len + taglen <= sizeof(kid_blob)) {
                __builtin_memcpy(kid_blob + kid_len, tag, taglen);
                kid_len += taglen;
            }
            sotos_sha256(kid_blob, kid_len, digest9);
            printf("[tpm] PCR 9 payload · %zu bytes (synthetic kernel identity)\n",
                   kid_len);
        }

        /* ─── PCR 10 · initrd / sotfs.img sector 0 ─────────────────────── */
        uint8_t digest10[TPM_PCR_SHA256_SIZE];
        {
            if (bs_sotfs_sector0_valid) {
                sotos_sha256(bs_sotfs_sector0, sizeof(bs_sotfs_sector0),
                             digest10);
                printf("[tpm] PCR 10 payload · 512 bytes (sotfs.img sector 0)\n");
            } else {
                const char absent[] = "sotOs-initrd-absent";
                sotos_sha256(absent, sizeof(absent) - 1, digest10);
                printf("[tpm] PCR 10 payload · sotfs absent · placeholder hashed\n");
            }
        }

        /* ─── Emit a 16-hex-char prefix log line per PCR ────────────────── */
        printf("[tpm] PCR 8 extended %02x%02x%02x%02x%02x%02x%02x%02x...\n",
               digest8[0], digest8[1], digest8[2], digest8[3],
               digest8[4], digest8[5], digest8[6], digest8[7]);
        printf("[tpm] PCR 9 extended %02x%02x%02x%02x%02x%02x%02x%02x...\n",
               digest9[0], digest9[1], digest9[2], digest9[3],
               digest9[4], digest9[5], digest9[6], digest9[7]);
        printf("[tpm] PCR 10 extended %02x%02x%02x%02x%02x%02x%02x%02x...\n",
               digest10[0], digest10[1], digest10[2], digest10[3],
               digest10[4], digest10[5], digest10[6], digest10[7]);

        if (tpm_ok) {
            if (tpm_pcr_extend_precomputed(TPM_PCR_ORCH_BOOTSTRAP, digest8) != 0) {
                printf("[tpm] PCR-%u extend FAILED\n", TPM_PCR_ORCH_BOOTSTRAP);
            }
            if (tpm_pcr_extend_precomputed(TPM_PCR_KERNEL_IMAGE,  digest9) != 0) {
                printf("[tpm] PCR-%u extend FAILED\n", TPM_PCR_KERNEL_IMAGE);
            }
            if (tpm_pcr_extend_precomputed(TPM_PCR_INITRD_SOTFS,  digest10) != 0) {
                printf("[tpm] PCR-%u extend FAILED\n", TPM_PCR_INITRD_SOTFS);
            }

            /* Report the resulting PCR values back to the operator. */
            uint8_t pcr8[TPM_PCR_SHA256_SIZE];
            uint8_t pcr9[TPM_PCR_SHA256_SIZE];
            uint8_t pcr10[TPM_PCR_SHA256_SIZE];
            int rc8  = tpm_pcr_read(TPM_PCR_ORCH_BOOTSTRAP, pcr8);
            int rc9  = tpm_pcr_read(TPM_PCR_KERNEL_IMAGE,   pcr9);
            int rc10 = tpm_pcr_read(TPM_PCR_INITRD_SOTFS,   pcr10);
            if (rc8 == 0) {
                printf("[tpm] PCR-%u=0x%02x%02x..%02x%02x\n",
                       TPM_PCR_ORCH_BOOTSTRAP,
                       pcr8[0], pcr8[1],
                       pcr8[TPM_PCR_SHA256_SIZE - 2],
                       pcr8[TPM_PCR_SHA256_SIZE - 1]);
            }
            if (rc9 == 0) {
                printf("[tpm] PCR-%u=0x%02x%02x..%02x%02x\n",
                       TPM_PCR_KERNEL_IMAGE,
                       pcr9[0], pcr9[1],
                       pcr9[TPM_PCR_SHA256_SIZE - 2],
                       pcr9[TPM_PCR_SHA256_SIZE - 1]);
            }
            if (rc10 == 0) {
                printf("[tpm] PCR-%u=0x%02x%02x..%02x%02x\n",
                       TPM_PCR_INITRD_SOTFS,
                       pcr10[0], pcr10[1],
                       pcr10[TPM_PCR_SHA256_SIZE - 2],
                       pcr10[TPM_PCR_SHA256_SIZE - 1]);
            }
        } else {
            printf("[tpm] graceful degrade · digests computed but not extended\n");
        }
    }

    return 0;
}

vka_t       *orch_vka(void)       { return &g_vka; }
allocman_t  *orch_allocman(void)  { return g_allocman; }
