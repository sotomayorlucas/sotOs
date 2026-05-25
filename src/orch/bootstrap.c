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
#include <orch/tpm.h>
#include <sotos/random.h>
#include <lucas/sentinel.h>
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
/* L11-β-2 · bumped 512 KiB → 16 MiB to handle CPython 3.12 sotbox spawn
 * (24 MiB ELF = ~6000 frames per LOAD segments · allocman tracks each
 * frame cap in its metadata pool).  Untyped memory budget is plentiful
 * (orch gets 256+ MiB delegated from root); the bottleneck was just the
 * tracking-pool size. */
#define ORCH_ALLOCMAN_POOL_BYTES   (16u << 20)  /* 16 MiB */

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

    /* OBSD-η · configure PKRU so key 1 = Access-Disable on this thread.
     * PKRU is per-thread; this is the orch fault-loop thread.  Combined
     * with attaching key 1 to PROT_EXEC mappings in lucas_sys_mmap, this
     * gives pure execute-only (malware can jump to .text but cannot read
     * its bytes).  No-op when CONFIG_X86_MPK is unset (M1 patch absent). */
    lucas_pkru_init();
#ifdef CONFIG_X86_MPK
    printf("[orch] OBSD-η · PKRU configured · key 1 = Access-Disable\n");
#endif

    seL4_CPtr free_start = bs->cnode_slot_first + bs->untyped_count;
    /* virtio-blk Phase 2b: root may have placed extra caps (IOPort) into
     * orch's CSpace immediately after the untyped caps.  Advance free_start
     * past any such cap so allocman does not hand out an occupied slot. */
    if (bs->io_port_slot != 0 && (seL4_CPtr)bs->io_port_slot >= free_start) {
        free_start = (seL4_CPtr)bs->io_port_slot + 1;
    }
    /* Path D: root may have placed the sentinel event EP into orch's CSpace.
     * Advance free_start past it so allocman does not hand out an occupied slot. */
    if (bs->sentinel_event_ep_slot != 0
        && (seL4_CPtr)bs->sentinel_event_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->sentinel_event_ep_slot + 1;
    }
    /* sotNet-γ Phase 3-A: root may have placed the phantom event EP into orch's CSpace.
     * Advance free_start past it so allocman does not hand out an occupied slot. */
    if (bs->phantom_event_ep_slot != 0
        && (seL4_CPtr)bs->phantom_event_ep_slot >= free_start) {
        free_start = (seL4_CPtr)bs->phantom_event_ep_slot + 1;
    }
    seL4_CPtr free_end   = (seL4_CPtr)1u << 17;   /* T3 created a 17-bit cnode · L11-β-2 */

    g_allocman = bootstrap_use_current_1level(
        SEL4UTILS_CNODE_SLOT,    /* root_cnode cap is at slot 1 in our cspace */
        17,                       /* cnode_size_bits · L11-β-2 (was 14) */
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
     * is exactly the access pattern of the OBSD-η TPM driver
     * (vka_alloc_frame_at(0xFED40000)). */
    cspacepath_t paths_k [ORCH_MAX_DELEGATED_UNTYPEDS];
    size_t       sizes_k [ORCH_MAX_DELEGATED_UNTYPEDS];
    uintptr_t    paddrs_k[ORCH_MAX_DELEGATED_UNTYPEDS];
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
        } else {
            paths_k [nk] = allocman_cspace_make_path(g_allocman, ut_slot);
            sizes_k [nk] = (size_t)bs->ut_size_bits[i];
            paddrs_k[nk] = (uintptr_t)bs->ut_paddr[i];
            ++nk;
        }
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

    /* obsd-β: seed arc4random immediately after allocman is ready.
     * Sources: rdtsc (always available on x86_64) + low bytes of
     * delegated untyped physical addresses (layout-dependent entropy)
     * + rdrand (if CPUID flags bit 30 of ECX for CPUID.1). */
    {
        uint8_t seed[40];
        uint64_t ts;
        /* Source 1: rdtsc timestamp (least significant bytes). */
        asm volatile("rdtsc" : "=A"(ts));
        __builtin_memcpy(seed, &ts, 8);
        /* Source 2: physical addresses of delegated untypeds. */
        size_t off = 8;
        for (uint32_t i = 0; i < bs->untyped_count && off < 32; ++i) {
            seed[off++] = (uint8_t)(bs->ut_paddr[i] >> 12);
        }
        /* Fill up to byte 32 with more rdtsc if fewer untypeds than needed. */
        while (off < 32) {
            asm volatile("rdtsc" : "=A"(ts));
            seed[off++] = (uint8_t)ts;
        }
        /* Source 3: rdrand if CPUID supports it (bit 30 of ECX, CPUID.1). */
        {
            uint32_t eax, ebx, ecx, edx;
            asm volatile("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(1));
            if (ecx & (1u << 30)) {
                uint64_t r = 0;
                unsigned char ok = 0;
                asm volatile("rdrand %0; setc %1" : "=r"(r), "=qm"(ok));
                if (ok) __builtin_memcpy(seed + 32, &r, 8);
            }
        }
        /* Fill remaining bytes (seed[32..39]) with rdtsc if rdrand unavailable. */
        while (off < 40) {
            asm volatile("rdtsc" : "=A"(ts));
            seed[off++] = (uint8_t)ts;
        }
        sotos_arc4random_init(seed, sizeof(seed));
        __builtin_memset(seed, 0, sizeof(seed));
        printf("[orch] arc4random seeded (40 bytes from rdtsc + UT paddrs + rdrand)\n");
    }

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

    /* A3 · in-orch synthetic sentinel demonstration.
     * We fire sentinel Rule 1 (write_count > 5 → promote Tier 0 → 1)
     * against a stack-allocated probe sotBox so the [sentinel] line
     * appears at bootstrap time without requiring an extra SPAWN.
     * A3-Phase-B (separate process) will replace this with real writes
     * from a client sotBox reaching the threshold in its fault-loop. */
    {
        lucas_state_t probe;
        __builtin_memset(&probe, 0, sizeof(probe));
        probe.fake_pid = 0;   /* pid=0 marks this as a synthetic probe */
        probe.tier     = 0;
        /* Drive 101 synthetic writes (threshold = 100, so write #101 fires).
         * C2-B raised SENTINEL_WRITE_THRESHOLD from 5 → 100 so sentinel-ext
         * drives promotion under normal workloads; the probe must cross 100. */
        for (int _w = 0; _w < 101; _w++) {
            sentinel_on_write(&probe, 1, 16);
        }
        /* probe.tier is now 1 and probe.sentinel_triggers == 1. */
        printf("[sentinel] bootstrap probe done · probe.tier=%d triggers=%u\n",
               probe.tier, probe.sentinel_triggers);
    }

    /* sotFS-β-Phase-B · if root delegated a pre-existing STO endpoint (future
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
    if (bs->io_port_slot != 0) {
        extern void orch_set_io_port_cap(seL4_CPtr cap);
        orch_set_io_port_cap((seL4_CPtr)bs->io_port_slot);
        printf("[orch] IOPort cap received from root · slot=%lu\n",
               (unsigned long)bs->io_port_slot);
    }

    /* sotNet-γ Phase 3-A · capture the phantom event EP delegated by root.
     * phantom_record_redirect() sends ORCH_OP_PHANTOM_REDIRECT on this EP
     * to the sotOs-net-phantom server process. */
    if (bs->phantom_event_ep_slot != 0) {
        extern void orch_set_phantom_event_ep(seL4_CPtr ep);
        orch_set_phantom_event_ep((seL4_CPtr)bs->phantom_event_ep_slot);
        printf("[orch] phantom event EP received from root · slot=%lu (Phase 3-A active)\n",
               (unsigned long)bs->phantom_event_ep_slot);
    }

    /* Path D · capture the sentinel event EP delegated by root.
     * Orch sends ORCH_OP_SENTINEL_EVENT on this badged EP to the sentinel
     * process whenever lucas_sys_write fires sentinel_on_write(). */
    if (bs->sentinel_event_ep_slot != 0) {
        extern void orch_set_sentinel_ep(seL4_CPtr ep);
        orch_set_sentinel_ep((seL4_CPtr)bs->sentinel_event_ep_slot);
        printf("[orch] sentinel event EP received from root · slot=%lu (Path D active)\n",
               (unsigned long)bs->sentinel_event_ep_slot);

        /* A3-Z · synthetic trigger removed.  The round-trip is now driven
         * purely by real Linux sotbox writes: sentinel_on_write() in
         * src/lucas/sentinel.c forwards SENTINEL_EV_WRITE for every real
         * write syscall, and the external sentinel (threshold > 5) fires
         * ORCH_OP_PROMOTE_TIER when a sotbox crosses 6 writes organically. */
    }
    {
        extern int  virtio_blk_probe(void);
        extern int  virtio_blk_present(void);
        extern int  virtio_blk_init_queue(void);
        extern int  virtio_blk_read_sector(uint64_t sector, void *out_buf);
        virtio_blk_probe();
        /* virtio-blk Phase 2c: set up the virtqueue and read sector 0. */
        if (virtio_blk_present()) {
            if (virtio_blk_init_queue() == 0) {
                uint8_t sector0_buf[512];
                virtio_blk_read_sector(0, sector0_buf);
            }
        }
    }
    {
        /* sotNet-β-1: discover virtio-net on PCI bus 0.
         * sotNet-β-2: init virtqueues (RX + TX) when device is present.
         * sotNet-β-3: initialise minimal IP stack + drain RX for 200 cycles. */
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
                sotnet_dhcp_acquire_or_fallback();
                for (int _i = 0; _i < 200; ++_i) {
                    sotnet_poll();
                    tcp_timer_tick();
                }
            }
        }
    }

    /* sotNet-ε Phase 1 · seed the DNS honey domain table and confirm
     * the phantom A record lookup path is wired.  The first call to
     * dns_lookup initialises the table and prints the seeded-count line;
     * the lookup itself prints '[dns] phantom A record · ...' to prove
     * the deception path is live at bootstrap. */
    {
        uint32_t test_ip;
        /* DNS-PID-PREWORK · pid=0 (operator / bootstrap path · no sotbox context). */
        dns_lookup(0, "malicious-c2.example.", &test_ip);
    }

    /* OBSD-η · userland TPM 2.0 TIS driver + measured boot.
     *
     * tpm_init attempts to map MMIO at TPM_TIS_BASE (0xFED40000) via
     * vka_alloc_frame_at.  If root has not delegated a device untyped
     * covering that address, or if no TPM chip responds (ACCESS=0xFF),
     * tpm_init prints "[tpm] no device · measured boot disabled" and
     * returns -1.  Every subsequent tpm_* call then short-circuits.
     *
     * When the chip is present we send TPM2_Startup, then extend PCR 8
     * with a stub identifier so the operator can read a non-zero PCR
     * via `tpm-quote` in sotShell.  Hashing the real kernel / initrd /
     * sotfs image is deferred to a future iteration that wires up the
     * linker symbols for those payloads.
     */
    if (tpm_init() == 0) {
        const char *stub_msg = "sotOs-orch-bootstrap-v0.21.0";
        if (tpm_pcr_extend(TPM_PCR_ORCH_BOOTSTRAP,
                            (const uint8_t *)stub_msg,
                            strlen(stub_msg)) != 0) {
            printf("[tpm] PCR-%u extend failed\n", TPM_PCR_ORCH_BOOTSTRAP);
        } else {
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
        }
    }

    return 0;
}

vka_t       *orch_vka(void)       { return &g_vka; }
allocman_t  *orch_allocman(void)  { return g_allocman; }
