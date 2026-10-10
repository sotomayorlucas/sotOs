/*
 * sotOs · lwIP egress glue.
 *
 * Binds the lwIP TCP/IP stack to a second virtio-net NIC, so OUTBOUND connections (apk/apt/pip) ride a mature stack instead of the
 * hand-rolled busy-poll path. The first NIC and its stack stay for inbound deception (its crafted Linux SYN-ACK / JA3S fingerprint).
 *
 * What this file provides:
 *   - the capability-checked port access the NIC needs (orch holds the ranges it was given, not every port);
 *   - one physically contiguous 2 MiB DMA frame that backs the lwIP heap, the vrings and the packet buffers;
 *   - a legacy virtio-net driver (queues, receive and transmit by copying to and from pbufs) and the lwIP netif over it;
 *   - sys_now() (TSC to milliseconds) for lwIP's TCP timers (NO_SYS + LWIP_TIMERS).
 *
 * NOT auto-run: orch_lwip_egress_init() must be called explicitly. orch_lwip_egress_test() does a raw-API GET to prove a download.
 */

#include <sot/ipc.h>
#include <sot/io.h>
#include <lucas/gm.h>
#include <sot/types.h>
#include <lwip/init.h>
#include <lwip/pbuf.h>
#include <lwip/netif.h>
#include <lwip/tcp.h>
#include <lwip/timeouts.h>
#include <lwip/ip4_addr.h>
#include <netif/etharp.h>
#include <stdio.h>
#include <string.h>
#include <orch/oframe.h>
#include <stdint.h>

extern sot_cap_t orch_io_cap_for_port(uint16_t port);
extern uint32_t  virtio_net_bar0(void);     /* legacy I/O BAR of the 1st (δ) NIC */
extern int       virtio_net_present(void);
extern uint32_t  sotos_pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off);

/* lwIP must NOT fight the  stack over one NIC.  Find the SECOND virtio-net-pci
 * (vendor 0x1af4, legacy device 0x1000) on bus 0 and return its I/O BAR base; the
 *  stack owns the first.  0 if there is no second NIC (→ egress self-test skips,
 * so normal single-NIC boots are unaffected). */
static uint16_t oeg_second_virtio_net_iobase(void)
{
    int seen = 0;
    for (int dev = 0; dev < 32; ++dev) {
        for (int func = 0; func < 8; ++func) {
            uint32_t vd = sotos_pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0);
            if ((vd & 0xFFFF) != 0x1AF4) continue;
            if (((vd >> 16) & 0xFFFF) != 0x1000) continue;   /* legacy virtio-net */
            if (seen++ == 0) continue;                        /* skip the  NIC */
            uint32_t bar0 = sotos_pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0x10);
            uint32_t intr = sotos_pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0x3C);
            printf("[lwip-egress] 2nd virtio-net @0:%d.%d · BAR0=0x%x · IRQ line=%u pin=%u\n",
                   dev, func, bar0, (unsigned)(intr & 0xFF), (unsigned)((intr >> 8) & 0xFF));
            return (uint16_t)(bar0 & 0xFFFCu);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Ports of the 2nd NIC: the capability that covers each one            */
/* ------------------------------------------------------------------ */
static uint32_t oeg_in(uint16_t port, int size)
{
    sot_cap_t cap = orch_io_cap_for_port(port);
    sot_io_in_t r = size == 1 ? sot_io_in8(cap, port) : size == 2 ? sot_io_in16(cap, port) : sot_io_in32(cap, port);

    return r.error ? 0 : r.result;
}
static void oeg_out(uint16_t port, int size, uint32_t v)
{
    sot_cap_t cap = orch_io_cap_for_port(port);

    if (size == 1) sot_io_out8(cap, port, (uint8_t)v);
    else if (size == 2) sot_io_out16(cap, port, (uint16_t)v);
    else sot_io_out32(cap, port, v);
}

/* ------------------------------------------------------------------ */
/* DMA memory: ONE physically contiguous 2 MiB frame                    */
/* ------------------------------------------------------------------ */
#define OEG_DMA_VBASE 0x30000000UL   /* free orch vaddr window (above the  virtio 0x29M-0x2DM) */

/* lwIP's RAM heap (lwipopts.h LWIP_RAM_HEAP_POINTER + MEMP_MEM_MALLOC). Set before lwip_init. */
unsigned char *oeg_lwip_heap = NULL;

/* The frame backs EVERYTHING the NIC and the stack need (lwIP heap, the vrings, the packet buffers) through a bump allocator: the
 * device derives a vring's avail and used rings from one page frame number, so a queue must be physically contiguous, and one large
 * frame makes all of it contiguous, with a linear virtual-to-physical map. */
static uintptr_t g_oeg_cbase = 0, g_oeg_cpa = 0, g_oeg_coff = 0, g_oeg_cend = 0;

static int oeg_dma_init_contig(void)
{
    sot_mem_t *nm = orch_native();
    uint64_t fr;

    if (!nm || sot_obj_new(nm, SOT_T_FRAME, 512, &fr) != 0) {   /* 2 MiB physically-contiguous frame */
        printf("[lwip-dma] 2 MiB frame alloc failed (no large untyped?)\n");
        return -1;
    }
    uintptr_t pa = orch_frame_paddr(fr);
    if (pa == 0) { printf("[lwip-dma] contig GetAddress fail\n"); return -1; }
    uintptr_t vbase = OEG_DMA_VBASE;
    if (sot_vareserve_at(&nm->va, vbase, 0x200000u) != 0) { printf("[lwip-dma] 2 MiB window @0x%lx taken\n", (unsigned long)vbase); return -1; }
    if (SOT_OBJ_FN(SOT_OBJ_MAP, fr, vbase, SOT_R | SOT_W, SOT_CNODE_SELF) < 0) {
        printf("[lwip-dma] 2 MiB map @0x%lx failed\n", (unsigned long)vbase); return -1; }
    g_oeg_cbase = vbase; g_oeg_cpa = pa; g_oeg_coff = 0; g_oeg_cend = vbase + 0x200000u;
    printf("[lwip-dma] contiguous 2 MiB DMA pool @0x%lx pa=0x%lx (heap + vrings + packet buffers)\n",
           (unsigned long)vbase, (unsigned long)pa);
    return 0;
}

/* `size` zeroed bytes from the pool, `align`-aligned (a power of two), or NULL. */
static void *oeg_dma_alloc(size_t size, size_t align)
{
    uintptr_t off = (g_oeg_coff + align - 1) & ~(uintptr_t)(align - 1);

    if (!g_oeg_cbase || g_oeg_cbase + off + size > g_oeg_cend) {
        printf("[lwip-dma] pool full (off=0x%lx need=0x%lx)\n", (unsigned long)off, (unsigned long)size);
        return NULL;
    }
    g_oeg_coff = off + size;
    return (void *)(g_oeg_cbase + off);
}
static uintptr_t oeg_dma_pa(const void *p) { return g_oeg_cpa + ((uintptr_t)p - g_oeg_cbase); }

/* ------------------------------------------------------------------ */
/* The 2nd NIC: a legacy virtio-net over I/O ports, polled or woken by  */
/* its interrupt. Receive and transmit copy between the packet buffers  */
/* and lwIP's pbufs.                                                    */
/* ------------------------------------------------------------------ */
#define VIO_HOST_FEATURES 0x00
#define VIO_GUEST_FEATURES 0x04
#define VIO_QUEUE_PFN     0x08
#define VIO_QUEUE_SIZE    0x0C
#define VIO_QUEUE_SEL     0x0E
#define VIO_QUEUE_NOTIFY  0x10
#define VIO_STATUS        0x12
#define VIO_ISR           0x13
#define VIO_MAC           0x14
#define VIO_F_MAC         (1u << 5)
#define VIO_S_ACK 1
#define VIO_S_DRIVER 2
#define VIO_S_DRIVER_OK 4
#define OEG_NET_HDR 10
#define OEG_BUF 2048
#define OEG_RX_BUFS 64
#define OEG_TX_BUFS 64

struct vring_desc { uint64_t addr; uint32_t len; uint16_t flags, next; };
#define VRING_DESC_F_WRITE 2

typedef struct {
    uint16_t io_base, qsz;
    volatile struct vring_desc *desc[2];
    volatile uint16_t *avail[2];       /* flags, idx, ring[] */
    volatile uint16_t *used[2];        /* flags, idx, then {id, len} pairs of u32 */
    uint16_t avail_idx[2], used_seen[2];
    uint8_t *rxbuf, *txbuf;
    uint8_t tx_busy[OEG_TX_BUFS];
    uint8_t mac[6];
    struct netif *netif;
} oeg_nic_t;
static oeg_nic_t g_oeg_nic;

static void oeg_nic_notify(oeg_nic_t *n, int q) { oeg_out((uint16_t)(n->io_base + VIO_QUEUE_NOTIFY), 2, (uint32_t)q); }

static int oeg_nic_queue(oeg_nic_t *n, int q)
{
    oeg_out((uint16_t)(n->io_base + VIO_QUEUE_SEL), 2, (uint32_t)q);
    uint32_t qsz = oeg_in((uint16_t)(n->io_base + VIO_QUEUE_SIZE), 2);
    if (qsz == 0) return -1;
    n->qsz = (uint16_t)qsz;
    size_t desc_bytes = 16u * qsz, avail_bytes = 6u + 2u * qsz;
    size_t used_off = (desc_bytes + avail_bytes + 4095u) & ~(size_t)4095u;
    uint8_t *mem = oeg_dma_alloc(used_off + 6u + 8u * qsz, 4096);
    if (!mem) return -1;
    n->desc[q] = (volatile struct vring_desc *)mem;
    n->avail[q] = (volatile uint16_t *)(mem + desc_bytes);
    n->used[q] = (volatile uint16_t *)(mem + used_off);
    oeg_out((uint16_t)(n->io_base + VIO_QUEUE_PFN), 4, (uint32_t)(oeg_dma_pa(mem) >> 12));
    return 0;
}

static void oeg_nic_post_rx(oeg_nic_t *n, uint16_t id)
{
    n->desc[0][id].addr = oeg_dma_pa(n->rxbuf + (size_t)id * OEG_BUF);
    n->desc[0][id].len = OEG_BUF;
    n->desc[0][id].flags = VRING_DESC_F_WRITE;
    n->avail[0][2 + (n->avail_idx[0] % n->qsz)] = id;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    n->avail_idx[0]++;
    __atomic_store_n(&n->avail[0][1], n->avail_idx[0], __ATOMIC_RELEASE);
}

static int oeg_nic_init(oeg_nic_t *n, uint16_t io_base)
{
    memset(n, 0, sizeof *n);
    n->io_base = io_base;
    oeg_out((uint16_t)(io_base + VIO_STATUS), 1, 0);                       /* reset */
    oeg_out((uint16_t)(io_base + VIO_STATUS), 1, VIO_S_ACK);
    oeg_out((uint16_t)(io_base + VIO_STATUS), 1, VIO_S_ACK | VIO_S_DRIVER);
    uint32_t feat = oeg_in((uint16_t)(io_base + VIO_HOST_FEATURES), 4);
    oeg_out((uint16_t)(io_base + VIO_GUEST_FEATURES), 4, feat & VIO_F_MAC);   /* only the MAC: no offloads, no mergeable buffers */
    for (int q = 0; q < 2; ++q)
        if (oeg_nic_queue(n, q) != 0) { printf("[lwip-egress] virtio queue %d setup failed\n", q); return -1; }
    n->rxbuf = oeg_dma_alloc((size_t)OEG_RX_BUFS * OEG_BUF, 4096);
    n->txbuf = oeg_dma_alloc((size_t)OEG_TX_BUFS * OEG_BUF, 4096);
    if (!n->rxbuf || !n->txbuf) return -1;
    for (int i = 0; i < 6; ++i) n->mac[i] = (uint8_t)oeg_in((uint16_t)(io_base + VIO_MAC + i), 1);
    for (uint16_t i = 0; i < OEG_RX_BUFS; ++i) oeg_nic_post_rx(n, i);
    oeg_out((uint16_t)(io_base + VIO_STATUS), 1, VIO_S_ACK | VIO_S_DRIVER | VIO_S_DRIVER_OK);
    oeg_nic_notify(n, 0);
    return 0;
}

/* frames from the wire into lwIP, and the transmit buffers the device is done with back to the free list */
static void oeg_nic_poll(oeg_nic_t *n)
{
    int reposted = 0;

    for (;;) {
        uint16_t idx = __atomic_load_n(&n->used[0][1], __ATOMIC_ACQUIRE);
        if (idx == n->used_seen[0]) break;
        volatile uint32_t *e = (volatile uint32_t *)&n->used[0][2] + 2u * (n->used_seen[0] % n->qsz);
        uint32_t id = e[0], len = e[1];
        n->used_seen[0]++;
        if (id < OEG_RX_BUFS && len > OEG_NET_HDR && len <= OEG_BUF) {
            uint16_t flen = (uint16_t)(len - OEG_NET_HDR);
            struct pbuf *p = pbuf_alloc(PBUF_RAW, flen, PBUF_POOL);
            if (p) {
                pbuf_take(p, n->rxbuf + (size_t)id * OEG_BUF + OEG_NET_HDR, flen);
                if (n->netif->input(p, n->netif) != ERR_OK) pbuf_free(p);
            }
        }
        if (id < OEG_RX_BUFS) { oeg_nic_post_rx(n, (uint16_t)id); reposted = 1; }
    }
    if (reposted) oeg_nic_notify(n, 0);
    for (;;) {
        uint16_t idx = __atomic_load_n(&n->used[1][1], __ATOMIC_ACQUIRE);
        if (idx == n->used_seen[1]) break;
        volatile uint32_t *e = (volatile uint32_t *)&n->used[1][2] + 2u * (n->used_seen[1] % n->qsz);
        if (e[0] < OEG_TX_BUFS) n->tx_busy[e[0]] = 0;
        n->used_seen[1]++;
    }
}

static err_t oeg_linkoutput(struct netif *netif, struct pbuf *p)
{
    oeg_nic_t *n = (oeg_nic_t *)netif->state;
    int id = -1;

    oeg_nic_poll(n);                                     /* reclaim finished transmits first */
    for (int i = 0; i < OEG_TX_BUFS; ++i)
        if (!n->tx_busy[i]) { id = i; break; }
    if (id < 0 || p->tot_len + OEG_NET_HDR > OEG_BUF) return ERR_MEM;
    uint8_t *buf = n->txbuf + (size_t)id * OEG_BUF;
    memset(buf, 0, OEG_NET_HDR);
    pbuf_copy_partial(p, buf + OEG_NET_HDR, p->tot_len, 0);
    n->tx_busy[id] = 1;
    n->desc[1][id].addr = oeg_dma_pa(buf);
    n->desc[1][id].len = (uint32_t)(OEG_NET_HDR + p->tot_len);
    n->desc[1][id].flags = 0;
    n->avail[1][2 + (n->avail_idx[1] % n->qsz)] = (uint16_t)id;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    n->avail_idx[1]++;
    __atomic_store_n(&n->avail[1][1], n->avail_idx[1], __ATOMIC_RELEASE);
    oeg_nic_notify(n, 1);
    return ERR_OK;
}

static err_t oeg_netif_init(struct netif *netif)
{
    oeg_nic_t *n = (oeg_nic_t *)netif->state;

    netif->name[0] = 'e';
    netif->name[1] = '0';
    netif->hwaddr_len = 6;
    memcpy(netif->hwaddr, n->mac, 6);
    netif->mtu = 1500;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    netif->output = etharp_output;
    netif->linkoutput = oeg_linkoutput;
    n->netif = netif;
    return ERR_OK;
}

/* ------------------------------------------------------------------ */
/* sys_now · lwIP time source (TSC → ms, approximate is fine for TCP). */
/* ------------------------------------------------------------------ */
static uint64_t g_oeg_tsc_per_ms = 2500000ull;   /* ~2.5 GHz default; refined at init if a freq is known */
uint32_t sys_now(void)
{
    uint64_t tsc = __builtin_ia32_rdtsc();
    return (uint32_t)(tsc / g_oeg_tsc_per_ms);
}

/* ------------------------------------------------------------------ */
/* Init + assembly.                                                    */
/* ------------------------------------------------------------------ */
static struct netif  g_oeg_netif;
static int           g_oeg_up = 0;

int orch_lwip_egress_init(void)
{
    if (g_oeg_up) return 0;
    uint16_t io_base = oeg_second_virtio_net_iobase();
    if (io_base == 0) { printf("[lwip-egress] no 2nd virtio-net · egress self-test skipped\n"); return -1; }

    /* lwIP's RAM heap goes in the DMA pool (nothing requires it, but the pool is the one big contiguous allocation orch makes for the NIC). */
    (void)oeg_dma_init_contig();
    oeg_lwip_heap = (unsigned char *)oeg_dma_alloc(0x84000, 0x1000);   /* 512 KiB heap + slack */
    if (!oeg_lwip_heap) { printf("[lwip-egress] lwIP heap alloc failed\n"); return -1; }

    lwip_init();
    if (oeg_nic_init(&g_oeg_nic, io_base) != 0) { printf("[lwip-egress] NIC init failed\n"); return -1; }

    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip,   10, 0, 2, 15);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw,   10, 0, 2, 2);
    if (!netif_add(&g_oeg_netif, &ip, &mask, &gw, &g_oeg_nic, oeg_netif_init, ethernet_input)) {
        printf("[lwip-egress] netif_add failed\n"); return -1;
    }
    netif_set_default(&g_oeg_netif);
    netif_set_up(&g_oeg_netif);
    g_oeg_up = 1;
    printf("[lwip-egress] netif up · ip=10.0.2.15 · io_base=0x%x\n", io_base);

    /* TSC self-calibration · tight Wait-loop on the PIT (true 100 Hz / QEMU real
     * time): consume 100 ticks = 1.000 s wall-clock, rdtsc delta = real TSC freq.
     * No RX traffic yet, so every wake is a PIT tick (no coalescing).  Fixes
     * sys_now() (was a hard-coded 2.5 GHz guess) so lwIP's TCP timers run at the
     * right wall-clock rate. */
    {
        extern sot_cap_t orch_lwip_irq_ntf(void);
        extern sot_cap_t orch_lwip_pit_handler(void);
        sot_cap_t ntf = orch_lwip_irq_ntf(), pit = orch_lwip_pit_handler();
        if (ntf && pit) {
            uint64_t t0 = __builtin_ia32_rdtsc();
            for (int t = 0; t < 100; ++t) {
                sot_word_t b = 0;
                do { sot_wait(ntf, &b); sot_irq_ack(pit); } while (!(b & 0x200UL));
            }
            uint64_t per_s = __builtin_ia32_rdtsc() - t0;   /* rdtsc ticks in 1.0 s */
            printf("[lwip-egress] TSC calibrated · %lu Hz (was assumed 2.5e9)\n",
                   (unsigned long)per_s);
            if (per_s > 100000000ull && per_s < 100000000000ull)
                g_oeg_tsc_per_ms = per_s / 1000;            /* fix sys_now() */
        }
    }
    return 0;
}

/* Pump: drain RX into lwIP + run TCP timers.  Call from orch's loop while egress
 * is live.  The receive path feeds frames to netif->input; the interrupt variant (oeg_pump_step) reads the device's ISR first. */
void orch_lwip_egress_poll(void)
{
    if (!g_oeg_up) return;
    oeg_nic_poll(&g_oeg_nic);
    sys_check_timeouts();
}

/* Is the lwIP egress path up (netif bound)?  lucas's connect() uses this to
 * decide whether an outbound connection rides lwIP or the legacy  stack. */
int orch_lwip_egress_up(void) { return g_oeg_up; }

/* ================================================================== */
/* Egress session API · the SOCKET DEMUX backend.                     */
/*                                                                    */
/* lucas routes an OUTBOUND connect()/send()/recv()/close() through   */
/* these when lwIP egress is up; INBOUND deception stays on the      */
/* stack.  Each session owns an lwIP PCB + a byte ring the recv       */
/* callback fills, drained by orch_lwip_egress_recv.  Single-threaded */
/* (orch), so no locking; the pump is the busy-poll (IRQ throughput   */
/* is the separate follow-up).                                        */
/* ================================================================== */
#define OEG_SESS_MAX   8
#define OEG_SESS_RING  65536u            /* per-session RX ring (power of two) */
typedef struct {
    struct tcp_pcb *pcb;
    int             state;               /* 0 connecting · 1 established · 2 closed/error */
    int             peer_fin;            /* peer sent FIN (drain ring, then EOF) */
    int             in_use;
    int             fd_refs;             /* descriptores que la nombran (dup/fork/pidfd_getfd) · 0 vale como 1 · ver tcp_conn.fd_refs */
    uint32_t        head, tail;          /* ring producer/consumer (mod OEG_SESS_RING) */
    uint8_t         ring[OEG_SESS_RING];
} oeg_session_t;
static oeg_session_t g_oeg_sess[OEG_SESS_MAX];

static inline uint32_t oeg_ring_used(const oeg_session_t *s){ return s->head - s->tail; }

/* One pump step.  If the 2nd NIC's IRQ is wired, BLOCK on its Notification so the
 * vCPU idles and QEMU's iothread gets the host CPU → inbound frames DMA in at line
 * rate (the throughput fix).  handle_irq reads the device ISR (deasserts level
 * INTx) + drains RX/TX; re-arm via IRQHandler_Ack.  No IRQ → busy-poll fallback.
 * Relies on immediate ACKs (oeg_sess_recv → tcp_output) so RX keeps flowing and the
 * blocking Wait keeps waking; an idle connection is the residual hang risk that a
 * timer-bound notification would close. */
static void oeg_pump_step(void)
{
    /* TIMER-BOUND blocking pump.  Block on the notification that BOTH the GSI-10 RX
     * IRQ and the PIT tick (~100 Hz, GSI 2) signal: the vCPU idles → QEMU's iothread
     * runs → RX lands at line rate (wakes measured 3-18 ms), AND the PIT guarantees
     * a wake at least every ~10 ms so raw_poll/complete_tx runs regularly — reclaims
     * the TX ring, keeps ACKs flowing, so it never deadlocks on a full TX ring (the
     * ~68 KB stall a pure RX-only blocking-Wait hit).  handle_irq reads the device
     * ISR (deasserts the level RX INTx) + raw_poll; then Ack both IRQs (RX is level,
     * PIT is edge — both need Ack to re-arm).  Falls back to busy-poll if the timer-
     * bound notification wasn't wired (no PIT). */
    extern sot_cap_t orch_lwip_irq_ntf(void);
    extern sot_cap_t orch_lwip_irq_handler(void);
    extern sot_cap_t orch_lwip_pit_handler(void);
    sot_cap_t ntf = orch_lwip_irq_ntf();
    sot_cap_t pit = orch_lwip_pit_handler();
    if (ntf != 0 && pit != 0) {
        sot_word_t badge = 0;
        sot_wait(ntf, &badge);                   /* wakes on RX IRQ (0x100) OR PIT tick (0x200) */
        (void)oeg_in((uint16_t)(g_oeg_nic.io_base + VIO_ISR), 1);   /* reading the ISR deasserts the level interrupt */
        oeg_nic_poll(&g_oeg_nic);
        sys_check_timeouts();
        sot_cap_t h = orch_lwip_irq_handler();
        if (h)   sot_irq_ack(h);          /* re-arm the level RX IRQ */
        sot_irq_ack(pit);                 /* re-arm the edge PIT tick */
    } else {
        orch_lwip_egress_poll();                  /* no timer wired → busy-poll */
    }
}

static err_t oeg_sess_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    oeg_session_t *s = (oeg_session_t *)arg;
    if (err != ERR_OK) { if (s) s->state = 2; if (p) pbuf_free(p); return ERR_OK; }
    if (p == NULL) { if (s) s->peer_fin = 1; return ERR_OK; }   /* peer half-closed */
    /* BACKPRESSURE · accept the segment ONLY if the whole pbuf fits in the ring.
     * If not, return ERR_MEM WITHOUT freeing or tcp_recved → lwIP keeps the pbuf
     * and redelivers it once recv() has drained the ring.  Dropping overflow +
     * tcp_recved'ing the full segment (the old behaviour) advanced the window past
     * bytes we discarded → stream corruption + a hard stall at one ring-fill (~64
     * KB).  With backpressure the advertised window tracks ring space, so the peer
     * never overruns us. */
    (void)pcb;
    /* FLOW CONTROL · buffer the segment but DO NOT tcp_recved here — the window is
     * reopened by orch_lwip_egress_recv as it actually DRAINS the ring, so the
     * advertised window tracks ring free space and the peer can never overrun the
     * ring (no drop, no double-free of refused pbufs).  The ring (64 KiB) ≥ TCP_WND
     * (35 KiB), so a full window always fits; ERR_MEM is a defensive backstop. */
    if ((OEG_SESS_RING - oeg_ring_used(s)) < p->tot_len)
        return ERR_MEM;            /* shouldn't happen given window ≤ ring · retry later */
    for (struct pbuf *q = p; q; q = q->next) {
        const uint8_t *src = (const uint8_t *)q->payload;
        for (uint16_t i = 0; i < q->len; ++i)
            s->ring[s->head++ & (OEG_SESS_RING - 1)] = src[i];
    }
    pbuf_free(p);
    return ERR_OK;
}

static err_t oeg_sess_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)pcb;
    oeg_session_t *s = (oeg_session_t *)arg;
    if (s) s->state = (err == ERR_OK) ? 1 : 2;
    return ERR_OK;
}

static void oeg_sess_err(void *arg, err_t err)
{
    (void)err;
    oeg_session_t *s = (oeg_session_t *)arg;
    if (s) { s->state = 2; s->pcb = NULL; }   /* lwIP already freed the pcb */
}

/* connect START → tcp_new + tcp_connect, return an opaque session handle in the
 * CONNECTING state (s->state==0) WITHOUT blocking.  A non-blocking client (apt's
 * http method SetNonBlock(true)s then connect()s expecting EINPROGRESS) drives the
 * handshake via poll(POLLOUT)/getsockopt — see orch_lwip_egress_poll_out/so_error.
 * addr_be/port_be are network byte order (as lucas already has them). */
void *orch_lwip_egress_connect_start(uint32_t addr_be, uint16_t port_be)
{
    if (!g_oeg_up) return NULL;
    oeg_session_t *s = NULL;
    for (int i = 0; i < OEG_SESS_MAX; ++i) if (!g_oeg_sess[i].in_use) { s = &g_oeg_sess[i]; break; }
    if (!s) { printf("[lwip-egress] no free session slot\n"); return NULL; }
    memset(s, 0, sizeof(*s));
    s->in_use = 1;
    s->pcb = tcp_new();
    if (!s->pcb) { s->in_use = 0; return NULL; }
    tcp_arg(s->pcb, s);
    tcp_recv(s->pcb, oeg_sess_recv);
    tcp_err(s->pcb, oeg_sess_err);
    ip4_addr_t dst; dst.addr = addr_be;            /* lwIP ip4 stores network order */
    if (tcp_connect(s->pcb, &dst, lwip_ntohs(port_be), oeg_sess_connected) != ERR_OK) {
        tcp_abort(s->pcb); s->in_use = 0; return NULL;
    }
    /* Drive the handshake with the IRQ-pump RIGHT HERE (same mechanism the blocking
     * connect uses — and which apk connects fast through) until ESTABLISHED or a
     * short bound.  Leaving the SYN to the first poll_out pump (which only runs after
     * the client's fcntl()+pselect6 gap) let the SYN-ACK go unprocessed → lwIP's
     * 1s/3s/6s SYN-retransmit backoff → connect resolved ~50 s late, tripping apt's
     * method watchdog (it abandons the URI: "Ign … InRelease").  Bounded so a genuinely
     * slow/real connect still returns promptly as EINPROGRESS (poll_out finishes it). */
    for (int i = 0; i < 400 && s->state == 0; ++i) oeg_pump_step();
    return s;                          /* state 1 = already established · 0 = EINPROGRESS */
}

/* connect (blocking) → start + pump until established/failed.  For a blocking
 * socket (apk's HTTP client) connect() must not return until ESTABLISHED. */
void *orch_lwip_egress_connect(uint32_t addr_be, uint16_t port_be)
{
    oeg_session_t *s = orch_lwip_egress_connect_start(addr_be, port_be);
    if (!s) return NULL;
    /* Pump until established/failed (blocks on the RX IRQ → the SYN-ACK wakes it). */
    for (long i = 0; i < 2000000L && s->state == 0; ++i) oeg_pump_step();
    if (s->state != 1) { if (s->pcb) tcp_abort(s->pcb); s->in_use = 0; return NULL; }
    return s;
}

/* poll(POLLOUT) on a connecting/connected lwIP-egress fd: pump the handshake until
 * it resolves, then report WRITABLE once established (or failed → writable so the
 * client's getsockopt(SO_ERROR) reads the error).  This is where a non-blocking
 * client's WaitFd(write)/select-for-connect blocks. */
int orch_lwip_egress_poll_out(void *handle)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return 1;
    for (long i = 0; i < 2000000L && s->state == 0; ++i) oeg_pump_step();
    return (s->state != 0) ? 1 : 0;
}

/* SO_ERROR for a lwIP-egress fd · 0 = connected/connecting-ok, ECONNREFUSED(111) =
 * the connect failed.  Pumps a bounded bit so a just-issued non-blocking connect
 * resolves before the client checks. */
int orch_lwip_egress_so_error(void *handle)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return 9 /*EBADF*/;
    for (long i = 0; i < 2000000L && s->state == 0; ++i) oeg_pump_step();
    return (s->state == 2) ? 111 /*ECONNREFUSED*/ : 0;
}

/* send → tcp_write + flush; pumps briefly so the peer ACK is processed. */
int64_t orch_lwip_egress_send(void *handle, const uint8_t *buf, uint32_t len)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use || s->state != 1 || !s->pcb) return -1;
    if (len == 0) return 0;
    uint32_t snd = tcp_sndbuf(s->pcb);
    if (len > snd) len = snd;                       /* bounded by the send window */
    if (len == 0) { for (int i = 0; i < 100000 && tcp_sndbuf(s->pcb) == 0; ++i) orch_lwip_egress_poll();
                    len = tcp_sndbuf(s->pcb); if (len == 0) return 0; }
    if (tcp_write(s->pcb, buf, (u16_t)len, TCP_WRITE_FLAG_COPY) != ERR_OK) return -1;
    tcp_output(s->pcb);   /* on the wire now; recv()'s blocking pump handles the reply */
    return (int64_t)len;
}

/* recv → drain the ring.  nonblock: return -11 (EAGAIN) immediately when no data
 * (a non-blocking event-loop client like apt's http method reads expecting EAGAIN
 * before it writes its request — a blocking recv would hang it).  blocking: pump
 * the RX IRQ until data / peer close.  0 = peer EOF, >0 = bytes, -11 = EAGAIN. */
int64_t orch_lwip_egress_recv(void *handle, uint8_t *buf, uint32_t len, int nonblock)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return -1;
    if (nonblock) {
        if (oeg_ring_used(s) == 0)
            /* EOF only on a real peer FIN / failed conn; EAGAIN while connecting
             * (state==0) or established-with-no-data-yet (state==1). */
            return (s->peer_fin || s->state == 2) ? 0 : -11 /*EAGAIN*/;
        /* else fall through and drain what's buffered */
    } else {
        /* Block on the RX IRQ until data arrives / peer closes (vCPU idles → QEMU
         * delivers at line rate).  Generous bound so a momentary gap isn't EOF. */
        for (long i = 0; i < 2000000L && oeg_ring_used(s) == 0 && !s->peer_fin && s->state == 1; ++i)
            oeg_pump_step();
    }
    uint32_t avail = oeg_ring_used(s);
    if (avail == 0) return 0;                        /* EOF (peer FIN / closed) */
    uint32_t n = (len < avail) ? len : avail;
    if (n > 0xFFFFu) n = 0xFFFFu;   /* tcp_recved takes a u16_t · drain ≤ 64 KiB per call */
    for (uint32_t i = 0; i < n; ++i) buf[i] = s->ring[s->tail++ & (OEG_SESS_RING - 1)];
    /* Reopen the receive window for exactly what we drained (deferred from the recv
     * callback) → the advertised window = ring free space → flow control, no overrun.
     * Flush the window-update ACK so the peer resumes promptly. */
    if (s->pcb) { tcp_recved(s->pcb, (u16_t)n); tcp_output(s->pcb); }
    return (int64_t)n;
}

/* poll(POLLIN) readiness for an lwIP-egress fd — a CHEAP, NON-pumping check (must
 * not block: it runs in the poll/select readiness scan, including for POLLOUT-only
 * polls).  readable = buffered data, a peer FIN, or a closed/failed conn — NOT while
 * still connecting (state==0).  The actual RX drive (pumping lwIP to receive the
 * response) happens in lucas_egress_poll_pump, which only blocks when the client is
 * waiting to READ. */
int orch_lwip_egress_poll_in(void *handle)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return 1;                  /* error → readable (recv yields -1) */
    return (oeg_ring_used(s) > 0 || s->peer_fin || s->state == 2) ? 1 : 0;
}

/* One non-blocking lwIP RX/TX drive step for an egress session (for the poll pump's
 * loop — drives the wire without the IRQ-blocking oeg_pump_step). */
void orch_lwip_egress_pump_once(void *handle)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return;
    orch_lwip_egress_poll();   /* raw_poll: complete_tx (flush queued GET) + RX + timers */
}

/* Otro descriptor pasa a nombrar la sesion (dup/fork/pidfd_getfd): el close de uno solo no la cierra. */
void orch_lwip_egress_addref(void *handle)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return;
    s->fd_refs = s->fd_refs ? s->fd_refs + 1 : 2;
}

void orch_lwip_egress_close(void *handle)
{
    oeg_session_t *s = (oeg_session_t *)handle;
    if (!s || !s->in_use) return;
    if (s->fd_refs > 1) { s->fd_refs--; return; }     /* quedan otros fds sobre la misma sesion */
    if (s->pcb) {
        tcp_arg(s->pcb, NULL); tcp_recv(s->pcb, NULL); tcp_err(s->pcb, NULL);
        if (tcp_close(s->pcb) != ERR_OK) tcp_abort(s->pcb);
        for (int i = 0; i < 50000; ++i) orch_lwip_egress_poll();   /* flush the FIN */
    }
    s->in_use = 0;
}

/* ------------------------------------------------------------------ */
/* Self-test · raw-API GET to the host (10.0.2.2:8099, the local harness        */
/* server) over lwIP.  Proves the mature stack completes an egress download     */
/* that the  stack stalled on.  Logs total bytes received.                     */
/* ------------------------------------------------------------------ */
/* Exercises the SESSION API (connect/send/recv/close) — the exact path lucas's
 * socket demux uses — so a green run proves the demux backend end to end. */
void orch_lwip_egress_test(void)
{
    if (!g_oeg_up) return;
    ip4_addr_t dst; IP4_ADDR(&dst, 10, 0, 2, 2);   /* dst.addr is network order */
    printf("[lwip-egress] TEST · session connect 10.0.2.2:8099 (APKINDEX)\n");
    void *s = orch_lwip_egress_connect(dst.addr, PP_HTONS(8099));
    if (!s) { printf("[lwip-egress] session connect FAILED\n"); return; }
    printf("[lwip-egress] session established · sending GET\n");
    static const char req[] =
        "GET /alpine/v3.20/main/x86_64/APKINDEX.tar.gz HTTP/1.0\r\nHost: 10.0.2.2\r\n\r\n";
    if (orch_lwip_egress_send(s, (const uint8_t *)req, sizeof(req) - 1) < 0) {
        printf("[lwip-egress] session send FAILED\n"); orch_lwip_egress_close(s); return;
    }
    uint32_t total = 0, logged = 0;
    static uint8_t rxb[4096];
    uint64_t t0 = __builtin_ia32_rdtsc();
    for (;;) {
        int64_t n = orch_lwip_egress_recv(s, rxb, sizeof(rxb), 0 /*blocking*/);
        if (n <= 0) break;                    /* 0 = EOF · <0 = error */
        total += (uint32_t)n;
        if (total - logged >= 65536) { logged = total;
            printf("[lwip-egress] session download · %u bytes\n", (unsigned)total); }
    }
    uint64_t ms = (__builtin_ia32_rdtsc() - t0) / g_oeg_tsc_per_ms;
    if (ms == 0) ms = 1;
    printf("[lwip-egress] *** DONE · total=%u bytes · %lu ms · %lu KB/s ***\n",
           (unsigned)total, (unsigned long)ms, (unsigned long)((uint64_t)total / ms));  /* B/ms = KB/s */
    orch_lwip_egress_close(s);
}
