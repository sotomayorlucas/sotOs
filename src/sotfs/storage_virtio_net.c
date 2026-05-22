/*
 * sotOs · sotNet-β-1 · virtio-net PCI discovery.
 * sotOs · sotNet-β-2 · virtio-net device init + RX/TX virtqueue setup.
 *
 * β-1: Walks PCI bus 0 looking for vendor=0x1AF4 device=0x1000 (legacy)
 * or device=0x1041 (modern).  Records BAR0 + IRQ line for later
 * phases (virtqueue setup, raw frame TX/RX, IP stack).
 *
 * β-2: virtio_net_init_queues() sets up the device (Reset → ACK → DRIVER
 * → feature negotiation skip → DRIVER_OK), reads the MAC address from
 * config space (6 bytes at BAR0 + 0x14), allocates frames for RX queue
 * (queue 0) and TX queue (queue 1), and populates the RX queue with empty
 * buffers ready to receive frames.
 *
 * -------------------------------------------------------------------------
 * Legacy virtio-net I/O port layout (relative to iobase = BAR0 & ~3):
 *
 *   0x00  32  Device Features
 *   0x04  32  Guest Features
 *   0x08  32  Queue Address (PFN = phys >> 12)
 *   0x0C  16  Queue Size
 *   0x0E  16  Queue Select
 *   0x10  16  Queue Notify
 *   0x12   8  Device Status
 *   0x13   8  ISR Status
 *   0x14   6  MAC address (6 bytes, feature-gated but default in QEMU)
 *
 * Queues: 0 = RX, 1 = TX, 2 = control (skip).
 *
 * DMA virtual address range: 0x2A000000-0x2B000000.
 * Beyond virtio-blk's range (0x29000000-0x2A000000).
 *
 * Two-phase frame allocation pattern (same as virtio-blk Phase 2c):
 *   Phase A: allocate ALL frames (no mapping) → contiguous paddrs.
 *   Phase B: map ALL frames into orch's address space.
 * -------------------------------------------------------------------------
 */
#include <sel4/sel4.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sel4utils/mapping.h>      /* sel4utils_map_page */
#include <sel4utils/process.h>      /* SEL4UTILS_PD_SLOT */
#include <vka/vka.h>
#include <vka/object.h>

extern uint32_t sotos_pci_config_read32(uint8_t bus, uint8_t dev,
                                         uint8_t func, uint8_t off);
extern seL4_CPtr orch_get_io_port_cap(void);
extern vka_t    *orch_vka(void);

#define VIRTIO_VENDOR_ID    0x1AF4
#define VIRTIO_NET_LEGACY   0x1000
#define VIRTIO_NET_MODERN   0x1041

static struct {
    int found;
    uint8_t bus, dev, func;
    uint16_t vendor, device;
    uint32_t bar0;
} g_virtio_net = { 0 };

int virtio_net_probe(void) {
    printf("[virtio-net] probing PCI bus 0 for vendor=0x%X device=0x%X/0x%X...\n",
           VIRTIO_VENDOR_ID, VIRTIO_NET_LEGACY, VIRTIO_NET_MODERN);
    for (int dev = 0; dev < 32; ++dev) {
        for (int func = 0; func < 8; ++func) {
            uint32_t vd = sotos_pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0);
            if ((vd & 0xFFFF) == 0xFFFF) continue;
            uint16_t vendor = vd & 0xFFFF;
            uint16_t device = (vd >> 16) & 0xFFFF;
            if (vendor != VIRTIO_VENDOR_ID) continue;
            if (device != VIRTIO_NET_LEGACY && device != VIRTIO_NET_MODERN) continue;
            uint32_t bar0 = sotos_pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0x10);
            g_virtio_net.found  = 1;
            g_virtio_net.bus    = 0;
            g_virtio_net.dev    = (uint8_t)dev;
            g_virtio_net.func   = (uint8_t)func;
            g_virtio_net.vendor = vendor;
            g_virtio_net.device = device;
            g_virtio_net.bar0   = bar0;
            printf("[virtio-net] FOUND at 0:%d.%d · BAR0=0x%X · type=%s\n",
                   dev, func, bar0,
                   device == VIRTIO_NET_LEGACY ? "legacy" : "modern");
            return 0;
        }
    }
    printf("[virtio-net] no virtio-net found\n");
    return -1;
}

int virtio_net_present(void) { return g_virtio_net.found; }
uint32_t virtio_net_bar0(void) { return g_virtio_net.bar0; }

/* =========================================================================
 * sotNet-β-2 · virtio-net init + RX/TX virtqueue setup
 * =========================================================================*/

/* DMA virtual address range for virtio-net: 0x2A000000-0x2B000000.
 * Virtio-blk occupies 0x29000000-0x2A000000 (4 frames × 4 KiB = 16 KiB). */
#define VNET_DMA_BASE  0x2A000000UL

/* Queue parameters.
 * VNET_QUEUE_SIZE: number of descriptors we use (device may report larger). */
#define VNET_QUEUE_SIZE    8
#define VNET_RX_BUF_BYTES  1536   /* max ethernet frame + virtio_net_hdr */
#define VNET_NUM_RX_BUFS   4

/* Total DMA frames:
 *   [0]       RX queue page  (descriptors + avail ring + used ring · fits in 1 page for Q=8)
 *   [1]       TX queue page  (descriptors + avail ring + used ring)
 *   [2]       TX scratch buffer (1 page, used in β-3)
 *   [3..6]    RX receive buffers (VNET_NUM_RX_BUFS = 4 pages)
 */
#define VNET_FRAME_RX_QUEUE   0
#define VNET_FRAME_TX_QUEUE   1
#define VNET_FRAME_TX_BUF     2
#define VNET_FRAME_RX_BUF0    3
#define VNET_TOTAL_FRAMES     (3 + VNET_NUM_RX_BUFS)   /* = 7 */

static vka_object_t  g_vnet_objs[VNET_TOTAL_FRAMES];
static uintptr_t     g_vnet_paddrs[VNET_TOTAL_FRAMES];
static void         *g_vnet_vaddrs[VNET_TOTAL_FRAMES];

/* Convenient accessor pointers set after mapping. */
static void     *g_vn_rx_queue_vaddr = NULL;
static uintptr_t g_vn_rx_queue_paddr = 0;
static void     *g_vn_tx_queue_vaddr = NULL;
static uintptr_t g_vn_tx_queue_paddr = 0;

/* I/O helpers bound to virtio-net iobase. */
static uint16_t g_vn_iobase = 0;
static uint8_t  g_vn_mac[6] = {0};

static void vn_out8(uint16_t off, uint8_t v) {
    seL4_X86_IOPort_Out8(orch_get_io_port_cap(), (uint16_t)(g_vn_iobase + off), v);
}
static void vn_out16(uint16_t off, uint16_t v) {
    seL4_X86_IOPort_Out16(orch_get_io_port_cap(), (uint16_t)(g_vn_iobase + off), v);
}
static void vn_out32(uint16_t off, uint32_t v) {
    seL4_X86_IOPort_Out32(orch_get_io_port_cap(), (uint16_t)(g_vn_iobase + off), v);
}
static uint8_t vn_in8(uint16_t off) {
    seL4_X86_IOPort_In8_t r = seL4_X86_IOPort_In8(orch_get_io_port_cap(),
                                                    (uint16_t)(g_vn_iobase + off));
    return r.error ? 0xFFu : (uint8_t)r.result;
}
static uint16_t vn_in16(uint16_t off) {
    seL4_X86_IOPort_In16_t r = seL4_X86_IOPort_In16(orch_get_io_port_cap(),
                                                      (uint16_t)(g_vn_iobase + off));
    return r.error ? 0xFFFFu : (uint16_t)r.result;
}

/* Virtqueue descriptor flags. */
#define VIRTQ_DESC_F_WRITE 2u

/* Virtqueue descriptor (same struct as virtio-blk). */
typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} __attribute__((packed)) vnet_desc_t;

/* -----------------------------------------------------------------------
 * virtio_net_init_queues
 * -----------------------------------------------------------------------
 * Two-phase DMA frame setup (mirrors virtio-blk Phase 2c pattern):
 *   Phase A: allocate ALL frames (no mapping) → paddrs captured.
 *   Phase B: map ALL frames into orch's virtual address space.
 * Then configure device registers + DRIVER_OK.
 * ----------------------------------------------------------------------- */
int virtio_net_init_queues(void)
{
    if (!g_virtio_net.found) {
        printf("[virtio-net] init_queues: device not found · skipping\n");
        return -1;
    }
    if (orch_get_io_port_cap() == 0) {
        printf("[virtio-net] init_queues: no IOPort cap · skipping\n");
        return -1;
    }

    g_vn_iobase = (uint16_t)(g_virtio_net.bar0 & 0xFFFCu);
    printf("[virtio-net] init_queues · iobase=0x%X\n", (unsigned)g_vn_iobase);

    /* Reset + ACK + DRIVER. */
    vn_out8(0x12, 0);
    vn_out8(0x12, 1 | 2);

    /* Skip feature negotiation · minimal, no GSO, no checksum offload. */
    vn_out32(0x04, 0);

    /* Read MAC address from config space (offset 0x14, 6 bytes).
     * VIRTIO_NET_F_MAC is set by default in QEMU so this is always valid. */
    for (int i = 0; i < 6; ++i) g_vn_mac[i] = vn_in8((uint16_t)(0x14 + i));
    printf("[virtio-net] MAC = %02x:%02x:%02x:%02x:%02x:%02x\n",
           g_vn_mac[0], g_vn_mac[1], g_vn_mac[2],
           g_vn_mac[3], g_vn_mac[4], g_vn_mac[5]);

    vka_t *vka = orch_vka();

    /* Phase A: Allocate ALL frames in one batch before ANY mapping.
     * Prevents PT-object allocations from interleaving with frame
     * allocations and breaking contiguity / paddr expectations. */
    for (int i = 0; i < VNET_TOTAL_FRAMES; ++i) {
        int err = vka_alloc_frame(vka, seL4_PageBits, &g_vnet_objs[i]);
        if (err) {
            printf("[virtio-net] vka_alloc_frame[%d] failed (err=%d)\n", i, err);
            return -1;
        }
        seL4_X86_Page_GetAddress_t pa = seL4_X86_Page_GetAddress(g_vnet_objs[i].cptr);
        if (pa.error) {
            printf("[virtio-net] Page_GetAddress[%d] failed (err=%d)\n", i, pa.error);
            return -1;
        }
        g_vnet_paddrs[i] = (uintptr_t)pa.paddr;
    }

    /* Phase B: Map ALL frames into orch's address space. */
    uintptr_t vaddr = VNET_DMA_BASE;
    for (int i = 0; i < VNET_TOTAL_FRAMES; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS];
        int npaging = VSPACE_MAP_PAGING_OBJECTS;
        int err = sel4utils_map_page(vka,
                                      SEL4UTILS_PD_SLOT,
                                      g_vnet_objs[i].cptr,
                                      (void *)vaddr,
                                      seL4_AllRights,
                                      1 /* cacheable */,
                                      paging, &npaging);
        if (err) {
            printf("[virtio-net] map_page[%d] @0x%lx failed (err=%d)\n",
                   i, (unsigned long)vaddr, err);
            return -1;
        }
        g_vnet_vaddrs[i] = (void *)vaddr;
        memset((void *)vaddr, 0, 4096);
        vaddr += 4096;
    }

    /* Set up convenience pointers. */
    g_vn_rx_queue_vaddr = g_vnet_vaddrs[VNET_FRAME_RX_QUEUE];
    g_vn_rx_queue_paddr = g_vnet_paddrs[VNET_FRAME_RX_QUEUE];
    g_vn_tx_queue_vaddr = g_vnet_vaddrs[VNET_FRAME_TX_QUEUE];
    g_vn_tx_queue_paddr = g_vnet_paddrs[VNET_FRAME_TX_QUEUE];

    /* -----------------------------------------------------------------------
     * RX queue (queue 0) setup.
     * Select queue, read reported size, populate descriptors with empty
     * receive buffers and publish them in the available ring.
     * ----------------------------------------------------------------------- */
    vn_out16(0x0E, 0);  /* Queue Select 0 = RX */
    uint16_t qs_rx = vn_in16(0x0C);
    printf("[virtio-net] RX queue size = %u (using %d entries)\n",
           (unsigned)qs_rx, VNET_NUM_RX_BUFS);
    if (qs_rx < VNET_NUM_RX_BUFS) {
        printf("[virtio-net] RX queue too small (%u < %d)\n",
               (unsigned)qs_rx, VNET_NUM_RX_BUFS);
        return -1;
    }

    /* Fill descriptor table: each descriptor points at one RX buffer page. */
    vnet_desc_t *rx_descs = (vnet_desc_t *)g_vn_rx_queue_vaddr;
    for (int i = 0; i < VNET_NUM_RX_BUFS; ++i) {
        rx_descs[i].addr  = (uint64_t)g_vnet_paddrs[VNET_FRAME_RX_BUF0 + i];
        rx_descs[i].len   = VNET_RX_BUF_BYTES;
        rx_descs[i].flags = VIRTQ_DESC_F_WRITE;  /* device writes into buffer */
        rx_descs[i].next  = 0;
    }

    /* Available ring layout (at queue_vbase + VNET_QUEUE_SIZE * sizeof(vnet_desc_t)):
     *   uint16 flags       [0]
     *   uint16 idx         [1]
     *   uint16 ring[Q]     [2 .. 2+Q-1]
     */
    uint16_t *rx_avail = (uint16_t *)((uint8_t *)g_vn_rx_queue_vaddr +
                                       VNET_QUEUE_SIZE * sizeof(vnet_desc_t));
    for (int i = 0; i < VNET_NUM_RX_BUFS; ++i) {
        rx_avail[2 + i] = (uint16_t)i;
    }
    __asm__ volatile("" ::: "memory");
    rx_avail[1] = (uint16_t)VNET_NUM_RX_BUFS;

    /* Write RX queue PFN to device. */
    vn_out32(0x08, (uint32_t)(g_vn_rx_queue_paddr >> 12));
    printf("[virtio-net] RX queue · paddr=0x%lx · %d bufs published\n",
           (unsigned long)g_vn_rx_queue_paddr, VNET_NUM_RX_BUFS);

    /* -----------------------------------------------------------------------
     * TX queue (queue 1) setup.
     * Select queue, read size, write PFN.  No descriptors published yet
     * (TX happens in β-3).
     * ----------------------------------------------------------------------- */
    vn_out16(0x0E, 1);  /* Queue Select 1 = TX */
    uint16_t qs_tx = vn_in16(0x0C);
    printf("[virtio-net] TX queue size = %u\n", (unsigned)qs_tx);
    vn_out32(0x08, (uint32_t)(g_vn_tx_queue_paddr >> 12));

    /* DRIVER_OK: device is live. */
    vn_out8(0x12, 1 | 2 | 4);
    printf("[virtio-net] init done · DRIVER_OK set\n");
    return 0;
}
