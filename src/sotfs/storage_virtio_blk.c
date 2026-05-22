/*
 * sotOs · sotFS-γ Phase 2b · virtio-blk PCI discovery.
 *
 * Walks PCI bus 0 reading vendor/device IDs via legacy config-space
 * access through I/O ports 0xCF8 (CONFIG_ADDRESS) and 0xCFC
 * (CONFIG_DATA).  Identifies the virtio-blk device (vendor 0x1AF4,
 * device 0x1001 legacy / 0x1042 modern).
 *
 * Phase 2c uses the discovered BARs to set up the virtqueue.
 * Phase 2d swaps the WAL's RAM backend for this driver.
 *
 * Security note: the IOPort cap used here covers the FULL port range
 * (0x0000-0xFFFF).  TODO Phase 2c: tighten to sub-range 0xCF8-0xCFF
 * (PCI config space) + the virtio device's own I/O ports once BAR0
 * is known.  Documented as a future improvement.
 */
#include <sel4/sel4.h>
#include <stdint.h>
#include <stdio.h>

extern seL4_CPtr orch_get_io_port_cap(void);

#define PCI_CONFIG_ADDRESS  0xCF8u
#define PCI_CONFIG_DATA     0xCFCu

#define VIRTIO_VENDOR_ID    0x1AF4u
#define VIRTIO_BLK_LEGACY   0x1001u
#define VIRTIO_BLK_MODERN   0x1042u

static uint32_t pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    uint32_t addr = (uint32_t)(
        (1u << 31)
      | ((uint32_t)bus  << 16)
      | ((uint32_t)dev  << 11)
      | ((uint32_t)func <<  8)
      | ((uint32_t)off  & 0xFCu)
    );
    seL4_CPtr cap = orch_get_io_port_cap();
    if (cap == 0) return 0xFFFFFFFFu;
    seL4_X86_IOPort_Out32(cap, PCI_CONFIG_ADDRESS, addr);
    seL4_X86_IOPort_In32_t r = seL4_X86_IOPort_In32(cap, PCI_CONFIG_DATA);
    if (r.error) return 0xFFFFFFFFu;
    return r.result;
}

static struct {
    int     found;
    uint8_t bus, dev, func;
    uint16_t vendor, device;
    uint32_t bar0;
} g_virtio_blk = { 0, 0, 0, 0, 0, 0, 0 };

int virtio_blk_probe(void)
{
    printf("[virtio-blk] probing PCI bus 0 for virtio-blk (vendor=0x%X)...\n",
           VIRTIO_VENDOR_ID);
    int candidates = 0;
    /* Quick scan · bus 0 only · 32 devices × 8 functions.  Most modern QEMU
     * puts virtio-blk-pci at bus 0 device 3-5 depending on other PCI devices. */
    for (int dev = 0; dev < 32; ++dev) {
        for (int func = 0; func < 8; ++func) {
            uint32_t vd = pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0);
            if ((vd & 0xFFFFu) == 0xFFFFu) continue;   /* no device */
            uint16_t vendor = (uint16_t)(vd & 0xFFFFu);
            uint16_t device = (uint16_t)((vd >> 16) & 0xFFFFu);
            if (vendor == VIRTIO_VENDOR_ID) {
                ++candidates;
                printf("[virtio-blk] candidate 0:%d.%d · vendor=0x%X device=0x%X\n",
                       dev, func, vendor, device);
                if (device == VIRTIO_BLK_LEGACY || device == VIRTIO_BLK_MODERN) {
                    uint32_t bar0 = pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0x10);
                    g_virtio_blk.found  = 1;
                    g_virtio_blk.bus    = 0;
                    g_virtio_blk.dev    = (uint8_t)dev;
                    g_virtio_blk.func   = (uint8_t)func;
                    g_virtio_blk.vendor = vendor;
                    g_virtio_blk.device = device;
                    g_virtio_blk.bar0   = bar0;
                    printf("[virtio-blk] FOUND at 0:%d.%d · BAR0=0x%X · type=%s\n",
                           dev, func, bar0,
                           device == VIRTIO_BLK_LEGACY ? "legacy" : "modern");
                    return 0;
                }
            }
        }
    }
    printf("[virtio-blk] no virtio-blk found · %d virtio candidates total\n", candidates);
    return -1;
}

int virtio_blk_present(void) { return g_virtio_blk.found; }
uint32_t virtio_blk_bar0(void) { return g_virtio_blk.bar0; }
