/*
 * sotOs · sotNet-β-1 · virtio-net PCI discovery.
 *
 * Walks PCI bus 0 looking for vendor=0x1AF4 device=0x1000 (legacy)
 * or device=0x1041 (modern).  Records BAR0 + IRQ line for later
 * phases (virtqueue setup, raw frame TX/RX, IP stack).
 */
#include <sel4/sel4.h>
#include <stdint.h>
#include <stdio.h>

extern uint32_t sotos_pci_config_read32(uint8_t bus, uint8_t dev,
                                         uint8_t func, uint8_t off);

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
