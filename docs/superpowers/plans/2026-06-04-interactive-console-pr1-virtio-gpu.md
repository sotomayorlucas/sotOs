# Interactive Console — PR1: modern virtio-PCI transport + virtio-gpu bring-up — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring up a modern (virtio-1.0) virtio-PCI transport and a virtio-gpu driver so a sotOs boot can paint a framebuffer that appears live in a real QEMU window.

**Architecture:** A new reusable modern-virtio transport (`src/sotfs/virtio_pci_modern.c`) parses the device's `virtio_pci_cap` chain in PCI config space, maps its MMIO BARs into orch's vspace (TPM `vka_alloc_frame_at` pattern), negotiates `VIRTIO_F_VERSION_1`, and sets up split virtqueues (per-page frames, independent desc/avail/used addresses — no contiguous allocator needed). A virtio-gpu driver (`src/orch/virtio_gpu.c`) drives the controlq: GET_DISPLAY_INFO, RESOURCE_CREATE_2D, RESOURCE_ATTACH_BACKING (scatter-gather of per-page framebuffer frames), SET_SCANOUT, then per-present TRANSFER_TO_HOST_2D + RESOURCE_FLUSH. All gated on device presence so headless boots are unchanged.

**Tech Stack:** C, seL4 (vka/sel4utils, `seL4_X86_IOPort_*`, `seL4_X86_Page_GetAddress`), QEMU `virtio-gpu-pci`, virtio 1.0 spec.

**Scope note:** This is PR1 of a 4-PR M1 (see `docs/superpowers/specs/2026-06-04-sotos-interactive-console-design.md`). PR1 ends with a color test pattern visible in a live QEMU window. PR2 (text console), PR3 (Doom /dev/fb0 plane), PR4 (virtio-input) get their own plans after PR1 lands.

**Reference reality (read before starting):**
- PCI config read helper: `uint32_t sotos_pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)` — `src/sotfs/storage_virtio_blk.c:77`.
- IOPort cap accessor: `orch_get_io_port_cap()`; vka: `orch_vka()` — used in `src/sotfs/storage_virtio_net.c`.
- Frame alloc + map + paddr pattern: `vka_alloc_frame(vka, seL4_PageBits, &obj)` → `obj.cptr`; `sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, cptr, vaddr, rights, cacheable)`; `seL4_X86_Page_GetAddress(cptr).paddr` — `src/orch/tpm.c:477` + `storage_virtio_net.c:219`.
- Device-untyped delegation (to extend): `src/root/main.c:561-602` (currently TPM-only filter at 569-576).
- QEMU launch targets: `justfile` (all use `-display none`).
- Host unit-test pattern: `cc -I include <test.c> <src.c> -o /tmp/x && /tmp/x` — `justfile:361`, example `src/test/sotnet_fp_unit/`.

---

## File Structure

- **Create** `include/sotfs/virtio_modern.h` — structs, constants, and the transport API (consumed by gpu + future input).
- **Create** `src/sotfs/virtio_pci_modern.c` — the transport: cap parse, BAR map, feature/queue bring-up, submit/poll.
- **Create** `include/orch/virtio_gpu.h` — gpu driver API (`gpu_init`, `gpu_fb`, `gpu_flush`).
- **Create** `src/orch/virtio_gpu.c` — the gpu driver (controlq command protocol + framebuffer).
- **Create** `src/test/virtio_modern_unit/virtio_modern_unit.c` — host unit test for the pure cap-chain parser + BAR resolver.
- **Modify** `src/root/main.c` — delegate all device untypeds (not just TPM) so virtio BARs are mappable.
- **Modify** `src/orch/main.c` — call `gpu_init()` after bootstrap; on success paint a test pattern (PR1 deliverable).
- **Modify** `src/orch/CMakeLists.txt` and `src/sotfs/CMakeLists.txt` — add the new sources.
- **Modify** `justfile` — add the `run-interactive` target.

---

## Task 0: Scaffolding — header, CMake, run-interactive target, device-untyped delegation

**Files:**
- Create: `include/sotfs/virtio_modern.h`
- Create: `include/orch/virtio_gpu.h`
- Modify: `src/root/main.c:569-576`
- Modify: `justfile` (new target)
- Modify: `src/sotfs/CMakeLists.txt`, `src/orch/CMakeLists.txt`

- [ ] **Step 1: Create `include/sotfs/virtio_modern.h`** with the structs, constants, and API.

```c
#ifndef SOTFS_VIRTIO_MODERN_H
#define SOTFS_VIRTIO_MODERN_H
#include <stdint.h>
#include <stddef.h>

/* ---- PCI / virtio-pci-cap constants ---- */
#define VIRTIO_VENDOR_ID        0x1AF4
#define PCI_CAP_ID_VNDR         0x09        /* virtio caps are vendor-specific */
#define VIRTIO_PCI_CAP_COMMON_CFG  1
#define VIRTIO_PCI_CAP_NOTIFY_CFG  2
#define VIRTIO_PCI_CAP_ISR_CFG     3
#define VIRTIO_PCI_CAP_DEVICE_CFG  4

/* device_status bits */
#define VIRTIO_STATUS_ACKNOWLEDGE  1
#define VIRTIO_STATUS_DRIVER       2
#define VIRTIO_STATUS_DRIVER_OK    4
#define VIRTIO_STATUS_FEATURES_OK  8
#define VIRTIO_STATUS_FAILED       128
/* feature word 1, bit 0 = VIRTIO_F_VERSION_1 (overall bit 32) */
#define VIRTIO_F_VERSION_1_WORD1   (1u << 0)

/* virtqueue descriptor flags */
#define VIRTQ_DESC_F_NEXT   1
#define VIRTQ_DESC_F_WRITE  2

/* virtio_pci_common_cfg — MMIO layout (offsets within the COMMON BAR region). */
typedef volatile struct {
    uint32_t device_feature_select;
    uint32_t device_feature;
    uint32_t driver_feature_select;
    uint32_t driver_feature;
    uint16_t msix_config;
    uint16_t num_queues;
    uint8_t  device_status;
    uint8_t  config_generation;
    uint16_t queue_select;
    uint16_t queue_size;
    uint16_t queue_msix_vector;
    uint16_t queue_enable;
    uint16_t queue_notify_off;
    uint64_t queue_desc;
    uint64_t queue_driver;
    uint64_t queue_device;
} __attribute__((packed)) virtio_common_cfg_t;

/* split-virtqueue ring structs */
typedef struct { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; }
    __attribute__((packed)) vq_desc_t;
typedef struct { uint16_t flags; uint16_t idx; uint16_t ring[]; }
    __attribute__((packed)) vq_avail_t;
typedef struct { uint32_t id; uint32_t len; }
    __attribute__((packed)) vq_used_elem_t;
typedef struct { uint16_t flags; uint16_t idx; vq_used_elem_t ring[]; }
    __attribute__((packed)) vq_used_t;

/* A set-up virtqueue (per-page rings; addresses captured). */
typedef struct {
    uint16_t      qsz;
    vq_desc_t    *desc;     uintptr_t desc_pa;
    vq_avail_t   *avail;    uintptr_t avail_pa;
    vq_used_t    *used;     uintptr_t used_pa;
    volatile uint16_t *notify;   /* the MMIO notify doorbell for this queue */
    uint16_t      last_used;      /* driver's used-ring consumer cursor */
    uint16_t      free_head;      /* next free descriptor index (simple bump/free) */
} virtq_t;

/* A probed modern virtio device. */
typedef struct {
    int       found;
    uint8_t   bus, dev, func;
    virtio_common_cfg_t *common;          /* mapped COMMON cfg */
    volatile uint8_t    *notify_base;     /* mapped NOTIFY BAR region base */
    uint32_t  notify_off_multiplier;
    uint32_t  notify_cap_offset;          /* cap.offset of the NOTIFY region */
    volatile uint8_t    *device_cfg;      /* mapped DEVICE cfg (may be NULL) */
} virtio_dev_t;

/* One IN/OUT buffer for a descriptor chain. */
struct vio_buf { uintptr_t paddr; uint32_t len; int device_writable; };

/* ---- API ---- */
/* Probe the nth (0-based) device with the given modern device-id (e.g. 0x1050
 * for gpu). Returns 0 + fills *out on success, -1 if not found. Maps its BARs. */
int  virtio_modern_probe(uint16_t device_id, int nth, virtio_dev_t *out);

/* Reset + ACK/DRIVER + negotiate VIRTIO_F_VERSION_1 + FEATURES_OK. -1 on failure. */
int  virtio_modern_negotiate(virtio_dev_t *dev, uint64_t extra_features);

/* Allocate + program one split virtqueue (queue index qidx). -1 on failure. */
int  virtio_modern_setup_queue(virtio_dev_t *dev, int qidx, virtq_t *out);

/* Finish init: device_status |= DRIVER_OK. */
void virtio_modern_driver_ok(virtio_dev_t *dev);

/* Submit a descriptor chain (bufs[0..n-1]); kick the device; poll the used ring.
 * Returns 0 on completion, -1 on timeout. Single in-flight chain (PR1 is
 * request/response, no pipelining). */
int  virtio_modern_request(virtio_dev_t *dev, virtq_t *vq,
                           struct vio_buf *bufs, int n, uint32_t timeout_iters);

/* ---- pure helpers (host-unit-tested) ---- */
/* Walk the PCI capability list via read32(ctx,off) and resolve each virtio cap
 * region's absolute MMIO paddr. Fills the four region paddr/len/extra outs
 * (0 if a region is absent). Returns 0 if a COMMON region was found, else -1.
 * `read32` reads PCI config dword at byte offset `off` for the device. */
typedef uint32_t (*vpci_read32_fn)(void *ctx, uint8_t off);
typedef struct {
    uintptr_t common_pa;  uint32_t common_len;
    uintptr_t notify_pa;  uint32_t notify_len;  uint32_t notify_mult;
    uintptr_t isr_pa;     uint32_t isr_len;
    uintptr_t device_pa;  uint32_t device_len;
} vpci_caps_t;
int virtio_pci_parse_caps(vpci_read32_fn read32, void *ctx, vpci_caps_t *out);

#endif
```

- [ ] **Step 2: Create `include/orch/virtio_gpu.h`** (driver API).

```c
#ifndef ORCH_VIRTIO_GPU_H
#define ORCH_VIRTIO_GPU_H
#include <stdint.h>
/* Probe + set up scanout 0 backed by an internal framebuffer.
 * Returns 0 on success (interactive display available), -1 if no device
 * (headless boot — caller skips the whole interactive path). */
int      gpu_init(void);
/* The shared drawing surface (BGRX, stride bytes/row). NULL before gpu_init. */
uint8_t *gpu_fb(int *w, int *h, int *stride);
/* Transfer the dirty rect to host + flush to the display. */
void     gpu_flush(int x, int y, int w, int h);
#endif
```

- [ ] **Step 3: Delegate all device untypeds in root.** In `src/root/main.c`, replace the TPM-only device filter (lines 569-576) so EVERY device untyped is delegated (virtio BARs need their covering device untyped).

Replace:
```c
            if (is_device) {
                /* Only forward device untypeds that cover the TPM TIS frame. */
                uintptr_t end = paddr + ((uintptr_t)1u << size_bits);
                if (paddr <= TPM_TIS_PADDR && TPM_TIS_PADDR < end) {
                    delegate_anyway = 1;
                } else {
                    continue;
                }
            }
```
with:
```c
            if (is_device) {
                /* Delegate ALL device untypeds: the TPM TIS frame AND the MMIO
                 * BARs of virtio-gpu/virtio-input (interactive console). orch
                 * maps the ones it needs after PCI discovery. */
                (void)TPM_TIS_PADDR;
                delegate_anyway = 1;
            }
```

- [ ] **Step 4: Add the `run-interactive` justfile target** (after the existing `run` target). Uses a windowed display + virtio-gpu/keyboard; NO `pkill` (don't kill the operator's QEMU).

```
# Boot with a real QEMU window + virtio-gpu (and virtio-keyboard for PR4).
# NO pkill — never kill the operator's QEMU.  Ctrl-A C → monitor.
run-interactive mem="2048":
    qemu-system-x86_64 \
        -m {{mem}} -display gtk -serial mon:stdio \
        -cpu max -machine q35 \
        -kernel build/images/kernel-x86_64-pc99 \
        -initrd build/images/sotos-image-x86_64-pc99 \
        -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -device virtio-gpu-pci \
        -device virtio-keyboard-pci
```
(Copy the exact `-kernel`/`-initrd`/`-drive` paths from the existing `run` target if they differ.)

- [ ] **Step 5: Do NOT wire CMake source files yet.** The `.c` files don't exist until Tasks 1/4. CMake source wiring is deferred to the task that creates each file: `src/sotfs/virtio_pci_modern.c` → Task 2 (first `just build`); `src/orch/virtio_gpu.c` → Task 4. Adding them now would break `just build` (CMake references missing files). This task only adds headers + justfile + root.

- [ ] **Step 6: Commit.**
```bash
git add include/sotfs/virtio_modern.h include/orch/virtio_gpu.h src/root/main.c justfile
git commit -m "scaffold(interactive): virtio-modern header + gpu API + run-interactive + delegate all device untypeds"
```

---

## Task 1: PCI cap-chain parser + BAR resolver (host unit test)

The only pure-logic piece — fully host-testable with a mock config space.

**Files:**
- Create: `src/sotfs/virtio_pci_modern.c` (the `virtio_pci_parse_caps` function only, this task)
- Create: `src/test/virtio_modern_unit/virtio_modern_unit.c`
- Modify: `justfile` (add `test-virtio-modern-unit`)

- [ ] **Step 1: Write the failing host test** `src/test/virtio_modern_unit/virtio_modern_unit.c`.

```c
/* Host unit test for virtio_pci_parse_caps (pure cap-chain logic).
 *   cc -I include src/test/virtio_modern_unit/virtio_modern_unit.c \
 *      src/sotfs/virtio_pci_modern.c -o /tmp/vmu && /tmp/vmu
 * NOTE: virtio_pci_modern.c must compile on host — guard seL4-only code with
 * #ifndef VIRTIO_MODERN_HOST_TEST around the BAR-map/queue/request functions so
 * only the pure parser links here. */
#include <sotfs/virtio_modern.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)

/* Mock 256-byte PCI config space. */
static uint8_t cfg[256];
static uint32_t mock_read32(void *ctx, uint8_t off) {
    (void)ctx; uint32_t v; memcpy(&v, cfg + off, 4); return v;
}
static void put32(uint8_t off, uint32_t v){ memcpy(cfg+off,&v,4); }

int main(void) {
    memset(cfg, 0, sizeof cfg);
    /* Status reg (0x06) bit 4 = capabilities list present. */
    put32(0x04, 0x00100000);            /* status high word bit4 */
    put32(0x34, 0x40);                  /* cap pointer = 0x40 */
    /* BAR4 (offset 0x20) = 64-bit MMIO BAR at paddr 0xC0000000. */
    put32(0x20, 0xC0000000 | 0x4 /*64-bit*/ | 0x0 /*mem*/);
    put32(0x24, 0x0);                   /* BAR5 = high dword = 0 */

    /* cap @0x40: COMMON cfg, bar=4, offset=0x0000, length=0x1000. */
    cfg[0x40]=PCI_CAP_ID_VNDR; cfg[0x41]=0x50 /*next*/; cfg[0x42]=16; cfg[0x43]=VIRTIO_PCI_CAP_COMMON_CFG;
    cfg[0x44]=4 /*bar*/; put32(0x48, 0x0000); put32(0x4C, 0x1000);
    /* cap @0x50: NOTIFY cfg, bar=4, offset=0x3000, length=0x1000, mult=4. */
    cfg[0x50]=PCI_CAP_ID_VNDR; cfg[0x51]=0x00 /*end*/; cfg[0x52]=20; cfg[0x53]=VIRTIO_PCI_CAP_NOTIFY_CFG;
    cfg[0x54]=4; put32(0x58, 0x3000); put32(0x5C, 0x1000); put32(0x60, 4 /*mult*/);

    vpci_caps_t caps; memset(&caps,0,sizeof caps);
    int rc = virtio_pci_parse_caps(mock_read32, NULL, &caps);
    CHECK(rc == 0);
    CHECK(caps.common_pa == 0xC0000000 + 0x0000);
    CHECK(caps.common_len == 0x1000);
    CHECK(caps.notify_pa == 0xC0000000 + 0x3000);
    CHECK(caps.notify_mult == 4);

    if (fails == 0) printf("virtio_modern_unit: ALL PASS\n");
    return fails ? 1 : 0;
}
```

- [ ] **Step 2: Add the justfile target.**
```
# host unit test for the pure virtio modern cap-chain parser.
test-virtio-modern-unit:
    cc -DVIRTIO_MODERN_HOST_TEST -I include src/test/virtio_modern_unit/virtio_modern_unit.c src/sotfs/virtio_pci_modern.c -o /tmp/vmu
    /tmp/vmu
```

- [ ] **Step 3: Run it — expect FAIL** (parser not implemented / link error).
Run: `just test-virtio-modern-unit`
Expected: compile error or FAIL.

- [ ] **Step 4: Implement `virtio_pci_parse_caps` in `src/sotfs/virtio_pci_modern.c`.** Put the seL4-only includes/functions behind `#ifndef VIRTIO_MODERN_HOST_TEST` so this file links in the host test.

```c
#include <sotfs/virtio_modern.h>
#ifndef VIRTIO_MODERN_HOST_TEST
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <sel4utils/mapping.h>
#include <stdio.h>
extern uint32_t sotos_pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off);
extern seL4_CPtr orch_get_io_port_cap(void);
extern void *orch_vka(void);
#endif

/* Resolve a (possibly 64-bit) memory BAR's base paddr from config space. */
static uintptr_t bar_base(vpci_read32_fn rd, void *ctx, uint8_t bar_index) {
    uint8_t off = (uint8_t)(0x10 + bar_index * 4);
    uint32_t lo = rd(ctx, off);
    uintptr_t base = (uintptr_t)(lo & ~0xFUL);          /* clear flag bits */
    if ((lo & 0x6) == 0x4) {                             /* 64-bit BAR */
        uint32_t hi = rd(ctx, (uint8_t)(off + 4));
        base |= ((uintptr_t)hi) << 32;
    }
    return base;
}

int virtio_pci_parse_caps(vpci_read32_fn rd, void *ctx, vpci_caps_t *out) {
    memset(out, 0, sizeof *out);
    uint8_t cap = (uint8_t)(rd(ctx, 0x34) & 0xFF);       /* capabilities pointer */
    int guard = 0;
    while (cap && cap != 0xFF && guard++ < 48) {
        uint32_t w0 = rd(ctx, cap);                      /* id | next | len | cfg_type */
        uint8_t id = w0 & 0xFF, next = (w0 >> 8) & 0xFF, cfg_type = (w0 >> 24) & 0xFF;
        if (id == PCI_CAP_ID_VNDR) {
            uint8_t bar = rd(ctx, (uint8_t)(cap + 4)) & 0xFF;
            uint32_t offset = rd(ctx, (uint8_t)(cap + 8));
            uint32_t length = rd(ctx, (uint8_t)(cap + 12));
            uintptr_t pa = bar_base(rd, ctx, bar) + offset;
            switch (cfg_type) {
            case VIRTIO_PCI_CAP_COMMON_CFG: out->common_pa = pa; out->common_len = length; break;
            case VIRTIO_PCI_CAP_NOTIFY_CFG: out->notify_pa = pa; out->notify_len = length;
                                            out->notify_mult = rd(ctx, (uint8_t)(cap + 16)); break;
            case VIRTIO_PCI_CAP_ISR_CFG:    out->isr_pa = pa; out->isr_len = length; break;
            case VIRTIO_PCI_CAP_DEVICE_CFG: out->device_pa = pa; out->device_len = length; break;
            default: break;
            }
        }
        cap = next;
    }
    return out->common_pa ? 0 : -1;
}
```
(Add `#include <string.h>` at the top.)

- [ ] **Step 5: Run the test — expect PASS.**
Run: `just test-virtio-modern-unit`
Expected: `virtio_modern_unit: ALL PASS`.

- [ ] **Step 6: Commit.**
```bash
git add src/sotfs/virtio_pci_modern.c src/test/virtio_modern_unit/virtio_modern_unit.c justfile
git commit -m "feat(virtio-modern): PCI cap-chain parser + BAR resolver (host-tested)"
```

---

## Task 2: Device probe + BAR mapping + feature negotiation

Adds the seL4 parts: PCI bus walk, map the BAR pages, common-cfg bring-up.

**Files:**
- Modify: `src/sotfs/virtio_pci_modern.c`

- [ ] **Step 1: Implement `virtio_modern_probe`** (inside the seL4 `#ifndef VIRTIO_MODERN_HOST_TEST` block). Walk bus 0 for the device-id, parse caps, map each distinct BAR page-range into orch vspace uncached, and set the mapped `common`/`notify_base`/`device_cfg` pointers.

```c
#ifndef VIRTIO_MODERN_HOST_TEST
/* DMA/MMIO vaddr window for virtio-modern BAR mappings (above the legacy
 * net/blk windows at 0x29/0x2A000000). Bump-allocated per mapped page. */
static uintptr_t g_vmm_next = 0x2C000000UL;

static uint32_t cfg_rd(void *ctx, uint8_t off) {
    virtio_dev_t *d = ctx;
    return sotos_pci_config_read32(d->bus, d->dev, d->func, off);
}

/* Map [pa_aligned, pa_aligned+len) (page-granular) uncached; return the vaddr
 * for the first page, or NULL. */
static volatile uint8_t *map_mmio(uintptr_t pa, uint32_t len) {
    vka_t *vka = orch_vka();
    uintptr_t pa_base = pa & ~0xFFFUL;
    uint32_t  span = (uint32_t)((pa - pa_base) + len);
    uint32_t  pages = (span + 0xFFF) / 0x1000;
    uintptr_t va_base = g_vmm_next;
    for (uint32_t i = 0; i < pages; ++i) {
        vka_object_t frame;
        int err = vka_alloc_frame_at(vka, seL4_PageBits, pa_base + i * 0x1000, &frame);
        if (err) { printf("[virtio-modern] map: alloc_frame_at(0x%lx) err=%d\n",
                          (unsigned long)(pa_base + i*0x1000), err); return NULL; }
        err = sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, frame.cptr,
                                 (void *)(g_vmm_next), seL4_AllRights,
                                 0 /* uncached for MMIO */);
        if (err) { printf("[virtio-modern] map: map_page err=%d\n", err); return NULL; }
        g_vmm_next += 0x1000;
    }
    return (volatile uint8_t *)(va_base + (pa - pa_base));
}

int virtio_modern_probe(uint16_t device_id, int nth, virtio_dev_t *out) {
    memset(out, 0, sizeof *out);
    int seen = 0;
    for (int dev = 0; dev < 32; ++dev) {
        for (int func = 0; func < 8; ++func) {
            uint32_t vd = sotos_pci_config_read32(0, (uint8_t)dev, (uint8_t)func, 0);
            uint16_t vendor = vd & 0xFFFF, devid = (vd >> 16) & 0xFFFF;
            if (vendor != VIRTIO_VENDOR_ID || devid != device_id) continue;
            if (seen++ < nth) continue;
            out->bus = 0; out->dev = (uint8_t)dev; out->func = (uint8_t)func;
            vpci_caps_t caps;
            if (virtio_pci_parse_caps(cfg_rd, out, &caps) != 0) {
                printf("[virtio-modern] dev 0x%X: no COMMON cap\n", device_id); return -1;
            }
            out->common = (virtio_common_cfg_t *)map_mmio(caps.common_pa, caps.common_len);
            out->notify_base = map_mmio(caps.notify_pa, caps.notify_len);
            out->notify_off_multiplier = caps.notify_mult;
            out->notify_cap_offset = (uint32_t)(caps.notify_pa & 0xFFF);  /* page offset */
            if (caps.device_pa) out->device_cfg = map_mmio(caps.device_pa, caps.device_len);
            if (!out->common || !out->notify_base) return -1;
            out->found = 1;
            printf("[virtio-modern] dev 0x%X @0:%d.%d mapped (common=%p notify=%p)\n",
                   device_id, dev, func, (void*)out->common, (void*)out->notify_base);
            return 0;
        }
    }
    return -1;
}
#endif
```
NOTE: `notify_cap_offset` must be the NOTIFY region's offset *within its first mapped page* so the per-queue doorbell math (Task 3) lands correctly. If the NOTIFY cap.offset is page-aligned this is 0.

- [ ] **Step 2: Implement `virtio_modern_negotiate` + `virtio_modern_driver_ok`.**

```c
#ifndef VIRTIO_MODERN_HOST_TEST
int virtio_modern_negotiate(virtio_dev_t *dev, uint64_t extra_features) {
    virtio_common_cfg_t *c = dev->common;
    c->device_status = 0;                                   /* reset */
    while (c->device_status != 0) { }                       /* wait reset done */
    c->device_status = VIRTIO_STATUS_ACKNOWLEDGE;
    c->device_status = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER;
    /* require VIRTIO_F_VERSION_1 (word 1 bit 0) + caller extras (word 0). */
    c->driver_feature_select = 0; c->driver_feature = (uint32_t)(extra_features & 0xFFFFFFFFu);
    c->driver_feature_select = 1; c->driver_feature = VIRTIO_F_VERSION_1_WORD1
                                                     | (uint32_t)(extra_features >> 32);
    c->device_status = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER
                     | VIRTIO_STATUS_FEATURES_OK;
    if (!(c->device_status & VIRTIO_STATUS_FEATURES_OK)) {
        printf("[virtio-modern] FEATURES_OK rejected\n");
        c->device_status = VIRTIO_STATUS_FAILED; return -1;
    }
    return 0;
}
void virtio_modern_driver_ok(virtio_dev_t *dev) {
    dev->common->device_status |= VIRTIO_STATUS_DRIVER_OK;
}
#endif
```

- [ ] **Step 3: Wire `virtio_pci_modern.c` into the sotfs CMake.** Add `virtio_pci_modern.c` to the sotfs library sources in `src/sotfs/CMakeLists.txt` (follow how `storage_virtio_net.c` is listed). This is the first task that needs it compiled into the image.

- [ ] **Step 4: Build the OS image.**
Run: `just build`
Expected: clean build (no link errors for the new symbols).

- [ ] **Step 5: Commit.**
```bash
git add src/sotfs/virtio_pci_modern.c src/sotfs/CMakeLists.txt
git commit -m "feat(virtio-modern): device probe + uncached BAR mapping + feature negotiation"
```

---

## Task 3: Virtqueue setup + request/poll

**Files:**
- Modify: `src/sotfs/virtio_pci_modern.c`

- [ ] **Step 1: Implement `virtio_modern_setup_queue`.** Allocate one page each for desc/avail/used (qsz≤256 ⇒ each fits a page), capture paddrs, program common_cfg, enable, compute the notify doorbell.

```c
#ifndef VIRTIO_MODERN_HOST_TEST
/* alloc one zeroed 4K frame, map it in orch, return vaddr + paddr. */
static void *alloc_page(uintptr_t *pa_out) {
    vka_t *vka = orch_vka();
    vka_object_t f;
    if (vka_alloc_frame(vka, seL4_PageBits, &f)) return NULL;
    void *va = (void *)g_vmm_next;
    if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, f.cptr, va, seL4_AllRights, 1 /*cached*/)) return NULL;
    g_vmm_next += 0x1000;
    *pa_out = (uintptr_t)seL4_X86_Page_GetAddress(f.cptr).paddr;
    memset(va, 0, 0x1000);
    return va;
}

int virtio_modern_setup_queue(virtio_dev_t *dev, int qidx, virtq_t *out) {
    virtio_common_cfg_t *c = dev->common;
    memset(out, 0, sizeof *out);
    c->queue_select = (uint16_t)qidx;
    uint16_t qsz = c->queue_size;
    if (qsz == 0) { printf("[virtio-modern] queue %d size 0\n", qidx); return -1; }
    if (qsz > 256) qsz = 256;                 /* cap so each ring fits one page */
    c->queue_size = qsz;
    out->qsz = qsz;
    out->desc  = alloc_page(&out->desc_pa);
    out->avail = alloc_page(&out->avail_pa);
    out->used  = alloc_page(&out->used_pa);
    if (!out->desc || !out->avail || !out->used) return -1;
    c->queue_desc   = out->desc_pa;
    c->queue_driver = out->avail_pa;
    c->queue_device = out->used_pa;
    out->notify = (volatile uint16_t *)(dev->notify_base
                  + (uint32_t)c->queue_notify_off * dev->notify_off_multiplier);
    c->queue_enable = 1;
    out->last_used = 0; out->free_head = 0;
    printf("[virtio-modern] queue %d ready qsz=%u notify_off=%u\n",
           qidx, qsz, (unsigned)c->queue_notify_off);
    return 0;
}
#endif
```

- [ ] **Step 2: Implement `virtio_modern_request`** (build a chained descriptor list from bufs[], push to avail, kick, poll used).

```c
#ifndef VIRTIO_MODERN_HOST_TEST
int virtio_modern_request(virtio_dev_t *dev, virtq_t *vq,
                          struct vio_buf *bufs, int n, uint32_t timeout_iters) {
    (void)dev;
    /* Use descriptors [0..n-1] (single in-flight chain — PR1 is serial). */
    for (int i = 0; i < n; ++i) {
        vq->desc[i].addr  = bufs[i].paddr;
        vq->desc[i].len   = bufs[i].len;
        vq->desc[i].flags = (uint16_t)((bufs[i].device_writable ? VIRTQ_DESC_F_WRITE : 0)
                          | (i + 1 < n ? VIRTQ_DESC_F_NEXT : 0));
        vq->desc[i].next  = (uint16_t)(i + 1);
    }
    uint16_t aidx = vq->avail->idx;
    vq->avail->ring[aidx % vq->qsz] = 0;        /* head descriptor index */
    __atomic_store_n(&vq->avail->idx, (uint16_t)(aidx + 1), __ATOMIC_RELEASE);
    *vq->notify = 0;                            /* doorbell: write queue's head/0 */
    for (uint32_t t = 0; t < timeout_iters; ++t) {
        if (__atomic_load_n(&vq->used->idx, __ATOMIC_ACQUIRE) != vq->last_used) {
            vq->last_used++;
            return 0;
        }
        for (volatile int s = 0; s < 1000; ++s) { }   /* brief backoff */
    }
    printf("[virtio-modern] request TIMEOUT\n");
    return -1;
}
#endif
```

- [ ] **Step 3: Build.** Run: `just build` → clean.

- [ ] **Step 4: Commit.**
```bash
git add src/sotfs/virtio_pci_modern.c
git commit -m "feat(virtio-modern): split-virtqueue setup + request/poll helper"
```

---

## Task 4: virtio-gpu probe + GET_DISPLAY_INFO spike

The end-to-end transport validation: one controlq round-trip.

**Files:**
- Create: `src/orch/virtio_gpu.c`
- Modify: `src/orch/main.c` (call a temporary `gpu_init()` in the interactive init point)

- [ ] **Step 1: Implement the gpu structs/constants + `gpu_init` up to GET_DISPLAY_INFO** in `src/orch/virtio_gpu.c`.

```c
#include <orch/virtio_gpu.h>
#include <sotfs/virtio_modern.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <sel4utils/mapping.h>
#include <string.h>
#include <stdio.h>
extern void *orch_vka(void);

#define VIRTIO_GPU_DEVID            0x1050
#define VIRTIO_GPU_CMD_GET_DISPLAY_INFO   0x0100
#define VIRTIO_GPU_CMD_RESOURCE_CREATE_2D 0x0101
#define VIRTIO_GPU_CMD_SET_SCANOUT        0x0103
#define VIRTIO_GPU_CMD_RESOURCE_FLUSH     0x0104
#define VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D 0x0105
#define VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING 0x0106
#define VIRTIO_GPU_RESP_OK_NODATA         0x1100
#define VIRTIO_GPU_RESP_OK_DISPLAY_INFO   0x1101
#define VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM  2

struct gpu_ctrl_hdr { uint32_t type, flags; uint64_t fence_id; uint32_t ctx_id, padding; };
struct gpu_rect { uint32_t x, y, width, height; };
struct gpu_resp_display_info {
    struct gpu_ctrl_hdr hdr;
    struct { struct gpu_rect r; uint32_t enabled, flags; } pmodes[16];
};
struct gpu_resource_create_2d { struct gpu_ctrl_hdr hdr; uint32_t resource_id, format, width, height; };
struct gpu_mem_entry { uint64_t addr; uint32_t length, padding; };
struct gpu_resource_attach_backing { struct gpu_ctrl_hdr hdr; uint32_t resource_id, nr_entries; };
struct gpu_set_scanout { struct gpu_ctrl_hdr hdr; struct gpu_rect r; uint32_t scanout_id, resource_id; };
struct gpu_transfer_to_host_2d { struct gpu_ctrl_hdr hdr; struct gpu_rect r; uint64_t offset; uint32_t resource_id, padding; };
struct gpu_resource_flush { struct gpu_ctrl_hdr hdr; struct gpu_rect r; uint32_t resource_id, padding; };

static virtio_dev_t g_gpu;
static virtq_t      g_controlq;
/* one shared command page (req at +0, resp at +2048) — paddrs captured. */
static uint8_t  *g_cmd; static uintptr_t g_cmd_pa;

static void *alloc_cmd_page(uintptr_t *pa) {
    vka_t *vka = orch_vka(); vka_object_t f;
    extern uintptr_t /* reuse */ ; /* if alloc_page isn't exported, replicate here */
    if (vka_alloc_frame(vka, seL4_PageBits, &f)) return NULL;
    static uintptr_t va_bump = 0x2D000000UL;
    void *va = (void *)va_bump; va_bump += 0x1000;
    if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, f.cptr, va, seL4_AllRights, 1)) return NULL;
    *pa = (uintptr_t)seL4_X86_Page_GetAddress(f.cptr).paddr;
    memset(va, 0, 0x1000); return va;
}

/* one request: cmd at g_cmd[0..req_len), resp at g_cmd[2048..). */
static int gpu_cmd(uint32_t req_len, uint32_t resp_len) {
    struct vio_buf bufs[2] = {
        { g_cmd_pa,        req_len,  0 },   /* device-readable  */
        { g_cmd_pa + 2048, resp_len, 1 },   /* device-writable  */
    };
    return virtio_modern_request(&g_gpu, &g_controlq, bufs, 2, 2000000);
}

int gpu_init(void) {
    if (virtio_modern_probe(VIRTIO_GPU_DEVID, 0, &g_gpu) != 0) {
        printf("[gpu] no virtio-gpu · headless\n"); return -1;
    }
    if (virtio_modern_negotiate(&g_gpu, 0) != 0) return -1;
    if (virtio_modern_setup_queue(&g_gpu, 0, &g_controlq) != 0) return -1;  /* controlq */
    virtio_modern_driver_ok(&g_gpu);
    g_cmd = alloc_cmd_page(&g_cmd_pa);
    if (!g_cmd) return -1;

    /* SPIKE: GET_DISPLAY_INFO round-trip validates the whole transport. */
    struct gpu_ctrl_hdr *req = (void *)g_cmd;
    memset(req, 0, sizeof *req); req->type = VIRTIO_GPU_CMD_GET_DISPLAY_INFO;
    if (gpu_cmd(sizeof *req, sizeof(struct gpu_resp_display_info)) != 0) return -1;
    struct gpu_resp_display_info *di = (void *)(g_cmd + 2048);
    printf("[gpu] DISPLAY_INFO resp=0x%x scanout0 %ux%u enabled=%u\n",
           di->hdr.type, di->pmodes[0].r.width, di->pmodes[0].r.height, di->pmodes[0].enabled);
    return 0;
}
/* gpu_fb / gpu_flush stubbed until Task 5. */
uint8_t *gpu_fb(int *w,int *h,int *s){ (void)w;(void)h;(void)s; return 0; }
void gpu_flush(int x,int y,int w,int h){ (void)x;(void)y;(void)w;(void)h; }
```
(Clean up the `alloc_cmd_page` — drop the stray `extern` line; it's a local helper.)

- [ ] **Step 2: Call `gpu_init()` from orch.** In `src/orch/main.c`, after bootstrap completes and before the demo/shell loop, add:
```c
#include <orch/virtio_gpu.h>
...
    if (gpu_init() == 0) {
        printf("[orch] interactive display ONLINE\n");
    } else {
        printf("[orch] headless (no virtio-gpu)\n");
    }
```
(Find the post-bootstrap point near where other subsystems like tpm/virtio-net init; mirror that placement.)

- [ ] **Step 2b: Wire `virtio_gpu.c` into the orch CMake.** Add `virtio_gpu.c` to the orch sources in `src/orch/CMakeLists.txt` (follow how `tpm.c` is listed). This is the first task that needs it compiled.

- [ ] **Step 3: Build + boot-gate (the spike).**
Run: `just build && just run-interactive` (let it boot ~30s; a QEMU window opens).
Expected serial: `[virtio-modern] dev 0x1050 ... mapped`, `[virtio-modern] queue 0 ready`, and `[gpu] DISPLAY_INFO resp=0x1101 scanout0 1024x768 enabled=1` (or the window's size). Close the window or Ctrl-A X to exit.
**If the resp type isn't 0x1101 or it TIMEOUTs:** the transport is wrong — debug here before Task 5 (check BAR paddrs in the `[virtio-modern]` log vs `info mtree` in the QEMU monitor; verify the device-untyped delegation log `[root] delegating ... device untyped`).
Also confirm `just run` (headless) still boots and prints `[orch] headless (no virtio-gpu)` — **no regression**.

- [ ] **Step 4: Commit.**
```bash
git add src/orch/virtio_gpu.c src/orch/main.c src/orch/CMakeLists.txt
git commit -m "feat(gpu): virtio-gpu probe + GET_DISPLAY_INFO spike (transport proven end-to-end)"
```

---

## Task 5: Framebuffer resource + scanout + gpu_fb/gpu_flush + test pattern

**Files:**
- Modify: `src/orch/virtio_gpu.c`
- Modify: `src/orch/main.c` (paint a test pattern)

- [ ] **Step 1: Allocate the framebuffer + create/attach/scanout in `gpu_init`** (after the spike). Use the scanout-0 size from DISPLAY_INFO (fallback 1024×768). Framebuffer = N per-page frames; collect their paddrs for scatter-gather backing.

```c
#define GPU_MAX_FB_PAGES 1024   /* 4 MiB ceiling (1024x768x4 ≈ 3 MiB → 768 pages) */
static uint8_t  *g_fb; static int g_fb_w, g_fb_h, g_fb_stride;
static uintptr_t g_fb_pa[GPU_MAX_FB_PAGES]; static int g_fb_pages;

/* append after the DISPLAY_INFO spike, before `return 0;` in gpu_init: */
    g_fb_w = di->pmodes[0].r.width  ? (int)di->pmodes[0].r.width  : 1024;
    g_fb_h = di->pmodes[0].r.height ? (int)di->pmodes[0].r.height : 768;
    g_fb_stride = g_fb_w * 4;
    size_t fb_bytes = (size_t)g_fb_stride * g_fb_h;
    g_fb_pages = (int)((fb_bytes + 0xFFF) / 0x1000);
    if (g_fb_pages > GPU_MAX_FB_PAGES) { printf("[gpu] fb too big\n"); return -1; }
    /* allocate contiguous-in-vaddr pages; capture each paddr for backing. */
    vka_t *vka = orch_vka();
    static uintptr_t fb_va = 0x30000000UL;
    g_fb = (uint8_t *)fb_va;
    for (int i = 0; i < g_fb_pages; ++i) {
        vka_object_t f;
        if (vka_alloc_frame(vka, seL4_PageBits, &f)) { printf("[gpu] fb alloc %d\n", i); return -1; }
        if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, f.cptr, (void *)(fb_va + (uintptr_t)i*0x1000),
                               seL4_AllRights, 1)) { printf("[gpu] fb map %d\n", i); return -1; }
        g_fb_pa[i] = (uintptr_t)seL4_X86_Page_GetAddress(f.cptr).paddr;
    }
    memset(g_fb, 0, fb_bytes);

    /* RESOURCE_CREATE_2D (id=1) */
    struct gpu_resource_create_2d *cr = (void *)g_cmd; memset(cr, 0, sizeof *cr);
    cr->hdr.type = VIRTIO_GPU_CMD_RESOURCE_CREATE_2D;
    cr->resource_id = 1; cr->format = VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM;
    cr->width = g_fb_w; cr->height = g_fb_h;
    if (gpu_cmd(sizeof *cr, sizeof(struct gpu_ctrl_hdr)) != 0) return -1;

    /* RESOURCE_ATTACH_BACKING (id=1, nr_entries = g_fb_pages) */
    struct gpu_resource_attach_backing *ab = (void *)g_cmd; memset(ab, 0, sizeof *ab);
    ab->hdr.type = VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING;
    ab->resource_id = 1; ab->nr_entries = (uint32_t)g_fb_pages;
    struct gpu_mem_entry *ents = (struct gpu_mem_entry *)(g_cmd + sizeof *ab);
    for (int i = 0; i < g_fb_pages; ++i) { ents[i].addr = g_fb_pa[i]; ents[i].length = 0x1000; ents[i].padding = 0; }
    if (gpu_cmd((uint32_t)(sizeof *ab + (size_t)g_fb_pages * sizeof *ents),
                sizeof(struct gpu_ctrl_hdr)) != 0) return -1;
    /* NOTE: nr_entries × 16 bytes + header must fit in the 2 KiB request half of
     * the cmd page (768 entries × 16 = 12 KiB → DOES NOT FIT). For >~120 pages,
     * place the mem_entry array in its OWN page(s) and pass it as a 3rd
     * device-readable descriptor. Implement that 3-descriptor variant of gpu_cmd
     * here (a dedicated `g_backing` page holding the entries, its paddr as desc[1],
     * resp as desc[2]). */

    /* SET_SCANOUT (scanout 0 → resource 1) */
    struct gpu_set_scanout *ss = (void *)g_cmd; memset(ss, 0, sizeof *ss);
    ss->hdr.type = VIRTIO_GPU_CMD_SET_SCANOUT;
    ss->r.x = 0; ss->r.y = 0; ss->r.width = g_fb_w; ss->r.height = g_fb_h;
    ss->scanout_id = 0; ss->resource_id = 1;
    if (gpu_cmd(sizeof *ss, sizeof(struct gpu_ctrl_hdr)) != 0) return -1;
```

**IMPORTANT (backing size):** the `mem_entry` array for a full-screen fb (768 pages) is 12 KiB and will NOT fit in the shared cmd page's request half. Implement the backing command with a dedicated page (or 4) holding the entries, submitted as a separate device-readable descriptor — i.e. a 3-descriptor request: [hdr+resource_id+nr_entries page][mem_entry array page(s)][resp]. Allocate a `g_backing` page in `gpu_init` and a `gpu_cmd3()` helper. Do NOT ship the single-page version for the real fb.

- [ ] **Step 2: Implement `gpu_fb` and `gpu_flush`.**
```c
uint8_t *gpu_fb(int *w, int *h, int *stride) {
    if (!g_fb) return 0;
    if (w) *w = g_fb_w; if (h) *h = g_fb_h; if (stride) *stride = g_fb_stride;
    return g_fb;
}
void gpu_flush(int x, int y, int w, int h) {
    if (!g_fb) return;
    struct gpu_transfer_to_host_2d *tr = (void *)g_cmd; memset(tr, 0, sizeof *tr);
    tr->hdr.type = VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D;
    tr->r.x = x; tr->r.y = y; tr->r.width = w; tr->r.height = h;
    tr->offset = (uint64_t)y * g_fb_stride + (uint64_t)x * 4;
    tr->resource_id = 1;
    gpu_cmd(sizeof *tr, sizeof(struct gpu_ctrl_hdr));
    struct gpu_resource_flush *fl = (void *)g_cmd; memset(fl, 0, sizeof *fl);
    fl->hdr.type = VIRTIO_GPU_CMD_RESOURCE_FLUSH;
    fl->r.x = x; fl->r.y = y; fl->r.width = w; fl->r.height = h; fl->resource_id = 1;
    gpu_cmd(sizeof *fl, sizeof(struct gpu_ctrl_hdr));
}
```

- [ ] **Step 3: Paint a test pattern in orch** (PR1 deliverable). In `src/orch/main.c` where `gpu_init()==0`:
```c
    if (gpu_init() == 0) {
        int w,h,stride; uint8_t *fb = gpu_fb(&w,&h,&stride);
        for (int y=0;y<h;++y) for (int x=0;x<w;++x) {
            uint8_t *px = fb + (size_t)y*stride + (size_t)x*4;
            px[0]=(uint8_t)x;       /* B */ px[1]=(uint8_t)y;     /* G */
            px[2]=(uint8_t)(x^y);   /* R */ px[3]=0xFF;           /* X */
        }
        gpu_flush(0,0,w,h);
        printf("[orch] interactive display ONLINE · test pattern flushed %dx%d\n", w, h);
    }
```

- [ ] **Step 4: Build + boot-gate (the deliverable).**
Run: `just build && just run-interactive`
Expected: a QEMU window shows a smooth color-gradient test pattern; serial prints `test pattern flushed 1024x768` (or the scanout size). **This is PR1's success criterion.**
Also: `just run` (headless) still boots clean, prints `[orch] headless (no virtio-gpu)`.

- [ ] **Step 5: Commit.**
```bash
git add src/orch/virtio_gpu.c src/orch/main.c
git commit -m "feat(gpu): framebuffer resource + scatter backing + scanout + gpu_fb/flush; PR1 test pattern live in QEMU window"
```

---

## Self-Review notes (addressed in this plan)

- **Spec coverage (Componente 1 + 2 of the spec):** transport (Tasks 1-3), gpu (Tasks 4-5), run-interactive + device delegation (Task 0), gating + no-regression (Task 4/5 boot-gates). Console/Doom-plane/input (Componentes 3-5) are PR2-PR4, out of this plan by design.
- **Contiguity:** dropped the contiguous allocator — per-page frames + virtio-gpu scatter-gather backing + independent modern queue addresses. Flagged the mem_entry-array-size pitfall (Task 5 Step 1) explicitly.
- **Type consistency:** `virtio_dev_t`, `virtq_t`, `struct vio_buf`, `vpci_caps_t` defined in the header (Task 0) and used unchanged in Tasks 1-5. `gpu_cmd(req_len,resp_len)` signature consistent; the >120-page backing case needs `gpu_cmd3` (called out).
- **Known risk to watch at execution:** the modern notify doorbell math (`notify_base + queue_notify_off * multiplier`) and the `notify_cap_offset` page-offset handling — verify against the spike log before trusting Task 5.
```

system Note: /home/lkz/sotOs/docs/superpowers/specs/2026-06-04-doom-phase2-status.md was modified, either by the user or by a linter. This change was intentional, so make sure to take it into account as you proceed (ie. don't revert it unless the user asks you to). Don't tell the user this, since they are already aware. Here are the relevant changes (shown with line numbers):
1	# Doom Phase 2 (Chocolate Doom / SDL2) — status & continuation (overnight, 2026-06-04)
2	
3	**RESOLVED — SDL2 RUNS ON sotOs.** SDL2 builds static-musl for sotOs AND now runs:
4	an SDL2-backed doomgeneric (`doomsdl.bin`) does the full real SDL2 path
5	(SDL_Init → SDL_CreateWindow → SDL_CreateRenderer(SOFTWARE) → SDL_CreateTexture →
6	SDL_UpdateTexture/RenderCopy/RenderPresent → SDL_PollEvent) headless and renders
7	517 frames of Doom (title → scripted-input → E1M1 gameplay), zero faults, clean
8	exit. **The fix: SDL2's Dynamic-API jump table.** Every public SDL function is
9	dispatched through a lazily-initialized `jump_table`; under static-musl on sotOs
10	that init wasn't running, so the FIRST SDL call (SDL_SetMainReady) jumped through
11	a NULL slot → `rip=0x0` crash. Disabling it (`SDL_DYNAMIC_API 0`, which SDL guards
12	against `-D` — must EDIT `src/dynapi/SDL_dynapi.h`, captured as
13	`patches/sdl2/0001-disable-dynamic-api-for-static-musl.patch`) makes all SDL calls
14	direct → no jump table → it runs. This is the Phase-2 core milestone (SDL2 on
15	sotOs); **full Chocolate Doom is now the remaining step** (same SDL2 + SDL2_mixer
16	+ SDL2_net + the bigger engine). Shipped as v0.89.0-doom-sdl.
17	
18	## DONE — SDL2 static-musl builds for sotOs ✅
19	- `external/SDL2` (release-2.30.x, vendored/gitignored). CMake configure with
20	  musl-cross + a **headless** config succeeds and builds `libSDL2.a` (2.3 MB):
21	  ```
22	  cmake -S external/SDL2 -B /tmp/sdl2-build \
23	    -DCMAKE_C_COMPILER=/tmp/x86_64-linux-musl-cross/bin/x86_64-linux-musl-gcc \
24	    -DCMAKE_SYSTEM_NAME=Linux -DSDL_STATIC=ON -DSDL_SHARED=OFF \
25	    -DSDL_X11=OFF -DSDL_WAYLAND=OFF -DSDL_KMSDRM=OFF -DSDL_OPENGL=OFF -DSDL_VULKAN=OFF \
26	    -DSDL_ALSA=OFF -DSDL_PULSEAUDIO=OFF -DSDL_PIPEWIRE=OFF -DSDL_JACK=OFF -DSDL_SNDIO=OFF -DSDL_OSS=OFF \
27	    -DSDL_DBUS=OFF -DSDL_IBUS=OFF -DSDL_LIBUDEV=OFF -DSDL_HIDAPI=OFF \
28	    -DSDL_JOYSTICK=OFF -DSDL_HAPTIC=OFF -DSDL_SENSOR=OFF -DSDL_POWER=OFF \
29	    -DSDL_DUMMYAUDIO=ON -DSDL_OFFSCREEN=ON -DCMAKE_BUILD_TYPE=Release
30	  cmake --build /tmp/sdl2-build --target SDL2-static -j$(nproc)
31	  ```
32	  Drivers selected: DUMMYVIDEO + OFFSCREEN + DUMMYAUDIO; X11/Wayland/ALSA OFF.
33	- `src/test/sotOs-doom/doomgeneric_sotos_sdl.c` — an SDL2 shim exercising the
34	  REAL SDL2 path (SDL_Init / SDL_CreateWindow / SDL_CreateRenderer(SOFTWARE) /
35	  SDL_CreateTexture / SDL_RenderCopy / SDL_RenderPresent / SDL_PollEvent) with
36	  `SDL_VIDEODRIVER=dummy`, then also `write(/dev/fb0, DG_ScreenBuffer)` for capture.
37	- `src/test/sotOs-doom/Makefile.fixture.sdl` — links the engine + the shim against
38	  `libSDL2.a` → `doomsdl.bin` (1.9 MB, static no-pie). **It builds clean.**
39	- Wired into the binstore (`DOOMSDL_BIN` in CMake) + `orch_handle_doom` tries
40	  `doomsdl.bin` first. `external/chocolate-doom` is also vendored (CMake build,
41	  SDL2 + SDL2_mixer + SDL2_net — the full faithful port, the eventual target).
42	
43	## BLOCKER — SDL2/doomsdl crashes during early init on sotOs
44	Live trace (the doomsdl spawn region):
45	```
46	[lucas] elf: valid 64-bit x86_64 EXEC, entry=0x400661, phnum=6
47	[lucas] client resumed · executing Linux ELF
48	[lucas] arch_prctl SET_FS · base=0x819338            ← musl _start ran
49	[mmap] pid=1 ... len=1024020 ...                      ← an early ~1 MiB mmap
50	sel4utils_reserve_range_at_no_alloc@vspace.c:595 Range not available at 0x9800000
51	[lucas] sys_mmap: vspace_reserve_range_at failed at 0x9800000 (pages=1)   ← a mmap at the JITTERED BRK base fails
52	[lucas] FAULT VMFault (slot=0) · faultIP=0x0 addr=0x0 ifetch=1 fsr=0x14    ← call through a NULL pointer
53	[lucas]   regs: rip=0x0 rsp=0x10100e48 rbp=0x3 rax=0x0 rdi=0x9801018 rsi=0xfa000(=1024000) rdx=0 rcx=0xfe
54	```
55	- The crash is a **null function-call** (rip=0x0) that happens AFTER musl TLS init
56	  (arch_prctl ran) but BEFORE any doomgeneric/SDL print → it is in musl startup,
57	  an SDL2 init_array constructor, or the very first SDL_Init internals (printf may
58	  be buffered + lost at the crash).
59	- It correlates with a **mmap-at-the-brk-base reservation failure** (0x9800000 =
60	  the per-spawn jittered brk). `rsi=0xfa000` (=1024000 = the 320×200×... or a
61	  ~1 MiB region) + `rdi` near the failed mmap suggests a memset/copy over a region
62	  whose allocation just failed, then an indirect call to a null result.
63	- The non-SDL `doom.bin` (same musl, same doomgeneric, no pthread) does NOT hit
64	  this — the delta is **SDL2 + libpthread** (doomsdl links `-lpthread`). musl's
65	  pthread-enabled malloc/TLS likely changes the early heap/mmap layout and trips
66	  LUCAS's mmap/brk reservation, after which a null-init pointer is called.
67	
68	## Next debug steps (for continuation)
69	1. **Confirm where the null call is.** Add a `write(2,"M1\n",3)` (raw syscall, not
70	   buffered printf) at the very top of `main()` in the SDL shim + before/after
71	   `doomgeneric_Create` + at the top of `DG_Init` → see the last marker before the
72	   crash (is it pre-main init_array, or in doomgeneric, or in SDL_Init?).
73	2. **Investigate the brk-base mmap failure** (`vspace_reserve_range_at failed at
74	   0x9800000`): LUCAS's mmap handler can't reserve a page at the jittered brk base.
75	   musl-pthread's malloc may `mmap(brk_base,…)`; the non-pthread path didn't. Either
76	   make LUCAS's mmap tolerate/relocate a reservation that collides with the brk
77	   region, or disable the brk-jitter for this box, or give musl a MAP_ANONYMOUS
78	   region away from brk. (See `src/lucas/handlers_mem.c` sys_mmap + the brk-jitter
79	   in `sotbox_spawn_into`.)
80	3. **Rule out the SDL constructor:** link with `-Wl,--gc-sections` won't help, but
81	   try a minimal `SDL_Init(0)` + immediate exit shim to isolate SDL vs doomgeneric.
82	4. Once SDL_Init runs: the dummy-video + software-renderer + SDL_RenderReadPixels
83	   path → /dev/fb0 should capture frames; then build **full Chocolate Doom**
84	   (needs SDL2_mixer + SDL2_net built static-musl too — both small, same recipe).
85	
86	## Rebuild recipe (host)
87	`bash src/test/sotOs-doom/fetch-doomgeneric.sh` (already vendored) · the SDL2
88	cmake block above · `cd src/test/sotOs-doom && make -f Makefile.fixture.sdl` ·
89	`git clone … chocolate-doom external/chocolate-doom` (vendored).
90	
91	## Night's shipped Doom progress (on main)
92	v0.87.0-doom-phase1a (Doom runs · title screen PPM) · v0.88.0-doom-input (Doom
93	interactive · E1M1 gameplay). Phase 2 (this) is the SDL/Chocolate frontier.
94	
95	---
96	
97	## Chocolate Doom — built + spawns, crashes in musl early-init (needs instrumented debug)
98	
99	... (truncated)
100	
101	(Note: the round-9 section is the doom-chocolate2 branch's version; this
102	interactive-console branch carries main's pre-round-9 copy. Both are intentional.)
103	
... (truncated)

system The task tools haven't been used recently. If you're working on tasks that would benefit from tracking progress, consider using TaskCreate to add new tasks and TaskUpdate to update task status (set to in_progress when starting, completed when done). Also consider cleaning up the task list if it has become stale. Only use these if relevant to the current work. This is just a gentle reminder - ignore if not applicable.


body 

The plan is written. Now I do the self-review (already partly embedded), and then present the execution handoff. Let me do a quick verification of the plan's internal consistency and then ask the user the execution-choice question.