/*
 * sotOs · sotFS- Phase 2b/2c/2d · virtio-blk PCI discovery + virtqueue I/O.
 *
 * Phase 2b: walks PCI bus 0 reading vendor/device IDs via legacy config-space
 * access through I/O ports 0xCF8 (CONFIG_ADDRESS) and 0xCFC (CONFIG_DATA).
 * Identifies the virtio-blk device (vendor 0x1AF4, device 0x1001 legacy /
 * 0x1042 modern).
 *
 * Phase 2c: sets up the virtqueue (split virtqueue, 256 descriptors as reported
 * by the device) and performs the first block read (sector 0) to validate the
 * full driver stack.
 *
 * Phase 2d: adds virtio_blk_write_sector + sotfs_storage_virtio_blk vtable
 * so the WAL can write to sotfs.img.  (Deciamos "the persistent 4 MiB
 * sotfs.img": la imagen son 528 MiB, layout.h:25.  Los 4 MiB son la REGION
 * del WAL, layout.h:50.)
 *
 * Security note, RESUELTA y el comentario se quedo: decia que el cap de
 * IOPort cubre el rango COMPLETO (0x0000-0xFFFF), con una nota pendiente de
 * angostarlo.
 * §5a lo corto en CINCO fragmentos disjuntos y la razon esta escrita en
 * orch/sotbox_table.c:214-224: un cap de IOPort no se puede angostar por
 * derivacion --mint conserva [first,last]-- asi que cada rango angosto tiene
 * que nacer de IOPortControl, que solo tiene root (root/main.c:649).
 *
 * -------------------------------------------------------------------------
 * Legacy virtio-blk I/O port layout (relative to iobase = BAR0 & ~3):
 *
 *   0x00  32  Device Features
 *   0x04  32  Guest Features
 *   0x08  32  Queue Address (PFN = phys >> 12)
 *   0x0C  16  Queue Size
 *   0x0E  16  Queue Select
 *   0x10  16  Queue Notify
 *   0x12   8  Device Status
 *   0x13   8  ISR Status
 *   0x14+      Device-specific config (block capacity etc.)
 *
 * Device Status bits:
 *   ACKNOWLEDGE=1, DRIVER=2, DRIVER_OK=4
 *
 * Init sequence:
 *   1. Reset (write 0 to Device Status)
 *   2. ACKNOWLEDGE (write 1)
 *   3. DRIVER (write 3)
 *   4. Skip feature negotiation (write 0 to Guest Features)
 *   5. Set up virtqueue 0 (Queue Select=0, alloc queue, write PFN)
 *   6. DRIVER_OK (write 7)
 *
 * -------------------------------------------------------------------------
 * Queue memory layout (256-entry queue, device-reported size):
 *
 *   Page 0 (4 KiB): Descriptor table, 256 × 16 = 4096 bytes (exact fit)
 *   Page 1 (4 KiB): Available ring,  4 + 256×2 + 2 = 518 bytes
 *   Page 2 (4 KiB): Used ring (at 8 KiB from queue base): 4+256×8+2=2054 B
 *
 * All three pages must be PHYSICALLY CONTIGUOUS.  We allocate all required
 * frames first (NO mapping calls interleaved) to maximize the chance that
 * utspace_split gives us contiguous paddrs, then map them afterwards.
 * -------------------------------------------------------------------------
 */
#include <sot/io.h>
#include <sot/types.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <sot/mem.h>              /* libsot: frames and mappings (M3) */

extern sot_cap_t orch_io_cap_for_port(uint16_t port);
extern sot_mem_t *orch_native(void);

/* Wall-clock reference for the request-completion timeout (see the poll loops).
 * An iteration-count timeout is host-speed-dependent; rdtsc gives a real-time
 * budget so a cold sector read/write (host page-cache miss) doesn't spuriously
 * time out on a fast KVM host.  0 on non-x86 → callers fall back to an iter cap. */
static inline uint64_t blk_rdtsc(void) {
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    return 0;
#endif
}

#define PCI_CONFIG_ADDRESS  0xCF8u
#define PCI_CONFIG_DATA     0xCFCu

#define VIRTIO_VENDOR_ID    0x1AF4u
#define VIRTIO_BLK_LEGACY   0x1001u
#define VIRTIO_BLK_MODERN   0x1042u

uint32_t sotos_pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    uint32_t addr = (uint32_t)(
        (1u << 31)
      | ((uint32_t)bus  << 16)
      | ((uint32_t)dev  << 11)
      | ((uint32_t)func <<  8)
      | ((uint32_t)off  & 0xFCu)
    );
    /* 0xCF8 and 0xCFC both live in the hi fragment · one cap covers the pair. */
    sot_cap_t cap = orch_io_cap_for_port(PCI_CONFIG_ADDRESS);
    if (cap == 0) return 0xFFFFFFFFu;
    sot_io_out32(cap, PCI_CONFIG_ADDRESS, addr);
    sot_io_in_t r = sot_io_in32(cap, PCI_CONFIG_DATA);
    if (r.error) return 0xFFFFFFFFu;
    return r.result;
}

/* Backward-compat alias used internally. */
static inline uint32_t pci_config_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off)
{
    return sotos_pci_config_read32(bus, dev, func, off);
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

/* =========================================================================
 * Phase 2c · virtqueue setup and first block read
 * =========================================================================
 *
 * Queue size: 256 entries (device-reported, legacy read-only register).
 * Queue physical memory layout (3 contiguous 4 KiB pages):
 *
 *   paddr+0x0000 (page 0): Descriptor table  256×16 = 4096 bytes
 *   paddr+0x1000 (page 1): Available ring     4+256×2+2 = 518 bytes
 *   paddr+0x2000 (page 2): Used ring          4+256×8+2 = 2054 bytes
 *     (the used ring starts at paddr+0x2000 because legacy QUEUE_ALIGN=4096,
 *      and align(4096+518, 4096) = 0x2000)
 *
 * KEY: All sot_frame_new calls are done FIRST (in one batch),
 * THEN the frames are mapped.  This prevents PT-object allocations
 * from interleaving with frame allocations, maximising the chance that
 * utspace_split produces contiguous paddrs.
 * =========================================================================*/

/* DMA virtual address range: 0x29000000-0x2A000000.
 * Beyond orch_parent_vspace's bump range (0x20000000-0x28000000). */
#define VIRTIO_DMA_BASE  0x29000000UL
#define VIRTIO_DMA_LIMIT 0x2A000000UL

/* Total frames: 3 queue pages + 1 request page = 4 frames. */
#define DMA_TOTAL_FRAMES  4
#define QUEUE_FRAMES      3   /* pages 0..2 */
#define REQ_FRAME_IDX     3   /* page  3    */

static uint64_t      g_dma_slots[DMA_TOTAL_FRAMES];     /* libsot frame slots */
static uintptr_t     g_dma_paddrs[DMA_TOTAL_FRAMES];
static void         *g_dma_vaddrs[DMA_TOTAL_FRAMES];   /* set after mapping */

/* Convenience accessors. */
static void     *g_queue_vbase = NULL;   /* virtual base of queue (page 0 vaddr) */
static uintptr_t g_queue_pbase = 0;     /* physical base of queue (page 0 paddr) */
static void     *g_req_vaddr   = NULL;
static uintptr_t g_req_paddr   = 0;

/* Queue size as reported by the device. */
static uint16_t g_queue_size = 0;
static uint16_t g_last_used = 0;  /* one request in flight; wraps at 16 bits */

static int g_virtio_inited = 0;

/* -----------------------------------------------------------------------
 * I/O port helpers
 * ----------------------------------------------------------------------- */
static uint16_t g_iobase = 0;   /* BAR0 & ~3 */

static void io_out8(uint16_t off, uint8_t v) {
    sot_io_out8(orch_io_cap_for_port((uint16_t)(g_iobase + off)), (uint16_t)(g_iobase + off), v);
}
static void io_out16(uint16_t off, uint16_t v) {
    sot_io_out16(orch_io_cap_for_port((uint16_t)(g_iobase + off)), (uint16_t)(g_iobase + off), v);
}
static void io_out32(uint16_t off, uint32_t v) {
    sot_io_out32(orch_io_cap_for_port((uint16_t)(g_iobase + off)), (uint16_t)(g_iobase + off), v);
}
static uint8_t __attribute__((unused)) io_in8(uint16_t off) {
    sot_io_in_t r = sot_io_in8(orch_io_cap_for_port((uint16_t)(g_iobase + off)),
                                                    (uint16_t)(g_iobase + off));
    return r.error ? 0xFFu : (uint8_t)r.result;
}
static uint16_t io_in16(uint16_t off) {
    sot_io_in_t r = sot_io_in16(orch_io_cap_for_port((uint16_t)(g_iobase + off)),
                                                      (uint16_t)(g_iobase + off));
    return r.error ? 0xFFFFu : (uint16_t)r.result;
}

/* -----------------------------------------------------------------------
 * Virtqueue descriptor format
 * ----------------------------------------------------------------------- */
#define VIRTQ_DESC_F_NEXT  1u
#define VIRTQ_DESC_F_WRITE 2u

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} __attribute__((packed)) virtq_desc_t;

/* -----------------------------------------------------------------------
 * virtio-blk request structure
 * ----------------------------------------------------------------------- */
#define VIRTIO_BLK_T_IN  0u   /* read from device */
#define VIRTIO_BLK_T_OUT 1u   /* write to device */

typedef struct {
    uint32_t type;
    uint32_t reserved;
    uint64_t sector;
    uint8_t  data[512];
    uint8_t  status;
} __attribute__((packed)) virtio_blk_req_t;

/* -----------------------------------------------------------------------
 * virtio_blk_init_queue
 * -----------------------------------------------------------------------
 * Two-phase DMA frame setup:
 *   Phase A: allocate ALL frames (no mapping) → contiguous paddrs.
 *   Phase B: map ALL frames into orch's address space.
 * Then: configure device registers, set DRIVER_OK.
 * ----------------------------------------------------------------------- */
int virtio_blk_init_queue(void)
{
    if (!g_virtio_blk.found) {
        printf("[virtio-blk] init_queue: device not found · skipping\n");
        return -1;
    }
    if (orch_io_cap_for_port(PCI_CONFIG_ADDRESS) == 0) {
        printf("[virtio-blk] init_queue: no IOPort cap · skipping\n");
        return -1;
    }

    g_iobase = (uint16_t)(g_virtio_blk.bar0 & 0xFFFCu);
    printf("[virtio-blk] init_queue · iobase=0x%X\n", (unsigned)g_iobase);

    /* Step 1: Reset device. */
    g_virtio_inited = 0;
    io_out8(0x12, 0);

    /* Step 2+3: ACKNOWLEDGE | DRIVER. */
    io_out8(0x12, 1 | 2);

    /* Step 4: Skip feature negotiation (legacy minimal · write 0). */
    io_out32(0x04, 0);

    /* Step 5a: Select queue 0 and read its size. */
    io_out16(0x0E, 0);
    g_queue_size = io_in16(0x0C);
    printf("[virtio-blk] queue 0 size = %u\n", (unsigned)g_queue_size);
    if (g_queue_size < 3 || g_queue_size > 256 ||
        (g_queue_size & (g_queue_size - 1)) != 0) {
        printf("[virtio-blk] unsupported queue size %u · DMA layout supports 4..256\n",
               (unsigned)g_queue_size);
        return -1;
    }

    /* Phase A: Allocate all DMA frames in one batch before ANY mapping.
     * This avoids PT-object allocations interleaving with frame allocations,
     * keeping the paddrs contiguous (utspace_split carves from the same UT). */
    sot_mem_t *nm = orch_native();
    if (!nm) {
        printf("[virtio-blk] no libsot share in this process · cannot allocate DMA frames\n");
        return -1;
    }
    for (int i = 0; i < DMA_TOTAL_FRAMES; ++i) {
        if (sot_frame_new(nm, &g_dma_slots[i]) != 0) {
            printf("[virtio-blk] sot_frame_new[%d] failed\n", i);
            return -1;
        }
        /* Get physical address immediately (before any other allocs). */
        int64_t pa = SOT_OBJ_FN(SOT_OBJ_FRAME_ADDR, g_dma_slots[i], 0, 0, 0);
        if (pa < 0) {
            printf("[virtio-blk] FRAME_ADDR[%d] failed (err=%ld)\n", i, (long)pa);
            return -1;
        }
        g_dma_paddrs[i] = (uintptr_t)pa;
    }

    /* Verify queue frames 0..2 are physically contiguous. */
    {
        int ok = 1;
        for (int i = 1; i < QUEUE_FRAMES; ++i) {
            if (g_dma_paddrs[i] != g_dma_paddrs[0] + (uintptr_t)(i * 4096)) {
                ok = 0;
                printf("[virtio-blk] queue frame[%d] paddr=0x%lx not contiguous "
                       "(expected 0x%lx)\n",
                       i, (unsigned long)g_dma_paddrs[i],
                       (unsigned long)(g_dma_paddrs[0] + (uintptr_t)(i * 4096)));
            }
        }
        if (!ok) {
            printf("[virtio-blk] non-contiguous queue frames · virtqueue init failed\n");
            return -1;
        }
    }

    /* Phase B: Map all frames into orch's virtual address space.
     * We use a sequential bump range starting at VIRTIO_DMA_BASE. */
    uintptr_t vaddr = VIRTIO_DMA_BASE;
    if (sot_vareserve_at(&nm->va, VIRTIO_DMA_BASE, (uint64_t)DMA_TOTAL_FRAMES * 4096) != 0) {
        printf("[virtio-blk] DMA range @0x%lx already taken\n", (unsigned long)VIRTIO_DMA_BASE);
        return -1;
    }
    for (int i = 0; i < DMA_TOTAL_FRAMES; ++i) {
        int64_t err = SOT_OBJ_FN(SOT_OBJ_MAP, g_dma_slots[i], vaddr, SOT_R | SOT_W, SOT_CNODE_SELF);
        if (err < 0) {
            printf("[virtio-blk] map[%d] @0x%lx failed (err=%ld)\n", i, vaddr, (long)err);
            return -1;
        }
        g_dma_vaddrs[i] = (void *)vaddr;
        memset((void *)vaddr, 0, 4096);
        vaddr += 4096;
    }

    /* Set up accessors. */
    g_queue_vbase = g_dma_vaddrs[0];
    g_queue_pbase = g_dma_paddrs[0];
    g_req_vaddr   = g_dma_vaddrs[REQ_FRAME_IDX];
    g_req_paddr   = g_dma_paddrs[REQ_FRAME_IDX];

    printf("[virtio-blk] queue · vbase=%p pbase=0x%lx\n",
           g_queue_vbase, (unsigned long)g_queue_pbase);
    printf("[virtio-blk] req   · vaddr=%p paddr=0x%lx\n",
           g_req_vaddr, (unsigned long)g_req_paddr);

    /* Step 5d: Write queue PFN to device.
     * Legacy virtio uses QUEUE_ALIGN = 4096 for the used ring.
     * For queue_size=256:
     *   Descriptor table: [pbase+0x0000 .. pbase+0x0FFF] = page 0
     *   Available ring:   [pbase+0x1000 .. pbase+0x1205] = page 1
     *   Used ring:        [pbase+0x2000 .. pbase+0x2805] = page 2 */
    uint32_t pfn = (uint32_t)(g_queue_pbase >> 12);
    io_out32(0x08, pfn);

    /* Step 6: DRIVER_OK. */
    io_out8(0x12, 1 | 2 | 4);
    g_last_used = 0;
    printf("[virtio-blk] init done · DRIVER_OK set\n");

    g_virtio_inited = 1;
    return 0;
}

/* -----------------------------------------------------------------------
 * virtio_blk_read_sector
 * -----------------------------------------------------------------------
 * Submits a 3-descriptor chain to virtqueue 0 to read one 512-byte sector.
 * Polls the status byte with a 100M iteration bound.
 *
 * Descriptor chain:
 *   desc[0]: req header (type + reserved + sector, 16 bytes) · NEXT
 *   desc[1]: data buffer (512 bytes)                         · NEXT | WRITE
 *   desc[2]: status byte (1 byte)                            · WRITE
 *
 * Queue memory layout for 256-entry queue:
 *   Descriptor table at g_queue_vbase+0x0000 (256 × 16 = 4096 bytes)
 *   Available ring   at g_queue_vbase+0x1000 (= pbase + queue_size*16)
 *   Used ring        at g_queue_vbase+0x2000 (= pbase + align(1000+518,4096))
 *
 * Returns 0 on success, -1 on timeout/error.
 * ----------------------------------------------------------------------- */
/* Espera la devolucion del descriptor por el used ring.
 *
 * Estaba duplicado identico en read y write, con UN presupuesto de ~2 s y un
 * break que declaraba TIMEOUT. Medido: un arranque de `just smoke` fallo con
 *
 *     [virtio-blk] write sector 524288 TIMEOUT · status still 0xFF
 *     [rwbinstore] selftest FAILED
 *
 * 524288 x 512 = 256 MiB exactos: el arranque de la region de rwbinstore, o
 * sea la PRIMERA escritura a una zona todavia sin asignar de una imagen recien
 * hecha. La asignacion de bloques del host es una hipotesis para ese retraso,
 * no una causa medida. El log historico no incluyo el used ring.
 *
 * El presupuesto de 2 s es una apuesta sobre la velocidad del host, y este
 * anfitrion es virtualizacion anidada (los pisos de ciclos de RESULTS.md son
 * de bare metal y no se trasladan). El comentario original de este bucle ya
 * contaba que el umbral se tuvo que subir una vez, del lado de la lectura, por
 * exactamente esta razon: es la segunda vez que la constante queda corta.
 *
 * Asi que el presupuesto deja de ser el final del camino y pasa a ser un
 * aviso: al cruzarlo seguimos esperando hasta un limite duro y REPORTAMOS
 * cuanto tardo de verdad. Eso convierte la falla en una medicion · si
 * completa a los 3 s, el umbral era el bug y estabamos perdiendo una escritura
 * buena; si no completa nunca, el dispositivo se colgo posta y es otra cosa.
 *
 * Se informa en Mciclos y no en ms a proposito: la frecuencia del TSC bajo
 * virt anidada es justo lo que no sabemos, y convertir seria inventar
 * precision. */
#define BLK_BUDGET_CYCLES  5000000000ULL   /* ~2 s @ 2.4 GHz · solo el aviso */
#define BLK_HARD_CYCLES   60000000000ULL   /* ~25 s · el limite de verdad */
static int s_blk_slow_budget = 8;          /* techo de lineas: no inunda el serial */

static int blk_wait_used(volatile uint8_t *status_p, const char *op, uint64_t sector)
{
    /* Split-ring ownership returns only when used->idx advances.  The device
     * writes status BEFORE publishing that index; reusing desc[0..2]/req on
     * status alone races the device's completion of the previous request.
     * Virtio 1.0 §3.3.1 explicitly forbids reusing exposed descriptors before
     * the device marks them consumed in the used ring. */
    uintptr_t used_offset = ((uintptr_t)g_queue_size * sizeof(virtq_desc_t) +
                             6 + (uintptr_t)g_queue_size * 2 + 4095) & ~(uintptr_t)4095;
    volatile uint16_t *used = (volatile uint16_t *)((uintptr_t)g_queue_vbase + used_offset);
    uint64_t spin = 0, t0 = blk_rdtsc();
    /* M-BLK · que distingue una espera larga de otra.  El tiempo se mide con el
     * TSC, que sigue corriendo aunque ESTE invitado no corra: una espera de 7000
     * Mciclos puede ser el dispositivo tardando (el bucle giro todo ese tiempo) o
     * la maquina virtual sin CPU (el bucle casi no giro, y el tiempo aparecio de
     * golpe entre dos muestras).  Las vueltas y el salto mas largo entre dos
     * muestras seguidas van en las lineas de abajo: con solo los Mciclos las dos
     * cosas se leian igual. */
    uint64_t last = t0, max_gap = 0;
    int warned = 0;
    while (used[1] == g_last_used) {
        if ((++spin & 0xFFFu) == 0) {
            io_out16(0x10, 0);   /* re-notify: el VM-exit deja correr al iothread */
            if (t0) {
                uint64_t now = blk_rdtsc(), dt = now - t0;
                if (now - last > max_gap) max_gap = now - last;
                last = now;
                if (!warned && dt > BLK_BUDGET_CYCLES) {
                    warned = 1;
                    if (s_blk_slow_budget > 0) {
                        s_blk_slow_budget--;
                        printf("[virtio-blk] %s sector %lu lento · paso el presupuesto de"
                               " %llu Mciclos · sigo esperando · vueltas=%llu salto_max=%llu Mciclos\n",
                               op, (unsigned long)sector,
                               (unsigned long long)(BLK_BUDGET_CYCLES / 1000000ULL),
                               (unsigned long long)spin, (unsigned long long)(max_gap / 1000000ULL));
                    }
                }
                if (dt > BLK_HARD_CYCLES) {
                    printf("[virtio-blk] %s sector %lu COLGADO · status=%u used=%u"
                           " expected=%u despues de %llu Mciclos · vueltas=%llu salto_max=%llu Mciclos"
                           " · queue disabled\n",
                           op, (unsigned long)sector,
                           (unsigned)*status_p, (unsigned)used[1],
                           (unsigned)(uint16_t)(g_last_used + 1),
                           (unsigned long long)(dt / 1000000ULL),
                           (unsigned long long)spin, (unsigned long long)(max_gap / 1000000ULL));
                    /* Keep outstanding DMA storage untouched.  A later caller
                     * must not overwrite a request the device still owns. */
                    g_virtio_inited = 0;
                    return -1;
                }
            } else if (spin > 4000000000ULL) {   /* backstop sin TSC */
                printf("[virtio-blk] %s sector %lu COLGADO · sin TSC, %llu vueltas\n",
                       op, (unsigned long)sector, (unsigned long long)spin);
                g_virtio_inited = 0;
                return -1;
            }
        }
    }
    __sync_synchronize(); /* acquire device-written used entry, status and data */
    volatile uint32_t *entry = (volatile uint32_t *)((uintptr_t)used + 4 +
                                (uintptr_t)(g_last_used % g_queue_size) * 8);
    uint16_t expected = (uint16_t)(g_last_used + 1);
    if (used[1] != expected || entry[0] != 0 || *status_p == 0xFF) {
        printf("[virtio-blk] %s sector %lu invalid completion · used=%u expected=%u"
               " id=%u status=%u · queue disabled\n", op, (unsigned long)sector,
               (unsigned)used[1], (unsigned)expected, (unsigned)entry[0], (unsigned)*status_p);
        g_virtio_inited = 0;
        return -1;
    }
    g_last_used = expected;
    /* M-BLK · el tiempo se mira TAMBIEN al salir.  Las muestras de arriba se toman cada 4096 vueltas: si el invitado
     * estuvo detenido y al volver la peticion ya estaba completa, el bucle sale sin haber tomado ninguna y una espera
     * de segundos no dejaba linea.  Medido con tools/blk-wait-repro.py: deteniendo QEMU 3 s una y otra vez, 3 de 4
     * arranques no informaron nada.  Era justo el caso que `salto_max` existe para reconocer. */
    uint64_t end = t0 ? blk_rdtsc() : 0;
#ifndef MUT_BLK_NO_EXIT_SAMPLE
    if (t0 && !warned && end - t0 > BLK_BUDGET_CYCLES && s_blk_slow_budget > 0) {
        s_blk_slow_budget--;
        warned = 1;
    }
#endif
    if (warned) {
        /* La linea que contesta la pregunta: cruzo el presupuesto y aun asi
         * completo. Con el codigo viejo esto era una escritura perdida. */
        if (end - last > max_gap) max_gap = end - last;
        printf("[virtio-blk] %s sector %lu completo igual · %llu Mciclos · vueltas=%llu salto_max=%llu Mciclos\n",
               op, (unsigned long)sector,
               (unsigned long long)((end - t0) / 1000000ULL),
               (unsigned long long)spin, (unsigned long long)(max_gap / 1000000ULL));
    }
    return 0;
}

int virtio_blk_read_sector(uint64_t sector, void *out_buf)
{
    if (!g_virtio_inited) {
        printf("[virtio-blk] read_sector: not initialised\n");
        return -1;
    }

    /* Initialise request struct in DMA memory. */
    virtio_blk_req_t *req = (virtio_blk_req_t *)g_req_vaddr;
    req->type     = VIRTIO_BLK_T_IN;
    req->reserved = 0;
    req->sector   = sector;
    memset(req->data, 0, 512);
    req->status   = 0xFF;   /* anomaly · device writes 0 on success */

    /* Build descriptor table in queue page 0.
     * desc[0]: request header (type=4B + reserved=4B + sector=8B = 16 bytes).
     * desc[1]: data buffer (512 bytes, device writes here).
     * desc[2]: status byte (device writes 0 on success). */
    virtq_desc_t *descs = (virtq_desc_t *)g_queue_vbase;

    descs[0].addr  = (uint64_t)(g_req_paddr + offsetof(virtio_blk_req_t, type));
    descs[0].len   = 16;   /* type(4) + reserved(4) + sector(8) */
    descs[0].flags = VIRTQ_DESC_F_NEXT;
    descs[0].next  = 1;

    descs[1].addr  = (uint64_t)(g_req_paddr + offsetof(virtio_blk_req_t, data));
    descs[1].len   = 512;
    descs[1].flags = VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE;
    descs[1].next  = 2;

    descs[2].addr  = (uint64_t)(g_req_paddr + offsetof(virtio_blk_req_t, status));
    descs[2].len   = 1;
    descs[2].flags = VIRTQ_DESC_F_WRITE;
    descs[2].next  = 0;

    /* Available ring: located at queue_vbase + queue_size * 16 bytes.
     * For queue_size=256: offset = 256 * 16 = 4096 bytes = start of page 1.
     *
     * Available ring layout:
     *   uint16  flags      avail[0]
     *   uint16  idx        avail[1]
     *   uint16  ring[256]  avail[2..257]
     *   uint16  used_event avail[258]
     */
    uintptr_t avail_vaddr = (uintptr_t)g_queue_vbase +
                             (uintptr_t)g_queue_size * sizeof(virtq_desc_t);
    volatile uint16_t *avail = (volatile uint16_t *)avail_vaddr;

    uint16_t prev_idx = avail[1];
    avail[2 + (prev_idx % g_queue_size)] = 0;   /* desc chain head = desc 0 */

    /* Compiler + CPU memory barrier before bumping idx. */
    __asm__ volatile("" ::: "memory");

    avail[1] = (uint16_t)(prev_idx + 1);

    /* Another barrier before notifying the device. */
    __asm__ volatile("" ::: "memory");

    /* Notify queue 0. */
    io_out16(0x10, 0);

    /* Wait for descriptor ownership as well as the request status. */
    volatile uint8_t *status_p = (volatile uint8_t *)&req->status;
    if (blk_wait_used(status_p, "read", sector) != 0) return -1;

    if (*status_p != 0) {
        printf("[virtio-blk] read sector %lu FAILED · status=%u\n",
               (unsigned long)sector, (unsigned)*status_p);
        return -1;
    }

    /* Success. */
    if (out_buf) memcpy(out_buf, req->data, 512);

    /* PR 8 · throttle the per-sector debug trace · was unconditional
     * in PR 2-3 which made the 10x simreboot stress run blow the
     * smoke budget (each cascade replay = 24k sector reads = 22s of
     * serial bandwidth).  Log only the first 16 reads of each boot
     * so the virtio-blk path remains observable but the cascade is
     * not serial-bound during stress.  A future PR can wire this to
     * a verbose flag · the call site is otherwise unchanged. */
    static uint32_t s_read_log_budget = 16;
    if (s_read_log_budget > 0) {
        s_read_log_budget--;
        printf("[virtio-blk] read sector %lu OK · first 16 bytes:",
               (unsigned long)sector);
        for (int i = 0; i < 16; ++i)
            printf(" %02x", (unsigned)req->data[i]);
        printf("\n");
    }

    return 0;
}

/* -----------------------------------------------------------------------
 * virtio_blk_write_sector
 * -----------------------------------------------------------------------
 * Submits a 3-descriptor chain to virtqueue 0 to write one 512-byte sector.
 * Mirrors read_sector but with VIRTIO_BLK_T_OUT (1) and data descriptor
 * has NO WRITE flag (device reads our buffer instead of writing to it).
 *
 * Descriptor chain:
 *   desc[0]: req header (type + reserved + sector, 16 bytes) · NEXT
 *   desc[1]: data buffer (512 bytes, host reads from us)      · NEXT
 *   desc[2]: status byte (device writes 0 on success)         · WRITE
 *
 * Returns 0 on success, -1 on timeout/error.
 * ----------------------------------------------------------------------- */
int virtio_blk_write_sector(uint64_t sector, const void *buf)
{
    if (!g_virtio_inited) {
        printf("[virtio-blk] write_sector: not initialised\n");
        return -1;
    }

    /* Initialise request struct in DMA memory. */
    virtio_blk_req_t *req = (virtio_blk_req_t *)g_req_vaddr;
    req->type     = VIRTIO_BLK_T_OUT;
    req->reserved = 0;
    req->sector   = sector;
    if (buf) memcpy(req->data, buf, 512);
    req->status   = 0xFF;   /* anomaly · device writes 0 on success */

    /* Build descriptor table in queue page 0.
     * desc[0]: request header (type=4B + reserved=4B + sector=8B = 16 bytes).
     * desc[1]: data buffer (512 bytes, device reads from us - NO WRITE flag).
     * desc[2]: status byte (device writes 0 on success - WRITE flag). */
    virtq_desc_t *descs = (virtq_desc_t *)g_queue_vbase;

    descs[0].addr  = (uint64_t)(g_req_paddr + offsetof(virtio_blk_req_t, type));
    descs[0].len   = 16;
    descs[0].flags = VIRTQ_DESC_F_NEXT;
    descs[0].next  = 1;

    descs[1].addr  = (uint64_t)(g_req_paddr + offsetof(virtio_blk_req_t, data));
    descs[1].len   = 512;
    descs[1].flags = VIRTQ_DESC_F_NEXT;   /* NO WRITE flag · device reads from us */
    descs[1].next  = 2;

    descs[2].addr  = (uint64_t)(g_req_paddr + offsetof(virtio_blk_req_t, status));
    descs[2].len   = 1;
    descs[2].flags = VIRTQ_DESC_F_WRITE;
    descs[2].next  = 0;

    /* Available ring at queue_vbase + queue_size * sizeof(virtq_desc_t). */
    uintptr_t avail_vaddr = (uintptr_t)g_queue_vbase +
                             (uintptr_t)g_queue_size * sizeof(virtq_desc_t);
    volatile uint16_t *avail = (volatile uint16_t *)avail_vaddr;

    uint16_t prev_idx = avail[1];
    avail[2 + (prev_idx % g_queue_size)] = 0;

    __asm__ volatile("" ::: "memory");
    avail[1] = (uint16_t)(prev_idx + 1);
    __asm__ volatile("" ::: "memory");

    /* Notify queue 0. */
    io_out16(0x10, 0);

    volatile uint8_t *status_p = (volatile uint8_t *)&req->status;
    if (blk_wait_used(status_p, "write", sector) != 0) return -1;

    if (*status_p != 0) {
        printf("[virtio-blk] write sector %lu FAILED · status=%u\n",
               (unsigned long)sector, (unsigned)*status_p);
        return -1;
    }

    return 0;
}

/* =========================================================================
 * Phase 2d · sotfs_storage_virtio_blk vtable
 *
 * Wraps virtio_blk_read_sector / virtio_blk_write_sector into the
 * sotfs_storage_ops_t interface used by the WAL.  Handles arbitrary
 * (offset, len) via sector-aligned R/M/W for partial sectors at the
 * head/tail of a transfer, and full-sector pass-through for aligned
 * middle ranges.
 * =========================================================================*/
#include <sotfs/wal.h>      /* sotfs_storage_t, sotfs_storage_ops_t */
#include <sotfs/layout.h>   /* SOTFS_IMG_TOTAL_BYTES · single source of truth */
#include <sotfs/storage_virtio_blk.h>  /* A2 · vblk_write_block prototype */

#define VBLK_SECTOR_SIZE 512u
/* SP2 · capacity tracks the image size (layout.h · single source of truth)
 * so the WAL at the image tail stays addressable as regions grow.
 * Deciamos "now 128 MiB": son 528 (layout.h:25, y ese numero se movio nueve
 * veces desde los 96 originales).  Justamente por eso la constante se toma
 * del header y no se escribe aca · el comentario, que si estaba escrito a
 * mano, es el que se pudrio. */
#define VBLK_CAPACITY    (SOTFS_IMG_TOTAL_BYTES)

static uint8_t g_sector_buf[VBLK_SECTOR_SIZE];   /* scratch for RMW */

int vblk_write_block(void *backend, uint64_t offset, const void *buf, size_t len)
{
    (void)backend;
    if (offset + len > VBLK_CAPACITY) return -28;  /* ENOSPC */

    uint64_t       sector    = offset / VBLK_SECTOR_SIZE;
    uint64_t       off_in_s  = offset % VBLK_SECTOR_SIZE;
    size_t         remaining = len;
    const uint8_t *p         = (const uint8_t *)buf;

    /* Leading partial sector: RMW. */
    if (off_in_s != 0) {
        if (virtio_blk_read_sector(sector, g_sector_buf) != 0) return -5;
        size_t can = VBLK_SECTOR_SIZE - (size_t)off_in_s;
        if (can > remaining) can = remaining;
        memcpy(g_sector_buf + off_in_s, p, can);
        if (virtio_blk_write_sector(sector, g_sector_buf) != 0) return -5;
        p         += can;
        remaining -= can;
        sector++;
    }

    /* Full sectors: direct write. */
    while (remaining >= VBLK_SECTOR_SIZE) {
        if (virtio_blk_write_sector(sector, p) != 0) return -5;
        p         += VBLK_SECTOR_SIZE;
        remaining -= VBLK_SECTOR_SIZE;
        sector++;
    }

    /* Trailing partial sector: RMW. */
    if (remaining > 0) {
        if (virtio_blk_read_sector(sector, g_sector_buf) != 0) return -5;
        memcpy(g_sector_buf, p, remaining);
        if (virtio_blk_write_sector(sector, g_sector_buf) != 0) return -5;
    }

    return (int)len;
}

static int vblk_read_block(void *backend, uint64_t offset, void *buf, size_t len)
{
    (void)backend;
    if (offset + len > VBLK_CAPACITY) return -22;  /* EINVAL */

    uint64_t  sector    = offset / VBLK_SECTOR_SIZE;
    uint64_t  off_in_s  = offset % VBLK_SECTOR_SIZE;
    size_t    remaining = len;
    uint8_t  *p         = (uint8_t *)buf;

    /* Leading partial sector. */
    if (off_in_s != 0) {
        if (virtio_blk_read_sector(sector, g_sector_buf) != 0) return -5;
        size_t can = VBLK_SECTOR_SIZE - (size_t)off_in_s;
        if (can > remaining) can = remaining;
        memcpy(p, g_sector_buf + off_in_s, can);
        p         += can;
        remaining -= can;
        sector++;
    }

    /* Full sectors. */
    while (remaining >= VBLK_SECTOR_SIZE) {
        if (virtio_blk_read_sector(sector, p) != 0) return -5;
        p         += VBLK_SECTOR_SIZE;
        remaining -= VBLK_SECTOR_SIZE;
        sector++;
    }

    /* Trailing partial sector. */
    if (remaining > 0) {
        if (virtio_blk_read_sector(sector, g_sector_buf) != 0) return -5;
        memcpy(p, g_sector_buf, remaining);
    }

    return (int)len;
}

static int vblk_flush(void *backend)
{
    (void)backend;
    /* VIRTIO_BLK_T_FLUSH (4) no se emite. El comentario que habia --"skipped
     * for Phase 2d minimal"-- describia la decision pero no su consecuencia,
     * y la consecuencia es al reves de lo que todo el arbol asumia.
     *
     * MEDIDO (tools/blk-cache-probe.py, por QMP, arranque real):
     *   antes de DRIVER_OK   writeback=True
     *   despues              writeback=False
     *   flush_operations     0
     *   costo por escritura  1945 us   contra 173 us con cache=unsafe (11x)
     *
     * O sea: como init() manda features=0 (l.287), QEMU no negocia FLUSH ni
     * CONFIG_WCE y en DRIVER_OK APAGA el write cache del BlockBackend. Con el
     * cache apagado cada escritura baja al plato, y los 11x contra el piso
     * sin durabilidad son ese fsync haciendose sentir.
     *
     * Este stub NO es un agujero de durabilidad: es lo que la hace posible.
     * Emitir T_FLUSH sin mas no cambiaria nada (ya esta todo en el plato), y
     * negociar el bit para poder emitirlo PRENDE el writeback y desarma tres
     * cosas de un saque: el orden payload-antes-que-header de wal.c:610-645
     * (que vale a nivel de completion, no de plato), rwbinstore --que escribe
     * por aca salteandose WAL y blkdev, sin ningun flush-- y la durabilidad
     * gratis de cualquier corte a mitad de sesion.
     *
     * Cambiarlo es una decision de PRODUCTO, no un bug que arreglar: daria
     * ~10x de velocidad con durabilidad en el boundary en vez de por sector,
     * y para tomarla hay que meter primero un flush entre las dos escrituras
     * de wal_append y otro entre bytes e indice en rwbinstore.
     *
     * El regimen esta fijado por `just gate-blk-durability`. Si ese gate se
     * pone en rojo, esta funcion es lo primero que hay que mirar. */
    return 0;
}

static uint64_t vblk_capacity_bytes(void *backend)
{
    (void)backend;
    return VBLK_CAPACITY;
}

static const sotfs_storage_ops_t vblk_ops = {
    .write_block    = vblk_write_block,
    .read_block     = vblk_read_block,
    .flush          = vblk_flush,
    .capacity_bytes = vblk_capacity_bytes,
};

sotfs_storage_t sotfs_storage_virtio_blk(void)
{
    return (sotfs_storage_t) {
        .ops           = &vblk_ops,
        .backend_state = NULL,
    };
}

int sotfs_storage_virtio_blk_ready(void)
{
    return virtio_blk_present() && g_virtio_inited && (g_queue_vbase != NULL);
}
