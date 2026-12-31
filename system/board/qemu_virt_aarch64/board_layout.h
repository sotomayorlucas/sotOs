/* SPDX-License-Identifier: MIT
 * board_layout.h · lo que layout.h necesita saber de la placa `qemu_virt_aarch64`.
 *
 * Acá vive todo número que depende de la máquina y no del sistema: dónde están los
 * transportes virtio-mmio, qué direcciones físicas se usan para DMA y qué forma
 * tiene el reloj. system/include/layout.h incluye este archivo (el build elige el
 * directorio de la placa con -I) y el resto del árbol solo ve los nombres L_*.
 * tests/check_sdf.py lo compara con system/clementina.system y con el device tree.
 *
 * Plano virtio-mmio de QEMU `virt` en AArch64: 32 transportes de 0x200 bytes desde
 * 0x0a000000, el transporte n con la SPI 16+n (IRQ 48+n del GIC), por flanco. Se usa
 * un dispositivo por página de 4 KiB para que el aislamiento por MMU valga también
 * entre drivers:
 *   bus.0   0x0a000000  IRQ 48  virtio-keyboard (página 0)
 *   bus.1   0x0a000200  IRQ 49  virtio-tablet   (página 0: mismo driver, ver drivers/virtio_input)
 *   bus.8   0x0a001000  IRQ 56  virtio-net      (página 1)
 *   bus.16  0x0a002000  IRQ 64  virtio-blk      (página 2; el disco de sotFS)
 *   bus.31  0x0a003e00  IRQ 79  virtio-gpu      (página 3; el driver de sDDF fija el offset 0xe00)
 *
 * DMA. QEMU le da a la máquina 2 GiB de RAM desde 0x40000000, y el kernel del SDK
 * solo administra desde 0x60000000. Lo que queda abajo es RAM real que seL4 ve como
 * memoria de dispositivo: ahí van las regiones de DMA, con dirección física fija.
 * No hay IOMMU que acote lo que un dispositivo toca.
 */
#pragma once

/* virtio_input_drv: los dos dispositivos comparten una página de registros. */
#define L_INPUT_MMIO_OFF   0x0ull
#define L_INPUT_MMIO_STEP  0x200ull
#define L_INPUT_DMA_PADDR  0x50000000ull

/* red */
#define L_NETDRV_HWRING_PADDR 0x50010000ull
#define L_NET_RXDMA_PADDR     0x50200000ull
#define L_NET_TXDMA_PADDR     0x50400000ull

/* disco */
#define L_BLKDRV_VIRTQ_PADDR   0x50020000ull
#define L_BLKDRV_HEADERS_PADDR 0x50030000ull
#define L_BLK_DATA_PADDR       0x50040000ull   /* buffer de datos: lo mapea solo sotfs */

/* virtio_gpu_drv: el transporte 31 está en el offset 0xe00 de su página, que es el que
 * el driver de sDDF da por sentado. */
#define L_GPUDRV_MMIO_VADDR 0x20000000ull
#define L_GPU_MMIO_PAGE_OFF 0xe00ull

/* timer_driver: el temporizador genérico de ARM no tiene registros mapeados, solo su IRQ. */
#define L_TIMER_NREGIONS   0
#define L_TIMER_MMIO_VADDR 0x0ull
#define L_TIMER_MMIO_SIZE  0x0ull
