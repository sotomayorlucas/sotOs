/* SPDX-License-Identifier: MIT
 * board_layout.h · lo que layout.h necesita saber de la placa `qemu_virt_riscv64`.
 *
 * Es la contraparte de system/board/qemu_virt_aarch64/board_layout.h: los mismos
 * nombres L_*, con los números de esta máquina. tests/check_sdf.py lo compara con
 * system/clementina_riscv64.system y con el device tree.
 *
 * Plano virtio-mmio de QEMU `virt` en RISC-V: 8 transportes de 0x1000 bytes desde
 * 0x10001000, el transporte n en la fuente n+1 del PLIC, por nivel. Cada uno ya
 * ocupa una página de 4 KiB propia, así que no hace falta saltearse ninguno:
 *   bus.0   0x10001000  IRQ 1  virtio-keyboard
 *   bus.1   0x10002000  IRQ 2  virtio-tablet   (página contigua; mismo driver que el teclado)
 *   bus.2   0x10003000  IRQ 3  virtio-net
 *   bus.3   0x10004000  IRQ 4  virtio-blk      (el disco de sotFS)
 *   bus.4   0x10005000  IRQ 5  virtio-gpu
 * El reloj es el RTC goldfish (0x00101000, IRQ 11): acá no hay un temporizador por
 * CPU que seL4 le preste a un PD, como el genérico de ARM.
 *
 * DMA. El kernel del SDK administra 2 GiB menos 2 MiB de RAM, de 0x80200000 a
 * 0x100000000 (los primeros 2 MiB son del firmware SBI). A QEMU se le piden 3 GiB
 * (system/board/qemu_virt_riscv64/board.mk): el GiB de arriba, desde 0x100000000,
 * es RAM real que seL4 ve como memoria de dispositivo, y ahí van las regiones de
 * DMA con dirección física fija. Es el mismo arreglo que en AArch64, donde el
 * sobrante queda por debajo. No hay IOMMU que acote lo que un dispositivo toca.
 */
#pragma once

/* virtio_input_drv: cada dispositivo en su página; el driver mapea las dos juntas. */
#define L_INPUT_MMIO_OFF   0x0ull
#define L_INPUT_MMIO_STEP  0x1000ull
#define L_INPUT_DMA_PADDR  0x100000000ull

/* red */
#define L_NETDRV_HWRING_PADDR 0x100010000ull
#define L_NET_RXDMA_PADDR     0x100200000ull
#define L_NET_TXDMA_PADDR     0x100400000ull

/* disco */
#define L_BLKDRV_VIRTQ_PADDR   0x100020000ull
#define L_BLKDRV_HEADERS_PADDR 0x100030000ull
#define L_BLK_DATA_PADDR       0x100040000ull   /* buffer de datos: lo mapea solo sotfs */

/* virtio_gpu_drv: el transporte empieza al principio de su página (ver
 * drivers/virtio_gpu_regs/regs_base.c, que es quien usa estas dos). */
#define L_GPUDRV_MMIO_VADDR 0x20000000ull
#define L_GPU_MMIO_PAGE_OFF 0x0ull

/* timer_driver: el RTC goldfish tiene una página de registros. */
#define L_TIMER_NREGIONS   1
#define L_TIMER_MMIO_VADDR 0x20000000ull
#define L_TIMER_MMIO_SIZE  0x1000ull
