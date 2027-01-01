# SPDX-License-Identifier: MIT
# qemu_virt_aarch64 · lo que el build y las pruebas necesitan saber de esta placa y de
# su arquitectura. Lo lee el Makefile (include) y lo lee tests/board.py, así que el
# formato es estricto: una asignación `NOMBRE := valor` por línea, sin funciones de
# make. Las direcciones que usa el código C están al lado, en board_layout.h.

BOARD        := qemu_virt_aarch64
SDF          := system/clementina.system

# ---- compilación ----
TOOLCHAIN    := arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-elf
CROSS        := aarch64-none-elf-
ARCH_CFLAGS  := -mcpu=cortex-a53 -mstrict-align
GUEST_ARCH_CFLAGS := -mcpu=cortex-a53
ARCH_LDFLAGS :=
RUST_TARGET  := aarch64-unknown-none
# libc mínima de sDDF: qué archivos de su directorio por arquitectura son ensamblador y cuáles C.
SDDF_LIBC_ASM := memcmp memcpy memset strcmp strcpy strlen strncmp
SDDF_LIBC_C   := memmove
# Reloj: el driver de sDDF para el temporizador genérico de ARM.
SDDF_TIMER   := arm
# virtio-gpu: el driver de sDDF suma 0xe00 a la dirección de sus registros; acá el
# transporte 31 está justo en ese offset de su página, así que alcanza con el setvar del SDF.
GPU_REGS_FROM_BUILD :=
GPU_DRV_CFLAGS :=
# sotHyper (slot 1): libvmm 0.2.0 tiene soporte para esta arquitectura.
HAS_SOTHYPER := 1
# dAVE (slot 4): hay Windows para ARM64, y el rustc fijado sabe producir sus ejecutables.
HAS_DAVE := 1

# ---- QEMU ----
# El cargador de Microkit entra por el dispositivo `loader`; el kernel corre en EL2.
QEMU         := qemu-system-aarch64
QEMU_MACHINE := -machine virt,virtualization=on -cpu cortex-a53 -m size=2G -global virtio-mmio.force-legacy=false
QEMU_IMAGE   := -device loader,file=@IMAGE@,addr=0x70000000,cpu-num=0
QEMU_USER    := qemu-aarch64
# Transporte virtio-mmio de cada dispositivo (el N de bus=virtio-mmio-bus.N); ver board_layout.h.
BUS_KBD      := 0
BUS_TABLET   := 1
BUS_NET      := 8
BUS_BLK      := 16
BUS_GPU      := 31
