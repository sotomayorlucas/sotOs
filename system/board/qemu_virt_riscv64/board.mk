# SPDX-License-Identifier: MIT
# qemu_virt_riscv64 · lo que el build y las pruebas necesitan saber de esta placa y de
# su arquitectura (rv64gc). Lo lee el Makefile (include) y lo lee tests/board.py, así
# que el formato es estricto: una asignación `NOMBRE := valor` por línea, sin funciones
# de make. Las direcciones que usa el código C están al lado, en board_layout.h.

BOARD        := qemu_virt_riscv64
SDF          := system/clementina_riscv64.system

# ---- compilación ----
# rv64imafdc con la ABI lp64d: la misma con que viene compilada libmicrokit en el SDK.
TOOLCHAIN    := xpack-riscv-none-elf-gcc-14.2.0-3
CROSS        := riscv-none-elf-
ARCH_CFLAGS  := -march=rv64imafdc_zicsr_zifencei -mabi=lp64d -mcmodel=medany -mstrict-align
GUEST_ARCH_CFLAGS := -march=rv64imafdc_zicsr_zifencei -mabi=lp64d -mcmodel=medany
ARCH_LDFLAGS := -m elf64lriscv
RUST_TARGET  := riscv64gc-unknown-none-elf
# libc mínima de sDDF: qué archivos de su directorio por arquitectura son ensamblador y cuáles C.
SDDF_LIBC_ASM := memset strcmp
SDDF_LIBC_C   := memcmp memcpy memmove strcpy strlen strncmp
# Reloj: el driver de sDDF para el RTC goldfish de QEMU.
SDDF_TIMER   := goldfish
# virtio-gpu: el driver de sDDF suma 0xe00 a la dirección de sus registros, y en esta
# máquina cada transporte empieza al principio de su página. El SDF no puede expresar
# una dirección corrida, así que el valor lo define drivers/virtio_gpu_regs/regs_base.c,
# que se enlaza con el driver. El driver no se toca; se compila con -fcommon para que su
# declaración y esa definición sean la misma variable (y sin datos "chicos" aparte, que
# el guion de enlace de Microkit no ubica).
GPU_REGS_FROM_BUILD := 1
GPU_DRV_CFLAGS := -fcommon -msmall-data-limit=0
# sotHyper (slot 1): libvmm 0.2.0 no tiene soporte para RISC-V y el kernel del SDK no
# trae la extensión H. En esta placa el sistema se arma sin el slot 1.
# TODO(clementina): sotHyper en RISC-V, cuando libvmm y el SDK de Microkit soporten invitados ahí.
HAS_SOTHYPER :=
# dAVE (slot 4): no existe Windows para RISC-V, así que no hay programa que confinar ahí.
HAS_DAVE :=

# ---- QEMU ----
# QEMU arranca con su OpenSBI y le pasa el control al cargador de Microkit (-kernel).
# 3 GiB: los 2 que administra el kernel y 1 más arriba, para DMA (ver board_layout.h).
QEMU         := qemu-system-riscv64
QEMU_MACHINE := -machine virt -cpu rv64 -m size=3G -global virtio-mmio.force-legacy=false
QEMU_IMAGE   := -kernel @IMAGE@
QEMU_USER    := qemu-riscv64
# Transporte virtio-mmio de cada dispositivo (el N de bus=virtio-mmio-bus.N); ver board_layout.h.
BUS_KBD      := 0
BUS_TABLET   := 1
BUS_NET      := 2
BUS_BLK      := 3
BUS_GPU      := 4
