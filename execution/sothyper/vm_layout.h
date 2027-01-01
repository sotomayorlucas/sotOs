/* SPDX-License-Identifier: MIT
 * vm_layout.h · lo que el VMM y el invitado tienen que acordar de antemano.
 *
 * Es la única copia en C de la disposición de la nanoVM. Las mismas
 * direcciones figuran en guest/nanovm.dts (lo que el invitado cree) y en los
 * dos SDF que tienen este slot (lo que seL4 mapea); tests/check_sdf.py las
 * compara.
 */
#pragma once

/* ---- memoria física del invitado ---- */
#define VM_RAM_START    0x40000000ull
#define VM_RAM_SIZE     0x10000000ull     /* 256 MiB */
#define VM_INITRD_ADDR  0x4d000000ull
#define VM_DTB_ADDR     0x4f000000ull

/* ---- dispositivos virtio-mmio emulados (no hay nada mapeado ahí) ---- */
#define VM_CONSOLE_BASE 0x130000ull
#define VM_CONSOLE_IRQ  74                /* SPI 42 */
#define VM_WL_BASE      0x140000ull       /* segunda virtio-console: el túnel Wayland (/dev/hvc1) */
#define VM_WL_IRQ       75                /* SPI 43 */
#define VM_WL2_BASE     0x150000ull       /* los túneles del segundo y el tercer cliente (/dev/hvc2 y hvc3) */
#define VM_WL2_IRQ      77                /* SPI 45 */
#define VM_WL3_BASE     0x170000ull
#define VM_WL3_IRQ      78                /* SPI 46 */
#define VM_WL_CLIENTS   3                 /* clientes Wayland del invitado, cada uno con su túnel */
#define VM_NET_BASE     0x160000ull
#define VM_NET_IRQ      76                /* SPI 44 */
#define VM_VIRTIO_SIZE  0x200ull

/* ---- túnel: subred privada punto a punto entre el VMM y el invitado ----
 * No es ruteable ni sale del PD: existe solo en la memoria de sothyper_vmm_0. */
#define VM_TUNNEL_VMM_IP    0x0a4d0001u   /* 10.77.0.1, extremo del VMM (lwIP) */
#define VM_TUNNEL_GUEST_IP  0x0a4d0002u   /* 10.77.0.2, eth0 del invitado (guest/S45sotbox) */
#define VM_TUNNEL_NETMASK   0xfffffffcu   /* /30 */
#define VM_TUNNEL_PORT      502           /* único puerto TCP del invitado que el túnel alcanza */
#define VM_GUEST_MAC        { 0x52, 0x54, 0x00, 0x4d, 0x00, 0x02 }
#define VM_VMM_MAC          { 0x52, 0x54, 0x00, 0x4d, 0x00, 0x01 }
