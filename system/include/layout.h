/* SPDX-License-Identifier: MIT
 * layout.h · constantes compartidas entre el SDF, tools/mkcfg y los PDs. Es la
 * única copia en C de las direcciones del SDF; tests/check_sdf.py falla si divergen.
 *
 * Lo que depende de la placa (dónde están los transportes virtio-mmio, las
 * direcciones físicas de DMA, la forma del reloj) NO está acá: está en
 * system/board/<placa>/board_layout.h, que se incluye más abajo. El build elige la
 * placa con -Isystem/board/<placa>. Lo de este archivo vale para todas.
 */
#pragma once
#include "board_layout.h"

#define L_SCREEN_W 1280
#define L_SCREEN_H 800

/* virtio_input_drv: L_INPUT_NDEV dispositivos en un solo mapeo de MMIO, uno cada
 * L_INPUT_MMIO_STEP (de la placa), y una página de DMA para cada uno. */
#define L_INPUT_NDEV       2
#define L_INPUT_MMIO_VADDR 0x20000000ull
#define L_INPUT_DMA_VADDR  0x20200000ull
#define L_INPUT_DMA_SIZE   0x1000ull          /* por dispositivo */
#define L_INPUT_DMA_TOTAL  0x2000ull          /* = mr_input_dma.size */
#define L_INPUT_IRQ_ID_KBD 0                  /* ids de IRQ en el PD (el canal 1 es el compositor) */
#define L_INPUT_IRQ_ID_PTR 2

/* virtio_gpu_drv (símbolos setvar del driver de sDDF) */
#define L_FB_SIZE               0x800000ull
#define L_GPU_QUEUE_CAP         64   /* QEMU virtio-gpu: QueueNumMax de la controlq = 64 */

/* ---- red (pipeline sDDF) ---- */
#define L_NET_NBUF          512
#define L_NETQ_SIZE         0x4000ull        /* una cola net_queue de 512 descriptores */
#define L_NET_MAC           { 0x52, 0x54, 0x01, 0x00, 0x00, 0x07 }   /* la que fija el driver virtio de sDDF */
#define L_NET_IP            "10.0.2.15"      /* red de usuario de QEMU */

/* Slots gobernados por mercury_gate y el puerto TCP de cada uno. Es la tabla de
 * ruteo completa: net_stack escucha en estos puertos y el gate manda cada
 * conexión al slot de su puerto, y a ningún otro. Un puerto que no figura acá
 * no escucha.
 *   slot 0  LucAs     (lucas_slot_0)     :502     Modbus/TCP
 *   slot 1  sotHyper  (sothyper_vmm_0)   :5020    Modbus/TCP
 *   slot 2  LucAs     (lucas_slot_2)     :20000   DNP3 (el puerto que le asigna IANA)
 *   slot 3  LucAs     (lucas_slot_3)     :6379    RESP (el puerto de Redis)
 *   slot 4  dAVE      (dave_slot_4)      :5030    Modbus/TCP (solo donde la placa tiene dAVE)
 *   slot 5  LucAs     (lucas_slot_5)     :8080    HTTP/1.1 (v1.3)
 *   slot 6  dAVE      (dave_slot_6)      :8081    HTTP/1.1, un servicio de Windows (v1.4; donde hay dAVE)
 * Qué protocolo habla cada uno lo declara la tabla de mercury_gate, no este archivo.
 * En QEMU, el Makefile publica :502 en 127.0.0.1:15020, :5020 en 127.0.0.1:25020,
 * :20000 en 127.0.0.1:35020, :6379 en 127.0.0.1:45020, :5030 en 127.0.0.1:55020 y
 * :8080 en 127.0.0.1:58080 y :8081 en 127.0.0.1:58081. */
#define L_SLOT_COUNT        7
#define L_SLOT0_PORT        502
#define L_SLOT1_PORT        5020
#define L_SLOT2_PORT        20000
#define L_SLOT3_PORT        6379
#define L_SLOT4_PORT        5030
#define L_SLOT5_PORT        8080
#define L_SLOT6_PORT        8081
#define L_SLOT_PORTS        { L_SLOT0_PORT, L_SLOT1_PORT, L_SLOT2_PORT, L_SLOT3_PORT, L_SLOT4_PORT, L_SLOT5_PORT, L_SLOT6_PORT }

/* Qué slots son SEÑUELOS, y a qué se parecen por la red (v1.2; drivers/net_stack/persona.h).
 * Un slot de producción (L_PERSONA_NONE) no hace nada para parecer otra cosa: su pila de red sale
 * como es. Los slots 0, 1, 2, 5 y 6 son de producción. El 3 (el caché) se muestra como un servidor
 * Linux y el 4 (el tanque), como un PLC. */
#define L_PERSONA_NONE      0
#define L_PERSONA_LINUX     1
#define L_PERSONA_WINDOWS   2
#define L_PERSONA_PLC       3
#define L_SLOT_PERSONAS     { L_PERSONA_NONE, L_PERSONA_NONE, L_PERSONA_NONE, L_PERSONA_LINUX, L_PERSONA_PLC, L_PERSONA_NONE, L_PERSONA_NONE }

/* La dirección IP de cada slot (v1.3). Los de producción comparten la de siempre, L_NET_IP. Cada
 * slot señuelo tiene la suya: desde la red es otro host, que contesta solo en su puerto y con la
 * huella de su perfil. Todas están en la red de L_NET_IP y salen por la misma placa. */
#define L_DECOY3_IP         "10.0.2.16"
#define L_DECOY4_IP         "10.0.2.17"
#define L_SLOT_IPS          { L_NET_IP, L_NET_IP, L_NET_IP, L_DECOY3_IP, L_DECOY4_IP, L_NET_IP, L_NET_IP }
#define L_NET_MASK          "255.255.255.0"
/* Qué es cada slot, para mostrarlo (sotWeb, v1.5). Lo que vale es la tabla de mercury_gate:
 * tests/webapp_qemu.py compara esto con lo que dice `mercury status`. */
#define L_SLOT_KINDS        { "LucAs", "sotHyper", "LucAs", "LucAs", "dAVE", "LucAs", "dAVE" }
#define L_SLOT_PROTOS       { "Modbus/TCP", "Modbus/TCP", "DNP3", "RESP", "Modbus/TCP", "HTTP/1.1", "HTTP/1.1" }

/* Cupo de conexiones: cada slot tiene L_SLOT_CONNS lugares PROPIOS, en net_stack y en
 * el gate. Quien llena los de un puerto no ocupa ninguno del otro. Entre net_stack y
 * el gate una conexión se nombra con un id global, slot * L_SLOT_CONNS + lugar, de modo
 * que el id ya dice de qué cupo salió; entre el gate y un slot se nombra con su lugar
 * (0..L_SLOT_CONNS-1, que no puede pasar de SOT_STREAM_MAX_CONNS de sot/stream.h). */
#define L_SLOT_CONNS        4
#define L_NET_CONNS         (L_SLOT_COUNT * L_SLOT_CONNS)

#define L_NETDRV_MMIO_VADDR 0x20000000ull    /* su transporte cae al inicio de una página */
#define L_NETDRV_HWRING_VADDR 0x20200000ull
#define L_NETDRV_HWRING_SIZE  0x10000ull
#define L_NET_DATA_SIZE     0x200000ull

/* ---- disco (driver virtio-blk de sDDF, un solo cliente: sotfs) ----
 * DMA. El dispositivo lee y escribe memoria por su dirección FÍSICA y no hay IOMMU
 * que lo acote: quien le da direcciones al dispositivo puede hacerle tocar cualquier
 * RAM. Acá son dos PDs: virtio_blk_drv (arma los descriptores) y sotfs (le pasa al
 * driver la dirección de cada buffer de datos, como hace un virtualizador de sDDF).
 * Las tres regiones tienen dirección física fija, fuera de la RAM que administra el
 * kernel, igual que las de red; cuáles son lo dice board_layout.h. En una placa con
 * IOMMU esto se reemplaza por la configuración de ese IOMMU; por eso está todo en
 * system/. */
#define L_BLKDRV_MMIO_VADDR    0x20000000ull   /* su transporte cae al inicio de una página */
#define L_BLKDRV_HEADERS_VADDR 0x20200000ull   /* encabezados de pedido virtio-blk */
#define L_BLKDRV_HEADERS_SIZE  0x10000ull
#define L_BLKDRV_VIRTQ_VADDR   0x20210000ull   /* la virtqueue */
#define L_BLKDRV_VIRTQ_SIZE    0x10000ull
#define L_BLK_DATA_SIZE        0x10000ull      /* 16 bloques de 4 KiB */
/* Colas de sDDF entre el driver y sotfs (su protocolo: las dos puntas las escriben). */
#define L_BLKQ_INFO_VADDR      0x40000000ull
#define L_BLKQ_REQ_VADDR       0x40001000ull
#define L_BLKQ_RESP_VADDR      0x40002000ull
#define L_BLKQ_REGION_SIZE     0x1000ull
#define L_BLKQ_CAPACITY        16
#define L_BLKDRV_CH_CLIENT     1               /* canal del driver hacia sotfs */

/* Convención de vaddr común a los PDs de red: colas desde 0x40000000 en pasos de
 * L_NETQ_SIZE, datos desde 0x41000000 en pasos de 2 MiB. */
#define L_Q(n)   (0x40000000ull + (n) * L_NETQ_SIZE)
#define L_D(n)   (0x41000000ull + (n) * 0x200000ull)

/* canales */
#define L_NETDRV_CH_VIRT_RX 1
#define L_NETDRV_CH_VIRT_TX 2
#define L_VIRTRX_CH_DRV     0
#define L_VIRTRX_CH_COPY    1
#define L_VIRTTX_CH_DRV     0
#define L_VIRTTX_CH_CLIENT  1
#define L_COPY_CH_VIRT      0
#define L_COPY_CH_CLIENT    1
#define L_NETSTACK_CH_RX    0
#define L_NETSTACK_CH_TX    1
#define L_NETSTACK_CH_TIMER 2
#define L_NETSTACK_CH_GATE  3
#define L_NETSTACK_PBUF_VADDR 0x42000000ull
#define L_NETSTACK_PBUF_SIZE  0x40000ull
#define L_NETSTACK_NPBUF      1024
#define L_NETSTACK_GATE_VADDR 0x43000000ull
#define L_NETSTACK_CH_WEB   4

/* ---- anillos (sot/ring.h): bytes de la región de datos de UN sentido ----
 * Cada anillo suma una página de 4 KiB del consumidor; un par ocupa
 * SOT_DUPLEX_SPAN(datos) de espacio virtual contiguo. */
#define L_STREAM_RING  0x7000ull    /* flujos por conexión (sot/stream.h) */
#define L_CTL_RING     0x3000ull    /* plano de control (sot/ctl.h) */
#define L_WL_RING      0x3000ull    /* mensajes Wayland (sot/wl.h) */
#define L_WL_SHM_SIZE  0x400000ull  /* región de píxeles de un cliente (mr_wl_*_shm) */
#define L_Z_PAGE       0x1000ull    /* cada página de sot/zsurface.h (mr_z_*_surf, mr_z_*_done) */
#define L_Z_CAP_SIZE   0x400000ull  /* región de captura de un cliente (mr_z_*_cap) */
#define L_Z_WM_RING    0x3000ull    /* eventos de z-core a z-wm (sot/zwm.h) */
#define L_PTY_RING     0x3000ull    /* bytes terminal <-> shell */
#define L_INPUT_RING   0x2000ull    /* eventos de entrada (simple) */
#define L_CON_RING     0x3000ull    /* consola de una nanoVM <-> sotsh_orch */
#define L_FS_LOG_RING  0x7000ull    /* evidencia mercury_gate -> sotfs (simple, sot/evidence.h) */
#define L_TRACE_RING   0x7000ull    /* registros sot_trace -> sotfs (simple, sot/trace.h) */
/* ---- sotWeb (v1.5, sot/web.h) ---- */
#define L_WEB_PORT          9090        /* el puerto de administración, en la dirección de producción */
#define L_WEB_CONNS         8           /* su cupo de conexiones, aparte del de los slots */
#define L_WEB_BUNDLE_RING   0xFF000ull  /* el paquete forense, de sotfs a sot_web (simple) */
#define L_WEB_REQ_RING      0x1000ull   /* los pedidos de sot_web a sotsh_orch (simple) */
#define L_WEB_STATE_SIZE    0x1000ull   /* lo que sotsh_orch le publica a sot_web */
#define L_TRACE_TAIL_SIZE   0x4000ull   /* los últimos registros que publica sot_trace */

/* ---- Mercury ---- */
#define L_TAP_RING     0xF000ull    /* tap de Shadow Twin (simple) */
#define L_VERDICT_RING 0x3000ull    /* veredictos mercury_shadow -> mercury_gate (simple, sot/verdict.h) */
#define L_EVENTS_SIZE  0x8000ull
#define L_NETSTACK_GATE_CH_AT_GATE 1

/* ---- slot 0 (lucAs) ---- */
#define L_GUEST_BASE 0x400000ull     /* donde el enlazador de Linux pone un ejecutable estático */
#define L_GUEST_SIZE 0x2000000ull    /* 32 MiB: imagen + heap + pila */
/* ---- slot 3 (lucAs) ---- */
#define L_SLOT3_GUEST_SIZE 0x400000ull  /* 4 MiB: su programa no usa el heap */
/* ---- slot 4 (dAVE) ---- */
#define L_SLOT4_GUEST_SIZE 0x400000ull  /* 4 MiB: imagen + trampolines + heap + pila */
/* ---- slot 5 (lucAs) ---- */
#define L_SLOT5_GUEST_SIZE 0x400000ull  /* 4 MiB: su programa tampoco usa el heap */
/* ---- slot 6 (dAVE) y su gemelo ---- */
#define L_SLOT6_GUEST_SIZE 0x400000ull  /* 4 MiB: imagen + trampolines + argumentos + heap + pila */

/* ---- slot 1 (nanoVM de sotHyper) ----
 * Su disposición (RAM del invitado, dispositivos emulados, subred del túnel) está en
 * execution/sothyper/vm_layout.h, que es de ese slot y no de la placa. */

/* ---- gemelo de Shadow Twin ---- */
#define L_TWIN_GUEST_SIZE 0x400000ull   /* 4 MiB: alcanza para el servidor Modbus y se reinicia rápido */
