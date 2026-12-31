/* SPDX-License-Identifier: MIT
 * Opciones de lwIP para net_stack. Derivadas de las del echo_server de sDDF,
 * recortadas: IP estática, pocas conexiones, sin estadísticas.
 */
#pragma once
#include <stdlib.h>
#include <stdbool.h>
#include <sddf/network/constants.h>
#include "layout.h"

#define NO_SYS                          1
#define LWIP_TIMERS                     1
#define LWIP_NETCONN                    0
#define LWIP_SOCKET                     0
#define LWIP_ICMP                       1
#define LWIP_DHCP                       1   /* lib_sddf_lwip lo referencia; no se usa: IP estática */
#define LWIP_DHCP_DOES_ACD_CHECK         0
#define LWIP_UDP                        1
#define MEM_ALIGNMENT                   4
#define MEM_SIZE                        0x20000
#define SYS_LIGHTWEIGHT_PROT            0
#define LWIP_NETIF_STATUS_CALLBACK      1
#define CHECKSUM_CHECK_IP               1
#define CHECKSUM_CHECK_UDP              1
#define CHECKSUM_CHECK_TCP              1
#define CHECKSUM_CHECK_ICMP             1
#define CHECKSUM_GEN_IP                 1
#define CHECKSUM_GEN_UDP                1
#define CHECKSUM_GEN_TCP                1
#define CHECKSUM_GEN_ICMP               1
#define TCP_MSS                         1460
#define TCP_WND                         (8 * TCP_MSS)
#define TCP_SND_BUF                     (8 * TCP_MSS)
#define TCP_QUEUE_OOSEQ                 1
/* Cupos por puerto (net_stack.c). Con la cola de espera activada, lwIP no crea
 * para un puerto más conexiones a medio abrir que su cola; sumadas a las de su
 * tabla, un puerto retiene a lo sumo 2 * L_SLOT_CONNS bloques de conexión que la
 * pila no puede reciclar por su cuenta. El fondo alcanza para todos los puertos
 * a la vez, más un margen para las que están terminando de cerrarse. */
#define TCP_LISTEN_BACKLOG              1
#define MEMP_NUM_TCP_PCB                (L_SLOT_COUNT * 2 * L_SLOT_CONNS + 4)
#define MEMP_NUM_TCP_PCB_LISTEN         L_SLOT_COUNT       /* un puerto por slot */
#define MEMP_NUM_TCP_SEG                64
#define MEMP_NUM_PBUF                   64
#define PBUF_POOL_SIZE                  64
#define LWIP_STATS                      0
#define LWIP_PBUF_CUSTOM_DATA           struct pbuf *next_chain;
#define LWIP_PBUF_CUSTOM_DATA_INIT(p)   (p)->next_chain = NULL;
