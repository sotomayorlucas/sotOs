/* SPDX-License-Identifier: MIT
 * Opciones de lwIP para el extremo del VMM en el túnel Split-TCP.
 *
 * Esta pila habla con UN par (el invitado) por UN enlace que vive en la
 * memoria de este PD. Todo lo que no hace falta para abrir conexiones TCP
 * salientes hacia el invitado está apagado y sus fuentes ni se enlazan (ver
 * VMM_LWIP_SRC en el Makefile): sin UDP, sin ICMP, sin DHCP, sin IPv6, sin
 * reenvío, sin fragmentación, sin sockets que escuchen.
 */
#pragma once
#include <stdlib.h>
#include <stdbool.h>

#define NO_SYS                          1
#define LWIP_TIMERS                     1
#define LWIP_NETCONN                    0
#define LWIP_SOCKET                     0
#define LWIP_IPV4                       1
#define LWIP_IPV6                       0
#define LWIP_ARP                        1
#define LWIP_ETHERNET                   1
#define LWIP_TCP                        1
#define LWIP_UDP                        0
#define LWIP_ICMP                       0
#define LWIP_RAW                        0
#define LWIP_DHCP                       0
#define LWIP_AUTOIP                     0
#define LWIP_ACD                        0
#define LWIP_IGMP                       0
#define LWIP_DNS                        0
#define IP_FORWARD                      0
#define IP_REASSEMBLY                   0
#define IP_FRAG                         0
#define LWIP_SINGLE_NETIF               1
#define LWIP_HAVE_LOOPIF                0
#define LWIP_NETIF_STATUS_CALLBACK      0
#define ARP_QUEUEING                    0
#define LWIP_STATS                      0
#define SYS_LIGHTWEIGHT_PROT            0

#define MEM_ALIGNMENT                   8
#define MEM_SIZE                        0x10000
#define TCP_MSS                         1460
#define TCP_WND                         (4 * TCP_MSS)
#define TCP_SND_BUF                     (4 * TCP_MSS)
#define TCP_QUEUE_OOSEQ                 0
#define TCP_LISTEN_BACKLOG              0
#define MEMP_NUM_TCP_PCB                8       /* SOT_STREAM_MAX_CONNS activas + las que esperan en TIME_WAIT */
#define MEMP_NUM_TCP_PCB_LISTEN         1       /* lwIP exige al menos uno; nunca se usa: el VMM no escucha */
#define MEMP_NUM_TCP_SEG                32
#define MEMP_NUM_PBUF                   32
#define PBUF_POOL_SIZE                  32

#define CHECKSUM_CHECK_IP               1
#define CHECKSUM_CHECK_TCP              1
#define CHECKSUM_GEN_IP                 1
#define CHECKSUM_GEN_TCP                1
