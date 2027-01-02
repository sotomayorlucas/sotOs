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
#define MEM_SIZE                        0x30000     /* 0x20000 de los slots + 0x10000 del puerto de gestión (web_lane.h) */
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
/* La huella de red de los slots señuelo (net_stack.c, persona.h). lwIP llama a estas tres funciones
 * de net_stack en cada segmento; para un puerto de producción no hacen nada. */
#define LWIP_TCP_PCB_NUM_EXT_ARGS       1   /* el perfil de una conexión señuelo */
struct tcp_pcb;
struct tcp_hdr;
struct pbuf;
unsigned char net_persona_optlen(const struct tcp_pcb *pcb, unsigned char internal_len);
unsigned int *net_persona_shape(struct pbuf *p, struct tcp_hdr *hdr, const struct tcp_pcb *pcb, unsigned int *opts);
signed char net_persona_in(struct tcp_pcb *pcb, struct tcp_hdr *hdr, unsigned short optlen, unsigned short opt1len, unsigned char *opt2,
                           struct pbuf *p);
#define LWIP_HOOK_TCP_OUT_TCPOPT_LENGTH(pcb, len)        net_persona_optlen(pcb, len)
#define LWIP_HOOK_TCP_OUT_ADD_TCPOPTS(p, hdr, pcb, opts) net_persona_shape(p, hdr, pcb, opts)
#define LWIP_HOOK_TCP_INPACKET_PCB(pcb, hdr, optlen, opt1len, opt2, p) net_persona_in(pcb, hdr, optlen, opt1len, opt2, p)
/* Cada slot señuelo tiene su dirección IP y su interfaz (v1.3, net_stack.c). Lo que sale con la
 * dirección de un señuelo sale por la interfaz de ese señuelo; lo demás, por la de siempre. */
struct netif;
struct ip4_addr;
struct netif *net_route_by_source(const struct ip4_addr *src, const struct ip4_addr *dest);
#define LWIP_HOOK_IP4_ROUTE_SRC(src, dest)               net_route_by_source(src, dest)
/* Cupos por puerto (net_stack.c). Con la cola de espera activada, lwIP no crea
 * para un puerto más conexiones a medio abrir que su cola; sumadas a las de su
 * tabla, un puerto retiene a lo sumo 2 * L_SLOT_CONNS bloques de conexión que la
 * pila no puede reciclar por su cuenta. El fondo alcanza para todos los puertos
 * a la vez, más un margen para las que están terminando de cerrarse. */
#define TCP_LISTEN_BACKLOG              1
/* El puerto de gestión de sotWeb (v1.5) tiene su parte de cada fondo, sumada a la de los slots: lo
 * que ocupe no se lo saca a ellos. web_lane.c no pasa de WEB_UNSENT_MAX bytes sin confirmar por conexión. */
#define MEMP_NUM_TCP_PCB                (L_SLOT_COUNT * 2 * L_SLOT_CONNS + 4 + 2 * L_WEB_CONNS)
#define MEMP_NUM_TCP_PCB_LISTEN         (L_SLOT_COUNT + 1) /* un puerto por slot, y el de gestión */
#define MEMP_NUM_TCP_SEG                (64 + 6 * L_WEB_CONNS)
#define MEMP_NUM_PBUF                   64
#define PBUF_POOL_SIZE                  64
#define LWIP_STATS                      0
#define LWIP_PBUF_CUSTOM_DATA           struct pbuf *next_chain;
#define LWIP_PBUF_CUSTOM_DATA_INIT(p)   (p)->next_chain = NULL;
