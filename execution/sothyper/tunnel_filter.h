/* SPDX-License-Identifier: MIT
 * tunnel_filter · qué tramas del invitado pertenecen al túnel Split-TCP.
 *
 * La NIC virtual del invitado no está conectada a ninguna red: sus tramas
 * llegan a la memoria del VMM y a ningún otro lado. De todo lo que el
 * invitado transmite, este filtro deja pasar hacia la pila TCP local del VMM
 * solo dos cosas:
 *   - ARP entre la IP del invitado y la IP del VMM, y
 *   - TCP sobre IPv4 desde <ip invitado>:<puerto de servicio> hacia la IP del VMM.
 * Todo lo demás (IPv6, UDP, ICMP, DHCP, otras direcciones, otros puertos,
 * fragmentos, opciones IP) se descarta y se cuenta por motivo.
 *
 * Es lógica pura: no depende de Microkit, de libvmm ni de lwIP, y se prueba en
 * el host (tests/host/tunnel_filter_test.c).
 *
 * LÍMITE: decide por encabezados. No mira el contenido TCP: lo que el
 * invitado contesta lo valida mercury_gate (`on_response`), no este filtro.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef enum {
    TUNNEL_PASS = 0,
    TUNNEL_DROP_SHORT,       /* trama truncada o más larga que una trama Ethernet */
    TUNNEL_DROP_MAC,         /* origen que no es la NIC del invitado, o destino ajeno al enlace */
    TUNNEL_DROP_ETHERTYPE,   /* ni ARP ni IPv4 (por ejemplo IPv6) */
    TUNNEL_DROP_ARP,         /* ARP que no es entre las dos direcciones del túnel */
    TUNNEL_DROP_IP,          /* IPv4 mal formado, con opciones, fragmentado o con otras direcciones */
    TUNNEL_DROP_PROTO,       /* IPv4 que no es TCP (UDP, ICMP...) */
    TUNNEL_DROP_PORT,        /* TCP desde un puerto que no es el de servicio */
    TUNNEL_VERDICTS
} tunnel_verdict_t;

typedef struct tunnel_policy {
    uint8_t guest_mac[6];
    uint8_t vmm_mac[6];
    uint32_t guest_ip;       /* orden de host */
    uint32_t vmm_ip;
    uint16_t guest_port;     /* único puerto TCP de origen admitido */
} tunnel_policy_t;

/* Veredicto para una trama Ethernet que el invitado transmitió. */
tunnel_verdict_t tunnel_filter_from_guest(const tunnel_policy_t *policy, const uint8_t *frame, size_t len);
