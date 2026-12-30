/* SPDX-License-Identifier: MIT
 * Prueba de host de execution/sothyper/tunnel_filter.c: qué tramas del
 * invitado pertenecen al túnel Split-TCP y cuáles se descartan.
 *
 * Cada caso negativo parte de una trama que SÍ pasa y le cambia una sola cosa,
 * así que un filtro que aceptara todo, o que rechazara todo, no la aprueba.
 */
#include <stdio.h>
#include <string.h>
#include "tunnel_filter.h"

static const tunnel_policy_t policy = {
    .guest_mac = { 0x52, 0x54, 0x00, 0x4d, 0x00, 0x02 },
    .vmm_mac = { 0x52, 0x54, 0x00, 0x4d, 0x00, 0x01 },
    .guest_ip = 0x0a4d0002u,
    .vmm_ip = 0x0a4d0001u,
    .guest_port = 502,
};

static int failures, checks;

static void expect(const char *name, tunnel_verdict_t got, tunnel_verdict_t want)
{
    checks++;
    if (got != want) {
        failures++;
        printf("  FALLA %s: veredicto %d, se esperaba %d\n", name, got, want);
    }
}

static void put16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v & 0xffff);
}

/* Segmento TCP del invitado (puerto 502) al VMM: la trama que el túnel espera. */
static size_t tcp_frame(uint8_t *f)
{
    memset(f, 0, 64);
    memcpy(f, policy.vmm_mac, 6);
    memcpy(f + 6, policy.guest_mac, 6);
    put16(f + 12, 0x0800);
    f[14] = 0x45;
    put16(f + 16, 40);              /* largo total: IP + TCP sin datos */
    f[23] = 6;                      /* TCP */
    put32(f + 26, policy.guest_ip);
    put32(f + 30, policy.vmm_ip);
    put16(f + 34, 502);             /* puerto de origen */
    put16(f + 36, 49152);
    return 54;
}

/* Pedido ARP del invitado por la dirección del VMM. */
static size_t arp_frame(uint8_t *f)
{
    memset(f, 0, 64);
    memset(f, 0xff, 6);
    memcpy(f + 6, policy.guest_mac, 6);
    put16(f + 12, 0x0806);
    put16(f + 14, 1);
    put16(f + 16, 0x0800);
    f[18] = 6;
    f[19] = 4;
    put16(f + 20, 1);
    memcpy(f + 22, policy.guest_mac, 6);
    put32(f + 28, policy.guest_ip);
    put32(f + 38, policy.vmm_ip);
    return 42;
}

static void test_tcp(void)
{
    uint8_t f[64];
    size_t n = tcp_frame(f);
    expect("tcp del tunel pasa", tunnel_filter_from_guest(&policy, f, n), TUNNEL_PASS);

    tcp_frame(f);
    put16(f + 34, 22);
    expect("tcp desde otro puerto (ssh)", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_PORT);

    tcp_frame(f);
    put32(f + 30, 0x08080808u);
    expect("ip hacia afuera del tunel", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_IP);

    tcp_frame(f);
    put32(f + 26, 0x0a4d0003u);
    expect("ip de origen falsificada", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_IP);

    tcp_frame(f);
    f[23] = 17;
    expect("udp", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_PROTO);

    tcp_frame(f);
    f[23] = 1;
    expect("icmp", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_PROTO);

    tcp_frame(f);
    f[14] = 0x46;
    expect("ip con opciones", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_IP);

    tcp_frame(f);
    put16(f + 20, 0x2000);
    expect("fragmento (MF)", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_IP);

    tcp_frame(f);
    put16(f + 20, 0x0010);
    expect("fragmento (desplazamiento)", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_IP);

    tcp_frame(f);
    put16(f + 16, 1500);
    expect("largo ip mayor que la trama", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_IP);

    tcp_frame(f);
    put16(f + 16, 24);
    expect("sin lugar para el encabezado tcp", tunnel_filter_from_guest(&policy, f, 14 + 24), TUNNEL_DROP_SHORT);

    tcp_frame(f);
    f[11] ^= 1;
    expect("mac de origen ajena", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_MAC);

    tcp_frame(f);
    memset(f, 0xff, 6);
    expect("ip a difusion", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_MAC);
}

static void test_arp(void)
{
    uint8_t f[64];
    size_t n = arp_frame(f);
    expect("arp por el vmm pasa", tunnel_filter_from_guest(&policy, f, n), TUNNEL_PASS);

    arp_frame(f);
    put16(f + 20, 2);
    memcpy(f, policy.vmm_mac, 6);
    expect("respuesta arp al vmm pasa", tunnel_filter_from_guest(&policy, f, n), TUNNEL_PASS);

    arp_frame(f);
    put32(f + 38, 0x0a4d0003u);
    expect("arp por otra direccion", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_ARP);

    arp_frame(f);
    put32(f + 38, policy.guest_ip);
    expect("arp gratuito", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_ARP);

    arp_frame(f);
    put32(f + 28, policy.vmm_ip);
    expect("arp que suplanta al vmm", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_ARP);

    arp_frame(f);
    expect("arp truncado", tunnel_filter_from_guest(&policy, f, 30), TUNNEL_DROP_SHORT);
}

static void test_other(void)
{
    uint8_t f[1600];
    size_t n = tcp_frame(f);
    put16(f + 12, 0x86dd);
    expect("ipv6", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_ETHERTYPE);

    tcp_frame(f);
    put16(f + 12, 0x8100);
    expect("vlan", tunnel_filter_from_guest(&policy, f, n), TUNNEL_DROP_ETHERTYPE);

    tcp_frame(f);
    expect("trama de 10 bytes", tunnel_filter_from_guest(&policy, f, 10), TUNNEL_DROP_SHORT);
    expect("trama vacia", tunnel_filter_from_guest(&policy, f, 0), TUNNEL_DROP_SHORT);

    memset(f, 0, sizeof f);
    tcp_frame(f);
    expect("trama mas larga que ethernet", tunnel_filter_from_guest(&policy, f, 1515), TUNNEL_DROP_SHORT);
}

int main(void)
{
    test_tcp();
    test_arp();
    test_other();
    if (failures) {
        printf("tunnel_filter_test: %d de %d FALLAN\n", failures, checks);
        return 1;
    }
    printf("tunnel_filter_test: ok (%d casos: 3 que pasan, %d que se descartan)\n", checks, checks - 3);
    return 0;
}
