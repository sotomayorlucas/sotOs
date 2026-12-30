/* SPDX-License-Identifier: MIT
 * tunnel_filter · ver tunnel_filter.h.
 */
#include "tunnel_filter.h"

#define ETH_HDR 14u
#define ETH_FRAME_MAX 1514u
#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define ARP_LEN 28u
#define IPV4_HDR 20u
#define TCP_HDR 20u
#define IPPROTO_TCP 6u

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int mac_equal(const uint8_t *a, const uint8_t *b)
{
    int diff = 0;
    for (int i = 0; i < 6; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

static int mac_is_broadcast(const uint8_t *a)
{
    static const uint8_t all_ones[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    return mac_equal(a, all_ones);
}

/* ARP Ethernet/IPv4 en el que el invitado habla de sí mismo y pregunta (o le
 * contesta) al VMM. Un ARP gratuito o por otra dirección no pasa. */
static tunnel_verdict_t check_arp(const tunnel_policy_t *policy, const uint8_t *arp, size_t len)
{
    if (len < ARP_LEN) return TUNNEL_DROP_SHORT;
    int ethernet_ipv4 = be16(arp) == 1 && be16(arp + 2) == ETHERTYPE_IPV4 && arp[4] == 6 && arp[5] == 4;
    int request_or_reply = be16(arp + 6) == 1 || be16(arp + 6) == 2;
    int from_guest = mac_equal(arp + 8, policy->guest_mac) && be32(arp + 14) == policy->guest_ip;
    int about_vmm = be32(arp + 24) == policy->vmm_ip;
    if (!ethernet_ipv4 || !request_or_reply || !from_guest || !about_vmm) return TUNNEL_DROP_ARP;
    return TUNNEL_PASS;
}

/* IPv4 sin opciones ni fragmentos, del invitado al VMM, que lleva TCP desde el
 * puerto de servicio. */
static tunnel_verdict_t check_ipv4(const tunnel_policy_t *policy, const uint8_t *ip, size_t len)
{
    if (len < IPV4_HDR) return TUNNEL_DROP_SHORT;
    uint16_t total = be16(ip + 2);
    uint16_t frag = be16(ip + 6);
    int plain_header = ip[0] == 0x45 && total >= IPV4_HDR && total <= len;
    int whole = (frag & 0x3fff) == 0;                  /* ni MF ni desplazamiento */
    int tunnel_addrs = be32(ip + 12) == policy->guest_ip && be32(ip + 16) == policy->vmm_ip;
    if (!plain_header || !whole || !tunnel_addrs) return TUNNEL_DROP_IP;
    if (ip[9] != IPPROTO_TCP) return TUNNEL_DROP_PROTO;
    if (total < IPV4_HDR + TCP_HDR) return TUNNEL_DROP_SHORT;
    if (be16(ip + IPV4_HDR) != policy->guest_port) return TUNNEL_DROP_PORT;
    return TUNNEL_PASS;
}

tunnel_verdict_t tunnel_filter_from_guest(const tunnel_policy_t *policy, const uint8_t *frame, size_t len)
{
    if (len < ETH_HDR || len > ETH_FRAME_MAX) return TUNNEL_DROP_SHORT;
    const uint8_t *dst = frame;
    const uint8_t *src = frame + 6;
    uint16_t ethertype = be16(frame + 12);
    if (!mac_equal(src, policy->guest_mac)) return TUNNEL_DROP_MAC;
    if (ethertype == ETHERTYPE_ARP) {
        if (!mac_is_broadcast(dst) && !mac_equal(dst, policy->vmm_mac)) return TUNNEL_DROP_MAC;
        return check_arp(policy, frame + ETH_HDR, len - ETH_HDR);
    }
    if (ethertype == ETHERTYPE_IPV4) {
        if (!mac_equal(dst, policy->vmm_mac)) return TUNNEL_DROP_MAC;
        return check_ipv4(policy, frame + ETH_HDR, len - ETH_HDR);
    }
    return TUNNEL_DROP_ETHERTYPE;
}
