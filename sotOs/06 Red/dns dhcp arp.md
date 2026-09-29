---
tipo: componente
area: sotnet
tags: [componente, sotnet, red]
estado: completo
---

# dns, dhcp y arp

Los servicios de infraestructura de red de sotnet.

## dns.c — engaño DNS

- Tabla de **dominios canary** (16) → IP controlada (el servidor synth).
- **Reenvío síncrono** de consultas reales: `dns_forward_query`, `dns_capture_udp_response`.

> Cuando el atacante resuelve un dominio *IoC* (su C2, su updater), el DNS lo redirige al honeypot, no al mundo real.

## dhcp.c — cliente DHCP

- RFC 2131: DISCOVER→OFFER, REQUEST→ACK contra el DHCP de QEMU (10.0.2.2).
- Sin allocator, frames crudos.

## arp.c — caché ARP

- LRU (16 slots, TTL ~5 min) IPv4→MAC: `arp_cache_learn`, `arp_cache_lookup`.

## route.c — enrutamiento

- Tabla de rutas (8) + gateway por defecto 10.0.2.2: `sotnet_route_init`, `sotnet_route_lookup` (coincidencia de prefijo más largo).

## ipv6.c — IPv6

- ICMPv6 echo + Neighbor Solicitation; dirección link-local fija derivada del MAC. `handle_ipv6` desde `sotnet_poll` (ethertype 0x86dd).

Ver [[sotnet]], [[net-synth]].
