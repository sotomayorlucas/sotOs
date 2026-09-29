---
tipo: componente
area: sotnet
tags: [componente, sotnet, red]
estado: completo
---

# sotnet · pila de red

**sotnet** (`src/sotnet/`) es la pila Ethernet/ARP/ICMP/TCP mínima sobre virtio-net, más el **fingerprint TCP** que suplanta un Linux real.

## Capas

| Módulo | Qué hace |
|---|---|
| `sotnet.c` | Ethernet/ARP/ICMP sobre virtio-net (`sotnet_init`, `sotnet_poll`) |
| `tcp.c` | dispatcher TCP + tabla de conexiones (8 conns, buffers 256 B) |
| `tcp_data.c` | T3, camino de datos ESTABLISHED |
| `tcp_fp.c` | **fingerprint** TCP/IP (IP-ID, TTL, parseo WS/SACK/TS) |
| `tcp_server.c` | T1, handshake pasivo (LISTEN/SYN_RCVD) |
| `tcp_client.c` | T2, apertura activa (puertos efímeros RFC 6056, ISN aleatorio) |
| `tcp_close.c` | T4, cierre RFC 793 §3.5 |
| `tcp_timer.c` | T5, retransmisión + limpieza TIME_WAIT (pacing por `rdtsc`) |
| `tcp_audit.c` | T8, hook de apertura → `ANOMALY_EV_TCP_OPEN` |
| `synth.c` | stub de Internet sintético (desvía Tier-2 a contadores + IPC) |
| `dns.c` | engaño DNS (tabla canary → IP del servidor synth) |
| `dhcp.c` | cliente DHCP RFC 2131 |
| `arp.c` | caché ARP LRU (16 slots) |
| `ipv6.c` | IPv6 + ICMPv6 echo + NS |
| `route.c` | tabla de rutas (8) + gateway 10.0.2.2 |

## El fingerprint (JA3S)

El SYN-ACK se construye con opciones fijas de Linux:

```c
LINUX_SYNACK_OPTS   /* MSS=1460, SACK, Window Scale=10, TS-off */
LINUX_SYNACK_WINDOW
```

`sotfp_next_ip_id`, `sotfp_ip_set`, `sotfp_parse_wscale`, `sotfp_parse_client_opts` — suplantan un Linux con timestamps desactivados (TS-off).

## Los workers T1–T8

Partición de la máquina de estados TCP con patrón **weak → strong override**: el esqueleto en `tcp.c` delega por estado a un worker que se sobreescribe con la implementación fuerte.

## El `rdtsc`-pacing (T5)

> La tasa de ticks no debe depender de lo rápido que gire el fault loop — el `watch` del operador lo rompía. `tcp_timer_tick` usa pacing por `rdtsc`.

## synth.c — el desvío

`synth_record_redirect`, `synth_redirect_emit`, contadores por-pid — desvía el `sendto` de un sotBox Tier-2 (path aislado) a contadores + IPC en vez de la red real.

## API

| Firma | Contrato |
|---|---|
| `int sotnet_init(...)` / `void sotnet_poll(...)` | Ethernet/ARP/ICMP + poll |
| `int sotnet_tcp_close(...)` | cierre RFC 793 |
| `void tcp_timer_tick(...)` | retransmisión + TIME_WAIT (pacing `rdtsc`) |
| `void synth_record_redirect(...)` | desvía Tier-2 a contadores + IPC |
| `int dns_forward_query(...)` | reenvío DNS |

Ver [[tcp]], [[net-synth]], [[04 LucAs/handlers_net|handlers_net]].
