---
tipo: componente
area: sotnet
tags: [componente, sotnet, red]
estado: completo
---

# tcp · máquina de estados

**`tcp.c`** es el esqueleto de la máquina de estados TCP, particionada en **workers T1–T8** con patrón *weak → strong override*.

## Los workers

| Worker | Estado | Funciones |
|---|---|---|
| T1 `tcp_server` | LISTEN/SYN_RCVD | `tcp_server_on_syn/on_ack`, `tcp_passive_open`, `tcp_accept_dequeue` |
| T2 `tcp_client` | SYN_SENT | `tcp_active_open`, `tcp_client_on_synack` |
| T3 `tcp_data` | ESTABLISHED | `tcp_send_data` (ACK\|PSH), `tcp_data_on_segment` |
| T4 `tcp_close` | FIN_WAIT_*/CLOSE_WAIT/… | `sotnet_tcp_close`, `tcp_close_on_fin/finack` |
| T5 `tcp_timer` | — | `tcp_timer_tick`, `tcp_rdtsc` |
| T8 `tcp_audit` | — | `tcp_audit_open` → `ANOMALY_EV_TCP_OPEN` |

## El fingerprint (`tcp_fp.c`)

- **IP-ID incremental**, flags DF, TTL=64.
- Parseo de opciones del cliente (WS/SACK/TS) → **SYN-ACK espejo**.
- `LINUX_SYNACK_OPTS` + `LINUX_SYNACK_WINDOW` → el JA3S de un Linux real.

## El patrón weak → strong

El esqueleto define un worker **débil** (o no-op); el build fuerte lo **sobreescribe**. Permite testear la máquina de estados por partes sin el driver de red completo.

## El porqué del T3 sin reensamblado

> Fuera de orden → ACK duplicado (no reensambla). Un reensamblado incompleto produce un *tell* peor que un ACK duplicado: un atacante que mide el comportamiento TCP ve la diferencia.

Ver [[sotnet]], [[net-synth]].
