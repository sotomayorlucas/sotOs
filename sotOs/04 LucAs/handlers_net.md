---
tipo: componente
area: lucas
tags: [componente, lucas, handler]
estado: completo
---

# handlers_net · sockets

**`handlers_net.c`** implementa el ABI de sockets Linux (`socket`/`connect`/`accept`/`sendto`/`recvfrom`/`bind`/`listen`/`getsockname`/…) sobre sotNet y la tabla `net_sockets`.

## Qué hace

- Devuelve valores **coherentes** (no `ENOSYS`).
- Rutea sockets a la pila **sotNet** / bytepipe.
- Ruta de **red real** (`F_0e`) y **synth** (`F_2`).

## Los predicados

```c
static inline bool is_synth_redirected(lucas_state_t *st, uint64_t fd);
static inline bool lucas_is_egress(const lucas_state_t *st);
```

- `is_synth_redirected` — un fd socket de un sotBox Tier-2 (o con egress sinkholeado) va al servidor synth.
- `lucas_is_egress` — true si el sandbox tiene egress real autorizado (`functor->is_egress`).

## Netlink

- `AF_NETLINK` + `NETLINK_ROUTE` → `-EAFNOSUPPORT` (glibc *fallback* gracioso — `__check_pf` asume IPv4+IPv6 y resuelve normal).
- `AF_NETLINK` + `NETLINK_SOCK_DIAG` (protocolo 4) → el volcado que `ss` pregunta (`netlink_build_diag`), desde la misma tabla `lucas_net_socks[]` que renderiza `/proc/net/tcp`.

## La familia de sockets

```c
static inline int lucas_socket_family(const lucas_state_t *st, uint64_t fd);  /* (sock_typefam >> 16) & 0xFFFF */
static inline int lucas_socket_type(const lucas_state_t *st, uint64_t fd);    /* sock_typefam & 0xFFFF */
```

`AF_UNIX=1`, `AF_INET=2`, `AF_INET6=10`, `AF_NETLINK=16` (definidos localmente, sin header de kernel).

## El porqué de no emular NETLINK_ROUTE

> Emular el protocolo de rutas costó tres arreglos (size-0 abort, nlmsg_pid-skip, RTM_GETLINK) y terminó colgando apt. glibc se las arregla PERFECTO sin él. SOCK_DIAG es otro protocolo y otro consumidor (`ss` no tiene camino alternativo).

## API (handlers)

| Firma | Contrato |
|---|---|
| `lucas_sys_socket(st, family, type, protocol)` | rutea AF_UNIX/INET/INET6/NETLINK |
| `lucas_sys_connect` / `lucas_sys_sendto` / `lucas_sys_recvfrom` | `is_synth_redirected` decide synth vs. real |
| `lucas_sys_bind` / `lucas_sys_listen` / `lucas_sys_accept` | el ABI de sockets coherente |
| `netlink_build_diag(out, cap, seq, pid, fam, states)` | el volcado SOCK_DIAG que `ss` lee |

Ver [[06 Red/sotnet|sotnet]], [[06 Red/net-synth|net-synth]], [[Tiers y STAR (funtores)]].
