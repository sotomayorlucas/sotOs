---
tipo: componente
area: net-synth
tags: [componente, net-synth, red, engaño]
estado: completo
---

# net-synth · Internet sintético

**net-synth** (`src/net-synth/`) es el servidor del "Internet sintético": responde TLS 1.3 y SSH **de verdad** al tráfico engañado, para que el atacante no distinga el honeypot del mundo real.

## Cómo entra el tráfico

El `sendto` de un sotBox Tier-2 se desvía ([[06 Red/sotnet#synth.c|synth.c]]) a este servidor por IPC. `main.c` mantiene sesiones TLS BearSSL por `(pid, dst)` en LRU, con callback `ORCH_OP_SYNTH_RESPONSE` hacia orch.

## Qué responde

| Servicio | Puerto | Qué hace |
|---|---|---|
| **TLS 1.3** | 443 | handshake real (AEAD, HKDF, RSA-PSS) sobre BearSSL |
| **SSH-2.0** | 22 | KEX real (curve25519, host key RSA, sntrup761 híbrido) + shell canary |
| **HTTP/1.1** | 80 | respuestas scriptadas por ruta (`/admin`, `/login`) |

## Los `response_profile`

`response_profiles.c` cataloga respuestas por `(dst_ip, dst_port)`:

```c
response_profile_kind_t;      /* RESPONSE_PROFILE_SYNTHETIC_C2, … */
response_profile_template(...);
g_response_profile_table;     /* C2, updater, DNS, bank login, supply chain */
```

Un `profile` es una *persona de servicio* — el rename de `persona`→`response_profile` (ver [[01 Introduccion/Terminologia|Terminología]]).

## El porqué

> El fingerprint TLS/SSH es byte-exacto. Un escáner que haga JA3/JA4S no distingue el honeypot del Linux de producción. El KEX post-cuántico (sntrup761) además fija el HASSH. La entropía es honeypot-grade (`tls_rng.c`, jitter `rdtsc`).

## API

| Firma | Contrato |
|---|---|
| `int ssh_respond(...)` / `ssh_slot(...)` | el responder SSH-2.0 |
| `int tls13_*` (handshake/AEAD/HKDF/RSA-PSS) | TLS 1.3 sintético |
| `int http_route(...)` | respuestas HTTP por ruta |
| `response_profile_template(dst_ip, dst_port)` | perfil de engaño |

Ver [[tls13]], [[ssh]], [[sotnet]], [[Tiers y STAR (funtores)]].
