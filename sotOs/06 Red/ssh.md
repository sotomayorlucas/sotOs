---
tipo: componente
area: net-synth
tags: [componente, net-synth, ssh]
estado: completo
---

# ssh · SSH-2.0 sintético

**`ssh_transport.c`** es el responder SSH-2.0 con **key exchange real**, en el puerto 22.

## El handshake

1. Intercambio de versiones.
2. `KEXINIT`.
3. **ECDH curve25519-sha256**.
4. Firma de host **rsa-sha2-256**.
5. `KEX_ECDH_REPLY` → `NEWKEYS`.
6. Soporta **sntrup761** (KEM post-cuántico híbrido).

## Qué entrega

- **Shell canary** (busybox) — el atacante entra a una sesión contenida (el `cow_session`).
- `ssh_wire.c` — encoders de wire (byte, u32, string, mpint, exit-status).

## Los archivos

| Archivo | Qué hace |
|---|---|
| `ssh_transport.c` | `ssh_respond`, `ssh_slot` — el transporte |
| `ssh_wire.c` | encoders de wire |
| `sntrup761_glue.c` | glue del KEM (RNG local, `crypto_hash_sha512`→BearSSL) |
| `sntrup761/` | el KEM vendido |

## El porqué

> Es un **responder de engaño**, no una frontera de seguridad: deja entrar al atacante a la sesión honeypot. El KEX real + host key fija el fingerprint HASSH, indistinguible del SSH real.

Ver [[net-synth]], [[tls13]], [[04 LucAs/persona_session + functor|cow_session]].
