---
tipo: componente
area: net-synth
tags: [componente, net-synth, tls]
estado: completo
---

# tls13 · TLS 1.3 sintético

**`tls13*.c`** implementa el handshake TLS 1.3 del lado servidor, sobre BearSSL.

## Archivos

| Archivo | Qué hace | Funciones |
|---|---|---|
| `tls13.c` | parseo de ClientHello + serializadores | `walk_extensions`, `safe_u8/u16/u24` |
| `tls13_aead.c` | sellado/apertura de registros (AES-128/256-GCM, ChaCha20-Poly1305) | tag en tiempo constante |
| `tls13_keysched.c` | suites (0x1301/1302/1303) + HKDF | `tls13_suite_by_id`, `tls13_hkdf_extract/expand` |
| `tls13_sign.c` | RSA-PSS del CertificateVerify (EMSA-PSS + MGF1, RSA-2048) | |
| `tls13_wire.c` | codificadores big-endian | |

## El porqué

> No es un stub: es un handshake **criptográficamente real**. Un cliente que valide la cadena y la firma no puede distinguirlo del TLS de un servidor real. La comparación de tag en **tiempo constante** evita un side-channel.

## RNG (`tls_rng.c`)

RNG de jitter `rdtsc` (entropía honeypot-grade) + overrides de `random()/getrandom()` de musl (evita abrir `/dev/urandom`, que no existe en el runtime).

## Autotest (`tls_selftest.c`)

`tls_selftest_run` — motor BearSSL server/client en bucle (ECDHE-RSA), pin de tiempo de validación X.509.

Ver [[net-synth]], [[ssh]].
