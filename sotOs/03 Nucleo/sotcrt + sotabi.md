---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotcrt, sotabi, sotos]
estado: completo
---

# sotcrt + sotabi + sotos

Tres piezas de soporte para **binarios nativos** (sin musl) y cripto.

## sotcrt (`src/sotcrt/`)

**crt0** para binarios nativos: puente que enlaza símbolos estándar C (`printf`, `puts`, `snprintf`, `strtoul`, `vprintf`…) a las implementaciones `sot_*` de sotlibc. `stdout = sot_putc` (consola de depuración del kernel).

## sotabi (`src/sotabi/`)

Cliente nativo del **ABI formal** hacia el truth-core de orch.

| Opcode | Acción |
|---|---|
| `OP_HELLO` | handshake |
| `OP_STATS` | lectura de stats |
| `OP_RENDER_PULL` | render-stream por chunks |

`sotctl` lo usa para alcanzar la *verdad* sin pasar por el `/proc` curado de persona. El wire format es un **envelope formal** (`MR0=op`, reply `MR0=status`).

## sotos (`src/sotos/`) — cripto vendored

| Archivo | Qué hace |
|---|---|
| `sha256.c` | SHA-256 FIPS 180-3 (`sotos_sha256_*`) |
| `chacha.c` | ChaCha20 (256-bit key, 64-bit nonce) |
| `arc4random.c` | PRNG OpenBSD (ASLR) |
| `pidrand.c` | pid de display determinista (SplitMix64), **sin** tocar arc4random |
| `string.c` | `sotos_strlcpy/strlcat` (OpenBSD) |

Todo renombrado (`sotos_*`) para no colisionar con libc.

## El porqué del `pidrand` aparte

> El pid de display es determinista (SplitMix64) **sin** tocar `arc4random`/ASLR: dos hechos distintos — el pid que *ve* el atacante y la entropía del ASLR — no pueden compartir fuente sin contaminarse.

Ver [[07 Consola/sotctl|sotctl]], [[orch]], [[04 LucAs/infra|truth_core]].
