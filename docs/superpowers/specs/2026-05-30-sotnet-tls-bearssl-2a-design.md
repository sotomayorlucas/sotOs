# sotNet γ-3-γ-2a · BearSSL vendor + build + on-target self-handshake · design

> **Status**: SHIPPED · v0.52.0-sotnet-tls-bearssl. BearSSL 0.6 vendored
> (bootstrap-fetched, sha256-pinned) + builds for the OS-musl target (portable
> constant-time paths · the cross-compile de-risk passed clean). The on-target
> in-process TLS 1.2 self-handshake completes: `[bearssl] self-handshake OK ·
> suite=0x009c` (TLS_RSA_WITH_AES_128_GCM_SHA256 — `minr2g` negotiates GCM),
> cert validated against the pinned TA, rdtsc-seeded entropy. Regression-delta 0
> vs v0.51.0, no rootserver fault. Two edges the de-risk surfaced + fixed:
> entropy must be injected BEFORE `br_ssl_*_reset` (else NO_RANDOM), and the
> x509 validation time must be pinned (no RTC → `time(NULL)`~1970 < cert
> notBefore → spurious EXPIRED). **2b is unblocked** — the engine is proven;
> 2b wires it to the byte-pipe (per-connection session table + engine pump on
> the redirect doorbell) + adds the guest-musl build + the C client fixture.
> **Status (original)**: DESIGNED · operator-approved (2026-05-30) · execution-ready.
> **Scope**: sub-arc 2a of 3 in γ-3-γ-2 (real TLS at the net-phantom responder).
> Staging chosen: **de-risk-first** (operator decision). 2a proves BearSSL
> cross-compiles AND runs a full TLS 1.2 handshake on the seL4/musl target,
> WITHOUT any byte-pipe / session-table / client-fixture wiring (those are 2b/2c).
> Parent goal (the full γ-3-γ-2 bar, operator-chosen): a **bidirectional
> encrypted exchange** between a sandboxed C test client and the responder.
> `main` stays at v0.51.0 until 2a ships as its own super-PR.

## Goal

Vendor BearSSL 0.6 into the seL4/musl cross-build and prove — at boot, on the
real target — that a complete TLS 1.2 handshake runs: a `br_ssl_server_context`
and a `br_ssl_client_context` in the **same process**, wired to each other
through two in-memory byte buffers, negotiate a cipher suite and reach the
"handshake done" state using a baked-in self-signed cert and an `rdtsc`-seeded
HMAC-DRBG. This is the foundational de-risk: it exercises the BearSSL engine,
record layer, RSA key exchange, cert parsing, and PRNG on-target with zero
protocol-transport complexity.

## Why de-risk-first (where 2a fits)

The original γ-3-γ design flagged **external-dependency build risk as the single
biggest unknown** ("a failed integration can break the whole build"). 2a isolates
exactly that risk. If 2a boots green, the remaining sub-arcs are transport wiring
of a proven engine:

- **2a (this doc)** · vendor + build + cert + in-process self-handshake smoke.
- **2b** · responder TLS *server* over the byte-pipe (per-connection session
  table keyed by `(pid, dst_ip, dst_port)` · engine-pump on each redirect
  doorbell) + a C client fixture (`sotOs-tls-probe`, BearSSL client linked
  against the guest Alpine musl) → a real client↔responder handshake completes.
- **2c** · bidirectional encrypted app-data exchange (client sends an encrypted
  request, responder decrypts + replies encrypted, client decrypts + verifies)
  → gate `PHANTOM·tls`.

2a deliberately builds BearSSL only for the **responder's** toolchain (the OS
`external/musllibc`). The **guest** Alpine-musl build (`src/test/musl-x86_64`)
is added in 2b alongside the fixture that needs it. BearSSL is freestanding
(only `memcpy/memset/memcmp/strlen`), so a clean OS-musl build is strong
evidence the guest build will follow.

## Architecture

```
external/bearssl/                    vendored BearSSL 0.6 (src/ + inc/, committed)
  └─ CMakeLists.txt                  add_library(bearssl STATIC <src/**/*.c>)
                                     target_include_directories(bearssl PUBLIC inc)
                                     target_link_libraries(bearssl muslc)
                                     EXCLUDE_FROM_ALL  (libfdt pattern)
include/net-phantom/tls_cert.h       baked self-signed RSA-2048 cert + key
                                     (host openssl + brssl → C structs · committed)
src/net-phantom/
  ├─ tls_rng.{c,h}                   rdtsc×N → XOR → 128-bit seed → br_hmac_drbg
  ├─ tls_selftest.{c,h}              the in-process loopback handshake (the proof)
  └─ CMakeLists.txt                  + tls_rng.c tls_selftest.c · link `bearssl`
src/net-phantom/main.c               call tls_selftest_run() once at startup
```

The responder (`sotOs-net-phantom`) is an seL4 native process linked against the
OS `external/musllibc`. BearSSL links into it as a static lib via the proven
`find_package(musllibc)` (global, `tools/cmake-tool/base.cmake`) +
`add_library(... STATIC)` + `target_link_libraries(... muslc)` recipe mirrored
from `external/util_libs/libfdt/CMakeLists.txt`.

## Data flow (the self-handshake smoke)

Runs once, at `sotOs-net-phantom` `main()` startup, before the redirect loop:

1. Seed one `br_hmac_drbg_context` from `rdtsc` jitter (≥8 samples XOR-folded
   into a 16-byte seed · `br_hmac_drbg_init(&drbg, &br_sha256_vtable, seed, 16)`).
2. Init server: `br_ssl_server_init_minr2g(&sc, CHAIN, 1, &SERVER_KEY)` (the
   baked cert+key), `br_ssl_engine_set_buffer(&sc.eng, sbuf, sizeof sbuf, 1)`,
   bind the DRBG, `br_ssl_server_reset(&sc)`.
3. Init client: `br_ssl_client_init_full(&cc, &xc, &TA, 1)` where `TA` is the
   server's public key as a **non-CA trust anchor** (pinned · skips date/CN),
   `br_ssl_engine_set_buffer(&cc.eng, cbuf, sizeof cbuf, 1)`, bind the DRBG,
   `br_ssl_client_reset(&cc, "sotos-phantom", 0)`.
4. **Pump loop** (bounded, e.g. ≤64 iterations): repeatedly move bytes between
   the two engines via their `sendrec`/`recvrec` record buffers
   (`br_ssl_engine_sendrec_buf`/`_ack` on one side → `br_ssl_engine_recvrec_buf`
   /`_ack` on the other, both directions), and advance state. Stop when both
   engines report the handshake complete (state has `BR_SSL_SENDAPP|RECVAPP`
   and `br_ssl_engine_last_error == 0`), or on error / iteration cap.
5. Log the outcome:
   - success → `[bearssl] self-handshake OK · suite=0x%04x` (the negotiated
     cipher · `br_ssl_engine_get_session_parameters` / the session's `cipher_suite`).
   - failure → `[bearssl] self-handshake FAILED · err=%d state=0x%x`.

No sockets, no byte-pipe, no IPC — pure in-process record loopback through two
stack/static buffers. This exercises ClientHello→ServerHello→Certificate→
ServerHelloDone→ClientKeyExchange→ChangeCipherSpec→Finished end to end on-target.

## Certificate + RNG details

**Cert (build-time, committed).** Generated once on the host and committed as a
`.h` so the target never parses PEM at runtime:
```
openssl req -x509 -nodes -newkey rsa:2048 -keyout sk.pem -out crt.pem \
    -days 3650 -subj "/CN=sotos-phantom"
brssl skey -C sk.pem    # → br_rsa_private_key SERVER_KEY {...}
brssl chain crt.pem      # → br_x509_certificate CHAIN[] {...}
brssl ta crt.pem         # → br_x509_trust_anchor TA {...} (non-CA · pubkey only)
```
`include/net-phantom/tls_cert.h` holds `SERVER_KEY`, `CHAIN`, and `TA` as
`static const`. The regen command is documented in a header comment so the cert
can be rotated. `brssl` is built from the vendored BearSSL `tools/` on the host
(one-time); it is NOT part of the target build.

**RNG (`src/net-phantom/tls_rng.c`).** BearSSL needs ≥128 bits of seed for the
HMAC-DRBG. On this freestanding target there is no OS RNG, so: read `rdtsc`
N≥8 times (interleaved with cheap work so low bits vary), XOR-fold into a
16-byte buffer, `br_hmac_drbg_init(&drbg, &br_sha256_vtable, seed, 16)`. A header
comment states plainly this is a **deception honeypot, not a security boundary**
— `rdtsc` jitter is sufficient for the responder's threat model (a contained
Tier-2 sample is not assumed to mount a precision-timing attack on ServerRandom).
TPM-RNG top-up (`br_hmac_drbg_update` with TPM bytes · the OBSD-η TPM driver
exists) is noted as a future enhancement, not in 2a.

## Error handling

- Self-handshake fails (wrong cert encoding, engine error, RNG bind issue) →
  log `FAILED · err=N state=0xX` and return; the responder continues into its
  normal redirect loop (2a's smoke is non-fatal · it must not block boot).
- Pump loop hits the iteration cap without completing → log a `STALLED` line +
  the last state; treated as failure (gate stays absent).
- BearSSL fails to cross-compile → caught at build (`just build`), before boot.

## Testing

- **Gate `BEARSSL·self-handshake`**: fresh image + headless boot → the serial
  shows `[bearssl] self-handshake OK · suite=0x002f` (TLS_RSA_WITH_AES_128_CBC_SHA
  under `minr2g`). The negotiated-suite line is **eyeballed by the controller**
  (sensitive subsystem · neutral framing for any subagent).
- **Regression-delta** vs a fresh baseline boot of the parent commit (per the
  sandbox-smoke-baseline discipline · NOT absolute exit 0): every gate that fired
  on the parent still fires, plus the new `BEARSSL·self-handshake` line.
- **No rootserver fault**, clean poweroff. (2a is NOT boot-load-bearing — it adds
  a self-contained startup self-test to one Path-D process — but the boot-eyeball
  + delta discipline still applies.)
- **Build**: `just build` compiles `external/bearssl` clean for the OS-musl
  target and links it into `sotOs-net-phantom`.

## Risks

- **Cross-compile (the risk being de-risked):** BearSSL's freestanding C should
  build under `-nostdinc -ffreestanding` against `muslc`, but config/`#include`
  edges (e.g. `<string.h>` for memcpy, integer-width assumptions) may need a
  small `bearssl_config` or a compile-flag tweak. This is exactly what 2a surfaces
  early.
- **BearSSL source fetch:** the 0.6 tree must be obtained (network at build time
  is not assumed). The plan's first task fetches the release tarball (verify
  checksum) and commits `src/`+`inc/` (+ `tools/` for host `brssl`); if the
  sandbox has no network, fetch via the controller and commit.
- **Cert embedding correctness:** a malformed `brssl`-encoded struct fails the
  handshake at runtime, not build — the self-handshake smoke catches it.
- **RAM:** two engine contexts + their record buffers (~2× ~16–25 KiB) live
  briefly during the smoke; the responder has ample stack/BSS. Buffers are freed
  (scope-exit) after the smoke.

## Non-goals (2a)

Byte-pipe integration, the per-connection session table, the engine-pump on the
redirect doorbell, the guest-musl BearSSL build, the C client fixture, and any
real client↔responder or encrypted app-data exchange — all of these are 2b/2c.
2a is purely "vendor + build + cert + prove the engine runs on-target."
