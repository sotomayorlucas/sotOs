# Pozo ε — TLS 1.3 on sotOs · design

**Date:** 2026-06-05
**Status:** ε1 ✅ (v0.99.0 #271) · ε2 ✅ (v1.1.0 #274) · ε3 ✅ (v1.2.0 #276) · ε4 ✅ (v1.3.0 #277) · **POZO ε COMPLETE**
**Pillar:** 1 (semantic deception / wire fidelity). The last/hardest manifesto pozo.

## Goal

The :443 honeypot today terminates **TLS 1.2** via BearSSL (`mine2g`, ECDHE-RSA
`0xc02f`, JA3S byte-exact == nginx, v0.78). A modern client (`openssl s_client`
with no flags) offers TLS 1.3 and a real nginx negotiates it — sotOs cannot, which
is a deception tell. ε adds **TLS 1.3** with the project's full-interop bar.

**Success bar (chosen): full interop, like the SSH ζ arc.** A real
`openssl s_client -tls1_3` completes the entire TLS 1.3 handshake and receives the
persona's HTTP response encrypted under the application traffic secret. Not a
passive ServerHello-only fingerprint.

**Coexistence (chosen): both 1.2 and 1.3, dispatched by `supported_versions`** —
exactly like nginx. A 1.3-capable client negotiates 1.3; a 1.2-only client falls
to the existing `mine2g`. The byte-exact 1.2 JA3S is preserved untouched.

**Cipher/group scope (chosen): the full nginx set** — suites
`TLS_AES_128_GCM_SHA256 (0x1301)`, `TLS_AES_256_GCM_SHA384 (0x1302)`,
`TLS_CHACHA20_POLY1305_SHA256 (0x1303)`; key-share groups X25519 (0x001d),
secp256r1 (0x0017), secp384r1 (0x0018). Delivered incrementally (see Decomposition).

## Approach (chosen: A)

**Hand-rolled TLS 1.3 server state machine in `src/net-phantom/`, built on
BearSSL's public crypto primitives — no fork of BearSSL's TLS engine.** This is
the exact pattern the SSH ζ arc proved (`ssh_transport.c` hand-rolled SSH-2.0 on
BearSSL primitives). Rationale: byte-level control is essential for JA3S/JA4S
deception (a library fights it); reuses the RSA-2048 host key + `persona_dispatch`
+ the TCP byte-pipe; no T0-bytecode fork burden.

Rejected: **B** fork BearSSL's TLS engine (arcane T0 state machine, brutal rebase
burden); **C** swap to mbedTLS/wolfSSL (loses byte-exact JA3S control, massive
seL4 integration, defeats the deception's need for byte control).

### BearSSL primitive availability (verified 2026-06-05)
| Need | BearSSL | Note |
|---|---|---|
| HKDF | `br_hkdf_*` (bearssl_kdf.h) | present; wrap as HKDF-Expand-Label |
| X25519 | `br_ec_c25519_m31` | proven in SSH ζ |
| P-256 / P-384 | `br_ec_prime_i31` (secp256r1=23, secp384r1=24) | present |
| AES-128/256-GCM | `br_gcm_*` | present (1.2 uses it) |
| ChaCha20-Poly1305 | `br_chacha20_run` + `br_poly1305` | present |
| SHA-256 / SHA-384 | `br_sha256_*` / `br_sha384_*` | present |
| RSA raw private | `br_rsa_i31_private` | present |
| **RSA-PSS sign** | **absent** | **hand-roll EMSA-PSS + MGF1 (~80 LOC, RFC 8017 §9.1)** |
| MGF1 | absent | hand-roll (SHA in counter mode) |

The only crypto we author beyond the protocol SM is **EMSA-PSS encoding** (RSA-PSS
is mandatory for TLS 1.3 CertificateVerify with an RSA cert; PKCS1v1.5 is
forbidden). Everything else is a BearSSL call.

## Architecture & file layout

New, tracked, in `src/net-phantom/` (crypto via public BearSSL APIs):
- `tls13.c` / `include/net-phantom/tls13.h` — handshake state machine + record layer
- `tls13_keysched.c` — HKDF key schedule (the 7 secrets) + transcript hash + HKDF-Expand-Label
- `tls13_sign.c` — EMSA-PSS encode (MGF1) + `br_rsa_i31_private` → CertificateVerify
- `main.c` — dispatch: peek ClientHello → 1.3 path vs `mine2g` (1.2)

Each unit is independently testable: keysched against RFC 8448 vectors, sign
against an openssl-verified signature, the SM end-to-end against `openssl
s_client`.

## Components & data flow

### Dispatch / ClientHello peek (main.c)
net-phantom buffers the first inbound TLS record (the ClientHello). Parse the
`supported_versions` extension (0x002b):
- lists `0x0304` → drive the new TLS 1.3 state machine.
- otherwise → feed the buffered bytes to `br_ssl_server_init_mine2g` exactly as
  today (1.2 JA3S preserved; the peek does not consume the 1.2 engine's input).

The peek reads the raw ClientHello (record header + handshake header + the
extensions block); it never hands bytes to the 1.2 engine before deciding.

### Handshake flow (server, RFC 8446 §2)
```
ClientHello
  → ServerHello (legacy_version=0x0303, random, legacy_session_id_echo,
                 cipher_suite, ext: supported_versions=0x0304, key_share)
  → { EncryptedExtensions, Certificate, CertificateVerify, Finished }  (handshake-encrypted)
  ← { Finished }  (client, handshake-encrypted)
  ↔ application_data  (app-traffic-encrypted) → persona_dispatch body
```
HelloRetryRequest: if the client's `key_share` offers no group we support but its
`supported_groups` does, emit HRR (ServerHello with the special random) asking for
the chosen group, then resume. (ε1 supports X25519; HRR is exercised when a client
omits an X25519 key_share — handle it.)

### Key schedule (tls13_keysched.c, RFC 8446 §7.1)
Standard early→handshake→master ladder over `br_hkdf_*`, with a hand-rolled
`HKDF-Expand-Label` and `Derive-Secret`:
- handshake secret from `HKDF-Extract(derived, ECDHE_shared)`
- `{client,server}_handshake_traffic_secret` (Derive-Secret over CH..SH transcript)
- `{client,server}_application_traffic_secret_0` (Derive-Secret over CH..server-Finished)
- per-secret: `traffic key` = Expand-Label("key"), `iv` = Expand-Label("iv"),
  `finished_key` = Expand-Label("finished")
- transcript hash = SHA-256 (suites 0x1301/0x1303) or SHA-384 (0x1302), running over
  every handshake message in order (incl. the ones we send).

### Record layer (tls13.c)
TLSCiphertext per RFC 8446 §5.2: `opaque_type=0x17`, `legacy_version=0x0303`,
length; plaintext = `inner_content || content_type || zero-padding`. AEAD nonce =
`static_iv XOR seq_be` (per-direction 64-bit seq), AAD = the 5-byte record header.
AEAD = `br_gcm_*` (0x1301/0x1302) or ChaCha20-Poly1305 (0x1303). Strip trailing
zero padding to recover the true inner content type on RX. Reuses the existing TCP
byte-pipe; replies >256B are segmented (the `orch_bytepipe_drain` segment loop
already in place, the same gotcha the N2-R arc fixed).

### CertificateVerify (tls13_sign.c)
Sign `RSA-PSS(rsa_pss_rsae_sha256, sig-alg 0x0804)` over
`octet(0x20)*64 || "TLS 1.3, server CertificateVerify" || octet(0x00) ||
transcript_hash(CH..Certificate)`. EMSA-PSS-ENCODE by hand (DB = PS||0x01||salt;
H = SHA256(0x00*8 || mHash || salt); maskedDB = DB XOR MGF1(H); EM = maskedDB || H
|| 0xbc; clear the leftmost bit) then `br_rsa_i31_private` with the existing
RSA-2048 host key (`tls_cert.h` SERVER_KEY, shared with SSH). salt length = hash
length (32). Verify the impl against a real client (openssl) — a self-written
verifier can share the bug (the ζ1 false-green lesson).

### Fingerprint / JA3S (ε4, but designed-for here)
TLS 1.3 ServerHello must be byte-exact vs nginx: `legacy_version=0x0303`, extension
order `[supported_versions(0x2b), key_share(0x33)]`, selected suite = nginx's first
preference among the client's offered list. JA4S (the modern fingerprint) also
captured. Harness extends `tools/ja3s.py` + adds JA4S.

## Testing strategy

- **Unit:** `tls13_keysched` against RFC 8448 ("Example Handshake Traces") vectors;
  `tls13_sign` PSS output verified by `openssl pkeyutl -verify` (or a Python
  `cryptography` check) against the RSA-2048 pubkey.
- **Self-test:** `tls13_selftest.c` runs at phantom startup — but BearSSL has no
  TLS 1.3 *client*, so the authoritative interop check uses **openssl as the
  reference client** (the ζ lesson: validate against a real implementation, a
  self-written peer can share your bug).
- **Gate `tools/tls13-gate.sh`:** boot with `:443→18443` hostfwd; run
  `openssl s_client -tls1_3 -connect localhost:18443` (+ a 1.2-only
  `openssl s_client -tls1_2` to prove the dispatch still falls back to mine2g);
  assert the 1.3 handshake completes (`Protocol: TLSv1.3`, `Cipher: TLS_AES_128_GCM_SHA256`)
  and the persona HTTP body returns; pcap + ja3s/ja4s check (ε4).
- **No regression:** the existing 1.2 JA3S gate stays green (mine2g untouched).

## Risks & mitigations
- **Key-schedule label/transcript off-by-one** → MAC/Finished failure. Mitigate
  with RFC 8448 vectors at the unit level before any live test.
- **PSS encoding bug** → CertificateVerify rejected. Mitigate by verifying against
  openssl, not a self-written verifier.
- **Record nonce/seq desync** → decrypt failure mid-stream. Per-direction seq, reset
  on key change; unit-test the nonce derivation.
- **HRR omission** → some clients (that don't send an X25519 key_share) fail.
  Handle HRR in ε1.
- **seL4/QEMU SLIRP** terminates TCP → live test via hostfwd + openssl is primary;
  in-guest reference where possible (the β-arc lesson: host unit test is the gate).

## Decomposition (each sub-arc ships its own PR + version)
- **ε1 — core (marquee): ✅ SHIPPED v0.99.0 (#271).** 0x1301 + X25519, **full
  interop**. dispatch/peek, key schedule, record layer, EE/Cert/CertVerify-PSS/
  Finished, HRR, app-data → persona. `openssl s_client -tls1_3` completes + persona
  body.
- **ε2 — extra groups: ✅ SHIPPED v1.1.0 (#274).** key_share secp256r1 + secp384r1
  (ECDHE P-256/P-384). X-coord shared-secret trap killed (oracle-gated); group
  selection honors the client's sent key_share + RFC 8446 §4.2.8/§4.1.4.
- **ε3 — extra suites: ✅ SHIPPED v1.2.0 (#276).** Suite-agility via a `tls13_suite_t`
  descriptor: 0x1302 AES-256-GCM-SHA384 (the structural SHA-384 transcript/HKDF/
  Finished + RSA-PSS-SHA384 path) + 0x1303 ChaCha20-Poly1305-SHA256 (AEAD-only).
  Server-preference 0x1302 > 0x1303 > 0x1301. Completes the full nginx suite set.
- **ε4 — fingerprint: ✅ SHIPPED v1.3.0 (#277).** JA3S/JA4S byte-exact vs nginx 1.3.
  The SH ext layout was already byte-exact; the fix was flipping suite selection to
  **client-order** (default nginx) — server-pref was a deception leak. `tools/ja3s.py`
  gained JA4S; the gate captures sotOs's wire pcap + cross-checks live `nginx:alpine`.

ε1 ✅ + ε2 ✅ + ε3 ✅ + ε4 ✅ — **POZO ε COMPLETE.** The hand-rolled TLS 1.3 server is
byte-exact with nginx across version, suite set, key-share groups, and JA3S/JA4S
ServerHello fingerprint. Pillar 1's last pozo is closed.

## Out of scope (YAGNI)
- 0-RTT / early data (reject cleanly).
- Session resumption / PSK (TLS 1.3 NewSessionTicket beyond a decoy).
- Client-cert auth (CertificateRequest).
- TLS 1.3 *client* (we are server-only).
