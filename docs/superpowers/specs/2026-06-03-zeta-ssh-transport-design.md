# Arc ζ · Real SSH transport crypto on the :22 honeypot · Design

**Date:** 2026-06-03
**Branch:** `ssh-zeta1-kex` (ζ1) off `main` = v0.78.0 (b5afac7); ζ2 on a follow-up branch.
**Pillar:** 1 (deception fidelity), the N2/N3 persona arc · **pozo-ζ** (the deferred real-SSH-crypto).
**Status:** design → plan → 5-critic → execute → super-PR. **Decomposed:** ζ1 (cleartext KEX core,
v0.79) → ζ2 (encrypted transport + userauth, v0.80).
**Effort:** ultracode. Operator "vamos con los pozos" → ζ chosen after γ shipped.

## Goal

Replace the **banner-only** `:22` persona (`inbound_ssh.c`: sends an empty KEXINIT then DISCONNECT, no
key exchange) with a **real SSH-2.0 transport** so a scanner/attacker sees genuine SSH crypto:
- `ssh-keyscan -p 18022 127.0.0.1` completes the KEX and prints a real **host key** (validates the
  rsa-sha2-256 signature over the exchange hash) — the **ζ1 gate**.
- `ssh -v -p 18022 …` negotiates `curve25519-sha256` + `aes128-ctr` + `hmac-sha2-256`, sends/receives
  `NEWKEYS`, and reaches the auth phase ("Permission denied (password)") — the **ζ2 gate**.

**Scope cut (recommended, both readers agree):** complete the **transport layer** + present a fake
userauth (always `USERAUTH_FAILURE`, offering "password"). **EXCLUDE** the interactive shell / PTY /
exec channel — out of scope, high effort, no honeypot value beyond credential-prompt visibility.

## Why tractable (verified, file:line)

All crypto is vendored in BearSSL and standalone-callable — this is SSH **protocol plumbing**, not
cryptography. No new key material.

- **X25519:** `br_ec_c25519_m31` (`bearssl_ec.h:508`), vtable `mulgen(R,x,32,BR_EC_curve25519)` → Q_S,
  `mul(peerQ,32,x,32,…)` → shared K (in place); the encoded point IS the 32-byte X coord = the SSH wire
  format. `BR_EC_curve25519 = 29`. Abort if K all-zero (RFC 7748 §6).
- **SHA-256:** `br_sha256_*` (`bearssl_hash.h:694/708/725`) for H and the KDF.
- **HMAC-SHA256:** `br_hmac_key_init`/`br_hmac_init`/`update`/`out` (`bearssl_hmac.h:84/136/183/200`) for
  the transport MAC (ζ2).
- **AES-128-CTR:** `br_aes_ct64_ctr_*` (`bearssl_block.h:1407/1523`, preferred on x86-64) for the cipher
  (ζ2). Counter gotcha: BearSSL splits IV into 12-byte nonce + 32-bit `cc`; SSH uses a monolithic 16-byte
  counter continuous per-direction → reconcile per call.
- **RSA host-key sign:** `br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, H, 32, &SERVER_KEY, sig)`
  (`bearssl_rsa.h:583`, OID `:403`) → 256-byte rsa-sha2-256 signature. **Reuse the existing honeypot
  RSA-2048 key** `SERVER_KEY` (`include/net-phantom/tls_cert.h:89`, full CRT br_rsa_private_key) + the
  public modulus `TA0_RSA_N` (`:181`, 256B) and exponent `TA0_RSA_E={01,00,01}` (`:206`) for the K_S blob.
- **RNG:** reuse `tls_rng_fill` (`src/net-phantom/tls_rng.c:9`, rdtsc honeypot entropy) for the 32-byte
  ephemeral scalar (honeypot-grade — acceptable).
- **Ed25519 is NOT in BearSSL 0.6** → host key is **ssh-rsa / rsa-sha2-256** (modern OpenSSH 10.x
  disables the SHA-1 "ssh-rsa" signature by default, so advertise + sign as **rsa-sha2-256**).

## The transport path (verified)

- Inbound: `tcp_data_on_segment` (`src/sotnet/tcp_data.c:160`) pushes ONE frame per TCP segment (≤256B,
  no reassembly) into the in_c2p ring → phantom `main.c:391-398` calls
  `ssh_respond(conn_id, frame, len, out, outmax)`. **NEW REQUIREMENT: per-conn inbound reassembly** —
  OpenSSH's KEXINIT is >1KB → spans multiple segments → the responder must buffer per conn_id until a
  complete SSH binary packet (uint32 length prefix) / ID line is assembled before parsing.
- Outbound: `ssh_respond` returns reply bytes → pushed as one in_p2c frame →
  `orch_bytepipe_drain_in_p2c` (`src/orch/main.c:463-468`) **already segments** >256B into back-to-back
  TCP segments. So the KEX_ECDH_REPLY (~600B host key + sig) is sent correctly with NO new outbound work.
- Server-speaks-first: `tcp_server.c:170-171` fires `orch_inbound_push(conn_id,22,NULL,0)` on ESTABLISHED
  (a len==0 greet) — the trigger to send the server ID + KEXINIT.

## Per-connection context (replaces the 3-int `g_ssh_sess` entry)

```c
typedef struct {
    uint16_t conn_id; uint8_t used; uint8_t phase;
    /* inbound reassembly (segments → whole ID line / binary packets) */
    uint8_t  rx[SSH_RX_MAX];     uint32_t rxlen;       /* SSH_RX_MAX ~2560 */
    uint8_t  id_done;                                   /* client ID line parsed */
    /* exchange-hash inputs (captured verbatim) */
    uint8_t  vc[256];  uint32_t vc_len;                /* client ID, CRLF stripped */
    uint8_t  ic[2048]; uint32_t ic_len;                /* client KEXINIT payload (ABORT, don't truncate, on overflow — a short I_C corrupts H) */
    uint8_t  is[400];  uint32_t is_len;                /* server KEXINIT payload (captured BEFORE ssh_pkt framing) */
    uint8_t  scalar[32]; uint8_t qs[32];               /* our ephemeral X25519     */
    uint8_t  session_id[32];                            /* = first H (for ζ2 KDF)   */
    /* ζ2 only: derived keys, per-dir seqnums + AES-CTR counters, recv cipher state */
} ssh_conn_t;
```
`V_S` (our ID) is the fixed constant `"SSH-2.0-OpenSSH_9.6"`. `phase`: FRESH → IDSENT (sent our ID +
KEXINIT) → KEXED (sent KEX_ECDH_REPLY + NEWKEYS; ζ1 terminal) → [ζ2] ENCRYPTED → AUTH.

## ζ1 — cleartext KEX core (this branch, ships v0.79.0-ssh-kex)

1. **FRESH + greet (len==0):** emit `V_S + CRLF` then the **server KEXINIT** (msg 20) with concrete
   name-lists: `kex=curve25519-sha256`, `server_host_key=rsa-sha2-256` **ONLY** (do NOT also advertise
   rsa-sha2-512 — the OpenSSH client lists 512 before 256, so advertising both makes it negotiate 512,
   but we only sign SHA-256 → RFC 8332 §3.2 algname mismatch → hard reject; LIVE-VERIFIED gate-blocker),
   `enc_c2s=enc_s2c=aes128-ctr`, `mac_c2s=mac_s2c=hmac-sha2-256`,
   `compression=none`, languages empty, `first_kex_follows=0`, `reserved=0`. Capture the KEXINIT payload
   (msg-20…reserved) as `I_S`. → IDSENT.
2. **Accumulate inbound** into `rx`; parse the client ID line (`"SSH-2.0-…\r\n"`, capture `V_C`
   CRLF-stripped), then parse complete binary packets. On the client **KEXINIT** (msg 20) capture its
   payload verbatim as `I_C`. On **KEX_ECDH_INIT** (msg 30) extract `Q_C` (the 32-byte string).
3. **KEX:** generate `scalar` (`tls_rng_fill`), `Q_S = mulgen(scalar)`, `K = mul(Q_C, scalar)`.
   **NO byte-swap** — BearSSL's `br_ec_c25519_m31` consumes/emits the X25519 point + scalar in RFC 7748
   wire form; `Q_S`/`Q_C` hash as the raw 32 bytes, and the 32-byte shared output is fed straight into
   `ssh_put_mpint` with `byte[0]` as the most-significant byte (identical to OpenSSH `kexc25519.c`). **The
   all-zero scan of `K` is the MANDATORY guard** (OR-fold all 32 bytes → abort if zero); `mul`'s return
   value is only a length sanity check (BearSSL `api_mul` never returns 0 for a bad/low-order point).
   Build `K_S = string"ssh-rsa" || mpint e || mpint n` (ONE shared buffer, hashed AND sent — `n` leads
   with 0xE7 so its mpint body is 257 bytes). Compute
   `H = SHA256(string V_C || string V_S || string I_C || string I_S || string K_S || string Q_C ||
   string Q_S || mpint K)`. `session_id = H`. Sign: `sig_blob = string"rsa-sha2-256" || string
   RSASSA-PKCS1v1.5(SHA256, H)`.
4. **Reply:** SSH_MSG_KEX_ECDH_REPLY (msg 31) = `byte 31 || string K_S || string Q_S || string sig_blob`,
   framed by `ssh_pkt` (mult-of-8 pad — correct pre-NEWKEYS). Then **NEWKEYS** (msg 21). → KEXED.
   Emit a `[phantom-srv] inbound SSH KEX complete · conn=N` marker for the gate.

**ζ1 gate:** boot `run-honeypot-pcap`; `ssh-keyscan -p 18022 -T 15 127.0.0.1` prints a non-empty
`ssh-rsa AAAA…` host-key line (it recomputes H and VERIFIES the signature → proves X25519 + the
exchange-hash byte encoding + the RSA sig are all correct) + the serial shows the KEX-complete marker.
Regression: the in-tree paths (`:443`/`:80`, fake-C2) untouched.

## ζ2 — encrypted transport + userauth (follow-up, ships v0.80.0-ssh-transport)

1. **KDF (RFC 4253 §7.2):** `IV_c2s/IV_s2c = SHA256(K||H||"A"/"B"||sid)` (first 16B), `Enc_* =
   SHA256(K||H||"C"/"D"||sid)` (first 16B), `Int_* = SHA256(K||H||"E"/"F"||sid)` (32B). K is mpint, H/sid
   raw. No extend needed (≤32B each).
2. **Encrypted binary-packet codec** (post-NEWKEYS): pad to **mult-of-16**, encrypt-and-MAC =
   `MAC = HMAC-SHA256(Int, seqnum_u32 || cleartext_packet)` over the plaintext, then AES-128-CTR encrypt
   (`packet_length…padding`), append MAC in clear. Per-direction seqnum (starts 0, counts cleartext
   KEXINIT/NEWKEYS too) + a continuous 16-byte CTR counter. Inbound: decrypt the first block to read
   `packet_length`, reassemble `4+len+MAC` bytes (the reassembly buffer now handles encrypted packets),
   verify MAC.
3. **Userauth:** decrypt SERVICE_REQUEST(5) → SERVICE_ACCEPT(6, echo "ssh-userauth"); USERAUTH_REQUEST(50)
   → optional USERAUTH_BANNER(53) + USERAUTH_FAILURE(51, name-list "password", partial=0). Always FAILURE
   (capture the attempted username/password to sottrace for the honeypot log — bonus).

**ζ2 gate:** `ssh -v -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
user@127.0.0.1` (with `sshpass -p x`) → stderr shows `kex: …curve25519-sha256`, `Server host key`,
`SSH2_MSG_NEWKEYS received`, then "Permission denied (password)".

## Risks (for the 5-critic)

1. **Exchange-hash byte-exactness (highest risk).** The mpint encoding of K (leading 0x00 when MSB set →
   33-byte body) and of n, and every ssh-string length prefix, must match RFC 4251 §5 / 8731 byte-for-byte
   or H differs → the client rejects the signature ("incorrect signature"). Build + unit-test the
   string/mpint encoders first.
2. **Inbound reassembly (new infra).** Multi-segment client KEXINIT must be buffered until a full packet;
   parse the ID line (CRLF-terminated, may precede the first packet in the same buffer) separately from
   binary packets. Bound `rx` (drop/abort if it overflows — anti-DoS).
3. **rsa-sha2-256, not ssh-rsa.** Sign with the SHA-256 OID; K_S blob identifier stays "ssh-rsa"
   (RFC 8332) but the signature algname is "rsa-sha2-256". Advertise rsa-sha2-256 in
   server_host_key_algorithms (OpenSSH 10.x rejects SHA-1).
4. **AES-CTR counter continuity (ζ2).** The 16-byte counter is continuous per-direction across packets,
   never reset; reconcile BearSSL's 12-byte-IV+32-bit-cc split.
5. **Post-NEWKEYS padding (ζ2).** `ssh_pkt` pads to mult-of-8 (valid pre-NEWKEYS); the encrypted codec
   must pad to mult-of-16 (aes block).
6. **Slot exhaustion.** `g_ssh_sess[8]` never frees → add a CONN_CLOSE → slot-free hook (the phantom sees
   CONN_CLOSE) so repeated gate connections don't collide; or cap gate connections per boot. The
   per-conn struct is now large (~3.5KB ×8 ≈ 28KB) — confirm net-phantom has the BSS room.
7. **SLIRP / live gate.** SLIRP delivers TCP byte streams (γ's openssl handshake completed through it), so
   a live `ssh-keyscan`/`ssh` gate works — unlike the malformed-probe nmap case. Responder is
   low-connection-budget per boot (risk 6).

## Scope (out)
- Interactive shell / PTY / `exec`/`shell` channel; SFTP. (USERAUTH_FAILURE-only.)
- Rekeying, multiple host-key types (ecdsa/ed25519), compression, chacha20-poly1305.
- A real CSPRNG (honeypot uses rdtsc entropy by design).

## Closure
ζ1 → super-PR `v0.79.0-ssh-kex` + tag. ζ2 → `v0.80.0-ssh-transport` + tag. Memory: a new
`project_ssh_transport` (or extend `project_sottrace_v0` N2-R) + `project_v1_0_manifesto` (Pillar 1 ↑,
ζ pozo closed). ε (TLS1.3) remains the last deferred pozo (needs a TLS-library swap — separate project).
