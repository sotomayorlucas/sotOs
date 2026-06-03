# Arc ζ1 · SSH cleartext KEX core — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development (or controller
> execution). Spec: `docs/superpowers/specs/2026-06-03-zeta-ssh-transport-design.md`. Steps use `- [ ]`.

**Goal:** Replace the banner-only `:22` persona with a real SSH-2.0 cleartext KEX:
version + concrete KEXINIT + curve25519-sha256 ECDH + rsa-sha2-256 host-key signature over the exchange
hash + KEX_ECDH_REPLY + NEWKEYS. Gate: `ssh-keyscan -p 18022` prints + validates the host key.

**Architecture:** New `src/net-phantom/ssh_transport.c` (+ header) implementing the SSH wire encoders, a
per-conn reassembly + KEX state machine, and the crypto via BearSSL primitives (X25519, SHA-256, RSA
sign). `inbound_ssh.c::ssh_respond` delegates to it. A host unit test gates the byte-exact encoders.

**Tech stack:** BearSSL (`br_ec_c25519_m31`, `br_sha256`, `br_rsa_i31_pkcs1_sign`), the existing
`SERVER_KEY` RSA-2048 (`tls_cert.h`), `tls_rng_fill`, the in_c2p/in_p2c bytepipe.

**Controller-run gates:** Task 5 (boot + ssh-keyscan) and Task 1's host unit test build.

---

### Task 1: SSH module skeleton + wire encoders + host unit test (the byte-exactness de-risk)

**Files:**
- Create: `include/net-phantom/ssh_transport.h` (the `ssh_conn_t` struct + the encoder prototypes + `ssh_kex_feed`)
- Create: `src/net-phantom/ssh_transport.c` (encoders first)
- Create: `src/test/ssh-kex-unit/` (a host unit test for the encoders) + a `just test-ssh-kex-unit` target

- [ ] **Step 1: Encoders.** In `ssh_transport.c`, implement append-style encoders into a caller buffer
  (return new offset, bounds-checked):
  ```c
  /* all return the new write offset, or 0 on overflow (caller checks) */
  uint32_t ssh_put_u32(uint8_t *b, uint32_t off, uint32_t cap, uint32_t v);   /* big-endian */
  uint32_t ssh_put_bytes(uint8_t *b, uint32_t off, uint32_t cap, const uint8_t *p, uint32_t n);
  uint32_t ssh_put_string(uint8_t *b, uint32_t off, uint32_t cap, const uint8_t *p, uint32_t n); /* u32 len + bytes */
  /* mpint: RFC 4251 §5 — strip leading zero bytes; if MSB of the first kept byte is set, prepend 0x00;
     value 0 -> a zero-length string. Input is a big-endian unsigned integer. */
  uint32_t ssh_put_mpint(uint8_t *b, uint32_t off, uint32_t cap, const uint8_t *be, uint32_t n);
  ```
  `ssh_put_string` = `ssh_put_u32(len)` then `ssh_put_bytes`. `ssh_put_mpint`: skip leading 0x00 bytes of
  `be`; if all zero → emit `00 00 00 00`; else if the first non-zero byte has bit7 set, emit length=(kept+1)
  + a `0x00` + kept bytes, else length=kept + kept bytes.

- [ ] **Step 2: Host unit test.** `src/test/ssh-kex-unit/main.c` asserts the RFC 4251 §5 mpint vectors:
  `0 → 00000000`; `{0x00,0x80} → 00000002 0080`; `{0x09,0xa3,0x78,0xf9,0xb2,0xe3,0x32,0xa7} →
  00000008 09a378f9b2e332a7`; leading zeros `{0x00,0x00,0x12,0x34} → 00000002 1234`; and
  `ssh_put_string("ssh-rsa") → 00000007 7373682d727361`. **PLUS (review patch 4 — the load-bearing
  boundary cases):** `{0xff} → 00000002 00ff` (minimal MSB prepend); `e={0x01,0x00,0x01} → 00000003
  010001` (the host-key exponent, MSB clear → no prepend); empty `ssh_put_string("") → 00000000`; and
  **the RSA modulus `n` = `TA0_RSA_N` (256 bytes, first byte 0xE7, MSB set) → length prefix `00 00 01 01`
  + a prepended `0x00` + the 256 bytes (257-byte body)** — this is the >127-byte boundary where the u32
  length's upper bytes go non-zero, untested by the small vectors and the single most load-bearing mpint
  in the handshake. Optionally add the RFC 7748 §5.2 X25519 known-answer vector to confirm no byte-swap.
  Add a `just test-ssh-kex-unit` target (mirror `just test-sotnet-fp-unit`); build native, run, assert.

- [ ] **Step 3: The `ssh_conn_t` struct + constants** in the header (per the spec — phase enum FRESH/
  IDSENT/KEXED, rx buffer, vc/ic/is/scalar/qs/session_id). Define `SSH_RX_MAX 2560`, the msg constants
  (KEXINIT=20, NEWKEYS=21, KEX_ECDH_INIT=30, KEX_ECDH_REPLY=31), and the algorithm name-list strings.

- [ ] **Step 4: Commit** (`feat(ssh-ζ1): SSH wire encoders + ssh_conn_t + mpint unit test`).

---

### Task 2: Server KEXINIT + inbound reassembly/parse (capture V_C, I_C, Q_C)

**Files:** Modify `src/net-phantom/ssh_transport.c`, `.h`.

- [ ] **Step 1: `ssh_build_kexinit(out, cap, is_buf, &is_len)`** — build the KEXINIT payload (byte 20 +
  16-byte cookie from `tls_rng_fill` + the 10 name-lists + first_kex_follows=0 + reserved=0), copy the
  payload (msg20…reserved, NOT the packet framing) into `is_buf` as `I_S` **BEFORE** framing, then frame
  it with `ssh_pkt_local` into `out`. Name-lists (in order): `curve25519-sha256` / **`rsa-sha2-256`
  (ONLY — NOT rsa-sha2-512; see review patch 1, the live-verified gate-blocker)** / `aes128-ctr` (×2) /
  `hmac-sha2-256` (×2) / `none` (×2) / empty (×2). **`ssh_pkt` is `static` in `inbound_ssh.c` and cannot
  be called from `ssh_transport.c` (separate TU) → `ssh_transport.c` carries its own `ssh_pkt_local`
  copy** (the RFC 4253 §6 padding math is verified correct).

- [ ] **Step 2: Reassembly + parse.** `ssh_rx_append(c, data, len)` appends into `c->rx` (bounded by
  SSH_RX_MAX → on overflow set an error/abort). A consume loop:
  - If `!c->id_done`: scan `rx` for the client ID line `"SSH-2.0…\r\n"` (or bare `\n`); on found, capture
    `V_C` (line minus CRLF) into `c->vc`, set `id_done`, and shift the line out of `rx`. The server may
    have ALREADY sent its ID+KEXINIT (Task 3 FRESH path) before the client ID arrives — fine.
  - Then parse complete binary packets from `rx`: need ≥4 bytes for `packet_length`; a full packet is
    `4 + packet_length` bytes. When complete, extract `payload = rx[5 .. 5+(packet_length-padding_length-1)]`
    (`padding_length = rx[4]`), dispatch on `payload[0]`, then shift the packet out of `rx`.
  - Dispatch: msg 20 (KEXINIT) → capture the payload verbatim into `c->ic` as `I_C`; **if the payload
    length > sizeof(c->ic) (2048), ABORT the connection — never hash a truncated I_C** (it would corrupt
    H → "incorrect signature"). msg 30 (KEX_ECDH_INIT) → the payload is `byte 30 || string Q_C`; extract
    the 32-byte `Q_C` → hand to Task 3.

- [ ] **Step 3: Commit** (`feat(ssh-ζ1): server KEXINIT + inbound reassembly/packet parser`).

---

### Task 3: The KEX math + KEX_ECDH_REPLY + NEWKEYS

**Files:** Modify `src/net-phantom/ssh_transport.c`.

- [ ] **Step 1: X25519.** On KEX_ECDH_INIT(Q_C): `tls_rng_fill(c->scalar, 32)`; compute `c->qs` via
  `br_ec_c25519_m31.mulgen(c->qs, c->scalar, 32, BR_EC_curve25519)`; copy `Q_C` to a 32-byte `k`; `uint32_t
  ok = br_ec_c25519_m31.mul(k, 32, c->scalar, 32, BR_EC_curve25519)`. **The MANDATORY guard is the all-zero
  scan: `uint8_t z=0; for i in 0..31: z |= k[i]; if (z==0) abort;`** (`mul` returns 0 only on a length
  error, NEVER for a low-order/identity point → `!ok` alone is NOT a security guard; keep it as a length
  sanity). `k` holds the 32-byte shared secret. **NO byte-swap** — feed `k` straight into `ssh_put_mpint`
  with `k[0]` as MSB (BearSSL c25519 wire form == OpenSSH); `Q_S`/`Q_C` are the raw 32-byte strings.

- [ ] **Step 2: K_S host-key blob.** `K_S = string"ssh-rsa" || mpint e || mpint n`, with `e = TA0_RSA_E`
  (`{01,00,01}`, 3 bytes) and `n = TA0_RSA_N` (256 bytes, `tls_cert.h`). Build into a `ks[]` buffer
  (~280 bytes), record `ks_len`.

- [ ] **Step 3: Exchange hash H.** SHA-256 over (each field via `ssh_put_string`, except K via
  `ssh_put_mpint`), in order: `V_C, V_S, I_C, I_S, K_S, Q_C, Q_S, K`. Build the to-hash buffer with the
  encoders (or stream into `br_sha256_update` with a small temp per field), `br_sha256_out(H)`. Save
  `H → c->session_id`.
  - `V_S = "SSH-2.0-OpenSSH_9.6"` (19 bytes, no CRLF). `I_C = c->ic`, `I_S = c->is`. `Q_C`/`Q_S` are the
    raw 32-byte strings. K via mpint (the leading-zero rule on `k`).

- [ ] **Step 2 GOTCHA / Step 4: Sign H.** `uint8_t sig[256]; uint32_t r =
  br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, H, 32, &SERVER_KEY, sig)` → must return 1, sig is 256 bytes.
  `sig_blob = string"rsa-sha2-256" || string sig`.

- [ ] **Step 5: KEX_ECDH_REPLY + NEWKEYS.** Payload = `byte 31 || string K_S || string Q_S || string
  sig_blob`; frame with `ssh_pkt`. Append a NEWKEYS packet (`byte 21`, framed). Return the concatenation
  as the reply bytes (one in_p2c frame — the drain loop segments it). Set phase = KEXED. `printf("[phantom-srv]
  inbound SSH KEX complete · conn=%u\n", conn_id)` (serial_putc-safe — use the existing phantom print
  idiom; do NOT mix printf+serial_putc on one line per the memory).

- [ ] **Step 6: Commit** (`feat(ssh-ζ1): curve25519 KEX + exchange hash + rsa-sha2-256 reply + NEWKEYS`).

---

### Task 4: Wire into the persona dispatch

**Files:** Modify `src/net-phantom/inbound_ssh.c` (delegate), `include/net-phantom/inbound_ssh.h` if
needed, `src/net-phantom/CMakeLists.txt` (add `ssh_transport.c`).

- [ ] **Step 1:** Replace the `g_ssh_sess` 3-int table + `ssh_respond` body with: a `static ssh_conn_t
  g_ssh[SSH_SESS_MAX]` pool + slot lookup (keep the existing alloc/LRU logic), and `ssh_respond` →
  `ssh_kex_feed(c, req, reqlen, out, outmax)` which drives the state machine:
  - FRESH + greet(len==0): emit `V_S+CRLF` then `ssh_build_kexinit` → IDSENT (capture I_S).
  - any state + reqlen>0: `ssh_rx_append` + consume loop (Task 2/3); the reply (KEX_ECDH_REPLY+NEWKEYS)
    is produced when KEX_ECDH_INIT completes.
  Keep the banner string `"SSH-2.0-OpenSSH_9.6\r\n"` (matches the old persona's fingerprint).
- [ ] **Step 2:** Add `ssh_transport.c` to `src/net-phantom/CMakeLists.txt`'s `add_executable`.
- [ ] **Step 3: Commit** (`feat(ssh-ζ1): delegate :22 persona to the real KEX state machine`).

---

### Task 5: Build + ssh-keyscan gate (CONTROLLER-run)

- [ ] **Step 1:** `just build` (BearSSL + net-phantom; no sotshell change → no rm-sotfs needed, but
  `ps -C qemu-system-x86_64` first → BLOCKED if operator QEMU). Expect clean compile.
- [ ] **Step 2: Gate script** `tools/ssh-kex-gate.sh` — boot `run-honeypot-pcap` in bg, poll the log for
  the REAL marker `[tcp-server] LISTEN on local port :22` (tcp_server.c:215; the `[orch] N2 inbound
  LISTEN` string is the combined one, fine too — pin to the literal). Then run
  **`ssh-keyscan -4 -t rsa -p 18022 -T 15 127.0.0.1`** (the `-4 -t rsa` forces EXACTLY ONE IPv4
  connection — the default opens 5, one per key type, which would consume 5/8 g_ssh slots with no
  slot-free; `-t rsa` also proves exactly the rsa-sha2-256 path). Assert it prints a non-empty
  `… ssh-rsa AAAA…` host-key line AND the serial shows `[phantom-srv] inbound SSH KEX complete`.
- [ ] **Step 3 (CONTROLLER):** run it; record PASS (host key printed = X25519 + H + sig byte-exact). If
  ssh-keyscan reports "incorrect signature" → H/mpint encoding bug (iterate with `ssh-keyscan -v` /
  `ssh -v` debug output). Regression: confirm `:443`/`:80`/fake-C2 unaffected (boot delta vs v0.78.0).

---

### Task 6: Super-PR + tag + memory
- [ ] Push `ssh-zeta1-kex`; PR → main; squash-merge; tag `v0.79.0-ssh-kex`.
- [ ] Memory: new `project_ssh_transport` (ζ1 KEX shipped — the crypto mapping, the reassembly infra, the
  byte-exactness gotchas) + `project_v1_0_manifesto` (Pillar 1 ↑; ζ1 done, ζ2 next).

## Self-Review (spec coverage)
- Encoders + mpint rule (risk 1) → Task 1 + unit test. ✓
- Inbound reassembly (risk 2) → Task 2. ✓
- rsa-sha2-256 (risk 3) → Task 3 Step 4. ✓
- KEX math + H field order → Task 3. ✓
- Dispatch integration + slot pool → Task 4. ✓
- ssh-keyscan gate (the byte-exactness proof) → Task 5. ✓
- (ζ2 — encrypted codec, KDF, userauth, slot-free hook — is the follow-up arc, not ζ1.)
