# Arc ζ2 · SSH encrypted transport + userauth — Implementation Plan

> REQUIRED SUB-SKILL: controller execution. Spec:
> `docs/superpowers/specs/2026-06-03-zeta-ssh-transport-design.md` (§ζ2). Builds on ζ1 (v0.79).

**Goal:** After the ζ1 KEX/NEWKEYS, run the **encrypted** SSH binary-packet protocol
(`aes128-ctr` + `hmac-sha2-256`) and a fake userauth, so a real `ssh -v` negotiates the cipher,
exchanges `NEWKEYS`, and reaches **"Permission denied (password)"**.

**Architecture:** Extend `ssh_transport.c` — derive the 6 RFC 4253 §7.2 keys at end-of-KEX, add a
per-direction cipher/MAC/seqnum state to `ssh_conn_t`, and route ALL packet I/O through a unified
`ssh_emit()` (cleartext pre-NEWKEYS, encrypt-and-MAC after) and `ssh_next_packet()` (cleartext, then
decrypt+MAC-verify after the peer's NEWKEYS). Then SERVICE_ACCEPT + USERAUTH_FAILURE.

**Tech:** `br_aes_ct64_ctr_init`/`_run` (iv12 + 32-bit cc), `br_hmac_*` (SHA-256), `br_sha256_*` (KDF).

---

### Task 1: KDF + cipher state + seqnum retrofit

**Files:** `include/net-phantom/ssh_transport.h`, `src/net-phantom/ssh_transport.c`.

- [ ] **Step 1: ssh_conn_t additions:**
  ```c
  uint8_t  k_raw[32];           /* X25519 shared secret (for the KDF) */
  uint32_t seq_in, seq_out;     /* per-direction packet counters (count cleartext pkts too) */
  uint8_t  send_enc, recv_enc;  /* encryption active per direction (post our/their NEWKEYS) */
  br_aes_ct64_ctr_keys cin, cout;
  uint8_t  iv_in[12], iv_out[12]; uint32_t cc_in, cc_out;  /* SSH 16B counter = iv12 || cc(be32) */
  uint8_t  mac_in[32], mac_out[32];   /* integrity keys (c2s / s2c) */
  ```
  (Per-conn struct grows ~0.3KB — fine in BSS.)

- [ ] **Step 2: KDF** `ssh_kdf(c)` called at end of `do_kex` (after NEWKEYS emit). For label L in 'A'..'F':
  `out = SHA256( mpint(K) || H || L || session_id )` where mpint(K) uses `ssh_put_mpint(c->k_raw,32)`,
  H = `c->session_id` (=H), session_id = `c->session_id`. (No extend needed — each quantity ≤32B.)
  - A→iv_in (16B; take [0..12] as iv_in, be32([12..16]) as cc_in), B→iv_out, C→Enc_c2s (16B →
    `br_aes_ct64_ctr_init(&c->cin, encC, 16)`), D→Enc_s2c (`&c->cout`), E→`mac_in` (32B), F→`mac_out`.
  - **Direction:** the SERVER decrypts c2s (A/C/E) and encrypts s2c (B/D/F).
  - Save `c->k_raw` in `do_kex` Step 1 (right after computing the shared secret), before it is cleared.

- [ ] **Step 3: seqnum retrofit (ζ1 packets count too).** Route ζ1's three server packets (KEXINIT in
  `emit_id_kexinit`; KEX_ECDH_REPLY + NEWKEYS in `do_kex`) through the new `ssh_emit()` so `seq_out`
  becomes 0,1,2; route each consumed packet through `ssh_next_packet()` so `seq_in` becomes 0,1,2. Set
  `c->send_enc = 1` in `do_kex` AFTER emitting NEWKEYS + after `ssh_kdf`.

- [ ] **Step 4: Commit.**

---

### Task 2: Unified emit (cleartext → encrypt-and-MAC)

- [ ] **Step 1: `uint32_t ssh_emit(ssh_conn_t *c, uint8_t *out, uint32_t outmax, const uint8_t *payload,
  uint32_t plen)`** — returns bytes written (0 on overflow→abort), increments `seq_out`:
  - `!send_enc`: `ssh_pkt_frame` (cleartext, mult-of-8 pad) as today.
  - `send_enc`: build the cleartext packet (uint32 packet_length + byte padding_length + payload +
    random padding) padded so `4+1+plen+padlen` is a **multiple of 16**, padlen≥4. Then:
    `MAC = HMAC-SHA256(c->mac_out, seq_out_be32 || cleartext_packet)` (append 32B AFTER encryption);
    `c->cc_out = br_aes_ct64_ctr_run(&c->cout, c->iv_out, c->cc_out, packet, pktbytes)` (in-place
    encrypt of the `packet_length..padding` region); append the 32B MAC in clear. `seq_out++`.
  - Use `tls_rng_fill` for the random padding (post-NEWKEYS) — pre-NEWKEYS `ssh_pkt_frame` zero-pads
    (already shipped; fine).
- [ ] **Step 2:** Replace the ζ1 direct `ssh_pkt_frame` calls (KEXINIT, KEX_ECDH_REPLY, NEWKEYS) with
  `ssh_emit` (all pre-`send_enc` so they stay cleartext + now count seq_out). Commit.

---

### Task 3: Inbound decrypt + MAC-verify in the consume loop

- [ ] **Step 1: `ssh_next_packet(c, &payload, &plen)`** — returns 1 if a full packet is ready (advances
  `c->rx`, increments `seq_in`), 0 if it needs more bytes, -1 on protocol error (abort):
  - `!recv_enc`: as ζ1 (read packet_length from rx[0..4], wait for 4+packet_length, extract payload).
  - `recv_enc`: need ≥16 bytes; **decrypt the first 16-byte block** into a scratch with a CLONE of the
    counter (do NOT advance `cc_in` yet) to read `packet_length`; require
    `4+packet_length+32(MAC)` bytes buffered; decrypt the whole `4+packet_length` region (advancing
    `cc_in`), then `MAC' = HMAC-SHA256(mac_in, seq_in_be32 || decrypted_packet)` and compare to the
    trailing 32 bytes — on mismatch abort. Extract payload, advance rx by `4+packet_length+32`.
  - **Counter caveat:** decrypting the first block for the length then re-decrypting the whole packet
    must use the SAME starting counter. Simplest: buffer the full packet first (peek length via a
    counter clone), then one `br_aes_ct64_ctr_run` over the whole `4+packet_length` advances `cc_in`
    once. (AES-CTR is seekable but here we decrypt contiguously from the packet start.)
- [ ] **Step 2:** Rewrite `consume()`'s packet loop to call `ssh_next_packet()`; on the client NEWKEYS
  (msg 21, cleartext) set `c->recv_enc = 1` (the NEXT packet decrypts). Keep the ID-line phase as ζ1.
  Commit.

---

### Task 4: Userauth (SERVICE_ACCEPT + USERAUTH_FAILURE)

- [ ] **Step 1:** In the packet dispatch, after `recv_enc`:
  - msg **5** SERVICE_REQUEST (`byte 5 || string svc`) → `ssh_emit` SERVICE_ACCEPT
    (`byte 6 || string svc`, echo the requested service name).
  - msg **50** USERAUTH_REQUEST (`byte50 || string user || string svc || string method || …`) → optional
    USERAUTH_BANNER (`byte53 || string "…" || string ""`) then `ssh_emit` USERAUTH_FAILURE
    (`byte51 || namelist "password" || boolean 0`). Always FAILURE. (Bonus: trace the attempted
    username via the existing phantom log — cheap honeypot value; keep it one printf, no serial_putc mix.)
- [ ] **Step 2:** Marker `[phantom-srv] inbound SSH userauth · conn=%u` (single printf). Commit.

---

### Task 5: Build + `ssh -v` gate (CONTROLLER-run)

- [ ] **Step 1:** `just build` (ps -C qemu first → BLOCKED if operator QEMU).
- [ ] **Step 2: `tools/ssh-auth-gate.sh`** — boot `run-honeypot-pcap`, wait for the :22 LISTEN marker,
  then (sole connection):
  `sshpass -p x ssh -v -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
  -o PreferredAuthentications=password -o PubkeyAuthentication=no probe@127.0.0.1 true`
  and assert the stderr/output contains: `kex: ...curve25519-sha256`, `Server host key`,
  `SSH2_MSG_NEWKEYS received` (or `... sent`), AND `Permission denied (password)` (or
  `Authentications that can continue`). Also assert the serial shows the userauth marker. ssh-keyscan
  (ζ1) must still PASS.
- [ ] **Step 3 (CONTROLLER):** run it. If `ssh -v` shows `Corrupted MAC on input` / `message authentication
  code incorrect` → the MAC seq/order or AES-CTR counter is wrong (iterate on Task 2/3). If it hangs at
  `expecting SSH2_MSG_...` → the encrypted-packet length/reassembly is off.

---

### Task 6: Super-PR + tag + memory
- [ ] Push `ssh-zeta2-transport`; PR → main; squash-merge; tag `v0.80.0-ssh-transport`.
- [ ] Memory: `project_ssh_transport` (ζ2 shipped — the encrypted codec + KDF + userauth; ζ pozo CLOSED)
  + `project_v1_0_manifesto` (Pillar 1 ↑; ζ done; ε TLS1.3 the last pozo).

## Risks (for the 5-critic)
1. **MAC over plaintext + seqnum, in the right byte order.** hmac-sha2-256 = encrypt-and-MAC: MAC over
   `seq_be32 || UNENCRYPTED packet` (RFC 4253 §6.4). seq is the per-direction counter INCLUDING the
   cleartext KEXINIT/NEWKEYS. A wrong seq base (off-by-the-3-cleartext-packets) → "Corrupted MAC".
2. **AES-CTR counter continuity.** One continuous counter per direction across all packets; iv12 fixed,
   cc tracked via the `_run` return; never reset between packets. Decrypt-first-block-for-length must not
   double-advance the counter (use a clone to peek, then one contiguous decrypt).
3. **mult-of-16 padding post-NEWKEYS** (ζ1's mult-of-8 framer is cleartext-only).
4. **recv_enc flips mid-buffer** — the client's NEWKEYS + SERVICE_REQUEST often arrive together; the
   loop must decrypt the packet AFTER NEWKEYS within the same consume call.
5. **Encrypted-packet reassembly** — packet_length is encrypted; peek it by decrypting the first block,
   then wait for `4+len+32`. A partial encrypted packet must stay buffered (no double-decrypt on retry).
6. **CONN_CLOSE slot-free** — wire the proper hook now (deferred from ζ1) so an `ssh` session that
   completes auth + disconnects frees its slot.
