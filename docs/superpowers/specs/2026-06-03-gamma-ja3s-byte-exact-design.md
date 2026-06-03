# Arc γ · Byte-exact JA3S — native BearSSL ServerHello extensions + RFC 7627 EMS · Design

**Date:** 2026-06-03
**Branch:** `gamma-jas3-byte-exact` (off `main` = v0.77.0, 062a53c)
**Pillar:** 1 (deception fidelity), the JA3/JA4 arc · **Fase 3 / pozo-γ** (the deferred byte-exact JA3S).
**Status:** design → plan → 5-critic adversarial review → subagent execution → super-PR + tag.
**Effort:** ultracode. Operator directive "vamos con los pozos" — tackle the deferred pozos (γ first).

## Goal

Make the sotOs inbound `:443` honeypot's TLS **ServerHello byte-match real nginx**, so a scanner that
fingerprints the honeypot computes the **same JA3S** as a real nginx box instead of a unique
BearSSL fingerprint.

- **Current (v0.64 mine2g):** JA3S string `771,49199,65281`, md5 `fbe78c619e7ea20046131294ad087f05`
  (BearSSL emits only the `0xff01` renegotiation_info extension in the ServerHello).
- **Target (real nginx, TLS1.2 / ECDHE-RSA-AES128-GCM-SHA256):** JA3S string
  `771,49199,65281-11-35-23`, md5 `1af33e1657631357c73119488045302c`.
- **The delta** = three ServerHello extensions, in wire order after `0xff01`:
  `ec_point_formats` (`0x000b`, JA3S 11), `session_ticket` (`0x0023`, JA3S 35),
  `extended_master_secret` (`0x0017`, JA3S 23).

The hard part: **`extended_master_secret` is not behaviour-free.** Echoing `0x0017` to a client that
offered it (every modern client / openssl / nmap-ssl does) commits the server, per RFC 7627, to derive
the master secret over the **handshake-transcript hash** instead of `client_random ‖ server_random`.
Emit-without-implement → the client computes a different master secret → Finished MAC mismatch →
handshake abort. So γ must implement **real server-side EMS key derivation**, conditional on the client
offer. (`ec_point_formats` is informational; the empty `session_ticket` echo is a fingerprint-only spoof
with a documented divergence — see §Known fingerprint residuals.)

## Why this is tractable (verified, file:line)

1. **The T0 toolchain is reproducible.** `external/bearssl/src/ssl/ssl_hs_server.c` is a T0-compiled
   bytecode array, not hand-editable. The vendored `T0Comp.cs` (C#), built + run in a **podman `mono`
   container**, regenerates `ssl_hs_server.c` **byte-identically** from the unchanged `.t0` (PoC passed
   this session — `diff` clean). So the workflow is: patch the `.t0`, regenerate via the proven recipe,
   and the only `.c` diff is the intended change. The C-struct / C-helper edits are plain C (not
   T0-generated), edited directly.
   - Recipe (BearSSL `mk/mkT0.sh` + `mk/Rules.mk:325-327`): in a `docker.io/library/mono:latest`
     container, `mono-csc /out:T0Comp.exe /main:T0Comp /res:T0/kern.t0,t0-kernel T0/*.cs`, then
     `mono T0Comp.exe -o src/ssl/ssl_hs_server -r br_ssl_hs_server src/ssl/ssl_hs_common.t0 src/ssl/ssl_hs_server.t0`.
     Bind-mount needs the Fedora SELinux relabel (`:z`).
2. **EMS key derivation is bounded** — the primitive, the template, and the timing all already exist:
   - Standard derivation: `br_ssl_engine_compute_master(cc, prf_id, pms, pms_len)` at
     `external/bearssl/src/ssl/ssl_engine.c:1322-1336` — label `"master secret"`, seed =
     `client_random ‖ server_random`. Prototype at `external/bearssl/src/inner.h:2210`.
   - Transcript-hash snapshot: `br_multihash_out(&cc->mhash, prf_id, dst)`
     (`external/bearssl/inc/bearssl_hash.h:1214`) reads the running transcript hash **on a copy** (does
     not consume). It is already used exactly this way for the Finished MAC — the template is
     `compute-Finished-inner` (`ssl_hs_common.t0:1111-1130`, line 1120
     `br_multihash_out(&ENG->mhash, prf_id, seed)`).
   - **Timing is correct as-is:** every handshake byte is fed to `mhash` via `read8-native` /
     `read-chunk-native`, and `read-ClientKeyExchange-contents` reads the EC point **before**
     `do-ecdhe-part2` → `ecdh_common` → the master-secret call (`ssl_hs_server.t0:1274`, `108`). So a
     snapshot taken at the derivation point = the RFC 7627 session_hash (transcript through
     ClientKeyExchange).
3. **The regression surface is non-breaking** (NOT byte-for-byte — corrected after review). The
   conditional extensions `0x0023`/`0x0017` never fire for the in-tree BearSSL **clients**
   (`src/test/sotOs-tls-probe/tls_probe.c:34`, `src/net-phantom/tls_selftest.c:49`) — they offer
   neither, proven by the complete client extension enumeration `ssl_hs_client.t0:430-434` / `489-563`
   (no `ext-ems`, no `0x0023`). BUT `ec_point_formats` (`0x000b`) is emitted on `use-ecdhe?` **alone**
   (not gated on a client offer), so the in-tree self-test / fake-C2 ServerHello **gains 6 bytes** — the
   handshake still **completes** because the BearSSL client's strict-allowlist extension parser
   (`ssl_hs_client.t0`, `ok-points` armed since it itself offered `0x000b`) tolerates the echoed
   `ec_point_formats`. So the regression guard is **"the in-tree TLS handshakes still complete + exchange
   app-data"** (Task 3 markers), NOT a byte-zero-delta claim. The live deception paths (inbound `:443`,
   outbound fake-C2) are BearSSL **servers**.
4. **The flag has a home.** T0 curly-brace locals are per-word-frame and do NOT span the separate words
   (`read-ClientHello` parses; `write-ServerHello` emits; `ecdh_common` derives). The established
   pattern for cross-word handshake state is a **C struct field** with an `addr-ctx:` accessor —
   exactly how `hashes`/`curves`/`reneg` work (`ssl_hs_server.t0:401-406`, set from the parse path,
   read later). `br_ssl_server_context_` is at `external/bearssl/inc/bearssl_ssl.h:3402`, with a tail
   comment inviting server-specific fields. Fields there are re-zeroed each handshake by our explicit
   init alongside the existing extension defaults (`ssl_hs_server.t0:730-732`).

## Components

### C1 — BearSSL C edits (plain C, edited directly; not T0-generated)

- **`external/bearssl/inc/bearssl_ssl.h`** — in `struct br_ssl_server_context_` (near the existing
  `uint32_t hashes; uint32_t curves;`), add two client-offer flags:
  ```c
  /* Client-offered extensions recorded from the ClientHello (arc-γ). */
  unsigned char ems_offered;     /* extended_master_secret (RFC 7627, ext 0x0017) */
  unsigned char ticket_offered;  /* session_ticket (RFC 5077, ext 0x0023) */
  ```
- **`external/bearssl/src/ssl/ssl_engine.c`** — add the EMS derivation helper, a clone of
  `br_ssl_engine_compute_master` (immediately after it, ~line 1336):
  ```c
  /* see inner.h */
  void
  br_ssl_engine_compute_master_ext(br_ssl_engine_context *cc,
      int prf_id, const void *pms, size_t pms_len)
  {
      br_tls_prf_impl iprf;
      unsigned char shash[64];
      size_t shlen;
      br_tls_prf_seed_chunk seed[1];

      /* RFC 7627 session_hash = transcript hash through ClientKeyExchange.
         mine2g is TLS1.2-only (0xc02f), so the single-PRF-hash form is correct. */
      shlen = br_multihash_out(&cc->mhash, prf_id, shash);
      seed[0].data = shash;
      seed[0].len = shlen;
      iprf = br_ssl_engine_get_PRF(cc, prf_id);
      iprf(cc->session.master_secret, sizeof cc->session.master_secret,
          pms, pms_len, "extended master secret", 1, seed);
  }
  ```
- **`external/bearssl/src/inner.h`** — add the prototype next to `br_ssl_engine_compute_master`
  (after line 2210):
  ```c
  void br_ssl_engine_compute_master_ext(br_ssl_engine_context *cc,
      int prf_id, const void *pms, size_t pms_len);
  ```
- **`external/bearssl/src/ssl/ssl_hs_server.t0`** (inline-C inside `ecdh_common`) — branch the
  master-secret call (line 108) on the EMS flag:
  ```c
  if (ctx->ems_offered) {
      br_ssl_engine_compute_master_ext(&ctx->eng, prf_id, xcoor, xcoor_len);
  } else {
      br_ssl_engine_compute_master(&ctx->eng, prf_id, xcoor, xcoor_len);
  }
  ```
  (`ecdh_common` is the ECDHE path — the only one mine2g uses. The RSA path `do_rsa_decrypt`
  is left unchanged.)

### C2 — `ssl_hs_server.t0` Forth edits

1. **Accessors** (after `addr-ctx: sign_hash_id`, ~line 406):
   ```
   addr-ctx: ems_offered
   addr-ctx: ticket_offered
   ```
2. **Per-handshake init** (with the extension defaults at lines 730-732, inside `read-ClientHello`):
   ```
   0 addr-ems_offered set8
   0 addr-ticket_offered set8
   ```
3. **Parse arms** (in the `read16 case` block, after the ALPN arm `endof` at line 770, before the
   default `drop read-ignore-16 0` at 773):
   ```
   \ Extended Master Secret (RFC 7627, empty body).
   0x0017 of
       1 addr-ems_offered set8
       read-ignore-16
   endof
   \ Session Ticket (RFC 5077).
   0x0023 of
       1 addr-ticket_offered set8
       read-ignore-16
   endof
   ```
   (`read-ignore-16` = `read16 skip-blob` consumes the 2-byte body length + skips the body; correct for
   the empty `0x0017` and the variable `0x0023`. `lim`/`open-elt`/`close-elt` accounting stays balanced.)
4. **Three length locals** (in `write-ServerHello`, after the `{ ext-ALPN-len }` local, ~line 934):
   ```
   \ EC Point Formats: 6 bytes on the wire when ECDHE (always, for mine2g).
   addr-cipher_suite get16 use-ecdhe? if 6 else 0 then  { ext-ecpf-len }
   \ Session Ticket: 4 bytes (empty) when the client offered it.
   addr-ticket_offered get8 if 4 else 0 then            { ext-sticket-len }
   \ Extended Master Secret: 4 bytes (empty) when negotiated.
   addr-ems_offered get8 if 4 else 0 then               { ext-ems-len }
   ```
5. **Dual-sum update** — the extensions-length expression appears **twice** and BOTH must change
   identically (the single highest-risk error — a one-sided edit corrupts TLS record framing):
   - line **937** (ServerHello body length, `write24`): append
     `ext-ecpf-len + ext-sticket-len + ext-ems-len +` so it reads
     `ext-reneg-len ext-max-frag-len + ext-ALPN-len + ext-ecpf-len + ext-sticket-len + ext-ems-len + dup if 2 + then +`
   - line **962** (extensions block length, `write16`): the identical append.
6. **Three emit blocks** — inserted **after** the `0xFF01` block's `then` (line 970), **before** the
   max_frag block (line 971), so the wire order is `0xff01, 0x000b, 0x0023, 0x0017`:
   ```
   ext-ecpf-len if            \ ec_point_formats: list-len 1, uncompressed (0x00)
       0x000B write16  2 write16  1 write8  0 write8
   then
   ext-sticket-len if         \ session_ticket: empty
       0x0023 write16  0 write16
   then
   ext-ems-len if             \ extended_master_secret: empty
       0x0017 write16  0 write16
   then
   ```
   Byte accounting: `0x000b` = 2+2+1+1 = 6 ✓; `0x0023` = 2+2 = 4 ✓; `0x0017` = 2+2 = 4 ✓ (matches §C2.4).

### C3 — Regenerate `ssl_hs_server.c` via podman-T0Comp + commit

A small wrapper `tools/bearssl-regen-t0.sh` (idempotent) runs the proven podman recipe and overwrites
`external/bearssl/src/ssl/ssl_hs_server.c`. Commit the regenerated `.c` alongside the `.t0`. (The other
edited `.c`/`.h` are plain C, committed directly. The build GLOBs `external/bearssl/src/**.c` — no build
rule change needed.)

### C4 — The gate: a **real** EMS handshake + JA3S match (closes Reader-4's harness gap)

`ja3s-compare.sh` today asserts **nothing** about handshake completion — it parses ServerHello bytes
from a stale pcap and discards the openssl client output (`>/dev/null … || true`). A broken EMS
derivation would still print a matching JA3S string. So γ adds a gate that proves **both** the
fingerprint AND the crypto, with an EMS-offering real client:

- **`tools/ja3s-ems-gate.sh`** (new): against a booted sotOs with the inbound `:443` responder live
  (via `just run-honeypot-pcap`, which filter-dumps the guest `:443` traffic to a pcap):
  1. `printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:18443 -tls1_2 -ign_eof`
     — the guest `:443` is host-forwarded to **18443** (justfile `run-honeypot-pcap` hostfwd
     `tcp::18443-:443`). openssl offers `ec_point_formats` + `session_ticket` + `extended_master_secret`
     by default in TLS1.2, and **not** `max_fragment_length`/ALPN (do **not** pass `-alpn`) → sotOs
     echoes exactly `65281,11,35,23`.
  2. **EMS-correctness assertion — the load-bearing check is app-data, NOT the banner.** openssl's
     `Extended master secret: yes` only confirms the server *echoed* the `0x0017` extension; it does
     **not** prove `compute_master_ext` derived the correct secret. The decisive proof is that the
     **persona HTTP body returns** (`Server: nginx/1.18.0` / an HTTP response) — app-data only flows
     **after** the Finished MAC verifies, which requires both sides to have derived the *same* EMS
     master secret. A broken `session_hash` snapshot aborts before any app-data. Assert the app-data
     return as the EMS gate (the banner is a secondary signal).
  3. **JA3S assertion:** parse the captured pcap with `tools/ja3s.py` → md5 ==
     `1af33e1657631357c73119488045302c`, string == `771,49199,65281-11-35-23`. **Freshness:** the pcap
     must be from *this* run (recreated by `run-honeypot-pcap`), correlated to the live openssl connect
     (mtime-after-start or matching `server_random`) — the JA3S leg and the openssl leg must not pass on
     a stale leftover pcap.
- **Regression (boot-side):** the existing `[tls-probe] handshake OK 0xc02f` + `app-data OK` (outbound
  fake-C2) and the BearSSL self-test still pass — those clients don't offer EMS, so the conditional
  emission doesn't fire and their handshakes are unchanged. Judge by regression-delta vs v0.77.0.
- **Cross-check (optional):** `ja3s-compare.sh`'s ephemeral-nginx leg confirms the target md5 is current.

## Verification — the gate (PASS criteria)

1. `tools/bearssl-regen-t0.sh` regenerates `ssl_hs_server.c` and `just build` succeeds.
2. `tools/ja3s-ems-gate.sh` → openssl reports `Extended master secret: yes`, the persona HTTP body
   returns (EMS crypto correct), and the captured JA3S md5 == `1af33e16…` / string `771,49199,65281-11-35-23`.
3. Boot regression-delta vs v0.77.0 == 0 (the fake-C2 + self-test TLS paths still `handshake OK 0xc02f`
   + app-data; no new faults).

## Risks (for the 5-critic adversarial review)

1. **Dual-sum coherence (highest risk).** Lines 937 (`write24` body length) and 962 (`write16`
   extensions length) use the identical expression; BOTH must get `+ ext-ecpf-len + ext-sticket-len +
   ext-ems-len`. A one-sided edit corrupts record framing → peer aborts.
2. **Regen-or-inert.** Editing only the `.t0` is a no-op unless `ssl_hs_server.c` is regenerated. The
   PoC proved byte-identical regen; C3 must actually run + commit it. (Mirrors the repo's
   "fixtures are prebuilt-committed" gotcha.)
3. **EMS correctness / harness false-confidence.** JA3S match ≠ working handshake. The gate (C4) MUST
   assert app-data return with a real EMS-offering client (openssl), else a wrong `session_hash` snapshot
   ships silently. The snapshot point (top of derivation, transcript-through-CKE) is the load-bearing
   detail — verified against the `compute-Finished-inner` template.
4. **JA3S extension-order coupling.** Inserting after `0xFF01` yields `65281,11,35,23` only when the
   client offers neither `max_fragment_length` (→ JA3S 1) nor ALPN (→ 16); else they emit after 23
   (`…23,1,16`). openssl `--tls1_2` (and the nginx ref) offer neither, so the target holds — but the
   gate must NOT pass openssl `-alpn`.
5. **Per-handshake flag reset.** `ems_offered`/`ticket_offered` must be cleared every handshake — the
   explicit init at 730-732 (runs in `read-ClientHello`) handles this; verify it is not skipped on a
   resumed handshake.
6. **EMS + resumption.** RFC 7627 forbids resuming a non-EMS session as EMS. BearSSL's resume logic
   (`ssl_hs_server.t0:783,806-808`) does not track an EMS bit. Mitigation: the honeypot uses a static
   cert and is effectively one-shot per connection; if resumption is reachable, gate EMS on full
   (non-resumed) handshakes. Confirm during review whether resume can fire on the `:443` path.
7. **TLS-version scope.** The single-hash `br_multihash_out` form is correct only for TLS1.2+; mine2g is
   `0xc02f`/TLS1.2-only, and the EMS branch is only on the ECDHE path, so this holds. The helper must
   not be reachable on a TLS1.0/1.1 negotiation.
8. **Live-reach flakiness (sandbox).** The gate needs host openssl → guest `:443`. The `run-honeypot-pcap`
   + `ncat --ssl` precedent proves guest `:443` is reachable from the host. Fallback if flaky: capture
   the ServerHello from the boot's own pcap is insufficient (the in-tree client doesn't offer EMS, so the
   echo wouldn't appear) — the EMS-offering openssl connect is essential; if it cannot run in the
   sandbox, document the gate as "host-reproducible, sandbox-deferred" like other live legs.

## Fingerprint fidelity — resolved + remaining (honest cert)

γ matches nginx's **ServerHello JA3S** byte-for-byte AND completes a correct handshake for an
EMS+ticket-offering client. The one behavioural gap the review flagged was **resolved during
execution**, not merely documented:

1. **session_ticket → NewSessionTicket — RESOLVED (was the review's Blocker 1).** RFC 5077 §3.3: a
   server that echoes `0x0023` in ServerHello MUST send a `NewSessionTicket` before its ChangeCipherSpec.
   The first live test confirmed the danger empirically: openssl (offering EMS + session_ticket) aborted
   with `ossl_statem_client_read_transition: unexpected message` — the missing NST. **Fix shipped:** a
   decoy `write-NewSessionTicket` (`ssl_hs_server.t0`) emitted between the client and server CCS-Finished
   when `ticket_offered` (opaque ticket = the session id, zero lifetime; never accepted back — no
   session cache). Verified live: the handshake now completes with `Extended master secret: yes` + an
   `HTTP/1.1 200 nginx` body. So this is **behaviour-complete for the handshake**, not a residual.
   (Minor remaining: the decoy ticket is not a real encrypted-state ticket — a prober that captured a
   ticket and replayed it for resumption would get a fresh full handshake, like a server whose ticket
   key rotated. Acceptable for the honeypot.)
2. **ec_point_formats emitted on ECDHE regardless of client offer (minor divergence).** sotOs emits
   `0x000b` whenever the suite is ECDHE (`use-ecdhe?`), not gated on the client's
   `supported_point_formats`. This matches nginx for any client that offers `0x000b` (openssl, the
   BearSSL client, typical browsers), but diverges for an ECDHE client that omits it (some JARM-style
   probes) — sotOs would still emit `…-11`. So the match is **byte-exact for offering clients** (openssl,
   nmap-ssl, browsers), conditional for the rare non-offering ECDHE client.

## Scope (out)

- **Client-side EMS** (symmetric `ssl_hs_client.t0` offer + derivation, for a hermetic in-process EMS
  self-test). Not needed for the goal (the goal is the server fingerprint to an external EMS client) and
  the non-regression property depends on the client NOT offering EMS. Documented follow-up.
- **A real (encrypted, resumable) session ticket + a session cache.** We emit a *decoy* NewSessionTicket
  (handshake-completing, §Fidelity 1) but have no ticket store, so resumption is never honored. A real
  ticket key + cache is out of scope.
- **TLS 1.3** (pozo-ε) and **real SSH crypto** (pozo-ζ) — the other deferred pozos, separate arcs.
- **JA4/JA4S** — separate fingerprint family.

## Closure

Super-PR → `v0.78.0-ja3s-byte-exact` + tag (divergence guard). Memory: `project_ja3s_fase1` (Fase-3
byte-exact JA3S SHIPPED — the EMS detail + the podman-T0Comp regen) + `project_v1_0_manifesto`
(Pillar 1 fidelity ↑; γ pozo closed). The other pozos (ε TLS1.3, ζ real-SSH) remain tracked.
