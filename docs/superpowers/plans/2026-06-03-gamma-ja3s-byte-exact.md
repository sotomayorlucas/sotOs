# Arc γ · Byte-exact JA3S (BearSSL ServerHello extensions + RFC 7627 EMS) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use
> checkbox (`- [ ]`) syntax. Spec: `docs/superpowers/specs/2026-06-03-gamma-ja3s-byte-exact-design.md`.

**Goal:** Make the sotOs `:443` ServerHello byte-match nginx — JA3S `771,49199,65281-11-35-23`
(md5 `1af33e1657631357c73119488045302c`) — by natively emitting `ec_point_formats`/`session_ticket`/
`extended_master_secret` in BearSSL's ServerHello, with real server-side RFC 7627 EMS key derivation,
conditional on the client offer.

**Architecture:** Plain-C edits to BearSSL (2 server-context flags, a `compute_master_ext` helper, the
prototype, the `ecdh_common` branch) + Forth edits to `ssl_hs_server.t0` (accessors, parse arms, emit
blocks, dual-sum) + regenerate `ssl_hs_server.c` via the proven podman-`mono`-T0Comp recipe + a live
EMS-offering openssl gate that asserts both the JA3S match and handshake completion.

**Tech Stack:** BearSSL (T0/Forth + C), podman `mono:latest` (T0Comp), seL4 sotOs build (`just build`),
openssl s_client, `tools/ja3s.py` (stdlib pcap parser).

**Controller-run gates (NOT implementer subagents):** Task 3 (boot regression) and Task 4's live boot +
openssl connect are run by the controller (boots/QEMU), per the one-call-at-a-time + never-pkill rules.

---

### Task 1: BearSSL C edits — offer flags + EMS derivation helper

**Files:**
- Modify: `external/bearssl/inc/bearssl_ssl.h` (struct `br_ssl_server_context_`, ~line 3434-3439)
- Modify: `external/bearssl/src/ssl/ssl_engine.c` (after `br_ssl_engine_compute_master`, ~line 1336)
- Modify: `external/bearssl/src/inner.h` (after line 2210)

- [ ] **Step 1: Add the two client-offer flags** to `struct br_ssl_server_context_`, adjacent to the
  existing `uint32_t hashes; uint32_t curves;` block:
  ```c
  	/* Client-offered extensions recorded from the ClientHello (arc-γ). */
  	unsigned char ems_offered;     /* extended_master_secret (RFC 7627, ext 0x0017) */
  	unsigned char ticket_offered;  /* session_ticket (RFC 5077, ext 0x0023) */
  ```

- [ ] **Step 2: Add the EMS derivation helper** in `ssl_engine.c`, immediately after
  `br_ssl_engine_compute_master` (which ends ~line 1336):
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

  	/*
  	 * RFC 7627 Extended Master Secret: derive over the handshake
  	 * transcript hash (session_hash) instead of the client/server
  	 * randoms. br_multihash_out reads the running transcript on a
  	 * copy (does not consume it); the transcript already contains
  	 * everything through ClientKeyExchange at this point. mine2g is
  	 * TLS1.2-only (0xc02f), so the single-PRF-hash form is correct.
  	 */
  	shlen = br_multihash_out(&cc->mhash, prf_id, shash);
  	seed[0].data = shash;
  	seed[0].len = shlen;
  	iprf = br_ssl_engine_get_PRF(cc, prf_id);
  	iprf(cc->session.master_secret, sizeof cc->session.master_secret,
  		pms, pms_len, "extended master secret", 1, seed);
  }
  ```

- [ ] **Step 3: Add the prototype** in `inner.h` after the `br_ssl_engine_compute_master` prototype
  (line 2210-2211):
  ```c
  /*
   * Compute the extended master secret (RFC 7627) over the handshake
   * transcript hash. Same signature as br_ssl_engine_compute_master.
   */
  void br_ssl_engine_compute_master_ext(br_ssl_engine_context *cc,
  	int prf_id, const void *pms, size_t pms_len);
  ```

- [ ] **Step 4: Commit**
  ```bash
  git add external/bearssl/inc/bearssl_ssl.h external/bearssl/src/ssl/ssl_engine.c external/bearssl/src/inner.h
  git commit -m "feat(bearssl-γ): server EMS offer flags + br_ssl_engine_compute_master_ext (RFC 7627)"
  ```

Note: this task does not build standalone (the `ecdh_common` branch that *calls* the helper lives in the
`.t0`, applied in Task 2). The C here compiles cleanly (no unused-function error: it is non-static with a
prototype). The full build is gated in Task 3.

---

### Task 2: `ssl_hs_server.t0` Forth edits + regenerate `ssl_hs_server.c`

**Files:**
- Modify: `external/bearssl/src/ssl/ssl_hs_server.t0`
- Create: `tools/bearssl-regen-t0.sh`
- Regenerate (commit): `external/bearssl/src/ssl/ssl_hs_server.c`

> **Edit discipline:** the line numbers below are the *pre-edit* positions — they SHIFT after the first
> insertion. Anchor every `Edit` on the unique surrounding text (the OLD strings quoted here are unique
> in the file), NOT on absolute line numbers. Apply the steps in order but re-locate by context each time.
>
> **Note on `tls_probe.bin`:** `src/test/sotOs-tls-probe/tls_probe.bin` is prebuilt-committed and
> statically links the *whole* BearSSL tree, and is NOT rebuilt by `just build` (Makefile.fixture). It
> intentionally stays on the old BearSSL baseline — that is fine: it is an EMS-**non-offering CLIENT**,
> so it never triggers the new server emission, and the gate targets the freshly CMake-built `:443`
> **server** in `src/net-phantom`. Do not rebuild `tls_probe.bin` for this arc.

- [ ] **Step 1: Accessors** — after `addr-ctx: sign_hash_id` (~line 406):
  ```
  addr-ctx: ems_offered
  addr-ctx: ticket_offered
  ```

- [ ] **Step 2: Per-handshake init** — with the extension defaults inside `read-ClientHello`
  (after line 732 `0x800000 addr-curves set32`):
  ```
  	0 addr-ems_offered set8
  	0 addr-ticket_offered set8
  ```

- [ ] **Step 3: Parse arms** — in the `read16 case` block, after the ALPN arm `endof` (line 770),
  before the default `drop read-ignore-16 0` (line 773):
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

- [ ] **Step 4: Length locals** — in `write-ServerHello`, after the `{ ext-ALPN-len }` local
  (~line 934), before the length comment at 936:
  ```
  	\ arc-γ extension lengths (bytes on the wire).
  	addr-cipher_suite get16 use-ecdhe? if 6 else 0 then { ext-ecpf-len }
  	addr-ticket_offered get8 if 4 else 0 then { ext-sticket-len }
  	addr-ems_offered get8 if 4 else 0 then { ext-ems-len }
  ```

- [ ] **Step 5: Dual-sum** — edit BOTH occurrences identically.
  - Line 937 OLD: `	ext-reneg-len ext-max-frag-len + ext-ALPN-len + dup if 2 + then +`
    → NEW: `	ext-reneg-len ext-max-frag-len + ext-ALPN-len + ext-ecpf-len + ext-sticket-len + ext-ems-len + dup if 2 + then +`
  - Line 962 OLD: `	ext-reneg-len ext-max-frag-len + ext-ALPN-len + dup if`
    → NEW: `	ext-reneg-len ext-max-frag-len + ext-ALPN-len + ext-ecpf-len + ext-sticket-len + ext-ems-len + dup if`

- [ ] **Step 6: Emit blocks** — after the `0xFF01` block's closing `then` (line 970), before the
  max_frag block (line 971), preserving the existing 2-tab/3-tab indentation:
  ```
  		\ EC Point Formats (0x000b): list-len 1, uncompressed (0x00).
  		ext-ecpf-len if
  			0x000B write16
  			2 write16
  			1 write8
  			0 write8
  		then
  		\ Session Ticket (0x0023): empty (client offered).
  		ext-sticket-len if
  			0x0023 write16
  			0 write16
  		then
  		\ Extended Master Secret (0x0017): empty (negotiated).
  		ext-ems-len if
  			0x0017 write16
  			0 write16
  		then
  ```

- [ ] **Step 7: EMS derivation branch** — in `ecdh_common` (inline-C), replace line 108
  `	br_ssl_engine_compute_master(&ctx->eng, prf_id, xcoor, xcoor_len);` with:
  ```c
  	if (ctx->ems_offered) {
  		br_ssl_engine_compute_master_ext(&ctx->eng, prf_id, xcoor, xcoor_len);
  	} else {
  		br_ssl_engine_compute_master(&ctx->eng, prf_id, xcoor, xcoor_len);
  	}
  ```

- [ ] **Step 8: Write the regen wrapper** `tools/bearssl-regen-t0.sh`:
  ```bash
  #!/usr/bin/env bash
  # Regenerate external/bearssl/src/ssl/ssl_hs_server.c from the .t0 via the
  # vendored T0 compiler, run in a podman mono container (no host .NET needed).
  # The generated .c is committed; only this file changes when the .t0 changes.
  set -euo pipefail
  cd "$(dirname "$0")/.." || exit 2
  BS="$PWD/external/bearssl"
  command -v podman >/dev/null || { echo "[regen] podman required"; exit 2; }
  podman run --rm -v "$BS:/bs:ro,z" docker.io/library/mono:latest sh -c '
    set -e
    cp -r /bs /work && cd /work
    mono-csc /out:T0Comp.exe /main:T0Comp /res:T0/kern.t0,t0-kernel T0/*.cs
    mono T0Comp.exe -o src/ssl/ssl_hs_server -r br_ssl_hs_server \
      src/ssl/ssl_hs_common.t0 src/ssl/ssl_hs_server.t0
    cat /work/src/ssl/ssl_hs_server.c
  ' > "$BS/src/ssl/ssl_hs_server.c.new"
  mv "$BS/src/ssl/ssl_hs_server.c.new" "$BS/src/ssl/ssl_hs_server.c"
  echo "[regen] ssl_hs_server.c regenerated"
  ```
  `chmod +x tools/bearssl-regen-t0.sh`.

- [ ] **Step 9: Regenerate + sanity-check the diff** — run `tools/bearssl-regen-t0.sh`, then
  `git diff --stat external/bearssl/src/ssl/ssl_hs_server.c` and eyeball
  `git diff external/bearssl/src/ssl/ssl_hs_server.c` to confirm the change is bounded to the
  bytecode array (the `t0_codeblock[]` grows by the new emit/parse opcodes; no unrelated churn). This is
  the implementer's confirmation that the regen reflects ONLY the `.t0` edits.

- [ ] **Step 10: Commit**
  ```bash
  git add external/bearssl/src/ssl/ssl_hs_server.t0 external/bearssl/src/ssl/ssl_hs_server.c tools/bearssl-regen-t0.sh
  git commit -m "feat(bearssl-γ): emit ec_point_formats/session_ticket/EMS + derive EMS; regen ssl_hs_server.c"
  ```

---

### Task 3: Build + boot regression gate (CONTROLLER-run, no commit)

**Files:** none (verify-only).

- [ ] **Step 1: Clean build** — `rm -f build/images/sotfs.img && just build` (defeats the
  binstore persist-coupling). Expect success; a BearSSL compile error here means a C/Forth edit is wrong.

- [ ] **Step 2: Boot regression** — the controller boots (e.g. `just run` to a known log path, or the
  existing TLS-exercising demo) and asserts, with `LC_ALL=C grep -a` (match the **real** wire strings —
  the log uses a middle-dot separator, so do NOT grep a concatenated `handshake OK 0xc02f`):
  - `[tls-probe] handshake OK` AND `suite=0xc02f` AND `[tls-probe] app-data OK`
    (`src/test/sotOs-tls-probe/tls_probe.c:81,131` — real wire `handshake OK · suite=0xc02f`).
  - `[bearssl] self-handshake OK` (the in-process self-test, `src/net-phantom/tls_selftest.c:70`).
  - The guard is **"these TLS handshakes still COMPLETE + exchange app-data"**, NOT a byte-zero-delta:
    the now-unconditional `ec_point_formats` adds 6 bytes to these ServerHellos, but the BearSSL client
    tolerates the `0x000b` it itself offered, so the handshakes still complete. The conditional
    `0x0023`/`0x0017` never fire (the in-tree client offers neither).
  - No new root faults; regression-delta vs v0.77.0 == 0.
  - NEVER pkill operator QEMU (`ps -C qemu-system-x86_64 --no-headers` first → BLOCKED if present).

---

### Task 4: The EMS + JA3S gate — `tools/ja3s-ems-gate.sh`

**Files:**
- Create: `tools/ja3s-ems-gate.sh`

- [ ] **Step 1: Write the gate script.** It assumes a booted sotOs with the `:443` responder live and
  the guest `:443` reachable from the host (the `run-honeypot-pcap` precedent), and a captured pcap:
  ```bash
  #!/usr/bin/env bash
  # arc-γ gate: prove the :443 ServerHello byte-matches nginx (JA3S) AND that
  # RFC 7627 EMS key derivation is correct.
  #   - JA3S match  = the fingerprint goal (parsed from a FRESH :443 pcap).
  #   - app-data    = the LOAD-BEARING EMS-correctness proof: an HTTP body only
  #                   returns after the Finished MAC verifies, which requires both
  #                   sides to derive the SAME EMS master secret. The openssl
  #                   "Extended master secret: yes" banner only proves the server
  #                   ECHOED 0x0017 — it is a secondary signal, NOT crypto proof.
  # Usage: tools/ja3s-ems-gate.sh [443-host-port] [pcap-path]
  #   Default port 18443 = the run-honeypot-pcap hostfwd (justfile: tcp::18443-:443).
  set -uo pipefail
  PORT="${1:-18443}"; PCAP="${2:-/tmp/honeypot.pcap}"
  cd "$(dirname "$0")/.." || exit 2
  TARGET_MD5="1af33e1657631357c73119488045302c"
  TARGET_STR="771,49199,65281-11-35-23"

  START=$(date +%s)
  echo "[γ-gate] openssl s_client (offers ec_point_formats + session_ticket + EMS; NO -alpn) → :$PORT"
  OUT="$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:"$PORT" -tls1_2 -ign_eof 2>&1)"
  ems="$(printf '%s' "$OUT"     | LC_ALL=C grep -aiE 'Extended master secret: *yes' || true)"
  appdata="$(printf '%s' "$OUT" | LC_ALL=C grep -aiE 'HTTP/1|Server:|nginx|<html' || true)"
  [ -n "$ems" ]     && echo "  ok    banner: EMS extension echoed (secondary signal)" || echo "  WARN  no EMS banner"
  if [ -n "$appdata" ]; then echo "  PASS  app-data returned ⇒ Finished verified ⇒ EMS master secret CORRECT";
  else echo "  FAIL  no app-data — handshake aborted (EMS derivation wrong, or :443 unreachable)"; fi

  echo "[γ-gate] JA3S freshness + match"
  if [ ! -f "$PCAP" ]; then echo "  FAIL  pcap missing: $PCAP"; fresh=""; else
    MT=$(stat -c %Y "$PCAP" 2>/dev/null || echo 0)
    if [ "$MT" -ge "$START" ]; then fresh=1; echo "  ok    pcap is fresh (mtime ≥ connect start)";
    else fresh=""; echo "  FAIL  STALE pcap (mtime < connect start) — capture a new one via run-honeypot-pcap"; fi
  fi
  JS="$(JA3S_SERVER_PORT=443 python3 tools/ja3s.py "$PCAP" 2>/dev/null || true)"
  echo "$JS"
  md5ok=$(printf '%s' "$JS" | LC_ALL=C grep -aoF "$TARGET_MD5" | head -1)
  strok=$(printf '%s' "$JS" | LC_ALL=C grep -aoF "$TARGET_STR" | head -1)
  [ -n "$md5ok" ] && echo "  PASS  JA3S md5 == nginx ($TARGET_MD5)" || echo "  FAIL  JA3S md5 != nginx target"

  # app-data (EMS proof) + fresh JA3S match are BOTH required.
  if [ -n "$appdata" ] && [ -n "$fresh" ] && [ -n "$md5ok" ] && [ -n "$strok" ]; then
      echo "=== ARC-γ GATE: PASS (byte-exact JA3S + correct EMS, fresh capture) ==="; exit 0
  else
      echo "=== ARC-γ GATE: FAIL ==="; exit 1
  fi
  ```
  `chmod +x tools/ja3s-ems-gate.sh`. (The app-data check is load-bearing — never drop it in a future
  edit; a JA3S-string match alone would pass with a silently-broken EMS secret.)

- [ ] **Step 2: Commit**
  ```bash
  git add tools/ja3s-ems-gate.sh
  git commit -m "test(γ): JA3S+EMS gate — live openssl handshake completion + byte-exact JA3S match"
  ```

- [ ] **Step 3 (CONTROLLER): run the live gate.** The controller boots `just run-honeypot-pcap`
  (filter-dumps guest `:443` to `/tmp/honeypot.pcap`; never pkill operator QEMU), then runs
  `tools/ja3s-ems-gate.sh 18443 /tmp/honeypot.pcap` and records the result.
  - **Sandbox reality (state plainly in the close-out):** byte-exact JA3S is **host-reproducible-only /
    UNVERIFIED-IN-SANDBOX** — every existing capture (`/tmp/honeypot.pcap`, `validate.pcap`, `soak.pcap`)
    contains only a handful of non-TLS frames, confirming a completed host→guest `:443` openssl
    handshake is not reliably capturable here. So the in-sandbox evidence is: clean `just build` +
    boot **regression-delta == 0** (Task 3) + the **offline nginx-ref md5 cross-check**
    (`ja3s-compare.sh`'s ephemeral-nginx leg re-confirms the target `1af33e16…`). The live
    EMS+JA3S gate (this step) is the **host reproduction** step, not a CI gate — do not imply CI
    coverage in the cert.

---

### Task 5: Super-PR + tag + memory

- [ ] **Step 1:** Push the branch; open the super-PR (stacked-PR super-PR workflow) titled
  `feat(ja3s-γ): byte-exact JA3S — native ServerHello extensions + RFC 7627 EMS · v0.78.0-ja3s-byte-exact`.
- [ ] **Step 2:** After merge to main, tag `v0.78.0-ja3s-byte-exact` (divergence guard).
- [ ] **Step 3:** Update memory: `project_ja3s_fase1` (Fase-3 byte-exact JA3S SHIPPED — the EMS
  key-derivation detail, the podman-T0Comp byte-identical regen, the conditional-on-offer regression-nil
  property) and `project_v1_0_manifesto` (Pillar 1 fidelity ↑; pozo-γ closed; ε/ζ remain).

## Self-Review (spec coverage)
- C1 (struct flags + helper + proto + branch) → Task 1 + Task 2 Step 7. ✓
- C2 (accessors/init/parse/locals/dual-sum/emit) → Task 2 Steps 1-6. ✓
- C3 (regen) → Task 2 Steps 8-10. ✓
- C4 (gate: EMS completion + JA3S match + regression) → Task 4 + Task 3. ✓
- All risks (dual-sum, regen-or-inert, EMS correctness/harness, order, reset, resume, TLS-version,
  live-reach) are addressed in the spec §Risks and gated by Task 3/4. ✓
