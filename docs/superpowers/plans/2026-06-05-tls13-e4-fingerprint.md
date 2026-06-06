# TLS 1.3 ε4 (JA3S/JA4S byte-exact fingerprint) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.
> Per-task gate: `just test-tls13-unit` (host) + `tools/test_ja3s.py` (host, pinned-constant goldens). End gates: `just tls13-gate` (openssl live) + the new fingerprint/nginx-compare legs + `just v1-rc1` (regression).

**Goal:** make the sotOs honeypot's hand-rolled TLS 1.3 ServerHello (and HelloRetryRequest) produce a **JA3S and JA4S fingerprint byte-identical to real nginx** across all client cipher orderings, and extend the harness (`tools/ja3s.py` + JA4S + a live gate + an nginx-ref comparison) to prove it. This closes pozo ε (Pillar 1's last).

**Architecture:** The ServerHello *extension layout* is **already byte-exact** with nginx (`[0x002b supported_versions, 0x0033 key_share]`, same order/encoding, legacy version 0x0303) — confirmed by an empirical openssl/nginx capture. The **only** fingerprint-affecting divergence is the **cipher-suite selection policy**: ε3 shipped *server-preference* (0x1302 > 0x1303 > 0x1301), but real default nginx (`ssl_prefer_server_ciphers off`, empirically confirmed on OpenSSL 3.5.5) **honors the client's offered order**. So ε4 = (1) flip `select_suite` to client-order, (2) build the JA3S/JA4S-for-1.3 tooling + gate, (3) reconcile the ε3 gate assertions that encoded the old (wrong) policy.

**Tech Stack:** C (`src/net-phantom/tls13.c` — `select_suite` + the parser's client-order capture; the SH/HRR serializers need **no structural change**), Python harness (`tools/ja3s.py` + JA4S, `tools/test_ja3s.py` goldens), live gate (`tools/tls13-gate.sh` + a new `tools/tls13-ja3s-compare.sh` nginx-ref leg), QEMU filter-dump pcap capture (the honest wire source — no orch synth).

**Decision (operator-confirmed):** client-order cipher selection (match default nginx + the shipped 1.2 JA3S reference). JA3S **and** JA4S. HRR in-scope. nginx reference = `nginx:alpine` (same as the 1.2 arc).

---

## Pinned oracle constants (independently verified this session)

For the 1.3 ServerHello extension list `[0x002b, 0x0033]` (which sotOs already emits), JA4S ext-hash is **always** `a56c5b993250`, JA4S version is **always** `13`, ALPN `00`, ext-count `02`. The fingerprint varies **only** by the echoed cipher:

| suite | wire dec | JA3S string | JA3S md5 | JA4S |
|---|---|---|---|---|
| 0x1301 | 4865 | `771,4865,43-51` | `f4febc55ea12b31ae17cfb7e614afda8` | `t130200_1301_a56c5b993250` |
| 0x1302 | 4866 | `771,4866,43-51` | `15af977ce25de452b96affa2addb1036` | `t130200_1302_a56c5b993250` |
| 0x1303 | 4867 | `771,4867,43-51` | `475c9302dc42b2751db9edcac3b74891` | `t130200_1303_a56c5b993250` |

> **Corrected during T1** (the original synthesis transcribed 0x1302/0x1303 as decimal 4870/4871, which are actually 0x1306/0x1307). The JA3S cipher field is the **decimal of the wire suite** (0x1302 = 4866, 0x1303 = 4867); 0x1301 = 4865 was correct and is the **primary discriminating fingerprint** (LANDMINE #1). JA4S uses lowercase hex `1302`/`1303` and was unaffected.

Re-derive: `printf '771,4865,43-51' | md5sum` → `f4febc...`; `python3 -c "import hashlib;print(hashlib.sha256(b'002b,0033').hexdigest()[:12])"` → `a56c5b993250`. (JA4S server: extensions in **wire order, NOT sorted**, no GREASE strip; JA3S version = legacy **771**; JA4S version = negotiated **13** from supported_versions.)

---

## File Structure

| File | Responsibility | ε4 change |
|---|---|---|
| `src/net-phantom/tls13.c` | state machine | `select_suite` → client-order (THE fix); parser records the client's first-offered served suite |
| `tools/ja3s.py` | fingerprint compute | add `ja4s()` (+ surface supported_versions value for the `13` version); `--ja4s`/`--json` emit both. JA3S parser already handles 1.3 SH |
| `tools/test_ja3s.py` | host goldens | pinned JA3S/JA4S for synthetic 1.3 SH bytes (1301/1302/1303) + HRR |
| `src/test/tls13_host/` | C host unit | feed a fixed ClientHello to `tls13_make_serverhello`/`make_hrr`, assert exact ext bytes; client-order `select_suite` cases |
| `tools/tls13-gate.sh` | live gate | rewrite probe-1/probe-8 to client-order; add a 0x1301-first fingerprint probe + an HRR probe (pcap-capture sotOs SH → assert JA3S/JA4S == pinned) |
| `tools/tls13-ja3s-compare.sh` (new) | nginx-ref leg | nginx:alpine TLS1.3, in-netns client, capture both, assert sotOs == nginx field-for-field (SH + HRR) |
| CHANGELOG / known-limitations / compat-matrix / ε-spec | docs | ε4 shipped → pozo ε COMPLETE |

---

## LANDMINES (read before every task)

1. **The discriminating client.** A gate that only tests the openssl-default client (0x1302-first) would **false-green** — sotOs's old server-pref *coincidentally* matches there. The **0x1301-first** probe is the one that exposes the gap; it must be the primary fingerprint assertion.
2. **Never self-assert sotOs's bytes.** Always parse the QEMU filter-dump pcap of what actually went out the inbound bridge (the 1.2 ja3s gate's method; no orch pcap-synth, which would forge the wire). "plant==read is not truth."
3. **Drive the same client to sotOs and nginx** so any difference is purely server-side.
4. **JA3S vs JA4S version encoding differ:** JA3S uses legacy `771`; JA4S uses negotiated `13` (from supported_versions). Encode both.
5. **Server-path JA4S = wire order, no sort, no GREASE strip** (unlike the JA4 *client* fingerprint which sorts). The key_share *body* (group/key) must NOT leak into the fingerprint — only the ext *type* `0x0033` is hashed (it doesn't today; keep it that way).
6. **The flip touches shipped ε3 tests.** `test_driver`'s "selected 0x1302" case (real openssl CH offers 1302 first) stays correct under client-order, but its *label* ("preference") and any 1301-first ε3 assertion must be updated. Audit all ε3 suite-selection tests.
7. **rootless-podman pasta drops published ports** → run the compare client **in the nginx netns** (the 1.2 arc lesson).

---

## Tasks (TDD; each commits)

### Task T1: JA4S algorithm + 1.3 JA3S goldens (host, no QEMU)

**Files:** Modify `tools/ja3s.py`; Modify/Create `tools/test_ja3s.py`.

- [ ] **Step 1 — failing goldens.** In `tools/test_ja3s.py` add cases: synthetic 1.3 ServerHello bytes for suites 1301/1302/1303 (legacy_version 0x0303, exts `[0x002b val 0x0304, 0x0033]`) → assert `ja3s_string` == `771,<dec>,43-51` + md5 == pinned, AND `ja4s` == `t130200_<suite>_a56c5b993250`. Add an HRR-shaped case (same exts). Use the pinned constants above as the frozen oracle.
- [ ] **Step 2 — run, expect FAIL** (`ja4s` undefined): `python3 tools/test_ja3s.py`.
- [ ] **Step 3 — implement `ja4s()`** in `tools/ja3s.py`: surface the supported_versions value (0x0304) from the SH; `version`=`13` (negotiated, non-GREASE max) else legacy map; `ext_count`=`f"{min(len(exts),99):02d}"` over wire-order exts (no sort, no GREASE strip); `alpn`=`"00"`; `cipher`=`f"{suite:04x}"`; `ext_hash`=`sha256(",".join(f"{e:04x}" for e in exts)).hexdigest()[:12]` (`"000000000000"` if none); assemble `f"t{version}{ext_count}{alpn}_{cipher}_{ext_hash}"`. Add `--ja4s`/extend `--json`.
- [ ] **Step 4 — run, expect PASS.** All goldens match.
- [ ] **Step 5 — commit** `feat(tls13-e4): JA4S server fingerprint + 1.3 JA3S goldens (pinned constants)`.

### Task T2: C host unit — exact ServerHello/HRR extension bytes

**Files:** Create `src/test/tls13_host/test_fingerprint.c`; Modify `Makefile`.

- [ ] **Step 1 — failing test.** A C unit calling `tls13_make_serverhello(0x1301, X25519, srv_pub, 32, sid, sid_len, rng)` asserts the emitted extension region bytes are exactly `00 2b 00 02 03 04` then `00 33 <len> 00 1d 00 20 <32-byte key>` (and nothing else). Same for `tls13_make_hrr(0x1301, X25519, sid, sid_len)` → `00 2b 00 02 03 04 00 33 00 02 00 1d`. Assert per suite (cipher byte 0x1301/0x1302/0x1303 at its offset).
- [ ] **Step 2 — run, expect FAIL** (test not built): `just test-tls13-unit`.
- [ ] **Step 3 — implement** the test (the serializers already emit this; the test PROVES the layout is/stays byte-exact). Wire into the Makefile `TESTS`.
- [ ] **Step 4 — run, expect PASS.**
- [ ] **Step 5 — commit** `test(tls13-e4): host unit pins ServerHello/HRR extension byte layout`.

### Task T3: select_suite → client-order (THE fix)

**Files:** Modify `src/net-phantom/tls13.c` (`tls13_parse_clienthello` + `select_suite`), `include/net-phantom/tls13.h` (if the parsed struct needs a field); Modify `src/test/tls13_host/test_driver.c` / `test_parse.c`.

- [ ] **Step 1 — failing tests.** Host cases: client offering `[1301,1302,1303]` → `select_suite` returns 0x1301; `[1303,1301]` → 0x1303; `[1302]` → 0x1302; `[1302,1301]` → 0x1302. Update the ε3 `test_driver` case whose real-openssl CH offers 1302-first (still selects 0x1302, but assert via client-order semantics + fix the "preference" label). Audit `test_parse`/`test_hrr` for any server-pref assumption.
- [ ] **Step 2 — run, expect FAIL** (current server-pref picks 0x1302 for `[1301,...]`).
- [ ] **Step 3 — implement.** In `tls13_parse_clienthello`, while scanning `cipher_suites` in wire order, record the **first** suite that is one of {0x1301,0x1302,0x1303} into a new field (e.g. `first_served_suite`), in addition to the existing `suite_1301/1302/1303` booleans. `select_suite` returns `tls13_suite_by_id(ch->first_served_suite)` (NULL if none). This honors client order; keeps the §4.1.4 CH2-must-not-change-suite check intact.
- [ ] **Step 4 — run, expect PASS** + all other ε1/ε2/ε3 host tests green.
- [ ] **Step 5 — commit** `feat(tls13-e4): select_suite honors client cipher order (match default nginx)`.

### Task T4: reconcile the ε3 live-gate assertions

**Files:** Modify `tools/tls13-gate.sh`.

- [ ] **Step 1.** Rewrite probe-1 (default `-tls1_3`, openssl offers 1302-first → still 0x1302, now justified as client-order not server-pref) and **probe-8** (the cross-order probe: client lists 0x1302 LAST → under client-order the server now picks the client's **first**, i.e. NOT 0x1302). Update probe-8 to assert client-order: offer `TLS_AES_128_GCM_SHA256:...:TLS_AES_256_GCM_SHA384` → assert server picks **0x1301** (the client's first). Keep the suite-pinned probes (3/4/6/7) as-is. Update the gate header comment (server-pref → client-order).
- [ ] **Step 2 — build + run** (`rm build/images/sotfs.img && just build` then `just tls13-gate`) — expect PASS with the corrected client-order assertions. (T3's C change must be built for this.)
- [ ] **Step 3 — commit** `test(tls13-e4): tls13-gate asserts client-order suite selection (was server-pref)`.

### Task T5: live fingerprint gate (sotOs SH/HRR → JA3S/JA4S == pinned)

**Files:** Modify `tools/tls13-gate.sh` (or a new `tools/tls13-fp-gate.sh`).

- [ ] **Step 1.** Add a fingerprint leg: boot sotOs with a QEMU filter-dump pcap on the inbound bridge (the `run-honeypot-pcap` recipe pattern); drive the **discriminating client** `openssl s_client -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256` (0x1301-only/first); parse the captured sotOs ServerHello with `tools/ja3s.py --ja4s`; assert `ja3s == f4febc55ea12b31ae17cfb7e614afda8` AND `ja4s == t130200_1301_a56c5b993250`. Add an HRR probe (a client whose key_share group the server must retry) → capture the HRR, assert its JA3S/JA4S == the same target.
- [ ] **Step 2 — build + run**; eyeball the captured pcap parse (the "eyeball observability before tagging" lesson).
- [ ] **Step 3 — commit** `test(tls13-e4): live fingerprint gate — sotOs 1.3 SH/HRR JA3S+JA4S == pinned nginx target`.

### Task T6: live nginx-ref comparison

**Files:** Create `tools/tls13-ja3s-compare.sh` (analogue of `tools/ja3s-compare.sh`); wire into the gate.

- [ ] **Step 1.** Spin `nginx:alpine` TLS1.3-only in its own netns; drive the *identical* 0x1301-first client **inside the netns**; capture nginx's ServerHello; parse with `tools/ja3s.py --ja4s`. Capture sotOs's SH the same way (from T5's pcap). Assert **sotOs JA3S/JA4S == nginx JA3S/JA4S** field-for-field (SH and HRR). Cross-check nginx's md5 against the pinned constant — if they disagree, fail loud (don't trust one source).
- [ ] **Step 2 — run** (operator-runnable if podman setup is heavy; document the command). Report the captured nginx fingerprint vs sotOs.
- [ ] **Step 3 — commit** `test(tls13-e4): nginx:alpine reference comparison — sotOs 1.3 fingerprint == nginx`.

### Task T7: regression + docs + ship

- [ ] **Step 1 — regression** `just v1-rc1` PASS, regression-delta 0 (the only C change is `select_suite` order + a parser field — confirm fork/arena lifetime + zero-leak + composition unchanged).
- [ ] **Step 2 — docs** CHANGELOG v1.3.0 entry; known-limitations §1 (pozo ε COMPLETE, ε4 shipped); compat-matrix (JA3S/JA4S 1.3 → Supported); ε-spec decomposition ε4 ✅ → **pozo ε complete**.
- [ ] **Step 3 — commit** `docs(tls13-e4): pozo ε COMPLETE — 1.3 JA3S/JA4S byte-exact`; then super-PR → squash-merge → tag `v1.3.0-tls13-e4-fingerprint`.

## Validation

`python3 tools/test_ja3s.py` (pinned JA3S+JA4S goldens) · `just test-tls13-unit` (ext-byte layout + client-order selection, ε1/ε2/ε3 green) · `just tls13-gate` (client-order assertions + live fingerprint leg: sotOs 1.3 SH/HRR JA3S+JA4S == pinned nginx target for the 0x1301-first discriminating client) · `tools/tls13-ja3s-compare.sh` (sotOs == nginx:alpine field-for-field) · `just v1-rc1` (regression-delta 0).
