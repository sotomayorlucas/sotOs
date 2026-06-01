# N2-R · Inbound Persona Responder (HTTP + SSH + HTTPS) — Design Spec

**Date:** 2026-05-31
**Status:** Approved (brainstorming) → ready for implementation plan
**Branch:** `n2-responder` (off `main` = v0.62.0-n2t-inbound-transport)
**Part of:** N2 (the inbound honeypot · v1.0 Pillar-1-network). N2 = **N2-T (transport · shipped v0.62.0)** → **N2-R (persona responder · this)**.

## Goal

Make sotOs answer an inbound adversary connection with a **protocol-credible fake service** on three ports:
- **:80 → HTTP/Nginx** (path/method-routed, multi-turn, client-speaks-first).
- **:22 → SSH** (server-speaks-first: banner → KEXINIT → disconnect).
- **:443 → real HTTPS** (a genuine TLS handshake against the honeypot's cert, then the SAME HTTP router served INSIDE the decrypted tunnel — so an adversary can "authenticate over HTTPS": its POSTed credentials arrive over a real TLS session and are captured + answered by the persona).

The adversary talks to something that looks real; the defender sees the request (v1 forensic capture) AND what persona answered (a new `PERSONA_SERVED` sottrace event).

## Scope: one spec, THREE independently-verifiable phases

This arc is large (three protocol shapes + per-conn TLS termination). To avoid over-scope, it is structured as **Phase A (HTTP) → Phase B (SSH) → Phase C (HTTPS)**, each landing working, boot-verifiable software on its own. Phase C reuses Phase A's HTTP router verbatim (inside the TLS tunnel), so A is the foundation, not throwaway. The implementation plan sequences A → B → C; each phase has its own gate.

## Builds on (do NOT rebuild)
- **N2-T transport** (v0.62.0): inbound SYN → accept (assigns `conn_id`) → `tcp_data_on_segment` pushes frame `{conn_id, local_port, request}` to `in_c2p` + the `ORCH_OP_PHANTOM_INBOUND` doorbell → net-phantom drains `in_c2p` → pushes a reply frame to `in_p2c` → `orch_bytepipe_drain_in_p2c` deframes + `tcp_send_data(conn, reply)` by `conn_id` (CLOSE_WAIT-aware). The throwaway echo branch is at `src/net-phantom/main.c:339-354`. orch owns the in_c2p producer + the doorbell; the helper `orch_inbound_push(conn_id, local_port, data, len)` pushes a frame + rings the doorbell.
- **The persona engine** (`src/net-phantom/personae.c`): `persona_template(kind, &banner, &body)` (pure, in-process). Runs IN net-phantom — selection there is in-vspace (no IPC).
- **The TLS SERVER engine** (shipped v0.53–0.55, `src/net-phantom/main.c:50-94`): `tls_sess_t { br_ssl_server_context sc; unsigned char iobuf[BR_SSL_BUFSIZE_BIDI]; ... }`, `g_tls_sess[TLS_SESS_MAX]`, and `tls_sess_get(pid, ip_be, port_be)` — an LRU that lazy-inits a fresh `br_ssl_server_init_minr2g(&sc, CHAIN, CHAIN_LEN, &SERVER_KEY)` with entropy seeded before reset. The shipped outbound path already does feed-record (`br_ssl_engine_recvrec_buf`/`_ack`) → decrypt app-data (`recvapp`) → encrypt reply (`sendapp` + flush) → drain records (`sendrec`) to the byte-pipe. `tls_cert.h` provides `CHAIN`/`SERVER_KEY` (a self-signed honeypot cert).
- **sottrace** (v0.59+): ring-only kinds emitted by `trace_emit_*` from ORCH's vspace. `SOTGUARD_EMIT_MAX_KIND = SG_EV_HONEY_READ`; sottrace-only kinds are above it (v1 added 16/17/18). net-phantom does NOT link sottrace — events must be emitted orch-side.

---

## Phase A — HTTP persona (:80, client-speaks-first, path/method-routed, multi-turn)

HTTP fits the N2-T transport directly. Replace the echo branch; for each inbound frame on a :80 conn:
1. **Minimal request parse:** read the request line — method (`GET`/`POST`/`HEAD`/other) + path — from the frame bytes (first line up to `\r\n`; bounded scan, no allocation).
2. **Route** (`http_route(method, path)` → response builder):
   - `path == "/"` → credible Nginx index (200, small HTML).
   - `path` starts with `/admin` or `/login` → fake login page (200, `<form method=post>`).
   - `POST` to `/admin`/`/login` → a "302 Found"/"200 logged in" stub (so a credential-submit gets a plausible answer — the loop the adversary expects).
   - anything else / unknown method → generic 200 (lenient; keep the adversary engaged).
   Each response = a complete HTTP/1.1 message: status line + `Server: nginx/1.18` + a fixed plausible `Date:` (no RTC) + `Content-Type:` + computed `Content-Length:` + `\r\n\r\n` + body, built into a per-call stack buffer, pushed as one frame `{conn_id, 80, response}` to `in_p2c`.
3. **Multi-turn:** stateless per request — every inbound frame on the same `conn_id` is parsed + answered independently. Keep-alive "just works" (transport routes by `conn_id`; `tcp_send_data` is CLOSE_WAIT-aware). No per-conn HTTP state.

The router (`http_route` + the response/body builders) lives in a new `src/net-phantom/inbound_http.c` — it is the unit Phase C reuses verbatim (it takes a request buffer + a response buffer, protocol-agnostic about transport/TLS).

**Phase A gate:** `printf 'GET / HTTP/1.0\r\n\r\n' | ncat -w8 127.0.0.1 18080` → client receives `HTTP/1.1 200` + `Server: nginx/1.18`; `GET /admin` → the fake-login body; two requests on one connection each answered; `PERSONA_SERVED conn=N port=80` in sottrace.

---

## Phase B — SSH persona (:22, server-speaks-first, per-conn state machine)

SSH greets BEFORE the client sends data, so it needs a trigger N2-T lacks + per-conn state.
- **The greet trigger (reuses the transport · len=0 frame):** in `src/sotnet/tcp_server.c` `tcp_server_on_ack`, where a conn reaches `TCP_STATE_ESTABLISHED` (next to `lucas_accept_wake_waiter()`), if the conn's `local_port_be` is port 22, orch calls `orch_inbound_push(conn->conn_id, 22, NULL, 0)` — a **zero-length greet frame** + the doorbell. No new opcode: **port 22 + len 0 IS the greet signal**. Fires the instant the 3WHS completes → banner before any client data.
- **Per-conn SSH state in net-phantom:** a fixed table `g_ssh_sess[SSH_SESS_MAX]` keyed by `conn_id`, each `{conn_id, used, phase}`. Phases:
  - greet frame (port 22, len 0) on a fresh conn → push **banner** `SSH-2.0-OpenSSH_9.6\r\n` to `in_p2c`; phase = SENT_BANNER.
  - next inbound frame on that conn (the client's version string) → push a **canned KEXINIT** (a plausible SSH binary-packet KEXINIT — fixed bytes, no real kex) then a clean **SSH_MSG_DISCONNECT** (reason 11, short message); phase = DONE.
  - further frames / DONE → drop.
  Banner `SSH-2.0-OpenSSH_9.6` is credible for a scanner's version fingerprint. No real crypto/auth.

Lives in `src/net-phantom/inbound_ssh.c`.

**Phase B gate:** `ncat -w8 127.0.0.1 18022 < /dev/null` → client receives `SSH-2.0-OpenSSH_9.6` as the FIRST bytes (greet fired on ESTABLISHED, before any client data); with a version string sent, KEXINIT + clean disconnect follow; `PERSONA_SERVED conn=N port=22`.

---

## Phase C — real HTTPS (:443, TLS termination per conn, serves the Phase-A router in the tunnel)

The adversary completes a genuine TLS 1.2 handshake against the honeypot's self-signed cert, then sends HTTP requests INSIDE the encrypted tunnel; phantom decrypts, runs the **Phase-A HTTP router**, and encrypts the response back. This is "authenticate over HTTPS": a POSTed login arrives over real TLS.

- **orch boot LISTEN adds :443** (`src/orch/bootstrap.c`, alongside :80/:22). The bridge predicate (`tcp_data_on_segment`, the `lport == 80 || lport == 22` check from N2-T) extends to include 443.
- **Per-conn TLS server in net-phantom, re-keyed by `conn_id`:** adapt the shipped `tls_sess_get` into an inbound variant `tls_sess_get_inbound(uint16_t conn_id)` — same LRU + `br_ssl_server_init_minr2g(CHAIN, CHAIN_LEN, &SERVER_KEY)` + entropy-before-reset + `br_ssl_engine_set_buffer`, but keyed by `conn_id` (the inbound identity) instead of `(pid, ip, port)`. (Refactor: extract the engine-init into a shared helper so the outbound `(pid,ip,port)` path and the inbound `conn_id` path share it — don't duplicate the cert/seed logic.)
- **The :443 responder loop (reuses the shipped TLS record pump):** for each inbound frame on a :443 conn `{conn_id, 443, ciphertext}`:
  1. feed the bytes into the engine: `br_ssl_engine_recvrec_buf`/`memcpy`/`_ack` (the shipped loop).
  2. if `recvapp` yields decrypted plaintext (a complete-enough HTTP request), call the **Phase-A `http_route`** on it, then `sendapp` the HTTP response + `br_ssl_engine_flush`.
  3. drain `sendrec` → push the resulting TLS records as a frame `{conn_id, 443, records}` to `in_p2c` (the shipped sendrec→bytepipe drain).
  TLS handshake records (no app-data yet) are pumped the same way — the engine emits its ServerHello/cert/etc. via `sendrec`, drained to `in_p2c`, with no `http_route` call until `recvapp` produces a request. The handshake spans several inbound frames (ClientHello → … → Finished); the per-conn `tls_sess_t` persists across them (the shipped multi-doorbell design).
- **Decrypted-request forensics:** the v1 forensic capture records the *ciphertext* at the TCP ingest. To capture the *plaintext* request, phantom can't reach the rings — but it CAN push a parallel "decrypted preview" the same way it pushes the reply... OUT OF SCOPE for Phase C v0: the PERSONA_SERVED event (port 443) + the existing ciphertext capture suffice to prove the HTTPS loop. Plaintext-request capture over TLS is a v-next item.

**Phase C gate:** from the host, a real TLS client against the forwarded :443 — `printf 'GET / HTTP/1.0\r\n\r\n' | ncat --ssl -w10 127.0.0.1 18443` (ncat's `--ssl` does a real handshake) → the client completes the TLS handshake against the honeypot cert AND receives the decrypted-then-re-encrypted `HTTP/1.1 200 ... Server: nginx` response; `[phantom-srv] TLS handshake complete` (the shipped log) + `PERSONA_SERVED conn=N port=443` appear. (If host `ncat --ssl` is environmentally flaky, fall back to the operator-driven manual test; the handshake-complete log + PERSONA_SERVED still gate.)

---

## Cross-phase: persona selection + PERSONA_SERVED

- **Selection by local port (net-phantom):** the inbound dispatcher replaces the echo branch — `persona_for_port(local_port)`: 80→HTTP, 22→SSH, 443→HTTPS. A thin switch in `main.c`'s inbound branch calling into `inbound_http.c` / `inbound_ssh.c` / the TLS responder. Separate from the outbound `g_persona_table` (dst-keyed).
- **PERSONA_SERVED (orch-side · all phases):** net-phantom can't emit sottrace. In `orch_bytepipe_drain_in_p2c` (has `conn_id` + the reply frame's `local_port` + the byte count, around `tcp_send_data`), emit `SG_EV_PERSONA_SERVED` (new kind **19**, ring-only, above the emit ceiling): `net.port_be = local_port` (→ persona kind), `net.len = reply_len`, `conn_id`. A `trace_emit_persona(slot=-1, conn_id, local_port, reply_len)` in `src/sottrace/trace.c` + a `sottrace_format_line` case (`PERSONA conn=N port=80/22/443 len=…`). Closes the loop: v1 capture = the REQUEST; PERSONA_SERVED = the fake service that ANSWERED. (Multi-frame protocols — SSH banner+KEXINIT, the TLS handshake records — emit one PERSONA_SERVED per phantom→client frame; that's fine, each is a served reply.)

## Error / edge handling
- Unknown `local_port` → minimal close (only :80/:22/:443 listen).
- Malformed/partial HTTP request line → generic 200 (lenient). Bounded request-line scan.
- `g_ssh_sess` / inbound `tls_sess` full → LRU-evict / drop (a handful of concurrent conns suffices; document the cap, matching the shipped TLS_SESS_MAX=4 / a small SSH_SESS_MAX).
- A `conn_id` closed before its reply drains → `tcp_conn_by_id` NULL → orch drops (existing N2-T behavior).
- TLS engine error (`br_ssl_engine_last_error != 0`) → log + drop the session slot (the shipped behavior).
- Response/records > ring data area → capped by `bytepipe_push_frame`. TLS records can be larger than HTTP — if a single record run exceeds the ring, the shipped sendrec drain already handles partial push with backpressure (push what fits, the rest next iteration). Confirm the inbound drain loops sendrec until empty across doorbells.
- All phantom work is in-vspace (memcpy/string-build/BearSSL on mapped buffers) — no blocking, no IPC; the inbound doorbell Reply is already guarded off (N2-T).

## Testing / success criteria
Each phase's gate (above) must pass on a boot, judged by eyeballing the serial (`LC_ALL=C grep -a`), regression-delta vs parent. Plus, end-to-end:
1. **All three concurrently:** `run-honeypot` (hostfwd :80/:22/:443) + three clients (HTTP, SSH, HTTPS) → each gets its protocol-correct response, demuxed by `conn_id`; three `PERSONA_SERVED` events (port 80/22/443).
2. **No regression:** outbound fake-C2/TLS persona path byte-unchanged + still works (the shipped `tls_sess_get` outbound + REDIRECT branch); dynamic-linker gates fire; clean POWEROFF / 0 panics.
3. Host unit test for `http_route` (method/path → expected status/body) — pure function, host-compilable.

## File map
**Create:**
- `src/net-phantom/inbound_http.c` (+ a small header) — `http_route(method, path, req, reqlen, out, outmax)` → response length, + the response/body builders. **Transport- and TLS-agnostic** (Phase C reuses it inside the tunnel). Host-unit-testable.
- `src/net-phantom/inbound_ssh.c` — `g_ssh_sess` + the SSH state machine (greet/banner/KEXINIT/disconnect).
- `src/test/inbound_http_unit/inbound_http_unit.c` — host unit test for `http_route`.

**Modify:**
- `src/net-phantom/main.c` — replace the echo branch with the `persona_for_port` dispatcher (→ http / ssh / tls responder); add the inbound TLS responder loop (Phase C, reusing the shipped record-pump pattern); refactor `tls_sess_get` to share an engine-init helper with the new `tls_sess_get_inbound(conn_id)`.
- `src/net-phantom/CMakeLists.txt` — add `inbound_http.c` + `inbound_ssh.c`.
- `src/sotnet/tcp_server.c` — the :22 (and any server-speaks-first) greet push on ESTABLISHED.
- `src/orch/bootstrap.c` — add :443 to the boot LISTEN set.
- `src/sotnet/tcp_data.c` — extend the bridge predicate to include local port 443.
- `include/sotguard/event.h` — `SG_EV_PERSONA_SERVED = 19`.
- `include/sottrace/trace.h` + `src/sottrace/trace.c` — `trace_emit_persona` + format case.
- `src/orch/main.c` — `trace_emit_persona` in `orch_bytepipe_drain_in_p2c` (the frame carries `local_port` via `fh.local_port`).
- `justfile` — `run-honeypot` += `hostfwd=tcp::18443-:443`.

## v-next backlog (explicitly out of scope)
- Plaintext-request capture over TLS into the forensic store (Phase C captures ciphertext only; the PERSONA_SERVED + handshake-complete prove the loop).
- Real SSH crypto/auth (kex, channels, password prompt) — Phase B is banner/fingerprint fidelity.
- **JA3/JA4 stack fingerprint spoofing** (the deeper manifesto Pillar-1 item — clone a commercial distro's TCP/IP + TLS fingerprint) — its own arc.
- Operator-plantable inbound personas (per-port runtime table).
- A distinct cert per honey-service / SNI-based cert selection.
