# sotNet γ-3-γ-2b · real client↔responder TLS 1.2 handshake over the byte-pipe · design

> **Status**: SHIPPED · v0.53.0-sotnet-tls-handshake. A sandboxed BearSSL TLS
> client (`sotOs-tls-probe`) completes a real TLS 1.2 handshake against the
> responder over the byte-pipe — both log complete, suite 0x009c
> (TLS_RSA_WITH_AES_128_GCM_SHA256). Multi-round (ClientHello → ServerHello+
> Cert+Done → CKE+CCS+Finished → Finished), per-connection session persists
> across redirect doorbells. Regression-delta 0 vs v0.52.0, no rootserver fault.
> KEY FIX the execution surfaced: a redirected recv is serviced inside
> orch_fault_loop, which never reaches orch's main loop to wake a parked waiter
> → a classic recv-park DEADLOCKS. Resolved by SPIN-WITH-YIELD in
> recvfrom_deliver (seL4_Yield lets the equal-priority responder run + fill p2c,
> then re-drain · bounded · EOF on timeout) instead of parking — no new
> caps/EPs, deterministic (all Path-D procs are prio 255). **2c unblocked** (the
> session stays open post-handshake for the bidirectional encrypted exchange).
> **Status (original)**: DESIGNED · operator-approved (2026-05-30).
> **Scope**: sub-arc 2b of 3 in γ-3-γ-2. Builds on 2a (BearSSL engine proven
> on-target · v0.52.0) and γ-3-γ-1 (the byte-pipe · v0.51.0). 2b makes a REAL
> sandboxed C TLS client complete a TLS 1.2 handshake against the responder with
> all bytes flowing over the byte-pipe. The post-handshake bidirectional
> encrypted app-data exchange is 2c (the operator-chosen final bar).
> `main` stays at v0.52.0 until 2b ships as its own super-PR.

## Goal

A C TLS client fixture (`sotOs-tls-probe`, BearSSL `br_ssl_client` linked against
the guest Alpine musl) runs as a sandboxed Tier-2 sotbox: it `connect()`s to a
redirected IP, drives a full TLS 1.2 handshake via `send()`/`recv()`, and the
handshake **completes** against the responder's `br_ssl_server` — every byte
crossing the cross-vspace byte-pipe, no wire egress. Exit proof (deterministic,
at boot): `[tls-probe] handshake OK · suite=0x009c` AND `[phantom-srv] TLS
handshake complete · pid=… suite=…`.

## Where 2b fits

- **γ-3-γ-1 (v0.51.0)** · the byte-pipe: real bytes both ways over c2p/p2c SPSC
  rings, driven by a synthetic boot probe (pid=99 · not a real socket).
- **2a (v0.52.0)** · BearSSL vendored + an in-process loopback handshake proves
  the engine/cert/RNG run on-target.
- **2b (this)** · a REAL guest socket drives the handshake over the byte-pipe.
- **2c** · post-handshake bidirectional encrypted app-data + gate `PHANTOM·tls`.

## Architecture (5 components, de-risk-ordered)

The new risk in 2b is threefold: a second BearSSL build (guest toolchain), a
real guest socket flowing over the byte-pipe (a connected-stream transport, vs
the v1 synthetic probe), and the responder driving a multi-round TLS engine
across doorbells. Order the work so each risk is isolated and verified before
the next builds on it.

### C1 · Guest-musl BearSSL build (the new-toolchain de-risk)

A second static-lib target `bearssl-guest` compiles the SAME bootstrap-fetched
`external/bearssl/src` against the **guest** Alpine musl (`src/test/musl-x86_64`,
the raw-syscall musl LUCAS guests link), distinct from the OS `external/musllibc`
that the responder's `bearssl` target uses. Tracked glue beside the existing
`src/bearssl/CMakeLists.txt`. 2a proved BearSSL cross-compiles; the guest Alpine
musl is a full standard musl (likely ships `x86intrin.h`, so the 2a `-isystem`
shim may be unnecessary — but the same portable-path `-D` flags apply for
safety). Verified by a guest-side link-smoke (a tiny guest fixture that calls a
BearSSL primitive, e.g. `br_sha256`, and prints a known digest).

### C2 · Connected-socket byte-pipe transport (lucas · the boot-load-bearing hot path)

A TLS client uses a connected stream socket: `connect(peer)` then `send()`/`recv()`
(no per-call dest). Two extensions to lucas (`src/lucas/handlers_net.c`):
- **connect-peer on the fd**: `lucas_sys_connect` already auto-promotes a
  non-local connect to Tier-2 (`is_shadow`); store the connect peer
  `(ip_be, port_be)` on the fd (`st->fds[fd]`). In `lucas_sys_sendto`'s redirect
  branch, when `dest_vaddr == 0` (connected `send`), use the fd's stored peer as
  `(dst_ip_be, dst_port_be)` for the c2p push + the redirect doorbell — so a
  connected client's bytes route to c2p keyed by the real peer (matching the
  responder's session key).
- **multi-KB recv from p2c**: a TLS ServerHello+Certificate flight is multiple
  KiB; today `recvfrom` delivers ≤256 B (the `pending_recv` queue) or the static
  stub. For a redirected fd, `recvfrom` instead drains the **p2c ring directly**
  (the ring already holds 16 KiB) into the caller's buffer, up to `buf_size`,
  parking the sotbox (`SOTBOX_STATE_WAITING_FOR_RECV`) when p2c has no new bytes
  and waking it when the responder fills p2c (the existing doorbell → orch path
  signals the parked waiter). This makes recv a real stream read.

De-risk verification for C2: a **plaintext** guest fixture (`connect` → `send`
"PING…" → `recv`) round-trips multi-hundred bytes over the byte-pipe BEFORE any
TLS — proving the connected-socket transport + multi-KB delivery independently.

### C3 · Responder TLS server: session table + engine pump

Replace the one-shot echo/persona reply in the responder's redirect handler
(`src/net-phantom/main.c`) with a TLS state machine:
- A small fixed session table (4 slots · LRU) of `br_ssl_server_context` keyed by
  `(pid, dst_ip_be, dst_port_be)`. First doorbell for an unseen key →
  init+reset a session (`br_ssl_server_init_minr2g` + cert + inject entropy
  before reset, per the 2a edges); subsequent doorbells for the same key reuse it.
- **Engine pump per doorbell**: feed the c2p bytes into the engine
  (`br_ssl_engine_recvrec_buf`/`_ack`), pump until quiescent (bounded cycle cap),
  drain the engine's output (`br_ssl_engine_sendrec_buf`/`_ack`) into p2c, signal
  orch. Across the handshake's flights (each a doorbell) the session advances
  ClientHello→ServerHello→…→Finished.
- On handshake completion (`BR_SSL_SENDAPP` set), log `[phantom-srv] TLS
  handshake complete · pid=%u suite=0x%04x` and keep the session (2c uses it for
  app-data). On error, log + drop the slot.

### C4 · The `sotOs-tls-probe` client fixture

`src/test/sotOs-tls-probe/` · a C guest: `socket(AF_INET, SOCK_STREAM)` →
`connect(redirected IP:443)` → a `br_ssl_client` (`br_ssl_client_init_full` + the
pinned TA from a guest copy of the cert's trust anchor + the fixed x509 time) →
`br_sslio` with read/write callbacks bound to `recv(fd)`/`send(fd)` → run the
handshake (`br_sslio_flush` / a handshake-only drive) → log `[tls-probe]
handshake OK · suite=0x%04x` or a FAILED line. Links `bearssl-guest` + the guest
musl. Built into the orch/root CPIO, registered as `cmd_tls_probe` in
`src/sotshell/main.c`, and added to `demo_commands[]` so it auto-runs
deterministically at boot (the established fixture pattern · `procd_cond_test` etc.).

### C5 · Docs + release.

## Data flow (end-to-end)

```
tls-probe: connect(10.0.2.x:443) → lucas auto-promote Tier-2 (peer stored on fd)
  send(ClientHello)        → c2p ← lucas (dest=NULL → fd peer) + redirect doorbell
                           → phantom: session-create(pid,peer) · feed engine · pump
                           → ServerHello+Certificate+ServerHelloDone → p2c + signal orch
  recv()                   → lucas drains p2c directly → client reads the flight
  send(CKE+CCS+Finished)   → c2p + doorbell → phantom: pump → ChangeCipherSpec+Finished → p2c
  recv()                   → lucas drains p2c → client: handshake COMPLETE
  → [tls-probe] handshake OK · suite=0x009c
  → [phantom-srv] TLS handshake complete · pid=… suite=0x009c
zero wire egress · all bytes via the byte-pipe.
```

## Error handling

- Guest BearSSL build fails → caught at `just build` (C1, before any runtime).
- Handshake fails (cert/suite/engine error) → both sides log a FAILED line with
  the BearSSL error code + state; the responder drops the session slot; the
  fixture exits non-zero. Non-fatal to boot.
- p2c empty on recv → the sotbox parks (bounded · woken by the responder's
  fill-then-doorbell); if the handshake stalls, the fixture's bounded
  pump/timeout reports failure (no hang).
- Session table full → LRU-evict the coldest slot (zero its context).

## Testing

- **Gate `PHANTOM·tls-handshake`**: fresh image + headless boot → both the
  `[tls-probe] handshake OK · suite=…` and `[phantom-srv] TLS handshake complete`
  lines present (controller-eyeballed · neutral framing for subagents).
- **C2 de-risk gate**: the plaintext guest fixture round-trips its bytes over the
  byte-pipe (proves the connected-socket transport before TLS).
- **C1 de-risk**: the guest link-smoke prints the expected `br_sha256` digest.
- Regression-delta vs v0.52.0 (every prior gate — `BEARSSL·self-handshake`,
  `SOTNET·bytepipe`, the demo self-tests — still fires) · no rootserver fault ·
  clean poweroff. The recv hot-path change (C2) is boot-load-bearing → per-task
  boot-eyeball.

## Risks

- **Guest-musl build (MODERATE):** a second toolchain target; mitigated by 2a's
  proof + isolating it as C1 with its own smoke.
- **recv hot-path (MODERATE, boot-load-bearing):** draining p2c directly into
  `recvfrom` + the park/wake on a stream socket touches the net syscall path.
  Mitigated by the C2 plaintext de-risk + the existing park/wake machinery +
  per-task boot verification.
- **Engine pump across doorbells (MODERATE):** the session must persist and the
  pump must make progress each flight. Mitigated by the bounded cycle cap + the
  2a-proven engine + the byte-pipe's cursor-stream (flights accumulate correctly).
- **Single shared ring region:** v1 carries one active probe connection at a time
  (session-by-pid). Multiple concurrent redirected connections multiplexing the
  rings is a non-goal (v2).

## Non-goals (2b)

Post-handshake bidirectional encrypted app-data exchange (2c · gate `PHANTOM·tls`);
multiplexing multiple concurrent connections over the single ring region; ECDHE /
forward secrecy (static-RSA `minr2g` suffices); upgrading the Python demo with
real TLS (the C fixture is the TLS client).

## De-risk-ordered task outline (informs the plan)

1. **C1** · `bearssl-guest` target + guest link-smoke (`br_sha256` digest).
2. **C2** · connect-peer on fd + dest=NULL c2p routing + multi-KB recv-from-p2c,
   verified by a plaintext guest fixture round-trip.
3. **C3** · responder session table + engine pump.
4. **C4** · `sotOs-tls-probe` BearSSL client fixture + the real handshake + gate.
5. **C5** · docs + super-PR + tag.
