# sotNet-δ Phase 2 · transactional network rollback · design

> **Status**: DESIGNED · execution greenlight-ready (lower risk than γ-3-γ · no
> external dep · but δ-2-γ seq-rewind is the boot-load-bearing TCP bit). Authored
> autonomously (operator asleep); `main` stays at v0.50.0.
> **Scope**: Spec 3 of 3 in "finish sotNet" (γ-3-ε SHIPPED v0.50.0; γ-3-γ TLS
> designed+gated). This one is self-contained in lucas/sotnet/sentinel.

## Goal

Outbound network sends from a sotbox become **transactional**: bytes stage in a
per-sotbox TX buffer instead of going on the wire immediately; the sentinel can
**VETO** before commit; on abort the buffer is discarded AND the TCP sequence
state is rewound so the remote endpoint receives **no data bytes** from the
aborted transaction. The demo: a synthetic encrypt-then-exfil fixture is aborted
by the sentinel after encryption — a packet capture shows zero exfil bytes, and
sotFS rollback restores the encrypted file.

## Current state (verified — δ is partially built)

- **TCP stack exists**: `src/sotnet/tcp.c` (state machine + RST), `tcp_data.c`
  (one-segment TX), `tcp_timer.c` (retx/TIME_WAIT), `tcp_audit.c`, `ipv6.c`.
  Bounded static TX buffers already exist (`tcp_data.c`).
- **Sentinel pre-commit veto IS WIRED** (δ-2-β · DONE): `SENTINEL_EV_NET_PRECOMMIT`
  (`src/sentinel/main.c:285-358`) — the sentinel replies a decision
  (`[sentinel-ext] net pre-commit · pid=… decision=ALLOW/VETO`); a Tier-2 path
  escalates on cumulative bytes.
- **STO rollback exists** (`src/sto/ipc.c handle_rollback`, registry sweep on
  abort) and `g_sotnet_sto_aborts` counters exist.

So δ-2-β (veto) is done. The genuine gap is the TRANSACTIONAL TX staging +
the on-abort rewind + the demo.

## The remaining work (the real δ-2 gap)

### δ-2-α · Per-transaction TX staging buffer
`sendto`/`send` on a Tier-2 (or transaction-marked) connection writes bytes into
a per-sotbox/per-connection TX staging buffer instead of forwarding. A COMMIT
(explicit, or implicit on a clean close) flushes the buffer to the real send
path; an ABORT discards it. Hook point: `lucas_sys_sendto`
(`src/lucas/handlers_net.c:379`) already routes through a path where "sentinel
pre-commit may still fire" (lines 502/532) — extend it to stage rather than send,
keyed by a per-connection transaction handle that wraps the STO begin/commit/abort
already present (`sotnet_get_sto_commits/aborts`).

### δ-2-γ · TCP sequence rewind on abort (the hard, boot-load-bearing bit)
When the TX buffer is discarded, the connection's `snd_nxt` must be rewound to
the pre-transaction value so no staged bytes are ever ACKed/visible, and a RST is
injected to tear the connection down cleanly (the remote receives no data). This
touches `src/sotnet/tcp.c` / `tcp_data.c` TCP state — the boot-load-bearing part.
Reuse the existing RST helper (`tcp.c:239-277`). Bound it: if rewind isn't
possible (already-ACKed bytes), fall back to RST-only (the Tier-2 redirect path
already prevents real egress, so for redirected connections "no wire bytes" holds
trivially — the rewind matters for the NON-redirected transactional claim).

### δ-2-δ · Abort-mid-exfil demo + gate
A synthetic fixture (extend `agent_deception.py` or a C fixture) that opens a
transaction, "encrypts" a file (sotFS), then attempts to exfil the key; the
sentinel VETOes post-encryption → the TX buffer is discarded + seq rewound.
Proof: `[sotnet] tx abort · pid=… rewound snd_nxt · 0 data bytes on wire` +
sotFS rollback restores the file (gate `SOTNET·rollback`).

## Data flow

`send()` → stage into TX buffer (txn open) → sentinel `NET_PRECOMMIT` decision →
ALLOW: flush buffer to TCP send path + STO commit · VETO: discard buffer + rewind
`snd_nxt` + RST + STO abort. `recv()` unaffected.

## Error handling

- TX buffer full → backpressure (EAGAIN) or bounded drop-with-log.
- Rewind impossible (bytes already ACKed) → RST-only fallback + log (honest:
  the transactional guarantee holds before first ACK).
- A connection with no open txn → unchanged passthrough (no regression).

## Testing

- Boot + the abort-mid-exfil fixture → the abort/rewind serial proof + sotFS
  file restored (gate `SOTNET·rollback`). Regression-delta vs baseline; clean
  poweroff; no rootserver fault (δ-2-γ touches TCP state → boot-eyeball).
- A COMMIT path test: an allowed transaction flushes + the bytes reach the
  (phantom-redirected) destination.

## Risks

- **δ-2-γ seq-rewind (MODERATE, boot-load-bearing):** mutating live TCP
  send-sequence state mid-connection. Mitigated by the RST-only fallback +
  bounding + per-task boot verification.
- **Transaction boundary semantics:** what defines COMMIT (clean close? explicit
  syscall?) — pick implicit-on-close for the demo (YAGNI); document it.

## Non-goals

- Full two-phase commit across multiple connections; reassembly windows; the
  redirected-path rewind (trivially zero-egress already · the rewind targets the
  real-egress transactional claim).

## Build order

δ-2-α (TX staging · self-contained) → δ-2-γ (seq-rewind · boot-load-bearing) →
δ-2-δ (demo + gate). Lower overall risk than γ-3-γ (no external dep · veto
already wired).
