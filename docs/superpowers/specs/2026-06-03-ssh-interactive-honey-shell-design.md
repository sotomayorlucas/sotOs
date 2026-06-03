# SSH Interactive Honey Shell — Design Spec

> sotOs · Arc: "network-attached interactive honey shell — a real `ssh` client gets a live
> `busybox sh -i` serving honey over the encrypted SSH transport". Parent: main = v0.82.0.
> Convergence of ζ (SSH crypto, v0.79/80), N2-T (inbound byte-pipe, v0.62), the interactive
> shell (v0.82), and the Tier-2 honey VFS. See [[project_ssh_transport]], [[project_interactive_shell]],
> [[project_sottrace_v0]].

## Goal

An attacker runs `ssh user@honeypot`; after 1–2 failed password attempts the honeypot accepts,
opens a session channel + pty, and hands the attacker a **real `busybox sh -i`** running under
LUCAS at Tier-2, serving honey (`cat /etc/passwd` → planted honey, writes → Mirror Phantom),
all over the real AES-128-CTR/HMAC-SHA-256 SSH transport. The marquee deception payoff (Pillar 1
"interactive persona responder"). Every keystroke + attempted credential is observable via sottrace.

## Current state (what exists)

- **net-phantom** runs the SSH crypto: `consume()` in `src/net-phantom/ssh_transport.c` does
  version-exchange + curve25519 KEX + NEWKEYS + AES-CTR/HMAC encrypted transport + SERVICE_ACCEPT,
  and currently answers USERAUTH_REQUEST with USERAUTH_FAILURE ("Permission denied"). `ssh_emit`
  (encrypt+MAC) / `ssh_next_packet` (decrypt+verify) are the codec. `ssh_conn_t` holds per-conn
  crypto + seqnum state.
- **N2-T** (v0.62): a conn-tagged framed byte-pipe in shared memory between orch and net-phantom
  (orch = `in_c2p` producer / `in_p2c` consumer), carrying the raw (encrypted) SSH wire bytes for
  the inbound TCP relay. orch's inbound bridge pumps it in `orch_fault_loop`'s idle pump.
- **The interactive shell** (v0.82): `busybox sh -i` runs as an orch sotbox; `read(fd0)` UART
  poll-or-PARK (reusable `console_reply_cslot`), `console_interactive` per-write `serial_putc`
  flush, the `bbsh` orch shell-window launcher, job-control (`TIOCGPGRP`==`getpgrp`), poll-park.
- **Honey** Tier-2: `/etc/passwd`, `/tmp/honey-*`, Mirror-Phantom on writes.

The gap: (1) the SSH **connection/channel protocol** (auth-accept → CHANNEL_OPEN/pty-req/shell →
CHANNEL_DATA), and (2) bridging the **decrypted** shell stream between net-phantom (crypto) and
the busybox sotbox (orch), re-sourcing the shell's stdin/stdout from that bridge instead of the UART.

## Decomposition — two sub-phases (sequential; each independently testable + shippable)

### Phase A · SSH channel layer + auth-accept (net-phantom only) → v0.83.0-ssh-channel

All in `src/net-phantom/ssh_transport.c` (+ `ssh_wire.h` channel msg constants). Extend `consume()`:
- **Auth policy:** per-conn `auth_fails` counter (new `ssh_conn_t` field). The first 1–2
  USERAUTH_REQUESTs → USERAUTH_FAILURE; on the 3rd (after 2 fails) → **USERAUTH_SUCCESS** (byte 52).
  Log the attempted `user`/`password` via the existing phantom/sottrace log (a single printf —
  honeypot credential capture; mind the printf-vs-serial_putc rule).
- **Connection protocol** (RFC 4254): `SSH_MSG_CHANNEL_OPEN` ("session") → `CHANNEL_OPEN_CONFIRMATION`
  (advertise a LARGE initial window, e.g. 1 MiB, + max packet, to sidestep fine flow-control);
  `CHANNEL_REQUEST "pty-req"` → `CHANNEL_SUCCESS` (ignore the encoded termios/modes; TIOCGWINSZ
  already returns 80×24); `CHANNEL_REQUEST "shell"` (or `"exec"`) → `CHANNEL_SUCCESS` + mark the
  conn `shell_active`; `CHANNEL_WINDOW_ADJUST` → accept (replenish our send window); `CHANNEL_DATA`
  (msg 94) → **Phase A: echo the bytes back as a `CHANNEL_DATA` to the client** (proves the loop);
  `CHANNEL_EOF`/`CHANNEL_CLOSE` (96/97) → reply CLOSE + teardown the channel.
- New `ssh_conn_t` fields: `auth_fails`, `chan_id` (the client's channel id, to address replies),
  `shell_active`, `peer_window`/`our_window` (flow control).
- **Milestone A (gate):** a real `ssh -tt` (sshpass) to `:18022` → 2× "Permission denied" then
  login → session+pty+shell → typed bytes echo back over the encrypted channel. Network-reachable
  in-sandbox (the inbound honeypot path already serves `:22`, like the ζ gates) — NO throwaway edit.

### Phase B · decrypted-shell bridge + real busybox → v0.84.0-ssh-busybox

- **Two shared rings per shell conn** (the N2-T `bytepipe_ring_t` pattern, in orch↔net-phantom
  shmem): `shell_in` (net-phantom writes decrypted CHANNEL_DATA → busybox reads) and `shell_out`
  (busybox writes → net-phantom drains → wraps in CHANNEL_DATA + encrypts → client). One pair;
  YAGNI single concurrent SSH shell for v1 (log + refuse a 2nd concurrent shell).
- **Spawn signaling:** on the `"shell"` request, net-phantom signals orch ("start ssh-shell for
  conn X") — via a new inbound control op (reuse the orch inbound doorbell/op path). orch spawns
  `busybox sh -i` Tier-2 (the bbsh path) with its I/O bound to the rings, runs the fault loop; on
  busybox exit → orch signals net-phantom → net-phantom emits CHANNEL_EOF + CHANNEL_CLOSE.
- **Re-target busybox I/O:** a per-sotbox `console_src` selector (`SERIAL` | `SSH_RING`). The v0.82
  read-park reads `shell_in` (not the UART) and the `console_interactive` flush writes `shell_out`
  (not `serial_putc`) when `console_src == SSH_RING`. The serial `bbsh` (console_src=SERIAL) is
  untouched. The orch idle pump drains both rings (mirror the console resume).
- **Milestone B (gate):** `ssh -tt` to `:18022` → login → **real busybox prompt** → `cat /etc/passwd`
  = honey, `echo X > /tmp/probe` = mirror-drop, real commands, `exit` clean — all encrypted over
  the network. ZERO faults.

## Data flow (Phase B)
```
attacker ⇄ TCP :22 ⇄ orch (inbound bridge) ⇄ N2-T byte-pipe (encrypted wire) ⇄ net-phantom (SSH crypto)
                                                                              │ decrypt CHANNEL_DATA
                                                                shell_in ring ←┤
busybox sotbox (LUCAS · Tier-2 honey) ── read-park ← shell_in ────────────────┘
                                       └─ console flush → shell_out ring → net-phantom (encrypt CHANNEL_DATA) →⋯→ attacker
```

## Error handling / edge cases

- **SSH flow control:** advertise a large initial window in CHANNEL_OPEN_CONFIRMATION; accept/track
  CHANNEL_WINDOW_ADJUST so the client keeps sending. Send our own window-adjust if we ever shrink.
- **TX segmentation:** the N2-R gotcha — `tcp_send` caps a segment at 256B; segment large
  CHANNEL_DATA / the encrypted flight (loop, advance by returned count).
- **Lifecycle (both directions):** attacker `exit` → busybox exits → orch → net-phantom →
  CHANNEL_EOF/CLOSE; attacker disconnect (TCP RST / CHANNEL_CLOSE) → orch reaps the busybox sotbox.
- **read-park on a ring** (not the UART) + orch idle pump draining the rings without starving orch.
- **Auth-accept timing:** the per-conn fail counter persists across USERAUTH_REQUESTs on the same
  conn; reset on conn teardown.
- **Single concurrent shell** for v1 (refuse/log a 2nd).

## Testing / gates

- **Phase A:** `tools/ssh-shell-gate.sh` — `sshpass -p x ssh -tt -p 18022 -o StrictHostKeyChecking=no
  root@127.0.0.1` with scripted input; assert 2× auth-fail then success, channel+pty+shell opened,
  and the typed bytes echo back. `tools/ssh_probe.py` still verifies the host-key signature.
- **Phase B:** the same gate but asserting the real busybox session: prompt, honey `/etc/passwd`,
  mirror-drop on write, clean exit, ZERO `invalid cap`/`CapFault`/`cspace exhausted`/SIGSEGV.
- **Reachability:** network-reachable in-sandbox over the `:18022` hostfwd (like the ζ gates) — no
  throwaway demo edit needed (unlike the serial bbsh). Judge by regression-delta; `LC_ALL=C grep -a`.
- **Operator constraints:** NEVER pkill operator QEMU (`ps -C qemu-system-x86_64`); `rm sotfs.img &&
  just build` for binstore; prebuilt `*.bin` `git add -f`; one boot/verify/commit at a time.

## Risks (for the 5-critic adversarial review)

1. **SSH channel flow control** — a zero/exhausted window stalls the attacker's input; the large
   initial window + WINDOW_ADJUST handling is load-bearing.
2. **The cross-process decrypted-shell bridge** — the two rings, the spawn/exit signaling
   (net-phantom↔orch), and the lifecycle teardown in both directions.
3. **Re-targeting read-park/flush to the ring vs UART** (`console_src`) without breaking the serial
   `bbsh` (v0.82) or the read-park cslot reuse.
4. **CHANNEL_DATA segmentation** (the 256B `tcp_send` cap) on the encrypted flight.
5. **Interactive reachability through QEMU SLIRP** — a long-lived bidirectional inbound session
   (the ζ gates only reached "Permission denied"; a full interactive session pumps for minutes).
6. **conn_id ↔ shell-sotbox mapping** — exactly one busybox per SSH shell conn; reap on disconnect.

## Deliverables

Two super-PRs: **A = v0.83.0-ssh-channel** (SSH connection/channel layer + auth-accept + echo-back),
**B = v0.84.0-ssh-busybox** (the bridge + real busybox). Memory: update `project_ssh_transport`
(channel layer + interactive shell over SSH) + `project_interactive_shell` (now network-attached) +
`project_v1_0_manifesto` (Pillar 1 interactive persona responder — the marquee deception — landed).
