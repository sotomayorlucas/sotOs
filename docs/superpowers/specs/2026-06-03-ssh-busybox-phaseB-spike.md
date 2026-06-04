# Phase B Architecture Spike — findings (SSH → real busybox bridge)

> Grounds the two risky unknowns flagged before writing the Phase B plan. Read-only
> investigation; no code changed. Companion to
> `docs/superpowers/specs/2026-06-03-ssh-interactive-honey-shell-design.md` (Phase B).

## Piece 1 · The shared-memory ring mapping (GROUNDED)

Root owns the bytepipe SHM. `src/root/bytepipe_shm_map.c` factors it into `alloc_ring`
(vka frames + RO cap-copies) + `map_ring` (RW into the producer's vspace, RO into the
consumer's, at a fixed VADDR), called by `root_map_bytepipe_shm` (the γ pair C2P/P2C) and
`root_map_bytepipe_shm2` (the N2-T inbound pair IN_C2P/IN_P2C). Root then passes
`bytepipe_ready`/`bytepipe2_ready` flags via the BOOTSTRAP message (orch) and argv[3]/argv[4]
(net-phantom). The **consumer keeps its read cursor PRIVATE** (orch's `g_in_p2c_rd`,
net-phantom's `g_in_c2p_rd`), so the consumer's RO mapping is sufficient — it only reads the
ring + the producer's write-head; it never writes the shared ring.

**Phase B addition (mirrors shm2 exactly):** add `root_map_bytepipe_shm3` allocating two rings
at two new VADDRs in `include/sotnet/bytepipe.h`:
- `BYTEPIPE_SHELL_IN_VADDR  0xE00000000` — RW→net-phantom (writes decrypted CHANNEL_DATA), RO→orch
  (busybox `read(fd0)` consumes).
- `BYTEPIPE_SHELL_OUT_VADDR 0xF00000000` — RW→orch (busybox stdout writes), RO→net-phantom (drains
  → encrypts as CHANNEL_DATA).
Plus static frame arrays (`g_shell_in_frames`/`g_shell_out_frames` + RO-cap arrays), a
`bytepipe3_ready` flag through BOOTSTRAP + argv[5]. No new mechanism — pure replication.

## Piece 2 · orch fault-loop ↔ inbound-bridge coexistence (GROUNDED — one-liner)

The inbound bridge has two halves: `sotnet_poll()` (drains an RX frame → `tcp_handle_packet` →
pushes attacker bytes to in_c2p) and `orch_bytepipe_drain_in_p2c()` (drains net-phantom's reply
from in_p2c → `tcp_send_data` to the attacker). `orch_bytepipe_drain_in_p2c` is called in the
op loop (`main.c:757`) and the shell-window loop (`main.c:1309`) — but **NOT** in
`orch_fault_loop`'s `badge==0` idle branch (`fault_loop.c:50`, which only does `sotnet_poll` +
`tcp_timer_tick` + `lucas_console_resume_parked`). So the inbound honeypot currently serves only
while orch is in the op / shell-window loops, NOT during a fault loop.

Phase B runs busybox inside `orch_fault_loop`, so the SSH reply (net-phantom → in_p2c → attacker)
must be drained there too. **Fix:** add `orch_bytepipe_drain_in_p2c();` to the fault-loop idle
branch (next to `sotnet_poll()` / `lucas_console_resume_parked()`). With it, the fault loop fully
pumps the inbound bridge both directions, so a live SSH session flows while busybox runs.

## Spawn lifecycle (GROUNDED via the validate pattern)

- The attacker's KEX/auth/channel all happen while orch is in its op/shell-window loop (which
  drains in_p2c). When net-phantom's `consume()` sees the `"shell"` CHANNEL_REQUEST, it pushes a
  **SHELL-START control marker** onto in_p2c (e.g. a frame with a reserved `local_port` such as
  0xFFFF, or a 1-byte sentinel payload on conn_id with port 22).
- `orch_bytepipe_drain_in_p2c` recognizes the marker → instead of `tcp_send_data`, it
  `sotbox_spawn_into(&g_ssh_shell_st, busybox-elf, …, tier=2, …)` (the exact pattern
  `orch_handle_validate` uses to seed sotboxes, `main.c:255-296`), sets the spawned box's
  `console_src = SSH_RING`, then enters `orch_fault_loop` (now in_p2c-draining) until busybox exits.
- busybox exit → fault loop returns → orch pushes a **SHELL-EOF marker** onto in_c2p (or
  net-phantom notices SHELL_OUT closed) → net-phantom emits CHANNEL_EOF + CHANNEL_CLOSE → orch
  resumes the op/shell loop. Attacker disconnect (CHANNEL_CLOSE / TCP RST) → net-phantom pushes a
  SHELL-KILL marker → orch suspends/reaps the busybox sotbox.

## I/O re-targeting (GROUNDED — the v0.82 read-park/flush)

A per-sotbox `console_src` selector (`SERIAL` | `SSH_RING`). v0.82's `read(fd0)` park reads the
UART when SERIAL; for SSH_RING it `bytepipe_pull`s from SHELL_IN (park if empty, the orch idle
pump wakes it — same `WAITING_FOR_CONSOLE` machinery, the wake source becomes the ring not the
UART). The `console_interactive` write-flush `serial_putc`s when SERIAL; for SSH_RING it
`bytepipe_push`es to SHELL_OUT. The serial `bbsh` (SERIAL) is untouched.

## Verdict

Phase B is fully grounded — no new seL4 mechanism, every piece mirrors an existing pattern
(shm2 ring mapping, validate concurrent-spawn, the read-park/flush, the in_p2c drain). The
residual EXECUTION risk is the cross-process lifecycle/timing (marker races, EOF/disconnect
teardown), which is eyeball-on-the-serial-gate territory (like the serial shell arc), not an
architectural unknown. The plan is now writable concretely.

## Task decomposition (for the plan)

1. **root**: `bytepipe.h` VADDRs + `root_map_bytepipe_shm3` + `bytepipe3_ready` (BOOTSTRAP + argv[5]).
2. **orch coexistence**: `orch_bytepipe_drain_in_p2c()` in the fault-loop idle branch.
3. **LUCAS**: `console_src` selector → read-park from SHELL_IN, flush to SHELL_OUT.
4. **orch spawn**: the SHELL-START marker handler in `drain_in_p2c` → `sotbox_spawn_into` busybox
   (SSH_RING) → fault loop → SHELL-EOF on exit; SHELL-KILL teardown.
5. **net-phantom**: shell-req → SHELL-START; CHANNEL_DATA → SHELL_IN; main-loop SHELL_OUT pump →
   CHANNEL_DATA → in_p2c; EOF/CLOSE on SHELL-EOF.
6. **gate** (`tools/ssh-busybox-gate.sh`): real `ssh -tt` → login → real busybox prompt + honey +
   exit; ZERO faults. Super-PR v0.84.0-ssh-busybox + memory.
