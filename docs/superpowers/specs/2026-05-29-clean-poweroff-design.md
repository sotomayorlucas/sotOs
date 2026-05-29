# Clean poweroff · persist state + power off the QEMU VM

> **Status**: Implemented (autonomous · grounded in a 5-reader exploration workflow).
> **Tag**: `v0.43.0-poweroff`.
> **Goal**: A `poweroff`/`shutdown` command (and unattended-boot auto-poweroff) that persists state cleanly and then actually powers off the QEMU VM (QEMU exits, not a hang/timeout).

## 1 · Why · design
Before this, `quit` (`ORCH_OP_SHUTDOWN`) only closed sotShell's command window; nothing powered off the VM, so QEMU ran until the host `timeout` killed it. A clean poweroff must (a) persist WAL/sotfs to disk, then (b) make QEMU exit.

Key facts from exploration:
- `seL4_X86_IOPort_Out8/16/32` are available and in production use (`storage_virtio_blk.c`); **orch already holds a full-range x86 IOPort cap** (`orch_get_io_port_cap()`, issued by root as `simple_get_IOPort_cap(0, 0xFFFF)`), so writing the ACPI shutdown port needs **no new capability**.
- QEMU x86 guest poweroff: writing `0x2000` (SLP_EN | S5) to the ACPI PM1a control port `0x604` makes modern QEMU (PIIX4/Q35, PMBA=0x600) exit — **no QEMU flag change required** (unlike `isa-debug-exit`, which would need `-device …` on every invocation and exits with a non-zero code that would fight the smoke's `timeout`/exit-0 expectation).
- The simreboot Phase 1 checkpoint+flush (`sotfs_wal_log_checkpoint` + `sotfs_wal_flush`) is the existing "fsync boundary" to reuse.
- sotShell's ops are served by orch's **shell-op dispatch chain** (`shell_op == …`), not the top-level `switch` — the handler must live there.

## 2 · Scope
1. `ORCH_OP_POWEROFF = 30` (`include/orch/proto.h`, no payload).
2. orch shell-op handler (`src/orch/main.c`): WAL checkpoint (`shutdown_reason = 2` POWEROFF, distinct from SIMREBOOT=1) + `sotfs_wal_flush`, reply, then `seL4_X86_IOPort_Out16(orch_get_io_port_cap(), 0x604, 0x2000)` (and `0xB004` fallback). If the VM survives (port unavailable), `seL4_DebugHalt()` + spin.
3. sotShell `cmd_poweroff` + `poweroff`/`shutdown` dispatch (`src/sotshell/main.c`); `quit` keeps its shell-close meaning (Unix-like separation).
4. **Unattended auto-poweroff**: after the scripted demo's 5 s input poll with no input, sotShell issues `poweroff` so an unattended boot exits cleanly (an interactive operator reaches the console and types `poweroff` when done).
5. Gates `POWEROFF·checkpoint` + `POWEROFF·acpi`.

## 3 · Testing / verification
- **Eyeballed**: a fresh boot exits with **QEMU code 0 in ~29 s** (not the 120 s timeout); serial shows `POWEROFF · clean shutdown requested` → `[wal] checkpoint … shutdown_reason=2` → `WAL checkpoint+flush · rc=0` → `powering off VM (ACPI S5 · port 0x604)` → QEMU exits (the `halting CPU` fallback line does not print → the 0x604 write killed QEMU immediately).
- Gates `POWEROFF·checkpoint`/`POWEROFF·acpi` PASS; PIDRAND/BENCH/DEMO/REAPER/SENTINEL/MIGRAR/TCC·run unregressed.

## 4 · Risks / notes
- 0x604 depends on QEMU's emulated ACPI PM (default pc/q35) — verified working here. `0xB004` is tried as a fallback; `seL4_DebugHalt` is the last resort.
- The auto-poweroff makes the smoke exit cleanly (~29 s) instead of running to the 120 s timeout — faster + proves the feature; all gates fire before the poweroff.
- `quit` unchanged (closes the shell command window); `poweroff`/`shutdown` power off the machine.
