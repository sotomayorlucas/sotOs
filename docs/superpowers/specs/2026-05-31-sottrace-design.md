# sottrace v0 — Design Spec

**Date:** 2026-05-31
**Status:** Approved (brainstorming) → ready for implementation plan
**Branch:** `sottrace-v0`

## Goal

Give sotOs a native, in-process observability/tracing plane — "strace-meets-tracepoints, built into the syscall-interception layer." v0 captures, on one ordered timeline: every intercepted syscall (enter + exit, with args and return value), every trust-tier transition, and the first deception decisions (honey-file reads, honey-domain DNS lookups). The motivating evidence: the N1 sentinel mid-fault deadlock cost two sessions because it was an **observability failure** — there was no unified timeline that would have shown a `WRITE` enter with no matching exit while the sentinel was blocked. sottrace systematizes the ad-hoc `[fault-trace]`/`[ret-trace]`/`[n1-drain]` printf-scaffolding that arc was built and torn down by hand.

## Non-goals (v0)

- **No cross-vspace SHM.** Writer and consumer are both the single orch thread; no shared mapping is needed (and the procd SHM arc proved it is expensive — the leaky-root-vspace fault). Cross-process live-tail from sotShell via SHM is a **v1** item.
- **No real-time / TSC latency.** A global monotonic `u64 seq` gives total order; ENTER↔EXIT pairing is by eye. Per-syscall elapsed time is **v1**.
- **No expression filter language.** v0 ships a snapshot dump + a live on/off toggle; a `pid` filter is an optional stretch. Rich filters (path/fd/policy/subsys, expressions) are **v1**.
- **Not a separate "deception mode."** Deception events are just additional event-kinds in the same stream; "forensic/deception view" is a filter preset over the one ring set, later.

## Honest detectability claim

sottrace adds **no new in-guest-detectable surface** beyond what LUCAS syscall interception already implies: it lives in orch's vspace, below the ABI boundary; the sandbox has no `ptrace`, no `/proc/self/status` `TracerPid`, no syscall to enumerate it. It is **not** "physically undetectable" — timing side channels exist, and the entire sotOs premise (phantom files, fake C2) is already a behavioral side channel. sottrace rides on that existing posture; it does not change it.

## Architecture

A new static-lib module `src/sottrace/` (target `sotos-sottrace`, public header `include/sottrace/trace.h`), built with the existing `sotos-<module>` CMake pattern (mirror `src/sotguard/CMakeLists.txt`), linked into **orch** and **lucas**.

The module owns four things:

1. **The shared event vocabulary** — it does **not** fork `sotguard_event_t`; it extends the shared header (`include/sotguard/event.h`) with new kinds and one new union arm. The struct and enum are shared; the **ring and the emit function are not**.
2. **Per-slot lock-free rings** — `sottrace_ring_t g_trace_rings[SOTBOX_MAX_SLOTS]` plus one `g_trace_sys_ring` for orch-internal / unattributed events.
3. **The non-blocking `trace_emit_*` API** — pure ring stores; never the blocking `sotguard_emit` (which fans into WAL block-device I/O).
4. **The gated drain + the `ORCH_OP_QUERY_TRACE_RING` snapshot handler.**

### Why a separate emit (correction to the original thesis)

`sotguard_emit` (`src/sotguard/event_bus.c:36`) is **not** mid-fault-safe as it runs in production: when `g_wal_attached != 0` (set at BOOTSTRAP, `src/orch/main.c:720`, *before* any guest fault) it calls `sotfs_wal_log_sentinel_ev` → `sotfs_wal_log_payload` → **two synchronous virtio-blk `write_block` calls + a printf** (`src/sotfs/wal.c:434,437,465`). Reusing it on the syscall hot path would stall the guest thread on block I/O per traced syscall — the exact class of mid-fault blocking that caused the N1 deadlock. sottrace therefore reuses the **struct and enum** but introduces its **own** ring-store-only `trace_emit`.

### Why a hook inside `orch_fault_loop` (correction to the original thesis)

`orch_fault_loop` (`src/orch/fault_loop.c:27-39`) is a bare `while(alive){ seL4_Recv(shared_ep); lucas_handle_one_fault(); }` loop with **no drain of any kind**. While any sotbox is alive, orch is stuck here and the outer-loop drain sites (`src/orch/main.c:600-604`) are dead. A live drain therefore **must** hook inside `orch_fault_loop`, pre-`seL4_Recv`.

## Event schema

Extend `include/sotguard/event.h`:

```c
/* appended to sotguard_event_type_t (existing max = SG_EV_HONEY_READ = 12) */
SG_EV_SYSCALL_ENTER = 13,
SG_EV_SYSCALL_EXIT  = 14,
SG_EV_TIER_ASSIGN   = 15,
/* SG_EV_HONEY_READ (12) and SG_EV_DNS_LOOKUP (7) already exist */
```

`trace_emit` carries its **own** kind-validity guard; the new syscall/tier kinds flow through `trace_emit` (not `sotguard_emit`), so that guard's ceiling is the binding one — it **MUST** admit `SG_EV_TIER_ASSIGN` or the new kinds drop silently. Separately, keep the `sotguard_emit` ceiling at `src/sotguard/event_bus.c:41` (currently `ev->type > SG_EV_HONEY_READ → return -1`) in sync as defensive hygiene, in case a future kind is ever routed through `sotguard_emit` too.

New union arm (fits under the existing 80 B fs/dns arm → `sizeof(sotguard_event_t)` is unchanged):

```c
struct { uint32_t sysno; int64_t ret; uint64_t rip; uint64_t args[6]; } syscall; /* ~64B */
struct { uint32_t old_tier; uint32_t new_tier; uint32_t functor; } tier;          /* small */
```

- `SG_EV_SYSCALL_ENTER`: `syscall` arm with `sysno`, `args[6]`, `rip` filled; `ret` unused.
- `SG_EV_SYSCALL_EXIT`: `syscall` arm with `sysno`, `ret`, `rip` filled; `args` unused.
- `SG_EV_TIER_ASSIGN`: `tier` arm.
- `SG_EV_HONEY_READ`: reuse the existing `fs` arm (path/fd).
- `SG_EV_DNS_LOOKUP`: reuse the existing `dns` arm.

Common fields: `pid` = **`fake_pid`** (never `display_pid`, never raw `slot_index` — those break correlation with the sentinel-log). `timestamp` = a single **global monotonic `u64`** incremented once per `trace_emit`, giving total order across all sites (the existing per-source `++` counters are not comparable across emitters).

## Ring

`sottrace_ring_t` layout is lifted verbatim from the proven `procd_event_ring_t` (`include/procd/events.h:55`):

```c
typedef struct {
    volatile uint64_t head_seq;      /* next write index; RELEASE-published */
    uint64_t _pad[7];                /* cacheline separation */
    sotguard_event_t entries[SOTTRACE_RING_N];
} sottrace_ring_t;
```

- `SOTTRACE_RING_N = 128` per ring → ~12 KiB/ring × (8 + 1 sys) ≈ **~108 KiB BSS**.
- **Single-producer, lock-free**, safe only because all emit sites run on the single orch thread (same invariant as `procd_event_publish`: RELAXED-read of `head_seq`, write entry, RELEASE-store `head_seq+1`). The drain does an ACQUIRE-read.
- **Overflow = snap-forward** (procd semantics): the writer overwrites the oldest entry and advances `head_seq`; the reader holds its own tail cursor and detects loss from the `head_seq` gap (`head_seq - cursor > N` ⇒ lost `head_seq - cursor - N` events). **Loss is therefore visible**, not silent — no separate dropped-counter needed.
- With the pre-Recv drain, a ring only needs to hold one fault's worth of events between drains (typically ENTER+EXIT = 2, occasionally + TIER/HONEY), so 128 is generous headroom.
- Reset per slot reuse: extend `lucas_fault_loop_reset_slot` (or call a `sottrace_reset_slot`) to zero the ring's cursor/head for the reused slot.

### Ring selection / attribution

- Slot-attributable events (syscall enter/exit, tier, honey-read) all fire during a fault with a known `st->slot_index` → `g_trace_rings[st->slot_index]`.
- Events without a clean sotbox slot (DNS resolved in the poll loop, future system-lifecycle events) → `g_trace_sys_ring`. This keeps attribution honest rather than mis-tagging a DNS lookup to an arbitrary slot.

## `trace_emit` — the hard invariant

Every `trace_emit_*` is a **pure ring store**: select ring → write entry at `head_seq % N` → bump the global `seq` into `timestamp` → RELEASE-publish `head_seq`. It performs **NO** `printf`, `malloc`, lock, `seL4_Call`, and **NO WAL fan-out**. This is THE correctness rule of the whole design; violating it re-creates the N1 mid-fault-blocking deadlock class. Population is **always-on** (≈10 instructions/event; one store, not I/O).

## Instrumentation points

All on the orch thread.

| Hook | Location | Notes / guards |
|---|---|---|
| `trace_emit_enter` | `src/lucas/fault_loop.c`, after the zero-FaultIP guard (@141) and the bogus-sysno>1024 guard (@155), **before** `seL4_TCB_ReadRegisters` (@162) | Reads the **MR snapshot locals** (`mr_rdi…mr_r9` captured @126-133), **never** `regs.*` — `ReadRegisters` clobbers `MR[4..17]` (the K6 bug, PR #63). Must sit *after* both stale-redelivery guards or it logs phantom syscalls. |
| `trace_emit_exit` | `src/lucas/fault_loop.c:302` (after `ret` known, after the `LUCAS_WAIT4_DEFERRED`/`LUCAS_EXEC_REPLY_RAW` early-returns @287-300) | **Skip** when `ret == LUCAS_WAIT4_DEFERRED` or `ret == LUCAS_EXEC_REPLY_RAW` (those are sentinel magic, not real return codes). Consequence (a feature): a hung/deferred syscall shows **ENTER with no EXIT** — the exact N1-deadlock signature. |
| `trace_emit_tier` | inside `lucas_set_tier` (`src/lucas/functor.c`) | The single authoritative tier-mutation chokepoint → captures sentinel-driven, N-CONNECT-AUTO-T2, and pledge-gate promotions uniformly. Capture `old_tier` before the mutation. |
| `trace_emit_honey` | `src/lucas/backends_static.c` op_read honey block (where `honey_read_count` is incremented) | Wires the **first-ever** `SG_EV_HONEY_READ` producer (today it has zero producers). Reach the caller via `lucas_get_current_caller()` → `st->slot_index`/`fake_pid`. |
| DNS | alongside the existing `src/sotnet/dns.c:92` `sotguard_emit` | Add a `trace_emit` to `g_trace_sys_ring` (resolved in the poll loop; slot context not reliably available). |

## Drain + consumer

**Drain hook:** pre-`seL4_Recv` in `orch_fault_loop` (`src/orch/fault_loop.c`, before the Recv @33), **gated by `g_trace_live` (default OFF)**.
- **OFF** (default): a cheap flag-check-and-return. Zero serial output → a normal boot is byte-identical to an untraced boot, protecting the smoke **regression-delta** gate.
- **ON**: prints each new event across all rings as **one complete `[sottrace] …\n` line** (strict trailing-newline discipline; never mixed with `serial_putc`, which is line-buffer-incompatible with `printf`). Optionally rate-limited with a cadence counter like `SG_PUMP_CADENCE`.

**Snapshot path (independent of the flag):** a `sottrace` sotShell command modeled verbatim on `cmd_sentinel_log` (`src/sotshell/main.c:364`): `seL4_Call(orch_ep, ORCH_OP_QUERY_TRACE_RING)`; orch serializes the most-recent ring entries into MR words (≤120 words / ~960 B budget per reply, paginated if needed); the shell `printf`s each entry one line at a time. A new opcode `ORCH_OP_QUERY_TRACE_RING` follows the `ORCH_OP_QUERY_SENTINEL_LOG` pattern — **no new IPC endpoint** needed (the ring lives in orch).

**Commands:**
- `sottrace` — dump recent entries across all rings (snapshot).
- `sottrace on` / `sottrace off` — toggle the live serial stream (`g_trace_live`).
- *(stretch, optional in v0)* `sottrace <pid>` — filter the dump to one `fake_pid`.

Add `sottrace` to `demo_commands[]` (`src/sotshell/main.c`) for automatic smoke coverage.

## Output format

Serial / dump line per event (one complete printf, `\n`-terminated, greppable with `LC_ALL=C grep -a`):

```
[sottrace] seq=<n> pid=<fake_pid> ENTER  sys=<sysno> args=<a0,a1,a2,a3,a4,a5> rip=0x<rip>
[sottrace] seq=<n> pid=<fake_pid> EXIT   sys=<sysno> ret=<ret> rip=0x<rip>
[sottrace] seq=<n> pid=<fake_pid> TIER   <old>-><new> functor=<f>
[sottrace] seq=<n> pid=<fake_pid> HONEY  path=<...>
[sottrace] seq=<n> pid=<sys>      DNS    <domain> -> <ip>
```

A summary gate line for automated grep: `[sottrace] ok · <N> events · <M> syscalls · <K> tier`.

## Error / overflow handling

- **Ring overflow:** snap-forward; loss visible via the `head_seq` gap (reported by the consumer, e.g. `[sottrace] (lost <D> events)`).
- **Unknown / out-of-range kind:** `trace_emit` guards the kind ceiling and returns without writing (mirror `event_bus.c:41`).
- **Serial budget on query:** the snapshot handler caps MR words per reply and paginates; it never overruns the IPC buffer.
- **Slot out of range:** `trace_emit` clamps `slot_index` to `[0, SOTBOX_MAX_SLOTS)` and routes anything else to `g_trace_sys_ring`.

## Testing / success criteria

1. **Regression-delta 0** with live OFF: a normal demo boot reaches clean **POWEROFF** and its serial output is unchanged vs the parent commit (no new lines while `g_trace_live=0`).
2. **Snapshot works:** `sottrace` after running a known program shows that program's syscalls **with args and ret**; emits the gate line `[sottrace] ok · N events · M syscalls · K tier`.
3. **Tier transition visible:** a write/connect that escalates trust shows a `TIER` line with the correct `old->new`.
4. **Deception visible:** reading a honey file shows a `HONEY` line (proves the new producer is wired); a honey-domain lookup shows a `DNS` line.
5. **Mid-fault safety — structural:** code review confirms `trace_emit_*` calls nothing blocking (no printf/malloc/lock/`seL4_Call`/WAL).
6. **Mid-fault safety — behavioral:** a boot with live tracing ON over a syscall-heavy program still reaches clean POWEROFF (no deadlock, no hang).
7. **Loss is visible:** under a flood, the consumer reports a non-silent `(lost D events)` rather than appearing complete.

All boots judged by **regression-delta vs parent**, not absolute-green (deep boot gates don't fire in this sandbox). Serial grepped with `LC_ALL=C grep -a`.

## File map (created / modified)

**Create:**
- `include/sottrace/trace.h` — `sottrace_ring_t`, `trace_emit_enter/exit/tier/honey/dns`, `sottrace_drain`, `sottrace_query_*`, `g_trace_live` extern.
- `src/sottrace/trace.c` — rings (`g_trace_rings[8]` + `g_trace_sys_ring`), the emit bodies, the drain, the global `seq`.
- `src/sottrace/query.c` (or fold into trace.c) — `ORCH_OP_QUERY_TRACE_RING` serialization helper.
- `src/sottrace/CMakeLists.txt` — `sotos-sottrace` static lib (mirror `src/sotguard/CMakeLists.txt`).

**Modify:**
- `include/sotguard/event.h` — new kinds + `syscall`/`tier` union arms.
- `src/sotguard/event_bus.c:41` — raise the kind-validity ceiling.
- `src/lucas/fault_loop.c` — enter (@~158) + exit (@302) hooks; ring reset in `lucas_fault_loop_reset_slot`.
- `src/lucas/functor.c` — tier hook in `lucas_set_tier`.
- `src/lucas/backends_static.c` — honey-read producer.
- `src/sotnet/dns.c` — DNS trace emit.
- `src/orch/fault_loop.c` — gated pre-Recv drain.
- `src/orch/main.c` — opcode dispatch for `ORCH_OP_QUERY_TRACE_RING`; (the outer-loop drain @604 is the secondary/post-exit path).
- `include/orch/proto.h` — `ORCH_OP_QUERY_TRACE_RING`.
- `src/sotshell/main.c` — `sottrace` command(s) + `demo_commands[]` entry.
- top-level `CMakeLists.txt` — add `src/sottrace` and link `sotos-sottrace` into orch + lucas.

## v1 backlog (explicitly deferred)

- Cross-vspace SHM live-tail consumer (read-only mapping into sotShell).
- TSC-based per-syscall latency.
- Expression filter language (path/fd/policy/subsys, predicates).
- Full deception set: `MIRROR_DROP` at the 4 `backends_sotfs.c` `is_shadow` gates, `PHANTOM_REDIRECT` at `persona_dispatch` (`src/net-phantom/personae.c:171`).
- Deferred-syscall true-exit pairing (record the real exit at the wait4/recv wakeup-send site).
- Optional `CONFIG_SOTOS_TRACE` compile toggle (mirror the `KernelLucasFsTrace` / `include/lucas/fs_trace.h` gated-macro pipeline).
