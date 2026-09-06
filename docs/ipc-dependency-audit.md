# sotOs IPC Dependency Audit

Date: 2026-06-29
Scope: Operability Phase A baseline for service dependencies, blocking behavior,
backpressure, and reaping safety.

This file is intentionally operational. It is not a design wish-list; it records
the dependency shape that must stay visible while Phase A hardens lifecycle,
resource accounting, trace behavior, and egress policy. When a service adds a
new synchronous call, the row here must be updated with the blocking and reaping
impact.

## Service Dependency Matrix

| Service | Calls / Owns | May Block On | Timeout / Backpressure | Reaping Impact |
| --- | --- | --- | --- | --- |
| `orch` | owns sotbox table, lifecycle transitions, arenas, status replies, fault dispatch | seL4 fault receives, guest reply caps, spawn/reap paths, selected service calls | must not wait indefinitely on guest-controlled progress; long live gates report blocked by environment instead of false fail | must be able to enter `reaping`, revoke arena authority, and publish `reaped` without waiting for trace, egress, compositor, or a guest |
| `LucAs` | owns Linux ABI handlers, guest fd tables, VFS/syscall mediation, synthetic sockets | VFS backend, sotnet path, procd thread/process announcements, guest memory copy faults | syscall handlers must return Linux-like errors or park only through explicit lifecycle states | guest wait states must be traceable; forced teardown must clean parked reply caps and child thread mirrors |
| `sottrace` | owns trace ring publication, lifecycle/resource visibility, trace unit invariants | ring capacity and consumers/exporters | overflow is reported and counted; critical lifecycle events must not silently disappear | trace publication must not be a synchronous prerequisite for arena revoke or slot free |
| `sotnet/net-synth` | owns synthetic network replies, redirects, DNS/TCP facade, per-pid redirect counts | DNS/TCP synth state, handler policy, optional live egress path | hostile-tier egress is denied or synthesized by default; real egress requires explicit policy | network handlers must not stop `sotbox_destroy()` from revoking a sotbox |
| `sotfs/vfs` | owns filesystem namespace, session overlays, lazy mmap handles, VFS backend handles | sotfs locks/tables, backend handle pools, caller-context tagging | containment failures are source-gated; backend pool exhaustion must surface as bounded errors | open VFS handles and lazy regions must be released during destroy or accounted as residual metadata |
| `compositor` | owns display/window mediation and Wayland-facing resources | guest clients, shared-memory pools, event queues | display degradation must be local; shm pools are force-freed by owner on destroy | compositor stalls must not prevent quarantine or arena revoke |
| `policy/egress` | owns the future policy decision point for external traffic; current baseline is deny/synth by tier | policy lookup, optional live gateway, DNS allowlist/cache | default hostile behavior is No-Net/SimNet; LiveNet is opt-in and rate-limited | policy/egress decisions must not block reaping or the global kill switch |
| `procd` | owns process/thread shadow state and wait semantics | process table slots, thread-exit announcements, waiters | LucAs announcements are best-effort on teardown; failures are logged, not fatal | procd failure must not keep a sotbox alive after orch starts reaping |
| `sotshell` | owns operator status/replay surface and ORCH_OP_QUERY_STATUS display | orch status replies, trace/status formatting | query output is compact and status helpers are centralized | operator UI failure must not affect lifecycle state or resource reclamation |

## Blocking Rules

- ORCH_NO_GUEST_INDEFINITE_WAIT: orch must not hold teardown progress hostage to
  a guest reply, guest fd, guest thread, or guest memory copy.
- TRACE_BACKPRESSURE_NONBLOCKING_REAP: trace overflow/backpressure may drop,
  count, sample, or degrade non-critical events, but it must not block reaping.
- EGRESS_DOES_NOT_BLOCK_REAP: DNS, TCP, UDP, synthetic redirects, and future live
  gateway policy must be interruptible from the point of view of sotbox reclaim.
- COMPOSITOR_DOES_NOT_BLOCK_QUARANTINE: display queues, wl_shm pools, and window
  clients must degrade locally and cannot prevent quarantine or destroy.
- LIVE_GATES_BLOCKED_NOT_FAIL: boot/live gates that need KVM, packet capture, or
  host networking must report BLOCKED when the host lacks support, not FAIL.
- REAPING_HAS_NO_SYNCHRONOUS_TRACE_DEPENDENCY: `sotbox_destroy()` may emit trace
  or logs, but revocation must not depend on a trace consumer making progress.

## Reaping Safety

The current safe path is: lifecycle enters `reaping`, high-level owned resources
are released, parked reply-cap mirrors and child thread mirrors are cleaned, the
arena is revoked, critical residual counters are sampled, lifecycle enters
`reaped`, and the slot can be freed.

Critical residuals for Phase A are `reply_caps`, `threads`, and
`arena_attached`. They are authority-bearing or authority-adjacent mirrors.
Other counters such as `open_fds`, VFS handles, socket fd metadata, and lazy
region metadata remain useful forensic signals, but they are not yet strict
post-reap failure conditions unless a slice promotes them.

The mandatory reaping property is that no service call outside orch can keep the
arena attached or keep a runnable thread/reply-cap mirror alive after destroy
starts.

## Failure And Degradation Modes

- Trace saturation: count and report overflow; preserve lifecycle-critical
  events where possible; never wait for a consumer before reaping.
- Egress slowness: return synthetic timeout/deny behavior or cut the session by
  policy; do not let a live gateway hang slot cleanup.
- VFS pool exhaustion: surface bounded Linux-like errors and keep caller context
  tagging intact; release open handles on destroy.
- Compositor stalls: force-free owned shm pools and keep quarantine/reap paths
  available.
- procd announce failure: log best-effort failure and continue lifecycle
  teardown.
- Missing live-gate host support: return BLOCKED with a concrete reason.

## Source Anchors

- `src/orch/fault_loop.c`: fault dispatch, exit/reap paths, reply-cap cleanup.
- `src/orch/sotbox_table.c`: sotbox lifecycle, resource snapshots, destroy/reap
  sequencing, critical residual warning.
- `src/orch/main.c`: operator status request paths and session teardown entry.
- `src/lucas/handlers_net.c`: synthetic socket and SCM_RIGHTS containment paths.
- `src/lucas/handlers_fs.c`: VFS syscall mediation and caller-context mutation.
- `src/sottrace/trace.c`: trace ring publication, overflow, and unit-tested
  loss reporting.
- `src/sotshell/main.c`: operator startup and console loops.
- `src/sotshell/dispatch.c`: command routing through the shared catalog.
- `src/sotshell/commands_process.c`: operator-visible process/resource status.
- `src/sotshell/commands_observe.c`: trace, live monitor and incident replies.
- `src/sotshell/commands_network.c`: network flows, DNS and synthetic profiles.
- `src/sotshell/commands_system.c`: system requests and delegated workloads.
- `src/sotshell/spawn.c`: complete spawn request transport; caller-owned policy.
