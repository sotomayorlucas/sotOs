# OBSD-δ · pledge() templates · research memo

Status · research / design extension. The OBSD-δ kernel-side scaffolding has
landed (per-sotBox `pledge` uint64, dispatcher gate, `SENTINEL_EV_PLEDGE_VIOLATION`
event, four legacy templates in `include/lucas/pledge.h`). This memo proposes the
next iteration · a broader class table, named operator-facing templates, and a
phased integration plan (δ-1 .. δ-4) that surfaces pledge as a first-class
operator concern rather than an internal hardening knob.

Zero code impact. Smoke 42/42 before and after.

## 1. Goal

Add OpenBSD-style **operation-class capability restriction** to sotOs at the
sotBox boundary. The operator (or the sotBox's parent at spawn time) declares
the minimal set of operation classes a sotBox may perform; any later attempt
outside that set is intercepted by the LUCAS dispatcher, recorded against the
sotBox, and surfaced to the sentinel. Pledge is the *intent contract*; seL4
caps and tier-promotion are the *enforcement and response*.

## 2. Background

OpenBSD's `pledge(2)` lets a process irreversibly narrow itself to a
comma-separated string of "promise" classes · `"stdio"`, `"rpath"`, `"wpath"`,
`"inet"`, `"proc"`, `"exec"`, `"tty"`, etc. After the call, any syscall outside
those classes terminates the process with `SIGABRT`. The contract is monotonic:
a process may shed promises but never reacquire them.

seL4 capabilities and pledge are **complementary, not redundant**. seL4 caps
are *object-grained* (this exact endpoint, this exact frame, this CNode slot).
Pledge is *operation-class-grained* (the family of system-call shapes a process
ever issues). A sotBox may legitimately hold a write-capable VFS cap and yet
have shed `wpath` because, after init, it never intends to write. Pledge thus
guards the **temporal narrowing** that seL4's static cap structure cannot
express. Layered defense.

In sotOs the semantics also differ from OpenBSD: a violation is **not** a kill.
It promotes the sotBox to Tier 1 (ghost mode), synthesises a successful
no-effect return, and emits `SENTINEL_EV_PLEDGE_VIOLATION` · the binary
observes its op as "succeeded" while the operator sees the audit line.

## 3. Proposed pledge classes for sotOs

Bitmask in a single uint64. Existing bits 0..8 are preserved; bits 9..11 are
new. `PLEDGE_ALL = ~0` is the default for un-pledged sotBoxes.

| bit | class            | LUCAS syscalls (Linux nrs)                       | seL4 cap ops gated                | rationale |
|-----|------------------|--------------------------------------------------|-----------------------------------|-----------|
| 0   | `PLEDGE_STDIO`   | read/write/close/lseek/fstat (0,1,3,8,5)         | EP `Send`/`Recv` on stdio EPs     | every interactive process needs this |
| 1   | `PLEDGE_RPATH`   | openat O_RDONLY, stat, readlink, getdents (257,4,89,217) | sotFS `STO_OP_GET`              | read-side VFS surface |
| 2   | `PLEDGE_WPATH`   | openat O_WRONLY\|O_RDWR, unlink, mkdir, rmdir (257,87,83,84) | sotFS `STO_OP_PUT`/`DEL`     | write-side VFS surface |
| 3   | `PLEDGE_INET`    | socket(AF_INET), connect, bind, sendto (41,42,49,44) | sotNet send/recv endpoints     | outbound/inbound network |
| 4   | `PLEDGE_UNIX`    | socket(AF_UNIX), connect, bind                   | LUCAS-local SHM EPs               | sibling-IPC without inet |
| 5   | `PLEDGE_PROC`    | fork, wait4, kill (57,61,62)                     | orch `ORCH_OP_FORK`               | spawning children |
| 6   | `PLEDGE_EXEC`    | execve (59)                                      | orch `ORCH_OP_EXECVE`             | program replacement (separate from PROC so daemons can fork but not exec) |
| 7   | `PLEDGE_FATTR`   | chmod, chown, fchmod, fchown (90,92,91,93)       | sotFS metadata ops                | metadata-only mutation |
| 8   | `PLEDGE_VMINFO`  | mmap, mprotect, munmap (9,10,11)                 | seL4 VSpace `Page_Map`/`Unmap`    | address-space mutation |
| 9   | `PLEDGE_TTY`     | ioctl(TIOCGWINSZ/TCSETS), pty pair ops           | `/dev/p` PTY VFS backend          | terminal-shaped I/O (L10) |
| 10  | `PLEDGE_LUCAS`   | LUCAS-private syscalls (sotinfo, tier query)     | LUCAS-only EPs                    | introspection without leaking real syscalls |
| 11  | `PLEDGE_SOTFS`   | curvature query, plant, ghost mount              | sotFS-θ rule-set EPs              | deception-tier reads only (Tier 2 honey-fs) |

`pledge_category(sysno)` returning 0 means *uncategorised* · the syscall is
passed through to preserve forward compatibility during rollout. The class
table grows by adding bits, never by repurposing them.

## 4. Template profiles

Named templates that `sotbox-spawn` (and a future sotShell `pledge` command)
can apply by symbolic name. Operator never types raw bitmasks in the happy
path.

| template            | classes                                                      | use case |
|---------------------|--------------------------------------------------------------|----------|
| `T_TRUSTED_ROOT`    | `PLEDGE_ALL`                                                 | orch, sentinel, root · no restriction |
| `T_SHELL`           | STDIO \| RPATH \| WPATH \| PROC \| EXEC \| TTY              | sotShell, busybox sh · full shell-shape surface |
| `T_DAEMON_NETWORK`  | STDIO \| INET \| RPATH                                       | sotNet stub daemons, DNS responder · read config, talk network, never write disk |
| `T_HONEY_TARGET`    | STDIO \| RPATH                                               | Tier 2 / honey-content readers · any write attempt promotes to Tier 1 immediately, sentinel logs the lure trigger |
| `T_PYTHON_SANDBOX`  | STDIO \| RPATH \| VMINFO                                     | L11 CPython under LUCAS · script interpreter that may mmap but must not exec or write disk |
| `T_COMPUTE_ONLY`    | STDIO \| RPATH                                               | pure transforms (cat, grep, hash) · legacy alias of `PLEDGE_TEMPLATE_COMPUTE_ONLY` |
| `T_PIPELINE_STAGE`  | STDIO \| RPATH \| PROC \| VMINFO                             | shell-pipeline component · may fork siblings but may not exec foreign code |
| `T_NET_CLIENT`      | STDIO \| RPATH \| INET \| VMINFO                             | curl/wget-shape clients · read certs, mmap libs, talk network |

Templates are static constants in `include/lucas/pledge.h` (mirroring the four
that already ship). They are *recommendations*; an auditor may approve a
narrower mask per binary.

## 5. Integration plan

OBSD-δ has shipped phase 0 (mask storage + dispatcher gate + sentinel event).
The phased work below promotes it from internal hardening to operator
contract.

- **δ-1 · syscall surface.** Add a LUCAS-private `lucas_sys_pledge(promise_str)`
  that parses a comma-separated promise string (`"stdio,rpath"`) into a uint64
  mask and `AND`s it into `st->pledge`. Monotonic narrowing only. Called by
  libc-shim init or explicitly by the binary. Existing dispatcher gate already
  honours the field.

- **δ-2 · enforcement audit.** The dispatcher already emits
  `SENTINEL_EV_PLEDGE_VIOLATION` (proto.h:44). Extend the sentinel to keep a
  per-sotBox violation histogram (sysno → count) and surface it via
  `orch_status_entry_t.pledge_violations` (already present, currently a flat
  counter). No protocol break · sentinel reads the existing field and adds an
  internal hash.

- **δ-3 · sotShell `pledge` command.** `pledge <pid> <template>` narrows a
  running sotBox at the operator console. Useful for demos and incident
  response · "this thing is acting weird, drop it to `T_HONEY_TARGET` and see
  what trips first." Implementation: new `ORCH_OP_PLEDGE_NARROW` (next free
  op-code, see proto.h ORCH_OP table). MR(0)=pid, MR(1..)=mask. Orch ANDs into
  the slot.

- **δ-4 · spawn-time template enforcement.** `orch_spawn_msg_t.pledge` is
  already wired (proto.h:121) · pass a template constant at spawn and the
  child inherits irrevocably. Extend `sotbox-spawn` (root and sotShell paths)
  to accept `--pledge T_HONEY_TARGET` style flags. Default remains `PLEDGE_ALL`
  for backwards compatibility while the template catalogue stabilises.

## 6. Risks & open questions

- **Performance.** A single `uint64_t` mask AND + branch per syscall is one
  L1-resident load and a predictable not-taken branch in the common case
  (`pledge == PLEDGE_ALL` shortcuts the whole gate, see dispatch.c:152). No
  measurable cliff. Cost rises only if `pledge_category()` grows a deep switch
  · keep it a flat jump table.

- **Interaction with tier model.** Orthogonal. Pledge expresses *intent*
  (which classes this sotBox ever uses); tier (0/1/2) expresses *response
  category* (pass-through / ghost / honey). A pledge violation is one of
  several Tier 0→1 promotion triggers · sotFS-θ curvature anomalies and
  sotNet-δ pre-commit checks are others. Pledge does not replace tier; it
  feeds it.

- **Init-phase privilege window.** musl and CPython init code touch syscalls
  (e.g. brk, set_tid_address, arch_prctl) that don't fit neatly into a
  user-facing promise. Two options: (a) shadow phase · `PLEDGE_ALL` until the
  binary's first explicit `pledge()` call, matching OpenBSD semantics, or
  (b) leave the relevant sysnos uncategorised so `pledge_category()` returns
  0 (currently the rollout posture). Recommendation: keep (b) for now;
  migrate to (a) once a libc-shim mediates init.

- **Promise string parser size.** A small fixed table (`{"stdio", STDIO}, ...`)
  in `lucas_sys_pledge` keeps the parser at < 1 KiB code · acceptable. No
  dynamic allocation; tokens bounded by a 64-byte input buffer.

- **Reversibility.** OpenBSD pledge is strictly monotonic; sotOs ought to
  match. The δ-3 sotShell command can only *narrow*, never widen. Operator
  may always kill the sotBox and respawn with a different template.

## 7. Verification target

Future smoke check (one line in `scripts/smoke-l1-l8.sh`, candidate L12 or
OBSD-δ-dedicated suite):

```
OBSD-δ·pledge-violation:\[sentinel\] pid=. PLEDGE violation
```

Triggered by spawning a sotBox under `T_HONEY_TARGET` and having it attempt
`openat(... O_WRONLY ...)` · `WPATH` not in mask → dispatcher logs `[pledge]
... violated`, sends `SENTINEL_EV_PLEDGE_VIOLATION`, sentinel prints the
matching line, sotBox is promoted to Tier 1 and silently no-ops the write.

Smoke baseline: **42/42 before this memo, 42/42 after.** Zero code touched.
