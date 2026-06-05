# Linux-ABI deception — design + state (2026-06-05)

The LUCAS Linux-syscall interceptor presents a credible Linux to an attacker.
"Blindar el ABI" = close the syscall gaps that (a) leak the honeypot (ENOSYS
under strace) or (b) crash real tooling, while keeping side effects contained.

## Core principle
A real Linux almost never returns `ENOSYS` for a common syscall. Each handler
returns what a real (root-on-a-locked-down-box) kernel would. The blanket
unknown-syscall default **stays ENOSYS on purpose** — libc probes
`statx`/`faccessat2`/`clone3` expecting ENOSYS to trigger their fallbacks.

**Invariant (gated): a full honey-shell session has ZERO ENOSYS leaks.**

## Tiers (src/lucas/handlers_abi.c + dispatch.c · v0.93 #264)
- **Tier 1 · file mutations** — mkdir/mkdirat/rmdir (sotfs-backed), rename(at/2),
  chmod/fchmodat, chown/lchown/fchownat, symlink(at), link(at), truncate,
  utime(s)/futimesat, faccessat(2). "Accept" (root would succeed), contained;
  chmod logs a `[+x EXECUTABLE]` tell.
- **Tier 2 · modern-binary compat** — prctl, clone3(→clone), setres*id/setre*id/
  setfs*id/setgroups, getres*id, membarrier, flock. (statx/waitid/recvmmsg/
  timerfd/signalfd/inotify intentionally ENOSYS → libc fallback, or an inert fd
  would risk a poll-loop hang.)
- **Tier 3 · capture attacker behavior** — init_module/finit_module (ROOTKIT),
  mount/umount2/chroot/pivot_root, setxattr/getxattr, bpf/perf_event_open/keyctl,
  sethostname/reboot/settimeofday/clock_settime/adjtimex. Each logs
  `[abi-capture]` + returns a believable `-EPERM`. Already structured via
  `trace_emit_enter` (every syscall) → sottrace.
- **Tier 4 · /proc recon** (backends_proc.c) — self/maps + self/status
  (TracerPid:0) pre-existed; added cmdline, filesystems, stat, sys/kernel/*,
  self/{environ,stat,statm}; then (v0.96) modules (no rootkit), sys/kernel/
  tainted=0, yama/ptrace_scope=1, swaps, diskstats, net/{route,dev,udp},
  key-users, sys/{net,vm}/*. All persona-consistent (Ubuntu 20.04 /
  5.15.0-72-generic / prod-db-01 DB server).
- **vfork (58) → fork** + realistic root PATH (`/usr/local/sbin:...:/sbin:/bin`)
  + ~40 honey-shell applets (chmod/ln/mv/rm/sed/awk/insmod/chroot/setcap/...).

## statx (v0.95 #266)
Path-based AT_FDCWD `statx` implemented (handlers_fs.c) by reusing the VFS stat +
translating `lx_stat → struct statx` (STATX_BASIC_STATS). Removes the
`statx = -1 ENOSYS` strace tell for modern coreutils + CPython. fd/AT_EMPTY_PATH
→ ENOSYS so glibc falls back to fstat.

## CPython runs (v0.94 #265) — the heavy arena
python3.12-static (24 MiB ≈ 6000+ frame-cslots) exceeds a regular per-box arena
(8192 cslots / 32 MiB), so `python` never actually ran. Fix: a HEAVY arena that
BORROWS cslots + an on-demand 64 MiB untyped from orch's allocman (returned at
revoke). NO bootstrap change — a permanent reservation shrinks orch's budget, and
a 4 MiB CNode (1<<18) makes the root consume an untyped → its delegation to orch
fails `ensureNoChildren` → orch starves (both tried + rejected). spawn.c routes
ELF > 16 MiB to the heavy arena; `sotbox_arena_revoke` has an `is_heavy` branch.
Operator `python "print(40+2)"` → `42`.

## Gate (v0.95) — `tools/abi-gate.sh`
Boots interactive headless + QMP, types ABI-exercising commands into the bbsh
over the virtio-keyboard (tools/abi-shell-probe.py), asserts: Tier-1 handlers
fire, Tier-3 captures fire, Tier-4 /proc persona, ZERO ENOSYS for the implemented
set, no fault/abort. Keystroke drops are WARN; ENOSYS/fault is hard FAIL.

## Known-flaky note
The full-demo doom-gate (reaching the late `doom` command) is **timing-flaky on
main** (~2/5) — the demo barely fits the ~290s timeout. NOT a regression signal;
the heavy arena is inert without python. Cost a long false-regression hunt; use
the deterministic `python → 42` test for the heavy arena, not the doom-gate.

## NEXT (need interactive validation — deferred from the autonomous pass)
- **F12 toggle** (operator sotShell ⇄ attacker honey shell in the GTK window):
  crux = sotShell reads the UART, not the virtio-keyboard → needs an
  ORCH_OP_GETKEY (sotShell polls orch for keyboard bytes) + F12 interception in
  both shells + fault-loop yield. High regression risk to the v0.91 console;
  validate with QMP F12 + screendump.
- **Attacker python** (honey-shell `python` over SSH): the heavy arena solved the
  resource part, but a fork-child execve can't swap arenas (TCB/CNode live in the
  regular arena). Path: doom-style fresh heavy-box spawn + wire its console_src +
  SHELL ring to the active bbsh (the v0.84 ssh-busybox plumbing). Operator python
  works today via sotShell.
- Lower-value: waitid(→wait4), recvmmsg/sendmmsg, /proc/<pid>/ for non-self,
  errno-realism existence checks on the Tier-1 "accept" mutations.
