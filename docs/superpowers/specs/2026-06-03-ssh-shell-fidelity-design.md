# SSH honey-shell fidelity — design

**Goal:** make the v0.84 SSH busybox honey shell credible for attacker recon —
`ls` lists a realistic FS, common recon applets (`id`/`uname`/`whoami`/`ps`…)
resolve, and pipes/redirections (`cat x | grep y`, `cmd > file`) work — without
weakening Tier-2 containment.

## Empirical baseline (probe over real ssh, v0.84.1)

Works: `cd`, `pwd`, `echo $((..))`, `cat FILE` (honey), `busybox id`, write-deny.
Broken:
- `ls`, `ls -la /` → `ls: .: No such file or directory` / `ls: /: No such…`
- `id`, `uname -a`, `ps`, `hostname`, `whoami` → `sh: X: not found`
- `cat /etc/passwd | grep root` → empty (pipe delivers nothing)

Root causes:
- `/` is NOT a static-VFS entry → `stat("/")` ENOENT; LUCAS has **no `cwd`** →
  `.`/relative paths always resolve from `/` → `open(".")` ENOENT.
  (`op_getdents` already enumerates direct children correctly.)
- Only a handful of `/bin/*` applet stubs exist → busybox PATH lookup fails for
  the rest (multi-call busybox needs `/bin/<applet>` to resolve a bare name).
- Pipe data flow across the real-fork honey-shell subtree is unverified.

## Components

### 1. `ls` / directory listing + cwd
- Add a `/` root DT_DIR entry to every static profile (alpine/ubuntu/honey).
- Add `char cwd[256]` to `lucas_state` (default "/"). `chdir`/`fchdir` validate
  the target dir against the VFS and store the normalized absolute path;
  inherited by fork via `*child=*parent`; execve preserves it.
- Relative/`.`/`..` path resolution: a `lucas_resolve_cwd(st, in, out)` helper
  prefixes `cwd` for non-absolute paths and collapses `.`/`..`/`//`; wire it
  into the open/stat/openat/access/getdents entry paths.
- Enrich the honey tree (credible recon surface): `/root/.bash_history` (juicy
  internal-looking commands), `/var/log` + `/var/log/auth.log`, `/tmp`,
  `/home/admin/.ssh` dir. Read-only honey (Tier-2 reads already allowed).

### 2. Recon applet stubs (+ minimal /proc)
- Add `/bin/*` and `/usr/bin/*` stubs (→ `bin_busybox_stub`) for the common set:
  `id uname whoami hostname w env date head tail wc find du df free mount ps
  netstat ls grep cat echo printf test true false mkdir touch rm cp mv`.
- `id/uname/whoami/hostname/date/env/head/tail/wc` work fully (syscall / passwd
  / hostname / file reads).
- `ps/netstat/mount/df/free` read `/proc`,`/sys`; add minimal honey `/proc`
  files (`/proc/mounts`, `/proc/net/tcp`, `/proc/loadavg`, `/proc/uptime`,
  `/proc/stat`) so output is partial-but-plausible. Full `/proc/<pid>` table is
  OUT of scope (ps shows a short, static-ish list or a benign error).

### 3. Pipes + redirections
- Diagnose why `cat | grep` yields nothing on the real-fork subtree (suspect
  dup2-onto-pipe-end + both-ends-real-fork + pipe readiness over the nested
  fault loop). Fix so a pipeline streams end-to-end.
- `cmd > /tmp/x` then `cat /tmp/x`: writes under a writable honey path (e.g.
  `/tmp` via sotfs) succeed; writes to read-only static paths (`/`, `/etc`) stay
  denied (Permission denied) — preserves the containment narrative.

## Out of scope
Full `/proc/<pid>` process table; general writable FS (Tier-2 contains);
symlinks; `top`/interactive TUIs; SIGWINCH/resize fidelity.

## Verification
Extend the gate (`tools/ssh-shell-fidelity-gate.sh`) — a real `ssh -tt` runs
`ls /`, `ls -la /etc`, `id`, `uname -a`, `whoami`, `cd /tmp && pwd`,
`cat /etc/passwd | grep root`, `echo X > /tmp/p && cat /tmp/p`, `exit` and
asserts: directory listings non-empty + contain known names, applet output
present, pipe output present, write-to-/etc still denied, zero MAC/cap faults,
clean teardown.

## Execution
Three components, each its own commit + boot-gate (one QEMU at a time):
C1 ls/cwd → C2 applets+/proc → C3 pipes. Super-PR v0.85.0-ssh-shell-fidelity.
