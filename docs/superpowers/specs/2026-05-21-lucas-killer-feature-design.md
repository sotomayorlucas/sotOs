# sotOs · killer feature design · sotBox (LUCAS + STAR)

**Date:** 2026-05-21
**Maintainer:** Lucas Sotomayor
**Status:** brainstorming complete, design approved, implementation in progress
**Iteration:** post-v1 (after scaffold, OCC, cap_ext v1, benchmark harness, Isabelle kick-off)

> **Last updated 2026-05-22 · session-end refresh by C4-B.**  All milestone rows and cross-cutting workstream blocks brought into alignment with the 2026-05-22 session commits.

---

## 1. Context

sotOs reached "v1": scaffold, OCC, cap_ext v1, benchmark harness, Isabelle kick-off (T2 reduced proved). The roadmap from this point spans ~9 months across 15 items grouped in 4 phases (close-out, userland, identity, share).

This document defines the **identity-defining "killer feature"** of sotOs (item K in the roadmap, designed out-of-order because it orients earlier-phase decisions). The integrated concept is named **sotBox**: a transactional deception container that wraps any Linux process running on sotOs. A sotBox is the runtime composition of two paired subsystems plus a tier-state machine:

- **LUCAS** (Linux Unified Compatibility Abstraction Subsystem): paravirtualizes Linux syscalls so sotOs can run static Linux ELF binaries unmodified. The OS *appears as Linux* to anything that talks the Linux ABI.
- **STAR** (STO Transactional Anomaly Response): two-tier anomaly response system layered on top. Tier 1 is silent rollback of suspicious operations; Tier 2 escalates to a shadow STO server with hybrid (read-through + COW + sentinel-planted honey) deception state.
- **sotBox tier state**: every running Linux process is in one of three states — Tier 0 (Transparent Pass-Through), Tier 1 (Ghost Mode), Tier 2 (Mirror Phantom). The sentinel transitions a sotBox between tiers based on observed anomalies.

Together: an OS that runs Linux faithfully while a privileged operator (using sotShell, not Linux ABI) sees both the deception and reality.

### The three sotBox tiers

```
  ┌─────────────────────────────────────────────────────────┐
  │  sotBox Tier 0 · Transparent Pass-Through               │
  │  Binary runs unrestricted. STO real-state commits.      │
  └────────────────────────────┬────────────────────────────┘
                               │
                      Sentinel raises anomaly
                               ▼
  ┌─────────────────────────────────────────────────────────┐
  │  sotBox Tier 1 · Ghost Mode (Silent Rollback)           │
  │  Syscalls return synthetic OK; tx aborted post-hoc.     │
  └────────────────────────────┬────────────────────────────┘
                               │
                      Anomaly persistence
                               ▼
  ┌─────────────────────────────────────────────────────────┐
  │  sotBox Tier 2 · Mirror Phantom (Cap Swap)              │
  │  Atomic swap to Shadow STO Server + planted honey.      │
  └─────────────────────────────────────────────────────────┘
```

- **Tier 0 (Transparent Pass-Through)**: the default. The Linux binary executes without restrictions; LUCAS translates its syscalls to real STO operations that commit to real state. No deception, no overhead beyond ABI translation.
- **Tier 1 (Ghost Mode)**: the sentinel has flagged the process. Real STO mutations get aborted via silent rollback; LUCAS responds to the binary with synthetic success codes so it sees an apparently normal world. The process keeps running but its state changes are "ghosted" — never persist.
- **Tier 2 (Mirror Phantom)**: full deception. Sentinel performs the atomic cap swap from the real STO server to the shadow STO server. The binary now operates against a copy-on-write mirror seeded with honey content. Every action is observed and recorded; nothing leaves the sotBox.

### sotinfo display (operator view)

A sotShell operator sees the entire sotBox population and per-process tier state:

```
sotos> sotinfo
sotOs v0.4.2-cap-ext-lucas
─────────────────────────────────────────
kernel        seL4 13.0.0 (verified microkernel · 8.7K LOC)
git rev       <hash> (+ uncommitted)
boot time     2026-05-21 14:00:00 UTC

STO server    pid=2 · 47 tx active, 12K committed all-time
LUCAS         pid=14 · 3 active sotBoxes:
              [sotBox 1042] busybox-sh   → Tier 0 (Pass-Through)
              [sotBox 1051] /bin/cat     → Tier 1 (Ghost Mode · 4 rollbacks)
              [sotBox 1058] python3-expl → Tier 2 (Phantom Mirror · Deceived)
sentinel      pid=18 · 1 active escalation, 4 ghost rollbacks logged

you are NOT on Linux. you are on sotOs.
```

This is **not** a paper-driven document. There is no venue deadline. The project optimizes for engagement, learning, and eventual adoption by cybersecurity teams (red/blue/threat-intel).

## 2. Motivation

- The cap_ext mechanism gives us atomic revoke/mint. Wasted if nothing interesting builds on top.
- A capability-based OS that only sotOs-native apps can run is uninteresting to anyone outside the seL4 community. A capability-based OS that runs *any* Linux binary is interesting to security teams.
- Deception engines exist as Linux user-space tools (canaries, honeyfiles), but **deception built into the OS at the capability level** is novel.
- Adoption story: "drop your suspicious binary onto sotOs, run it, watch the sentinel detect, log, deceive". Demoable.

## 3. Non-goals (explicit scope limits)

- Not a full Linux kernel replacement. Subset of syscalls (~55 in v1). Networking out of scope v1.
- Not a multi-tenant cloud OS. Single-machine focus.
- No real-time guarantees. Deception engine has variable latency.
- No formal claim of "Linux indistinguishable". A determined attacker probing for VM detection can probably tell. We aim for "convincing under normal interaction".
- No backward compatibility with sotX (the prior project).

## 4. Killer feature framing · the sotBox

Every Linux process running on sotOs is, by construction, a **sotBox**. The sotBox starts in Tier 0 and may be promoted to Tier 1 or Tier 2 by the sentinel; demotion is L4+ work and tied to forensic policy. The tiers are defined in Section 1; here we re-state from the binary's perspective:

**sotBox Tier 0 (Transparent Pass-Through · default)**: LUCAS translates syscalls; real STO mutations commit; the binary observes a normal Linux world.

**sotBox Tier 1 (Ghost Mode · silent rollback)**: sentinel has raised an anomaly. The most recent STO transaction is aborted, derived caps revoked, but LUCAS returns synthetic success to the binary. The binary keeps running with the illusion of effects.

**sotBox Tier 2 (Mirror Phantom · cap swap + shadow + honey)**: cumulative anomaly threshold reached. Sentinel atomically swaps the sotBox's STO cap from real to shadow. The binary now operates against a copy-on-write mirror seeded with sentinel-planted honey content. Every action is observed; nothing leaves the sotBox.

**Asymmetry property**: a process inside its own sotBox cannot tell which tier it is in (Tier 0 looks identical to Tier 1 looks identical to Tier 2 from the Linux ABI's perspective). A sotShell operator (sotOs-native, IPC direct to sotos-status) sees every sotBox and its current tier.

## 5. LUCAS architecture

### 5.1 Process layout

```
┌─────────────────────────────────────────────────┐
│  Linux ELF (busybox sh, /bin/cat, hello, etc.)  │
│  · runs as a normal seL4 user process           │
│  · no awareness of being on sotOs               │
│  · executes `syscall` instruction normally      │
└──────────────────────┬──────────────────────────┘
                       │ undef-instruction fault
                       │ (syscall isn't kernel-allowed
                       │  from this TCB config)
                       ▼
┌─────────────────────────────────────────────────┐
│  fault endpoint (configured per-client TCB)     │
│  · seL4 routes faults here                      │
│  · cap held by LUCAS companion of this client   │
└──────────────────────┬──────────────────────────┘
                       │ seL4_Recv on fault endpoint
                       ▼
┌─────────────────────────────────────────────────┐
│  LUCAS companion (one per Linux client)         │
│  ─────────────────────────────────────────────  │
│  • holds: client TCB cap, fault EP, vspace cap  │
│  • state: fd_table, brk_top, mmap regions,      │
│           cwd, fake_pid, uid/gid, sig handlers  │
│  • on fault:                                    │
│     1. read client regs (TCB_ReadRegisters)     │
│     2. RAX = syscall_nr, RDI/.. = args          │
│     3. dispatch → handle_open / handle_read /...│
│     4. handler may issue STO IPC + VFS ops      │
│     5. set RAX = return, TCB_WriteRegisters     │
│     6. seL4_Reply → client resumes              │
└──────────────────────┬──────────────────────────┘
                       │ STO IPC calls (swappable to shadow)
                       ▼
┌─────────────────────────────────────────────────┐
│  real STO server (existing, unchanged)          │
│  · LUCAS companion is just another client       │
│  · per-companion badge = per-Linux-app identity │
└─────────────────────────────────────────────────┘

Above all sits:

┌─────────────────────────────────────────────────┐
│  lucas-orchestrator (singleton service)         │
│  · process table (pids, ppid, state)            │
│  · process groups, sessions                     │
│  · pending signals queue                        │
│  · responds to SPAWN/FORK/EXECVE/EXIT/WAIT/KILL │
└─────────────────────────────────────────────────┘
```

### 5.2 Syscall trap mechanism

Linux ELFs execute the `syscall` instruction unmodified. The client TCB is configured such that this instruction generates an undefined-instruction fault. seL4 routes the fault to the fault endpoint held by the companion. The companion handles it as a Linux syscall emulation, modifies the client's registers, and resumes via `seL4_Reply`.

This is the same model used by user-mode Linux and qemu user-mode. Benefits: zero modification to Linux binaries; no patching; no relinking; no in-kernel emulation.

### 5.3 Capability map

| Holder | Capabilities |
|---|---|
| `lucas-orchestrator` | TCB caps of all companions and clients; vspace caps of all clients; fault EP caps; notification caps to all companions; CSpace authority for new allocations |
| `LUCAS companion N` | Client's TCB cap; client's vspace cap; client's fault EP; IPC endpoint to orchestrator; STO session cap (swappable atomically by sentinel) |
| `Linux client N` (the ELF) | None explicit. CSpace is empty from the Linux perspective. All "syscalls" pass through fault → companion. |

The third row is the deception property in a nutshell: **the Linux client never learns the capability model exists**.

## 6. LUCAS components

### 6.1 LUCAS loader

Invoked by `lucas-launcher` (or by the orchestrator during execve) to load a static Linux ELF into a client vspace.

```
load_linux_elf(elf_bytes, &client) {
    1. parse_elf_header: validate (x86_64, ET_EXEC or static ET_DYN, no PT_INTERP).
    2. allocate TCB + CSpace + VSpace + IPC buffer.
    3. for each PT_LOAD segment:
        - alloc frames for segment size.
        - map frames at p_vaddr in client VSpace.
        - copy segment data, zero the bss tail.
    4. set up initial stack (64KB):
        - push argv strings, envp strings, auxv, alignment.
    5. configure_tcb:
        - RIP = e_entry, RSP = stack top.
        - bind fault endpoint cap.
    6. return client TCB cap.
}
```

### 6.2 LUCAS companion

One process per Linux client. Pseudocode:

```c
typedef struct lucas_state {
    seL4_CPtr   client_tcb;
    seL4_CPtr   client_vspace;
    seL4_CPtr   fault_ep;
    seL4_CPtr   sto_session_ep;   /* STAR can swap this atomically */

    int         fd_table[LUCAS_MAX_FDS];
    uintptr_t   brk_base, brk_top;
    uintptr_t   mmap_high_water;
    char        cwd[LUCAS_PATH_MAX];

    pid_t       fake_pid, fake_ppid;
    uid_t       fake_uid, fake_euid, fake_gid, fake_egid;
    mode_t      umask;

    sig_handler signal_handlers[64];
    sigset_t    signal_mask;
    sigset_t    pending_signals;

    vfs_mount_t mount_table[LUCAS_MAX_MOUNTS];

    uint64_t    syscall_count[LUCAS_SYSCALL_TABLE_SIZE]; /* for sentinel feed */
} lucas_state_t;

void companion_main(lucas_state_t *st) {
    while (1) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(st->fault_ep, &badge);

        seL4_UserContext regs;
        seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                sizeof(regs)/sizeof(seL4_Word), &regs);

        uint64_t sysno = regs.rax;
        uint64_t args[6] = {regs.rdi, regs.rsi, regs.rdx,
                            regs.r10, regs.r8,  regs.r9};
        int64_t ret = dispatch_syscall(st, sysno, args);

        regs.rax = (uint64_t)ret;
        regs.rip += 2;  /* past `syscall` */
        seL4_TCB_WriteRegisters(st->client_tcb, true, 0,
                                 sizeof(regs)/sizeof(seL4_Word), &regs);

        deliver_pending_signals_if_any(st);

        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
}
```

### 6.3 Handler subdivision

| File | Syscalls covered |
|---|---|
| `handlers/fs.c` | open, read, write, close, lseek, fstat, stat, access, readlink, getcwd, chdir, getdents64, dup, dup2, dup3, fcntl |
| `handlers/mem.c` | brk, mmap, munmap, mprotect |
| `handlers/proc.c` | getpid, getppid, getuid, geteuid, getgid, getegid, setuid (deny), gettid, uname, sysinfo, gettimeofday, time, clock_gettime, nanosleep, exit, exit_group, sched_yield, umask, arch_prctl |
| `handlers/term.c` | ioctl (TCGETS, TIOCGWINSZ, TIOCSPGRP, FIONREAD) |
| `handlers/sig.c` | rt_sigaction, rt_sigprocmask, rt_sigreturn, kill, tgkill, sigaltstack |
| `handlers/proc_mgmt.c` | clone, fork, vfork, execve, wait4, waitid, setsid, setpgid, getpgid, getpgrp |
| `handlers/ipc.c` | pipe, pipe2, select, poll |

~55 syscalls. Out of scope v1 (return `-ENOSYS` with debug log): sockets, threads, futex, MAP_SHARED, ptrace, eventfd, inotify, capget/capset.

## 7. VFS abstraction

Path-resolved storage backend interface, enabling sotFS integration later:

```c
typedef struct vfs_ops {
    int     (*open)     (void *backend, const char *path, int flags,
                          mode_t mode, void **out_handle);
    int     (*close)    (void *backend, void *handle);
    ssize_t (*read)     (void *backend, void *handle, void *buf,
                          size_t count, off_t *cursor);
    ssize_t (*write)    (void *backend, void *handle, const void *buf,
                          size_t count, off_t *cursor);
    int     (*stat)     (void *backend, const char *path,
                          struct stat *out);
    int     (*getdents) (void *backend, void *handle, void *dirp,
                          size_t count, off_t *cursor);
    int     (*readlink) (void *backend, const char *path, char *buf,
                          size_t size);
    int     (*unlink)   (void *backend, const char *path);
} vfs_ops_t;

typedef struct vfs_mount {
    const char     *prefix;
    const vfs_ops_t *ops;
    void           *backend_state;
} vfs_mount_t;
```

Each companion has a `mount_table[]`. Path resolution uses longest-prefix matching.

### 7.1 v1 backends

- `static_vfs` — hardcoded entries (/etc/passwd, /etc/hostname, /etc/os-release, /proc/version)
- `proc_vfs` — dynamic; queries orchestrator for /proc/<pid>/cmdline, /proc/self/exe
- `dev_vfs` — /dev/null, /dev/zero, /dev/urandom
- `tmpfs_vfs` — writable in-memory bounded (32KB per companion) for /tmp and /home/$USER

### 7.2 v2 (post-LUCAS, when sotFS exists)

- `sto_vfs` — backend talks to a STO_File server via STO_OP_*. Drop-in replacement for any mount. No changes to companion code; just registration of the backend.

## 7.5 Engineering principles for "indistinguishable Linux"

(Added 2026-05-21 after Lucas review.) Real malware analysts and evasion tooling don't `cat /etc/os-release`; they probe ABI corners. The companion must nail these:

**Auxiliary Vector (auxv) at process entry** — the loader's job:
- `AT_PLATFORM` MUST point to the literal string `"x86_64"`. Many runtimes use this for CPU dispatching.
- `AT_RANDOM` MUST be a real 16-byte entropy block (used by glibc/musl for stack canary). NOT a hardcoded value in production; for L1 a fixed test pattern is acceptable but documented as such.
- `AT_CLKTCK` MUST be `100` (Linux's standard USER_HZ). Many time computations cascade from this.
- `AT_PAGESZ` MUST be `4096`.
- `AT_HWCAP`, `AT_HWCAP2`: subset of host CPU features advertised by Linux (e.g., FPU, SSE, AVX). Lying low (no AVX) is safer than lying high.

**TLS setup (`arch_prctl(ARCH_SET_FS, addr)`)** — invisible via `seL4_TCB_SetTLSBase`:
- Linux musl/glibc binaries call this within their first 10 syscalls. Returning `-ENOSYS` crashes them.
- Map directly to `seL4_TCB_SetTLSBase(client_tcb, addr)` and return `0`. The TLS works natively on hardware via seL4 primitives without the binary noticing.

**`/proc/self/maps`** (and `/proc/<pid>/maps`) — dynamic synthesis in `proc_vfs`:
- Read `brk_base/brk_top`, mmap_high_water, mapped ELF segment ranges from `lucas_state_t`.
- Emit text lines in the exact Linux format: `START-END r?xp 00000000 08:01 INODE PATH`.
- Hide every seL4-internal frame (IPC buffers, kernel control structures, the LUCAS companion's own pages). The Linux client must never see them.

**Diagnostic syscalls** — always return plausible, consistent values:
- `sysinfo`: report non-zero memory (e.g. 2 GiB total, 1.5 GiB free) and a plausible load average. Zero values trigger early aborts in some programs.
- `getrlimit`, `prlimit64`: Linux-typical limits (RLIMIT_STACK=8 MiB, RLIMIT_NOFILE=1024, RLIMIT_CORE=0, etc.). Out-of-range values are detection markers.
- `rt_sigprocmask` (L3): allow updates to the per-process mask in `lucas_state_t`. Even if sotOs doesn't deliver real signals, the API must look receptive and successful.

**STAR Tier 2 — psychological deception, not refusal**:
- A rootkit write to `/sbin/init` MUST NOT return `EACCES`/`Permission denied` — that screams sandbox.
- Instead: accept the write into the shadow's COW layer. On the subsequent execve, simulate intermittent Linux-style errors (`EIO` "Input/output error", `EAGAIN` "Resource temporarily unavailable", or a partial write that loses bytes). Attacker blames network/exploit instability and keeps probing while the sentinel records technique.
- Honey-cred reads from `/etc/passwd`/`/etc/shadow` return plausible-looking content; the attacker exfiltrates fakes; sentinel records the exfiltration channel.

## 8. Identity profile · "credible Linux"

LUCAS exposes zero hints of sotOs at the Linux ABI level. Default profile: **Ubuntu 22.04 LTS** (configurable at build time).

| Channel | Returns |
|---|---|
| `uname()` | `sysname="Linux"`, `release="6.1.0"`, `version="#1 SMP PREEMPT_DYNAMIC Wed May 21 2026"`, `machine="x86_64"` |
| `/etc/hostname` | `linux-host` (no sotOs in name) |
| `/proc/version` | `Linux version 6.1.0 (root@buildhost) (gcc) #1 SMP PREEMPT_DYNAMIC Wed May 21 2026` |
| `/etc/os-release` | Ubuntu 22.04 LTS stanza (or other configured profile) |
| `/proc/cpuinfo` | Fake x86_64 CPU, no sotOs mention |
| `/proc/meminfo` | Fake MemTotal/MemFree |

Profile configurable via `lucas-profile.cmake`: `ubuntu-22.04`, `debian-12`, `alpine-3.18`, `rhel-9`.

## 9. sotShell · the truth-revealing shell

sotShell is a sotOs-native shell (item B of the roadmap), **not** running through LUCAS. It speaks IPC directly to a `sotos-status` service. Built-in `sotinfo` command prints reality:

```
sotos> sotinfo
sotOs v0.4.2-cap-ext-lucas
─────────────────────────────────────────
kernel        seL4 13.0.0 (verified microkernel · 8.7K LOC)
git rev       <hash> (+ uncommitted)
boot time     2026-05-21 14:00:00 UTC
uptime        00:23:47

STO server    pid=2 · 47 tx active, 12K committed all-time
LUCAS         pid=14 · 3 companions running:
              [pid 1042] busybox-sh   (uname=Linux/6.1.0, profile=ubuntu-22.04)
              [pid 1051] busybox-ls   (uname=Linux/6.1.0, profile=ubuntu-22.04)
              [pid 1058] /bin/cat     (uname=Linux/6.1.0, profile=alpine-3.18)
sentinel      pid=18 · monitoring 3 procs · 0 escalations to tier 2

you are NOT on Linux. you are on sotOs.
```

The asymmetry: a Linux client can never invoke `sotinfo`. A sotShell operator sees full reality, including which clients are in tier 1 or tier 2.

## 10. Orchestrator (`lucas-orchestrator`)

Singleton service. Acts as the "init" of LUCAS subsystem.

### 10.1 API

| Op | Args | Returns |
|---|---|---|
| `SPAWN` | elf_path, argv, env, ppid | new_pid |
| `FORK` | parent_pid | child_pid |
| `EXECVE` | pid, new_elf_path, argv, env | (no reply; replaces image) |
| `EXIT` | pid, exit_code | (no reply) |
| `WAIT` | parent_pid, target_pid_or_neg1 | (child_pid, exit_code) on event |
| `KILL` | target_pid, signo | 0 or -ESRCH |
| `SETPGID` | pid, pgid | 0 |
| `TCSETPGRP` | fd, pgid | 0 |
| `QUERY` | pid, info_kind | snapshot (used by /proc reads) |
| `STAR_PROMOTE` | pid, shadow_ep | 0 (used by sentinel for tier 2) |
| `STAR_DEMOTE` | pid | 0 (if recovery path exists) |
| `PLANT_HONEY` | pid, path, content | 0 (sentinel-only; overlays VFS) |

### 10.2 Process lifecycle

**Spawn**: lucas-launcher → orchestrator. Allocates pid, calls loader, spawns companion, transfers state. Linux app resumes.

**Fork**: client `fork()` → companion → orchestrator. Orchestrator allocates new TCB+vspace+fault EP; copies all parent frames; spawns new companion with **copy of parent state**; assigns child_pid; registers parent-child link. Both clients resume.

**Execve**: client `execve()` → companion → orchestrator. Orchestrator parses new ELF; unmaps old vspace; maps new segments; resets companion state (preserving fd_table per Linux semantics); resumes at new entry point.

**Exit**: client `exit_group(code)` → companion → orchestrator. Orchestrator marks process ZOMBIE; wakes parent's pending wait4 if any; companion exits its own loop after fd cleanup; final vspace teardown happens when parent reaps.

**Signal delivery**: sender → orchestrator queues signal in target's pending_signals; notification cap wakes target's companion; companion suspends client TCB, builds signal frame on client stack, sets RIP to handler, resumes. Handler returns via `rt_sigreturn` which restores original context.

### 10.3 Pid namespace

Each LUCAS session has its own pid space starting at 1. The first process is pid=1 (init). Forks get incrementing pids. Sessions don't see each other's processes (Linux-container-like). Useful for honey isolation.

### 10.4 Crash recovery

- Client crash (VM fault): companion treats as implicit SIGSEGV, follows normal signal path.
- Companion crash: orchestrator detects via dead notification cap, terminates client TCB cleanly.
- Orchestrator crash: catastrophic for session. Root respawns; in-flight clients lost. Motivates keeping orchestrator small and well-tested.

## 11. STAR integration (post-LUCAS)

When LUCAS is stable (L5 in build scope), STAR adds:

- **Sentinel** process subscribes to a stream EP exposed by each companion. Each handled syscall emits a small event `{pid, syscall_no, args_summary, ret, ts}`.
- **Tier 1 (silent rollback)**: sentinel emits `STAR_ROLLBACK(pid, tx_id)` signal to STO server; companion sees `STO_INVALID_TX` or `STO_CONFLICT` on its next op and responds to the Linux client with synthetic success (the client doesn't know the rollback happened).
- **Tier 2 (cap swap)**: sentinel calls orchestrator `STAR_PROMOTE(pid, shadow_ep)`. Orchestrator revokes companion's real STO cap, mints shadow STO cap with same badge. Next STO IPC goes to shadow. Companion is unaware.
- **Shadow STO server**: separate process. Read-through to real (read-only mirror) for unmodified objects; copy-on-write to shadow on writes; sentinel-planted honey via `PLANT_HONEY`. Per-process pid namespace inside shadow.
- **Deep deception VFS overlay**: when companion is in tier 2, `mount_table` adds a shadow_vfs layer above real backends. Writes go to shadow. Reads first check shadow, then real. Honey entries injected.

The composition is clean: LUCAS does not need to know whether tier is 0, 1, or 2. STAR operates by cap manipulation + sentinel-driven flag toggles.

## 12. Build scope · phased milestones

No big-bang implementation, despite big-bang spec. Each milestone ships independently.

| ID | Scope | Demo target |
|---|---|---|
| **L1** ✓ (minimal viable) | loader + companion + 10 syscalls | `lucas_hello` prints "hello world\n" and exits (2026-05-21) |
| **L2** ✓ (minimal viable) | VFS abstraction + static_vfs + proc_vfs minimal + 7+ fs syscalls + ADR-005 kernel patch | busybox `ls /etc` lists fake files (2026-05-21) |
| **L3a** ✓ (minimal viable) | orchestrator (separate process, cap-delegated UTs) + fork + wait4 (nested-loop model) + fork_test asm fixture | fork_test prints CHILD HERE + PARENT here · child reaped (2026-05-21) |
| **L3b** ✓ (minimal viable) | execve + pipe + dup2 + true concurrency (shared fault EP with badges) | busybox `sh -c "ls /etc \| grep passwd"` prints `passwd` (2026-05-22) |
| **L3c** ✓ (minimal viable) | signals (SIGINT/SIGCHLD/SIGPIPE/SIGTERM) + terminal ioctls beyond TCGETS + /proc/self/maps synthesis | `cat /proc/self/maps` shows credible Linux map (2026-05-22) |
| **L4** ✓ (minimal viable) | sotShell native binary + sotinfo command + ORCH_OP_QUERY_STATUS · interactive console + persistent sotos-status service deferred to L5 · Phase-B A2 sotShell (ff77310) · Phase-C interactive (710184f) · **Phase-D operator commands** ✓ (2026-05-22 · f237de9 mkdir/rm/tail/grep · d43c6dc tier toggles · 8d985bb ls/cat/plant) | sotShell `sotinfo` prints sotBox table + 'you are NOT on Linux' tagline · Phase-D: operator mkdir/rm/plant/tier-toggle commands all land |
| **L5** ✓ (minimal viable) | profile system (Alpine + Ubuntu) + per-spawn profile selector · tmpfs_vfs & /home persisted deferred | `cat /etc/os-release` with profile=UBUNTU prints `PRETTY_NAME="Ubuntu 22.04.3 LTS"` (2026-05-22) |
| **L6** ✓ (minimal viable) | Tier 1 Ghost Mode (write rollback) · initial_tier in spawn msg · sentinel process + stream events deferred to L6-Phase-B | busybox in Tier 1 calls write but nothing reaches serial · operator sees `[ghost] ... SILENT` log (2026-05-22) |
| **L7** ✓ (minimal viable) · Honey content overlay | `cat /etc/passwd` shows fake admin/backer/ops (2026-05-22) · Tier 2 Mirror Phantom · honey content overlay (passwd/shadow/hostname/os-release) · actual shadow STO process + atomic cap swap deferred · real /etc/passwd never exposed |
| **L8** ✓ (minimal viable) | honey-access tracking per Tier 2 sotBox · runtime planting API + per-file content swap deferred | Tier 2 sotBox read of /etc/passwd logs `[honey] pid=N read · count=K` (2026-05-22) |
| **L9** | true concurrency · multi-threaded orch fault loop, multi-CPU scheduling, >1 sotBox simultaneously executing | 4 sotBoxes running simultaneously, sotinfo lists them all |
| **L10** ✓ (minimal viable) | PTY VFS backend mounted at /dev/p · pty-mount check passes (2026-05-22 · cafafff PTY full · 9409ec6 smoke check) | VFS mount table = 4 entries; `busybox nano /tmp/notes.txt` open+edit+save path unblocked by PTY layer |
| **L11** | Python on LUCAS · sockets (AF_UNIX initial) + threading (clone CLONE_VM) + futex + getrandom | `python3 -c 'print(2+2)'` → `4` |
| **L12** | native sotOs Wayland compositor + UNIX-socket emulation in LUCAS | `wl_display_connect("/run/user/1000/wayland-0")` succeeds from a sotBox |
| **L13** | shared-memory translation (`wl_shm` → STO buffer) | `weston-simple-shm` draws one frame to the framebuffer |
| **L14** | Shadow Wayland compositor + screen-deception API (STAR Tier 2 graphical) | screenshot-stealing trojan exfiltrates a fake desktop |
| **L15** | **sotBoot** · TPM measured boot · chain of trust tied to caps | TPM PCR extension on boot, sotShell `sotinfo` shows attested kernel hash |
| **L16** | **Wine on LUCAS** · running Windows binaries via Linux Wine on sotOs | static-Windows hello.exe runs under Wine inside a sotBox |

**L1-L5 = "sotOs runs Linux"** (sandboxing).
**L1-L8 = killer feature complete** (defensive ops).
**L9-L11 = "sotOs runs real Linux apps"** (Python, vim, concurrent workloads).
**L12-L14 = "sotBox Gráfico"** (Wayland + graphical deception).
**L15 = "sotBoot"** (trustworthy chain of custody).
**L16 = "Wine on sotOs"** (Windows malware analysis on a verified kernel).

### Cross-cutting workstreams (run alongside the L track)

**sotFS** · graph-rewriting filesystem on DPO foundations.  See §12.6 for the architecture, §12.6.1 for Ollivier-Ricci curvature monitoring, §12.6.2 for the deception functor framing.  Sub-milestones **sotFS-α** through **sotFS-κ** unblock L5 (deferred /home), L10 (file persistence for vim), L13 (wl_shm STO buffers), and the L7-Phase-B shadow-STO real-server work · plus give the sentinel a geometric anomaly signal and a categorical foundation for proving asymmetric deception is undetectable from inside a sotBox.

  - **sotFS-α Phase 1** ✓ (2026-05-22 · 744bd73) · in-memory graph + 5 core DPO rewrites + LUCAS VFS backend (mounted at /tmp).
  - **sotFS-α Phase 2** ✓ (2026-05-22 · f9e2b36) · VFS backend wired into LUCAS mount table; full DPO demo end-to-end.
  - **sotFS-β Phase A** ✓ (2026-05-22 · 289b0c2) · STO integration bootstrap · DPO rewrites issued as STO transactions.
  - **sotFS-β Phase B** ✓ (2026-05-22 · 9476e0b) · conflict-detection path complete; parallel-independent rewrites commit; dependent rewrites abort cleanly.
  - **sotFS-γ Phase 1** ✓ (2026-05-22 · 98084bb) · write-ahead log structure + journal format.
  - **sotFS-γ Phase 2** ✓ (2026-05-22 · cd032bd) · persistence across reboot; QEMU reboot test passes.
  - **sotFS-ε** ✓ (2026-05-22 · efd8bb6) · Mirror Phantom branching (Tier 2 forks the graph); `rm -rf /` inside Tier 2 sotBox does not touch real graph.
  - **sotFS-ζ** ✓ (2026-05-22 · 0897050) · Honey-planting API as DPO rewrite; sentinel inserts honey nodes atomically while other ops continue.
  - **sotFS-η** ✓ (2026-05-22 · 71741ac) · Incremental Ollivier-Ricci curvature monitor over the live sotFS graph; mean κ + most-negative edges exposed via sotShell `sotinfo`.
  - **sotFS-θ** ✓ (2026-05-22 · 479bd70 rules + 8ab5cf0 trigger demo) · Rule-based sentinel detector consuming the curvature stream · ransomware/lateral-movement/exfil rule pack · synthetic ransomware fixture auto-promotes to Tier 1 on mean κ drop.
  - **sotFS-ι Phase 1** ✓ (2026-05-22 · effcc8f) · Deception functor (F_0 / F_1 / F_2) as the runtime mechanism; `lucas_state_t.tier` becomes `F_sotbox` pointer.
  - **sotFS-ι Phase 2** ✓ (2026-05-22 · d866d5c) · Tier transitions wired as natural transformations; tier-escalation path uses functor selector end-to-end.
  - **sotFS-δ** · Isabelle/HOL · DPO parallel-independence ⟺ STO commit safety · **pending** (Isabelle proofs not yet mechanised).
  - **sotFS-κ** · Isabelle mechanisation of the soundness theorem: no Linux-ABI observer can distinguish F_sotbox from F_0 · **pending** (depends on sotFS-δ).

  sotFS-α through sotFS-ι are landed.  sotFS-δ and sotFS-κ (Isabelle proof work) remain open.

**A1-Robust · Allocman dynamic pool** · orchestrator's metadata pool is a 256 KiB static BSS array; bumping it bloats the binary so root can't load it.  Investigation documented in `src/orch/bootstrap.c` header comment (commits a3d63a1 investigation + d6aaaa9 mspace_reserve watermark chunks).  **Status: NOT marked complete · blocked by libsel4allocman non-root bugs.**  The Path D sibling-process architecture (ADR-007 · ba5148e) is used as the operational alternative for multi-sotBox spawning; the dynamic-pool approach remains a tracked open issue but is not on the critical path for the current demo scope.

**sotNet** · capability-based network stack with STAR tiers.  See §12.8 for the architecture, §12.8.2 for tier semantics (Pass-Through / Ghost Connection / Phantom Internet), §12.8.3 for STS (Secure Transactional Sockets).  Six sub-milestones:

  - **sotNet-α** ✓ (2026-05-22 · 8066e91) · LUCAS socket-syscall ABI coverage (stub fds, no packets yet).
  - **sotNet-β-1/2/3/4** ✓ (2026-05-22) · sotOs-net-driver (virtio-net) + sotOs-net-stack (lwIP-derived) · ICMP echo demo · β-4 LUCAS sendto routes UDP through sotnet stack (9476e0b per sotnet branch).
  - **sotNet-γ Phase 1** ✓ (2026-05-22 · 909b741) · Ghost Connection drops at LUCAS boundary; bytes never reach net-stack.
  - **sotNet-γ Phase 2 scaffold** ✓ (2026-05-22 · d0c404a) · Phantom Internet scaffold; net-phantom process skeleton in place; cap-swap path wired.
  - **sotNet-γ Phase 3** · phantom server scripted personas · **pending**.
  - **sotNet-δ Phase 1** ✓ (2026-05-22 · this session's Batch 2 X) · Secure Transactional Sockets · STO-wrapped flows + rollback path; per-send STS transaction id; abort path on tier promotion.
  - **sotNet-ε** · DNS deception · synthetic A records for sentinel-planted honey domains · **pending**.
  - **sotNet-ζ** ✓ (2026-05-22 · 3c9df5e) · sotShell `sotnet` subcommand · live flow telemetry per sotbox.

  sotNet-α through sotNet-γ Phase 2 and sotNet-ζ have landed.  sotNet-γ Phase 3 (phantom personas) and sotNet-ε (DNS deception) remain pending.

**OpenBSD lineage** · vendoring of audited primitives under ISC/BSD-2 (compatible with sotOs MIT/BSD-2).  See §12.7 for the architecture.  Four sub-items:

  - **obsd-α** ✓ · strlcpy / strlcat · all `strncpy` replaced in src/.
  - **obsd-β** ✓ · arc4random (ChaCha20 userspace PRNG) · seeded at orch BOOTSTRAP · AT_RANDOM + getrandom() syscall handler wired · smoke confirms `[orch] arc4random seeded`.
  - **obsd-γ** ✓ · omalloc-style mmap hardening · guard pages + ASLR jitter in `lucas_sys_mmap` · smoke confirms `[mmap] pid=. obsd-γ vaddr=`.
  - **obsd-δ** ✓ (2026-05-22 · 00076c9) · pledge / unveil paradigm wired as **tier-escalation trigger** (NOT kill) · syscall outside the promise transitions the sotBox through the deception functor · sentinel audit trail confirmed via sentinel log.

All four obsd items landed.  Audit trail for obsd-δ verified via sentinel (00076c9).

**A3-Phase-B · on-demand sentinel infra** · Path D (sibling-process) architecture for sentinel spawning · **Phase 1 Path D** ✓ (2026-05-22 · 5a0bac0) + **round-trip demo** ✓ (2026-05-22 · 811e407).  Phase B Phase 1 on-demand infra (no spawn yet) also landed at 7d110fd.  The Path D sibling pattern formalised as **ADR-007** ✓ (2026-05-22 · ba5148e).

Each milestone is its own spec + plan (this document is the architecture-level; per-milestone docs refine operational details).

## 12.5 sotBox Gráfico · Wayland on sotOs (post-L8 vision)

Native Wayland is the right choice over X11: Wayland is built on **IPC and shared-buffer passing**, which maps cleanly to a capability-based, transactional substrate like sotOs. X11's massive driver surface and historical network-protocol baggage would be a poor fit.

### ABI surface to emulate

Two Linux primitives let any Wayland client talk to a compositor:

1. **UNIX sockets** — `socket(AF_UNIX, SOCK_STREAM, 0)`, `connect("/run/user/1000/wayland-0")` is the message channel between Wayland clients and the compositor. LUCAS must translate `connect()` on a known UNIX socket path into a native seL4 IPC connection to the sotOs Wayland compositor.
2. **Shared memory** — `shm_open` + `ftruncate` + `mmap`, OR `memfd_create` + `mmap`. The client draws pixels into a shared frame and passes the fd via a UNIX socket ancillary message (`SCM_RIGHTS`). LUCAS translates the fd into an **STO buffer cap**; the compositor reads via the same cap.

### sotOs-native compositor architecture

- **`sotOs-wayland-compositor`** — a native seL4 server process (port of a minimal wlroots subset or a from-scratch auditable C compositor). Owns the framebuffer (real hardware via a driver, or virtual via QEMU graphics). Listens on a native sotOs IPC EP for client connections.
- **LUCAS UNIX-socket layer** — intercepts `socket(AF_UNIX, ...)` + `connect()`/`bind()`/`accept()`/`sendmsg()`/`recvmsg()`. For `/run/user/*/wayland-*` paths, transparently routes traffic to the compositor's seL4 EP. For other UNIX sockets, falls through to a sotOs-internal UNIX-socket emulation in `unix_vfs`.
- **STO-backed wl_shm buffers** — when a Linux client passes a memfd via SCM_RIGHTS, LUCAS exchanges it for a tx_id from `sto_alloc` on a `STO_GraphicsBuffer`. The compositor receives the tx_id and reads/composites; the client writes to the same STO buffer via mmap. Buffer commits are STO transactional operations · a partial draw and an explicit commit close the window-update cycle.

This architecture stays loyal to **"cero drivers complejos en el kernel"**: the kernel sees only seL4 IPC and frame caps; the compositor sees STO buffers; the client sees Wayland.

### STAR Tier 2 · graphical deception

When the sentinel promotes a sotBox to **Tier 2 Mirror Phantom**, the cap swap extends to the Wayland connection:

- **Cap-swap to Shadow Compositor**: The sotBox's connection cap is atomically remapped from the real compositor to a **Shadow Wayland Compositor** running with a planted desktop image.
- **Honey-screenshots**: When the deceived process (e.g. an info-stealer doing `wl_shm` capture or `xdg-screencast` request) reads the framebuffer, the shadow compositor serves a sentinel-built scene (fake banking session, fake credentials, fake confidential documents). The real desktop is never exposed.
- **Synthetic user activity**: The shadow compositor injects synthesized mouse/keyboard events into the sotBox so the malware believes a real user is interacting · forcing it to deploy second-stage payloads while the sentinel collects telemetry on the unfolding kill chain.

This is the natural endpoint of the asymmetric-deception model: the sotShell operator sees what's happening, the malware sees a movie the sentinel directed.

## 12.6 sotFS · graph-rewriting filesystem on DPO foundations (post-L8 cross-cutting)

The deferred items in L5 (/home persisted), L13 (wl_shm via STO buffers), and the broader sotOs vision of "every mutation is a transaction" point to a missing piece: **the filesystem itself**. Off-the-shelf POSIX semantics (mutable inodes, ad-hoc rename) are a poor fit for a capability-and-transaction substrate. sotFS proposes a different foundation.

### The thesis

**A filesystem is a directed labeled graph; every syscall that mutates it is a graph rewrite; and DPO (Double Pushout) is the formalism that makes those rewrites verifiable, concurrent-safe, and naturally branchable.**

DPO is the standard algebraic-graph-transformation framework from category theory. A rewrite rule is a span `L ←ℓ K →r R` where `L` is the pattern to match in the host graph `G`, `K` is the interface (the part preserved), and `R` is the replacement. Applying the rule means finding a match `m: L → G` and computing two pushouts in the category of graphs and graph morphisms. Standard theorems exist for parallel independence (when do two concurrent rewrites commute?), confluence, and termination.

For sotOs this is not aesthetic flourish. The OCC invariants we already proved in TLA+ (no two committed transactions touching overlapping cap sets) become **the parallel-independence condition of DPO**. The Mirror Phantom (Tier 2) is **a branch in the rewrite history**. Honey planting is **a rewrite that adds nodes/edges atomically without breaking concurrent operations**. The Isabelle refinement work we started for STO has a direct continuation in the Algebraic Graph Transformation literature (which has Isabelle/HOL libraries).

### Type graph (schema)

Nodes:
- `Inode(kind ∈ {file, dir, symlink, fifo, socket, device}, mode, uid, gid, size, atime, mtime, ctime, generation)`
- `Block(content: bytes[4096])` · file data backing
- (optional) `XAttr(name, value)` · extended attributes

Edges (typed):
- `child(parent: Inode, name: string, target: Inode)` · directory entry (modeled as a labeled hyperedge from parent through a name token to child)
- `data(file: Inode, offset: int, block: Block)` · file content extent
- `target(symlink: Inode, path: string)` · symlink resolution string
- `xattr(node: Inode, attr: XAttr)`

Invariants enforced by the type graph:
- Every `Inode(kind=dir)` has 0 or more outgoing `child` edges; entry points (root) have an in-degree of exactly 1 from a sentinel root marker.
- Every `child` edge has a unique `(parent, name)` pair (no name collisions per dir).
- A `file` inode has `size` consistent with the union of its `data` edges' offsets and block sizes.
- Reference counts (link count) are implicit in the in-degree of `child` edges targeting an inode.

### Sample rewrite rules

**create_file(parent, name, mode)**
- `L = { p: Inode(kind=dir) }`
- `K = { p }`
- `R = { p, f: Inode(kind=file, mode), e: child(p, name, f) }`
- Application condition (negative AC): no existing `child(p, name, _)` edge in G.

**unlink(parent, name)** (file, no remaining hardlinks)
- `L = { p, f: Inode(kind=file), e: child(p, name, f) }` plus all `data(f, _, _)` edges and connected `Block` nodes.
- `K = { p }`
- `R = { p }`
- Dangling condition: no `child(_, _, f)` other than `e` (no remaining hardlinks); no `xattr` edges remaining on `f`.

**unlink(parent, name)** (file, hardlinked elsewhere)
- `L = { p, f, e: child(p, name, f) }`
- `K = { p, f }` (file inode survives because of remaining links)
- `R = { p, f }` (edge `e` removed, inode kept)
- Application condition: in-degree of `f` via `child` is ≥ 2.

**rename(p, old_name, new_name)** (same directory)
- `L = { p, e: child(p, old_name, f), f }`
- `K = { p, f }`
- `R = { p, f, e': child(p, new_name, f) }`
- AC: no existing `child(p, new_name, _)`.

**mv(p_src, name, p_dst, new_name)** (cross-directory)
- `L = { p_src, p_dst, e: child(p_src, name, f), f }`
- `K = { p_src, p_dst, f }`
- `R = { p_src, p_dst, f, e': child(p_dst, new_name, f) }`
- AC: no `child(p_dst, new_name, _)`; no cycle would be created (if `f` is a dir, `p_dst` must not be a descendant of `f`).

**hardlink(p, name, target_inode)**
- `L = { p, t: target_inode }`
- `K = { p, t }`
- `R = { p, t, e: child(p, name, t) }`
- AC: `t.kind ≠ dir` (no hardlinks to directories, POSIX); no existing `child(p, name, _)`.

**write(file, offset, content)** (simplified — content is a single Block)
- `L = { f, [existing data(f, offset, b_old)?] }`
- `K = { f }`
- `R = { f, b_new: Block(content), e: data(f, offset, b_new) }`
- Old block `b_old` (if present) is deleted by the rewrite; reference counting on shared blocks is its own rule.

### Why DPO concurrency semantics matter for sotOs

Two rules `r1, r2` are **parallel-independent** at a state `G` iff their matches `m1(L1), m2(L2) ⊆ G` overlap only inside `K1 ∩ K2` (i.e., both rewrites only touch the interface; neither deletes what the other reads or writes). The Church-Rosser theorem for DPO then guarantees: applying `r1` then `r2` gives the same result as applying `r2` then `r1`, AND both rewrites can be applied concurrently.

This is exactly the property sotOs's STO server wants for its **commit conflict check**: two transactions commit-safe iff their writesets/readsets are parallel-independent. **The TLA+ invariant we already proved ("OnlyOwnerMutates", "NoEffectsFromAborted") is the DPO parallel-independence condition stated in temporal logic**. They're the same theorem in two languages.

Concretely:
- `create_file("/a/foo")` and `create_file("/b/bar")` are parallel-independent (disjoint matches) — concurrent.
- `create_file("/a/foo")` and `unlink("/b/baz")` are parallel-independent (disjoint subgraphs) — concurrent.
- `create_file("/a/foo")` and `create_file("/a/foo")` are NOT parallel-independent (both match the same dir AND both add an edge with the same name; AC negation overlaps). One MUST abort. STO's existing OCC handles this.

### Implementation milestones (sotFS workstream · runs alongside L9+)

sotFS is a **cross-cutting workstream**, not a single milestone — it unblocks L5 (deferred /home), L13 (wl_shm STO buffers), and the broader vision of persistent state in the killer feature.

| ID | Scope | Demo / Status |
|----|-------|------|
| **sotFS-α Phase 1** ✓ (2026-05-22 · 744bd73) | in-memory graph + 5 core rewrites (create / unlink / rename / mkdir / rmdir) + LUCAS VFS backend wiring | busybox `mkdir /tmp/x && echo hello > /tmp/x/f && cat /tmp/x/f` works, each syscall a single DPO rewrite |
| **sotFS-α Phase 2** ✓ (2026-05-22 · f9e2b36) | VFS backend wired into LUCAS mount table; full DPO demo end-to-end | HOLA from sotFS-α DPO · smoke L1-L8 confirms |
| **sotFS-β Phase A** ✓ (2026-05-22 · 289b0c2) | STO integration bootstrap · DPO rewrites issued as STO transactions | `[sto] tx=N COMMIT` visible in smoke |
| **sotFS-β Phase B** ✓ (2026-05-22 · 9476e0b) | Conflict-detection complete · parallel-independent commits; dependent aborts | 10 concurrent sotBoxes to disjoint dirs succeed; shared-file collision aborts cleanly |
| **sotFS-γ Phase 1** ✓ (2026-05-22 · 98084bb) | Write-ahead log structure + journal format | WAL journal initialised on mount |
| **sotFS-γ Phase 2** ✓ (2026-05-22 · cd032bd) | Persistence across reboot | reboot QEMU, prior writes still visible |
| **sotFS-ε** ✓ (2026-05-22 · efd8bb6) | Mirror Phantom branching — Tier 2 sotBoxes see a forked graph; writes go to fork; sentinel decides merge/discard | Tier 2 sotBox `rm -rf /` does not affect real graph; sotShell can inspect fork |
| **sotFS-ζ** ✓ (2026-05-22 · 0897050) | Honey-planting API as DPO rewrite — sentinel inserts honey nodes/edges atomically | sotShell `plant /etc/passwd honey_v2` · next Tier 2 read sees v2 |
| **sotFS-η** ✓ (2026-05-22 · 71741ac) | Incremental Ollivier-Ricci curvature monitor; mean κ + most-negative edges via `sotinfo` | sotShell shows curvature stream; most-negative edge highlighted |
| **sotFS-θ** ✓ (2026-05-22 · 479bd70 rules + 8ab5cf0 trigger demo) | Rule-based sentinel detector · ransomware/lateral-movement/exfil detectors; curvature-threshold rule pack | synthetic ransomware fixture auto-promotes to Tier 1 on mean κ drop |
| **sotFS-ι Phase 1** ✓ (2026-05-22 · effcc8f) | F as runtime-selectable interpreter; `lucas_state_t.tier` → `F_sotbox` pointer | L6 ghost-write check becomes "rewrite has identity image under F_1" |
| **sotFS-ι Phase 2** ✓ (2026-05-22 · d866d5c) | Tier transitions wired as natural transformations; full functor-selector path | tier-escalation end-to-end via deception functor |
| **sotFS-δ** · **PENDING** | Isabelle/HOL proof: DPO parallel-independence ⟺ STO commit safety, core 5 rewrites | mechanized proof to be committed in formal/ |
| **sotFS-κ** · **PENDING** | Isabelle mechanisation of soundness theorem: no Linux-ABI observer can distinguish F_sotbox from F_0 | depends on sotFS-δ |

### Why now, why not earlier

We did NOT need sotFS for L1-L8 because the killer feature is demonstrable with read-only VFS overlays (static_vfs + proc_vfs). Adding a writable graph-backed FS was correctly deferred — premature would have slowed L1-L8.

Now, with L1-L8 minimal-viable in the bank, sotFS is the right next foundational piece because:
- **L9 (true concurrency)** needs a real concurrency-safe persistent state, not just in-memory tier counters.
- **L10 (vim/nano)** wants to actually save files — currently writes go to ghost or honey, not persistent storage.
- **L13 (wl_shm)** wants STO-backed buffers; sotFS-β proves that infrastructure.
- **The verification story** (Isabelle refinement) advances meaningfully — TLA+ specs of OCC become DPO parallel-independence proofs.

### Open questions for sotFS-DPO

1. **Block storage backend** for sotFS-γ: a single sotFS file backed by a QEMU virtio-blk device? A flat file in the rootfs? An mmap'd region of physical memory (RAM-only for sotFS-γ minimal)?
2. **DPO library**: write our own (small, auditable, ~1000 LOC) vs. port one (e.g., AGG's algorithms, or extract from the Isabelle AGT library at proof level)?
3. **Negative application conditions** (NACs) for AC validation: a known complication in DPO. We need them for name-collision detection. Solution: AGREE (Algebraic Graph Rewriting with Erasure-Embedding) extension or just hand-code the few NACs we need.
4. **Persistent identity of nodes** across reboot · do we use generation counters (inode-style) or content-addressed hashes (CAS-style)?

These resolve during sotFS-α/β.

### 12.6.1 Ollivier-Ricci curvature monitoring · geometric anomaly detection

DPO gives us *structural* concurrency safety; **Ollivier-Ricci curvature** gives us *geometric* anomaly detection on top. The same graph that the FS rewrites operate on has a metric structure; its discrete Ricci curvature is a real-valued signal the sentinel can stream and threshold.

#### Mathematical foundation

For an undirected (or symmetrized) graph G = (V, E) with a uniform measure on each vertex's neighborhood:

- Let `μ_x` be the uniform probability measure over the 1-neighborhood N(x) ∪ {x} (or weighted by an idleness parameter `α ∈ [0, 1]`: `μ_x^α = α·δ_x + (1-α) · uniform(N(x))`).
- Let `d(x, y)` be the shortest-path distance in G.
- Let `W₁(μ_x, μ_y)` be the Wasserstein-1 (earth-mover) distance between the two measures · `W₁(μ_x, μ_y) = inf_π Σ_{u,v} π(u, v) · d(u, v)` over couplings π with marginals μ_x and μ_y.

**Ollivier-Ricci curvature on edge xy** is:
```
κ(x, y) = 1 - W₁(μ_x, μ_y) / d(x, y)
```

- **κ > 0** · positive curvature · the neighborhoods of x and y overlap strongly; xy lives in a tight cluster.
- **κ ≈ 0** · zero curvature · tree-like / Euclidean structure.
- **κ < 0** · negative curvature · xy is a bridge between sparsely-connected regions; removing it would disconnect/weaken connectivity badly.

#### Why malware leaves curvature signatures

Filesystem graphs from "normal" usage have a stable curvature spectrum: project directories are positively-curved clusters, the path from `/` to `/home/user/project` is a near-zero-curvature backbone, and the only strongly-negative edges are between unrelated subtrees (e.g. `/etc` ↔ `/home`).

Adversarial activity perturbs the spectrum in characteristic ways:

- **Ransomware**: massive O(N) creation of new file nodes parallel to existing ones (e.g. `foo.txt → foo.txt.enc`), each creating a bridge edge from the original cluster to a degenerate new singleton. The mean curvature plunges. Detection: a falling-edge alarm on `mean(κ)` over a 1-second window.
- **Lateral movement / persistence**: a new edge from a previously-isolated subtree (say, a fresh systemd unit referencing `/tmp/payload`) lands as a sharply-negative edge between subgraphs that had no prior connection. Detection: a single new edge with `κ` below a threshold (say `−0.6`) triggers an alert.
- **Living-off-the-land**: writes to existing-but-rare paths (e.g. `/etc/rc.local`, `/etc/cron.daily/*`) don't change graph topology much but can be picked up via co-curvature of the affected node with attacker-controlled subtrees.
- **Exfil staging**: a flurry of node creation in `/tmp` clusters around a sentinel-monitored region; positive-curvature spike followed by an outbound socket op.

#### Architecture

`sotos-ric-monitor`: a tiny native process (or a thread within the orchestrator) that:

1. Maintains a running incremental Ricci computation. After every committed DPO rewrite, recompute κ only on the edges in the local neighborhood of the changed nodes (typically O(degree²) per rewrite, often very small).
2. Emits a stream of `(timestamp, sotbox_pid, edge, κ_old, κ_new)` events on a notification channel.
3. Subscribes the sentinel to that channel; the sentinel evaluates rules (thresholds, derivatives, EMA) against the stream and may signal tier promotion.

Approximate algorithms (e.g. Cohen-Steiner-style sketches, or the *sectional* Ricci-curvature approximation by Lin-Lu-Yau) keep per-rewrite cost low enough for online use. The Forman-Ricci variant (computationally O(1) per edge, less geometrically faithful) is the fast-path fallback.

#### sotFS sub-milestones for curvature

| ID | Scope | Status |
|----|-------|--------|
| **sotFS-η** | Incremental Ollivier-Ricci computation over the live sotFS graph; sotShell `sotinfo` shows mean κ and most-negative edges. | ✓ landed (2026-05-22 · 71741ac) |
| **sotFS-θ** | Rule-based sentinel detector consuming the curvature stream · ransomware/lateral-movement/exfil detectors as the first rule pack. Demo: a synthetic ransomware fixture (mass file-rename) auto-promotes itself to Tier 1 because mean κ drops below threshold. | ✓ landed (2026-05-22 · 479bd70 rules + 8ab5cf0 trigger demo) |

This is the answer to spec §13 question 5 ("Sentinel detection policy"): the v1 sentinel is a **curvature-thresholding** detector. Rule-based on a *geometric* signal, not just syscall sequences.

### 12.6.2 Deception functor · categorical framing of Tier 0/1/2

The Tier 0/1/2 model in §1, §4, and §11 was specified operationally ("Tier 1 returns synthetic success", "Tier 2 swaps the cap"). DPO + functors give us a single mathematical object that *defines* what deception is.

#### Definition

Let **Graph** be the category whose objects are sotFS graph states and whose morphisms are DPO rewrite spans `L ←ℓ K →r R` together with a match `m: L → G`. Composition of morphisms is sequential rewrite application.

A **deception functor** is a functor `F: Graph → Graph` (an endofunctor of the rewrite category) that:

- Sends each graph G to a graph F(G) (the *presented* graph — what the Linux ABI sees).
- Sends each rewrite r to a rewrite F(r) (how the deception interprets the Linux operation).
- Preserves identity: `F(id_G) = id_{F(G)}`.
- Preserves composition: `F(r2 ∘ r1) = F(r2) ∘ F(r1)`.

The orchestrator holds a per-sotBox functor `F_sotbox`. A syscall that should produce a rewrite `r` instead has `F_sotbox(r)` applied to `F_sotbox(G_real)`. The sotBox observes the result of `F_sotbox(r)` on `F_sotbox(G_real)`; this is what it sees as "the world".

#### The three tiers as functors

**Tier 0 · Pass-through functor** `F_0 = Id_Graph`:
- `F_0(G) = G`, `F_0(r) = r`. Identity functor. No deception, no overhead.

**Tier 1 · Ghost functor** `F_1`:
- On objects: `F_1(G) = G` (the binary keeps seeing the real graph for reads).
- On morphisms: `F_1(r)` is `Id_G` for *mutation* rewrites (create, write, unlink) — the rewrite is silenced. For *read-only* rewrites (open, stat, getdents) `F_1(r) = r`.
- Functoriality preserved trivially because consecutive mutations all map to identity, and reads compose unchanged.
- This is exactly the "writes silently rolled back" semantics of the Ghost Mode L6 milestone, given a category-theoretic identity.

**Tier 2 · Shadow functor** `F_2`:
- On objects: `F_2(G) = G_shadow`, where `G_shadow` is the honey-content sister graph (e.g. fake `/etc/passwd` with `admin/backer/ops` users).
- On morphisms: `F_2(r) = r'`, where `r'` is the rewrite `r` *translated to operate on G_shadow* via a natural isomorphism between the corresponding subgraphs.
- The binary sees a fully-functional alternate filesystem; writes commit to G_shadow; reads return G_shadow content; G_real is never touched.

#### Tier transitions as natural transformations

A natural transformation `η: F_0 → F_1` is a family of graph morphisms `η_G: F_0(G) → F_1(G)` (one per state G) compatible with rewrites. For our tiers:

- **`η^{0→1}_G = id_G`**: the underlying graph stays the same; only the *interpretation* of rewrites changes. Promotion is instantaneous and cheap.
- **`η^{0→2}_G : G → G_shadow`**: this is the **cap swap**. Atomically remap the sotBox from real to shadow STO. The morphism is *not* identity at the graph level; it's the inclusion of `G` into the union and the projection onto `G_shadow`. The atomic-cap-swap implementation in L7 is **exactly the implementation of this natural transformation**.
- **`η^{1→2}, η^{2→1}, η^{1→0}, η^{2→0}`**: demotion paths. Currently undefined (forensics policy: Tier 2 is terminal). L4+ may add controlled demotion under operator approval.

#### Why this matters

1. **Soundness theorem** (provable in Isabelle): for any trace T of rewrites executable in `(G_real, F_0)`, the trace `F(T)` is executable in `(F(G_real), F)` and produces observably-equivalent results via the Linux ABI. I.e., **the deception cannot be detected from inside the sotBox**.
2. **Compositionality**: tier transitions COMPOSE (η ∘ η) by functor composition. Multi-step promotion (0→1→2) is well-defined.
3. **Concurrency**: deception functors commute with parallel-independent rewrites (a direct corollary of functoriality + DPO parallel-independence). The sentinel can change `F_sotbox` for one sotBox *without affecting concurrent rewrites by other sotBoxes*.
4. **Verification surface**: the OCC / TLA+ specs of STO commit safety lift directly: every theorem about commits in **Graph** projects to a theorem about commits in `F(`Graph`)`. We get *deception-aware* OCC for free.
5. **Honey planting** (L8) is **a natural transformation `η_plant: F_2 → F_2'`** modifying the shadow functor's image to include sentinel-planted content. Atomic at the natural-transformation level; concurrent rewrites continue against the prior F_2 until the transformation is applied.

This is the formal definition of "asymmetric deception" the spec promised in §4. The asymmetry property restated:

> No Linux-ABI observer on a `sotbox` can distinguish the active deception functor `F_sotbox` from the identity functor `F_0`. The sotShell, operating in **Graph** directly (not through any `F`), can.

#### sotFS sub-milestones for the functor

| ID | Scope | Status |
|----|-------|--------|
| **sotFS-ι Phase 1** | Implement F as a runtime-selectable interpreter inside sotbox_init · current `lucas_state_t.tier` field becomes `F_sotbox` pointer to one of the three functor implementations. The L6 ghost-write check becomes "this rewrite has identity image under F_1". | ✓ landed (2026-05-22 · effcc8f) |
| **sotFS-ι Phase 2** | Tier transitions wired as natural transformations end-to-end; tier-escalation uses functor selector throughout. | ✓ landed (2026-05-22 · d866d5c) |
| **sotFS-κ** | Mechanise the soundness theorem in Isabelle for the F_0/F_1 pair (the F_2 case follows once shadow graphs are formalised). Lemma: any sequence of read-only rewrites observable from inside is invariant under F_1. | **pending** (Isabelle mechanisation not yet done; depends on sotFS-δ) |

This is also the answer to spec §13 question 1 ("Profile system source of truth"): the **profile** (Alpine / Ubuntu / honey) is the **F applied at sotbox_init time**. Identity-profile selection and tier-functor selection unify into a single mechanism: pick F.

## 12.7 OpenBSD lineage · canibalizing audited primitives

sotOs's core commitment is **auditability line by line in pure C**. OpenBSD has spent ~25 years building exactly that style of code under an ISC/BSD-2 license that is fully compatible with our MIT/BSD-2 stance. Four pieces are worth vendoring directly · they replace hand-rolled or risky code paths in LUCAS / orch / sotShell without adding any dependency weight.

### 12.7.1 obsd-α · strlcpy / strlcat · safe string primitives

LUCAS handlers and orch IPC code do a lot of path manipulation: resolving VFS paths in `lucas_sys_open`, copying binary names through `orch_spawn_msg_t.binname`, building `[ghost]` / `[honey]` log strings, formatting `/proc/self/maps` output. Today this uses a mix of `strncpy` (does NOT NUL-terminate on truncation), `memcpy` + manual NUL, and `snprintf` (heavier than needed).

OpenBSD's **strlcpy(3) / strlcat(3)** are 30-line functions, ISC-licensed, with two guarantees:
1. Always NUL-terminate the destination (unless `dsize == 0`).
2. Return the size that *would have been* needed (so truncation is detectable: `if (strlcpy(buf, src, sizeof(buf)) >= sizeof(buf)) ... /* truncated */`).

Vendoring path: `include/sotos/string.h` + `src/sotos/string.c` (or inline in a header for now). Attribution preserved per ISC notice. Replace every `strncpy` call in `src/{orch,lucas,sotshell,root}/` with `strlcpy`. This is a one-pass mechanical refactor with zero behavioral risk.

### 12.7.2 obsd-β · arc4random · self-contained ChaCha20 PRNG

The AT_RANDOM auxv entry that LUCAS injects on initial-stack setup currently uses **hardcoded 16 magic bytes** (`stack_setup.c`). Musl/glibc binaries use those bytes for stack-canary initialization. A determined attacker (or seasoned malware) inspecting the stack pre-main can fingerprint the constant and detect the emulation.

OpenBSD's **arc4random(3)** is a ChaCha20-based userspace CSPRNG, fully self-contained: no `/dev/urandom`, no file descriptor, no VFS dependency. It needs a one-time seed (kernel HW RNG or boot-time entropy) and then computes cryptographic-quality bytes in-process at very high speed.

Integration:
- Seed at orch BOOTSTRAP from seL4's `seL4_X86_GetCurrentInstant` (timestamp) + the delegated UT physical-address tags + `rdrand` if CPUID flags it. (Triple seed; weakest-link is acceptable for L4-grade entropy.)
- Expose `lucas_arc4random_buf(buf, len)` in the orch.
- `stack_setup.c` fills AT_RANDOM via `lucas_arc4random_buf(random_bytes, 16)` instead of the literal.
- The L11 (Python) and broader-libc-static binaries' `getrandom()` syscall handler also routes through arc4random — unblocks getrandom in one move.

Vendoring path: `include/sotos/random.h` + `src/sotos/random.c`. ~200 lines of C (chacha20.c + arc4random.c).

### 12.7.3 obsd-γ · omalloc-style mmap hardening · guard pages + ASLR

`lucas_sys_mmap` currently uses a bump pointer (`st->mmap_high_water`) and hands out contiguous pages. A buffer overflow in a Linux binary inside a sotBox can therefore march across mapped regions undetected.

OpenBSD's omalloc allocator policy:
- **Guard pages**: insert at least one unmapped page between adjacent allocations. An overrun page-faults instead of silently corrupting the next region.
- **Mmap base randomization**: each `mmap(NULL, ...)` call returns a base picked uniformly from a wide range, not a linear bump pointer. Defeats heap-spray-style address-guessing.

Integration in `lucas_sys_mmap`:
1. After computing `chosen_vaddr` from the bump, insert a 1-page gap (`chosen_vaddr += 4096`); the gap stays *reserved-but-unmapped* in the client vspace.
2. Optionally jitter `chosen_vaddr` by `arc4random_uniform(64)` 4-KiB pages so allocations don't sit on predictable addresses.
3. Mark the guard pages with a sentinel value so the orch's VMFault handler can recognize "this was an overflow, not a normal fault" and route the event to the sentinel (curvature monitor + functor demotion).

This composes with **sotFS-θ**: a sotBox that page-faults on a guard page is auto-promoted to Tier 1 (Ghost) because subsequent mutations are clearly post-corruption.

### 12.7.4 obsd-δ · pledge / unveil paradigm · syscall-promise as functor selector

OpenBSD's **pledge(2)** and **unveil(2)** are runtime declarations: a process *promises* it will only use certain syscall categories and *unveils* the file paths it needs. Subsequent syscalls outside the promise/unveil → process killed.

sotOs adapts this with a key twist · **a pledge violation is a tier-escalation trigger, not a kill**. The sotBox keeps running but transitions through the deception functor (cf. §12.6.2):

- Each sotBox gets a per-binary `pledge_set` at spawn (e.g. busybox `cat` is pledged to `{stdio, rpath}`; `nc` to `{stdio, inet}`).
- The orch's syscall dispatcher checks the sysno against `pledge_set` BEFORE running the handler.
- Violation → `sotbox_promote(st, TIER_1)` (Ghost Mode) OR `TIER_2` depending on policy severity.
- The binary observes the violation as a *successful but ineffective* operation (via the F_1 ghost functor) — it has NO indication anything went wrong; the operator console (`[pledge] pid=N violation: tried 'execve' outside pledge {stdio,rpath} · promoting to Tier 1`) sees the trigger.

Pledge templates are static (`docs/superpowers/specs/pledge-templates.md` future): "compute-only" = `{stdio, rpath}`, "network-client" = `{stdio, inet, rpath}`, etc.  An auditor approves the template per binary type; the orch enforces.

Combined with the curvature monitor (§12.6.1), the sentinel gains TWO orthogonal anomaly signals:
- **Geometric** · Ollivier-Ricci on the sotFS graph.
- **Behavioral** · pledge violations against template.

A binary that violates both (geometric + behavioral) is escalated faster than one that violates one.

### OpenBSD lineage workstream summary

| ID | Scope | Status |
|----|-------|------|
| **obsd-α** | vendor strlcpy / strlcat under `include/sotos/string.h` · replace all `strncpy` in src/ | ✓ landed |
| **obsd-β** | vendor arc4random / ChaCha20 in `src/sotos/random.c` · seed at BOOTSTRAP · AT_RANDOM + getrandom syscall handler | ✓ landed · smoke: `[orch] arc4random seeded` |
| **obsd-γ** | guard pages + ASLR jitter in `lucas_sys_mmap` · sentinel hook on guard-page VMFault | ✓ landed · smoke: `[mmap] pid=. obsd-γ vaddr=` |
| **obsd-δ** | pledge templates + dispatcher gate in orch · violation → tier promotion via deception functor | ✓ landed (2026-05-22 · 00076c9) · sentinel audit trail confirmed |

All four under ISC/BSD-2 (compatible with our MIT/BSD-2). Vendored code goes under `src/sotos/` with the upstream copyright + license notice preserved per ISC §3.

obsd-α and obsd-β are independent of sotFS and can land alongside any sotFS-α work. obsd-γ and obsd-δ compose meaningfully with sotFS-η/θ (curvature) and sotFS-ι (deception functor).

## 12.8 sotNet · capability-based network stack with STAR tiers (post-sotFS cross-cutting)

The third foundational subsystem after LUCAS (process ABI) and sotFS (transactional storage).  **sotNet** brings the same architectural pattern · out-of-kernel, capability-mediated, three-tier deception · to the network stack.

The motivation is direct: modern malware's first move is a C2 beacon or an exfil attempt.  If the OS controls the network at the capability level, it controls the kill chain.

### 12.8.1 Architecture · three Ring-3 processes

Linux puts the network stack in kernel space (Ring 0) where a single bug can compromise the box (Dirty Frag, ksmbd, etc.).  sotNet refuses this trade-off · the entire stack runs in unprivileged Ring 3, fragmented across three audited processes.

**1. `sotOs-net-driver`** · the only process holding the hardware-access cap (MMIO + DMA frames for the real NIC, OR the virtio-net device cap when running in QEMU).  Pushes raw Ethernet frames in/out via two badged endpoints.  Strict input validation; no parsing past the frame envelope.

**2. `sotOs-net-stack`** · the IP/TCP/UDP/ICMP engine.  Receives raw frames from the driver, parses, demuxes by connection, maintains state machines (ARP table, TCP retransmit, UDP demux).  No assumptions about which client sotbox a connection belongs to · the badge on the IPC reply tells it.  Implementation strategy: port a small auditable embedded stack (e.g. lwIP's core minus the OS abstraction shims) to C-only sotOs-style code.  ~3-5 KLOC after stripping.

**3. LUCAS socket-syscall translator** · already in scope.  `socket()` / `bind()` / `connect()` / `send()` / `recv()` etc. become IPCs to `sotOs-net-stack`.  Each Linux `fd` returned from `socket()` is a handle into a LUCAS-side fd table whose entry holds the badge for the sotNet connection.  The Linux binary sees a regular fd; underneath every send/recv is a capability-mediated IPC.

```
┌─────────────────────────────────────────────────────────┐
│  Linux ELF inside sotBox · calls socket / connect / send │
└──────────────────────────┬──────────────────────────────┘
                           │ syscall faults
                           ▼
┌─────────────────────────────────────────────────────────┐
│  LUCAS socket translator · syscalls → IPC               │
│  - per-fd badge stored in lucas_state_t.fds[fd].net_ep  │
│  - tier-aware: F_sotbox decides pass/ghost/phantom      │
└──────────┬──────────────────────────────────────────────┘
           │ IPC (badged)
           ▼
┌─────────────────────────────────────────────────────────┐
│  sotOs-net-stack · IP/TCP/UDP state                     │
│  - per-connection state keyed by (sotbox_badge, fd)     │
│  - emits raw frames to net-driver; demux from driver    │
└──────────┬──────────────────────────────────────────────┘
           │ raw frames (IPC)
           ▼
┌─────────────────────────────────────────────────────────┐
│  sotOs-net-driver · only proc with MMIO/DMA cap         │
│  - virtio-net or e1000 in QEMU; real NIC in production  │
└─────────────────────────────────────────────────────────┘
```

### 12.8.2 STAR network tiers · the same asymmetry, end-to-end

Mapping the deception functor F_0/F_1/F_2 (§12.6.2) onto the network stack.  Each connection inherits its sotbox's functor; the meaning per tier:

**Tier 0 · Pass-Through Controlado**
LUCAS routes traffic verbatim through net-stack → net-driver → wire.  sotNet operates as an invisible Ring-3 sniffer: every packet's metadata (5-tuple, length, timing) gets streamed to `sotShell` for the operator's situational awareness.  No content tampering; no behavioral change.

**Tier 1 · Ghost Connection**
Same functor identity that silences sotFS writes, applied to network send.  `send()` returns the byte count as if everything went out.  Under the hood: net-stack drops the application payload AT THE LUCAS BOUNDARY; raw frames never reach net-driver.  The malware believes its exfil succeeded; not a single byte left the host.  Logs emit `[gnet] pid=N tier=1 · TCP/HTTPS send len=N silently dropped (Ghost Connection)`.

**Tier 2 · Phantom Internet · C2 Redirection**
The atomic cap swap (§12.6.2 η^{0→2}) extends to sockets.  When a Tier 2 sotbox calls `connect(remote_ip:port)`:
- The cap on its socket is atomically remapped from `sotOs-net-stack` (real internet) to **`sotOs-net-phantom`** · a sotOs-internal shadow server.
- net-phantom looks at the destination and selects a scripted persona: fake C2 server for known IoC IPs, fake DNS answer, fake HTTP 200 with a synthetic payload, fake TLS handshake with a self-signed cert the malware will trust.
- The synthetic responses include controlled second-stage payloads (replacements for whatever the malware was about to download) signed by sotOs but designed to look like the attacker's tooling.
- Every byte of the synthetic conversation is logged · the operator sees the attacker's tradecraft, the malware sees a movie net-phantom directs.

This is the network equivalent of L7 Mirror Phantom / sotFS-ε.  Same functor, same compositional semantics, different substrate (sockets instead of inodes).

### 12.8.3 Secure Transactional Sockets · sotNet × STO

Inheriting from STO's OCC machinery, sotNet sockets become transactional:

- Each `send()` allocates an STS transaction id and queues the bytes into a per-connection transactional buffer.
- The actual wire flush is gated on a commit decision.  The commit may be **immediate** (Tier 0 typical) or **deferred** (sentinel holds the bytes until it decides the behavior is benign).
- If the sentinel promotes the sotbox to Tier 1 BETWEEN buffer fill and commit, the buffered bytes are **discarded** (sto_abort).  TCP sequence numbers are rewound to the pre-batch state.  The wire saw nothing.
- This defeats the canonical ransomware pattern: collect key material → encrypt with throwaway pubkey → exfil the symmetric key.  If the sentinel catches the encrypt-then-send sequence before commit, the key never leaves the host.

The same DPO parallel-independence invariant from sotFS lifts to sotNet: two sotboxes' STS transactions on disjoint connections commute trivially; on overlapping connections (multi-process clients of a shared socket), the conflict-check fires the same OCC abort.

### 12.8.4 sotNet sub-milestones (workstream)

| ID | Scope | Status / Demo |
|----|-------|------|
| **sotNet-α** ✓ (2026-05-22 · 8066e91) | LUCAS socket-syscall coverage · `socket`, `setsockopt`, `bind`, `listen`, `accept`, `connect`, `send`, `recv`, `sendto`, `recvfrom`, `getsockname`, `getpeername`, `shutdown`, `close`.  Stubs returning coherent-looking AF_INET / AF_UNIX fds.  No actual packets yet. | busybox `nc -l 8080` returns a valid-looking fd · landed |
| **sotNet-β-1/2/3/4** ✓ (2026-05-22) | `sotOs-net-driver` (virtio-net under QEMU) + `sotOs-net-stack` (lwIP-derived minimal IP+ICMP+UDP).  LUCAS routes `sendto`/`recvfrom` via badged IPC to net-stack · β-4: LUCAS sendto routes UDP through sotnet stack (8066e91 + sotnet branch). | `busybox ping -c 1 10.0.2.2` returns a real reply · landed |
| **sotNet-γ Phase 1** ✓ (2026-05-22 · 909b741) | Tier 1 Ghost Connection · LUCAS-side send/recv drops bytes at LUCAS boundary; net-stack never touched. | `[gnet] pid=N tier=1 · silently dropped (Ghost Connection)` |
| **sotNet-γ Phase 2 scaffold** ✓ (2026-05-22 · d0c404a) | Tier 2 Phantom Internet scaffold · net-phantom process skeleton + cap-swap path wired. | net-phantom process boots; cap-swap route confirmed |
| **sotNet-γ Phase 3** · **PENDING** | Scripted personas in net-phantom · fake C2 / HTTP 200 synthetic payload / fake TLS handshake. | `wget http://malicious.example/payload` returns sotShell-controlled synthetic response |
| **sotNet-δ Phase 1** ✓ (2026-05-22 · Batch 2 X) | Secure Transactional Sockets · per-send STO transaction id + queue + abort path · sentinel can roll back a flow before bytes hit the wire. | sotbox mid-exfil promoted to Tier 1; in-flight TCP buffer sto_abort'd; wire saw nothing |
| **sotNet-ε** · **PENDING** | DNS deception · sotOs-net-stack synthesizes A/AAAA records for sentinel-planted honey domains | `getaddrinfo("malicious-c2.example.")` returns phantom's address |
| **sotNet-ζ** ✓ (2026-05-22 · 3c9df5e) | Operator console · `sotShell` gains `sotnet` subcommand listing active connections per sotbox + tier + bytes-in/out + last-seen 5-tuple | `sotos> sotnet` prints live flow table |

### Why sotNet matters strategically

L1-L8 + sotFS = the OS lies convincingly about filesystem state.  sotNet adds **the OS lies convincingly about the network** · the other half of any non-trivial malware's worldview.  Together they constitute a deception substrate where every primitive the attacker uses to learn or affect the world is mediated by capabilities the sentinel can intercept.

A sentinel that sees both flanks (sotFS curvature + sotNet flow telemetry) gets correlation signals no Linux-userspace EDR can match · because the OS itself is the observer, with full ground truth.

### Open questions for sotNet

1. **Stack source · build vs. port**: write a small auditable C stack from scratch (~3-5 KLOC), or port lwIP's core?  lwIP is BSD-licensed and proven; porting saves months but inherits decisions we didn't make.  Probably: port + audit + strip features we don't need (PPP, SLIP, IGMP, etc.).
2. **virtio-net device handling**: we'll already have the virtio-blk pattern from sotFS-γ Phase 2; reuse the discovery + queue setup; just swap the device class.
3. **DNS resolution** vs. **socket-only**: the moment we want HTTP-style C2 deception, we need DNS · in scope for sotNet-ε.
4. **Cap allocation for per-connection isolation**: each connection gets its own EP cap to net-stack?  Or one EP, demux by tx_id?  Probably the latter for budget reasons (we have ~1024 caps to spend).

## 13. Open questions

1. **Profile system source of truth**: should the Linux identity be in `.cmake` files or in a runtime config? Probably cmake for now (build-time selection), runtime config for tier-2 fake profiles (sentinel can pick which "Linux" the deceived process sees).
2. **fork memory copy strategy** — RESOLVED 2026-05-21: **eager copy** at L3 to keep the lucas-orchestrator simple and the Isabelle refinement tractable. Page-level COW would require dynamic vspace-mapping manipulation that complicates verification. COW is a post-L3 optimization concern, gated on real-world workloads showing fork cost matters.
3. **/proc/<pid>/maps** — RESOLVED 2026-05-21: **fake them**. Evasion tooling and advanced malware inspect `/proc/self/maps` looking for anomalous layouts; exposing the real seL4 / companion address space would break the "Credible Linux" illusion immediately. The orchestrator synthesizes plausible Linux-looking maps per pid. sotOs-native debugging tools query the orchestrator via IPC directly (bypassing LUCAS) when they want ground truth.
4. **TLS / arch_prctl(ARCH_SET_FS)**: musl uses this. We need to actually allocate a TLS region and configure seL4 TCB. Detail-level for L1.
5. **Sentinel detection policy**: this design says "external sentinel, swappable". The actual detectors (rule-based, ML, both) are not specified here. v1 sentinel can be a stub that escalates only on explicit operator command (good for demos).

## 14. Glossary

- **sotBox** — the integrated runtime container for a Linux process on sotOs. Spans LUCAS (ABI translation) + STAR (tier-state machine + escalation). A sotBox has identity (pid), tier state (0/1/2), and a profile (Linux distro it pretends to be).
- **sotBox tier** — operational state of a sotBox: Tier 0 (Transparent Pass-Through), Tier 1 (Ghost Mode), Tier 2 (Mirror Phantom). Tier transitions are driven by sentinel signals.
- **LUCAS** — Linux Unified Compatibility Abstraction Subsystem. The ABI translation layer inside every sotBox.
- **STAR** — STO Transactional Anomaly Response. The tier-state machine, sentinel API, and shadow-STO infrastructure that gives sotBoxes their deception capability.
- **companion** — per-sotBox LUCAS instance handling its syscalls (L1: inline in root; L3+: separate process).
- **orchestrator** — singleton service coordinating spawn/fork/exec/exit. In L3+ the orchestrator owns the sotBox lifecycle.
- **sentinel** — external process detecting anomalies, signaling STAR to promote a sotBox between tiers.
- **shadow STO server** — secondary STO server used when a sotBox is in Tier 2 (Mirror Phantom).
- **honey content** — fake data planted by sentinel inside a Tier 2 sotBox for attackers to find.
- **fake_pid / fake_uid** — Linux identifiers maintained by the sotBox, independent of seL4 identifiers.
- **deception profile** — configurable Linux identity per sotBox (Ubuntu/Alpine/Debian/etc.).

## 15. References

- Existing sotOs codebase commits up to `d2aee78` (bench validation), `2dd0a30` (Isabelle theories).
- `docs/architecture/02-sto-design.md` (STO core concepts)
- `docs/architecture/03-cap-extensions.md` (cap_ext design)
- `docs/decisions/0006-cap-ext-scope-v1.md` (cap_ext scope)
- `docs/decisions/0007-isabelle-manual-specs.md` (verification approach)
- `formal/tla/STO.tla` v3 (transactional + cap_ext spec)
- seL4 fault endpoint documentation (for syscall trap mechanism)
- LKL (Linux Kernel Library) and user-mode-linux as architectural references for the syscall-via-fault model
