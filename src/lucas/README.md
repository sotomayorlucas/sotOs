# LucAs · Linux Unified Compatibility Abstraction Subsystem

The per-sandbox Linux-ABI supervisor. It is what makes seL4 look like Linux to
an unmodified guest binary: the guest issues a normal `syscall` instruction,
the kernel delivers it to LucAs as a fault (ADR-006), and LucAs answers with
Linux semantics.

`ONBOARDING.md` sends a new reader here in their first hour, so this file is
kept current. It previously described the **L1 milestone** — "load and run a
static Linux ELF that calls `write(1, "hello world\n") + exit_group(0)`", with
LucAs as "a static library linked into root" — which was accurate roughly 200
syscalls ago and had not been touched since.

## What it is now

- **205 dispatch cases → 194 distinct handlers** (`dispatch.c`). The cardinal
  rule is that a real Linux almost never answers `ENOSYS` for a common call, so
  the supervisor closes gaps aggressively. Twelve syscalls stay unhandled on
  purpose — `waitid`, `recvmmsg`, the `timerfd`/`signalfd`/`inotify` families
  and three `rt_sig*` calls — because libc falls back cleanly and an inert
  timerfd or inotify fd risks hanging a guest poll loop. That list is the one
  `tools/abi-gate.sh` allows; anything else reaching the ENOSYS stub fails the
  gate.
- **A VFS with 11 backend vtables over 12 mounts** (`vfs.c`), resolved by
  longest-prefix match: the sotFS graph, the static canary tree, procfs, the
  real sysroot, per-session COW overlays, and more.
- **A dynamic ELF loader** (`elf_loader.c`, `elf_segments.c`) that runs real
  Alpine `ld-musl` and glibc binaries, with `PT_INTERP`, lazy `mmap` of
  libraries, and per-segment bounds validation on every image.
- **Threading and futex**, `fork`/`vfork`/`execve`, signals, `mmap`/`MAP_FIXED`,
  AF_UNIX with `SCM_RIGHTS` fd passing.
- **The tier machinery** (`functor.c`) — `lucas_set_tier()` is what STAR calls
  to move a sotBox between pass-through, silenced and isolated.
- **pledge/unveil** (`pledge.c`, `unveil.c`). Note that spawns which pass a
  mask of 0 run as `PLEDGE_ALL`; the attacker-facing spawns currently do, and
  `orch/spawn.c` logs it on every spawn so the gap is visible rather than
  implicit.

## Where it runs

LucAs is a static library, but not "linked into root" as the old text said: it
is linked into **`sotOs-lucas-orch`**, the orchestrator ELF, alongside sotFS,
sotNet, sotGuard and sottrace. `src/root/CMakeLists.txt` also links it. That
concentration is a deliberate trade-off with real consequences — a memory bug
in any of those subsystems has the authority of all of them — and splitting it
is tracked as future work, not settled design.

## Reading order

`dispatch.c` (the table) → `fault_loop.c` (how a syscall arrives) →
`handlers_*.c` (one file per domain) → `vfs.c` (how paths resolve) →
`functor.c` (how tiers move).
