# gVisor syscall oracle · first findings

ADR [0008](decisions/0008-inherit-tests-and-patterns-not-code.md) decided to
inherit gVisor's syscall suite as a compatibility oracle. This is what it found
on the first run, 2026-09-16.

How to reproduce:

```sh
just gvisor-oracle-build          # once · fetches gtest + abseil
just build
just gate-gvisor-oracle 'LseekTest.*'
```

The same static ELF runs on the Linux host and inside sotOs; the divergence
between the two is the finding. The host leg passes 400/400 of the selected
cases, so every divergence below is sotOs, not a flaky test.

## Confirmed divergences

### 1. `dup` does not share the file offset — `LseekTest.EtcPasswdDup`

```
lseek.cc:192: Value of: lseek(fd2.get(), 0, 1)
  Expected: is equal to 1000
    Actual: 0
```

The test opens `/etc/passwd`, seeks fd1 to 1000, `dup`s it, and reads the offset
through fd2. POSIX says a duplicated descriptor shares the **open file
description**, offset included; sotOs gives the copy its own offset starting at
0.

This is the one with real blast radius beyond the test suite. Shell redirection
(`>>`, `2>&1`), `posix_spawn` file actions and any library that dups a handle to
hand it to a child all assume a shared offset. The serial confirms the dup
happened (`[lucas] dup2(oldfd=57, newfd=3) · kind=2`), so the descriptor is
being copied without being aliased to one description.

### 2. `SEEK_END` on a `/proc` file returns a size — `LseekTest.ProcFile`, `LseekTest.ProcStatTwice`

```
lseek.cc:140: Value of: lseek(fd.get(), 0, 2)
  Expected: -1 (failure), with errno PosixError(errno=22 Invalid argument)
    Actual: 1223
```

Linux `/proc` files are generated on read and have no end to seek to; the kernel
returns `EINVAL`. sotOs answers with a byte count, which is what a regular file
would do. Anything that probes a file's size by seeking to the end — a very
common idiom — gets a plausible-looking wrong answer instead of an error, and
this is precisely the class ADR 0008 predicted: not a missing syscall, a syscall
that succeeds where Linux fails.

### 3. `SEEK_END` on a directory returns 0 — `LseekTest.SeekCurrentDir`

```
lseek.cc:158: Value of: lseek(fd.get(), 0, 2)
  Expected: (is equal to 9223372036854775807) or (-1, errno EINVAL)
    Actual: 0
```

Linux answers either `INT64_MAX` or `EINVAL` depending on the filesystem. sotOs
answers 0, which is neither.

### 4. `pread64` edge cases — `Pread64Test.{BadOffset,Overflow,Pread64WithOpath,WriteOnlyNotReadable}`

Four divergences in one syscall's error paths: a negative offset, an offset that
overflows, a descriptor opened `O_PATH`, and a descriptor opened write-only.
Every one is an `errno` the ABI is supposed to produce and does not. The happy
path of `pread64` works — which is the point ADR 0008 makes about where the cost
actually is.

### 5. A fault loop in the `chmod` path

```
[lucas] FAULT UserException (slot=0) · faultIP=0x413ede addr=0x100ffb60
[lucas] non-syscall fault cap reached (slot=0) · suspending client
```

`ChmodTest.ChmodFileSucceeds` makes the guest fault repeatedly at one address
until the fault cap suspends it. Containment behaved correctly — the host
survived — but the guest never gets a syscall result, and the suspension
truncates the run, so every case after it reports ABSENT rather than passing.
Triage this one first: it is the only finding here that stops the oracle from
measuring the rest.

## What is NOT a finding

`UnameTest.SetNames`, `UnameTest.UnshareUTS`, `StatTest.StatxMntIdBindMount`,
`RlimitTest.DupLimitedByNROpenSysctl` and `FcntlLockTest.GetLockRespectsPIDNamespace`
skip on the host too — they need root or namespaces. They are skipped, not
passed, on both sides.


---

# TDD round 1 · 2026-09-16

Driven from the failures above, red → green, one syscall at a time. ChmodTest
went from **0 measurable cases** (the whole run aborted) to **14 of 19 agreeing
with Linux**.

| | measurable | agree | diverge |
| --- | --- | --- | --- |
| before | 0 (run aborted) | — | — |
| + `capget`/`capset` | 19 | 6 | 13 |
| + DAC on `open`, `chmod` persisted | 19 | 10 | 9 |
| + real `fchmod` | 19 | **14** | 5 |

## What was implemented

**`capget` / `capset` (125 / 126)** — `src/lucas/handlers_proc.c`. Real
per-sotbox capability sets, seeded from the persona (uid 0 → full set), with
Linux's two invariants enforced on `capset`: the permitted set may not gain
bits, and effective must stay a subset of permitted. The bad-version contract
is reproduced too — write the preferred version back into the header, return
`EINVAL` — because that is how userspace negotiates.

This one was worth far more than its size. The gap was not "one test fails":
gVisor's capability helper `CHECK`-failed on the `ENOSYS`, called `abort()`,
and took the rest of the run with it.

**DAC enforcement on `open`** — `src/lucas/backends_sotfs.c`. `chmod` was
accept-only (logged, returned 0, stored nothing) so a file chmod'ed to 0466
still opened `O_RDWR`. Now the mode is persisted on the inode and `open`
enforces the owner triad.

Safe to add to a running system because of Linux's own first rule:
`CAP_DAC_OVERRIDE` bypasses the mode bits entirely. Every existing sotOs
workload is a uid-0 guest that still holds that capability, so none of them
change behaviour — only a caller that deliberately dropped it gets enforcement.

**`fchmod` (91)** — `src/lucas/handlers_fs.c`. Was a no-op returning 0 with the
comment "sotFS doesn't track perms". It does now. Returns `EBADF` for a closed
or unnamed descriptor instead of claiming success, which is the part that
matters: a caller told "0" believes a permission change happened.

**Fatal signals terminate** — `src/lucas/handlers_proc.c`. `kill`/`tgkill`
terminated on SIGKILL/SIGTERM/SIGINT and *ignored everything else*, SIGABRT
included. glibc's `abort()` resets the handler to SIG_DFL and re-raises; when
the raise returned, `abort()` fell through to its unreachable guard — a `hlt`,
which is privileged — and the guest faulted on that instruction until the fault
cap suspended it. SIGABRT/QUIT/ILL/TRAP/BUS/FPE/SEGV/SYS now terminate, as
Linux does. The `UserException` fault loop is gone.

## A bug the oracle found in the fix itself

The first DAC implementation indexed `g_sotfs.inodes[inode_id]`. Inode IDs are
**1-based** (`sotfs_alloc_inode` sets `id = slot + 1`), so that reads the inode
*after* the one meant. The tell was in the deny log: a check on `/` reported
`kind=0 mode=00` — the root directory as a free slot. `chmod` had the same
off-by-one, which is why the first test appeared to pass: it wrote the mode to a
neighbouring inode and read it back from the same wrong place, twice. Both now
go through one helper that states the mapping once.

Worth recording because it is the argument for the oracle in miniature: the
test did not just find a missing syscall, it found a wrong implementation of the
thing written to satisfy it.

## Still open

- **A `VMFault` in a forked child** during `TruncateTest.TruncateNonWriteable`
  (`faultIP=0x7bcdd3`, slot=1). Different class from the `hlt` loop — a real
  page fault, not a privileged instruction — and it still truncates a broad run.
  Next thing to triage.
- The `dup` shared-offset divergence from the first round is untouched. It has
  the widest blast radius of anything here (shell redirection, `posix_spawn`
  file actions) and deserves its own round.
- `ChmodDirSucceeds` / `FchmodatNotDir` need permission checks on the *path
  walk* (directory `x`/`r` bits), and `*WithOpath` needs `O_PATH` tracked on the
  descriptor. Neither is faked here.


---

# TDD round 2 · 2026-09-16

Round 1 left one blocker: a fault loop truncated every broad run, so most cases
reported neither pass nor fail. That is now gone. The suite runs to completion
inside sotOs with **zero faults**.

| | comparable | agree | diverge | absent |
| --- | --- | --- | --- | --- |
| end of round 1 | 44 | 29 | 15 | 9 |
| end of round 2 | **53** | **33** | 20 | 11 |

The headline is not the +4 agreements, it is the **PASS · no faults**: the
measurement stopped being truncated, so the remaining divergences are now real
answers rather than "we never got that far".

## What was implemented

**fork() copies the image's REAL span** — `src/lucas/elf_segments.c`,
`src/orch/fork.c`, `src/lucas/state.h`.

fork copied two hardcoded 2 MiB windows: `0x400000..0x600000` shared read-only
as TEXT, `0x600000..0x800000` copied as DATA. That fits busybox and every
fixture written before it. The 5 MiB static C++ suite has `.text` running to
`0x7fdcd0` and `.data`/`.bss` past `0x900000`, so the child was born missing its
own globals and VMFaulted on the first one it touched (`addr=0x90efb8`, reading
a global right after `set_robust_list`).

The loader now records the true load span from the PT_LOAD headers
(`img_lo`/`img_hi`) and fork uses it: `0x400000..0x91e000`, 798 pages copied
instead of 512. The read-only half is still SHARED rather than copied, so the
per-fork frame cost does not change for anything that already worked, and the
historic window remains the fallback when no span was recorded.

**A process can signal itself** — `src/lucas/handlers_proc.c`.

`kill`/`tgkill` resolved targets by `synthetic_pid` (= slot + 1) and rejected
anything above 8 with a silent `ESRCH`. But the pid a guest knows itself by is
`display_pid` — the random value `getpid()`/`gettid()` return (OBSD-ζ). So
glibc's `raise()`, which is `tgkill(getpid(), gettid(), sig)`, arrived as a
five-digit pid and was refused.

The consequence was far larger than "kill is picky". `raise()` failing means
`abort()` cannot terminate, so glibc falls through to its unreachable `hlt` —
a privileged instruction — and the guest faults on it until the fault cap
suspends it. **Every CHECK failure in the suite became a fault loop that
truncated the run.** Resolving by `display_pid` first, with `synthetic_pid` as
the fallback orch and procd still use between themselves, ends it.

Together with round 1's "fatal signals terminate", an aborting guest now dies
the way Linux makes it die, and a failed assertion costs one red case instead of
the rest of the run.

**The filter channel stopped truncating silently** — `include/orch/proto.h`,
`src/sotshell/main.c`, `src/orch/main.c`.

Self-inflicted, and worth recording. The `--gtest_filter` travelled in 64 bytes;
a filter naming seven suites is 90 characters. The tail was cut off, so three
whole suites never ran and their cases reported as "sotOs never returned a
result" — indistinguishable from a crash, and it sent me looking for a bug in
the guest. The channel is now 248 bytes and an over-long filter is REFUSED with
a message rather than quietly shortened.

## Still open

- `unshare` (272) is `ENOSYS`. `TruncateTest.TruncateNonWriteable` and
  `UnameTest.UnshareUTS` both need namespaces; they now fail cleanly instead of
  faulting, which is the honest outcome, and `UnshareUTS` still ends the run
  early because the process exits inside it.
- `dup` shared offset — untouched since round 1, still the widest blast radius.
- Path-walk permission checks (`ChmodDirSucceeds`, `FchmodatNotDir`) and
  `O_PATH` tracking on descriptors (`*WithOpath`).

## Regression after both rounds

`demo-auto short` and `safe` PASS · smoke 41/12 unchanged · `gate-egress-dns`
PASS · `gate-gtk3-window` PASS · `run-doomwl` SDL_Init OK. The fork and kill
changes are in the core path, so these were run deliberately, not assumed.


---

# TDD round 3 · 2026-09-16 · `dup` shares the file offset

The finding with the widest blast radius, from round 1, is closed.

| | comparable | agree | diverge | absent |
| --- | --- | --- | --- | --- |
| end of round 2 | 53 | 33 | 20 | 11 |
| end of round 3 | **60** | **39** | 21 | **1** |

Only one case is still unreported by sotOs — the runs no longer truncate at all.

## Open file descriptions

`lucas_fd_t` carried its own `cursor`, and `dup`/`dup2`/`dup3` copied the whole
entry, so each descriptor got a COPY of the offset. POSIX says a dup duplicates
the *descriptor* while both keep referring to one **open file description**, and
the offset belongs to the description. Seeking one therefore has to move both.

This is not test pedantry. Shell redirection (`>>`, `2>&1`), `posix_spawn` file
actions and every library that hands a duplicated handle to a child assume that
shared offset; two "independent" offsets mean an appending writer silently
overwrites what the other just wrote.

`lucas_state_t` now holds a small table of descriptions
(`ofd_cursor[]` + `ofd_refs[]`) and each fd carries an index into it. Every
offset read or write in the read/write/lseek/pread/pwrite/getdents/sendfile
paths goes through `lucas_fd_cursor()`; `dup2` calls `lucas_fd_share_cursor()`
so the copy becomes a real second reference, and `close` drops it.

Two decisions worth stating, because both were failure modes avoided rather
than style:

- **An index, not a pointer.** `fork()` copies `lucas_state_t` wholesale, so a
  pointer would leave the child's descriptors aiming into the parent's struct.
- **One-based, not zero-based.** This codebase memsets fd entries in several
  places. With a zero-based index a zeroed entry would silently claim
  description 0 and alias every such fd to a single offset — a bug that would
  have looked like random file corruption, not like a dup problem.

Allocation is lazy, so no open path had to change: an fd that is never dup'd
keeps using its private field and behaves exactly as before. If the table is
ever exhausted the accessor falls back to the private field — degraded, but
never wrong in a new way.

`LseekTest.EtcPasswdDup` now passes, with both dups visible on the serial and
the second one reading back the offset the first descriptor moved.

## `dup` and close-on-exec

`DupTest.Dup3` came along with it. FD_CLOEXEC is a property of the DESCRIPTOR,
not of the open file, and it is the one flag a dup is defined to DROP — the
struct copy was carrying it over, so a descriptor dup'd from a cloexec one would
vanish across `execve` and take the redirection with it. And `dup3` was
discarding its `flags` argument entirely, so it neither honoured `O_CLOEXEC` nor
rejected anything else with `EINVAL`. Both fixed.

`DupTest.DupClearsCloExec` is still red, but no longer for that reason: it fails
at `CheckSameFile`, because `fstat` on an **eventfd** returns `EBADF`. That is
an eventfd gap, and a separate round.

## Regression

The offset change is in the hottest path in the OS — read, write, lseek, pread,
pwrite, getdents, sendfile, close, dup — so this was run in full rather than
assumed: `demo-auto safe` PASS · `demo-auto full --acts 3` PASS (wine, doom,
gtk3) · smoke 41/12 unchanged · `gate-egress-dns` PASS · `gate-gtk3-window`
PASS · `run-doomwl` 242 commits.

## Still open

- `fstat` on an eventfd (`EBADF`) · `DupTest.Dup3WithOpath` needs `O_PATH`
  tracked on the descriptor · `DupTest.Rlimit` needs `RLIMIT_NOFILE`.
- `unshare` (272) is `ENOSYS`; the namespace tests fail cleanly on it.
- `SEEK_END` on `/proc` files and on directories, from round 1.
- Path-walk permission checks (`ChmodDirSucceeds`, `FchmodatNotDir`).


---

# TDD round 4 · 2026-09-16 · eventfd

`DupTest.DupClearsCloExec` failed on `fstat` of an eventfd, so this round went
after eventfd itself. **6 of 6** non-threaded cases now agree with Linux
(`Nonblock`, `SmallWrite`, `SmallRead`, `IllegalPread`, `IllegalPwrite`,
`BigRead`); `BigWriteFails` skips on both sides because it requires kernel 6.9+.

## What it was

A stub. `eventfd2` parked an fd with no backend and kept the counter in a
parallel array indexed by **allocation order**, so the counter never mapped back
to the fd — three eventfds in a row all got fd=3 and slots 0, 1, 2 — and
`read`/`write` on it answered `EBADF`.

## What it is now

A real object with its own fd kind. The 64-bit counter lives in the shared open
file description built in round 3, which is how Linux models it too: the counter
belongs to the file, so a dup'd eventfd shares it. The contract from `man 2
eventfd` is implemented as written — `EINVAL` below 8 bytes (a bigger read is
fine, only the first 8 are written), `EAGAIN` on an empty counter,
`EFD_SEMAPHORE` decrementing by one, `EINVAL` on `UINT64_MAX`, `ESPIPE` for
`lseek`/`pread`/`pwrite`, and unknown flags rejected rather than ignored.

Blocking reads return `EAGAIN` rather than parking. That is a deliberate
limitation, stated in the code: a sotbox blocked forever on an empty eventfd
would hold the orchestrator's fault loop. `EventfdTest.BlockingWrite` needs real
blocking plus threads and is left red.

## Two bugs found while fixing it, both mine

**`close()` on the new fd kind returned `EBADF`.** The old stub deliberately
used `LUCAS_FD_VFS` so the close path would accept it; giving eventfd its own
kind dropped it into a fall-through that ends in `if (!e->mount) return EBADF`.
The test body passed and then the RAII wrapper aborted on destruction — the
symptom pointed at the destructor, the cause was the close path.

**`poll`/`epoll` never learned about it.** `lucas_eventfd_readable` was written
and then not wired, so the readiness switch hit `default: return 0` and reported
the fd as never ready. GLib's main loop uses an eventfd as its cross-thread
wakeup, so this is not a detail.

## The regression, and what it actually was

Smoke dropped from 41/12 to 28/25. Isolating it (revert eventfd to the stub →
41/12, restore → 28/25) proved eventfd was the trigger. It was not the cause.

`gtk3-widget-factory` is a forever-running GUI app, and its own comment says so:
*"the TERMINAL GUI app of the auto-demo … the fault loop runs unbounded until
the boot ends"*. It was sitting **mid-battery**, with ~40 commands after it that
therefore could never run in a FULL build. That was invisible because the broken
eventfd made the app bail out early, so the battery carried on past it.

Fixing eventfd made the app work, the app then correctly ran forever, and the
truncation became visible. The 41/12 baseline was itself an artifact: those
signatures were being measured only because a GUI app was failing.

Moving the entry to the end of the battery restores 41/12 **with a working
eventfd**. The file already carries a note about exactly this failure with a
different entry (a stray `bbsh` left the headless demo captive and "every demo
command after it silently never ran"), so the lesson is now recorded twice, next
to the entry that needs it.

## Regression

`demo-auto safe` PASS · `demo-auto full --acts 3` PASS · smoke 41/12 restored ·
`gate-gtk3-window` PASS · `run-doomwl` 317 commits · `gate-egress-dns` PASS.

## Still open

- `EventfdTest.BlockingWrite` and `NotifyNonZero` need blocking reads and
  threads.
- `DupTest.Dup3WithOpath` needs `O_PATH` tracked on the descriptor;
  `DupTest.Rlimit` needs `RLIMIT_NOFILE`.
- `unshare` (272), `SEEK_END` on `/proc` and directories, path-walk permission
  checks.


---

# TDD round 5 · 2026-09-16 · closing the round-1 list

Two whole suites are now green against Linux: **LseekTest 14/14** and
**ChmodTest 19/19**. DupTest is 9/10.

| | comparable | agree | diverge |
| --- | --- | --- | --- |
| end of round 4 | 60 | 39 | 21 |
| end of round 5 | **66** | **56** | 10 |

## `lseek(SEEK_END)` has three behaviours, not one

sotOs answered `size + offset` for everything, which produced plausible-looking
wrong numbers instead of errors — the worst kind of divergence, because callers
believe them. Linux distinguishes:

- **directory** (`/proc/self`, `/sys/devices`, the cwd) · must SUCCEED;
  filesystems return either `MAX_LFS_FILESIZE` or `EINVAL`, and the former is
  accepted everywhere the tests look. sotOs said 0.
- **generated file under `/proc` or `/sys`** · `EINVAL`. Their contents are
  produced at read time and have no end to seek to. sotOs reported a byte count,
  so the very common "seek to the end to learn the size" idiom got a number that
  looks right and is not.
- **everything else** · size + offset, unchanged.

## `O_PATH` was not tracked

An `O_PATH` descriptor names a LOCATION, not an open file: stat, dup, close and
use as a dirfd are fine, but `read`, `write`, `pread`, `pwrite` and `fchmod` are
`EBADF`. Untracked, sotOs served content through it — a capability the caller
explicitly declined to ask for. One predicate (`fd_is_opath`) now gates each.

## `F_GETFL` leaked a descriptor flag

`F_GETFL` returns FILE STATUS flags; `O_CLOEXEC` is a DESCRIPTOR flag and
belongs to `F_GETFD`. sotOs keeps both in one word for convenience and was
returning the lot, so `F_GETFL` on an `O_PATH` fd answered `0x280000` instead of
`0x200000`. Masked on the way out.

## `fstat` on an eventfd

Left over from round 4: eventfd had no `fstat` case and fell through to `EBADF`.
Linux backs it with an anonymous inode and the call succeeds. `st_ino` is keyed
on the shared open file description, so two fds dup'ed from one eventfd report
the same `dev`/`ino` — which is exactly the identity `CheckSameFile` compares.

## Two that matter beyond the test suite

**A read-only descriptor was writable.** `write()` on an fd opened `O_RDONLY`
succeeded. Linux returns `EBADF`. On a containment host that is worse than a
conformance gap: a contained client holding a read-only handle could mutate the
file behind it. Now checked, scoped to VFS fds because pipes, sockets, stdio and
eventfds carry their own conventions in that flags word.

**`errno` leaked existence.** `open()` of a missing name inside a directory with
no search permission returned `ENOENT`. Linux checks the parent's search bit
FIRST and returns `EACCES`, precisely so the error cannot tell a caller with no
right to look whether the name is there. On a deception host, answering `ENOENT`
first is the kind of oracle the whole design exists to deny. The permission
check now runs before the not-found answer, and `CAP_DAC_READ_SEARCH` bypasses
it as on Linux.

Also: `fchmodat(dirfd, "", ...)` is `ENOENT`, not `EBADF` — an empty pathname is
rejected before the descriptor is ever consulted.

## Regression

smoke 41/12 unchanged · `demo-auto safe` PASS · `demo-auto full --acts 3` PASS ·
`gate-gtk3-window` PASS · `gate-egress-dns` PASS. The `O_RDONLY` write check is
the riskiest change in this round and was verified against the full battery
rather than assumed.

## Still open

- `DupTest.Rlimit` needs an fd table of 202 entries; `LUCAS_MAX_FDS` is 64. That
  is an architectural limit, not a bug — worth a decision, not a patch.
- `Pread64Test.{BadOffset,Overflow,WriteOnlyNotReadable}` · the read side of the
  access-mode check plus negative/overflowing offsets.
- `TruncateTest.FtruncateDir` and friends.
- `unshare` (272) · eventfd blocking reads and threads.


---

# TDD round 6 · 2026-09-16 · the fd-table decision, and threads

## Decision: `LUCAS_MAX_FDS` stays at 64

`DupTest.Rlimit` hardcodes fd 201, so it needs a table of at least 202 entries.
`lucas_fd_t` carries `wl_rx[256]`, `wl_in[96]` and `fd_path[256]` — about 700
bytes an entry:

| | per sotbox | × 8 slots |
| --- | --- | --- |
| 64 fds (today) | ~45 KiB | ~360 KiB |
| 202 fds | ~141 KiB | ~1.1 MiB |

The memory is affordable. The reason for saying no is what the 64 IS: a
contained client cannot hold more than 64 descriptors, and that bound is a
containment property, not an accident of sizing. Tripling it to satisfy one test
would weaken a real guarantee to make a number go up. ADR 0008 calls this suite
an **oracle**, not a specification to satisfy — and this is exactly the case
where the distinction earns its keep. `DupTest.Rlimit` is a deliberate,
documented divergence.

What DID come out of it: **`RLIMIT_NOFILE` is now real.** `setrlimit` was
accept-and-log, so a process lowering its own descriptor limit had that silently
voided — wrong on any kernel, and pointedly wrong on a containment host. A
self-imposed limit is now stored, enforced at every fd allocator, and reported
back by `getrlimit`/`prlimit64`. The DEFAULT reported value is unchanged: it
stays the Alpine-shaped 524288, which is a deception choice already made in the
tree and not mine to quietly reverse.

## Threads: `exit(2)` was killing the process

`lucas_sys_exit` forwarded straight to `exit_group` under the note *"equivalent
for single-threaded L1"*. True when written; false since real threads arrived.
In Linux `exit(2)` ends the CALLING THREAD and only `exit_group(2)` ends the
process, so every pthread returning from its start routine took the whole
process with it — a worker finishing normally killed a main thread sitting in
`pthread_join`. `lucas_thread_exit_one` now retires the single thread, doing
exactly what the suspend-all path does per entry and in the same order.

## And the joiner never woke

With the thread retiring cleanly the test still hung, because
`CLONE_CHILD_CLEARTID` was being discarded: the clone path set
`thread_list[slot].clear_tid_ptr = 0` immediately below a comment saying that
this is where the value gets stashed. Nothing ever zeroed the address or woke
the futex, so `pthread_join` parked and stayed parked after the thread it waited
for had exited.

Fixing that exposed a second one my own change had created: the clone path chose
its slot with `n_threads++`. That worked while threads only ever disappeared all
at once; once a single thread can retire, the count no longer tracks which
entries are occupied and the next clone would land on a live thread's slot. It
now scans for a free entry.

## Honest note on `BlockingWrite`

It passes — but **not because blocking reads work**. sotOs's reader thread only
runs after the main thread has already written three times, so the counter is
non-zero by the time the reads happen and `EAGAIN` never comes up. Blocking
eventfd reads are still unimplemented, and deliberately so: parking a sotbox on
an empty eventfd would hold the orchestrator's fault loop. A test passing for
the wrong reason is worth writing down, because the next person will otherwise
read that green as coverage it is not.

## Score

| | comparable | agree | diverge |
| --- | --- | --- | --- |
| end of round 5 | 66 | 56 | 10 |
| end of round 6 | **67** | **57** | 10 |

The number barely moved; what moved is that threads no longer kill their own
process, which is worth more than the case count shows.

## Regression

smoke 41/12 unchanged · `demo-auto safe` PASS · `demo-auto full --acts 3` PASS ·
`gate-gtk3-window` PASS (the threads-heaviest gate there is — GLib spawns nine
pool threads). exit/clone are core paths, so this was run, not assumed.

## Still open

- `Pread64Test.{BadOffset,Overflow,WriteOnlyNotReadable}` · the READ side of the
  access-mode check, plus negative and overflowing offsets.
- `TruncateTest.FtruncateDir` · `unshare` (272) · blocking eventfd reads.
- `EventfdTest.NotifyNonZero` needs epoll edge-triggered wakeups from a thread.
