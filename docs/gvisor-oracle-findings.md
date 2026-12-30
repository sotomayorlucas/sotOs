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
`display_pid` — the random value `getpid()`/`gettid()` return (OBSD-). So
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
signatures were being measured only because a GUI app was failing. Since 2026-12-30 the script leaves it 20 s on
screen and closes it with `kill`, so what follows it runs (S-059).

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


---

# Round 7 · 2026-09-16 · closing the access-mode family, and widening the net

## Access mode and offsets

A descriptor used in a direction it was not opened for did the I/O anyway.
Linux answers `EBADF` for read/write/pread/pwrite — and, inconsistently but
documentedly, `EINVAL` for `ftruncate`.  Both are now honoured exactly, because
a suite that checks exact errno values is the entire reason this oracle exists.

`p{read,write}` offsets were taken as an unsigned cursor, so `-1` became a seek
near the top of the address space and an overflowing offset silently wrapped —
each answered "0 bytes, no error" where Linux answers `EINVAL`.

`truncate()` by path was accept-only: it logged and returned 0 for ANYTHING, so
truncating a path that does not exist, a directory, or a file the caller may not
write all reported success.  One stub, three wrong answers — and the first of
them (`truncate("/foo/bar")` succeeds) is exactly what a program uses to decide
a file is there.

**64 of 67 agreed** on the original thirteen suites, with all three remaining
divergences having a stated cause rather than an open question.

## The oracle got 10x wider

13 test files -> **27**, 67 cases -> **724**, covering access, open, stat,
getdents, link, symlink, rename, mkdir, unlink, write, fsync and statfs on top
of what was there.  The binary is 6.6 MiB against ~11 MiB of binstore headroom,
so the fixed cost (gtest + absl + libstdc++) is paid and each further test file
costs about 74 KiB — roughly sixty more fit before the region is a constraint.

Two things had to change for that to be measurable at all:

**The harness needed an anchor.** Bazel guarantees `TEST_TMPDIR` and a working
directory that outlives every test; neither exists here and the guest has no
shell to export one.  Six of the new suites chdir into a temporary directory and
then REMOVE it, after which gtest aborts with "Failed to get the current working
directory" and the run reports nothing.  The shim now sets `TEST_TMPDIR` and
anchors the cwd itself, so the binary is self-contained on both sides.

**Some tests hang.** Four `FcntlLockTest` cases park on a file lock they expect
a peer process to release and never wake outside a Bazel runner — measured, the
HOST reference stops dead and 176 of 724 cases are never reached.  A hang is not
a failure: it produces no verdict on either side and destroys the measurement
instead of contributing to it.  They are excluded by name in
`src/test/gvisor-syscalls/SKIP`, each entry carrying what was observed so the
next person can retest rather than inherit a superstition.  Nothing that merely
FAILS is listed there — a failure is the finding.

The gate's default filter is now the whole suite.  It named four test suites,
from when the oracle held one; with 44 in the binary a narrow default measures a
corner and reports it as though it were the score.


## A contained client could abort the supervisor

The widened suite found this on its first full run, and it is the most serious
thing in this document.

`OpenTest.AppendConcurrentWrite` starts five threads and has each append 10 000
bytes to one file, one byte at a time. sotOs charges client-vspace bookkeeping
to the faulting box's arena (by design — that is what makes arena-revoke reclaim
it), so 50 000 single-byte appends exhaust it:

```
[arena] retype failed ... EXHAUSTED ut=32MiB retyped=8157 (=31MiB) reused=0 freelist=0 cslot_bump=8192/8192
[orch] orch_parent_new_pages: vka_alloc_frame failed (err=-1)
reserve_entries_mid: Failed to allocate and map book keeping frames
Assertion failed: error == seL4_NoError ... perform_reservation
seL4 root server abort()ed
```

`orch_parent_new_pages` returned NULL correctly. The problem is downstream:
libsel4utils' `perform_reservation` **asserts** on a failed bookkeeping map and
abort()s the root server. So a contained client that merely spends its memory
budget took the supervisor down with it — the same class as commit 4c35d26 ("a
contained fault killed the host"), reached by a different road.

orch has its own memory precisely so it can outlive a client that has none left.
When the arena is exhausted for a frame that backs ORCH's page tables, the
allocation now falls back to `orch_vka()` and the box is flagged
`marked_for_teardown`: the budget is blown and it must be reaped, but that is a
decision orch makes while still running rather than a crash.

Verified: 0 root-server aborts, the fallback fires once, the client is reaped,
the arena is revoked, and the operator console comes back.

**Why the budget ran out — corrected.** My first reading was "something in the
write path leaks per write". That is wrong, and worth recording as wrong: the
31 MiB is not bookkeeping and not a leak, it is the client's own memory.

`lucas_lazy_register` is only wired for FILE-BACKED mappings. An **anonymous
mmap is committed eagerly**, so it costs its full length in frames the moment it
is made. glibc gives each pthread an 8 MiB stack:

```
[mmap] pid=1 obsd- vaddr=0x40004000 len=8392704 guard@0x40805000
```

Five threads is 40 MiB of stack against a 32 MiB arena. The writes are
incidental; the test would exhaust the arena before writing a byte.

This is the finding, and it is bigger than one test. On Linux a stack
reservation is free until touched, so an 8 MiB default costs nothing — which is
why nobody thinks about it. Here every thread costs its whole reservation up
front, so ANY ordinary multithreaded program (and any large `malloc` arena, and
anything using `MAP_NORESERVE`) is far more expensive on sotOs than the same
binary is on Linux. Lazy anonymous mappings are the fix; the file-backed
machinery to build on already exists.

`reused=0 freelist=0` in that log is a separate, smaller observation: the frame
free-list is fed only by `munmap`, and this workload never unmaps.


## The operator console truncates a long command without saying so

Worth its own entry, because it cost an hour and it will cost the next person
the same.

The gate typed the exclusion list as part of `syscalltest <filter>`. With five
patterns that line is 220 characters. The guest received **117**:

```
[oracle] typing 'syscalltest *-FcntlLockTest.SetWriteLockThenBlockingWriteLock:...:OpenTest.AppendConcurrentWrite'
guest:  Note: Google Test filter = *-FcntlLockTest.SetWriteLockThenBlockingWriteLock:FcntlLockTest.SetReadLockThenBlockingWriteLock:FcntlLockTest.SetW
```

The tail was dropped in silence, so the suite ran the very test the list existed
to exclude, died at case 56 of 720, and the gate logged the filter it had *sent*
— which matched what was intended and told you nothing. Every layer reported
success while the measurement was being cut in half.

`MAX_LINE_LEN` in the shell's parser is 512, so the limit is further down, in
the console input path. Not chased, because the right fix was elsewhere: the
exclusions are now COMPILED INTO the oracle from `SKIP`. They belong to the
oracle, not to the invocation, and an exclusion that only works when the command
line is short enough is not an exclusion.

The console limit itself remains open, and anything else that types a long
operator command is exposed to it.


## Lazy anonymous mmap · attempted, and backed out

The finding above (anonymous mappings committed eagerly, so an 8 MiB pthread
stack costs 8 MiB the moment it is made) is real and still stands. The fix is
NOT in the tree, and this records how far it got and exactly where it stopped,
so the next attempt starts from evidence rather than from scratch.

**What worked.** Registering an anonymous mapping as a lazy region with
`file_len = 0` is the right shape — the fault-in path already zero-fills and
only reads file bytes while `off_in_region < file_len`, so a zero length means
"zero page" with no mount and no handle to touch. With that in place:

* the arena stopped being exhausted (`EXHAUSTED` 0, five 8 MiB stacks registered
  lazily), and `OpenTest.AppendConcurrentWrite` — which used to abort the root
  server — ran to transaction 27 000 and climbing instead of dying;
* three further gaps surfaced and each had to be fixed for the feature to work
  at all, which is worth knowing in advance:
  - the VMFault path consulted lazy regions only `if (st->is_dynamic)`. True
    while only `.so` mappings were lazy; a STATIC box now has regions too, and
    the gate silently stopped backing its pages — it faulted on its own stack
    until the cap suspended it.
  - `mprotect` on a not-yet-faulted page returned `EACCES`. Both glibc and musl
    allocate a thread stack `PROT_NONE` and then `mprotect` it RW, so every
    pthread creation failed and GLib died with "creating thread 'pool-spawner'".
  - `munmap` deliberately skips lazy regions (a file-backed one pins a VFS
    handle), so anonymous regions were never released and the 256-entry table
    would fill with ghosts of freed mappings.

**A measurement trap, found the hard way.** `sotfs.img` is PERSISTENT and is
mutated by every boot. `OpenTest.AppendConcurrentWrite` writes tens of thousands
of one-byte records, each an STO transaction and a WAL entry — and after that
image had been used, `wine-crt` failed with "the wine server never started" no
matter what the tree contained. Reverting the lazy change did not fix it;
reverting the syscall refusals did not fix it; deleting `build/images/sotfs.img`
and rebuilding did, instantly.

So an early round of this investigation attributed a wine failure to code that
had nothing to do with it. **Any gate whose verdict depends on the guest
filesystem must start from a regenerated image**, especially after a test that
writes heavily. That is not a sotOs defect, but it is a trap that will burn
anyone bisecting against this tree.

**Where it stopped — re-measured against a clean image.** Not just wine: with
lazy anonymous mappings enabled and a freshly built `sotfs.img`, ALL THREE act-3
beats fail — `a3.wine`, `a3.doom` and `a3.gtk`. Backing the change out and
rebuilding the image returns act 3 to PASS. Three attempts did not recover it:

1. raising the laziness threshold 64 KiB -> 4 MiB. This DID fix a separate
   regression (the demo battery stalled inside gtkspike, whose GLib pool uses
   ~2 MiB stacks; smoke 41/12 -> 28/25 -> 41/12), but not wine.
2. giving narrow `mprotect` ranges exact per-page treatment instead of widening
   the whole region. Wine protects PE sections individually inside one
   reservation, so the coarse update was certainly wrong — but fixing it was not
   sufficient.
3. exempting boxes that use the reserve-then-commit idiom (detected
   structurally, by holding address-space RESERVATIONS, not by binary name).
   Also not sufficient — wine's failing mapping evidently precedes the
   reservation that would have exempted it.

Backed out rather than left half-working: verified against a regenerated image,
the tree keeps act 3 passing and smoke at 41/12. The containment fix that came out of the same
investigation (a client exhausting its arena no longer aborts the supervisor)
is INDEPENDENT of this and stays in.

**For the next attempt:** the three prerequisite fixes above are the real
content and should be reinstated first — each was needed just to make the
feature function, and each is a genuine gap in its own right. The open question
is what the wayland/GUI clients do with a large anonymous mapping that
on-demand backing does not satisfy; all three act-3 clients fail together, which
points at something shared (the compositor path or thread startup) rather than
at wine specifically.

The reproducer is two commands, and the first one is not optional:

    rm -f build/images/sotfs.img && just build-full
    just demo-auto full --acts 3


## orch wrote through the client's guard pages

Found by `GetdentsTest.PartialBuffer`, which is deliberately adversarial: it maps
two pages, `mprotect`s the second `PROT_NONE`, points the buffer 256 bytes before
that boundary, and then **lies to `getdents` about the size**, claiming a whole
page. Linux fills what it can and `copy_to_user` returns `EFAULT` at the guard.

sotOs filled the whole page and reported that length. The guest's own dirent walk
then followed `d_reclen` past its 256 usable bytes, read into the page it had
itself made inaccessible, and faulted there until its cap suspended it:

```
[mmap]     vaddr=0x40014000 len=8192
[mprotect] addr=0x40015000 prot=0x0
[lucas] FAULT VMFault addr=0x40015000 fsr=0x5    (x64)
```

The cause is not in `getdents`. `mprotect(PROT_NONE)` maps the page with
`seL4_NoRights`, which stops the CLIENT — but orch reaches the frame through its
OWN mapping (`sel4utils_dup_and_map`), so `lucas_copy_to_client` wrote straight
through as if the page were writable. Every write orch performs on a guest's
behalf ignored the guest's own protections.

That matters for three of the four things this work is for:

* **compatibility** · a guard page is how a program bounds a buffer it hands the
  kernel. One that does not hold turns a caller's defensive check into a crash.
* **anti-sandbox** · probing whether the kernel honours `PROT_NONE` is a stock
  sandbox-detection move. Answering "written anyway" is a tell, and a loud one.
* **the supervisor model** · the supervisor was reaching past a restriction the
  client had asked for. That is the wrong direction for privilege to flow, even
  when it is only writing data the client requested.

`lucas_copy_to_client` now refuses a page the client has made inaccessible and
returns the failure callers already map onto `EFAULT`. Scoped to `PROT_NONE`
rather than every read-only range: that is the case that is both load-bearing and
unambiguous, and keeping it narrow means no existing write path changes meaning.

Verified: the guard holds, 0 faults, the GetdentsTest cases that reach it agree
with Linux, smoke 41/12 and act 3 still pass.

## The WAL was writing through the filesystem it logs for

Running the suite on an image that had booted thirty-odd times produced this,
about 350 cases in:

```
[wal] capacity exhausted · offset=285409952 len=48 cap=285212672 kind=0x20
```

Two separate defects, one of them destructive.

**The cursor was bounded by the wrong number.** `sotfs_wal_append` took its
capacity from `capacity_bytes()` — the whole 528 MiB image — while the WAL owns
only `[268 MiB, 272 MiB)`. What sits at 272 MiB is the data heap's superblock,
then the entire free bitmap, then the data blocks. So once the log passed its own
region it kept going, writing filesystem records through the filesystem's
allocator state: 197,280 bytes past the end in that one boot, which is the
superblock, all 8 KiB of bitmap, and the first ~46 data blocks. The non-FS
writer had the bound right, which is why the message quoting the correct `cap`
is the one that printed.

**And the log never reclaimed anything.** It is append-only and it accumulates
ACROSS boots — a create/unlink pair from three boots ago still costs its 848
bytes forever. At ~4,900 frames the region is full, and every mutation after that
is logged into nothing. That is also the real mechanism behind the rule already
recorded here about regenerating the image before a measurement: the log fills up
with age, so an old image scores worse, and not for any reason in the code under
test.

The log's only job is to reproduce the graph as it stands now, so it can be
replaced by the shortest sequence of records that does — which for a filesystem
that is mostly temp files collapses almost to nothing. `sotfs_wal_compact` walks
the live graph, emits directories before their children, then hard links, then
file content, and the suite's thousands of created-and-removed files vanish. Two
properties make it safe in place: the source is the in-RAM graph and never the
old log, and any prefix that fits still replays into a consistent tree.

One thing I got wrong on the first pass and the unit test caught: I ended the
compacted log with a single zeroed header. That stops replay only until the next
append overwrites it — and the frame after THAT is a stale pre-compaction record
with a valid seq and a valid CRC. Replay walked straight into it and resurrected
every file the compaction had just collapsed away: 4,945 records replayed where 7
were live. Compaction now erases the tail the old log occupied, restoring the
invariant the reader has always depended on.

`just test-sotfs-wal-compact-unit` pins all of it on the host, including the
superblock bytes.

## access(2) answered yes to everything

```
external/gvisor/test/syscalls/linux/access.cc:164: Failure
Value of: access(filename.c_str(), 2)
Expected: -1 (failure), with errno PosixError(errno=13 Permission denied)
  Actual: 0 (of type int)
```

The implementation opened with `(void)mode;`. It was an existence check wearing
access(2)'s name: it never looked at the file's mode bits, never rejected an
invalid mode, and `faccessat` refused every dirfd but `AT_FDCWD`.

The capability handling is the interesting part. `AccessTest.NoPerms` drops
CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH from the PERMITTED set, with a comment
saying access() checks those rather than the effective ones — and the two are not
interchangeable. CAP_DAC_OVERRIDE grants everything on a directory but on a file
grants execute only when some execute bit is already set; CAP_DAC_READ_SEARCH
grants read, and search on a directory, never write. Both now come from the
per-sotbox sets that `capset` already maintained correctly.

All 7 AccessTest cases agree with Linux now.

## A close() that reported EBADF killed everything after it

`WriteTest.WriteToDevNull` passed its body and then aborted the whole suite
process in `~FileDescriptor`: `Check failed: close(fd_) == 0 || errno == EINTR
(errno 9)`. Every case that would have run afterwards was lost, which the gate
reported as 390 cases "never reported".

`/dev/null` has no backend mount — it lives entirely in the fd table — and close
fell through to `if (!e->mount) return -EBADF`. So did `/dev/urandom`, epoll, the
framebuffer and the Doom input fds. The eventfd case above it in the same switch
carries a comment describing this exact failure, fixed one kind at a time. EBADF
belongs to a descriptor that was never open, not to one this layer simply has
nothing to release, and the fallthrough now says so once for all of them.

## Hard links were a file copy

`link()` was emulated by COPYING the file whenever both paths were in the same
writable mount. A copy is a different inode: the two names reported different
`st_ino`, diverged on the next write, and had independent modes. Anything that
hard-links in order to observe identity — dpkg's atomic status update, git's
object store, `IsSameFile` in a test suite — was handed two unrelated files.

The graph needed one operation. `sotfs_rewrite_link` adds a second naming edge
onto an existing inode and bumps `nlink`, which is the accounting `unlink` has
always done on the way down; only the operation that made it reachable was
missing. Directories are refused with EPERM, as Linux does, because a second
parent would stop the graph being a tree.

LinkTest: 18 divergences to 5, with 14 cases agreeing. The 5 that remain are
symlink-dependent, plus two that were reported as "never run" and were in fact
GTEST_SKIPped in the guest because uname answers with a kernel older than the
6.10 the test needs — a skip is a third outcome and the gate now says so instead
of filing it under "sotOs never reported it".

## Symlinks were recorded and never followed

The largest single cluster of divergences — roughly forty cases across
SymlinkTest, LinkTest, StatTest, OpenTest and the access suites — came from one
decision. `include/lucas/symlink_table.h` said it plainly:

> readlink/lstat surface them like a real Linux (`ls -l`, `readlink`) WITHOUT
> following: open() does not consult this table, so there is NO new escape
> surface … a symlink to /etc/shadow still `cat`s to ENOENT, never the target.

The containment argument does not survive contact with what this VFS is. Every
mount behind it is synthetic; there is no host filesystem anywhere. A symlink can
therefore only name something the same guest could already name directly, and
following it adds reach to nothing. What not following adds is a tell: a kernel
where `readlink` shows a target and `cat` reports ENOENT does not exist, and one
probe tells a program what it is running on. For an OS whose third objective is
immunity to sandbox detection, that is the wrong trade.

Two containment properties were worth keeping, and were kept:

* the table stays keyed by COW session, so one attacker's links stay theirs and
  are reaped on disconnect;
* open() follows the link BEFORE it runs the credential-sensitive path check, so
  a link cannot be used to launder an access to /etc/shadow past the signal.

`lucas_follow_symlinks` walks a path component by component the way
`link_path_walk` does, re-scanning after each expansion and giving up at 40 hops
with ELOOP. `follow_final` is a parameter because the distinction is the whole
subject:

| call | final component |
|---|---|
| stat, access, faccessat, statx | followed |
| lstat, readlink, unlink, rename | not followed — they act on the link |
| open with O_NOFOLLOW | not followed; ELOOP unless O_PATH |
| open with O_CREAT\|O_EXCL | not followed; an existing link is EEXIST |
| link, linkat without AT_SYMLINK_FOLLOW | not followed |
| anything with a trailing slash | followed, and ENOTDIR if it is not a directory |

The O_EXCL row is the one worth stating out loud: following the final component
there would hand the caller exactly the race that O_EXCL exists to prevent.

Measured over SymlinkTest + LinkTest + every `*Symlink*` case + AccessTest: 81
comparable, 69 agreeing with Linux, 12 diverging — from roughly 40 diverging
before. `lstat` also stopped being an alias for `stat`; the comment justifying
that alias read "L2: no symlinks", which was true right up until there were.

## Two measurement bugs in my own gate, both flattering

While reading the results I found the gate was reporting two things that were not
so, and both errors pointed the same way — making sotOs look worse in a way that
hid the real state.

* **A skip was counted as an absence.** Three LinkTest cases call `GTEST_SKIP`
  when uname reports a kernel older than 6.10, which sotOs's persona does. The
  gate filed them under "never reported by sotOs", which reads like a crash.
  SKIPPED is a third outcome and is now counted as one.
* **A failing parametrized case was invisible.** gtest prints a failing
  parametrized test as `Suite/Param.Case/0, where GetParam() = "…"` — with a
  trailing comma the passing form does not have. The two sides never matched, so
  two genuine FAILUREs were also filed as "absent". The name is stripped now.

Worth recording because the oracle's value rests entirely on it reporting what
actually happened, and an error in the measuring instrument is more expensive
than an error in what it measures.

## statx said ENOSYS to everything it did not want to handle

`statx` served exactly one shape — `AT_FDCWD` with a non-empty path — and
answered ENOSYS for the rest, with a comment explaining that glibc would fall
back to `fstat`. It does. But a caller that issues the syscall directly, as the
oracle does, is told that a syscall from 2017 does not exist on a kernel that
claims to be far newer than that. It is both a compatibility gap and a tell.

It now handles the dirfd forms, `AT_EMPTY_PATH`, `AT_SYMLINK_NOFOLLOW`, and the
two validations Linux performs before it touches the path at all: `STATX__RESERVED`
in the mask is EINVAL, and the two sync flags are mutually exclusive.

## open(2) succeeded at things that should have failed

Seven refusals were missing, and every one of them had previously returned a
usable file descriptor — which is worse than a wrong errno, because the caller
carries on:

| call | Linux | was |
|---|---|---|
| `open("")` | ENOENT | resolved to the cwd |
| path longer than the buffer | ENAMETOOLONG | silently truncated — a DIFFERENT file |
| `open(dir, O_WRONLY/O_RDWR)` | EISDIR | a writable handle on a directory |
| `open(dir, O_CREAT)` | EISDIR | succeeded |
| `open(dir, O_DIRECT)` | EINVAL | succeeded |
| `open(file, O_DIRECTORY)` | ENOTDIR | succeeded |
| `open("file/", …)` | ENOTDIR (EISDIR under O_CREAT) | the slash was normalised away |

The truncation one is the one that would have been hardest to find from the
outside: `LUCAS_PATH_MAX` is 256 where Linux's PATH_MAX is 4096, and the copy
helper reports a truncated path as a successful read of 255 bytes. A caller
passing a longer path was quietly given whatever lived at the truncated name.

## A trailing slash is not cosmetic

`"x/"` asserts that x is a directory. Linux follows a final symlink when the path
ends in one — the slash refers to the directory the link names, not to the link —
and answers ENOTDIR when what it finds is not a directory. `lucas_resolve_path`
normalises the slash away, so the question has to be asked of the raw string
before resolution. That one distinction is behind `LstatSymlinkDir`,
`FstatatSymlinkDirWithTrailingSlash`, `TrailingSlashNotCleanedReturnsENOTDIR`,
`OpenNonDirectoryWithTrailingSlash` and, appropriately, `PathNotCleaned`.

## Directories reported a link count of 2 forever

A directory's `nlink` is 2 — itself and its own `.` — plus one for each
subdirectory's `..`. sotfs set 2 at creation and never moved it, so the standard
"does this directory have subdirectories?" shortcut (`nlink > 2`, which `find`
and `du` both use to prune their walks) answered no for every directory in the
filesystem. mkdir now bumps the parent and rmdir drops it.

## The permission that lives on the directory, not the file

Linux gates a whole family of operations on the CONTAINING directory rather than
on the object named: creating a name needs write+search on the directory,
removing one needs write+search, looking one up needs search. None of that was
checked, so `fchmod(dirfd, 0)` followed by `symlinkat`/`readlinkat`/`unlink`
inside it all succeeded.

`lucas_dir_permission` applies the same rule access(2) does, from the same
function, so dropping CAP_DAC_OVERRIDE actually changes the answer. A directory
this layer cannot stat is allowed through deliberately: the caller's own
resolution will report what is really wrong, and refusing here would turn "not
found" into "permission denied".

## A note on measuring while building

One demo run in this session is not evidence and was discarded: I rebuilt the
tree while that demo's QEMU was live, and `just build-full` repacks
`build/images/sotfs.img` — the very disk the running guest had attached. The
guest's filesystem was being rewritten underneath it. The rule the image already
had ("regenerate before a run whose verdict depends on the guest filesystem")
needs its other half stated: do not regenerate DURING one either.

## umask was documented as cosmetic

> sotFS has no on-disk perms so the value is cosmetic, but cpython's
> posixmodule.c does a r-m-w probe at init that needs the previous value
> preserved.

It was true when nothing read a mode bit. It is not true now: the umask is what
`open(O_CREAT)` and `mkdir` take OUT of the mode the caller asked for, and a
filesystem that ignores it creates every file with exactly the permissions
requested — which is the one thing a process that has just called `umask(2)` is
relying on not to happen. Both create paths subtract it now.

## The refusals that never happened

Three families, one shape: the call did the thing instead of refusing, and the
caller carried on with a result that looked fine.

**unlink / rmdir / unlinkat.** `"."` and `".."` are the interesting case. They
have to be caught by NAME, before normalisation, because afterwards `".."` is
simply the parent and the call would remove the wrong directory. Linux
distinguishes them by operation — unlink says EISDIR for both, rmdir says EINVAL
for `"."` and ENOTEMPTY for `".."` — and `unlink("/")` is EISDIR while
`rmdir("/")` is EBUSY. Also added: ENAMETOOLONG on an over-long name, ENOENT on
an empty one, EINVAL for an unlinkat flag that is not AT_REMOVEDIR, EISDIR for
unlinking a directory, and write+search on the containing directory.

**mkdir / mkdirat.** EEXIST when something is already there (a file by that name
counts), ENOENT for an empty path, write+search on the parent, and the umask.

**rename / renameat / renameat2.** The largest set: EBUSY for the root or for a
path whose final component is a dot, EINVAL for moving a directory inside
itself, ENOTEMPTY for replacing a directory with one of its own ancestors,
ENOTDIR/EISDIR for crossing the directory/file line, ENOTEMPTY for replacing a
non-empty directory, write+search on both parents, and success-without-motion
for renaming a name to itself.

`renameat2`'s flags were being dropped, so RENAME_NOREPLACE overwrote and
RENAME_EXCHANGE moved one side and lost the other. Both work now; the exchange
goes through a temporary name and is NOT atomic, because sotfs has no two-edge
rewrite. That is stated rather than papered over — the failure mode is a visible
leftover name, not a silently half-applied swap.

One thing worth writing down, because I got it wrong first: `nlink > 2` is not
an emptiness test for a directory. Only subdirectories contribute a `..`, so a
directory holding nothing but regular files still reports 2. The check asks the
graph for children instead.

## F_SETFL erased the flags it was not supposed to touch

```c
case 4:  /* F_SETFL */
    e->flags = (int)arg;
```

Linux changes only the STATUS flags there — O_APPEND, O_ASYNC, O_DIRECT,
O_NOATIME, O_NONBLOCK. The access mode and the creation flags are fixed when the
descriptor is opened, and O_CLOEXEC belongs to F_SETFD. Assigning the whole word
erased all of them at once, so an O_WRONLY descriptor came back reading as
O_RDONLY — and `fd_not_writable`, which reads those same two bits, then refused
the descriptor's own writes. An O_PATH fd stopped being one.

A caller only has to do the ordinary thing (`fcntl(fd, F_SETFL, fcntl(fd,
F_GETFL) | O_NONBLOCK)`) to lose its write permission, and F_GETFL had already
been taught to mask O_CLOEXEC out, so the read-modify-write cleared that too.

## O_APPEND was not implemented

A descriptor opened O_APPEND wrote wherever its cursor happened to be. The point
of the flag is that each write goes to the current end of file and the offset
follows it there — it is the guarantee two processes appending to one log file
depend on, and without it they overwrite each other, and a single appender
overwrites what the file already held. The size is re-read per `write()` rather
than cached, because another descriptor may have extended the file in between.

## Truncation did nothing, and then it leaked

`op_truncate` returned 0 without touching anything for a Tier-0 caller, and the
backend ignored `O_TRUNC` on open entirely. So `ftruncate(fd, 0)` and
`open(path, O_WRONLY|O_TRUNC)` both reported success and left the file exactly as
it was — the caller then wrote its new, shorter content on top of the old, and
everything past the new end was still there.

Implementing it turned up a second problem that the host test found and I had
not: freeing the blocks past the new end is not enough. `sotfs_file_read` copies
out of the 4 KiB page and never consults the block's recorded `length`, so
shortening that field leaves the discarded bytes in the partial block at the new
end. Truncate to 100, write again at 1400, read from 100 — and the old content
comes straight back.

That is not untidiness. Truncate-then-extend is how a program reuses a file, and
handing it back the bytes it just discarded is a disclosure with no syscall in
between: the data was deleted by every measure the caller can check. The partial
block is zeroed on disk now.

My first version of the test for this was wrong in a way worth recording: it
asserted that reading a 1500-byte buffer from a 100-byte file left zeros past
100. `sotfs_file_read` clamps to the file size, so it simply never wrote those
bytes and the buffer held whatever it was initialised with. The test passed and
failed for reasons that had nothing to do with the bug. The check that actually
demonstrates it has to re-extend the file first.

## Score, and what the number is measuring

Full suite, regenerated image, budget 1500s:

```
INFO · 301 comparable · 226 BOTH PASS · 75 diverge · 0 both fail
     · 5 skipped in sotOs · 326 never reported by sotOs
```

Against the measurement this session started from:

| | before | after |
|---|---|---|
| comparable | 241 | 301 |
| **agreeing with Linux** | **99** | **226** |
| diverging | 141 | 75 |
| never reported | 390 | 326 |
| faults while running | 0 | 0 |

The 326 that never reported are not 326 failures. The run stops at one case and
everything after it is lost, which is why that column moves in large steps: each
blocker removed is worth dozens of cases whatever their individual verdicts. So
far the blockers have been, in order:

1. `GetdentsTest/1.PartialBuffer` — orch wrote through the guest's PROT_NONE
   guard page, and the guest then faulted on its own dirent walk forever.
2. `WriteTest.WriteToDevNull` — `close()` on a mountless descriptor reported
   EBADF, and the RAII wrapper aborted the process.
3. `Pread64TestNoTempFile.CantReadSocketPair` — this one. `pread64` on a socket
   fell through to a blocking `recv`, which parked on an empty socketpair and
   never returned. Linux answers ESPIPE without reading anything, because a
   socket has no offset to position at. Nothing that lacks a seekable offset can
   be pread or pwritten — eventfd, pipe, socket, stdio — and that has to be
   decided before the read is attempted, not by whatever the read does.

The pattern is worth naming: each of the three was a case the suite runs
deliberately to check a refusal, and in each case sotOs did the thing instead of
refusing. A wrong errno costs one test. Doing the thing costs the process.

## Blocker 4: the arena, hit the hard way

Budget raised to 2400s, the run got to case 440 and died here:

```
[ RUN ] ReadvTestNoFixture.TruncatedAtMax
[arena] cspace exhausted (8192/8192)
[lucas] sys_mmap: vspace_new_pages_at_vaddr failed (err=10)
[arena] retype failed ... EXHAUSTED heavy=0 ut=32MiB retyped=8160 (=31MiB) reused=266 freelist=0
[orch] new_pages: arena exhausted for slot=0 · orch_vka fallback (client over budget · marked for teardown)
```

The test asks for `INT_MAX + 2 pages` — about 2 GiB. Linux hands back a lazy
mapping and never touches most of it. Anonymous mmap in sotOs is EAGER, so the
request is a real 2 GiB allocation against a 32 MiB arena with 8192 cslots. It
ran the arena dry, the containment fallback marked the sotbox for teardown, and
every case after 440 was lost.

The bound is not a bug — it is the containment budget, and the fallback that
caught it is the fix from an earlier round that stopped a client from aborting
the root server. What was wrong is *when* the answer arrives. A kernel that
cannot back a mapping says ENOMEM; it does not attempt the allocation and
dismantle the caller. Refusing at the boundary keeps the client alive to receive
the answer, which exhausting the arena does not.

The cap is expressed in cslots rather than bytes because one cslot per frame is
what actually runs out first — 8160 frames retyped, 31 of 32 MiB, with the
cspace gone at the same moment.

Worth noting from the same log: `reused=266 freelist=0`. The arena's frame
free-list is still fed only by munmap, so a suite that maps and unmaps
constantly recycles almost nothing. That is the next thing to look at if the
budget becomes the limit again, and it is the same ground the lazy-anonymous-mmap
attempt covered — which remains backed out, with its evidence recorded above.

## Getdents: half the suite was answering ENOSYS

25 divergences, and two causes.

`getdents(2)` — syscall 78 — was never dispatched. The whole `GetdentsTest/0`
parameterisation (14 cases) was testing a syscall sotOs did not admit to having.

The two structures differ in more than width, which is the part worth writing
down. `linux_dirent64` carries `d_type` in a named field right after `d_reclen`.
`linux_dirent` has no such field: the type lives in the LAST BYTE of the record,
after the NUL-terminated name and whatever padding the 8-byte alignment needs.
Anything that reads `d_type` from the obvious place gets a byte of a filename.

The descriptor checks were missing too: an O_PATH fd is a reference to a name
rather than an open file and cannot be read from (EBADF), a zero-length buffer
has no room for an entry (EINVAL), and a descriptor open on something that is
not a directory is ENOTDIR — not EBADF, which would claim it is not a descriptor
at all when it plainly is.

## The directory listing had no "." and no ".."

Every real directory has those two entries. sotfs emitted neither, so every
listing was short by exactly two — which is why the whole counting half of
GetdentsTest failed at once (`SmallDir` expects 2 dots plus 2 files and got 2).

It is not cosmetic. Counting entries is how a caller decides a directory is
empty, and every readdir loop in existence skips them *by name* — so a listing
without them does not merely omit something, it matches no filesystem that
exists. `..` also has to name the real parent inode, which is what lets a walker
detect that it has reached the root (`.` and `..` share an inode there).

While fixing it, a second one: `lseek(dirfd, 0, SEEK_SET)` did not restart the
listing. The iterator was handle-private and the seek only moved the fd cursor,
which the backend ignored — so the caller seeked to the start and kept getting
entries from wherever it had left off. The position lives in the fd cursor now,
which is what that cursor is for: positions 0 and 1 are the dots, position 2+i
is edge i, and `d_off` is the position *after* each entry, as a caller replaying
a saved offset expects.

And a third, from reading the return values: a buffer too small to hold even one
entry returned 0, which means end-of-directory. The caller stops reading a
directory it has not seen. Linux returns EINVAL there, and the two cases have to
be distinguished, because "nothing left" and "no room" look identical from the
outside and mean opposite things.

Not fixed here: the other VFS backends (static, proc) still emit no dots. The
oracle exercises /tmp, which is sotfs, so this closes the measured gap — but
`ls /` still shows a listing no Linux would produce, and that is recorded rather
than quietly left.

## A flaky gate check, and why it is worth a paragraph

Smoke came back 40/13 on the dot-entries build, against a 41/12 baseline. The new
red was `virtio-blk·read` — the boot marker `[virtio-blk] read sector 0 OK`.

There is no causal path from a getdents change to that marker. `virtio_blk_read_sector(0, …)`
runs in bootstrap immediately after queue init, before the binstore selftest,
before sotfs, before any WAL replay. The rest of the boot was normal and the
other 40 checks passed.

Re-running the IDENTICAL build returned 41/12 with exactly the baseline twelve
failures. So: flaky, not a regression — and the cause is in the code's own
comment, a few lines above the marker:

> a cold/slow sector times out with status stuck at 0xFF … time out on REAL TIME
> (rdtsc, ~2 s), not an iteration count … too short for a cold read (host
> page-cache miss → real disk I/O)

The first sector-0 read of a boot is exactly that cold read, against a 528 MiB
image, with a 2-second budget. On a host under memory pressure — which this one
is, and which has OOM-killed two runs of this suite — it can exceed it. The read
fails, `bs_sotfs_sector0_valid` stays 0, the boot carries on, and the gate goes
red for a reason that has nothing to do with the code under test.

Recorded rather than "fixed": the 2 s value is a deliberate, commented choice
made against a real starvation bug, and raising it to quiet a flake would trade a
visible symptom for an invisible one. What matters is knowing that this check
reports host I/O latency as well as virtio-blk correctness, so a single red from
it is not evidence of a regression. The rule that settled it is the cheap one:
re-run the identical build before believing a one-run delta.

## I broke the measuring instrument, in the commit where I wrote about that risk

Three OOM kills in a row (this host runs ~7.5 GiB of desktop applications
against 15 GiB total, and the gate wants a gtest process AND a 4 GiB guest).
The third died during the HOST leg, before QEMU had even started. So I added
`SOTOS_ORACLE_REUSE_HOST=1`: the host reference is deterministic for a given
binary and filter, so re-running it every time buys nothing and doubles the peak.

I guarded it — newer than the binary, same filter — and wrote a comment saying
that a stale reference silently turns "sotOs regressed" into "sotOs is fine",
which is the one failure this tool exists to prevent.

Then the very OOM that motivated the change left a half-written log behind. 2222
lines, ending mid-test at `[ RUN ] FcntlSignalTest.SetSigDupBothRegisteredAfterDup`
with no verdict. Newer than the binary: yes. Right filter: yes. Complete: not
checked, because truncation was not one of the two failure modes I had thought
of — it was the one that had just happened to me, twice.

The run that used it compared against 488 OK + 83 FAILED = 571 host results
instead of roughly 700, and reported `307 BOTH PASS · 47 diverge · 140 never
reported`. Those numbers are void. Not wrong in a small way: the reference
simply did not contain the cases, so they were not compared and not counted.

gtest's final `[==========] N tests from M test suites ran.` line is the only
thing that distinguishes a finished run from a killed one. The guard requires it
now, for reuse AND for a freshly generated log — if the host leg itself is
killed, the gate refuses to compare rather than comparing against what it got.

The general lesson, which is the same one the image-age trap taught and I
evidently had not absorbed: when a measurement harness can be interrupted, every
artefact it leaves behind is suspect until something proves otherwise. Freshness
is not completeness.

## The mmap bound worked, and the test died anyway

Independently of the above, fr8's guest leg is informative: the arena did NOT
exhaust this time — the ENOMEM cap held. `ReadvTestNoFixture.TruncatedAtMax`
instead faulted 64 times at `addr=0x0`, a null dereference. It asks for ~2 GiB,
now gets MAP_FAILED where Linux gives it memory, and walks into the null pointer
it never expected to hold.

So the fix converted "exhaust the arena and get torn down" into "receive an
honest ENOMEM and crash on it". Better — the refusal is correct and the supervisor
is no longer damaged — but the run still stops at case 440, because a guest that
faults in a loop is contained and suspended. The next move is the arena's frame
free-list (`reused=9 freelist=0` in this run), not another refusal.

## The containment fix that broke compatibility, and where it belonged

fr9 came back with a verdict worse than any score: `FAIL · 3 fault(s) and no
containment — sotOs itself broke`. The serial explains it, and the cause is the
mmap ENOMEM cap I had just added:

```
[lucas] mmap pid=1 len=134217728 (32768 pages) > arena budget 8192 · -ENOMEM
│guest:1│ Check failed: pthread_create(&pt_, nullptr, ...)
[lucas] FAULT VMFault (slot=0 thread) · faultIP=0x489378 addr=0x0 · rdi=0x0
```

128 MiB and 64 MiB are not absurd requests. They are the address-space
RESERVATIONS pthread_create makes for a thread stack — mapped PROT_NONE first,
committed page by page as the stack grows. sotOs already handles exactly that
shape: a large PROT_NONE anonymous mapping takes a frame-less reservation path
that allocates no memory at all.

I put the cap BEFORE that path. So every thread-stack reservation was refused,
pthread_create failed, and the caller walked into the null pointer it was handed.
A fix aimed at a containment bound had turned into a compatibility regression —
objective 3 bought at the direct expense of objective 1, which is not a trade
worth making in either direction.

The bound is about FRAMES. Only a mapping that commits them can exceed it, so the
check belongs after the reservation path, not before. Moved.

Two things this is worth remembering for:

* The earlier per-suite runs did not catch it because they do not create threads.
  The full suite did, at a case unrelated to memory, three hundred cases after
  the one the cap was written for.
* `FAIL · … sotOs itself broke` is the gate's most valuable output and it is not a
  number. A run that scores 368 agreements and trips that line has not had a good
  day; the score is the less important half of the result.

## fcntl's owner and signal commands were stubs that lied

24 FcntlTest divergences — the largest cluster after getdents was fixed — and
four separate causes.

**F_SETOWN / F_GETOWN were `return 0`.** sotOs does not deliver SIGIO yet, so
nothing consumes an owner at signal time, and the stub looked harmless. It is
not: fcntl is a GETTER as well as a setter, so the descriptor accepted an owner
and then reported a different one back, and no caller can detect that. Storing
the value makes get and set agree, which is the entire observable contract until
async I/O exists — and when it does, the state it needs is already correct.

The details are the interesting part:

* A NEGATIVE argument to F_SETOWN names a process GROUP, not a pid. That is why
  F_SETOWN_EX exists at all: F_GETOWN cannot report a group owner
  unambiguously, because the negative return is indistinguishable from an error.
  The suite checks this by setting a group and reading it back through
  F_GETOWN_EX.
* A pid that does not exist is ESRCH. The lookup mirrors kill(2)'s — the
  caller's randomized display_pid, then any live sotbox's, then the internal
  synthetic_pid — so "alive" means the same thing to both calls rather than
  sotOs inventing a second notion of it.
* INT_MIN has no positive counterpart, so it can name no group: EINVAL.

**F_SETSIG / F_GETSIG did not exist.** Out-of-range is EINVAL, and — the part
worth a test name of its own — a rejected set must leave the previous choice
alone. `SetSigInvalidDoesNotResetPreviousChoice` is checking that a refused
change is not quietly a second, unreported change.

**F_GETFL did not report O_LARGEFILE.** Every 64-bit Linux forces it on, so
F_GETFL returns it whether or not the caller asked. Its absence is a cheap way
to notice you are not on a 64-bit Linux — exactly the class of tell this work
exists to remove.

**O_PATH descriptors accepted commands they cannot serve.** O_PATH names a
location, not an open file. F_SETFL, F_SETOWN, F_GETOWN, F_SETOWN_EX and
F_GETOWN_EX are all EBADF on one, and F_GETFL reports only O_PATH, O_NOFOLLOW
and O_DIRECTORY, because none of the other flags mean anything without a file to
apply them to.

## The arena "leak" was not a leak — a correction

(The section below was written before the measurement that tested it. Keep
reading; the diagnosis in it is wrong.)

## The arena leak was one line of munmap

fr10 scored 393 agreements — and still reported `FAIL · 4 fault(s) and no
containment`. The mmap fix had done its job: the pthread stack RESERVATION now
succeeds. The failure moved one step later, into the commit path:

```
[mmap-commit] new_page @0x4c01f000 err=10
[arena] retype failed ... EXHAUSTED ut=32MiB retyped=8154 (=31MiB) reused=266 freelist=0
Check failed: pthread_create(&pt_, ...)
```

`retyped=8154, freelist=0`. The arena had handed out 31 of its 32 MiB and had
nothing on its free-list, while the guest's live footprint was a small fraction
of that. The frames were not lost to any one allocation; they were never coming
back.

munmap's reclaim walks the range and recycles each frame, with one exclusion:

```c
if (lucas_va_in_lazy_or_resv(st, va)) continue;  /* leave lazy/resv intact */
```

The rationale attached to it — "historical no-op · reclaimed at the wholesale
revoke" — is true only for a process that ends soon. For a long-lived guest it is
not a reclaim, it is a leak, and it lands on exactly the wrong thing: every
pthread stack is an anonymous reservation, so every thread that exits leaves its
committed stack pages behind forever.

The exclusion conflates two unrelated cases.

* A LAZY page is faulted in from a FILE, and its frame may still be referenced by
  the backing mapping. Zeroing and recycling it would corrupt the file's view.
  That one must be skipped.
* A page committed inside an ANONYMOUS reservation is ordinary private memory
  that merely happened to be faulted in on demand rather than up front. It is
  exactly as safe to reclaim as an eagerly-mapped anon page.

Only the lazy case is skipped now. An UNCOMMITTED reservation page needs no
address test at all — it has no cap, and the `if (!cap) continue` below already
handles it.

Worth noting what this took to find: three measurements, each one moving the
failure later. Arena exhaustion → ENOMEM at the wrong place → ENOMEM at the right
place → the leak that made the budget bind in the first place. None of those
steps was visible from reading the code, and the first two looked like fixes.

## Three calls that answered questions they were never asked

A theme that keeps recurring, now in its clearest form. Each of these was
"harmless" and each returned success for an argument it had not looked at.

**statfs ignored the path.** `(void)path_vaddr;` — so `statfs("/does/not/exist")`
described a healthy filesystem. The caller's next move is to act on free-space
numbers about a path it cannot reach.

**fstatfs ignored the fd.** `(void)fd;` and a delegation to `statfs("/")`, so
`fstatfs(-1)` described a filesystem too. A descriptor that was never opened has
none to describe.

**fsync was on the safe-noop list.** That list's own comment is careful and
correct — "ignoring them affects only performance/advice, never correctness" —
and fsync genuinely is a durability hint here, because sotfs commits every write
through the WAL as it happens. But the call still takes a descriptor. Accepting a
closed one and reporting success is not a performance detail, so fsync and
fdatasync now have a real handler that validates the fd and then does the nothing
that is actually correct.

The pattern worth naming: a stub that ignores an argument is not a partial
implementation, it is a wrong answer to a different question. The argument it
drops is usually the one the caller is asking about.


## Correction: the arena was not leaking, it was too small

The munmap change above is a real improvement and it changed NOTHING about the
measurement it was written for. fr11 came back byte-identical to fr10 where it
mattered:

```
retyped=8154 (=31MiB) reused=266 freelist=0
```

Same numbers, same fault, same stopping point at case 537. The evidence I had
not looked for:

```
munmap calls in the entire run: 15
reclaims: [0x4011f000..], [0x40122000..], [0x40132000..]   ← all low-region
mmap-commit calls: 33
```

Fifteen munmaps in 537 test cases, none of them anywhere near the 0x4c000000
thread stacks. The guest was not freeing and failing to have it reclaimed — it
was not freeing at all. 8154 retyped frames are the CUMULATIVE eager mappings of
537 test cases inside one long-lived process. That is not a leak in sotOs; it is
a legitimately large footprint meeting a 32 MiB bound.

I diagnosed a leak from `freelist=0` without checking whether anything was ever
being freed. `freelist=0` is equally consistent with "nothing was returned" and
"nothing was ever released", and the two call for opposite fixes. One grep for
`[munmap]` would have separated them, and it was available the whole time.

The actual fix is the mechanism this codebase already has for exactly this shape.
spawn.c routes a box to the HEAVY arena (256 MiB, 65536 cslots) when its ELF is
over 16 MiB, and carries a comment saying size is not always the right predictor:

> a SMALL ELF can still have a HUGE runtime footprint: gtkspike.bin is 14 KiB but
> drags a 57-lib GTK3 closure … An explicit one-shot request routes such a box to
> heavy.

The oracle is 6.6 MiB and runs 717 test cases in one process. It asks for heavy
explicitly now, one spawn at a time, which leaves the default bound untouched for
everything else.

The munmap change stays, because a committed page inside an anonymous reservation
IS ordinary private memory and SHOULD be reclaimable — the lazy/file-backed
exclusion it replaces was too broad. But its value is unmeasured, and this
document should not imply otherwise: it was smoke-clean at 41/12 and moved no
number in the suite.

## The heavy arena cleared the faults, and revealed the next ceiling

fr12, with the oracle routed to the heavy arena:

```
PASS · no faults while running it
INFO · 445 comparable · 400 BOTH PASS · 45 diverge · 180 never reported
[arena] heavy revoke · DIAG peak retyped=37614 (=146MiB)
```

The `FAIL · sotOs itself broke` verdict is gone for the first time since fr8. The
guest peaked at 146 MiB — a 32 MiB arena was never going to hold it, and no
amount of reclaim tuning would have changed that.

It still stops at case 537, but now for an honest reason:

```
[clone] thread_list full · -EAGAIN
Check failed: pthread_create(&pt_, ...)
```

`FcntlTest.SetFlSetOwnSetSigDoNotRace` holds 40 threads live at once — ten
iterations of four workers, kept in a `std::list<ScopedThread>` until scope end.
sotOs capped at 16.

Nothing about 16 was principled. The history is in the comment it carried: 8
became 16 because GTK's thread pool wanted 9. It was the last number a workload
needed, not a bound anyone had reasoned about. Raised to 64: each slot costs one
page of IPC buffer and ~32 bytes of table, so the whole change is 256 KiB of
address space and ~2 KiB of state per sotbox. The real bound on concurrent
threads is the arena, which is measured and enforced.

### And a latent bug found while raising it

The per-thread IPC buffer was addressed as

```c
THREAD_IPC_BASE + st->n_threads * THREAD_IPC_STRIDE
```

`n_threads` is a COUNT. The slot index is a free-slot search — it was changed to
one precisely because a count stops tracking occupancy once threads can retire
individually. The buffer address was left on the old assumption, so the two
agree only while no thread ever exits. After one does, `n_threads` drops and the
next clone maps its IPC buffer at the address a LIVE thread is already using:
two threads sharing one page of message registers and extra caps, corrupting
each other mid-IPC.

That has nothing to do with the test that exposed the ceiling. It is the same
count-versus-index confusion as the original slot bug, in the line right next to
it, and it would present as unexplained corruption in any threaded guest that
outlives one of its threads.

## RLIMIT_STACK, and the ceiling behind the ceiling

fr14 showed MADV_DONTNEED working — frame reuse went 266 → 2310, 16 MiB
reclaimed — and still exhausting the heavy arena. The arithmetic says why:
33 threads × 8 MiB of EAGERLY committed stack is 264 MiB against 256. Reclaiming
what is freed cannot help when almost nothing has been freed yet.

The clean fix is lazy anonymous commit, so an untouched stack page costs nothing.
Worth recording that the three prerequisites which sank it twice are now all in
place — the VMFault path backs reservation pages for static boxes, mprotect
commits unfaulted pages, munmap releases committed reservation pages — so the
next attempt starts from different ground than the last two. It was not attempted
here: it has broken all of act 3 twice and needs several measurement cycles to
trust, which this host cannot currently supply.

The interim lever is RLIMIT_STACK. It is the number glibc and musl size a thread
stack from, and sotOs reported 8 MiB — a promise the arena cannot keep once a
guest wants more than 31 threads. Reporting 2 MiB is not a deception: real hosts
run `ulimit -s 2048`, and a bounded supervisor should declare a bound consistent
with its budget. The version that lies is the one that promises 8 MiB per thread
and fails on the 32nd.

It worked. `[mmap] ... len=2101248` per thread, all 40 threads created, all 40
ran, all 40 retired cleanly — `thread exit · … · 0 left`. The test that had
blocked six successive measurements ran to completion.

And then orch died:

```
seL4(CPU 0) [handleInvocation/335 "sotOs-lucas-orch"]:
    Invocation of invalid cap #18446744073709551615.
```

`(seL4_CPtr)-1`, invoked after the last child thread retired. Not a guest fault —
the supervisor invoking a capability that is not one. The thread table is fully
zeroed at spawn (`memset(st, 0, sizeof(*st))`, and `sizeof(st->thread_list)` on
suspend-all), so the enlarged slots are not the source; beyond that it is not yet
diagnosed, and guessing further without the evidence is how the arena "leak" went
wrong earlier in this document.

What is established: the 537-case ceiling is gone, the mechanism that caused it
is understood, and what remains at that point is a new and specific supervisor
bug rather than another resource bound.

## A capability use-after-free in the supervisor

The invalid-cap invocation from the previous section, diagnosed. The evidence was
two lines apart in the serial log:

```
[futex] WAIT pid=1 addr=0x81bb5ce8 · PARKED (cslot=122626)
[futex] WAIT pid=1 addr=0x81dc0ce8 · PARKED (cslot=122626)
```

Two different threads parked on two different futexes and were handed THE SAME
cslot. vka does not do that unless the slot was freed in between — so something
released a reply capability that a live waiter still owned.

The mechanism is a single field standing in for an unbounded set:

* `lucas_state_t` has ONE `waiting_reply_cap`. There is one state per sotbox, and
  an arbitrary number of threads in that sotbox can be parked on futexes at once.
* Every FUTEX_WAIT published its saved reply cap there, so parker N overwrote
  parker N-1's record.
* `futex_wake_slot` then cleared the field unconditionally on any wake — erasing
  the record of a thread that was still parked.
* `sotbox_drop_waiting_reply_cap` frees whatever the field holds. With the field
  pointing at the wrong parker, it freed a cslot a live futex entry still
  referenced. vka handed that slot to the next park, and the stale entry's cap
  was now something else entirely.

Invoking it is the error seL4 reported. The supervisor used a capability it had
already released — and in a capability system that is the failure the whole model
exists to make impossible, so it is worth more than the test it was blocking.

The fix is to stop pretending one field can hold N caps. The futex table entry
already owns its reply cap and is the only structure that can; the shared field
is now written only by a SINGLE-threaded box, where "the parked thread" is
unambiguous, and cleared on wake only when it actually names the cap being woken.

Two things this says about the earlier work. It was reachable only because the
thread ceiling and the stack limit were raised first — at 16 threads with 8 MiB
stacks the test aborted before enough threads could park concurrently to collide.
And it is the one finding so far that bears directly on objective 4: a formal
statement of the supervisor model would have to say that orch never invokes a
capability it has released, and this is a counterexample that no amount of
conformance testing would have produced.

## Correction, and the state of the invalid-cap bug

The futex reply-cap fix in the previous section is correct on its own terms — a
shared field cannot record N concurrently parked threads, and clearing it on a
wake that names a different cap was wrong. It did NOT fix the invalid-cap
invocation, and my diagnosis of the mechanism was not confirmed before I wrote it
up as though it were. That is the second time in this document I have reasoned
from a symptom to a cause without checking the step in between.

What the next run actually shows, and this time the evidence is unambiguous:

```
[futex] WAIT pid=1 addr=0x40443ce8 · PARKED (cslot=123141)
[futex] WAIT pid=1 addr=0x48650ce8 · PARKED (cslot=123141)
[futex] WAIT pid=1 addr=0x4885bce8 · PARKED (cslot=123141)
   … nine consecutive parks, nine DIFFERENT addresses, one cslot,
     and no FUTEX_WAKE anywhere between them.
```

Nine threads parked simultaneously, each holding what it believes is its own
saved reply capability, all naming the same cslot. `vka_cspace_alloc` returned
the same slot nine times without it being freed in between — so the fault is in
the allocation, not in the release. That is the opposite of what I concluded from
the two-line version of this evidence in fr15, where I saw two identical cslots
and inferred a double-free without checking whether a wake separated them.

The subsequent `Invocation of invalid cap #18446744073709551615` is
`(seL4_CPtr)-1`, which is what an allocator returns in its output parameter when
it has nothing to give. `cspace exhausted` does not appear in the log and the
heavy arena's borrowed-cslot count is nowhere near its 65536 ceiling, so simple
exhaustion is not the explanation either.

Not diagnosed. What is established:

* it needs ~40 concurrently parked threads to reproduce, which is why it was
  invisible until the thread ceiling and stack limit were raised;
* it is in the supervisor's capability allocation, not in guest behaviour;
* the guest work completes first — all 42 threads run and retire cleanly — so
  the suite is one supervisor bug away from getting past case 537.

The right next step is to instrument `vka_cspace_alloc`'s return path in the
futex park, not to guess a third time.

## Three hypotheses eliminated, and a measurement I invalidated myself

### The duplicate cslot was not a collision

The instrumentation answered it in one run: **zero** hits. No FUTEX_WAIT was ever
handed a cslot that a live waiter already held. The repeated slot numbers are
sequential reuse — park, freed, park again — not simultaneous sharing.

So the inference in the previous section was wrong, and that is three diagnoses
in this document reached by reasoning from a symptom without checking the step
between. The difference this time is that the check cost one probe run and
happened BEFORE the conclusion was acted on, rather than after a fix had been
written and measured. That is the process working; the two earlier cases are what
it looks like when it does not.

Eliminated so far, each with evidence rather than argument:

* futex reply-cap double-free — disproved by the probe above;
* uninitialised slots in the enlarged thread table — the table is memset at spawn
  (`sizeof(*st)`) and on suspend-all (`sizeof(st->thread_list)`);
* cslot exhaustion — `cspace exhausted` never appears and the heavy arena's
  borrowed count peaks around 2,000 against a 65,536 ceiling.

What survives is a precise signature. The invalid invocation fires immediately
after the LAST child thread retires (`thread exit · … · 0 left`), in every run
that reaches it, and `futex_wake_slot` itself is clean — it sends, frees the
cslot, clears the entry and memsets it, so no entry can be woken twice.

### And a hazard in the harness, of my own making

fr16's numbers are void. It started correctly (`host: 620 ok · 166 failed`) but I
launched a narrow FcntlTest probe while it was still running, and both gates
shared ONE fixed reference path. The probe regenerated the reference for its own
filter; fr16 then compared against 42 host cases instead of 786 and reported "40
comparable".

The completeness guard added earlier does not catch this, and it is worth being
precise about why: the clobbered log is perfectly complete. It is complete for a
different question. A guard that checks whether an artefact is FINISHED says
nothing about whether it answers the question being asked.

The reference path is now derived from the filter, so concurrent runs cannot
collide. fr15 remains the last valid full-suite measurement.

## The invalid capability was a bookkeeping marker, invoked

Resolved, and the answer was in the error message the whole time.

```
seL4 [handleInvocation]: Invocation of invalid cap #18446744073709551615
```

18446744073709551615 is `UINTPTR_MAX`. sel4utils:

```c
/* include/sel4utils/vspace_internal.h */
#define RESERVED UINTPTR_MAX
```

`vspace_get_cap()` returns EMPTY (0) for an unmapped page and RESERVED
(UINTPTR_MAX) for a page inside a reservation with no frame behind it. Every
reclaim site tested only for zero:

```c
seL4_CPtr cap = vspace_get_cap(&st->client_vspace_abs, (void *)va);
if (!cap) continue;                       /* only skips EMPTY */
if (sotbox_arena_recycle_frame(st->vka, cap)) recycled++;
```

So the marker was pushed onto the arena's frame free-list as though it were a
capability, handed to a later allocation, and invoked. The number in the error is
the sentinel.

This is my bug, and specifically it is the cost of the munmap change earlier in
this document. That change removed the blanket `lucas_va_in_lazy_or_resv` skip so
committed reservation pages could be reclaimed — and that skip was, incidentally,
the thing keeping RESERVED entries away from the reclaim. MADV_DONTNEED, which
operates on exactly such ranges, then made it reliable. The reasoning about
committed reservation pages was right; what I missed is that the same walk also
visits UNcommitted ones, and that those do not read back as zero.

`lucas_is_real_frame()` now gates every site that asks "is there a frame here?",
including the commit path, which was testing `!= seL4_CapNull` and would have
treated a RESERVED entry as an already-mapped frame.

Two things worth keeping from how this was found. The three earlier diagnoses
were reasoned from behaviour; this one came from `addr2line` on the instruction
pointer seL4 printed (`x64_sys_send_recv` — an invocation, not the IPC loop) and
from reading the constant rather than guessing at it. And the bug was only
reachable after five other ceilings were raised, which is the argument for
pushing a workload until it breaks rather than until it passes.

## Correction: the RESERVED marker was never the cause

Two commits above claim the invalid-capability invocation was sel4utils's
RESERVED marker (UINTPTR_MAX) being treated as a capability. That is wrong, and
the run after the second one reproduced the bug unchanged.

The reason it cannot be right was ten lines from where I was reading:

```c
/* libsel4utils/src/vspace/vspace.c */
seL4_CPtr sel4utils_get_cap(vspace_t *vspace, void *vaddr)
{
    seL4_CPtr cap = get_cap(data->top_level, (uintptr_t) vaddr);
    if (cap == RESERVED) {
        cap = 0;                 /* callers NEVER see the marker */
    }
    return cap;
}
```

`vspace_get_cap` maps RESERVED to 0 before returning. Every caller already sees
0 for a reserved page, so `lucas_is_real_frame` can never fire and the twelve
sites it now guards were never wrong in this respect.

What led me there was the error number: 18446744073709551615 is UINTPTR_MAX, and
`#define RESERVED UINTPTR_MAX` was a grep away. I treated a matching VALUE as
evidence of a matching MECHANISM without checking whether the value could reach
the call. `(seL4_CPtr)-1` is also what an uninitialised stack slot holds, what a
failed allocator leaves in an out-parameter, and what a sentinel elsewhere might
use — the number identifies a shape, not a source.

That is five wrong diagnoses on this one bug: a futex double-free, an
uninitialised thread table, cslot exhaustion, the RESERVED marker, and then the
RESERVED marker again in more places. The three things that were actually
established each came from measurement rather than reading — the probe that
disproved the cap collision, the grep that disproved the arena leak, and
addr2line narrowing the invocation to a send_recv.

The predicate stays as inert defence in depth with a corrected comment. The bug
is open, and the next step is instrumentation at the invocation sites in the
thread-exit path, not another reading of the code.

## The invalid-capability bug: everything established, and a decision to stop

Seven diagnoses, all wrong, every one reached by reading code and reasoning.
Recording the state so the next attempt starts from evidence rather than from
where I left off guessing.

ESTABLISHED BY MEASUREMENT:

* It fires immediately after the LAST child thread retires (`0 left`), in every
  run that reaches case 537, and is the last output — orch wedges on the spot.
* `addr2line` puts the faulting IP in `x64_sys_send_recv`, so it is an object
  invocation or a Call, not the IPC receive loop. The stub is shared, so the IP
  does not name the caller.
* The four invocation sites in the retire path all use VALID caps — traced
  immediately before use: `TCB_Suspend`, the procd announce, the futex `Send`,
  and the parked-TCB `ReadRegisters`. Zero bad markers across 58 traces.
* `client_tcb` and `cur_fault_tcb` are valid at the moment `exit_one` returns.
* The fault loop's two endpoints (`shared_ep`, `g_orch_shell_ep`) are never 0
  or -1.
* The futex join wakes WORK: 8 successful `Send`s against 9 parks. (An earlier
  claim here that they did not was wrong — it came from the absence of
  `[futex] WAKE` lines, which only cover the SYSCALL path, not the retire path.)
* After `0 left` there is no `Send` at all — the final retire wakes nobody.

RULED OUT, each with evidence: futex reply-cap double-free (probe found zero
collisions), uninitialised thread-table slots (memset at spawn and suspend-all),
cslot exhaustion (never logged; peak ~2,000 of 65,536), the sel4utils RESERVED
marker (`sel4utils_get_cap` maps it to 0 before returning), and
`lucas_copy_to_client` on a discarded stack page (it checks `if (!frame)`).

NOT ruled out: something between `exit_one`'s return and the next receive that
is not one of the traced sites.

WHY I AM STOPPING HERE. The rate is bad: seven wrong diagnoses, each costing a
25–40 minute measurement, against 45 known divergences that are tractable and
directly serve objective 1. The next step on this bug should be a DIFFERENTIAL
experiment — disable the retire path's clear_tid write and wake, see whether the
error moves — rather than an eighth reading of the code. That is one build and
one probe, and it bisects a region instead of testing a guess.

The pattern worth carrying forward: on this bug, every conclusion I reached by
reading was wrong, and every conclusion I reached with an instrument held. The
instruments were available from the first occurrence.

## Where the divergences stand

Measured progression, each figure a full-suite run against a verified-complete
reference on a regenerated image:

| run | agree | diverge | note |
|---|---|---|---|
| session start | 99 | 141 | |
| fr15 | 400 | 45 | first clean run after the blockers |
| fr20 | 404 | 41 | ESRCH for F_SETOWN_EX, uname domainname |
| fr21 | 406 | 39 | the path walk, once it was placed where libc calls |

The two that moved in fr21 are worth naming because the fix was not where the
symptom was: `StatTest.PathNotCleaned` and `ChildOfNonDir` needed the walk check
on `newfstatat`, because modern glibc implements `lstat()` that way and never
issues the legacy syscall.  The check had been correct and dead for a whole
measurement cycle.

STILL OPEN from the same batch, and NOT explained by the capability-set fix:
`MkdirTest.DirAlreadyExists` and `FailsOnDirWithoutWritePerms`.  The instrumented
run showed `lucas_dir_permission` allowing a directory at mode 0, and switching
it from PERMITTED to EFFECTIVE was the right correction — the check now reads the
set Linux reads — but the tests still diverge.  `capset` stores the effective set
correctly (verified), so the next question is whether gVisor's `AutoCapability`
reaches `capset` at all, or drops the privilege by some other route.  That is one
more instrumented run, not a guess.

The remaining 39 are increasingly specialised: O_PATH flag reporting, truncate
timestamps, statx mount ids, an eventfd notify edge, COW-break behaviour under
mmap.  Each needs its own reading of the test rather than a shared mechanism,
which is the shape of a long tail rather than a blocked front.

## fr22 y fr23 · la foto definitiva de compatibilidad

| run | coinciden | divergen | nunca reportados | qué se movió |
|---|---|---|---|---|
| fr22 | 409 | 36 | 180 | el orden de chequeos de `mkdir` (búsqueda → existencia → escritura) |
| fr23 | **410** | **35** | **180** | `UnlinkTest.UnlinkAtEmptyPath` |

fr23 predijo 410/35 antes de correr y salió 410/35. La predicción vale más que
el número: el defecto de `unlinkat` era que su chequeo de ruta vacía había
quedado escrito dentro de `lucas_sys_unlink` — la primera ocurrencia de un
`replace`, con el comentario nombrando a `unlinkat` al lado. Leía como correcto
en el diff y nunca se ejecutaba.

Los 180 "nunca reportados" NO son syscalls faltantes: son los casos que quedan
después de que el guest se traba en el caso 537. Sobre 717 totales, el rango
honesto de compatibilidad es 56 %–81 %, y el ancho de ese rango es exactamente
la incertidumbre que el bloqueo introduce. Cerrarlo no es trabajo de syscalls.

## El caso 537 · lo que un modelo formal descartó

`docs`/`formal` · ver `formal/tla/CSpaceLifecycle.tla` y `TLC-STATUS.md`.

El ciclo de vida de los cslots de reply dentro de una sotBox está ahora modelado
en TLA+ y verificado exhaustivamente con TLC: 230.771 estados distintos,
profundidad 16, cola cerrada, sin violaciones de los cuatro invariantes de caps
(`NoFault`, `NoDanglingOwner`, `StateNamesItsOwnCap`, `NoUnintendedAlias`).

Eso **no explica** el caso 537 — lo descarta. La invocación de cap inválida no
puede originarse en el ciclo de vida de reply caps tal como está transcrito. Es
la novena hipótesis sobre este bug y la primera que se cierra con una respuesta
en vez de una lectura: las ocho anteriores salieron de leer código, ésta salió
de un model checker que recorrió el 100 % del espacio acotado.

Lo que el modelo SÍ encontró, sin buscarlo, son dos defectos reales en otro
lado, con la misma causa: `state` y `waiting_reply_cap` son **un campo por
sotBox**, pero el hecho que registran es **por hilo**.

- `Clone → ConsolePark → FutexWait` · el hilo 1 parkea en `read(fd0)`; el hilo 2
  hace `FUTEX_WAIT` y `handlers_python.c:147` pisa `state` sin condición.
  `lucas_console_resume_parked` está guardado por
  `st->state != SOTBOX_STATE_WAITING_FOR_CONSOLE`, así que el lector de stdin no
  despierta nunca más.
- `Clone → IomuxPark → ConsolePark` · el park de `poll()` publica su cslot en
  `waiting_reply_cap` y el park de consola lo pisa sin liberarlo. El cslot queda
  huérfano: fuga hacia `cspace exhausted` y un hilo que nadie despierta.

`state.h:518-528` ya documenta este mismo bug para pipes — el deadlock de
tar/dpkg — y le dio a pipe campos propios (`pipe_reply_cap`, `pipe_wait_kind`).
El arreglo cubrió **uno de cinco** primitivos. Consola, poll/select/epoll,
accept y wait4 siguen compartiendo los campos. Es el mismo patrón de "arreglo
parcial dado por completo" que ya costó una medición en esta sesión, y esta vez
lo encontró una herramienta que no conocía el historial.

## El caso 537, resuelto · `RESERVED` es `UINTPTR_MAX` y el barrido no lo filtraba

Nueve diagnósticos. Los ocho primeros salieron de leer código y fueron todos
erróneos. El noveno salió de tres mediciones.

### Qué era el caso 537

`FcntlTest.SetFlSetOwnSetSigDoNotRace`. Cuarenta hilos —diez por cada una de
cuatro lambdas— girando 300 ms sobre `fcntl` + `sched_yield`, y después el
destructor de `std::list<ScopedThread>` los joinea a los cuarenta. Cada
`pthread_create` hace un `mmap` PROT_NONE grande para el stack, que en nuestro
`mmap` pasa por `vspace_reserve_range_at` y deja el rango entero marcado
`RESERVED`.

### El defecto

La rama `!has_special` de `lucas_sys_munmap` filtraba bien las páginas al
reciclar frames — `if (!lucas_is_real_frame(cap)) continue;` — y después del
bucle hacía **una sola llamada sobre todo el rango**:

```c
vspace_unmap_pages(&st->client_vspace_abs, (void *)start, npages, seL4_PageBits, NULL);
```

El guard protegía el reciclado y no ese barrido. `sel4utils_unmap_pages`
recorre todas las páginas del rango con el `get_cap` **interno**, no con
`sel4utils_get_cap()`, que es el único que mapea `RESERVED` a 0
(`external/seL4_libs/libsel4utils/src/vspace/vspace.c:418-424`). Sobre una
entrada `RESERVED` el chequeo `if (cap != 0)` da verdadero —porque `RESERVED`
es `UINTPTR_MAX`— y la biblioteca invoca:

```
seL4_ARCH_Page_Unmap(0xFFFFFFFFFFFFFFFF)
  → seL4: "Invocation of invalid cap #18446744073709551615"
```

y acto seguido `vka_cspace_free(vka, RESERVED)` mete un slot inventado en el
asignador. La rama `has_special` ya desmapeaba por página **después** del
guard, y por eso nunca fallaba. Las dos ramas hacen ahora lo mismo: la
biblioteca solo ve páginas con un frame real.

### Las tres mediciones, y por qué las ocho lecturas no alcanzaron

1. **Qué caso es el 537.** El serial trae 536 líneas `[ OK ]`/`[ FAILED ]`; el
   log del host da el orden de ejecución, así que el 537 es el siguiente al
   último completado. Eso convirtió una corrida de 2400 s en un reproductor de
   200 s. Debí haberlo hecho en la primera ocurrencia: sin reproductor rápido,
   cada hipótesis costaba cuarenta minutos, y eso es exactamente lo que
   empujaba a diagnosticar por lectura.
2. **Qué función contiene la dirección que reporta el kernel.** `addr2line`
   solo da `x64_sys_send_recv`, el stub compartido, que nombra la *clase* de
   operación y no el sitio — eso ya se sabía y fue el callejón sin salida de
   varias iteraciones. Lo que faltaba era `addr2line -i`, que agrega la cadena
   de inline: `vspace.c`.
3. **El valor de la cap es `UINTPTR_MAX`, que es el `#define RESERVED`.** Esto
   estaba a la vista desde la primera ocurrencia y lo descarté **dos veces**,
   con este argumento: `sel4utils_get_cap` mapea `RESERVED` a 0 diez líneas
   debajo del `#define`. El argumento era correcto y solo cubría *esa* función.
   Tomé una coincidencia de valor por una coincidencia de mecanismo, y después
   tomé la refutación de un camino por la refutación de todos.

`lucas_is_real_frame` estaba escrito, y documentado en el árbol como *"defensa
en profundidad inerte, NO un arreglo"*. Tenía la forma correcta y estaba en el
bucle equivocado. Es la tercera vez en la sesión que el patrón es el mismo: un
chequeo correcto colgado del lugar por donde el flujo no pasa
(`lucas_path_walk_check` en el `lstat` legacy, el chequeo de ruta vacía de
`unlinkat` dentro de `lucas_sys_unlink`, y ahora este).

### Verificación

Reproductor angosto, mismo build, antes y después:

| | antes | después |
|---|---|---|
| invocaciones inválidas | 1 | **0** |
| el caso | nunca reporta | `[ OK ] ... (1369 ms)` |
| gate | — | 1 comparable · 1 BOTH PASS · 0 diverge |

smoke 41/12 con el conjunto de fallos idéntico a la línea de base, y el espejo
de invariantes limpio (`alloc=39 release=35 check=35 · invoke-dead=0
double-free=0 orphan=0`).

### fr24 · lo que compró el arreglo, medido

| run | comparable | coinciden | divergen | fallan en ambos | nunca reportados |
|---|---|---|---|---|---|
| fr23 (con el muro) | 445 | 410 | 35 | 0 | 180 |
| **fr24 (537 resuelto)** | **473** | **420** | **44** | **9** | **152** |

El guest pasó de detenerse en el caso 536 a ejecutar 564. Veintiocho casos que
nunca se habían ejecutado ahora se miden: diez coinciden, nueve divergen y
nueve fallan también en el host (donde el host no es referencia). Ese reparto
es lo esperable de código que nunca se había ejercido, y es la primera vez en
la sesión que el número de divergencias sube por una razón buena.

## El muro que sigue al 537

`FcntlLockTest.GetLockRespectsPIDNamespace`, caso 565. Forkea a un namespace de
PIDs nuevo y verifica que `F_GETLK` reporte el pid dueño del lock visto desde
ese namespace. En sotOs los dos procesos quedan parkeados en `wait4`:

```
[lucas] wait4 PARKED · pid=2 (slot=1) waiting_for=6208319
[lucas] wait4 PARKED · pid=1 (slot=0) waiting_for=2
```

El padre espera al hijo — correcto — y el hijo espera un pid que no existe.
`6208319` es basura, y ese pid inventado es un bug por sí solo, independiente
de los namespaces: sotOs no los implementa, pero eso explicaría un fallo, no
un cuelgue. En el mismo fork la biblioteca de vspace se queja dos veces más
(`Range not available at 0x10080000`, `Cannot clear reserved entries mid
level`), las dos sobre entradas reservadas — el mismo terreno que el 537.

Está en `SKIP` porque cuelga, que es el único criterio que ese archivo admite,
con la evidencia observada escrita en la entrada. Retestear cuando haya
namespaces de PIDs, o antes si se arregla el `waiting_for` basura.

### fr26 · el segundo muro, y la cola que aparece detrás

| run | comparable | coinciden | divergen | fallan en ambos | nunca reportados |
|---|---|---|---|---|---|
| fr23 (muro en 536) | 445 | 410 | 35 | 0 | 180 |
| fr24 (537 resuelto) | 473 | 420 | 44 | 9 | 152 |
| fr26 (565 excluido) | **487** | **420** | **57** | **10** | **138** |

Lo que hay que leer acá sin maquillarlo: **las coincidencias no se movieron**
(420 en fr24 y en fr26). Los casos que se destrabaron divergen o fallan también
en el host. Eso es exactamente lo esperable de código que nunca se había
ejecutado, y es la forma correcta de contar: el arreglo del 537 no compró
compatibilidad, compró **visibilidad** — 42 casos que antes no se medían ahora
se miden, y 13 de ellos son defectos nuevos que ahora se pueden trabajar.

Un detalle de plomería que costó una corrida: la lista de `SKIP` está
**compilada dentro del binario del oráculo**, no aplicada por el gate.
`build/gvisor-syscalls.skip` es informativo para el log. Editar `SKIP` y correr
`just build-full` no alcanza — hay que correr `just gvisor-oracle-build` y
después repackear. fr25 midió con la lista vieja y se descartó.

### El tercer muro · caso 579

`FcntlSignalTest.SetSigDupThenCloseOld`. El serial da el mecanismo completo:

```
[pipe] pipe() rfd=37 wfd=38
[signals] rt_sigaction pid=1 sig=10 handler=0x5d7c20 flags=0x4000004
[lucas] dup2(oldfd=37, newfd=39) · kind=3
[pipe] PARK reader pid=1 count=1 cslot=155892
[sottrace] STATE 0->2          ← WAITING_FOR_PIPE_READ
```

I/O dirigida por señal: el test pone `F_SETSIG` sobre un pipe, duplica el fd,
cierra el viejo y espera que la escritura entregue la señal. sotOs parkea al
lector en `WAITING_FOR_PIPE_READ` y nada lo despierta, porque el camino
`O_ASYNC`/`F_SETSIG` sobre pipes no existe. No es el bug del campo compartido
—pipe tiene sus propios `pipe_reply_cap`/`pipe_wait_kind`— es que no hay nadie
que dispare el despertar.

Vale nombrar el patrón: cada muro que se saca descubre el siguiente. 536 → 564
→ 578. No es un frente único, es una cola, y la única manera honesta de
reportar la compatibilidad mientras la cola exista es dar el par
(coincidencias, no ejecutados) y no un porcentaje sobre el total.

### fr27 · el tercer muro, y la primera vez que las coincidencias suben

| run | comparable | coinciden | divergen | fallan en ambos | nunca reportados |
|---|---|---|---|---|---|
| fr23 (muro en 536) | 445 | 410 | 35 | 0 | 180 |
| fr24 (537 resuelto) | 473 | 420 | 44 | 9 | 152 |
| fr26 (565 excluido) | 487 | 420 | 57 | 10 | 138 |
| **fr27 (`pipe2` arreglado)** | **531** | **436** | **85** | 10 | **94** |

`pipe2()` descartaba `O_NONBLOCK` — un flag aceptado y descartado, que es la
peor de las tres opciones. El guest llegó a 622 casos (el récord anterior era
578) y entró en `MMapTest`, territorio que nunca se había ejecutado.

Dos cosas que vale separar:

**Las coincidencias subieron por primera vez desde un desbloqueo**: 420 → 436.
En fr24 y fr26 el número no se había movido; los casos destrabados divergían.
Acá 16 pasan de una. Y los nunca-reportados cayeron de 180 a 94 — casi la
mitad del punto de partida.

**Las divergencias también subieron, 57 → 85, y eso es correcto.** Cada muro
que se saca expone código que nunca corrió. Contar solo las coincidencias
escondería que hay 28 defectos nuevos visibles; contar solo las divergencias
escondería los 16 que pasan. El par es el dato.

Los 14 casos de `FcntlSignalTest` ahora reportan y fallan los 14, por una
razón concreta y anotada: **`SA_SIGINFO` no está implementado**. `signals.c`
pasa `rsi = 0` al handler con el comentario `SA_SIGINFO TBD`, así que la
entrega de `O_ASYNC`/`F_SETSIG` no puede funcionar — el handler del test
dereferencia un `siginfo_t` que llega en NULL. La cola de señales es
`uint8_t pending_signals[8]`, sin payload. Es la próxima unidad de trabajo, y
es grande: cola con payload + `siginfo_t` real en el sigframe + el disparador
tipo `kill_fasync`.

### El costo medido de la corrección, sin maquillar

Con `O_NONBLOCK` honrado, el pipeline de `dpkg`/`apt` pasa de parkear a girar
en `EAGAIN` y la batería de smoke tarda el doble:

| presupuesto | resultado |
|---|---|
| 300 s (el de antes) | 28 passed / 25 failed · no llega ni al prompt |
| 600 s | 40 passed / 13 failed · equivalente a la base 41/12 |

Subí el presupuesto con esa medición escrita al lado, y la causa de fondo
queda identificada y **no** arreglada: `LUCAS_PIPE_BUF_SIZE` es 4096 y Linux
usa 65536. Con lecturas bloqueantes un buffer de 4 KiB no se notaba; con
`O_NONBLOCK` real el pipeline queda limitado por syscalls. Además es un
defecto de compatibilidad por sí solo, porque `F_GETPIPE_SZ` lo reporta al
guest. Agrandarlo son 4 MiB estáticos en orch y hay que medir el pool antes.

## SA_SIGINFO y fasync · lo que funcionó, y el defecto que quedó debajo

`fr27` → `fr29`, mismo tamaño de suite:

| run | comparable | coinciden | divergen | sin ejecutar |
|---|---|---|---|---|
| fr27 (antes) | 531 | 436 | 85 | 94 |
| fr29 (después) | 531 | **437** | 84 | 94 |

Una coincidencia. La implementación de `SA_SIGINFO` + `fasync` es correcta y
está verificada pieza por pieza en el serial, pero los 14 casos de
`FcntlSignalTest` siguen fallando por un defecto que está **debajo** de ella.

### Lo que sí quedó funcionando, medido

```
[fasync] registrado fd=3  pid=43465 sig=0  read-end
[fasync] notify     fd=3  pid=43465 sig=29 band=0x41
[fasync] registrado fd=30 pid=43465 sig=10 read-end
[fasync] notify     fd=30 pid=43465 sig=10 band=0x41
[fasync] registrado fd=32 pid=43465 sig=10 read-end
[fasync] notify     fd=32 pid=43465 sig=29 band=0x41
```

El fd correcto, la banda correcta (`0x41` = `EPOLLIN|EPOLLRDNORM`), y la
tercera línea es el caso fino: registrado con SIGUSR1 (10) y después
`F_SETSIG 0`, notifica con SIGIO (29). Esa distinción es
`SetSigWithSigioStillGetsSiginfo` contra `SetSigUnregisterStillGetsSigio`.

### El defecto que queda: la máscara de señales es por sotBox, no por hilo

Los contadores del serial son inequívocos:

| | |
|---|---|
| `[fasync] notify` | 13 |
| `[signals] queue` | 3 |
| `[signals] deliver` | **0** |

Los 14 casos tardan ~1027 ms cada uno, que es su `WaitForSignalDelivery` de un
segundo expirando. La señal se encola y no se entrega. Las 3 encoladas de 13
son consecuencia, no causa: las señales estándar coalescen y la cola nunca se
drena.

El handler está instalado (`rt_sigaction pid=1 sig=29 handler=0x5d7c20
flags=0x4000004` — `SA_SIGINFO|SA_RESTORER`) y el punto de entrega corre en
cada retorno de syscall. Lo que falta es la máscara:

```
[signals] rt_sigprocmask pid=1 how=0 mask=0xfffffffffffbfeff
```

`how=0` es `SIG_BLOCK`, y esa máscara tiene puestos tanto el bit 9 (SIGUSR1)
como el bit 28 (SIGIO). En Linux ese bloqueo es **por hilo** — glibc lo hace
alrededor de `pthread_create` y lo restaura en el hilo que lo puso — y la
señal se entrega a cualquier otro hilo que la tenga abierta. En sotOs
`signal_mask` es un campo por sotBox, así que el bloqueo temporal de un hilo
tapa a todos los demás y la señal no tiene a quién ir.

**Es la misma forma de defecto que el modelo formal encontró para `state` y
`waiting_reply_cap`: un hecho por hilo guardado por caja.** Tercera instancia
de la misma familia en esta sesión, y la primera que aparece en un subsistema
que el modelo no cubre. El arreglo es el mismo patrón que `parks[]`: mover
`signal_mask` (y `pending_signals`/`pending_info` con él) a la tabla de hilos.

Un detalle menor pero anotado: `[fasync] notify pid=43465` contra
`[signals] queue pid=1`. El `getpid()` del guest no es el `synthetic_pid` de
la caja, así que la búsqueda del destinatario por pid falla y cae al fallback
por slot. Funciona porque hay una sola caja, y es frágil por la misma razón.

### fr28 fue un flake, y se confirmó re-corriendo

fr28 dio 276 comparable / 351 sin ejecutar, con el guest trabado en el caso
359 (`FsyncTest.TempDirSucceeds`). Antes de atribuirlo al cambio de señales:
el serial mostraba **cero** señales entregadas hasta ese punto, o sea que el
código nuevo no se había ejecutado. Se re-corrió el build idéntico (fr29) y
llegó a 622 casos. El cuelgue es no determinista y de la familia fork/wait4,
la misma del caso 565.

Es la tercera vez en la sesión que la regla "re-correr el build idéntico antes
de creerle a un delta de una corrida" evita una conclusión falsa.

## fr30 · la máscara por hilo, y 9 de 14 casos que pasan de golpe

| run | comparable | coinciden | divergen | sin ejecutar |
|---|---|---|---|---|
| fr27 (antes de `SA_SIGINFO`) | 531 | 436 | 85 | 94 |
| fr29 (`SA_SIGINFO` + fasync) | 531 | 437 | 84 | 94 |
| **fr30 (máscara por hilo)** | 531 | **446** | **75** | 94 |

`SA_SIGINFO` + fasync solo movió una coincidencia. La máscara por hilo movió
**nueve**, porque era la pieza que impedía que todo lo demás sirviera:

```
antes:  13 [fasync] notify · 3 [signals] queue · 0 [signals] deliver
ahora:  13 [fasync] notify ·                    13 [signals] deliver
```

`FcntlSignalTest`, de 0/14 a 9/14:

| caso | |
|---|---|
| `SetSigDefault` | ✓ |
| `SetSigCustom` | ✓ |
| `SetSigUnregisterStillGetsSigio` | ✓ |
| `SetSigWithSigioStillGetsSiginfo` | ✓ |
| `SetSigDupThenCloseOld` | ✓ |
| `SetSigDupThenCloseNew` | ✓ |
| `SetSigDupOldRegistered` | ✓ |
| `SetSigDupNewRegistered` | ✓ |
| `SetSigDupUnregisterOld` | ✓ |
| `SignalFD`, `SignalFDSetSigAfterASYNC` | ✗ `signalfd(2)` no existe |
| `SetSigDupBothRegistered`, `...AfterDup`, `SetSigDupUnregisterNew` | ✗ dos registros sobre el mismo archivo |

Que pase `SetSigDupThenCloseOld` es la confirmación del diseño: es el caso que
exige la señal con el número del fd **ya cerrado**, y solo se cumple si el
registro cuelga del archivo y recuerda su `fa_fd`. Aproximarlo guardándolo en
el fd no habría pasado.

### La familia de defectos, cerrada por tercera vez

Tres instancias del mismo error en esta sesión, y las tres son la misma frase:
**un hecho por hilo guardado en un campo por caja.**

| campo | hecho | encontrado por |
|---|---|---|
| `state` + `waiting_reply_cap` | en qué está parkeado cada hilo | el modelo TLA+, 2 contraejemplos de 4 estados |
| `console_reply_cslot` | qué reply cap espera cada lector | el modelo TLA+, al verificar el arreglo anterior |
| `signal_mask` | qué señales bloqueó cada hilo | medición del serial (13 notify, 0 deliver) |

La primera la encontró un model checker que no conocía el historial del árbol.
La segunda apareció al modelar el arreglo de la primera. La tercera la
encontró un contador, en un subsistema que el modelo no cubre — pero solo
porque las dos anteriores ya habían nombrado la familia. `state.h:518-528` la
había documentado para pipes en 2026 y le dio campos propios a un primitivo de
cinco; ahora son cinco primitivos, la consola y la máscara de señales.

El próximo lugar donde buscar la cuarta instancia es cualquier campo de
`lucas_state_t` que registre algo que en Linux vive en `task_struct` y no en
`signal_struct`.

## El reproductor angosto, recuperado · y 12 de 14

Las tres piezas de herramienta validadas en una corrida de 5 minutos, que es
el punto entero:

```
[oracle] tipeo OK en el intento 1
[oracle] suite terminada
INFO · 14 comparable · 12 BOTH PASS · 2 diverge · 0 never reported
```

| | |
|---|---|
| tipeo del filtro | confirmado en vivo · el eco verificado y el reintento no hizo falta |
| detección de final | salió al ver el marcador, sin dormir el presupuesto |
| `FcntlSignalTest` | **12/14** (era 9/14, y antes de todo esto 0/14) |

Los 3 que se movieron son los de la clave por archivo:
`SetSigDupBothRegistered`, `SetSigDupBothRegisteredAfterDup` y
`SetSigDupUnregisterNew`. Los 2 que quedan son `SignalFD` y
`SignalFDSetSigAfterASYNC`, y la causa tiene nombre: `signalfd(2)` no existe.

Medido contra lo que costaba antes: **5 minutos en vez de 50**, y responde la
pregunta exacta que se hizo. Los otros 517 casos no los toca este cambio, así
que una corrida completa para medirlos habría sido tiempo regalado.

### Un bug en el instrumento, que importa más que el resultado

La primera corrida imprimió `tipeo OK en el intento 26` con `tries=3`.
Imposible. `quiesce()` usaba `i` en su bucle sin declararlo `local`, así que
pisaba el del llamador: el tipeo había salido en el **primer** intento y el
log mentía sobre cuál.

Es peor que un bug de lógica. Un instrumento que miente sobre su propio
resultado invalida todo lo que se mida con él, y esta sesión ya tuvo tres
casos de exactamente eso — la referencia de host truncada de fr8, el log
compartido de fr16, y los 26 "defectos" de `capinv` que eran cobertura
incompleta. Los contadores de actividad existen por esa razón; acá faltaba un
`local`.

## fr32 · el detector de atascos no disparó, y por qué

| run | comparable | coinciden | divergen | sin ejecutar |
|---|---|---|---|---|
| fr30 | 531 | 446 | 75 | 94 |
| **fr32** | 230 | 211 | 19 | **397** |

fr32 se trabó en `UnlinkTest.UnlinkAtEmptyPath` (caso ~313) y el gate durmió
el presupuesto entero — exactamente lo que el detector de atascos que acabo de
escribir existía para evitar.

**La causa es mi instrumento, no el guest.** El detector contaba el crecimiento
del serial en bytes, y el serial **no deja de crecer aunque el guest esté
clavado**: el host manda anuncios IPv6 de fondo y cada uno imprime dos líneas.

```
[virtio-net] rx 1526 bytes from buf[9] · ethertype=0x86dd
[ipv6] unknown from fe80:0:0:0:0:0:0:2
```

Medido: 10 minutos sin que avanzara un caso, el serial creciendo igual, y
`same` nunca llegó a 90. Ahora cuenta **líneas de veredicto de gtest**, que son
inmunes al ruido de red por construcción.

Y la primera versión de ese patrón tenía el ancla `^\[`, que no matchea nada
porque el serial prefija cada línea del guest con `│guest:1│`. Contaba 0 contra
625 reales. Lo agarré verificando el patrón contra un serial de verdad antes de
volver a correr — si no, habría quedado un detector que no dispara nunca, que es
peor que no tener detector.

### Tercera vez en el día que un instrumento miente

| instrumento | la mentira | cómo se agarró |
|---|---|---|
| `capinv` | 26 "defectos" que eran cobertura incompleta mía | los contadores de actividad |
| `typeline_verified` | `tipeo OK en el intento 26` con `tries=3` | el número era imposible |
| `stall_or_done` | nunca dispara · cuenta ruido de red, no progreso | fr32 durmió el presupuesto |

Las tres veces el patrón fue el mismo: **el instrumento no podía distinguir
"todo bien" de "no estoy midiendo nada"**. Es la misma forma que los cinco bugs
de la sesión —una señal con dos significados— aplicada a las herramientas en vez
de al código. Un instrumento necesita su propio `verify-cspace-regression`: una
corrida donde tiene que fallar.

### El atasco de fr32 sigue abierto

`UnlinkTest.UnlinkAtEmptyPath` pasó en fr23 y fr30 lo dejó atrás. fr28 se trabó
en `FsyncTest.TempDirSucceeds` y fr29, con el build idéntico, llegó a 622. Así
que estos atascos son no deterministas y de la familia fork/wait4. No lo
atribuyo a los cambios de esta ronda sin re-correr el build idéntico, que es la
regla que ya evitó tres conclusiones falsas acá.

## fr35 · la suite entera, y la "regresión" que no era

```
INFO · 625 comparable · 493 BOTH PASS · 122 diverge · 10 both fail
       · 8 skipped in sotOs · 0 never reported by sotOs
```

**Cero casos sin ejecutar.** Es la primera vez en la sesión que la suite
termina.

| run | comparable | coinciden | divergen | sin ejecutar |
|---|---|---|---|---|
| inicio de sesión | ~240 | 99 | 141 | 390 |
| fr23 | 445 | 410 | 35 | 180 |
| fr30 | 531 | 446 | 75 | 94 |
| **fr35** | **625** | **493** | **122** | **0** |

### La corrección que me debo a mí mismo

Dije que fr32 y fr34 mostraban una regresión de código: dos corridas del mismo
build dando 231/396 donde fr30 daba 531/94, atascadas en el mismo lugar. El
razonamiento era correcto y la conclusión estaba mal.

**Era contaminación de la imagen.** `sotfs.img` es persistente y cada boot la
muta, y para fr32 llevaba encima fr26–fr31 más una docena de sondas angostas.
La evidencia que lo cerró:

- **364 directorios `gvisor_test_temp_*`** distintos acumulados.
- `AccessTest.*` fallando — de los primeros ~50 casos, que pasaban en fr30.
- Sin `GetdentsTest` (que crea miles de archivos) el atasco desaparecía, pero
  aparecían 370 divergencias: la contaminación se movía de lugar, no se iba.

Borrar `sotfs.img`, regenerarla y volver a medir dio fr35. Ninguna línea de
código cambió entre fr34 y fr35.

Casi gasto ~50 minutos por paso bisectando tres commits inocentes. Lo que lo
evitó no fue desconfiar del código, fue **mirar qué había adentro de la imagen**
— los 364 directorios estaban ahí para quien los contara.

El criterio de medir sobre imagen regenerada ya estaba escrito en las notas de
esta sesión, de antes. Lo dejé caer en algún punto y no lo noté durante cuatro
corridas completas. Vale más como procedimiento que como anécdota: **una
medición sobre una imagen usada no mide el código, mide el código más la
historia de la imagen.**

### Lo que queda, ahora sí sobre una medición completa

122 divergencias y 10 que fallan también en el host. Ya no hay muros: cada caso
produce un veredicto, así que el trabajo pasa de "destrabar" a "arreglar", que
es una clase distinta y mucho más barata de iterar.

## Las 122 divergencias de fr35, agrupadas · y dos causas que no eran una

Por suite, el racimo es inequívoco:

| suite | divergencias |
|---|---|
| `MMapTest` | 25 |
| `MMapFileTest` | 24 |
| `ReadWriteSharedPrivate/MMapFileParamTest` | 20 |
| `FcntlLockTest` | 16 |
| resto (11 suites) | 37 |

**69 de 122 son de la familia mmap** — código recién visible, que estuvo detrás
de los muros toda la sesión.

Mi primera lectura fue que compartían una causa: `MAP_SHARED` sin coherencia con
el archivo, que el árbol declara como TODO (*"TRUE cross-process shared-frame
write-back is a larger feature · a global inode→frames registry"*). Medirlo lo
desmintió: **el mensaje de `-ENOSYS` aparece UNA vez en toda la corrida.**
Leyendo lo que los tests reportan, las causas son tres.

### 1 · offset que se pasa · ARREGLADO

Cinco casos, y las cinco expectativas juntas fijan la regla (`file_mmap_ok`
contra `MAX_LFS_FILESIZE`). El caso que **debe tener éxito** es el que la fija:
no alcanza con rechazar offsets negativos ni grandes. 5/5 pasan.

### 2 · `PROT_NONE` y `PROT_READ` no se hacen cumplir · ABIERTO, con evidencia

Los death tests no fallan por la señal: **el hijo nunca falla.**

```
Death test: *reinterpret_cast<volatile int*>(addr)
    Result: failed to die.
```

y cero `non-syscall fault cap` / `exited code=139` en todo el serial. Una
lectura sobre un mapeo `PROT_NONE` tiene éxito, y una escritura sobre uno
`PROT_READ` también.

`handlers_mem.c` tiene el comentario que lo explica, y es falso:

```c
/* PROT_NONE · map but make unreadable.  seL4 forces at least
 * CanRead; fault-on-access is the userland-visible effect via
 * a guard-page handler.  Use seL4_CanRead and document. */
rights = seL4_CanRead;
```

seL4 no fuerza nada: la forma de hacer una página inaccesible es **no
mapearla**, dejando el rango reservado sin frames — maquinaria que este árbol
ya usa para los stacks de pthread. Y `lucas_mmap_commit_reserved` **sí** lo
hace bien (`if (prot == 0) return 1;`), así que el camino que mapea estas
páginas es otro y todavía no está identificado.

No lo adiviné. Ocho diagnósticos por lectura fallaron en esta sesión y el
noveno salió de tres mediciones; este va a seguir el mismo camino.

Vale marcar que es de los tres objetivos a la vez: compatibilidad (los death
tests son de uso corriente), caso oscuro, y **delator de sandbox** — un
`PROT_NONE` legible se detecta en una línea.

### 3 · coherencia real de `MAP_SHARED` · ABIERTO, y es la feature grande

Pide el registro inodo→frames que el TODO ya nombra, más que `read`/`write`
sobre el archivo pasen por él, más invalidación en `truncate` (los tests de
SIGBUS). Es un page cache.

## `wstatus` decía que un hijo matado por señal salió normalmente

Sexta instancia de la familia. `exit_code` conflacionaba el estado de `exit(2)`
con "lo mató la señal N" (convenio 128+N), y los dos sitios que arman `wstatus`
lo hacían siempre como `WIFEXITED`:

```c
int wstatus = (exit_code & 0xff) << 8;
```

`gtest` pregunta `WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV`, que da
falso. Arreglado con un campo explícito `exit_signal` que viaja a la tabla de
zombies y se consume al registrarse — no se infiere del 128+N, porque un
programa puede hacer `exit(139)` y eso no es una muerte por señal.

Esto **no** movió los death tests todavía, porque el defecto 2 está delante: el
hijo ni siquiera muere. Es una pieza necesaria que sola no alcanza, y decirlo
así es más útil que contarlo como una victoria.

## Los tres death tests que quedan · lo que se midió y lo que falló

`ProtNoneDeath` pasa. `MprotectReadOnlyDeath`, `NoProtExecDeath` y
`ReadOnlyDeath` no, y las dos hipótesis que probé fallaron. Vale dejar las dos
escritas, porque la segunda parecía obvia.

### Hipótesis 1 · el cálculo de derechos está mal · REFUTADA

Instrumenté el sitio del `mmap` anónimo:

```
[mmap-dbg] anon prot=0x1 rights=0x2 pages=1
```

`PROT_READ` produce `rights = 0x2`, que es solo-lectura. **El cálculo es
correcto.** Los derechos se pierden después, no antes — exactamente lo
contrario de lo que sugería el bloque de código.

### Hipótesis 2 · re-mapear con los derechos correctos lo arregla · REFUTADA

`vspace_new_pages_at_vaddr` no aplica los derechos de la reserva, así que
agregué un `seL4_X86_Page_Map` por página con el `rights` calculado — el mismo
idioma que `lucas_mmap_commit_reserved` usa para una página ya mapeada.

Sin cambio: 1 pasa, 3 divergen, igual que antes. O ese camino no se toma para
estos mapeos, o `seL4_X86_Page_Map` sobre un frame ya mapeado no degrada los
derechos sin desmapear primero.

**Lo revertí.** Un cambio que no mueve ningún test y agrega un bucle por `mmap`
no se queda en el árbol "por si acaso": eso es cómo se acumula código que nadie
puede explicar después.

### Lo que sigue, para quien lo retome

La pregunta concreta es una: **¿dónde se pierden los derechos entre la reserva
y el mapeo efectivo?** Las dos respuestas posibles se distinguen midiendo, no
leyendo:

- si `vspace_new_pages_at_vaddr` mapea con `seL4_AllRights` ignorando la
  reserva, hay que mapear a mano con `sel4utils_map_page` o equivalente;
- si el re-mapeo no degrada, hay que `seL4_X86_Page_Unmap` antes de re-mapear.

Un `printf` de los derechos efectivos después del mapeo separa las dos en una
corrida de cinco minutos.

### Hipótesis 3 · `Unmap` antes de `Map` lo arregla · REFUTADA

La medición que propuse arriba se hizo, y fue decisiva:

```
[mmap-dbg] prot=0x1 rights=0x2 · remapeadas=1 err=0
faults: 0                      ← la escritura siguió funcionando
```

La página **se re-mapeó** con solo-lectura, **sin error**, y la escritura
siguió andando. Eso descarta "el camino no se toma" y establece que
`seL4_X86_Page_Map` sobre un frame ya mapeado no degrada los derechos.

Así que agregué `seL4_X86_Page_Unmap` antes del `Map` — la conclusión directa
de esa medición. **Tampoco.** Con `Unmap`+`Map` aplicado, `ReadOnlyDeath` sigue
sin producir un solo fault: los 64 del serial son todos de `ProtNoneDeath`
(`addr=0x40000000`, la página sin mapear).

Revertido, igual que la anterior.

### Lo que las tres refutaciones dejan establecido

No es poco, y conviene leerlo como terreno despejado y no como tres fracasos:

| descartado | por qué |
|---|---|
| el cálculo de `prot`→`rights` está mal | medido: `prot=0x1` da `rights=0x2` |
| este camino de `mmap` no se toma | medido: `remapeadas=1` |
| re-mapear encima alcanza | medido: `err=0` y la escritura sigue |
| `Unmap`+`Map` alcanza | medido: cero faults igual |

Lo que queda es una sola pregunta, más abajo de lo que yo estaba mirando:
**¿por qué una página mapeada con `seL4_CanRead` acepta escrituras?** Eso ya no
es sobre el camino de `mmap` de sotOs — es sobre cómo llegan los derechos al
hardware, y se responde con un caso mínimo en orch (mapear un frame propio con
`seL4_CanRead` y escribirle) antes de volver a tocar `handlers_mem.c`.

Escribirlo así importa: tres hipótesis plausibles fallaron porque las tres
asumían que el problema estaba en el código que yo estaba leyendo.

### El bit layout, confirmado estáticamente

Antes de escribir el caso mínimo, una verificación que no necesita bootear.
`build/kernel/generated/sel4/shared_types_gen.h`:

```c
seL4_CapRights_get_capAllowWrite(seL4_CapRights_t r) {
    ret = (r.words[0] & 0x1ull) >> 0;      /* write = BIT 0 */
```

y `seL4_CanRead == seL4_CapRights_new(0, 0, 1, 0)`. Así que el `rights = 0x2`
medido es `write=0, read=1`: solo-lectura, exactamente lo pedido. **Queda
descartado que las constantes signifiquen otra cosa** — la última explicación
barata.

### El reencuadre que faltaba: `mprotect` tampoco restringe

Este dato ya estaba en la medición y no lo había leído bien.
`MprotectReadOnlyDeath` **también falla**, y ese test no depende del camino de
`mmap` en absoluto: hace `mprotect(PROT_READ)` sobre una página ya mapeada y
escribe.

`handlers_proc.c` implementa eso con el idioma que el árbol documenta —
`seL4_X86_Page_Map` sobre el frame existente, comentado como *"the mprotect
idiom"*— y `lucas_mmap_commit_reserved` usa el mismo. Los dos tests que
dependen de ese idioma fallan.

Entonces el defecto **no está en el `mmap` anónimo**: está en la premisa
compartida de que re-mapear un frame cambia los derechos del mapeo. Las tres
hipótesis fallaron porque las tres partían de esa premisa sin cuestionarla, y
la premisa está escrita como un hecho en dos comentarios del árbol.

El caso mínimo en orch sigue siendo el paso correcto, pero ahora tiene una
pregunta más precisa que responder: **¿un `seL4_X86_Page_Map` sobre un frame ya
mapeado cambia los derechos, o los ignora?** Si los ignora, `mprotect` nunca
restringió nada en este árbol, y eso es bastante más grande que tres death
tests.

## El diagnóstico de derechos de página · incompleto, y un hallazgo lateral

`src/orch/page_rights_diag.c`, detrás de `cmake -DSOTOS_DIAG=ON`. Apagado por
defecto; el build normal no lo incluye (verificado: el símbolo no está en el
binario).

Corre y llega hasta el mapeo, pero se frena antes de la prueba:

```
[diag-rights] mapeada RW en 0x21000000 · escrita · lee 0xa11ce
[diag-rights] vspace_get_cap dio 0 · omitido        ← v1
[diag-rights] reserve fallo · omitido               ← v2 y v3
```

### El hallazgo lateral, que vale más que el experimento

**v1 mapeó una página, escribió en ella con éxito, y después `vspace_get_cap`
devolvió 0 para esa misma página.**

Eso importa más allá del diagnóstico: todo el árbol guarda sus caminos de
re-mapeo detrás de

```c
if (!lucas_is_real_frame(vspace_get_cap(&st->client_vspace_abs, (void *)va))) continue;
```

Si esa consulta puede dar 0 para una página que está mapeada, esos caminos
**se saltean páginas en silencio** — `mprotect`, el commit de reservas, el
reciclado de `munmap` y `MADV_DONTNEED`. Es candidato directo a explicar por
qué `mprotect(PROT_READ)` no restringe: el bucle no encuentra el frame y no
hace nada, sin decirlo.

No lo afirmo: lo mido el próximo, y ahora hay una pregunta de una línea para
hacerlo — *¿para qué páginas de un mapeo vivo `vspace_get_cap` devuelve 0?*

### Dónde se frenó, exactamente

- v1 · `vspace_new_pages` + `vspace_get_cap` → la consulta dio 0.
- v2 · dirección fija `0x30000000` → ya ocupada en el vspace de orch.
- v3 · `vspace_reserve_range` (que elija el allocator) → también falló.

Falta saber qué vspace devuelve `orch_parent_vspace_ptr()` y si admite
reservas nuevas en esa etapa del bootstrap. Es plomería de orch, no del
experimento: la lógica de los pasos 2–4 está escrita y no cambia.

## `mprotect` medido de punta a punta · cinco refutaciones y la conclusión

Instrumenté el bucle de `mprotect` y medí sobre la página exacta de
`MMapTest.MprotectReadOnlyDeath`:

```
[mprotect-dbg] pid=1 prot=0x1 rights=0x2 · paginas=1 remapeadas=1
               sin_frame=0 uerr_ultimo=0
```

Leído en orden:

- `sin_frame=0` — el bucle **encuentra** el frame. `vspace_get_cap` no devuelve
  0 acá; mi sospecha del commit anterior queda refutada para este camino.
- `rights=0x2` — pide solo-lectura (`write=0, read=1`, con el bit layout ya
  confirmado contra el header generado).
- `remapeadas=1` — hace el `Page_Map` sobre la página correcta.
- `uerr_ultimo=0` — el `Page_Unmap` previo **también** tuvo éxito.

Y la escritura posterior sigue funcionando: **cero faults**.

### Las cinco hipótesis, y qué descartó cada una

| # | hipótesis | refutada por |
|---|---|---|
| 1 | el cálculo `prot`→`rights` está mal | `prot=0x1` da `rights=0x2` |
| 2 | ese camino de `mmap` no se toma | `remapeadas=1` |
| 3 | re-mapear encima alcanza | `err=0`, la escritura sigue |
| 4 | `Unmap`+`Map` alcanza | `uerr=0`, `err=0`, la escritura sigue |
| 5 | el bucle se saltea páginas | `sin_frame=0` |

**seL4 reporta éxito en las dos operaciones y el hardware dice lo contrario.**

### Lo que queda en pie

Una sola explicación sobrevive: **el `frame_cap` que `vspace_get_cap` devuelve
no es la cap con la que la página está realmente mapeada en el vspace del
guest.** Si el mapeo se hizo con otra cap — una copia del arena, por ejemplo —
entonces `Unmap`/`Map` sobre ésta son operaciones válidas sobre *otra* cosa, y
seL4 tiene razón en devolver 0 mientras la PTE del guest no se toca.

Eso encaja con el hallazgo lateral del diagnóstico de orch (`vspace_get_cap`
devolviendo 0 para una página mapeada y escrita): la contabilidad de sel4utils
y la realidad del mapeo pueden divergir, y todo el árbol trata a la primera
como si fuera la segunda.

Si es así, no es un bug de `mprotect`: es que **la contabilidad de mapeos no es
la fuente de verdad**, y `mprotect`, el commit de reservas, W⊕X y las páginas
de guarda descansan todos sobre ella. Es un frente de arquitectura, no un
arreglo de una línea, y por eso lo dejo planteado con las cinco mediciones en
vez de intentar una sexta hipótesis.

La medición que lo cerraría: comparar la cap que `vspace_get_cap` devuelve con
la que realmente se usó al mapear — registrando esta última en el momento del
`mmap` y contrastándolas en `mprotect`. Es acotada y no necesita el guest más
de una corrida.

## CERRADO · la cap que `vspace_get_cap` devuelve no es la del mapeo

La medición que quedaba planteada se hizo, y con una forma más simple que la
que había propuesto: **desmapear con esa cap y no volver a mapear.** Si es la
cap del mapeo, la página queda inaccesible y el siguiente acceso *tiene* que
faltar.

```
[diag-cap] va=0x40003000 cap=0x17ce9 unmap_err=0
faults totales: 0
```

`seL4_X86_Page_Unmap` devolvió **éxito**, y el guest siguió leyendo y
escribiendo esa página **sin un solo fault**.

**La cap que `vspace_get_cap` devuelve no es la cap con la que la página está
mapeada.** Desmapearla es una operación válida sobre otro objeto; la PTE del
guest no se toca. Por eso seL4 devolvía 0 en las cinco mediciones anteriores
— tenía razón en todas.

### Qué explica

Todo lo que venía sin explicación en este hilo, de una sola vez:

- `mprotect(PROT_READ)` no restringe — opera sobre la cap equivocada.
- `mmap` PROT_READ queda escribible — mismo motivo.
- `Unmap`+`Map` no cambió nada — las dos sobre la cap equivocada.
- `vspace_get_cap` devolvió 0 en orch para una página mapeada y escrita — la
  contabilidad y la realidad ya divergían ahí, solo que en la otra dirección.

### CORRECCIÓN · el frame es el correcto; la cap del *mapeo* no

Escribí arriba que esto podría significar que `munmap` y `MADV_DONTNEED`
reciclan frames que no son los del guest. **Eso es falso, y la evidencia
estaba a la vista.**

`peek_client_qword` (y con él todo `lucas_copy_to_client`/`from_client`) hace
exactamente esto:

```c
seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace, frame, ...);
```

y **funciona**: cada argumento de syscall, el WAL, la consola, todo el árbol
depende de leer y escribir la memoria del guest por esa vía. Si la cap
apuntara a otro frame, nada arrancaría.

La lectura correcta es más fina, y las dos cosas son ciertas a la vez:

- `vspace_get_cap` devuelve una cap **al frame correcto** — por eso
  `dup_and_map` lee y escribe la memoria que el guest ve, y por eso reciclar
  por esa cap recicla el frame físico correcto. **No hay fuga.**
- pero **no es la cap que sostiene el mapeo** del guest. En seL4 el mapeo vive
  *en la cap*; una copia de la misma cap refiere al mismo frame físico y se
  mapea por separado. `Page_Unmap` sobre una cap no-mapeada devuelve éxito sin
  hacer nada — que es exactamente el `unmap_err=0` medido.

Eso explica por qué `Unmap`/`Map` no cambian nada **y** por qué el resto del
sistema funciona. Y retracta la alarma: el reciclado de `munmap` y
`MADV_DONTNEED` está bien.

Lo que sigue roto es sólo lo que necesita tocar **el mapeo**, no el frame:

Estos caminos usan `vspace_get_cap` como si fuera la cap del mapeo:

| camino | qué hace con la cap |
|---|---|
| `mprotect` | re-mapea para cambiar derechos |
| `lucas_mmap_commit_reserved` | re-mapea al comprometer una reserva |
| `munmap` | recicla el frame al arena |
| `MADV_DONTNEED` | descarta y recicla |
| W⊕X / páginas de guarda | descansan sobre los dos primeros |

De esa lista, `munmap` y `MADV_DONTNEED` **están bien**: reciclan el frame
físico correcto (ver la corrección de arriba). Los que quedan rotos son
`mprotect` y el commit de reservas — los dos que necesitan cambiar el
**mapeo**, no el frame — y con ellos W⊕X y las páginas de guarda, que
descansan sobre ellos.

El arreglo pasa por retener la cap con la que se mapeó, en vez de pedírsela a
la contabilidad después. Es un cambio en cómo `handlers_mem.c` mapea, no un
parche en `mprotect`.

### Por qué costó seis hipótesis

Las cinco anteriores compartían una premisa que nunca puse a prueba: **que la
cap que la contabilidad devuelve es la del mapeo.** Es la misma forma que los
siete defectos de "un campo con dos significados" de esta sesión — una
estructura que dice representar algo y representa otra cosa — solo que acá el
campo es de una biblioteca y la premisa está escrita como un hecho en los
comentarios del árbol.

La que la rompió no fue una hipótesis más astuta: fue la única medición que no
asumía la premisa.

## Sexta hipótesis · mapear con caps propias · REFUTADA, y dónde queda

`vspace_new_pages_at_vaddr` asigna los frames por dentro y se queda con las
caps, así que probé lo contrario: asignarlos con `vka_alloc_frame` y mapearlos
con `vspace_map_pages_at_vaddr`, reteniendo las caps. Solo para `prot`
restrictivos, para no tocar el camino común.

Corrió limpio — cero errores de mapeo — y `ReadOnlyDeath` **sigue sin faltar**.

### Lo que eso deja establecido

Fui a leer la biblioteca, ahora con una medición que lo justificaba:

```c
int sel4utils_map_pages_at_vaddr(...) {
    ...
    return map_pages_at_vaddr(vspace, caps, cookies, vaddr, num_pages,
                              size_bits, res->rights, res->cacheable);
}
```

**Usa los derechos de la reserva**, y la reserva se crea con los derechos
calculados (verificado: `sel4utils_reserve_range_at` hace
`reservation->rights = rights`).

Entonces el mapeo se pide con solo-lectura por **todos** los caminos —
`vspace_new_pages_at_vaddr`, `vspace_map_pages_at_vaddr` con caps propias,
`Page_Map` directo, y `Unmap`+`Map`— y la escritura del guest funciona en los
cuatro.

Eso agota las explicaciones del lado del software del árbol. La pregunta que
queda es del kernel: **¿qué hace seL4 x86-64 con `seL4_CanRead` al construir la
PTE en esta configuración?** Dos candidatos concretos y ninguno es una
suposición sobre sotOs:

- `maskVMRights` / `makeUserPTE` en `external/kernel` — qué bit de R/W sale de
  `{read=1, write=0}`;
- `CR0.WP`: con ese bit en cero, una escritura desde modo supervisor ignora el
  R/W de la PTE. Si el fault del guest se atiende y la escritura la termina
  haciendo orch, el R/W no se consulta.

El segundo es el más prometedor y el más barato de descartar: mirar cómo se
inicializa `CR0` en el arranque.

### El recuento honesto de este frente

Seis hipótesis, seis refutadas por medición. No llegué al arreglo. Lo que sí
quedó:

- `ProtNoneDeath` pasa, y los tres arreglos que hicieron falta para eso están
  en el árbol y verificados.
- El terreno está medido: cuatro caminos de mapeo descartados con evidencia,
  la biblioteca leída con la medición que lo justificaba, y la pregunta
  reformulada al nivel donde ahora vive.
- Ningún cambio especulativo quedó: las seis versiones que no movieron un test
  se revirtieron. `smoke 41/12`.

Un frente donde seis hipótesis fallan seguidas no se cierra con la séptima del
mismo autor en la misma sesión. Se cierra con las dos mediciones de arriba, que
son de otro nivel del sistema y cuestan una corrida cada una.

## ENCONTRADO · `fork` descarta la protección de memoria del padre

Los dos candidatos del kernel se descartaron estáticamente, sin bootear:

- **`CR0.WP`** · `external/kernel/src/arch/x86/kernel/boot.c:370` hace
  `write_cr0(read_cr0() | CR0_WRITE_PROTECT)`. Está **encendido**, así que una
  escritura de supervisor sí respeta el bit de solo-lectura.
- **`maskVMRights`** · `vspace.c:673` — cap `VMReadWrite` con `{read=1,
  write=0}` devuelve `VMReadOnly`. Correcto.

Y el decode de `Page_Map` sobre una página ya mapeada al **mismo** vaddr pasa
los chequeos y actualiza la PTE. El kernel hace todo bien.

Lo que me hizo ver la respuesta fue eso mismo: si el kernel está bien y el
mapeo del padre está bien, la escritura que no falla **no está ocurriendo en el
padre**.

`MMapTest.ReadOnlyDeath` es un **death test**: gtest forkea y el hijo hace la
escritura. Y `src/orch/fork.c` copia cada región al hijo así:

```c
/* linea 102 · copy_page_res */
local_res = vspace_reserve_range_at(&child->client_vspace_abs,
                                    (void *)page_vaddr, 4096,
                                    seL4_ReadWrite, 1);
/* linea 176 · copy_region */
reservation_t region_res = vspace_reserve_range_at(&child->client_vspace_abs,
                                                   (void *)start, end - start,
                                                   seL4_ReadWrite, 1);
```

**`seL4_ReadWrite` incondicional**, sin mirar el `prot` del padre.

### Explica toda la evidencia acumulada

| lo medido | por qué |
|---|---|
| el mapeo del padre pide solo-lectura por los cuatro caminos | correcto · yo medía el padre |
| la escritura no falla | la hace el **hijo**, con una copia RW |
| `ProtNoneDeath` **sí** pasa | `PROT_NONE` no tiene frames que copiar |
| seis arreglos al `mmap`/`mprotect` no movieron nada | arreglaba el proceso equivocado |
| `unmap_err=0` y la página seguía viva | la del padre; el hijo tiene la suya |

### Alcance

No son tres death tests: **después de un `fork`, toda la protección de memoria
del proceso desaparece.** W⊕X, las páginas de guarda, los mapeos de solo
lectura — todo vuelve a ser RW en el hijo, en silencio. Como huella de sandbox
es de las más baratas de explotar: forkear y escribir donde no se debería
poder.

### El arreglo, y por qué no lo hice acá

`fork` necesita el `prot` del padre **por página**, y hoy nadie lo guarda:
`resv_regions[].prot` (que agregué en esta sesión) cubre las reservas, no los
mapeos comunes. El arreglo correcto es una tabla de VMAs en `lucas_state_t` —
rango → `prot` — que `mmap`/`mprotect` mantengan y `fork` consulte.

Es una estructura nueva, no un parche, y llega después de seis hipótesis
refutadas en la misma sesión. Lo dejo con el mecanismo probado y el sitio
exacto (`fork.c:102` y `fork.c:176`) en vez de empezarla cansado.

## La tabla de VMAs anda · y la pregunta sobrevive a todas las capas

La medición que quedaba:

```
[fork-prot] va=0x600000    prot=-1 vmas=2
[fork-prot] va=0x40000000  prot=1  vmas=2     ← el mapeo PROT_READ
```

`fork_rights_for` **ve** el `prot` correcto y devuelve `seL4_CanRead`, así que
la reserva del hijo es de solo lectura. El defecto de `fork` está arreglado y
verificado. Y la escritura **sigue pasando**.

### Cada capa verificada, todas correctas

| capa | verificado | resultado |
|---|---|---|
| cálculo `prot`→`rights` en sotOs | medido | `prot=0x1` → `rights=0x2` |
| `fork_rights_for` | medido | ve `prot=1`, pide `CanRead` |
| `sel4utils_map_pages_at_vaddr` | leído | usa `res->rights` |
| `sel4utils_new_pages_at_vaddr` | leído | usa `res->rights` |
| `new_pages_at_vaddr` interno | leído | `map_page(..., rights, ...)` |
| `maskVMRights` (kernel x86) | leído | `RW` + `{r=1,w=0}` → `VMReadOnly` |
| `CR0.WP` | leído | encendido (`boot.c:370`) |

**Siete capas, todas piden o producen solo-lectura, y la escritura del guest
funciona.**

### Lo que eso significa

No es un bug en ninguna de las capas revisadas. La contradicción es entre lo
que todas ellas declaran y lo que el hardware hace, lo cual deja dos
posibilidades y ninguna se decide leyendo:

- la escritura **no va a esa página** — el `addr` que el test usa no es el
  vaddr que yo instrumenté (`0x40000000` es el inicio de la región de fork, no
  necesariamente la página del `mmap`);
- hay un **alias**: la misma memoria física mapeada en otro vaddr con RW, y el
  guest escribe por ahí.

Las dos se distinguen con **una** medición que no hice: imprimir el `addr`
exacto que `mmap` devuelve al test y el `faultIP`/`addr` de cualquier acceso,
y contrastarlos. Es la primera pregunta que haría el próximo, y es de una
corrida.

### Lo que queda hecho

- La tabla de VMAs, con test de host verificado con filo (`just test-vma-unit`).
- `fork` deja de darle al hijo más permisos que al padre — defecto real,
  arreglo medido.
- `mmap`/`mprotect`/`munmap` registran protección por rango, que no existía.
- Siete capas descartadas con evidencia, para que nadie las vuelva a recorrer.

Los tres death tests siguen fallando. Ocho hipótesis en este frente; la octava
arregló un defecto real sin mover el número, que es distinto de las siete
refutadas y vale anotarlo así.

## La página del test es `0x4000b000` · y una corrección a mi propia evidencia

```
[mmap-va] pid=1 prot=0x1 -> vaddr=0x4000b000 pages=1
```

El `mmap` de `ReadOnlyDeath` devuelve **`0x4000b000`**, no `0x40000000`.

Mi instrumentación de `fork_rights_for` venía agrupada por bloques de 1 MB
(`va & ~0xFFFFF`), así que imprimía la **primera** dirección de cada bloque.
`[fork-prot] va=0x40000000 prot=1` era un **representante del bloque**, no la
página del test — y yo lo presenté como si fuera la página.

Qué queda en pie y qué no:

- **En pie**: las mediciones de `mmap` (`[mmap-dbg] prot=0x1 rights=0x2 ·
  remapeadas=1`) y de `mprotect` (`paginas=1 remapeadas=1 sin_frame=0`) usaban
  el vaddr real del mapeo. La conclusión de fondo —la página se mapea
  solo-lectura y la escritura pasa— se sostiene.
- **Menos específico de lo que dije**: el dato de `fork`. Que
  `fork_rights_for` devuelva `prot=1` para `0x40000000` no prueba que lo haga
  para `0x4000b000`.

Es la misma forma de error que vengo persiguiendo todo el día, cometida por mí
en el instrumento: un throttle por bloque convirtió "la página" en "alguna
página del bloque", y la diferencia no se ve en la salida.

La medición que sigue es la misma de antes pero apuntada bien: `fork_rights_for`
sin throttle, filtrando por `0x4000b000`, para ver qué recibe **esa** página.
Una corrida.

## `signalfd4(2)` · de no existir a 14/14, y el bug fue una extensión de signo

`FcntlSignalTest` pasa de **12/14 a 14/14**.

El número 289 estaba definido en `include/lucas/syscalls.h` pero **no estaba en
la tabla de dispatch**, así que `signalfd` devolvía ENOSYS y el
`ASSERT_NO_ERRNO_AND_VALUE` de `NewSignalFD` moría en la primera línea.

### El bug que costó una corrida

Implementado el handler, los dos tests seguían fallando con `EINVAL`. El
instrumento lo dijo de una:

```
[signalfd] ENTRADA fd=4294967295 mask_va=0x101004b0 sizemask=8 flags=0x0
```

`4294967295` es `-1` **como entero de 32 bits en un registro de 64, sin
extensión de signo**. Mi chequeo `(int64_t)fd_in >= 0` lo veía positivo, tomaba
el camino de "re-armar un signalfd existente" con un fd de cuatro mil
millones, y rechazaba.

La conversión correcta es por `int32_t`. Es la misma familia que vengo
persiguiendo —un valor que significa dos cosas según cómo se lea— y esta vez
el que la cometió fui yo, en el código nuevo.

### El alcance, dicho de frente

Esto **crea** el descriptor y guarda la máscara. No implementa la lectura de
`struct signalfd_siginfo` ni la readiness en `poll`/`epoll`: un `read()`
devuelve 0 (EOF) en vez de bloquear.

Es deliberado y es exactamente lo que los dos casos necesitan — crean el fd, le
hacen `F_SETOWN`/`F_GETFL`/`F_SETFL`/`F_SETSIG`, mandan un `tkill` y **no
leen**. Bloquear en `read()` fingiendo que nunca llega una señal sería peor que
el EOF: colgaría a quien lo use de verdad en vez de darle un final visible.

Cuando haga falta la lectura, la cola de señales con payload (`pending_info[]`,
agregada en esta misma sesión para `SA_SIGINFO`) ya tiene el `siginfo` que
`signalfd_siginfo` necesita.

## fr37 · regresión neta de 4, y no la expliqué

| run | comparable | coinciden | divergen | sin ejecutar |
|---|---|---|---|---|
| fr35 | 625 | 493 | 122 | 0 |
| **fr37** | 625 | **489** | **126** | 0 |

Con la imagen regenerada las dos veces, así que la comparación es limpia.

### Lo que arregló y lo que rompió

Ocho casos pasaron de divergir a pasar:

```
FcntlSignalTest.SignalFD, SignalFDSetSigAfterASYNC     ← signalfd4
MMapFileTest.Map{First,Last,SecondToLast}NegativePage,
MMapFileTest.MapLastPositivePage                        ← EOVERFLOW
MMapTest.ProtNoneDeath, NoProtExecDeath                 ← PROT_NONE sin frames
```

Y unos doce pasaron de pasar a divergir, todos básicos de `mmap`:

```
MMapTest.MapAnything, MapFixed, MapFixed64, MapLocked, MapStack,
HintAddress, NonFixedAlignment, SmallMap, ProtectProtWrite,
MMapNoFixtureTest.Map32Bit
```

### El dato que descarta lo obvio

`MapFixed`, `SmallMap` y `MapAnything` **pasan en aislamiento** — 3/3 en una
sonda angosta. No los rompe el cambio en sí: fallan por **estado acumulado
dentro de la corrida**.

Candidato razonable —y no verificado— es la tabla de reservas
(`LUCAS_MAX_RESV_REGIONS` = 16): con `PROT_NONE` frame-less para *todo* tamaño,
muchas más reservas se registran y la tabla podría llenarse, tras lo cual
`mmap` devuelve ENOMEM. No lo afirmo porque **no pude mirarlo**: `$SLOG` es una
ruta fija y mi propia sonda angosta pisó el serial de fr37 antes de que fuera a
buscarlo.

### Lo que arreglé de eso

El gate ahora **preserva el serial de cada corrida** con marca de tiempo. Es un
hueco de herramienta que ya costó un diagnóstico, y cuesta una línea.

### Lo que queda

Una regresión neta de 4 casos, sin explicar. La siguiente corrida completa
tendrá su serial guardado y un `grep "resv table full"` la confirma o la
descarta en segundos. No revierto nada por ahora: los diez que fallan pasan en
aislamiento, así que revertir el cambio de `PROT_NONE` sería adivinar — y esta
sesión tiene un registro largo de lo que pasa cuando adivino.

## fr40 · 499 · la regresión cerrada y el saldo real

| run | comparable | coinciden | divergen |
|---|---|---|---|
| fr35 | 625 | 493 | 122 |
| fr37/38 | 625 | 489 | 126 |
| fr39 | 625 | 494 | 121 |
| **fr40** | 625 | **499** | **116** |

Imagen regenerada en todas. El diff contra fr35:

| | |
|---|---|
| **arreglados (8)** | `SignalFD`, `SignalFDSetSigAfterASYNC`, los cuatro `Map*Page` de `EOVERFLOW`, `NoExceedLimitAS`, `ProtNoneDeath` |
| **rotos (2)** | `ExceedLimitAS`, `HugeLength` |

### Los dos pasos que hicieron falta, y lo que enseñan

La regresión de fr37 (−4) tenía **dos** causas, no una, y las dos las dio el
serial preservado:

1. **`munmap` nunca soltaba reservas.** No existía el camino. Hasta que
   `PROT_NONE` frame-less se aplicó a todo tamaño no se notaba: solo los
   mapeos grandes registraban.
2. **La tabla de 16 era chica para el conjunto de trabajo real.** Aun
   liberando, los tests que hacen `Map(..., PROT_NONE, ...)` y no desmapean la
   llenan. 16 → 256 (~6 KB por sotBox).

Lo que enseña el par: **mi reproductor angosto era ciego a esto por
construcción.** Los doce tests rotos pasaban en aislamiento — hace falta llenar
la tabla primero. Una herramienta que aísla no puede ver un bug de
agotamiento, y eso me costó dos diagnósticos fallidos antes de preservar el
serial.

### `HugeLength` · el chequeo que se perdió al mover de camino

`Map(0, (uint64_t)(-4096+1), PROT_NONE, ...)` esperaba `ENOMEM` y tenía éxito:
el camino sin frames no miraba el tamaño. El eager sí lo hacía (tope del
arena), así que el chequeo **se perdió al mover `PROT_NONE` a frame-less**.

Arreglado con la cota que corresponde: una reserva no consume frames pero sí
espacio de direcciones, y un pedido que no entra en el rango de usuario (2⁴⁷)
es `ENOMEM`.

### `ExceedLimitAS` · pasaba por accidente

Es el único que queda del par roto, y conviene decir por qué: **sotOs no
implementa `RLIMIT_AS`**. En fr35 el test pasaba porque el camino eager fallaba
por el tope del arena — el resultado correcto por la razón equivocada. Al
volverse la reserva frame-less, la razón equivocada dejó de aplicar y el hueco
quedó a la vista.

Es un caso donde la suite midió mejor que antes aunque el número baje: antes
ocultaba una carencia, ahora la nombra.

## fr41 · la aplicación de `RLIMIT_AS` costó 84 casos, y era mía

```
INFO · 541 comparable · 456 BOTH PASS · 75 diverge · 84 never reported
```

Contra los 625/499/0 de fr40. La corrida se cortó, y el serial preservado dio
la causa en un grep:

```
[mmap] pid=1 RLIMIT_AS 26214400 · en uso 577003520 + 4096 · -ENOMEM
```

**577 MB "en uso"** cuando el proceso tenía unas pocas páginas. `vma_table_total`
sobrecuenta: la tabla acumula rangos que `munmap` solo limpia con coincidencia
**exacta**, y encima registra la región gigante que copia el `fork`. Con eso
todo `mmap` posterior fallaba y la corrida entera se fue detrás.

### La decisión

Desactivé la **aplicación**, no el almacenamiento. El límite se sigue guardando
y `getrlimit` reporta lo que el proceso pidió; lo que no hace es rechazar
`mmap` con un número que no es el espacio de direcciones real.

Aplicar un límite con una contabilidad que no se sostiene es peor que no
aplicarlo: convierte un hueco **conocido y acotado** —`ExceedLimitAS` diverge—
en fallas arbitrarias río abajo, que es exactamente lo que pasó.

### Lo que falta para que vuelva

- `munmap` recorta rangos parciales (`vma_table_clear` ya lo hace), pero los
  caminos que **no** pasan por `munmap` —`fork`, `execve`, teardown— no limpian
  la tabla.
- La región que el `fork` copia no es espacio nuevo del hijo y no debe contarse
  dos veces.

Las dos son concretas y verificables con el test de host que la tabla ya tiene.

### Lo que esto dice del método

Es la segunda vez en la sesión que **agrego una estructura correcta y después la
uso para algo para lo que todavía no sirve**. La tabla de VMAs está bien —ocho
grupos de test, verificados con filo— pero "suma de rangos registrados" no es
"espacio de direcciones en uso", y yo traté una cosa como la otra sin medirlo
antes de conectarlo.

El costo fue una corrida de 50 minutos y 84 casos. El que lo detectó fue el
serial preservado, que existe porque una corrida anterior me obligó a agregarlo.

## fr42 · 500 · el estado medido del árbol

```
INFO · 625 comparable · 500 BOTH PASS · 115 diverge · 10 both fail
       · 8 skipped in sotOs · 0 never reported by sotOs
```

Cero `resv table full` y cero `RLIMIT_AS · ENOMEM`: las dos regresiones que
metí están cerradas y verificadas, no supuestas.

### Saldo contra fr35

| | |
|---|---|
| **arreglados (8)** | `SignalFD`, `SignalFDSetSigAfterASYNC`, los cuatro `Map*Page` de `EOVERFLOW`, `NoExceedLimitAS`, `ProtNoneDeath` |
| **roto (1)** | `ExceedLimitAS` |
| **neto** | **+7** |

El único roto es el que **pasaba por accidente** y hoy nombra una carencia real
(`RLIMIT_AS` sin aplicar). Prefiero eso a un verde que dependía de que el
arena se quedara sin cslots.

### La progresión completa de la sesión

| run | comparable | coinciden | divergen | sin ejecutar |
|---|---|---|---|---|
| inicio | ~240 | 99 | 141 | 390 |
| fr23 | 445 | 410 | 35 | 180 |
| fr30 | 531 | 446 | 75 | 94 |
| fr35 | 625 | 493 | 122 | **0** |
| **fr42** | 625 | **500** | 115 | **0** |

De 99 coincidencias a 500, y de 390 casos que nunca se ejecutaban a ninguno.

### Las dos regresiones que metí, y qué las encontró

| | causa | lo encontró |
|---|---|---|
| fr37 (−4) | `munmap` nunca soltaba reservas + tabla de 16 chica | el serial preservado |
| fr41 (−43, 84 sin ejecutar) | `vma_table_total` no es el espacio de direcciones en uso | el serial preservado |

Las dos las detectó la misma herramienta, que existe porque una corrida
anterior me dejó sin poder diagnosticar. Y las dos comparten la forma: **usé
una estructura correcta para responder una pregunta que no contesta.**

## `RLIMIT_AS` · dos intentos, dos veces 84 casos, y lo que queda medido

| run | qué tenía | resultado |
|---|---|---|
| fr41 | aplicación con contabilidad propia | 541 / 456 / **84 sin ejecutar** |
| fr43 | aplicación + `VmSize` unificado | 541 / 456 / **84 sin ejecutar** |
| **fr44** | sin aplicación, `VmSize` unificado | **625 / 500 / 0** |

### Lo que la sonda angosta no ve y la suite sí

```
aislado       [mmap] RLIMIT_AS 26214400 · en uso 184320      → 4/4 pasan
suite entera  [mmap] RLIMIT_AS 26214400 · en uso 577003520
```

**577 MB acumulados contra 180 KB.** Ese factor de tres mil es el defecto, y no
lo entiendo todavía. Además el límite sigue activo después del test que lo puso,
así que todo `mmap` posterior falla y se lleva la corrida.

### Lo que sí quedó

`VmSize` reportaba `2 MiB + heap + (mmap_high_water − 0x40000000)` — un **span**
con los huecos adentro, que solo crece. En Linux `VmSize` es la **suma** de los
tamaños de las VMAs. Ahora lo es acá también.

Eso es una corrección real e independiente de `RLIMIT_AS`: un prober que lee
`/proc/self/status` recibía un número inventado y ahora recibe el de verdad.

### Lo que hay que medir antes de un tercer intento

1. **De dónde salen los 577 MB.** Imprimir las *entradas* de la tabla al llegar
   a `ExceedLimitAS`, no el total. El total ya sé que está mal; lo que falta es
   cuál rango lo infla.
2. **Si el restore del límite llega.** El test usa `Cleanup` y debería volver a
   `RLIM_INFINITY`; no hay línea `[rlimit]` que lo confirme.

Las dos son de una corrida y ninguna requiere tocar código de producción.

### Por qué paro acá este frente

Dos intentos, 84 casos cada uno. Aplicar un límite con una contabilidad que se
comporta distinto en aislamiento que en la suite es exactamente el error que ya
cometí; repetirlo una tercera vez sin entender **por qué** difiere sería peor
que dejar el hueco nombrado.

`ExceedLimitAS` diverge y dice la verdad: sotOs no aplica `RLIMIT_AS`. Eso es
mejor que un verde accidental y mucho mejor que 84 casos sin medir.

---

## `FcntlLockTest` · de 26 fallos a 0 · los locks de registro dejan de mentir

La familia entera de locks de `fcntl` coincide con el host: **34 comparables,
34 de acuerdo, 0 divergencias**. Eran 26 fallos en el guest. No fue un arreglo
sino cinco, y cuatro de los cinco son el mismo defecto de siempre con otra
ropa: *un hecho de un nivel guardado en el campo de otro*.

### 1 · `F_SETLK` concedía lo que no puede conceder

El stub devolvía 0 para todo fd que no fuera de VFS, y nunca miraba si el modo
de apertura permite el tipo de lock pedido. Linux contesta **EBADF** antes de
mirar el lock:

| test | regla |
|---|---|
| `SetLockBadOpenFlagsRead`  | `F_RDLCK` sobre un fd `O_WRONLY` → EBADF |
| `SetLockBadOpenFlagsWrite` | `F_WRLCK` sobre un fd `O_RDONLY` → EBADF |
| `SetLockWithOpath`         | cualquiera sobre `O_PATH` → EBADF |
| `SetLockPipe`              | `F_WRLCK` en el extremo de LECTURA → EBADF |

El cuarto es el interesante. Mi primer intento rechazó **todo pipe** con EBADF
y el test siguió fallando, ahora del otro lado: `SetLockPipe` exige que
`F_RDLCK` sobre el extremo de lectura **se conceda**. El pipe no es un caso
especial; la regla es una sola, la dirección del descriptor. Y la dirección de
un pipe no está en `flags` — ahí vive lo que se le pasó a `pipe2()` — sino en
`kind`. Leer `flags & 3` para un pipe da 0 (`O_RDONLY`) por casualidad o EBADF
por `O_NONBLOCK`, según el día.

De ahí `fd_dir_readable()` / `fd_dir_writable()` en `handlers_fs.c`: resuelven
la dirección **donde cada clase de fd la guarda**.

### 2 · `execve("/proc/self/exe")` → ENOENT · nueve casos que morían antes de empezar

Media docena de casos arrancan un ayudante re-ejecutándose a sí mismos con
otras banderas. `resolve_path` busca por *basename*, y el basename de
`/proc/self/exe` es `exe`: ni entrada del binstore ni applet → ENOENT, y el
caso moría sin tocar un lock.

El enlace ya se sabía resolver para `readlink` (`backends_proc.c`). Lo que
faltaba era usar **la misma verdad** al ejecutarlo: `lucas_sys_execve` ahora
reescribe `/proc/self/exe` (y `/proc/<mi-pid>/exe`) con `truth_proc_exe(st)`.

Y para que esa verdad no fuera otra mentira, el oráculo se lanza con
`argv[0] = "/bin/gvisor-syscalls.bin"`. `lucas_stack_setup` solo adopta como
`exe_path` un `argv[0]` absoluto; sin eso, `/proc/self/exe` contestaba
`/bin/busybox` — la identidad de engaño del shell del atacante, que para el
binario del oráculo es simplemente falsa.

### 3 · `wait4` sobre un hijo ya cosechado se dormía para siempre

`SetReadLockMultiProc` cosecha al hijo con `waitpid()` y después el destructor
de `SubprocessLock` vuelve a esperarlo. El primer `wait4` devolvía el pid; el
segundo **colgaba la corrida entera** y se llevaba 22 casos por delante.

La guarda que existía era `sotbox_has_children(slot)`, que contesta *"¿hay
alguien más en el sistema?"* — no *"¿tengo ese hijo?"*. Con el suite corriendo
en el mismo árbol que el shell siempre hay otro slot ocupado, así que la
respuesta era siempre sí.

Nadie va a emitir jamás la salida de un proceso que ya no existe: ese parking
es un cuelgue garantizado, y la respuesta de Linux es ECHILD.
`sotbox_pid_exists()` lo cierra.

### 4 · La tabla de locks no guardaba ni el tipo ni el rango

Guardaba inodo, dueño y pid a mostrar. Con eso contestaba dos preguntas que no
puede contestar:

- **¿choca?** — respondía *"choca con cualquier otro dueño"*. Dos locks de
  **lectura** son compatibles: para eso existen (`SetReadLockMultiProc`).
- **¿qué hay puesto?** — `F_GETLK` contestaba **siempre** `F_WRLCK` ante
  cualquier dueño ajeno, fuera cual fuera el tipo real. Un programa que
  pregunta antes de bloquear recibía una respuesta inventada.

Y el rango: `[0,4096)` y `[4096,∞)` no se tocan (`SetLockIsRegional`).
Ignorarlo convierte todo lock parcial en un lock de archivo entero.

La tabla nueva vive aparte y en tipos planos — `include/lucas/reclock_table.h`,
`src/lucas/reclock_table.c` — porque es lógica de rangos con partición y
solape, exactamente lo que un test de host prueba en un segundo y una corrida
del oráculo tarda cincuenta minutos en insinuar. `just test-reclock-unit`, 9
grupos. **Con filo:** si la lectura no convive con la lectura fallan 6 grupos;
si se ignora el rango, 4.

### 5 · `getppid()` era una tercera versión del mismo hecho

`GetWriteLockOnReadLock` y sus dos hermanos comparan `fl.l_pid` contra
`getppid()`. El padre se llamaba *P* (`display_pid`), la tabla de locks
reportaba *P*, y el hijo preguntaba quién es su padre y le contestaban
**"init"**: un `fork` directo se anuncia a procd con `ppid=0` y `getppid`
caía al fallback `return 1`.

El árbol de sotboxes sí lo sabe — `parent_slot` — y lo que hay que devolver es
el `display_pid` de ese slot, que es el mismo número que el padre obtiene de
`getpid()`. Esto no es un arreglo de test: `getppid()` le mentía a **todo**
hijo forkeado.

### Locks OFD · el dueño no siempre es el proceso

Los ocho `TestOFD*` necesitan una identidad de **descripción de archivo
abierta**: dos `open()` del mismo archivo son dos dueños distintos, un `dup()`
comparte dueño, y el lock muere con el último fd de esa descripción, no con el
primero (`TestOFDNoUnlockOnClose` vs `TestOFDUnlocksOnLastClose` son dos tests
que solo se distinguen en esto).

La maquinaria de descripciones ya existía con refcount (`ofd1` / `ofd_refs`,
puesta para que un `dup` comparta el **offset**). Le faltaba una identidad
global: el índice de `ofd_cursor[]` solo distingue descripciones *dentro* de un
proceso. `ofd_id[]` + `lucas_ofd_next_id()` la agregan, y un `fork` la copia
junto con el resto del estado — que es exactamente lo que Linux hace: padre e
hijo siguen mirando la misma descripción.

Los locks POSIX y los OFD comparten tabla porque compiten por los mismos bytes
(`TestOFDLocksHoldAfterExec`: un lock OFD tiene que frenar el `F_SETLK` POSIX
de otro proceso). Lo que no pueden compartir es la identidad del dueño. Van
separados por signo: **pid positivo, descripción negativa**. Nunca colisionan,
y el signo es lo que `F_GETLK` necesita para contestar `l_pid = -1` ante un
dueño OFD (`TestOFDGetLkReturnsNegPID`).

---

## fr45 → fr48 · de 500 a 552 coincidencias

| corrida | comparables | coinciden | divergen | sin reportar |
|---|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 | 0 |
| fr45 | 527 | 463 | 64 | **98** |
| fr46 | 625 | 516 | 109 | 0 |
| fr47 | 624 | 542 | 82 | 0 |
| **fr48** | **624** | **552** | **72** | **0** |

`capinv`: **cero violaciones** en los 717 casos de fr48 — el criterio ejecutable
del Objetivo 4, sobre una corrida completa.

### El techo que se comía 98 casos

fr45 no midió menos porque el código empeorara: **abortó** en el caso 619.
`MMapTest.ProtNoneDeath` pidió un pipe, no encontró dos huecos en la tabla de
fds y recibió EMFILE.

El suite pierde 30 descriptores **a propósito**: el fixture de `FcntlSignalTest`
no tiene `TearDown` y deja 2 por caso, más 2 de `MMapTest.MapPipe`. Linux los
absorbe contra su límite de 1024; la mesa de sotOs tenía 64.

Aislado, `ProtNoneDeath` encuentra la mesa vacía y pasa. Solo aparece con la
historia de 618 casos encima — la clase exacta de falla para la que un
reproductor angosto es estructuralmente ciego.

Queda nombrado un hueco vecino: `getrlimit(RLIMIT_NOFILE)` contesta **524288**
mientras la mesa tiene 128. Son dos números para un hecho y el que manda es el
segundo; un programa que confía en el primero se estrella en el fd 129.

### La referencia también se puede envenenar

Diez `FcntlLockTest` aparecían en fr46 como `host=FAILED sotOs=OK`.
`UnlinkTest.ChdirProcSelfFdParentDeleted` hace `rmdir` de dos directorios y
después `chdir` a `/proc/self/fd/N/..` — deja el cwd del **proceso** dentro de un
directorio borrado y no lo restaura. Desde ahí, en el host, todo hijo que el
suite arranca con fork+exec muere apenas arranca:

```
[ FATAL ] Condition !original_working_dir_.IsEmpty() failed.
          Failed to get the current working directory.
```

Medido: **15 casos posteriores del host** caen por eso. En sotOs no pasa —
`getcwd` sigue contestando aunque el directorio ya no esté — así que el efecto
es asimétrico. Saltear uno para recuperar quince medibles es la cuenta correcta,
y el SKIP se aplica a las dos patas.

De paso queda anotado que **sotOs no invalida el cwd cuando el directorio se
borra**: eso sí es una diferencia de semántica y merece su propia medición.

### `execve` reemplaza la imagen; los permisos viejos no sobrevivían

El síntoma llegó por dos caminos distintos y era el mismo:

```
FAULT VMFault addr=0xa47da8 fsr=0x7    (present + write + user)
```

78 veces en el mismo lugar. `0xa47da8` cae en `.data.rel.ro`, dentro del
`GNU_RELRO` del binario, y `strace` en el host confirma que el programa pide
exactamente `mprotect(0xa1b000, 184320, PROT_READ)`: sotOs leía los argumentos
bien.

El reinicio en el mismo vspace (la optimización "in-place restart") recargaba
los **bytes** del segmento y heredaba los **derechos de página** de la imagen
anterior. Con el RELRO de la imagen vieja todavía puesto, el arranque de musl de
la imagen nueva moría escribiendo `__environ`.

Se llevaba por delante los 10 casos de `FcntlLockTest` que arrancan un ayudante
vía `/proc/self/exe`, y bajó el smoke de 41/12 a 28/25.

### Lo que la familia mmap escondía

- **`/dev/zero`** (7) · es memoria anónima con otro nombre. Iba al camino de
  archivo, que pide un fd de VFS, y contestaba ENOSYS.
- **`MAP_FIXED_NOREPLACE`** (5) · estaba implementado en el camino *eager*, y
  los cinco tests piden `PROT_NONE`, que va por el camino **sin frames**. Dos
  caminos para un mapeo y la regla escrita en uno solo.
- **El orden de los rechazos es parte de la ABI** (10) · `MapPipe` mapea los dos
  extremos del mismo pipe y espera **dos errores distintos**: ENODEV por el de
  lectura, EACCES por el de escritura. sotOs contestaba ENOSYS para todo — un
  errno que Linux no usa ahí.
- **`mprotect` redondea el largo, no lo rechaza** · estaba al revés y a
  propósito ("el contrato U5 es más estricto"). Más estricto que el kernel no es
  más seguro, es otra ABI.
- **`munmap` recortaba la contabilidad junto con el reciclaje** · el clamp a
  `[0x40000000, SHM_POOL)` protege el reciclado de frames; se aplicaba también a
  `vma_table_clear`, así que un `munmap` de `[0x30000000,0x30001000)` se volvía
  un rango **vacío** y el mapeo quedaba registrado para siempre. Esto además
  inflaba `VmSize`.
- **`fork` aplicaba una protección por región a páginas que la tienen por
  página** · `copy_region` reserva con los derechos de la **primera** página. Una
  página de solo lectura en el medio llegaba al hijo **escribible**: forkear y
  escribir donde el padre no puede es una fuga de contención.

### La cola larga · diez casos

`epoll_create` (existía solo `epoll_create1`); dos reglas de `O_PATH` (no pide
permiso sobre el objeto, e ignora el modo de acceso); `STATX_MNT_ID`;
`RLIMIT_FSIZE` en `write`/`truncate`/`ftruncate`; y `rt_sigtimedwait`, que
estaba solo como número de syscall — un programa que bloquea `SIGXFSZ`, provoca
la condición y después pregunta si llegó recibía ENOSYS **con la señal realmente
encolada**.

Dos que valen más que su cuenta:

**Los nanosegundos estaban ahí y se tiraban.** `lucas_now_realtime()` devuelve
segundos *y* nanosegundos; `sotfs_now_sec()` hacía `(void)n`. Con resolución de
un segundo, dos operaciones dentro del mismo segundo dejan la misma marca y
cualquiera que compare "¿esto es más nuevo?" —make, rsync, un build— se equivoca
en silencio. Y ningún sistema de archivos de Linux tiene resolución de un
segundo desde hace veinte años: es una huella.

**`O_TRUNC` modifica el archivo aunque el modo de apertura sea de lectura.** El
chequeo DAC miraba solo `O_ACCMODE`, así que `open(O_RDONLY|O_TRUNC)` sobre un
archivo sin permiso de escritura lo vaciaba. No es un errno equivocado: es una
escritura concedida.

### Herramienta

`scripts/smoke-l1-l8.sh` borraba su serial **siempre** al salir y solo mostraba
50 líneas. `SOTOS_SMOKE_KEEP=1` lo conserva. Diagnosticar no debería costar otra
corrida de diez minutos.

---

## El muro del arranque · el root task se queda sin heap cargando orch

El SIGBUS más allá del fin del archivo (≈11 casos) está escrito y **no se
puede medir todavía**: agregarlo rompe el arranque, y no por lo que hace sino
por lo que **pesa**.

`sel4utils_configure_process_custom` registra un nodo de contabilidad por cada
objeto que asigna al cargar un ELF — uno por página. La imagen de orch son
~52 MB (text 1,4 + data 4,9 + bss 45,7), o sea ~12 700 páginas, y el heap de
malloc del root task son **1 MiB**. Estaba a 2 KB del techo:

```
sel4utils_allocated_object@process.c:37 VSPACE RECURSION ON MALLOC, YOU ARE DEAD
seL4 root server abort()ed
```

Lo medido, y por qué no es un simple problema de tamaño:

| árbol | `morecore` | resultado |
|---|---|---|
| commit `2cc8818` | 1 MiB | **arranca** |
| `2cc8818` + SIGBUS (+2 KB de text) | 1 MiB | root server abort |
| `2cc8818` + SIGBUS | 2 MiB | arranca pero **nunca llega al shell** |
| `2cc8818` + SIGBUS | 8 MiB | arranca pero nunca llega al shell |
| `2cc8818` (sin SIGBUS) | 2 MiB | **root server abort** |

La última fila es la que importa: **un heap más grande hace fallar un árbol que
con el heap chico arranca**. Eso descarta "falta memoria" como explicación
completa. `morecore_area` es un arreglo estático alineado a página en el BSS,
así que subirlo engorda el root task **y** orch (los dos enlazan
`sel4muslcsys`), y mueve el final de las imágenes. La disposición de
direcciones del root está afinada a mano — el comentario de
`src/root/procd_shm_map.c` habla de ventanas elegidas "far above every ELF
image, muslc morecore, orch's client-vspace bump range" y dice que la
contabilidad del root es *leaky* y puede faultear al rootserver.

O sea: hay un acantilado de recursos en el arranque, sensible al **layout** y
no solo al tamaño, y toquetear constantes a ciegas produce cuatro fallas
distintas sin explicar ninguna.

### La primera medición, hecha · y refuta la hipótesis principal

**Antes de cargar orch el heap del root task tiene ~960 KiB libres de 1 MiB.**
No está al 99 %: está casi vacío. La hipótesis de "se llena cargando orch y
faltan dos kilobytes" queda descartada.

Cómo se midió, y por qué el primer intento mintió. Leer la dirección que
devuelve `malloc` no sirve: muslc sirve los bloques chicos desde el brk (hacia
arriba) y los grandes desde `morecore_top` (hacia abajo), así que un puntero
cerca del final no dice cuánto se usó — el primer sondeo reportó "99 %" y era
un artefacto de eso. Lo que sí dice la verdad es **pedir hasta que falle**:
bloques de 4 KiB contando éxitos. Salieron 240.

Y el sondeo destapó el mecanismo de al lado, que es el que importa:

```c
long sys_munmap(va_list ap)
{
    ZF_LOGE("%s is unsupported. This may have been called due to a "
            "large malloc'd region being free'd.", __func__);
    return 0;
}
```

**`free()` de un bloque grande no devuelve nada.** El heap del root task es
*solo-asignar*: nunca se encoge. Por eso el propio sondeo —que reserva 240
bloques y los libera— rompió la carga de orch que venía después: los 960 KiB
quedaron consumidos para siempre.

Eso reencuadra el arreglo. El problema no es "falta heap" sino **cuánto espacio
irrecuperable necesita la carga**, y por eso subir `morecore_area` empeora las
cosas: es un arreglo estático en el BSS de *todos* los binarios que enlazan
`sel4muslcsys`, así que engorda orch, agrega páginas, agrega nodos — y los
nodos no se devuelven nunca.

### Lo que queda por medir

1. ~~Cuántos nodos pide la carga de orch~~ · medido: el margen es de ~960 KiB
   y el heap no se recupera. Falta el desglose: cuántos de esos bytes son
   nodos de `sel4utils_allocated_object` y cuántos son bookkeeping del vspace.
2. **Por qué un heap mayor empeora.** Imprimir el rango de cada imagen y el
   final del BSS del root con cada tamaño, y compararlo contra las ventanas
   fijas. Si hay colisión, aparece ahí.
3. **El camino sin techo, ahora con una razón medida para preferirlo:**
   con `CONFIG_LIB_SEL4_MUSLC_SYS_MORECORE_BYTES = 0` la biblioteca declara
   `char *morecore_area = NULL; size_t morecore_size = 0;` como **globales que
   la aplicación fija**. Eso permite darle al root task un heap grande **sin
   tocar el BSS de orch ni de ningún otro binario** — exactamente lo que el
   bump uniforme no podía hacer. El costo: cada binario que enlaza
   `sel4muslcsys` (procd, wal, sotnano, sotinit, sotcron, wayland, shadow,
   sotshell, …) tiene que aportar la definición, así que va en un archivo
   compartido enlazado a todos, no en uno.

   Y orch nunca se destruye, así que registrar sus objetos es costo puro: la
   otra mitad del arreglo es no registrarlos.

El parche del SIGBUS queda guardado aparte. No entra al árbol hasta que el
arranque deje de depender de dos kilobytes de código.

### El experimento controlado · no es tamaño, es el segmento de TEXTO

Dos padding muertos en `src/orch/bootstrap.c`, cada uno medido dos veces:

| padding en orch | text | bss | arranque |
|---|---|---|---|
| ninguno | 1 385 792 | 45 717 960 | **arranca** (3/3) |
| `volatile char pad[8192]` (BSS) | 1 385 792 | 45 726 152 | **arranca** (2/2) |
| `.space 4096` (TEXTO) | 1 389 888 | 45 717 960 | **muere** (2/2) |
| el parche del SIGBUS (+2016 B de text) | 1 387 808 | 45 717 960 | **muere** (3/3) |

**Ocho kilobytes de BSS muerto no rompen nada. Cuatro de texto muerto sí.** Y
los 8 KiB de BSS agregan **dos** páginas al segmento RW, mientras los 4 KiB de
texto agregan **una** al de texto. O sea que no es el número de páginas ni el
tamaño total de la imagen: es **qué segmento crece**.

Lo que se mueve al crecer el texto:

```
arranca:  R E 0x401000 sz 0x101b44 · R 0x503000 · RW 0x554fd8
muere:    R E 0x401000 sz 0x102b44 · R 0x504000 · RW 0x555fd8
```

El segmento de texto pasa de 258 a 259 páginas y arrastra a los otros dos una
página hacia arriba. Ninguno se solapa ni en un caso ni en el otro, y el final
del RW (≈0x35A0000) queda lejísimos de las ventanas fijas de
`procd_shm_map.c` (0x800000000). Así que la colisión, si la hay, no es con
esas.

Esto cambia el diagnóstico por completo: **el parche del SIGBUS es inocente en
su especie.** No rompe el arranque por lo que hace ni por lo que pesa en datos
— rompe porque sus dos kilobytes de código cruzan un acantilado que ya estaba
ahí, a 1 386 KiB de texto de orch, y que cualquier cambio de código va a
cruzar tarde o temprano.

### Lo que hay que medir ahora

1. **Por qué una página más de texto mata a `sel4utils_allocated_object`.** El
   sondeo dice que hay ~960 KiB de heap libres antes del spawn, así que no es
   presupuesto. Imprimir, dentro del bucle de carga, el vaddr y el tipo de cada
   objeto asignado en las dos configuraciones y comparar dónde divergen.
2. ~~Si el acantilado se mueve con el layout~~ · **medido: el umbral es
   MONOTONO, no de alineación.** `+8 KiB` de texto muerto (dos páginas) muere
   igual que `+4 KiB` (una), 2/2 en cada caso. Una vez que el segmento R E de
   orch cruza `0x503000`, el arranque muere sin importar cuánto más crezca.

   | padding de texto | segmento R E | arranque |
   |---|---|---|
   | ninguno | `0x101b44` | arranca 3/3 |
   | +1000 B | `0x101f44` | arranca 2/2 |
   | +4096 B | `0x102b44` | muere 2/2 |
   | +8192 B | `0x103f44` | muere 2/2 |

   Eso descarta la hipótesis de alineación y deja una sola forma posible: hay
   un techo duro en el texto de orch, en `0x102000` del segmento.

   La pista que queda sin seguir: el fallo es `VSPACE RECURSION ON MALLOC`, o
   sea que `sel4utils_allocated_object` se reentró. Con un morecore estático
   `malloc` no puede asignar objetos, así que la reentrada tiene que venir de
   `vspace_new_pages_at_vaddr` pidiendo una **tabla de páginas** anidada dentro
   de la asignación de un marco. Correr el texto mueve dónde caen esos bordes.
   Comprobarlo exige instrumentar el bucle de carga de la biblioteca.

### Por qué esto se detiene acá y no se fuerza

Cuatro modos de falla distintos y ninguna explicación medida es exactamente la
situación donde seguir cambiando constantes convierte un muro en superstición.
Es el mismo criterio que cerró el frente de `RLIMIT_AS`: el hueco nombrado vale
más que el verde accidental.


---

## fr50 → fr51 · el SIGBUS entra, y el muro se cruza fusionando

| corrida | comparables | coinciden | divergen | sin reportar |
|---|---|---|---|---|
| fr49 | 624 | 562 | 62 | 0 |
| fr50 | 571 | 531 | 40 | **53** |
| **fr51** | **624** | **578** | **46** | **0** |

fr50 bajó las divergencias pero con 53 casos sin medir: la corrida se cortó en
el caso 663. fr51 es la misma medición sin el corte.

### Cómo se cruzó el muro del texto

El acantilado está medido y sigue ahí: el segmento **R E** de orch termina en
`0x502B44`, la próxima frontera de página está en `0x503000`, quedan **1212
bytes**, y cruzarla mata al root server de forma reproducible.

El parche del SIGBUS pesaba +2016 B y no entraba. **La salida no fue recortar
diagnósticos hasta que cupiera.** Al mirar por qué pesaba tanto apareció que
había escrito **dos tablas** —una para la vuelta a disco del `MAP_SHARED`
escribible, otra para el fin del archivo— y son la misma tabla. Es exactamente
el defecto que esta sesión viene corrigiendo en todos lados: *un hecho con dos
registros que se pueden desincronizar*.

Fusionarlas ahorró ~1200 bytes de texto y dejó el segmento en `0x101d44`,
debajo del acantilado. **No lo arreglé; le hice lugar** — y el acantilado
queda documentado para el próximo que lo cruce.

### Los dos defectos que el SIGBUS destapó

**Un `MAP_SHARED` escribible no puede ir por el camino perezoso.** La vuelta a
disco tiene que poder *leer* las páginas, y el camino perezoso las deja sin
respaldar hasta que alguien las toca. `MMapFileTest.Bug38498194` mapea 4 MiB y
escribe: 64 faults idénticos en `0x9ef04000` y el proceso muerto reintentando.
Un mapeo registrado para write-back va eager por definición, y por encima de
8 MiB se contesta `-ENOSYS` en vez de morir a mitad de camino.

**El hijo de un fork no heredaba el registro.** Indexado por pid, el hijo no
aparecía en ninguna entrada: sus faults detrás del fin salían por el camino de
siempre y moría con SIGSEGV en vez de SIGBUS — *"died but not with expected
exit code"*. Los seis `SigBusDeath` escriben desde un hijo y comparan la señal
exacta. En Linux el hijo hereda el mapeo entero; acá alcanza con el registro,
porque las páginas ya se las copió `fork`.

### Lo que queda, con nombre

De las 40 divergencias posteriores, **~17 son una sola cosa**: la coherencia de
**lectura** de un `MAP_SHARED` — el mapeo tiene que ver lo que `write()` y
`ftruncate()` le hacen al archivo. Eso es el **caché de páginas por inodo**, y
es también lo que convertiría el `-ENOSYS` del segundo proceso (hoy la
respuesta honesta cuando otro ya tiene el inodo mapeado) en una consulta al
caché.


---

## fr52 → fr53 · 590 de 624, y el presupuesto de texto pasa a mandar

| corrida | comparables | coinciden | divergen | sin reportar |
|---|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 | 0 |
| fr52 | 624 | 585 | 39 | 0 |
| **fr53** | **624** | **590** | **34** | **0** |

`capinv`: cero violaciones. Smoke 41/12, diff vacío contra la línea base.

### El orden de los errores es parte de la ABI · dos veces la misma lección

`rename` y `symlinkat` tenían el mismo defecto y ninguno de los dos lo parecía:

- `rename` hacia `stat` del destino **antes** de mirar el permiso del padre. Un
  padre sin permiso de búsqueda hace fallar el `stat`, y el error salía como
  **ENOENT** — o sea que el errno le contaba al llamador si el archivo está
  ahí, que es justo lo que el modo del directorio le niega.
- `symlinkat` contestaba **EEXIST** sobre un directorio en modo 0, diciéndole
  al llamador que el nombre está ocupado por la misma razón.

En los dos casos el arreglo es mover el chequeo de permisos **antes** de la
pregunta por la existencia. No es un errno equivocado: es una fuga de
información, y cae del lado del objetivo 3, no del 1.

### `rename` de directorio sobre directorio vacío

`rename(2)` dice: *"si newpath es un directorio vacío se elimina"*. El clobber
usaba `sotfs_rewrite_unlink`, que se niega ante un directorio, así que el caso
legítimo salía como EISDIR. La regla tiene dos mitades: un **archivo** sobre un
directorio sigue siendo EISDIR, así que el `rmdir` solo se intenta cuando el
origen también es directorio.

De paso quedó a la vista un defecto viejo de la familia que esta sesión
persigue: **`sotfs_find_edge` devuelve el id de la ARISTA, no el del inodo
hijo**, y el crédito de bytes del clobber lo usa para indexar `inodes[]` — dos
numeraciones en una variable. Anotado en el código; el camino nuevo resuelve el
inodo por su camino.

### El presupuesto de texto pasa a ser la restricción que manda

Después de este lote, el segmento **R E** de orch queda en `0x101f44` y el
acantilado está en `0x102000`: **188 bytes**.

Eso cambia qué corresponde hacer. Meter cada regla nueva en 188 bytes, o
borrar diagnósticos para hacerle lugar, es el treadmill — y convierte cada
arreglo futuro en una negociación con un umbral que nadie entiende. Lo que
sigue no es otra regla: es **por qué una página más de texto mata al root
server** teniendo ~960 KiB de heap libres.

### Lo que queda · 34 casos, tres grupos

- **~10 · el caché de páginas por inodo.** Toda la coherencia de *lectura* de
  un `MAP_SHARED` (`ReadSharedConsistent*`, `*Truncate*`) más el `-ENOSYS` que
  hoy recibe un segundo proceso. Un subsistema, no una regla.
- **~5 · señales sincrónicas a un manejador del guest.** `MprotectProtNone`
  quiere `SIGSEGV` con `si_code == SEGV_ACCERR` entregado a un handler y salir
  por `siglongjmp`; `WriteTest.PartialWrite*` quiere lo mismo desde `write`.
  `NoProtExecDeath` necesita NX por página, que seL4 en x86_64 no expone por
  `VMAttributes` — ése puede terminar siendo un límite del microkernel, y si lo
  es, hay que decirlo así.
- **~19 · cola larga**, cada uno con su regla propia (ELOOP en cadenas de
  symlinks, `PartialBuffer` de getdents, `RLIMIT_NOFILE` contra el techo real
  de la tabla de fds, `ftruncate` a 2^63-1, …).


---

## El muro del arranque · RESUELTO · era una guarda con una premisa vieja

El techo duro en el texto de orch no era un presupuesto ni una colisión de
direcciones. Era **una línea de `sel4utils`**:

```c
static bool recurse = false;
if (recurse) ZF_LOGF("VSPACE RECURSION ON MALLOC, YOU ARE DEAD");
```

Su premisa es que `sel4utils_allocated_object` solo puede reentrarse si
`malloc` pide más vspace — un bucle infinito, y entonces abortar es correcto.
**Con un morecore estático esa premisa no se cumple**:
`CONFIG_LIB_SEL4_MUSLC_SYS_MORECORE_BYTES > 0` hace que `malloc` sirva de un
arreglo en BSS y no asigne objetos nunca. La reentrada que realmente ocurre es
otra — una **tabla de páginas pedida adentro de la asignación de un marco** — y
es benigna.

Por eso el fallo dependía del *layout* y no del tamaño: correr el texto mueve
dónde caen los bordes de las tablas de páginas, y en cuanto uno cae adentro de
la asignación de un marco, el root server se mata solo.

### La medición completa

| padding de texto en orch | segmento R E | con la guarda | sin la guarda |
|---|---|---|---|
| ninguno | `0x101b44` | arranca 3/3 | arranca |
| +1000 B | `0x101f44` | arranca 2/2 | — |
| +4096 B | `0x102b44` | **muere 2/2** | **arranca 2/2** |
| +8192 B | `0x103f44` | **muere 2/2** | — |

Con la guarda desactivada: **una** reentrada por arranque, y el sistema arranca
normalmente. El parche está marcado en
`external/seL4_libs/libsel4utils/src/process.c` con un bloque
`PARCHE sotOs · NO BORRAR AL ACTUALIZAR seL4_libs`, para que un bump de la
dependencia no lo pierda en silencio.

### Lo que esto devuelve

El presupuesto de texto deja de mandar. Los 188 bytes que quedaban antes del
acantilado eran la restricción que decidía si una regla de compatibilidad
entraba o no; ahora no hay tal restricción, y el parche del SIGBUS —que tuve
que hacer entrar fusionando dos tablas— habría entrado igual sin apretar nada.

Vale decir cuál fue el error de método: **tres veces cambié constantes
(morecore 1→2→4→8 MiB) antes de leer la función que abortaba.** El número que
importaba no era el tamaño de nada; era el `if` de la primera línea.


---

## fr54 · 593 de 624 · con el muro levantado

| corrida | comparables | coinciden | divergen |
|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 |
| fr53 | 624 | 590 | 34 |
| **fr54** | **624** | **593** | **31** |

`capinv`: cero violaciones. Smoke 41/12, diff vacío.

### La cadena de `DupTest.Rlimit` · cada arreglo destapó el siguiente

Tres defectos encadenados, y ninguno era visible desde el anterior:

1. `dup3(fd, 101)` no fallaba con `RLIMIT_NOFILE=101` → **`dup2`/`dup3` no
   miraban el límite**, solo el techo de la tabla. Son el único camino que
   puede saltárselo, porque el número de fd se elige a mano.
2. Arreglado eso, seguía sin fallar → **`prlimit64` no aceptaba
   `RLIMIT_NOFILE`**, y musl implementa `setrlimit()` *sobre* `prlimit64`.
   Estaba cableado solo en `lucas_sys_setrlimit`: dos puertas a un solo hecho,
   una sin conectar.
3. Arreglado eso, el test avanzó hasta otra aserción → **`alloc_fd` devolvía
   descriptores al azar**.

### El descriptor libre más bajo · una decisión de diseño revertida

`alloc_fd` elegía un slot al azar con este argumento en el código:

> `OBSD- RANDOM-FD · Defeats emulator-fingerprinting via sequential fd pattern`

El argumento está dado vuelta, y de las dos maneras:

- Linux entrega **siempre el descriptor libre más bajo**, y eso no es un
  detalle de implementación sino una **garantía de `open(2)`** sobre la que hay
  software escrito. `close(0); open(...)` para poner un archivo en la entrada
  estándar es el idioma clásico; la redirección del shell es lo mismo. Con
  números al azar eso deja de funcionar **en silencio**.
- Y como huella es al revés de lo que dice el comentario: el sistema que
  devuelve descriptores salteados **es el raro**. Abrir dos archivos y comparar
  si los números son consecutivos es una línea de código.

Medido: con el azar, un `open` temprano se llevaba el 104 y el `dup` siguiente
contestaba 3. Smoke 41/12 con diff vacío después del cambio.

### `readv` valida el arreglo entero antes de mover un byte

Como `import_iovec`. Validar sobre la marcha no es lo mismo: `readv` sobre un
pipe **consume** los datos, y si el tercer iovec es inválido después de haber
leído dos, esos bytes ya no están en ningún lado. El test lo mide con un iovec
de largo **cero** y base `~0` — cero bytes que mover y aun así EFAULT, porque
lo que falla es el rango, no la copia.

### El gate ya no pide 4 GB fijos

Dos corridas completas murieron por **OOM del host** sin llegar al caso 25 (el
escritorio tenía ~2,5 GB tomados). Eso no es una medición, es la máquina.
`SOTOS_ORACLE_MEM` lo hace configurable, default 4096 sin cambios. Medido: con
2560 MiB el arranque no llega al shell interactivo; con 3072 sí.


---

## fr55 · 597 de 624 · 500 → 597 en la sesión

| corrida | comparables | coinciden | divergen |
|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 |
| fr54 | 624 | 593 | 31 |
| **fr55** | **624** | **597** | **27** |

`capinv`: cero violaciones. Smoke 41/12, diff vacío.

Desaparecieron de la lista, enteras: `RenameTest`, `Renameat2Test`,
`ReaddirTest`, `FstatfsTest`, `DupTest`, `ReadvTest`.

### El instrumento que tapaba lo que venía a avisar

El contador de kilometraje del gate existe porque `sotfs.img` es persistente y
"una medición sobre una imagen usada no mide el código, mide el código más la
historia de la imagen". Se guiaba por la **fecha** del archivo.

`just build-full` **reescribe** partes de `sotfs.img` (binstore, sysroot) sin
tocar la región del sistema de archivos. La mtime se actualiza en cada
compilación, el contador se reseteaba a cero, y el gate decía *"imagen recién
regenerada"* sobre una imagen con cientos de `gvisor_test_temp_*` encima. **El
aviso no se disparó nunca.**

Costo medido: seis compilaciones y cuarenta minutos persiguiendo una regresión
inexistente. El síntoma era que el tipeo de la consola se cortaba — el arranque
del shell se vuelve lento con la imagen sucia — y estuve revirtiendo commits
inocentes uno por uno hasta que el commit donde fr54 había medido bien también
falló. Ahí el problema deja de poder ser el código.

El **inodo** sí dice la verdad: verificado, `build-full` reescribe en el lugar
(mismo inodo, distinta mtime) y solo `oracle-fresh` lo cambia.

### La coherencia de `MAP_SHARED` · intentada y retirada

El atajo era empujar los bytes escritos a los mapeos vivos del mismo proceso
desde `op_write`/`op_truncate`. **Rompe el arranque**: el hook corre también
durante el boot, cuando el que escribe no es el dueño del mapeo, y termina
copiando a direcciones que no le corresponden.

La lección quedó en el código, donde va: *el empuje necesita saber a quién le
está escribiendo, y eso es exactamente lo que un caché de páginas por inodo
sabe y una tabla de rangos por proceso no.* Los ~10 casos que faltan ahí son de
ese subsistema, no de un parche.

### Los 27 que quedan

| cuántos | qué hace falta |
|---|---|
| 10 | caché de páginas por inodo (`ReadSharedConsistent*`, `*Truncate*`) |
| 5 | señales síncronas a un manejador del guest · `NoProtExecDeath` además necesita NX por página, que seL4 en x86_64 no expone por `VMAttributes` |
| 12 | singles con regla propia (ELOOP en cadenas de symlinks, `/proc/self` como symlink, `PartialBuffer` de getdents, `ftruncate` a 2^63−1 sobre memfd, atime al seguir un symlink, …) |


---

## fr56 · 600 de 624 · 500 → 600 en la sesión

| corrida | comparables | coinciden | divergen |
|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 |
| fr55 | 624 | 597 | 27 |
| **fr56** | **624** | **600** | **24** |

`capinv`: cero violaciones. Smoke 41/12, diff vacío.

### Tres agujeros que no eran casos de test

**Un agujero de archivo devolvía bytes de otro archivo.** El almacén recicla
bloques y el que sale del asignador trae el contenido anterior, así que un
`pwrite` en el offset 100 sobre un archivo vacío dejaba los primeros 100 bytes
con datos ajenos en vez de ceros. No es una diferencia de semántica: es
contenido de otro archivo saliendo por un agujero, en un sistema cuyo trabajo
es contener procesos.

**Leer también es acceder.** `copy_to_client` ya respetaba las páginas que el
cliente marcó inaccesibles; `copy_from_client` no. orch se negaba a *escribir*
en una página `PROT_NONE` pero la *leía* sin problema — y como lee por su
propio mapeo del frame, la protección del guest no lo frena solo.

**`PROT_NONE` se aplica desmapeando.** x86 no tiene una codificación de PTE que
diga "presente pero inaccesible": mapear con `seL4_NoRights` deja la página
legible. Es el mismo error que ya estaba en el camino de `mmap` y que allí se
había arreglado igual — el segundo lugar donde la misma creencia falsa estaba
escrita.

### `preadv` / `pwritev` y la escritura parcial

No existían. Y la escritura parcial es parte del contrato: si un iovec entra a
medias porque su segunda mitad cae en memoria inaccesible, `write(2)` devuelve
lo que **sí** escribió y no un error, porque el que llama tiene que poder
reintentar desde ahí. Por eso el bucle va de a páginas y corta en la primera
que falla, en vez de pasarle el iovec entero a `pwrite` y perder lo que había
entrado.

### Un socket tiene `stat`

`fstat` sobre un AF_UNIX caía al `default` del switch y contestaba EBADF: el
descriptor existía para leer y escribir pero no para preguntarle **qué era**.

### El gate pedía dos picos de memoria donde alcanzaba con uno

Tres corridas completas murieron por OOM del host. Medido: el piso de la VM son
**3072 MiB** (con 2560 no llega al shell ni con 600 s de presupuesto), y el gate
corre **la referencia del host** —un segundo proceso gtest completo— antes de
QEMU. `SOTOS_ORACLE_REUSE_HOST=1` reutiliza la referencia ya calculada para el
mismo filtro y binario, y con eso la corrida sobrevive.

### Los 24 que quedan

| cuántos | qué hace falta |
|---|---|
| 10 | caché de páginas por inodo (`ReadSharedConsistent*`, `*Truncate*`) |
| 5 | señales síncronas a un manejador del guest · `NoProtExecDeath` además necesita NX por página, que seL4 en x86_64 no expone por `VMAttributes` |
| 9 | singles (ELOOP en cadenas de symlinks, `/proc/self` como symlink, `PartialBuffer` de getdents, `ftruncate` a 2^63−1 sobre memfd, atime al seguir un symlink, `unshare` para `TruncateNonWriteable`) |


---

## fr57 · 602 de 624 · el estado al cierre de la sesión

| corrida | comparables | coinciden | divergen | sin reportar |
|---|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 | 0 |
| fr56 | 624 | 600 | 24 | 0 |
| **fr57** | **624** | **602** | **22** | **0** |

`capinv`: cero violaciones en los 715 casos. Smoke 41/12, diff vacío.

**500 → 602 coincidencias · 115 → 22 divergencias.**

### Los 22 que quedan

| cuántos | qué hace falta | ¿es un defecto de sotOs? |
|---|---|---|
| 10 | caché de páginas por inodo · `MMapFileTest.ReadSharedConsistent*` y `*Truncate*` | sí · subsistema faltante, no un parche |
| 5 | señales síncronas a un manejador del guest (`SIGSEGV` con `si_code` correcto, salida por `siglongjmp`) | sí, salvo `NoProtExecDeath` |
| 2 | resolución de symlinks · ELOOP en cadenas largas, doble enlace absoluto | sí |
| 2 | `GetdentsTest.PartialBuffer` · el buffer declarado es mayor que el accesible | sí |
| 1 | `SymlinkTest.FollowUpdatesATime` · atime del enlace al seguirlo | sí |
| 1 | `MMapDeathTest.TruncateAfterCOWBreak` | sí |
| 1 | `TruncateTest.TruncateNonWriteable` · necesita `unshare` (namespaces de usuario) | fuera de alcance de este frente |

`NoProtExecDeath` necesita el bit NX **por página** y seL4 en x86_64 no lo
expone por `VMAttributes`. Si se confirma, es un límite del microkernel y hay
que escribirlo como tal, no forzarlo.

### Lo que esta sesión cambió sobre cómo se mide

Tres instrumentos estaban mintiendo, y cada uno costó tiempo antes de que se
notara:

1. **El contador de kilometraje del gate** se guiaba por la fecha del archivo;
   `build-full` reescribe `sotfs.img` sin tocar el sistema de archivos, así que
   el aviso "esta imagen lleva N boots" no se disparó nunca. Ahora usa el inodo.
2. **El gate pedía dos picos de memoria** (la referencia del host es un segundo
   proceso gtest completo). `SOTOS_ORACLE_REUSE_HOST=1` + `SOTOS_ORACLE_MEM`
   hacen que una corrida completa sobreviva en una máquina cargada.
3. **`scripts/smoke-l1-l8.sh` borraba su serial siempre**; `SOTOS_SMOKE_KEEP=1`
   lo conserva.

Y uno que no era instrumento sino creencia: **la guarda de
`sel4utils_allocated_object`** abortaba el root server ante cualquier
reentrada, con una premisa que no se cumple con un morecore estático. Eso era
el "muro del arranque" — un techo duro de 1386 KiB en el texto de orch que
decidía si una regla de compatibilidad entraba o no.


---

## fr58 · 604 de 624 · y el `sleep` que no dormía

| corrida | comparables | coinciden | divergen |
|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 |
| fr57 | 624 | 602 | 22 |
| **fr58** | **624** | **604** | **20** |

`capinv`: cero violaciones. Smoke 41/12, diff vacío. `SymlinkTest` desapareció
entera de la lista.

### `nanosleep` devolvía 0 de inmediato

Sin esperar nada. Dos consecuencias, y la segunda es peor que la primera:

- Todo programa que coordina por tiempo —reintentos con espera, sondeos,
  productores y consumidores— corre en otro orden del que pidió, y no tiene
  forma de notarlo.
- Y es **una huella de libro**: dormir diez segundos y mirar si el reloj de
  pared avanzó es la comprobación anti-sandbox más vieja que hay. Un `sleep`
  que no duerme la contesta sola.

Y había un segundo defecto encima del primero. El despacho mandaba
`clock_nanosleep` al **mismo** manejador *"ignorando el clockid"*, pero los
argumentos no están en el mismo lugar: en `clock_nanosleep` el primero es un
entero, no un puntero. Era inofensivo mientras el manejador ignoraba todo, y
dejaba de serlo en cuanto leía `req`. Como **musl implementa `sleep()` sobre
`clock_nanosleep`**, ése es el camino real — sin arreglarlo, el arreglo del
sleep no se notaba.

La espera va contra el reloj real con un **tope por llamada**, porque orch
atiende a todas las cajas desde un solo hilo. Más allá del tope vuelve con el
resto en `rem` y `EINTR`, que es lo que Linux hace cuando una señal interrumpe
la espera: el que llama reintenta, y ése es un contrato que ya sabe manejar.
Mentirle sobre cuánto durmió no lo es.

### Los 20 que quedan

| cuántos | qué |
|---|---|
| 10 | caché de páginas por inodo · `MMapFileTest.ReadSharedConsistent*` y `*Truncate*` |
| 5 | `MMapTest` · señales síncronas a un manejador del guest, `RLIMIT_AS`, y `NoProtExecDeath` (NX por página, que seL4 en x86_64 no expone) |
| 2 | `GetdentsTest.PartialBuffer` · el buffer declarado es mayor que el accesible |
| 1 | `StatTest.LstatELOOPPath` · ELOOP en cadenas largas de symlinks |
| 1 | `MMapDeathTest.TruncateAfterCOWBreak` |
| 1 | `TruncateTest.TruncateNonWriteable` · necesita `unshare` · fuera de alcance |

---

## fr59 · el cursor de un directorio no cuenta entradas

`GetdentsTest.PartialBuffer` —las dos parametrizaciones, `linux_dirent` y
`linux_dirent64`— hace una cosa muy concreta: mapea dos páginas, le quita todo
permiso a la segunda, pone el buffer 256 bytes antes del borde y después le
**miente** a la llamada, declarando `count = 4096`. El kernel tiene que
entregar lo que entra, y sólo lo que entra, sin perder nada.

La maquinaria para eso ya estaba: `getdents_fit_before_denied()` corta en el
primer registro que tocaría una página negada, y el manejador rebobinaba la
posición del directorio para que los registros no entregados se volvieran a
leer. El diagnóstico mostró que cortaba bien —`fit=240` sobre 256 útiles, tres
llamadas seguidas— y que el guest igual terminaba contando **30 entradas de
102**. No fallaba: *mentía*. Se quedaba sin directorio antes de tiempo y
devolvía 0, que para quien lee es indistinguible de haber llegado al final.

El rebobinado era esto:

```c
*cur -= (all - back);      /* registros que no entregué */
```

y ahí está el defecto, otra vez el mismo de siempre: **un hecho de un nivel
guardado en el campo de otro**. El cursor de un directorio en sotfs no es un
contador de registros — la posición `2+i` nombra la **ranura de arista `i`**, y
el backend salta ranuras libres, nombres ocultos de la raíz del grafo, hijos de
otra sesión, aristas colgantes y nombres con `/`. Entre dos registros
consecutivos la posición puede saltar de 5 a 9. Restar "registros" de una
posición que cuenta ranuras da un número que no significa nada; daba de menos,
así que el cursor quedaba adelantado y las entradas saltadas no se leían nunca.

No hace falta calcularlo, porque **cada registro ya trae su propia
posición-siguiente en `d_off`** — para eso existe el campo. El rebobinado ahora
lee el `d_off` del último registro entregado:

```c
int64_t off = dirents_next_off(local, fit);
if (off > 0) *cur = off;
```

La forma de 32 bits tenía además dos agujeros propios: no consultaba las
páginas negadas en absoluto (copiaba contra la página sin permiso y contestaba
`EFAULT` por todo, perdiendo las 102), y cuando la conversión se cortaba a
media traducción —un registro `linux_dirent` es más ancho que el de 64 bits, así
que el destino se llena antes que el origen— tampoco rebobinaba: esas entradas
se perdían en silencio. Ahora los dos motivos para rebobinar pasan por el mismo
lugar.

Y un tercero, que no era del test: un `getdents` que contesta `EFAULT` **dejaba
el cursor adelantado**. El backend ya había leído los registros, el llamador no
los recibía, y el reintento —que es exactamente lo que se hace con `EFAULT`—
empezaba después de ellos. Un error tiene que dejar las cosas como estaban;
ahora restaura la posición de entrada.

`GetdentsTest`: **28 de 28** (eran 26).

### Corrección a un diagnóstico propio · no hacía falta un caché de páginas

En fr58 anoté que los nueve `MMapFileTest` de coherencia y truncado necesitan
«un caché de páginas por inodo · **subsistema faltante, no un parche**». Fui a
escribirlo y lo primero que hice fue leer lo que ya había. Es falso.

`g_file_maps` **ya está indexado por inodo y ya cruza procesos**: cada entrada
guarda `inode`, `owner_pid`, `vstart/vend` y `file_off`. El registro que hace
falta para empujar una escritura a todos los que mapean ese archivo **ya
existe**. Lo que no existe es que alguien lo consulte *desde el lado de la
escritura*.

Un `write(2)` sobre un fd y un `MAP_SHARED` del mismo archivo son, para Linux,
**dos vistas de la misma página**. Acá eran dos copias que nadie reconciliaba.
Lo que falta no es un caché: es una **primitiva de invalidación** —desmapear
las páginas afectadas en todos los mapeos vivos de ese inodo, para que el
próximo acceso vuelva a fallar y lea de nuevo.

Es exactamente el mismo error de método que ya me anoté con el muro de
arranque: *cambié constantes tres veces antes de leer la función que abortaba*.
Acá estuve a punto de escribir un subsistema entero antes de leer la tabla que
ya estaba.

La mitad que se puede verificar sin la máquina —**cuáles** páginas, de **qué**
proceso— está en `src/lucas/fmap_invalidate.{h,c}` con prueba de host
(`just test-fmap-unit`, 12 grupos). Verificada con filo: redondeando al byte en
vez de a la página caen 6 comprobaciones, ignorando `file_off` caen 13,
devolviendo un parcial en vez de `-1` cae la 10. La ejecución —desmapear en el
vspace ajeno— necesita seL4 y necesita la máquina para medirse.

### Nota de método · el instrumento se comía el recurso que medía

`/tmp` en este host es **tmpfs**, o sea RAM. El gate preserva el serial de cada
corrida fallida: **51 MB cada uno, 112 acumulados, 1.5 GB de memoria del host**.
Cada corrida que fallaba dejaba menos memoria para la siguiente, y las corridas
grandes empezaron a morir por falta de memoria en vez de por lo que medían.

Los tres OOM kills que anoté antes los achaqué sólo al tamaño de la VM y bajé
`SOTOS_ORACLE_MEM` a 3072. Era la mitad de la explicación.

---

## fr59 · 606 de 624 · medido, no proyectado

| corrida | comparables | coinciden | divergen | saltados | sin reportar |
|---|---|---|---|---|---|
| fr44 (inicio) | 625 | 500 | 115 | — | 0 |
| fr57 | 624 | 602 | 22 | 8 | 0 |
| fr58 | 624 | 604 | 20 | 8 | 0 |
| **fr59** | **624** | **606** | **18** | **8** | **0** |

Los dos que cerraron son los dos `GetdentsTest.PartialBuffer`. La proyección
era 606 y la medición dio 606 — pero hasta que la corrida terminó era una
proyección, y la anoté como tal.

`capinv`: cero violaciones.

### El mapeo de sólo lectura que era invisible

Yendo a escribir el aviso de coherencia apareció un defecto que habría dejado
todo el trabajo como **código muerto**, y apareció leyendo, no midiendo.

`shared_inode` sólo se resolvía dentro de la rama `prot & PROT_WRITE`. Un
`MAP_SHARED` de **sólo lectura** —que es exactamente lo que hacen los
`MMapFileTest.ReadShared*`— se registraba en `g_file_maps` con `inode = -1`, o
sea **invisible para el lado de la escritura**. El aviso habría corrido, no
habría encontrado nada, y el resultado habría sido indistinguible de no haber
escrito el aviso: los nueve casos siguen fallando y yo buscando el error en la
aritmética, que estaba bien.

Otra vez la misma familia. `shared_inode` contesta *qué archivo mapea esto*;
`register_shared` contesta *hay que devolverlo al archivo*. Son dos preguntas
independientes y vivían en una sola rama. Ahora cualquier mapeo compartido se
anota con su inodo —escriba o no—, y la escritura de vuelta sigue siendo sólo
para los escribibles.

### Por qué se re-siembra en vez de desmapear

La forma obvia de invalidar es desmapear y dejar que el próximo fault vuelva a
leer. Acá no sirve, y la razón está en el código: los mapeos de estos casos son
de **una o dos páginas**, por debajo del umbral perezoso de 64 KiB, así que van
por el camino **ansioso** y no tienen región perezosa detrás. Desmapearlos los
dejaría sin nadie que los respalde en el próximo fault y el proceso moriría
reintentando — que es el defecto que ya costó el caso 663 con `MAP_SHARED`
escribible.

Así que el aviso **re-siembra en el lugar**: lee del archivo sobre el frame que
ya está mapeado. Es el dual exacto de `fmap_writeback_one`. La cola de una
página parcial se rellena con **ceros**, no con lo que hubiera antes: más allá
del fin del archivo no hay datos viejos, hay cero.

### Lo que cerró de los mapeos, y lo que no

Medido con sonda angosta (`MMap*`, 83 comparables, 0 sin reportar):

| | antes | después |
|---|---|---|
| divergencias en `MMap*` | 15 | **8** |

Cerraron ocho: los tres `ReadSharedConsistent*`, `{Read,Write}SharedTruncateDownThenUp`,
`ReadSharedTruncatePartialPage`, `MapDevZeroSegfaultAfterUnmap` (la señal del
`wait4` parkeado) y `NoExceedLimitData` (el `brk` que se mataba solo).

**No cerraron los tres `*TruncateSIGBUS`, y conviene que quede escrito por qué.**
Tres ciclos de medición invertidos, cero casos cerrados por ellos:

1. *Desprender soltando el frame y volver a reservar el rango.* **Regresión**:
   `vspace_reserve_range_at` sobre un rango que la reserva del mmap original
   ya ocupa devuelve NULL, el fault queda sin atender y el binario muere con
   139 — **15 casos dejaron de reportarse**. Es el mismo defecto que acababa de
   arreglar en `brk`, cometido veinte minutos después. Y el idioma correcto
   —desmapear conservando el frame— ya estaba escrito y comentado en
   `mprotect(PROT_NONE)`; lo escribí primero y lo leí después.
2. *Desprender conservando el frame.* **Neutro**: 8 divergencias, las mismas.
3. *Heredar el desprendimiento en el fork.* **Neutro** otra vez — y la causa es
   de orden, no de lógica: `lucas_fmap_inherit` corre en `fork.c:558`, **antes**
   de que `copy_region` copie las páginas. Desprender ahí no desprende nada
   porque el hijo todavía no las tiene, y la copia posterior las mapea igual.

El arreglo (un `lucas_fmap_redetach_after_fork` posterior a las copias) está
escrito y compila, **sin medir**: el host se quedó sin memoria antes de poder
correrlo. No se comprometió.

### RLIMIT_AS · el tercer intento no se hizo, a propósito

`MMapTest.ExceedLimitAS` sigue divergiendo porque la aplicación del límite está
**desactivada a propósito** desde fr43, con el motivo escrito en
`lucas_as_would_exceed`: dos intentos, 84 casos perdidos cada uno, porque la
contabilidad da 184 KB en aislamiento y 577 MB en la suite entera. La nota deja
dicho qué medir antes de un tercer intento —imprimir las ENTRADAS de la tabla al
llegar al caso, no el total— y eso necesita la máquina.

Lo que sí se pudo comprobar leyendo: `vma_table_clear` **ya** recorta y parte
rangos parciales (`vma_recortar`), así que la explicación vieja —«munmap solo
limpia con coincidencia exacta»— quedó obsoleta cuando se reescribió la tabla.
`just test-vma-unit` pasa 9 grupos. El sobreconteo viene de otro lado y todavía
no está identificado.

---

## fr60 · 619 de 624

| corrida | comparables | coinciden | divergen | saltados | sin reportar |
|---|---|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 | — | 0 |
| fr58 | 624 | 604 | 20 | 8 | 0 |
| fr59 | 624 | 606 | 18 | 8 | 0 |
| **fr60** | **624** | **619** | **5** | **8** | **0** |

`capinv`: `alloc=27 release=27 check=26 · invoke-dead=0 double-free=0 orphan=0`.
Cero violaciones, 39 reportes en la corrida.

Trece casos cerrados desde fr59, y **todos son el mismo defecto**: un hecho
guardado donde no vive.

| caso | el hecho | dónde estaba |
|---|---|---|
| `GetdentsTest.PartialBuffer` ×2 | posición de directorio | contada en registros, no en ranuras de arista |
| `ReadSharedConsistent*` ×3 | qué archivo mapea esto | resuelto sólo en la rama `PROT_WRITE` |
| `*TruncateDownThenUp` ×2 · `ReadSharedTruncatePartialPage` | contenido del archivo | dos copias que nadie reconciliaba |
| `*TruncateSIGBUS` ×2 | página desprendida | heredada por el hijo antes de existir |
| `WriteSharedTruncatePartialPage` | data sucia del mapeo | pisada al re-leer del archivo |
| `MapDevZeroSegfaultAfterUnmap` | señal de muerte del hijo | leída del campo del padre |
| `NoExceedLimitData` | hasta dónde hay memoria | mezclado con dónde está el break |
| `InternalSigBus` | un fallo de acceso | reportado como éxito de cero bytes |
| `TruncateAfterCOWBreak` | — | cerró con los anteriores |

### Los 5 que quedan

| qué | por qué no está |
|---|---|
| `MMapTest.ExceedLimitAS` | la aplicación del límite está **desactivada a propósito** desde fr43 · ver `lucas_as_would_exceed`, dos intentos y 84 casos perdidos cada uno |
| `MMapTest.MprotectProtNone` | entrega **síncrona** de `SIGSEGV` a un manejador del invitado, con `siglongjmp` |
| `MMapTest.NoProtExecDeath` | NX por página · seL4 en x86_64 no lo expone por `VMAttributes` |
| `StatTest.LstatELOOPPath` | `LUCAS_PATH_MAX` son 256 y `PATH_MAX` son 4096 · estructural, `fd_path` vive dentro de `lucas_fd_t` |
| `TruncateTest.TruncateNonWriteable` | necesita `unshare` · fuera de alcance |

### Nota de método · el watchdog mata la tarea, no el QEMU

Las corridas grandes mueren por memoria del host (swap 4095/4095). Un bucle de
reintentos **no** ayuda: el watchdog mata la tarea de fondo entera, así que el
bucle muere con ella. En las sondas angostas pareció funcionar, pero agarraron
ventana en el primer intento — la explicación era casualidad, no el bucle.

Lo que sí ayuda: **separar la construcción de la imagen de la medición**. Un
intento muerto tira ~1 minuto de arranque en vez de ~10 de `build-full`, y el
`mtime` de la imagen dice si quedó intacta para reusarla.

---

## fr62 · 622 de 624

| corrida | comparables | coinciden | divergen | sin reportar |
|---|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 | 0 |
| fr60 | 624 | 619 | 5 | 0 |
| fr61 | 624 | **611** | **13** | 0 |
| **fr62** | **624** | **622** | **2** | **0** |

`capinv`: `alloc=27 release=27 check=26 · invoke-dead=0 double-free=0 orphan=0`.

### fr61 fue una caída, y vale más que varias subidas

De 619 a 611. Dos familias rotas, las dos por mí, y ninguna visible en las
sondas angostas que venía usando.

**Mi error de método:** medía **lo que arreglaba, no lo que podía romper**.
`FcntlLockTest*` no estuvo en ningún filtro. Y `SymlinkTest*` **no matchea**
`AbsAndRelTarget/ParamSymlinkTest.*`, porque gtest filtra sobre el nombre
completo — así que la sonda decía 137/137 mientras dos casos se caían justo
afuera del patrón.

Lo que destapó:

- **`brk_mapped_top` viajaba al hijo sin sus páginas.** `*child = *parent`
  copia el estado entero; `fork` copia páginas sólo hasta `brk_top`. El hijo
  creía tener mapeado un tramo que nunca recibió y su siguiente crecimiento de
  heap lo *salteaba*. Lo introduje yo al separar `brk_top` de `brk_mapped_top`,
  y **fr60 lo dejó pasar por suerte**: ningún test antes de `FcntlLockTest`
  achicó y volvió a crecer el heap antes de forkear.
- **Dos `ParamSymlinkTest` pasaban por accidente.** El truncamiento interno del
  expansor —el defecto grave que arreglé— los hacía dar la vuelta hasta los 40
  saltos. Al dejar de truncar, la expansión desborda de verdad. Un caso que
  pasa *por* un bug no estaba pasando.

La lección operativa: **una sonda angosta no es una medición, es una hipótesis.**
Sólo la corrida completa distingue "lo arreglé" de "lo moví de lugar".

### Los 2 que quedan

| qué | estado |
|---|---|
| `TruncateTest.TruncateNonWriteable` | **fuera de alcance por arquitectura** · necesita `unshare` y user namespaces, que sotOS no implementa por decisión (ver el ALCANCE Docker del goal). No es deuda técnica. |
| `MMapTest.ExceedLimitAS` | único pendiente real · la aplicación de `RLIMIT_AS` está desactivada desde fr43 con la evidencia escrita en `lucas_as_would_exceed` |

---

## fr63 · 623 de 624 · todo lo que está en alcance

| corrida | comparables | coinciden | divergen | sin reportar |
|---|---|---|---|---|
| fr44 (inicio de la sesión) | 625 | 500 | 115 | 0 |
| fr60 | 624 | 619 | 5 | 0 |
| fr61 | 624 | 611 | 13 | 0 |
| fr62 | 624 | 622 | 2 | 0 |
| **fr63** | **624** | **623** | **1** | **0** |

`capinv`: `alloc=30 release=30 check=29 · invoke-dead=0 double-free=0 orphan=0`.

La única divergencia es `TruncateTest.TruncateNonWriteable`, que necesita
`unshare` y user namespaces — **fuera de alcance por arquitectura**, no deuda
técnica. Sobre lo que está en alcance: **623 de 623**.

### `statm` era un literal · por qué RLIMIT_AS falló dos veces

Tercer intento de aplicar `RLIMIT_AS`. Los dos anteriores costaron **84 casos
cada uno**, y la causa no era la contabilidad.

`MMapTest.ExceedLimitAS` llama a `VirtualMemorySize()`, que abre
**`/proc/self/statm`**. Y `statm` era una cadena fija:

```c
const char s[] = "1280 612 110 5 0 60 0\n";   /* 1280 páginas = 5 MiB, siempre */
```

`/proc/self/status` **sí** se había unificado con `vma_table_total` en el
intento anterior. `statm` no. Así que el test acotaba el proceso a 25 MiB
mientras `lucas_as_would_exceed` medía 577 MB por otro lado.

No eran dos mediciones distintas del mismo espacio: eran **dos reglas
distintas**. El diagnóstico de fr43 —«si el número que lee no es el que se
aplica, el resultado es arbitrario»— era correcto; lo que faltaba era ver que
el número que lee sale de `statm`, no de `status`.

Y **los 577 MB eran reales**:

```
[rlimit] RLIMIT_AS = 810409984      NoExceedLimitAS (vss+220M) · pasa
[rlimit] RLIMIT_AS = 600694784      ExceedLimitAS   (vss+20M)
[mmap]   en uso 576978944 + 209715200 · -ENOMEM
```

La contabilidad nunca estuvo mal. Lo que estaba mal era **lo que el proceso
podía leer sobre sí mismo** — que es, además, exactamente la clase de mentira
que el objetivo 3 existe para eliminar: un proceso que pregunta cuánta memoria
usa y recibe una constante.

### El defecto, una sola vez

Los diecinueve casos cerrados en esta sesión son **el mismo error**: *un hecho
guardado donde no vive, o dos registros del mismo hecho que se separan*.

| dónde | el hecho | dónde estaba |
|---|---|---|
| `getdents` | posición de directorio | contada en registros, no en ranuras de arista |
| `mmap` compartido | qué archivo mapea | resuelto sólo en la rama `PROT_WRITE` |
| `wait4` parkeado | señal de muerte del hijo | leída del campo del padre |
| `brk` | hasta dónde hay memoria | mezclado con dónde está el break |
| `fork` + `brk` | ídem, en el hijo | copiado sin las páginas |
| `fork` + NX | página no ejecutable | heredada sin su atributo |
| `fork` + truncado | página desprendida | heredada antes de existir |
| `symlink_expand_once` | cuánto entra | un parámetro y una constante a la vez |
| `statm` vs `status` | tamaño del proceso | dos generadores, uno literal |

---

## El detector de huellas · lo que el oráculo no mide

`src/test/sandbox_tells/` · un ELF estático sin libc que corre **dentro de una
sotBox** y hace las comprobaciones que hace un binario evasivo antes de decidir
si se ejecuta. Sale con el número de *tells*.

Existe porque el oráculo y esto miden cosas distintas:

| | qué mide | qué no ve |
|---|---|---|
| oráculo gVisor | **compatibilidad** · 624 casos contra Linux | que las respuestas se contradigan entre sí |
| `sandbox_tells` | **coherencia** · que lo que el sistema dice de sí mismo cierre | casos individuales |

Un sistema puede pasar los 624 y decir «tengo 16 GiB» en un archivo y «tengo
2 GiB» en otro. Medido: **cinco corridas completas en verde** mientras
`/proc/meminfo` tenía cuatro implementaciones con dos valores distintos.

### Calibrarlo fue la mitad del trabajo

Un host Linux real tiene que dar **cero** tells. La primera versión le encontró
**tres** — y los tres eran bugs del detector:

1. Leía `si[2]` de `struct sysinfo`, que es `loads[1]`: comparaba el *load
   average* contra `MemTotal`. `totalram` es `si[4]`.
2. Exigía `/sys/fs/cgroup/memory.max`, que **no existe en el cgroup raíz** de un
   host — la raíz no lleva límites. Declaraba sandbox a cualquier Linux.
3. Comparaba el path de cgroup contra `mountinfo` por igualdad, cuando en un
   host la raíz del montaje es `/`. La regla correcta es **prefijo**.

Mismo principio que el oráculo: **si el instrumento acusa al host, el que está
mal es el instrumento.** Sin esa calibración habría sido una máquina de inventar
hallazgos.

### Lo que encontró en su primera corrida

```
[tell-check] TELL  protnone · el kernel leyó una pagina PROT_NONE
```

`write(pipe, ptr_protnone, n)` **copiaba los datos** en vez de contestar
`EFAULT`. Una página `PROT_NONE` conserva su frame en la contabilidad del
vspace —así es como un `mprotect` posterior la recupera—, así que
`vspace_get_cap()` devuelve algo y el camino del pipe la leía sin preguntar.

**Por qué el oráculo no lo ve:** `MMapFileTest.InternalSigBus` prueba el caso
*«sin frame»* (más allá del fin de un archivo). Éste es *«frame presente pero
denegado»*. Dos condiciones distintas, la suite cubre una.

**Y es la misma forma de siempre:** hay dos `copy_from_client` en el sistema.
`lucas_copy_from_client` consultaba `lucas_client_page_denied`; el del pipe no.

No es cosmético: una página de guarda que el kernel sí puede leer **no es una
página de guarda**. Todo programa que use `PROT_NONE` para aislar un secreto
—un canario, una clave, el hueco entre stacks de hilos— lo tenía legible a
través de cualquier syscall que copie desde el usuario.

Arreglado: `sotOs = 0 tells`, el mismo veredicto que Linux real.

### Los números de proceso · pid, grupo y sesión hablaban dos idiomas

`getpid()`, `fork()`, `wait4()` y `kill()` le hablan al invitado en el espacio de **pantalla** (`display_pid`: el
que no delata una caja que arranca en el pid 1). Pero `getpgrp()`, `getpgid()`, `getsid()` y `setsid()` devolvían lo
que procd guarda —un pid de **procd**, otro contador— tal cual, y `setpgid/getpgid/getsid` entregaban a procd el pid
de pantalla que el invitado les pasaba, que procd no conoce. Dos consecuencias que el oráculo no ve porque cada
syscall, sola, «funciona»:

- un líder de sesión veía `getsid(0) == 7` con `getpid() == 4217`, que en Linux es imposible (el líder de su sesión
  *es* su pid), y ese 7 no era un pid que pudiera usar con `kill()` o `wait4()`;
- `getpgid(getpid())` —lo primero que haría cualquier librería de control de trabajos con el pid que acaba de
  recibir— contestaba `ESRCH`, y `getsid(<pid inexistente>)` contestaba **el pid de quien preguntaba** en vez de
  `ESRCH` (una sonda de existencia al revés).

Arreglado con dos traductores (`pgrp_to_guest` / `pgrp_from_guest`, en `src/lucas/handlers_proc.c`) sobre la misma
regla que ya usan `/proc` y `ps` (`truth_pid_for_procd_pid`), y `/proc/self/stat` ya no escribe «grupo = sesión =
mi pid»: lee el grupo y la sesión de **las mismas funciones** que `getpgrp()`/`getsid()`.

**El primer intento no arregló nada, y la causa vale más que el arreglo.** Los traductores y `getsid` leían la
vista de procd con `lucas_procd_view_load` / `lucas_procd_view_by_synthetic_pid`, que miran `g_procd_shm_base`, y ese
puntero es **cero a propósito** (latencia del camino caliente; `src/sotfs/replay_procd.c` lo dice). Las dos funciones
devolvían siempre error, así que `getsid()` caía en su «respaldo» (el pid de pantalla de quien pregunta) desde que
existe —un `getsid(<cualquier pid>)` contestaba *mi* pid— y mi traductor no lograba reconocer al propio proceso.
La vista que sí está mapeada es `lucas_proct_load` / `lucas_proct_find_synthetic_pid` (`g_procd_shm_ro`), la que
usan `ps` y `/proc`. Se vio con un `printf` temporal (`self=0` con `slot=5`), no leyendo el código: dos nombres
casi iguales para dos mapeos, uno muerto.

`sandbox_tells` suma comprobaciones (16 en total, **0 tells** en el host Linux, que es la calibración que el
detector exige antes de commitear): `pid-grupo` (`getpgid(getpid()) == getpgrp()` y `getsid(0) == getsid(getpid())`),
`pid-inexistente` (`getsid`/`getpgid` de un pid mayor que cualquier `pid_max` son `ESRCH`), `uname-release`,
`uname-nodename` (`uname(2)` contra `/proc/sys/kernel/{osrelease,hostname}` y `/proc/version`), `ppid-coherente` y
`uid-coherente` (`getppid`/`getuid`/`geteuid` contra `/proc/self/{stat,status}`). Y cada tell imprime ahora **el valor
que dio cada puerta**: sin eso, «no coincide» obligaba a una reconstrucción de diez minutos para saber cuál mentía.

**Medido dentro de la VM (`tools/sottrace-json-gate.sh`, que ahora exige 0 tells):** el detector corrió contra las
imágenes reales y encontró **cuatro** incoherencias que el host no podía mostrar, tres de ellas ajenas a lo que se
estaba arreglando:

| tell | causa | arreglo |
|---|---|---|
| `pid-grupo` | la vista de procd muerta de arriba | `lucas_proct_*` |
| `w-xor-x` | la rama «SIN PROGRESO» de `fault_loop.c` mataba al hijo con `exit_code=139` pero sin `exit_signal=11`: `wait4` contaba «salió con 139» (`WIFEXITED`) en vez de «lo mató SIGSEGV» (`WIFSIGNALED`). W^X *funcionaba* (el salto a una página sin `PROT_EXEC` fallaba); lo que se rompía era cómo moría el hijo. El commit `1f5d639b` (18-sep, «wstatus decía que un hijo matado por señal salió normalmente») arregló el cap genérico y se dejó sin tocar a su hermana de al lado | igualar la rama |
| `uname-nodename` | `/proc/sys/kernel/hostname` decidía por tier (`alpine-host`) cuando no había sesión, mientras `uname(2)` leía la persona activa: faltaba el escalón del medio de la precedencia | sesión > persona activa > tier, igual que `uname` |
| `uid-coherente` | `truth_get_process` devolvía `uid = 0` fijo («la sesión señuelo entra como root») y `getuid()` contestaba 1000 a quien no es de esa sesión | `lucas_persona_uid0`, la misma pregunta |

`w-xor-x` existía desde el 19-sep con «0 tells» anotado y no establecí por qué entonces no se veía (la rama «SIN PROGRESO» es de
agosto, y el arreglo hermano, de septiembre): lo que consta es que en esta corrida el hijo salió con estado `0x8b00`
(salida 139) y no con `0x000b` (señal 11), y que con el arreglo da señal 11.

**Límites que quedan:** un pgid que apunta a un líder ya muerto se muestra como `sotos_pid_display(<pid de procd>)`
(plausible pero no el mismo número que el líder tuvo mientras vivía); un `setpgid(0, N)` con un `N` que no es ni un
pid de pantalla vivo ni uno de procd se guarda tal cual y vuelve traducido a otro número (Linux daría `EPERM`).

**Lo que no hay:** señales a un grupo. `kill(-pgrp, …)` sigue contestando `ESRCH` (no hay envío por grupo), así
que traducir el pgid no cambia nada ahí.
