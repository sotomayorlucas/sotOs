# sotOs — time, parking and wakeups

**Status:** design note, 2026-08-24, against `8dcc47e`.
**Written after measuring, and the measurements changed it twice.**

## Why this exists

The plan for this work said: *"No lo resolvería con otro polling oportunista.
Introduciría un servicio temporal explícito: fuente monotónica real; endpoint o
notification de timer; deadline queue; integración con la espera de orch."*

That is the right shape for a system whose timers are starved. This one is not
starved, and the reasons it looked starved were three separate bugs — two now
fixed, one that was never real. This note records what was measured, so the work
that follows is aimed at what is actually wrong.

## What was believed, and what is true

**Believed:** `tcp_timer_tick()` runs from orch's loop, which is parked while a
session is idle, so a retransmit may never fire.

This was committed as a diagnosis in `6c061d0` and repeated into the spec. It is
wrong in both halves. `orch_fault_loop` uses `seL4_NBRecv` — non-blocking — and
is never parked. And when no sotbox is alive at all the loop does not even run
(`while (sotbox_alive_count() > 0)`), but `main()` keeps calling
`tcp_timer_tick()` from its own idle path, so the timers keep running with no
session in existence.

**True, and fixed in `ad3876e`:** the timer's "milliseconds" were a count of
calls. `tcp_now_ms()` returned a counter incremented once per gated call, so a
tick meant *one call*, not one millisecond. Measured against a host-timestamped
serial log while a session produced output: 1001 ticks across 7.5 real seconds.
Consecutive retransmits of one segment arrived 1.018 s and then 8.423 s apart
from code documenting a 1 s interval. The clock is now derived from elapsed TSC;
measured after, the interval is 1.000 s.

**True, and fixed in `8729674`:** `nanosleep` returned 0 immediately, so the
idle windows every one of these tests depended on were neither idle nor windows.

**Also true:** the TSC rate was hardcoded at 2.5 GHz and 16% low. Every duration
in the box was short by the same fraction.

## The measurement that changed the design

The remaining plan was: bind a timer notification to orch's TCB, replace the
non-blocking `seL4_NBRecv` with a blocking `seL4_Recv`, and let the loop wake on
a fault *or* a timer tick. All the parts exist and are already wired — root
mints an IOAPIC handler for **GSI 2, the PIT at ~100 Hz**, badges it `0x200`,
and binds it to the same notification as the virtio-net RX IRQ (`0x100`);
`src/orch/lwip_egress.c` blocks on exactly that notification today. Fault badges
are `slot_index + 1` with `SOTBOX_MAX_SLOTS == 8`, so they cannot collide with
`0x100`/`0x200`, and no notification is bound to any TCB yet. It would have
worked.

Then the loop was instrumented. Two numbers, because they measure different
things and only quoting one would be the same sin as before:

    first second of dispatching, boot-heavy
    [orch] dispatch: 24120 passes/s (12057 idle, 12062 faults)

    steady state, one session parked on nanosleep, sampled per second
    [loop-rate] 66886 / 65840 / 71502 / 64626 / 67482 passes/s · faults 0

The boot line is what ships (one line, once); the steady-state figures came from
a temporary per-second instrument that was removed. **The loop turns roughly
every 15 microseconds when idle, and never slower than about 40 µs even while
serving a boot's worth of faults.** Blocking on a 100 Hz tick
would have made the dispatcher hundreds of times slower and raised wake latency from ~15 µs
to as much as 10 ms. The change would have been a regression sold as an
improvement, and nothing in the tree would have caught it — there was no
measurement of the loop rate, so the assumption that it was slow was
unfalsifiable in exactly the way the TSC rate was.

The 286 ms a `nanosleep` wake takes end-to-end is real, and none of it is the
dispatcher: it is the guest write, the bytepipe, net-synth, TCP and SSH.

## So what is actually wrong

Four things, none of them liveness.

**1 · Sixteen parking implementations, no abstraction.** This said "four" when
it was written, from memory. A systematic sweep of the tree counted **425
park/wake-related sites and sixteen distinct parks**, across thirteen live
`SOTBOX_STATE_WAITING_*` values: console read, console poll, console select,
`wait4`, `nanosleep`, `futex`, `epoll_wait`, pipe read, pipe write, `poll` on a
pipe, `select` on a pipe, `recvfrom`, `accept` (TCP), `accept` (AF_UNIX),
AF_UNIX read/recvmsg, and the `vfork` parent park. Getting the count wrong by 4x
from memory is itself the argument: nobody can hold this in their head, which is
why the lesson learned in one park does not reach the other fifteen.

Each open-codes the same sequence: `SaveCaller` into a reusable cslot, set `waiting_reply_cap`, set
a `SOTBOX_STATE_WAITING_*`, return `LUCAS_WAIT4_DEFERRED`; then a matching
`*_resume_parked()` re-reads registers, sets `rax`, steps `rip` by 2, copies
`rip`→`rcx` and `rflags`→`r11`, and Sends on the saved cap. The `nanosleep` one
was added on 2026-08-24 by copying the console one — deliberately, because
copying a proven pattern beat inventing an abstraction in the middle of a fix,
but it made the duplication worse. The failure modes here are the expensive
kind: a reply cap saved twice without an intervening Send, the wrong TCB
resumed, a thread resumed with another thread's registers, a park nothing can
wake. One `park_current(reason, deadline, wake_source)` / `wake(task, result)`
is worth building, and the sweep found that the paths are NOT all individually
correct — see below. This is a rescue as well as a consolidation.

Two structural facts from the sweep worth keeping:

- ~~**Only two of the sixteen parks record which thread parked**~~ — **all of
  them do now.** `waiting_parked_tcb` is paired with `waiting_reply_cap` and
  `pipe_parked_tcb` with `pipe_reply_cap`, set at all thirteen park sites that
  use them, and read by every wake. Futex and vfork already had their own; the
  timer got one earlier. The register ABI itself moved to
  `lucas_park_resume()` in `src/lucas/park.c` -- it was written out at seven
  waking sites, and it is four lines of sysret contract where every line is
  load-bearing.
- **Reply-cap storage is already forked**: most parks use the shared
  `st->waiting_reply_cap`, the pipe parks use a dedicated `st->pipe_reply_cap`,
  and the futex path keeps its own copy inside a 32-entry `futex_waiters[]`
  queue. The pipe path grew its own field precisely because the shared one was
  being clobbered — the divergence is scar tissue from the dpkg-deb bug, not
  arbitrary.

Dead or unreachable states the sweep also turned up, recorded so they are not
mistaken for working machinery: ~~`SOTBOX_STATE_WAITING_FOR_SIGNAL` (value 7) is
never set and never tested anywhere — `rt_sigtimedwait` and `rt_sigsuspend` have
no dispatch entry at all~~ (2026-10-10: `rt_sigsuspend`/`pause` park in it with
`LUCAS_PARK_SIGNAL`, and a signal with a handler wakes it — see the note below);
`SOTBOX_STATE_EXITED` is never passed to `sotbox_set_state`; and `REAPING`,
`REAPED` and `FAILED` are set but never tested.

**2026-10-10 · what changed in the park/wake map.** Three things, all measured
with `tools/lucas-abi-probe-gate.py` (the same libc-less binary on this Linux
and inside the guest, 44 checks identical):

- *A signal wakes a park.* `lucas_signals_wake_parked()` (signals.c) is the one
  place that interrupts whatever the target is parked in when a handler will
  run: `sigsuspend`/`pause` (-EINTR), `wait4` (-EINTR, or restarted in place
  under `SA_RESTART` by leaving `rip` on the `syscall` and `rax` on the number —
  the ERESTARTSYS shape), `nanosleep` (-EINTR with `rem` written), a blocking
  `read` on timerfd/signalfd/inotify, recv and the console. `kill()` from
  another process finally honours the target's disposition (handler → queue +
  wake; `SIG_IGN` → nothing; default → terminate or ignore as Linux does); it
  used to terminate on SIGTERM regardless of a `trap`, and ignore SIGUSR1.
- *Parks have deadlines.* `parks[].deadline_ms` is set by `poll`/`ppoll`/
  `epoll_wait`/`epoll_pwait2`/`(p)select` with a finite timeout and
  `iomux_park_timeout_scan()` (idle branch, next to the futex scan) resumes
  them with 0. Before this an `epoll_wait(…, 100 ms)` with nothing ready parked
  until a pipe or socket happened to wake it. A new park family,
  `WAITING_FOR_FDEVENT` / `lucas_fdevent_park()` (parks.c), carries the
  blocking reads of timerfd, signalfd and inotify; the producer copies the
  bytes and resumes with the length.
- *One more fork bug of the "field copied wholesale" family.* `fork` copied
  `timer_reply_cslot` and `console_reply_cslot` — the PERMANENT reply cslots —
  into the child, so a child's first `nanosleep` did `gm_cap_delete` +
  `SaveCaller` on the parent's slot while the parent was asleep in it. The
  parent's wake wrote its registers and sent to a cap that now belonged to the
  child: the child re-ran its syscall, the parent never came back. Seen as a
  parent that forks, sleeps 100 ms and hangs forever (abi_probe,
  `kill-default-terminates`). `fork.c` now zeroes both cslots and `parks[]`.
  Same family, outside the parks: the per-box open-file-description table
  (`ofd_cursor[]`) was also copied, so parent and child wrote from the same
  offset over each other — `(echo a; echo b) > f` kept only `b`. The offset
  now lives in a global table (`src/lucas/ofd.c`) that fork references and the
  last close releases.

**2 · Wakes are O(slots) per pass, at 65 kHz.** Every `*_resume_parked()`
rescans all eight slots on every pass — about half a million scans a second to
find work that is almost never there. A deadline queue makes it O(due). This is
efficiency, not correctness, and it should be sized against measurement rather
than assumed to matter.

**3 · The dispatcher busy-polls a whole host core.** At 65 kHz with a `seL4_Yield`
per pass, orch never idles. That is the real cost of the current design, and the
timer notification is the real fix for it — but it is a **trade**, latency for
CPU, not a free win. If it is made, the closing measurement is both numbers, not
one: passes/s and wake latency, before and after. A tick faster than 100 Hz can
be programmed into the i8254 if the trade is worth making at a higher rate.

**4 · `tcp_timer_tick()` has three call sites with different gating** —
`fault_loop.c` (every pass), `main.c:3585` (every idle pass), and `main.c:859`
(`if ((idle & 0x3FF) == 0)`, so one in 1024). Three rates for one clock. A
comment at `main.c:3575` explains the busy-poll with *"no HW timer exists"*,
which has been untrue since the PIT was wired for lwIP in another file.

## What the park/wake map turned up

Six readers were pointed at the parking machinery. Three findings were confirmed
by reading the code directly; they are listed because they change what the
unification is for.

**~~`FUTEX_WAIT` ignores its timeout entirely.~~ Fixed.**
`src/lucas/handlers_python.c` opened with `(void)timeout;` and that was the
whole implementation. A timed futex wait parked indefinitely — worse than the
`nanosleep` stub it resembled, which at least returned too early.
`pthread_cond_timedwait`, `sem_timedwait`, `threading.Event().wait(t)` and
`queue.get(timeout=)` all route here.

Each waiter now carries a `deadline_ms`, and `lucas_futex_timeout_scan()` runs
from the fault loop's idle branch beside `lucas_timer_resume_parked()`,
returning `-ETIMEDOUT`. The two ops disagree about what the timespec means and
getting it backwards is silent: `FUTEX_WAIT` takes a **relative** interval
against CLOCK_MONOTONIC, `FUTEX_WAIT_BITSET` an **absolute** deadline, against
CLOCK_REALTIME when `FUTEX_CLOCK_REALTIME` is set. musl's
`pthread_cond_timedwait` uses the absolute form, which is exactly the case a
relative reading would break.

`tools/futex-timeout-gate.sh` (`just futex-timeout`) proves it, and asserts
both halves — that `Event().wait(2.0)` returns `False` at the interval asked
for, and that a `[futex] ... TIMED OUT` line appears, because a timed wait
returning on time proves nothing about *which* path returned it. Measured:
2.00 s by the guest's own clock and 2.00 s from sottrace TSC deltas at
2.994 GHz, two measurements that do not share a code path.

**`nanosleep` resumed the wrong thread, and that was mine.** The park recorded
nothing about which thread called it, and the resume wrote registers to
`st->client_tcb`. In a multi-threaded box that is not the sleeping thread: the
main thread would get the sleeper's return value and stepped `rip`, and the
sleeper would never wake. The futex path already knew this -- it records
`cur_fault_tcb` with the comment *"in a multi-thread box this is not always
client_tcb"*, and `state.h` documents the dpkg-deb case where a worker parked on
a futex while the main thread parked on a pipe. I copied the console park, which
has the same shape, without carrying the lesson the futex park had already
learned. Fixed by recording `timer_parked_tcb` at park and resuming it.

Reachability is not theoretical: Python's `time.sleep()` arrives through
`clock_nanosleep`, and running Python is a supported attacker workload. It is
also the exact argument for the unification -- four implementations means a
lesson learned in one of them does not reach the other three.

**Two different reply-cap teardowns.** `src/orch/sotbox_table.c:191` does
`make_path` → `seL4_CNode_Delete` → `vka_cspace_free`. `src/lucas/threading.c:164`
does `vka_cspace_free` with no Delete, returning the slot to the allocator
without emptying it. The futex park then allocates a slot and calls
`SaveCaller` on it with no Delete first, unlike the console park which deletes
first. Whether this is currently harmless depends on whether the kernel has
already invalidated the reply cap at `seL4_Send`, which is not something to
leave to inference: the two paths should simply agree, and the one that deletes
is the one that documents why.

## Two more bugs the sweep found in the nanosleep park

Both mine, both from 2026-08-24, both fixed in the commit that added this
section. They are recorded rather than quietly patched because they are the
clearest possible evidence for the item above.

**The park aliased the console's reply cslot.** `nanosleep_park` reused
`st->console_reply_cslot`, which `state.h` describes as *"ONE reusable reply
cslot for console read-park"* and which all three console parks share. The park
sequence `CNode_Delete`s that slot before `SaveCaller`, so a sleep issued while
another thread sat blocked on `read(fd0)` **destroyed** the console waiter's
saved reply capability. That thread could then never be woken, and the cap was
gone rather than leaked. Fixed with a dedicated `timer_reply_cslot`: one slot
per waiting primitive, not one per sotbox.

**The operator view showed `UNKNOWN`.** `orch_sotbox_state_name()` in
`include/orch/proto.h` enumerates states 0..17. `WAITING_FOR_TIMER` is 18, so
every sleeping box rendered as `UNKNOWN` in `sotctl`. Adding a state to one
header and not the table that names it is a two-file change that looks like a
one-file change.

Both needed a multi-threaded guest to bite, which is why every gate stayed
green: the gates drive busybox, and busybox is single-threaded.

## Two more of the same family, outside the parking paths

`arch_prctl(GET_FS/GET_GS)` and `rt_sigreturn` both read the CALLING thread's
register context and both used `client_tcb`. Neither is a park, so neither
appeared in the parking sweep, but the root is identical: code written when a
sotbox meant a thread. A worker calling `arch_prctl(GET_FS)` was handed the main
thread's base; `rt_sigreturn` would have restored the main thread from a
worker's signal frame. Both now use `cur_fault_tcb`.

Worth stating because it suggests the sweep was scoped too narrowly. The
question "which parks resume the wrong thread" has a smaller answer than "where
does this code assume one thread per sotbox", and only the first was asked.

## What this does not resolve

Per-sotbox virtual time — freezable, accelerable, separating operator time from
guest-observed time — is not started. The only thing resembling it is the
`SOTOS_DETERMINISM_SEED` logical clock, which is build-wide rather than
per-box, and replaces the TSC for the whole image. It is a real gap and a
deception feature, not just an engineering one: a visitor who can measure that
time passes at exactly the rate their own wristwatch says has learned something
about the box.

## Order

0. ~~Wire the futex timeout to the deadline mechanism~~ — done. Make the two
   reply-cap teardowns agree; small, and it does not need the abstraction.
1. Unify parking behind one abstraction; convert the four existing callers.
   Regression check: the existing gates (`ssh-busybox`, `clock-rate`, `tcp-retx`,
   `concurrency`) all exercise at least one park path each.
2. Deadline queue behind the same abstraction. Measure the loop cost before and
   after; drop it if the difference is noise.
3. Decide the busy-poll trade explicitly, with both numbers measured.
4. Per-sotbox virtual time, as its own piece of work.

The closing criterion asked for was: *idle TCP connections, simulated loss and
retransmits working for hours with no guest process generating faults.* Half of
it is already demonstrated — `tools/tcp-retx-gate.sh` shows retransmits pacing
at 1.000 s with the guest asleep, and `main()` ticks with no sotbox alive at
all. The untested half is **hours**. That is an endurance run, not a design, and
it should be run before anything here is called done.

## 2026-10-20 · the limits the code declared, closed (seL4 port)

Ported from the native branch, where this round took the limits the code stated
and measured each against Linux with the same probe.  On seL4 the probe
(`just test-lucas-abi-probe`) gives 50 `CHECK` lines identical to Linux plus the
busybox checks.  What changed, what it cost, and what is different on seL4:

**Stop and continue** (`src/lucas/jobctl.c`).  `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/
`SIGTTOU` suspend every thread of the box in the kernel and cancel its waits;
`SIGCONT` resumes them.  The cancel is seL4's own `TCB_Suspend` semantics: a
thread blocked on its fault (sent or received) loses that IPC and keeps
`FaultIP` on the `syscall` instruction, so `TCB_Resume` re-executes the call and
it parks again.  One seL4 trap on the way back: a thread that entered through
`syscall` returns through `sysretq`, and that exit zeroes `rsp` (seL4's own ABI
does not preserve it; patch 0001 only saves it on entry).  The fault loop always
writes registers before replying, which forces the `iretq` exit; a suspended and
resumed thread does not, and re-executed its call with `rsp=0` (busybox `sleep`
under `kill -STOP; kill -CONT` died with `SIGSEGV`).  Resume rewrites `rip` with
its own value first, which sets `Error=0` and forces `iretq`.  Stated consequence: a
`nanosleep` that was half way through sleeps the whole period again, and a
`poll` with a timeout restarts it.  The parent sees `wait4`/`waitid` with
`WUNTRACED`/`WCONTINUED` (`0x7f|sig<<8`, `0xffff`, `CLD_STOPPED`/`CLD_CONTINUED`),
`SIGCHLD` with those codes, and a `T` in `/proc`.  A box that stops itself gets
its `kill` return written before the suspend so it does not re-execute it.

**A signal to a process that makes no syscalls.**  Delivery was sewn to the
return of a syscall or the wake of a park.  Now, when nobody is waiting, the
target's main thread is suspended, the frame is built over its registers, and
it is resumed in the handler.  Correct because the box and this loop share one
vCPU: when this code runs, no guest thread is executing, so `ReadRegisters`
returns the real frame.  If the thread was blocked on a fault this loop had not
received yet, the cancel leaves it on the `syscall`: the handler runs and the
call re-executes afterwards (`SA_RESTART` always, in that window — stated).  The
box whose fault is being served is excluded (its registers get written at the
end of the fault), which is what `lucas_fault_current()` is for.

**The frame now carries the FPU state.**  A handler that uses SSE (any libc
`memcpy`) clobbered the `xmm` registers the interrupted code had live; with
asynchronous delivery the interrupted code is any instruction, so this stopped
being theoretical.  seL4 has no operation to read or write another thread's
FPU, so kernel patch 0005 (`patches/kernel/0005-x86-copyregisters-fpu.patch`,
30 lines) gives `TCB_CopyRegisters` an x86 `arch_flags` meaning:
`seL4_X86_CopyFPU` copies the source's state into the destination,
`seL4_X86_ResetFPU` writes the boot null state.  `fpuRelease` first flushes a
state that is still live in a core's registers.  The frame does not carry the
bytes: the interrupted code's FPU goes to a TCB that never runs, one per box
(nested delivery is suppressed, so there is never a second live frame), and
`rt_sigreturn` copies it back.  Difference stated: a handler cannot edit the
`xmm` that sigreturn restores (Linux keeps them in the frame, on the stack).
The same patch fixed a bug the probe found first: **fork copied the general
registers and nothing else**, so a child started with `xmm` zeroed.  gcc keeps
constants in `xmm` across an inline `syscall`; the probe's child armed a
timerfd with an `itimerspec` that arrived as zeros, and the parent's `read`
blocked forever.  fork and vfork now copy the calling thread's FPU to the
child, and execve resets it.

**fork's RO/RW split.**  The read-only half shared between parent and child was
cut 2 MiB after the image start, a busybox habit (`.data` at `0x711fe0`).  A
small static binary with `.bss` at `0x4098e0` was shared read-only in its
entirety and the child died with `SIGSEGV` on its first global.  The split is
now the first writable `PT_LOAD` (`img_rw_lo`, `elf_segments.c`).

**Park deadlines on every pass.**  `nanosleep`, timed `FUTEX_WAIT` and
`poll`/`epoll`/`select` with a timeout were expired only in the idle branch;
with another box faulting without pause they never expired.  The three scans
run next to `lucas_timers_tick` now, every iteration.

**CPU time.**  `times()` and `getrusage()` said zero while
`clock_gettime(CLOCK_PROCESS_CPUTIME_ID)` said the monotonic clock since boot:
two answers to one question.  Now one count, the time the box spends running in
user mode (closed at every fault, reopened at every reply and every wake, with
`sotbox_set_state(RUNNING)` as the single chokepoint for the wakes).  It does
not separate user from system, and on one vCPU it counts as CPU the time the
loop spent serving another box — stated in `state.h`.  (The native branch later
moved this count into its kernel, per thread; seL4 has no per-thread CPU time
without the benchmark configuration, so this branch keeps the user-level count.)  It feeds `times`,
`getrusage` (`RUSAGE_CHILDREN` accumulates at reap), `clock_gettime`,
`timer_create` on the CPU clocks (were `EINVAL`) and `setitimer(ITIMER_VIRTUAL/
PROF)` (were accepted and ignored).

**timerfd shared after fork.**  The object lives in a global table in `timers.c`
and the fd's shared cursor names it, like the file offset in `ofd.c`; a settime
in the child moves the parent's read.  Freed when no fd of any box names it,
including the exit path that bypasses `close`.

**pidfd_getfd** was `EPERM` for everyone, root included.  Now Linux's rule under
`ptrace_scope=1`: root, or a descendant of the caller.  The new fd shares the
description through the global table.  Sockets, eventfd, signalfd and inotify
keep per-box state and stay `EPERM`, said in the log.

**inotify** gained `IN_ACCESS` (gated on any live instance), `IN_CREATE` for
symlink/link, `IN_ATTRIB` for chown/utimes/utimensat, sendfile's access and
modify, and `IN_ISDIR` on a directory rename.

What is still declared, not solved: `SIGSTOP` on a daVE (NT) box is accepted and
not modelled; a stopped box restarts an interrupted `nanosleep` from zero; the
CPU count is one per box, not per thread; a timerfd read by two parked readers
serves the first.
## 2026-10-11 · what a simulated pentest found, and what it fixed

A scripted attacker session (`tools/lucas-pentest-gate.py`, `just test-lucas-pentest`) walks the first minutes of
an intrusion: recon, sandbox tells, time/CPU, privilege escalation, persistence, network, reverse shell, tools,
cleanup.  Run against the decoy it died in phase 4 the first time.  In order of severity:

**Containment.**  Files an attacker created in one session were visible to the NEXT VM boot: `/tmp/.bb` and
`/root/.ash_history.15955.new` from an earlier run were there before anyone logged in.  Session operations are not
journalled, but WAL compaction re-serialises the whole graph, session inodes included, and on replay they came
back without an owner (the owner table lives in memory) — as base, visible to everyone.  Compaction now skips
inodes with a session owner (`wal_inode_is_session`, a weak hook so sotfs does not depend on lucAs).  A session
`rename` was journalled too, and when its destination was a base inode it unlinked that inode from the shared
graph; now the new content goes to the session's COW overlay for that path and the base is left alone.  The gate
boots twice and checks that nothing survives.

**Hangs that killed the session.**  `find /root` never ended: the static table's directory listing re-appended
the session's route children on every `getdents`, so it never returned 0 (`ls` ran out of memory).  Python's
`time.sleep` after a `SIGALRM` never woke: `clock_gettime(CLOCK_MONOTONIC)` and the vDSO add the persona's
declared uptime (two days), but absolute deadlines in `clock_nanosleep`, `FUTEX_WAIT_BITSET` and the POSIX/timerfd
rebase were compared against the raw clock — a deadline two days in the future.  All three now compare against
the guest-visible clock, and `CLOCK_BOOTTIME` no longer falls into the wall-clock branch.  The ABI probe gained
the two missing tests (an absolute sleep resumed after `EINTR`, a futex with an absolute timeout).

**The attacker's persistence did not work.**  `>> /etc/passwd` produced a one-line file: the session's first
write started from an empty overlay (the `/etc` content lives in the honey static layer, the sotfs inode is
empty).  Session files created over a base name, and the first COW write, now copy up the base content.
`mkdir -p /root/.ssh` created a route directory whose `stat` had no `S_IFDIR`, so a file inside it was
`ENOTDIR`.  `crontab -` and `crontab FILE` did not install (the facade only knew `-l/-e/-r`).

**Tells.**  `cat /dev/urandom | head` printed "write error: Broken pipe": no `SIGPIPE` was raised on `EPIPE`
(now raised in the write path and when a parked writer loses its reader).  `which` with 17 names said "Argument
list too long": a stale `#define LUCAS_EXEC_ARGV_MAX 16` in `execve.c` overrode the 4096 of `state.h`.
`tar czf` produced 0 bytes: busybox runs `gzip` by PATH and the execve resolved it to the glibc GNU gzip of the
Debian persona; a musl persona now gets the applet.  `/bin/busybox` read as 0 bytes while `stat` said 841392; guest
reads of `/bin` stubs now return the real binstore bytes (execve keeps its EOF).  `ssh host cmd` opened an
interactive shell; it now runs the command.  The cgroup said `/docker/<16 hex>` on a "DigitalOcean droplet";
dmesg said 2 CPUs and 2 GiB next to `nproc` 4 and `free` 3968 MiB; `/proc/swaps` listed a swap file `free` did not
have; `/proc/stat` showed zero user/system time over two days; `time` printed hours (wait4 ignored `rusage`);
`kill %1` was `ESRCH` (no process-group kill); `ls /var/log` listed a hidden `apt`; `/proc/self/root`,
`/proc/interrupts`, `/proc/net/arp`, `randomize_va_space`, `kptr_restrict`, `/etc/hosts` and `/boot` were missing.
A session's hangup now sends `SIGHUP` to its boxes, so a hung command no longer holds process slots after the
client leaves.

**Capacity: 16 processes per VM (was 8)** (seL4 port of the native change, 2026-10-20).  Ten `timeout 5 find` in
a row exhausted the 8 slots; a booth with an agent hammering the shell hits that in seconds.  On seL4 the limits
were the arena untypeds and orch's CNode:

- Each box runs in an arena: one delegated untyped plus 8192 cslots.  With `-m 4096` root delegates 14 RAM
  untypeds (32 MiB to 1 GiB), fewer than 16 arenas.  The direct arenas are still whole untypeds (the smallest at
  or above 32 MiB, none above 256 MiB); the missing ones are 64 MiB children of the smallest larger block, split
  with `Untyped_Retype` before the allocman starts (`orch/bootstrap.c`, `P2a split` in the log).  Children not
  needed by an arena go to the allocman.
- 16 x 8192 cslots in a 2^18 CNode left the allocman ~131k, against the ~70k apt and a forking child borrow for
  their heavy arena.  The CNode is 2^19 (`ORCH_CNODE_BITS` in `orch/proto.h`, read by root and orch).
- Seven files kept a private `#define SOTBOX_MAX_SLOTS 8` (three never saw the real one); they include
  `orch/sotbox.h` now, and so do kill's range check and the per-box fault table.
- The per-box bookkeeping windows doubled, so the parent-vspace bump above them went from 112 to 96 MiB; it is
  not generally reset, and the log now says each 8 MiB it crosses.

Two semantics bugs stood between 16 slots and ten `timeout` in a row, both visible to the attacker:

- `kill(pid, 0)` answered 0 for ANY pid in `[1, 65535]` with no procd record (a "Tier-2 lie").  busybox `timeout`'s
  watcher asks exactly that every second about its parent, so it slept its whole timeout instead of leaving with
  the parent, and ten watchers filled the slots; a `kill -0` sweep also found 65535 processes where `ps` shows
  twenty.  Now a pid with no procd record exists if the guest can see it (`lucas_pid_visible`, the same answer
  `/proc` and ptrace give), else `ESRCH`.
- procd kept an orphan's zombie forever: only a `wait` reaps it, and nobody waits for an orphan.  `ps` listed the
  ten watchers after they had exited, and procd's 256-entry table would have filled after ~25 such runs.  Orch now
  reaps orphans as init does (`zombie_reap_as_init` in `sotbox_table.c`): the zombies of a parent that exits, and
  a box whose parent is already gone.

**Still declared.**  A finished child is not shown as a zombie in `/proc` before its parent waits.  `/var/log` is empty
although `syslogd` appears in `ps`.  `mkfifo` is `EPERM`.  The lateral pivot runs as root whatever user the
attacker names.  The reverse shells connect to the egress sinkhole, which is the intended containment.

**On the seL4 branch** (ported 2026-10-20).  Four of these were already fixed here, independently, and the seL4
version was kept: the `S_IFDIR` of a session directory (this branch also gives `S_IFLNK` to a session symlink),
the persona's uptime in absolute deadlines, the `getdents` of a session directory (a cursor across calls instead
of a done flag, so a listing that does not fit one buffer still ends), and `write(2)` on any socket being
`send(2)`.  `wait4`'s `rusage` and `/proc/<pid>/stat` carry user time only and zero system time: this branch has
one CPU count per box (see the seL4 note in the previous section).
The gate's last check ("the serial records no violations") used to skip the windows of an NT box, while the
boot's daVE showcase ran a Windows `.exe` with a stubbed IAT; daVE K1 (the Wine DLL layer) is ported since
2ac2482a and the filter is gone.

## 2026-10-21 · waits a signal or a stop interrupts (seL4 port of native d74bfacb, plus pipe and futex)

Measured by the differential probe (`just test-lucas-abi-probe`): each new `CHECK` line has to be identical
on the host Linux and in the decoy.

**A stopped wait resumes its deadline.**  `SIGSTOP` suspends the box's threads; seL4 cancels the fault wait and
leaves `FaultIP` on the `syscall`, which re-executes on `SIGCONT`.  `cancel_all_waits` now saves (thread, rip
of the syscall, deadline) in `stop_restart[]` for `nanosleep` and for `poll`/`select` with a timeout, and the
re-executed syscall takes that deadline when thread and rip match (`lucas_stop_restart_take`), as Linux does
with `restart_block`.  `epoll_wait` is never restarted on Linux: it gets `EINTR`, written while the thread is
suspended.  A daVE (NT) box cancels its own park table on a stop (`dave_box_cancel_parks`); each thread then
re-executes its `NtDelayExecution`/`NtWaitFor*` with the full relative timeout (Windows would keep the absolute
one: stated).

**The not-yet-received-fault window.**  Async delivery suspends a thread that may have been blocked in a fault
the loop had not received yet.  If the two bytes at `rip` are `0f 05` the thread is resumed untouched (through
`tcb_resume`, because of the `sysretq` trap): the syscall runs or re-arrives, the signal is delivered on its
return, and if the syscall parks with the signal already pending the fault loop interrupts that park at once.

**A pipe read/write and `FUTEX_WAIT` are interrupted by a handler.**  Native still declared this open.  Linux
restarts both with `SA_RESTART` and returns `EINTR` otherwise (signal(7)), with one exception the probe found: a
`FUTEX_WAIT` with a timeout goes through `restart_block`, which after a handler is `EINTR` even with
`SA_RESTART` (the first version restarted it and timed out; the host said `EINTR`).  Here they were not woken at
all, so a handler waited for data or a `FUTEX_WAKE`.  `lucas_signals_wake_parked` now cuts them
(`lucas_pipe_cut_for_signal`, `lucas_futex_cut_for_signal`), with the register fix-up shared with the other
parks (`lucas_signal_cut_regs`: `EINTR` and `rip` past the syscall, or untouched for a restart, then the signal
frame with the waiting thread's mask).  A pipe only parks before moving a byte, so there is no partial count
to return.

**pidfd_getfd, inotify, eventfd.**  `pidfd_getfd` duplicates eventfd, signalfd, inotify and TCP sockets
(AF_UNIX, netlink and wayland sockets keep per-box state and stay `EPERM`); the TCP descriptor count it relies
on was already here.  inotify instances moved to a global table, like the timerfds, so fork, dup and
`pidfd_getfd` share one queue.  A blocking `read` on an empty eventfd parks and is served by the write that
fills it, from any box sharing the description, and that write wakes poll/epoll/select.  When two readers wait
on the same timerfd, inotify or eventfd, the one that parked first is served (`fdevent_wait_seq`).

**Not ported:** native's per-thread CPU time (`SOT_OBJ_TCB_CPUTIME`, a sotKernel object) and the user/system
split built on it.  This branch keeps one CPU count per box.
