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

**1 · Four parking implementations, no abstraction.** Console blocking-read,
`poll`/`select` on the console, `wait4`, and now `nanosleep` each open-code the
same sequence: `SaveCaller` into a reusable cslot, set `waiting_reply_cap`, set
a `SOTBOX_STATE_WAITING_*`, return `LUCAS_WAIT4_DEFERRED`; then a matching
`*_resume_parked()` re-reads registers, sets `rax`, steps `rip` by 2, copies
`rip`→`rcx` and `rflags`→`r11`, and Sends on the saved cap. The `nanosleep` one
was added on 2026-08-24 by copying the console one — deliberately, because
copying a proven pattern beat inventing an abstraction in the middle of a fix,
but it made the duplication worse. The failure modes here are the expensive
kind: a reply cap saved twice without an intervening Send, the wrong TCB
resumed, a thread resumed with another thread's registers, a park nothing can
wake. One `park_current(reason, deadline, wake_source)` / `wake(task, result)`
is worth building **because** the paths are individually correct today — this is
consolidation before a fifth caller, not a rescue.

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

**`FUTEX_WAIT` ignores its timeout entirely.** `src/lucas/handlers_python.c:47`
is `(void)timeout;` and that is the whole implementation. A timed futex wait
parks indefinitely. This is worse than the `nanosleep` stub it resembles: that
one returned too early, this one never returns. `pthread_cond_timedwait` and
most timed locks route here. Wiring it to the deadline field that now exists
(`timer_deadline_ms` + `lucas_timer_resume_parked`) is the smallest version of
"TCP, nanosleep, futex con timeout, poll y cron using one semantics", and it is
the next thing to do.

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

## What this does not resolve

Per-sotbox virtual time — freezable, accelerable, separating operator time from
guest-observed time — is not started. The only thing resembling it is the
`SOTOS_DETERMINISM_SEED` logical clock, which is build-wide rather than
per-box, and replaces the TSC for the whole image. It is a real gap and a
deception feature, not just an engineering one: a visitor who can measure that
time passes at exactly the rate their own wristwatch says has learned something
about the box.

## Order

0. Wire the futex timeout to the deadline mechanism, and make the two reply-cap
   teardowns agree. Both are small and neither needs the abstraction.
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
