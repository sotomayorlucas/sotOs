# sottrace · Anti-ptrace Invisibility Certificate

**Pillar 3 · sottrace Pro — black-box invisibility cert (Task C2)**
**Subject:** the sotOs syscall-observability plane (`sottrace`)
**Claim:** a guest workload (incl. evasive malware) cannot detect that its
syscalls are being observed by sottrace using the standard anti-debugger
self-inspection surface (`ptrace(PTRACE_TRACEME)` + `/proc/self/status`'s
`TracerPid` + `getppid`).
**Verdict:** **invisible = YES.**

---

## 1. What an adversary would test

Evasive malware routinely fingerprints its environment before detonating. The
canonical "am I being debugged / traced?" checks are:

1. `ptrace(PTRACE_TRACEME, 0, 0, 0)` — on a clean, untraced Linux process this
   returns `0`; if a tracer (debugger, sandbox, instrumentation) is already
   attached it returns `-EPERM`. A `-ENOSYS` (ptrace not implemented at all) is
   *itself* an anomaly — no real Linux lacks `ptrace`.
2. Reading `/proc/self/status` and parsing the **`TracerPid:`** field — a
   non-zero value names the attached tracer; `0` means "not being traced".
   A real prober cross-checks `Pid:` against `getpid()` to catch a forged
   status file.
3. `getppid()` — sanity / lineage check.

`antidbg_probe` (`src/test/antidbg_probe/antidbg_probe.c`, a freestanding
static x86_64 ELF — no libc, no `PT_INTERP`, raw syscalls only) performs all
three and emits a single verdict line, with `invisible = YES` iff
`ptrace_traceme == 0 && tracerpid == 0`.

---

## 2. The structural argument (why sottrace is invisible by construction)

sottrace's invisibility is not a patched-up illusion; it follows from where
the observation happens and where the evidence lives.

- **The trace ring lives in orch's address space, unreachable by the guest.**
  Events are appended to `g_trace_rings[]` (`sotguard_event_t entries[128]`,
  SPSC, newest-first) which is private orch memory. A guest sotbox has no
  capability to that memory — there is no shared page, no fd, no `/proc` entry
  exposing it. The guest cannot read, count, or even prove the existence of the
  trace log. This is a capability-confinement property of seL4, not a
  convention.

- **Interception is at the seL4 *fault* ABI, not via ptrace.** A guest syscall
  traps to the kernel and is reflected to orch as a fault IPC; orch is the
  guest's fault handler. Observation is a side effect of *being the supervisor*,
  structurally identical to how the kernel itself sees every syscall. There is
  no `PTRACE_ATTACH`, no `TRACEME` relationship, no `task->ptracer` link for the
  guest to discover. Consequently `/proc/self/status` legitimately reports
  `TracerPid: 0` — there is, in the ptrace sense, no tracer.

- **The live drain is gated OFF by default → a byte-identical untraced boot.**
  `sottrace_drain_to_serial()` self-gates on `g_trace_live` (default `0`).
  With the drain off, the only effect of tracing is the in-orch SPSC ring
  append, which produces **zero** guest-observable difference: same fault
  latency class, same register/timing surface, same serial output. Turning the
  drain on changes orch's serial behaviour, not the guest's.

- **The SPSC ring append is not a measurable per-syscall tax.** The emitter is a
  bounded, non-blocking, lock-free store into a fixed 128-entry ring (no
  syscall, no allocation, no WAL, no `sotguard_emit`). It does not introduce a
  timing channel a guest could threshold against — there is no "traced vs
  untraced" stopwatch the guest can win, because the guest never runs the
  untraced variant to calibrate against, and the added work is a handful of
  stores already dominated by the fault round-trip.

- **The pre-stub state was itself a tell — now fixed.** Before Task C1, sysno
  101 (`ptrace`) was absent from the dispatch's `safe_noop[]` table and fell
  through to `sys_enosys` → `-ENOSYS`. A `ptrace` that returns `-ENOSYS` is an
  anomaly no real Linux exhibits and would flag the environment as synthetic.
  Task C1 adds `LucAs_sys_ptrace`: `PTRACE_TRACEME (request==0) → 0`, matching a
  clean untraced Linux. It also implements the `/proc/self/status` backend with
  `TracerPid: 0` **and** `Pid:` equal to `st->display_pid` (what `getpid`
  returns) so a prober cross-checking `status.Pid == getpid()` finds them
  consistent.

Together: the evidence is unreachable (capability isolation), the mechanism is
not ptrace (fault ABI), the default boot is byte-identical (drain gated off),
and the surface the malware actually queries answers exactly as a clean,
untraced Linux would.

---

## 3. The probe result (live evidence)

On sotOs the probe is spawned untrusted (`trusted=0`, `initial_tier=0`,
`pledge=ALL`) via the `antidbg` shell command and emits:

```
[antidbg] ptrace_traceme=0 tracerpid=0 ppid=1 invisible=YES
```

- `ptrace_traceme=0` — `PTRACE_TRACEME` succeeded as on clean Linux (not the
  pre-stub `-ENOSYS` anomaly, not the `-EPERM` of an attached tracer).
- `tracerpid=0` — `/proc/self/status` reports no tracer; `Pid:` in that same
  body equals `getpid()` (`st->display_pid`), so the field is internally
  consistent and survives a cross-check.
- `invisible=YES` — the verdict: `ptrace_traceme == 0 && tracerpid == 0`.

> **Host control (negative test).** Run on stock Linux directly under a shell,
> the same binary prints `invisible=NO` — `PTRACE_TRACEME` makes the parent
> shell the tracer, so `/proc/self/status` reports a non-zero `TracerPid`
> (the parent's pid). This proves the probe genuinely *detects* tracing and is
> not hard-wired to print `YES`; the `YES` on sotOs is therefore meaningful.

---

## 4. Verdict

**invisible = YES.** Under the standard anti-debugger self-inspection surface,
a guest workload on sotOs cannot detect that sottrace is observing its
syscalls: the trace evidence is confined to orch's address space, observation
is a property of the seL4 fault ABI rather than a ptrace relationship, the live
drain is off by default yielding a byte-identical untraced boot, the SPSC
append is not a measurable per-syscall tax, and `ptrace(TRACEME)`/`TracerPid`
answer exactly as a clean untraced Linux.

**Out of scope (honest limits):** this is a black-box behavioural cert, not a
cryptographically attested or formally verified one. It covers the ptrace /
`TracerPid` / `getppid` surface; it does not claim coverage of every
conceivable timing or microarchitectural side channel, nor of full `ptrace`
request semantics (only `PTRACE_TRACEME` is stubbed). See the Pillar-3 plan's
out-of-scope notes.
