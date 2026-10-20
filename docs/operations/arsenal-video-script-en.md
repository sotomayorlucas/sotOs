# sotOs · Black Hat Arsenal Europe (London) · video script (EN)

Target runtime: **15–20 min**. Narration in English, one paragraph per shot.
Each shot maps to a concrete on-screen action already verified tonight
(gate/battery/demo all green on the current tree). Where a shot reuses an
existing demo beat, its `key` from `tools/demo/script.py` is noted so the
footage and the narration never drift apart — same discipline the Spanish
live-demo script already enforces.

Recording convention: **[OPERATOR]** = the F12 privileged console (the
truth). **[ATTACKER]** = the intruder's own shell (the lie). Screen capture
at 1920x1080, `GDK_BACKEND=x11` over `--display gtk` (XWayland), `ffmpeg
-f x11grab`. Narration synthesized with Piper (`en_US-ryan-high`) per shot,
concatenated, muxed over the trimmed capture. SRT timing is derived from the
actual rendered audio length per shot (exact, not estimated).

---

## 0 · Cold open (0:00–0:45)

**[TITLE CARD, no capture — static slide]**

> "This is sotOs. It's a deception host: a server that looks, in every way an
> attacker can check, like a real production machine — and is in fact a
> controlled maze, built on seL4, a microkernel with a machine-checked proof
> of isolation. Tonight I'm going to show you three things: an attacker who
> breaks in and never notices they're contained; a Windows binary — a real,
> unmodified Windows binary — running on a Windows personality we wrote from
> scratch, without Wine; and the same tiered-deception trick working on both.
> Everything you're about to see is live, on real hardware, over KVM."

*(0:45)*

---

## Act 1 — The asymmetry the attacker cannot see (0:45–4:30)

Maps to `ACT1` beats `a1.frame`…`a1.graph`. Same commands, same expected
markers, English narration.

**[ATTACKER shell, prompt visible]**

> "An attacker just got a shell on this box. This is exactly what they see."

`whoami` / `id` — *(a1.whoami, a1.id)*

> "They believe they have a legitimate account. `id` confirms it: uid, gid,
> groups — all internally consistent, nothing to trip a script that checks
> for a honeypot."

`uname -a` — *(a1.uname)*

> "A believable Alpine Linux persona. Nothing here tells them this isn't
> Linux at all."

`cat /etc/passwd` — *(a1.passwd)*

> "Accounts that look real: a backup service, an ops engineer. This is
> where reconnaissance usually starts."

`cat /tmp/honey-aws-creds` — *(a1.canary)*

> "And there's the bait. Those AWS keys are synthetic — planted specifically
> so an intruder who reads them just told us their intent. Reading this file
> silently tripped a tripwire."

`echo pwned >> /etc/passwd` — *(a1.persist)*

> "Now they try to persist. Watch closely: no error comes back. Returning an
> error here would be the tell — it would tell them they're contained."

`cat /etc/passwd` again — *(a1.recheck)*

> "The file is unchanged. The write never touched the real system underneath."

**[F12 → OPERATOR view]** — *(a1.flip)*

> "Same machine. One key. This is the truth."

`list` — *(a1.list)*

> "The attacker was never on the host. They're a sotBox — an isolated
> capability domain — sitting in Tier 2."

`anomaly-log` — *(a1.anomaly)*

> "Here's the canary they touched, and the write that got silently
> contained, logged the instant it happened."

`sottrace graph` — *(a1.graph)*

> "And their exact reads and writes, as a provenance graph, recorded from
> outside their own address space. If that process calls `ptrace` on
> itself, it gets told: nobody's watching."

*(4:30)*

---

## Act 2 — The decoy is not hollow (4:30–6:30)

Maps to `ACT2_OFFLINE` (`safe` profile — no network dependency, so the
recording never stalls on venue wifi).

**[OPERATOR]**

> "A decoy is supposed to be hollow. This one isn't."

`gnu` — *(a2.gnu)*

> "Real GNU coreutils, grep, and sed — not busybox's — executing on top of
> the microkernel. No network, no graphics: this is genuine software
> running, not a facade painted over a stub."

*(6:30)*

---

## Act 3 — Measuring what the attacker can't see (6:30–10:30)

Maps to `ACT4`. This is the answer to the question everyone asks after
Act 1: *how do you know they don't notice?*

**[OPERATOR]**

> "Act one showed an attacker contained without noticing. The obvious next
> question is: how do we know they don't notice? Here are the numbers."

`sandbox-tells` — *(a4.tells)*

> "Eighteen checks an evasive sample runs before deciding whether to detonate:
> does sleep actually take real time, do two different files agree on how
> much RAM exists, does CPUID name the processor /proc/cpuinfo names. A real Linux
> box scores zero. sotOs scores zero. And we calibrated this detector
> against the real host first — its first version found three tells in
> plain Linux, and all three were bugs in the detector, not in Linux."

`antidbg` — *(a4.capinv)*

> "A process asking if it's being observed. `ptrace` tells it no, and its
> `TracerPid` reads zero. And when its box dies, the formal model's
> invariants check themselves against a real lifecycle: every capability
> handed out comes back, none gets invoked after death, none is orphaned."

`syscalltest GetdentsTest*` — *(a4.oracle)*

> "And this is the oracle itself: the actual gVisor syscall test suite —
> the same one Google runs against gVisor — executing live, right here.
> Twenty-eight `getdents` cases in a few seconds. The full suite is six
> hundred twenty-four cases, and it runs the same way: against real Linux
> as ground truth, not against our own assumptions."

*(10:30)*

---

## Act 4 — daVE: a Windows personality with no Wine underneath (10:30–18:00)

**New material — not yet in the automated script.** Driven manually from
the operator console with the single `dave` command, which runs a fixed
battery.

**Timing correction, from the actual recorded take
(`docs/operations/arsenal-footage/dave-cropped.mp4`, 1:37 total):** the
whole battery — hello_syscall through the full Wine `ntdll` conformance
suite (16,126 assertions) through `recon_dave.exe` — runs in under a
minute and a half of real wall-clock time, because passing assertions in
the Wine suite print nothing (only failures do). This is *faster* than a
human can narrate over live, scrolling text. Two ways to handle it when
recording:
  (a) **Pause on stills.** Play the recording, pause it right after each
      `══ … ══` section header appears (the highlight windows below), talk
      over the paused frame, then resume — this is what the shot list below
      assumes.
  (b) **Slow the playback** to 0.5× for this segment only in the edit, and
      narrate over the slowed clip, cutting back to 1× for the final
      title-card summary.
Do not spend audio time waiting for output that has already finished by
the time the sentence lands — check against the real timestamps in
`dave-serial.log` (saved alongside the footage) before recording.

**[OPERATOR]**

> "Everything so far has been Linux. Now the harder problem: Windows.
> The usual path is Wine — reimplement Win32 on top of a real ntdll.dll and
> a real wineserver. We took a different, lower path. We call it daVE, and
> it doesn't run Wine at all. It implements the *bottom* of the Windows
> ABI directly: the raw Nt-star, Zw-star system calls that ntdll.dll itself
> sits on. Anything that speaks that surface runs unmodified — the same
> principle our Linux layer uses one level up, under libc instead of under
> ntdll."

`dave` typed — first highlight window: **hello_syscall.exe / wow32.exe**

> "First, the simplest possible proof of life: a PE binary making a raw
> syscall, and — this one's fun — a 32-bit PE running under our own
> miniature WoW64, widening its nine stack arguments into the same 64-bit
> syscall table a native binary uses."

second highlight window: **whoami.exe (real, unmodified Windows 11 binary)**

> "This next one is not a toy. This is the actual `whoami.exe` from a real
> Windows 11 install — untouched. We load it, and before we let it run and
> fault, we resolve its entire import table against what we've implemented:
> zero of the hundred and twenty-seven Win32 functions it needs are present,
> and we say so, by name. It's honest about what's missing instead of
> silently stubbing it and hoping nobody checks."

third highlight window: **InstallUtil.exe — a real .NET Framework assembly**

> "Same honesty, a stranger format: a genuine .NET Framework 4 assembly.
> We parse its COR20 header, find that its real entry point is a metadata
> token — not a code address at all, because a managed x64 image carries no
> native trampoline — and we correctly decline to run it and say exactly
> why: there's no CLR here. Recognized in full, refused for a stated
> reason."

fourth highlight window: **antivm.exe under three policies**

> "Now a sample that actively checks whether it's being watched — counts
> CPU cores, looks for a debugger port. Same binary, three different
> answers from the host. With no policy, it tells the truth: one core, and
> the sample evades. Under a clean-sandbox policy, and then under a
> honey-environment policy, the host lies convincingly enough that the same
> unmodified binary changes its own mind."

fifth highlight window: **ransom.exe — the tiered-deception payoff, on Windows**

> "And here's where Act one and Windows meet. This is the behavior of a
> market ransomware sample: open, read, transform, overwrite in place,
> rename. Four documents, seeded before the box starts. With no policy, the
> sample's own environment check says one core, and it walks away — the
> documents are untouched. Under the clean-sandbox tier, the exact same
> unmodified binary is deceived into running its payload: all four
// documents get read, encrypted, and renamed. And the provenance graph —
> built without anyone telling it which binary ran or what to look for —
> independently flags the pattern on its own: four objects read and
> overwritten in a tight sequence. Mass encryption, detected structurally,
> not by signature."

**[TITLE CARD — conformance summary, not scrolled live]**

> "We don't just trust our own reading of the Windows ABI. We cross-compile
> Wine's own `ntdll` conformance test suite — the tests Wine's own
> developers use to validate against real Windows — freestanding, against
> nothing but our syscall table, and run the unmodified upstream binaries
> inside daVE. As of tonight: over sixteen thousand real assertions,
> executing to completion, with the honest gap — what still differs from
> real Windows — measured and reported, not hidden. That's a hundred and
> seventy modeled system calls, validated by a suite we didn't write, about
> a system we built from nothing."

*(18:00)*

---

## Close (18:00–19:00)

**[TITLE CARD]**

> "Two guest ABIs — Linux and Windows — on one capability-based host,
> neither one emulated defensively: both hosted faithfully, and both
> checked against ground truth we didn't author ourselves. Containment
> comes from seL4's verified isolation underneath all of it, not from
> either personality's good behavior. Compatibility isn't a detour from
// deception — it's the sharpest instrument we have. Thanks — come find us
> at the table."

*(19:00)*

---

## Shot list → recording checklist

**Status: steps 1–3 are done.** Raw, verified silent footage is checked in
at `docs/operations/arsenal-footage/`:

- `sotos-arsenal-silent-cut.mp4` (4:58) — Acts 1+2+4, concatenated, cropped
  to content and upscaled to 1920x1080 with nearest-neighbor (keeps the
  pixel font crisp).
- `act124-cropped.mp4` / `dave-cropped.mp4` — the two source clips
  separately, in case the cut points need to move.
- The matching serial logs (`arsenal-raw` came from `just demo-auto
  arsenal --res 1920x1080 --display gtk`, a **verified PASS, cero faults**
  run; the daVE segment's serial log is saved next to its clip) — use these
  to find exact in/out timestamps for each line quoted in the script above.

1. **Boot capture, reproducible without root.** This machine's desktop is
   GNOME/Wayland, where plain `ffmpeg -f x11grab` against the real display
   captures solid black (mutter doesn't keep an X11 backing store under
   Wayland). What worked: a **nested X server** (`Xephyr :50 -screen
   1920x1080`), QEMU pointed at it with `GDK_BACKEND=x11 DISPLAY=:50`, and
   `ffmpeg -f x11grab -i :50.0` reading Xephyr's own real backing store.
   None of `ffmpeg`/`Xephyr`/`xdotool`/`piper` needed root: `apt-get
   download <pkg>=<non-ESM-version>` (check `apt-cache madison`, the plain
   `universe` pocket, not `...-security`/ESM) + `dpkg-deb -x` into a local
   prefix + `LD_LIBRARY_PATH` covers it. `xdotool key`/`type` drives F12 and
   keystrokes into the Xephyr-hosted window.
2. **Console scale.** Rebuilt with `cmake -DSOTOS_CONSOLE_SCALE=3 ..` +
   `just build-lean` first — at the default scale the text is small and
   half the 1080p frame is black (documented above in §4b already; this
   confirms it and gives the exact before/after).
3. **Acts 1+2+4:** `GDK_BACKEND=x11 DISPLAY=:50 just demo-auto arsenal
   --res 1920x1080 --display gtk`, with the same-shaped `ffmpeg -f x11grab`
   started a couple seconds earlier so frame 1 is captured. The `arsenal`
   profile (`ACT1 + ACT2_OFFLINE + ACT4`, added to
   `tools/demo/script.py`/`PROFILES` this session) ran **PASS, cero
   faults** twice in a row.
   **Act 4 (daVE):** boot plain (`qemu-system-x86_64 … -display gtk`
   under the same Xephyr display), wait for `canary content active`,
   `xdotool key F12`, `xdotool type dave` + `Return`. The whole battery —
   including the full Wine `ntdll` oracle — finished in **1:37** real time
   (see the timing correction above); the serial log's `══ … ══` section
   headers are the exact cut points for the highlight windows in the
   script.
4. **Next (not done — needs your voice):** record narration reading the
   script above against the real footage (play `sotos-arsenal-silent-cut.mp4`
   as a timing guide; the daVE segment plays back faster than speech, see
   the pause/slow-down note above). A scratch guide track can be
   synthesized with Piper (`en_US-ryan-high`, already fetched — ask if you
   want the guide track regenerated) purely for pacing rehearsal, not for
   the final submission.
5. Mux your voice track over the (possibly re-timed/re-cut) video with
   `ffmpeg -i video.mp4 -i voice.wav -c:v copy -c:a aac -shortest final.mp4`.
6. Generate the SRT from this same script's paragraphs, timed against your
   actual recorded narration (not estimated) — this is the one step that
   has to follow the real voice track, since only that has real timing.
7. Export `sotOs-arsenal-2026.mp4`, H.264 + AAC, 1920x1080, ≤20 min.
