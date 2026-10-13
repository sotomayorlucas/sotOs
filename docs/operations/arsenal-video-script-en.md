# sotOs · Black Hat Arsenal Europe (London, 7–10 Dec 2026) · video script (EN)

Target runtime: **15–20 min**. Narration in English, one paragraph per shot.
Each shot maps to a demo beat `key` from `tools/demo/script.py`, so footage
and narration cannot drift apart: the same rule the Spanish live-demo
script already follows.

Recording convention: **[OPERATOR]** = the F12 privileged console (the
truth). **[ATTACKER]** = the intruder's own shell (the lie).

---

## Which kernel is on screen (read this before recording)

There are two builds of the same demo, and the narration depends on which
one you record. **Only say "seL4" over footage that was recorded on the
seL4 build.**

| | **sotKernel build** | **seL4 build** |
|---|---|---|
| Tree | `sotkernel/native-api` (sotOs-native) | `demo/sel4-arsenal-eu` (worktree `sotOs-sel4`) |
| Kernel | sotKernel, our own capability microkernel | seL4 + three patches of ours (`patches/kernel/`: syscall-trap RSP, Linux-ABI syscall route, NX), debug build |
| `just demo-auto arsenal` | PASS 17/17 (2026-10-12) | PASS 17/17, twice in a row with a clean image (2026-10-13) |
| `sandbox-tells` | **0 tells of 18 checks** | **0 tells of 9 checks** (older detector) |
| daVE (Act 4) | current: Wine's user-mode DLLs on our own ntdll; `whoami.exe` prints the persona user | September state: `whoami.exe` is resolved and honestly refused (missing imports listed); **not re-verified on this build yet** |

Where the narration differs, it is marked **[sotKernel]** / **[seL4]**.
Everything else is identical on both builds.

What we must **not** say:
- "verified" or "proven" about the kernel that is running. The seL4 proof
  is for unmodified seL4 in specific configurations. Our build adds patches
  and debug printing, so the proof does not extend to it. sotKernel is not
  formally verified as a whole.
- "seL4" over sotKernel footage, or "sotKernel" over seL4 footage.
- "no Wine at all" over the sotKernel daVE segment (see Act 4).

---

## 0 · Cold open (0:00–0:45)

**[TITLE CARD, no capture: static slide]**

**[seL4]**
> "This is sotOs. It's a deception host: a server that looks, in every way an
> attacker can check, like a real production machine, and is in fact a
> controlled maze. It runs on seL4, the microkernel best known for its
> machine-checked proof; ours is a patched build, so we lean on seL4's
> design, not on that proof. I'm going to show you three things: an attacker
> who breaks in and never notices they're contained; how we measure that
> they don't notice; and a Windows personality we built from the syscall
> layer up. Everything you're about to see is live, over KVM."

**[sotKernel]**
> "This is sotOs. It's a deception host: a server that looks, in every way an
> attacker can check, like a real production machine, and is in fact a
> controlled maze, running on sotKernel, a small capability microkernel we
> wrote ourselves. I'm going to show you three things: an attacker who breaks
> in and never notices they're contained; how we measure that they don't
> notice; and a Windows personality we built from the syscall layer up.
> Everything you're about to see is live, over KVM."

*(0:45)*

---

## Act 1 · The asymmetry the attacker cannot see (0:45–4:30)

Maps to `ACT1` beats `a1.frame` through `a1.graph`. Same commands, same
expected markers, English narration. The boot now opens with the operator
login and the session wizard (`demo-auto` types them for you); cut that out
of the video, and start on the attacker prompt.

**[ATTACKER shell, prompt visible]**

> "An attacker just got a shell on this box. This is exactly what they see."

`whoami` / `id`: *(a1.whoami, a1.id)*

> "They believe they have a legitimate account. `id` confirms it: uid, gid,
> groups, all internally consistent, nothing to trip a script that checks
> for a honeypot."

`uname -a`: *(a1.uname)*

> "A believable Alpine Linux persona. Nothing here tells them this isn't
> Linux at all."

`cat /etc/passwd`: *(a1.passwd)*

> "Accounts that look real: a backup service, an ops engineer. This is
> where reconnaissance usually starts."

`cat /tmp/honey-aws-creds`: *(a1.canary)*

> "And there's the bait. Those AWS keys are synthetic, planted specifically
> so an intruder who reads them just told us their intent. Reading this file
> silently tripped a tripwire."

`echo pwned >> /etc/passwd`: *(a1.persist)*

> "Now they try to persist. Watch closely: no error comes back. Returning an
> error here would be the tell; it would tell them they're contained."

`cat /etc/passwd` again: *(a1.recheck)*

> "They even see their own line: the write landed in their session layer.
> The real file underneath was never touched, and the change won't survive
> the session."

**[F12 → OPERATOR view]**: *(a1.flip)*

> "Same machine. One key. This is the truth."

`list`: *(a1.list)*

> "The attacker was never on the host. Their shell was a sotBox, an
> isolated capability domain, in Tier 2. (`list` shows it EXITED: F12 tore
> the attacker's shell down to bring up this console.)"

`anomaly-log`: *(a1.anomaly)*

> "Here's the canary they touched, and the write that got silently
> contained, logged the instant it happened."

`sottrace graph`: *(a1.graph)*

> "And their exact reads and writes, as a provenance graph, recorded from
> outside their own address space. If that process calls `ptrace` on
> itself, it gets told: nobody's watching."

*(4:30)*

---

## Act 2 · The decoy is not hollow (4:30–6:30)

Maps to `ACT2_OFFLINE` (no network dependency, so the recording never
stalls on venue wifi).

**[OPERATOR]**

> "A decoy is supposed to be hollow. This one isn't."

`gnu`: *(a2.gnu)*

> "Real GNU coreutils, grep, and sed, not busybox's, executing on top of
> the microkernel. No network, no graphics: this is genuine software
> running, not a facade painted over a stub."

*(6:30)*

---

## Act 3 · Measuring what the attacker can't see (6:30–10:30)

Maps to `ACT4`. This answers the question everyone asks after Act 1: *how
do you know they don't notice?*

**[OPERATOR]**

> "Act one showed an attacker contained without noticing. The obvious next
> question is: how do we know they don't notice? Here are the numbers."

`sandbox-tells`: *(a4.tells)*

**[sotKernel]**
> "Eighteen checks an evasive sample runs before deciding whether to
> detonate: does sleep actually take real time, do two different files agree
> on how much RAM exists, is an unreadable page really unreadable. A real
> Linux box scores zero. This one scores zero. And we calibrated the
> detector against a real host first: when it accuses real Linux, the bug
> is in the detector."

**[seL4]**: same paragraph, but say **"Nine checks"**. The seL4 build
carries the older detector; check the `de N comprobaciones` line in the
take's serial and say that number.

`antidbg`: *(a4.capinv)*

> "A process asking if it's being observed. `ptrace` tells it no, and its
> `TracerPid` reads zero. And when its box dies, the invariants from our
> formal model of capability lifecycles are checked on the real run: every
> capability handed out comes back, none gets invoked after death, none is
> orphaned."

(This is a runtime check of the model's invariants on one real lifecycle.
Don't call it a proof.)

`syscalltest GetdentsTest*`: *(a4.oracle)*

> "And this is the oracle itself: the actual gVisor syscall test suite, the
> same one Google runs against gVisor, executing live, right here.
> Twenty-eight `getdents` cases in a few seconds. The full suite is six
> hundred twenty-four cases, and it runs the same way: against real Linux
> as ground truth, not against our own assumptions."

*(10:30)*

---

## Act 4 · daVE: a Windows personality from the syscall layer up (10:30–18:00)

**Not in the automated script.** Driven manually from the operator console
with the `dave` command, which runs a fixed battery. Run it on the build
you're recording, and pick the highlight windows from that take's serial
(the `══ … ══` section headers are the cut points). The battery finishes
faster than anyone can narrate, so either pause on stills after each header
or slow the segment to 0.5× in the edit.

Windows binaries from Microsoft (`whoami.exe`, `InstallUtil.exe`) are only
staged into `build/` by `tools/dave-stage-winbins.sh`. Showing them run on
screen is fine; never publish the files themselves.

**[OPERATOR]**

**[sotKernel]**
> "Everything so far has been Linux. Now Windows. The usual path is Wine, a
> reimplementation of Win32 sitting on Wine's own ntdll and a wineserver
> process. We went one layer lower. daVE implements the bottom of the
> Windows ABI itself, the raw Nt and Zw system calls that ntdll sits on,
> and it synthesizes its own ntdll. On top of that, the upper DLLs, like
> kernelbase and advapi32, are Wine's builds, unmodified. There is no Wine
> ntdll and no wineserver here: every system call lands in our code."

**[seL4]**
> "Everything so far has been Linux. Now Windows. The usual path is Wine, a
> reimplementation of Win32 on top of a real ntdll and a wineserver. We
> took a lower path. We call it daVE, and it implements the bottom of the
> Windows ABI directly: the raw Nt and Zw system calls that ntdll itself
> sits on. Anything that speaks that surface runs unmodified, the same idea
> our Linux layer uses one level up, under libc."

first highlight: **hello_syscall.exe / wow32.exe**

> "First, the simplest proof of life: a PE binary making a raw syscall.
> And a 32-bit PE running under our own miniature WoW64, widening its stack
> arguments into the same 64-bit syscall table a native binary uses."

second highlight: **whoami.exe (the real, unmodified Windows 11 binary)**

**[sotKernel]**
> "This one is not a toy. This is the actual `whoami.exe` from a Windows 11
> install, untouched. It loads, resolves every import against our ntdll and
> the DLLs above it, and prints a user, and that user isn't hardcoded: it
> comes from the Windows persona this box is wearing, the same way the Linux
> side's identity comes from its persona."

(Say the exact `host\user` it printed in the take; with `win-desk-01` it is
`desktop-7qk2m1r\mariana`.)

**[seL4]**
> "This next one is not a toy. This is the actual `whoami.exe` from a real
> Windows 11 install, untouched. Before we let it run and fault, we resolve
> its whole import table against what we've implemented, and we say what's
> missing, by name. It's honest about the gap instead of stubbing it
> silently and hoping nobody checks."

(Say the count of missing imports the take actually prints. The September
take said 127 of 127.)

third highlight: **InstallUtil.exe, a real .NET Framework assembly**

> "Same honesty, stranger format: a genuine .NET Framework 4 assembly. We
> parse its COR20 header and find that its entry point is a metadata token,
> not a code address, because a managed x64 image carries no native
> trampoline. We decline to run it and say exactly why: there's no CLR
> here. Recognized in full, refused for a stated reason."

fourth highlight: **antivm.exe under three policies**

> "Now a sample that actively checks whether it's being watched: it counts
> CPU cores and looks for a debugger port. Same binary, three different
> answers from the host. With no policy, it gets the truth and evades. Under
> a clean-sandbox policy, and then under a honey-environment policy, the
> host answers convincingly enough that the same unmodified binary changes
> its own mind."

fifth highlight: **ransom.exe, the tiered-deception payoff on Windows**

> "Here's where Act one and Windows meet. This sample behaves like market
> ransomware: open, read, transform, overwrite in place, rename. Four
> documents are seeded before the box starts. With no policy, the sample's
> environment check fails and it walks away; the documents are untouched.
> Under the clean-sandbox tier, the same unmodified binary is deceived into
> running its payload: all four documents get read, encrypted, and renamed.
> And the provenance graph, which nobody told what binary ran or what to
> look for, flags the pattern on its own: four objects read and overwritten
> in a tight sequence. Mass encryption, detected structurally, not by
> signature."

**[TITLE CARD: conformance summary, not scrolled live]**

> "We don't just trust our own reading of the Windows ABI. We cross-compile
> Wine's own `ntdll` conformance tests, the tests Wine's developers use to
> check themselves against real Windows, and run the unmodified test
> binaries inside daVE. Thousands of real assertions run to completion, and
> the gap, what still differs from real Windows, is measured and reported,
> not hidden."

(Put the exact assertion count and the number of modeled system calls from
the take on the card. The September figures, 16,126 assertions and 170
syscalls, are not current for the sotKernel build.)

*(18:00)*

---

## Close (18:00–19:00)

**[TITLE CARD]**

**[seL4]**
> "Two guest ABIs, Linux and Windows, on one capability-based host. Neither
> is emulated defensively: both are hosted faithfully, and both are checked
> against ground truth we didn't write ourselves. Containment comes from
> capabilities, enforced by seL4 underneath both personalities, not from
> either personality's good behavior. Compatibility isn't a detour from
> deception; it's the sharpest instrument we have. Thanks, and come find us
> at the table."

**[sotKernel]**: same paragraph, with "enforced by our own microkernel
underneath both personalities".

*(19:00)*

---

## Footage status (2026-10-13)

The silent cut from 2026-09-23
(`sotOs-private/docs/operations/arsenal-footage/sotos-arsenal-silent-cut.mp4`)
**is stale. Re-record it.**
- It predates the operator login and wizard at boot.
- It predates the fixes that make `a1.recheck` and `a4.tells` pass on seL4.
- It shows the September daVE.
- No serial log was kept with it, so which kernel it shows can't be
  confirmed from the file. It was probably seL4 (it was recorded before
  sotKernel replaced seL4 on main on 2026-10-01), but don't narrate it as
  either one.

## Recording checklist

1. **Pick the build and keep it fixed for the whole take.**
   - sotKernel: `cd sotOs-native && just build`.
   - seL4: `cd sotOs-sel4 && just build`. Start from a clean image first:
     move `build/images/sotfs.img` aside, don't delete it. The image is not
     rebuilt by `just build`, and files from earlier runs break
     `a1.recheck`.
   - Both builds need `build/gvisor-syscalls.bin`. There is a copy in
     `sotOs-private/build-sel4-archive/`; despite the name, that directory
     is not seL4.
2. **Capture, without root.** Run a nested X server (`Xephyr :50 -screen
   1920x1080`). Point QEMU at it with `GDK_BACKEND=x11 DISPLAY=:50`, and run
   `ffmpeg -f x11grab -i :50.0`. Plain x11grab on GNOME/Wayland captures
   black.
3. **Console scale.** Run `cmake -DSOTOS_CONSOLE_SCALE=3 ..` and then
   `just build-lean` before recording.
4. **Acts 1–3:** run `GDK_BACKEND=x11 DISPLAY=:50 just demo-auto arsenal
   --res 1920x1080 --display gtk`.
   - Start ffmpeg two seconds earlier.
   - `demo-auto` types the operator password (`SOTOS_OP_PW`, default
     `sotdeception`) and walks through the wizard.
   - Keep the take only if the verdict is **PASS**.
   - The `code=139` note at the end is the intentional W^X probe child, not
     a failure.
   - Save the take's `evidence/demo/auto-*/serial.log` next to the clip.
5. **Act 4 (daVE):**
   - Boot the same build under the same display and wait for
     `OPERATOR CONSOLE`.
   - Run `xdotool type dave` and `Return`.
   - Save the serial and use its section headers as cut points.
6. **Before recording any voice,** fill in every number in parentheses
   above from that take's serial: tells, missing imports, assertion count,
   syscall count.
7. **Voice:** your own voice, read against the footage. Piper
   (`en_US-ryan-high`) is only for pacing rehearsal.
8. **Mux:** `ffmpeg -i video.mp4 -i voice.wav -c:v copy -c:a aac -shortest
   final.mp4`.
9. **SRT:** time it against the real voice track, not estimates.
10. **Export:** `sotOs-arsenal-2026.mp4`, H.264 + AAC, 1920x1080, 20 min or
    less.
