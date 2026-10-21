# sotOs · Black Hat Arsenal Europe 2026 (London) · demo video script (EN)

Black Hat asks every Arsenal presenter for a **10–20 minute** recording that
(1) introduces the presenter and their background, (2) explains the research
and what led to the tool, and (3) introduces the tool and walks through its core
functionality. Deadline: **December 1, 2026**. Target runtime here: **~15 min**.

Narration is first person, in Lucas's own voice (a synthesized guide track is
fine for rehearsal, not for the submission). `[SLIDE n]` is slide n of the deck
built on the official Black Hat Europe 2026 speaker template (slide 1 is the Arsenal cover, which opens the video); `[FOOTAGE]`
refers to the current seL4 take:

- `docs/operations/arsenal-footage/2026-10-21-sel4/sel4-showcase-net-en.mp4`
  (5:40, profile `showcase-net`, 56/56 beats PASS, zero host faults, seL4
  7bc51cc0). Its serial and per-beat report are in
  `evidence/demo/auto-20261021-042426/`.
- Act 3c (the next host): `docs/operations/arsenal-footage/2026-10-21-sel4/sel4-pivot-en.mp4`
  (profile `pivot`, recorded on its own).
- Act 5 (daVE, Windows):
  `docs/operations/arsenal-footage/2026-10-21-sel4/sel4-dave-en.mp4` (0:37,
  profile `dave` = `dave demo` on the operator console, PASS, zero host
  faults; serial in `evidence/demo/auto-20261021-155534/`).  It opens on the
  deception session setup (the list of lies the operator can switch on) and
  ends on the `dave demo` screen.

Rules for every line below (they are not style, they are what we can defend
at the table):

- Say **seL4** only over footage that really runs seL4 (both takes above do).
- The kernel is **seL4 13.0.0 plus six sotOs patches**. That is *not* the
  formally verified build. Never say "verified", "proven" or
  "machine-checked" about what runs here.
- daVE implements the NT system-call layer itself; above it, Wine's user-mode
  DLLs provide Win32. Never say "without Wine".
- Every number quoted is measured on the seL4 tree; the source is noted next
  to it.

The beats in the footage advance faster than speech (most markers land in
0.3 s). Edit with **freeze frames**: hold the frame where the command's output
is complete, narrate, resume. `beat` keys refer to `tools/demo/script.py`.

---

## 0 · Cold open (0:00–0:30)

**[SLIDE 2 — title]**

> "An attacker gets a shell. They look around, they read the credentials we
> left for them, they install their tools from the real internet, they try to
> persist. Everything works. And none of it ever touched the host — because
> for them, there is no host. This is sotOs."

---

## 1 · Who we are (0:30–1:45)

**[SLIDE 3 — speakers: Lucas Sotomayor, Diego Staino]**

Two presenters. Each introduces himself in his own voice.

**LUCAS:**

> "I'm Lucas Sotomayor. I'm a Computer Science student and a cybersecurity
> researcher at BASE4. I started out at a startup doing security for OT and
> industrial IoT, and these days my research is broader: blue team and purple
> team work, mostly cyber deception and threat hunting."

> *(Optional, in your own words:)* "In OT you often can't put an agent on the
> device you care about. Deception was one of the few ways to see an intruder
> at all — and that's where my interest in decoys started."

**DIEGO:**

> "I'm Diego Staino, from BASE4. *(role and background: to be filled in by
> Diego)*"

Suggested split for the rest (adjust freely): Diego narrates §2, the
research and the measurements; Lucas narrates §3, the live walkthrough; §4
and §5 are one each.

---

## 2 · The research: why decoys get caught (1:30–5:00)

**[SLIDE 4 — key statement]** *"A decoy is only as good as the first check it fails."*

> "Deception works on one condition: the attacker has to believe it. And
> attackers check."

**[SLIDE 5 — two kinds of decoys, two ways to fail]**

> "Low-interaction honeypots emulate a handful of commands. They break the
> first time someone presses Ctrl-C, opens an editor, or installs a package.
> High-interaction honeypots are real machines, usually VMs. They behave
> perfectly — but now the attacker really owns a real system, and the VM
> gives itself away: the DMI strings say QEMU, the MAC address has QEMU's
> vendor prefix, the CPU says there's a hypervisor. Evasive malware runs
> exactly those checks before it decides to detonate."

**[SLIDE 6 — the question]** *"What if compatibility were the deception?"*

> "So the question behind sotOs was: can we give the attacker a system that
> behaves like real Linux — real binaries, real package managers, a real
> terminal — while every single thing they do is answered by a layer we
> control, on a microkernel where their process never had access to the host
> in the first place? And then, instead of trusting our own eyes, can we
> *measure* how close to real Linux it is?"

**[SLIDE 7 — architecture]**

> "Here's the shape of it. At the bottom is seL4 — version 13.0.0 with six
> patches of ours, so this is not the formally verified build, and we don't
> claim the proof covers it. We use seL4 for its capability model: a process
> can only touch what it was explicitly handed. Above it runs one root task,
> orch. When an attacker's process makes a Linux system call, the kernel
> delivers it to orch, and orch answers it: our Linux ABI layer, lucAs. Each
> attacker session lives in a sotBox, an isolated capability domain, with its
> own copy-on-write view of the filesystem. Writes land in the session's
> layer; the real image underneath never changes. And because every syscall
> passes through orch, every action is telemetry — recorded from outside the
> attacker's address space."

> "On top of that sit personas: a believable Alpine production database server
> for Linux, and a Windows desktop for daVE, our Windows layer, which we'll
> show at the end."

**[SLIDE 8 — how we measure]**

> "Fidelity isn't an opinion, so we measure it against ground truth we didn't
> write. A differential probe runs the same static binary on real Linux and
> inside the decoy and compares the answers: seventy cases, all identical to
> Linux. A sandbox-tells battery runs eighteen checks that evasive samples
> use; real Linux scores zero, and so does sotOs. Google's gVisor syscall test
> suite runs inside the decoy as an oracle. And a pentest gate attacks the
> containment itself: twenty-seven checks, all held."

*(Sources: `just test-lucas-abi-probe` → 70 identical, 2026-10-21;
`sandbox-tells` → "0 TELLS of 18 checks · same verdict as real Linux" in the
footage serial; `just test-lucas-pentest` → 27/27.)*

---

## 3 · The tool, live (5:00–13:30)

**[SLIDE 9 — the walkthrough]** (acts 1–5, one line each)

> "Let's watch it. Everything you'll see runs on seL4, in QEMU with KVM, on
> this laptop. Two views: the attacker's shell, which is the lie, and the
> operator console, F12, which is the truth."

### Act 1 — the asymmetry the attacker can't see (~2:00)

**[FOOTAGE · beats `a1.frame` … `a1.graph`]**

- `whoami`, `id` — freeze on `id`:
  > "They believe they have a legitimate account. uid, gid, groups — all
  > consistent."
- `uname -a` — "A believable Alpine server. Nothing says this isn't Linux."
- `cat /etc/passwd` — "Accounts that look real: a backup service, an ops
  engineer."
- `cat /tmp/honey-aws-creds` — freeze:
  > "And they take the bait. Those AWS keys are synthetic. Reading them just
  > told us their intent."
- `echo pwned >> /etc/passwd`, then `cat /etc/passwd` — freeze on their line:
  > "They try to persist. No error comes back — an error would be the tell.
  > They even see their own line. But the write landed in their session layer;
  > the real file was never touched."
- **F12** — "Same machine. One key. This is the truth."
- `list` — "They were never on the host. Their shell is a sotBox, in tier 2."
- `anomaly-log` — freeze on the table:
  > "The canary they read, and the write that was contained, logged the moment
  > it happened."
- `sottrace graph` — "Their reads and writes as a provenance graph. And if
  that process asks ptrace whether it's being watched, it's told: nobody is."

### Act 2 — the decoy is not hollow (~0:30)

**[FOOTAGE · `a2.gnu`]**

> "Real GNU coreutils, grep and sed — not busybox's — running on the
> microkernel. Software actually running, not a facade."

### Act 3 — hands on the keyboard (~2:00)

**[FOOTAGE · act 3 beats, from the `ACT 3` banner]**

> "Most decoys break the moment someone actually types. So let's type."

- `ping 8.8.8.8` + Ctrl-C — "A ping that would run forever stops with Ctrl-C,
  statistics and all."
- `sleep 600` + Ctrl-C, `echo exit=$?` — "Ctrl-C reaches the foreground
  process group, and the shell sees exit status 130, exactly as on Linux."
- `read`, `cat > /tmp/notes.txt` + Ctrl-D — "Line input, echo, end-of-file."
- `vi`, `top` — "A full-screen editor, and when it quits, their screen comes
  back. top, live."
- `python3` — "A real CPython, with line editing. It sees the persona's
  hostname. Ctrl-C is a KeyboardInterrupt, Ctrl-D leaves."
- `yes > /dev/null` + Ctrl-C — "Even a process spinning flat out stops."
- operator `anomaly-log` — "And on the operator side, all of it is on the
  record — including the file they wrote: a contained write."

### Act 3b — the internet is real (~2:00)

**[FOOTAGE · from the `ACT 3b` banner]**

> "Now with egress on. From here, everything goes out to the real internet."

- `curl -sI https://www.google.com` — "TLS to Google, through the decoy's own
  TCP stack."
- `apk update`, `apk add jq`, `jq` — "The real Alpine repository, a real
  install, and the binary they just downloaded runs as itself."
- `pip3 install six` + import — "PyPI works too."
- `ssh git@github.com` — "Real SSH to GitHub. The server answers, and it
  doesn't know their key."
- `python3 -m http.server` + `curl 127.0.0.1:8000` — "Their own web server
  in the background, and loopback works like on any Linux host."
- operator view — "Every one of those connections was recorded on the
  operator side."

> *(Say once, here:)* "Egress is a deployment decision: on, guarded, or off.
> For this recording it's on."

### Act 3c — the next host (~2:00)

**[FOOTAGE · Act 3c take, beats `a3p.*`]**

- banner — "Attackers don't stay on the first box. Here's where this one goes
  next."
- `grep ssh /root/.ash_history` — freeze on `ssh deploy@10.0.4.12`:
  > "The root's shell history names the next host."
- `ssh deploy@10.0.4.12` — "They follow it, and they're in."
- `hostname; id; uname -a` — freeze:
  > "A different machine: another hostname, a Debian kernel, and the user they
  > logged in as — deploy, not root."
- `head -2 /etc/os-release` — "Debian, not Alpine. Every identity surface moved
  together."
- `cut -d' ' -f1-2 ~/.ssh/known_hosts` — "And this host points further in."
- `exit`, `hostname` — "Exit, and they're back where they started, as root
  again."
- operator `anomaly-log` — "On the operator side, the pivot is on the record.
  And there was no second machine: the same box changed persona — no new VM,
  not a single packet."

### Act 4 — what an evasive binary asks (~1:00)

**[FOOTAGE · `a4.tells`, `a4.capinv`, `a4.oracle`]**

- `sandbox-tells` — freeze on "0 TELLS of 18 checks":
  > "Eighteen checks an evasive sample runs before it detonates: does sleep
  > take real time, do two files agree on how much RAM there is, does CPUID
  > name the same processor as /proc/cpuinfo. Real Linux scores zero. sotOs
  > scores zero."
- `antidbg` — "A process asking if it's being observed: ptrace says no,
  TracerPid is zero. And when its box dies, the invariants from our formal
  model are checked on the real run: every capability handed out comes back,
  none is used after death, none is orphaned."
- `syscalltest GetdentsTest*` — "And this is the oracle itself: gVisor's own
  syscall tests, running inside the decoy. Twenty-eight getdents cases, live."

### Act 5 — Windows: daVE (~1:30)

**[FOOTAGE · Act 5 take, first seconds: the deception session setup]**

> "Before a session starts, the operator picks which lies this machine tells:
> hide the debugger, look like ordinary hardware, keep every clock telling the
> same story, hide the VM in the registry and on disk. Each one is a separate,
> audited lie."

**[FOOTAGE · `dave demo`; freeze on each section as it lands]**

> "Everything so far was Linux. daVE is the same idea for Windows. It
> implements the NT system-call layer itself — the Nt and Zw calls that
> ntdll sits on — and Wine's user-mode DLLs run on top of it. No Windows
> kernel and no Linux kernel underneath: the same capability boxes, the same
> operator."

- `[1/4] whoami.exe` — freeze on `win> desktop-7qk2m1r\mariana`:
  > "This is the real whoami.exe from Windows 11, unmodified. It asks who it
  > is, and the answer — the machine and the user — comes from the Windows
  > persona we configured."
- `[2/4] evadeprobe.exe` — freeze on `25/25`:
  > "An evasive sample's checklist: debugger, uptime, CPU, RAM, disk, user
  > and machine names, timezone, sleep timing, analysis tools, VM and Wine
  > traces. Under the clean-sandbox policy, all twenty-five answers look like
  > an ordinary desktop."
- `[3/4] antivm.exe` — freeze on the three verdicts:
  > "The same binary, three times. Told the truth, it sees one CPU and
  > evades. Under the clean-sandbox policy, it runs its payload. Under the
  > honey policy, the host shows it a debugger, and it evades again. The
  > bytes never change; only daVE's answers do."
- `[4/4] ransom.exe` — freeze on `MASS ENCRYPTION flagged`:
  > "And a ransomware sample against four seeded documents. With no policy,
  > it decides the environment is suspicious and leaves without touching
  > anything — which is exactly why an honest sandbox never sees the payload.
  > Under the clean-sandbox policy, it reads, overwrites and renames all
  > four. And the provenance graph flags mass encryption on its own — no
  > signature, no binary name, just the pattern."
- last line — "Every box contained, and the host untouched."

---

## 4 · Limits, honestly (13:30–14:30)

**[SLIDE 10 — what it doesn't do]**

> "A few things we want to be upfront about. The kernel is seL4 with our
> patches, not the verified build. Each decoy is designed around one virtual
> CPU. Windows coverage is partial, and we report what's missing rather than
> faking it. And telling a human from an AI agent by typing rhythm is
> evadable — we measured that ourselves, and an agent that imitates a human
> gets through."

---

## 5 · Close (14:30–15:00)

**[SLIDE 11 — close]**

> "Compatibility isn't a detour from deception — it's the sharpest tool it
> has. The better the decoy behaves, the longer the attacker stays, and the
> more we learn. Come find us at the Arsenal table in London — bring the
> command you think will break it."

---

## Recording and edit checklist

1. **Footage.** Acts 1–4 and Act 5: the two 2026-10-21 takes above. To
   re-record Act 5: `tools/demo/record.sh dave <out.mp4>` on seL4 (one VM:
   check `free -m` first).
2. **Slides.** Export the deck to 1920×1080 PNGs, one per `[SLIDE n]`.
3. **Voice.** Record each section separately (WAV, quiet room). Read the lines
   above; adjust wording to your own voice, not the facts.
4. **Edit.** Slides + footage on one timeline, freeze frames where marked,
   voice on top. `ffmpeg` is enough; a scratch timeline is in the session
   scratchpad if useful.
5. **Subtitles.** Generate the SRT from the final voice track (real timing,
   not estimated).
6. **Export.** H.264 + AAC, 1920×1080, between 10 and 20 minutes. Upload
   before **Dec 1, 2026**.
