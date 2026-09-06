# sotOs — Cinematic Storyboard (CFP / exec deck)

Four captured frames that tell the whole story in order: **deception → real
Linux host → Windows PE**. Each frame below has the image, the on-screen caption,
and the spoken line. All captures are real screenshots of the running system
(`tools/cine-capture.sh`), 0 host faults. Graphical eye-candy (GTK/Doom) is a
live-window capture — see the last section.

> One sentence for the whole deck: *"Same machine, two realities — it contains an
> attacker AND runs real off-the-shelf Linux and Windows software, on seL4."*

---

## Frame 1 — The attacker  ·  `docs/assets/cine/01-attacker-recon.png`

**On-screen caption:** *"An attacker has a root shell. This is what they see."*

The intruder runs recon — `whoami` → admin, `id`, `uname -a` (a believable
Alpine 6.6 host), `cat /etc/passwd` (root / admin / a "Backup Service" / an
"OpsEng"), and takes the bait: `cat /tmp/honey-aws-creds` →

```
# SOTOS CANARY - FAKE tripwire credentials - NOT real secrets
aws_access_key_id     = AKIAFAKECANARY0SOTOS
aws_secret_access_key = FAKEcanary/sotOsTripwire/notARealSecret00
```

**Spoken:** *"To the attacker it's a normal Linux box with juicy AWS keys. Every
one of those is synthetic — and reading them just tripped a tripwire."*

---

## Frame 2 — The operator's truth view  ·  `docs/assets/cine/02-operator-truth.png`

**On-screen caption:** *"Same machine. Press F12. Here's the truth."*

The OPERATOR CONSOLE — *"the TRUTH view (deception is off)"*. `list` shows the
attacker is a single **sandboxed sotbox, Tier-2** (contained), not a real shell.
`anomaly-log` shows the events the attacker generated — including the canary read.

**Spoken:** *"The attacker isn't on the host. They're in a contained sandbox. We
watched the canary fire. The real machine was never touched. That asymmetry —
attacker reality vs operator reality — is what sotOs is."*

---

## Frame 3 — A real Linux host  ·  `docs/assets/cine/03-pip-pypi.png`

**On-screen caption:** *"A decoy is hollow. This one runs real software."*

From the operator's trusted shell: real **CPython 3.12** runs `pip install six`
**from PyPI**, over a verified TLS 1.3 egress with a real CA bundle →
`Successfully installed six-1.17.0` · `PIP_FULL_OK six 1.17.0`.

**Spoken:** *"This is not a mock-up. The Linux ABI, DNS, a verified TLS egress,
a writable filesystem, and CPython + pip — all real, all working together. A
honeypot that's also a genuine host is a different kind of trap."*

---

## Frame 4 — Real graphics: DOOM  ·  `docs/assets/cine/05-doom.png`

**On-screen caption:** *"It runs real graphical software too."*

The iconic **DOOM** title screen — pixel-perfect, full color — rendered by the
real engine and presented to the framebuffer on the from-scratch microkernel.

**Spoken:** *"This isn't a terminal trick. Real graphical software runs here —
the DOOM engine, drawing to the framebuffer. GTK3 Linux apps run the same way
over our Wayland compositor."*

> Drop a live GTK3-window shot beside this if you have one (see last section).

---

## Frame 5 — A Windows PE  ·  `docs/assets/cine/04-wine-crt.png`

**On-screen caption:** *"…and it runs Windows binaries too."*

One frame, the whole second half: the pip-from-PyPI success **and** a real
Windows PE under Wine — `wine hello_crt.exe`, a normal mingw binary that links
the C runtime (`msvcrt`) → the money line at the bottom:

```
hello from msvcrt printf on sotOs (malloc=0x41091ef0)
```

**Spoken:** *"Real Linux software from the internet, and an unmodified Windows
executable with a C runtime — printf, malloc, the works — all inside a
controlled reality on a from-scratch microkernel. Zero host faults."*

---

## The closer (one slide, no image)

> **Linux ABI · verified TLS egress · pip-from-PyPI · real git/dpkg · GTK & DOOM
> over Wayland · Windows PEs under Wine — and an attacker boxed in Tier-2 the
> whole time. On seL4. No special cases.**

---

## A note on the graphical captures

DOOM (Frame 4) captures cleanly headless: the `doom` /dev/fb0 path blits each
frame into the scanout AND does a full `gpu_flush` per frame, so `screendump`
catches it. `tools/cine-capture.sh` grabs it via `doom`.

GTK3 renders over the **Wayland** path, which does NOT `gpu_flush` headless (the
compositor's render only reaches the host scanout when the mouse cursor or
console flushes it — which happens in the live window via pointer motion, but
not headless). So for a GTK-window shot, grab it live:

```bash
./demo.sh                # opens the QEMU window
# F12 → operator console, then:
gtk3-demo                # a real Alpine GTK3 window draws — screenshot it
```
Use your OS screenshot tool on the QEMU window. Drop it beside the DOOM frame.

## Regenerate the text frames
```bash
./demo.sh --check        # ensure the image is built + Wine staged
tools/cine-capture.sh    # ~12 min · writes docs/assets/cine/0[1-4]-*.png
```
Network frame (pip) needs live internet. If a frame is off, re-run — the text
frames are deterministic once the demos complete.
