# sotOs — Guided Demo (10–12 min · 3 acts)

A live, operator-driven demo. The **narrative** is the point: same machine, two
realities. Act 1 sells *why* (deception). Act 2 proves it's *not a mock-up* (a
real Linux host). Act 3 is the *flex* (real graphics + a Windows PE). Order
matters — start with the attacker/operator asymmetry and everything after is
framed as "running real software inside a controlled reality."

> Everything below is **off-the-shelf software, unmodified, 0 host faults.**

---

## 0 · Setup (do this BEFORE the audience is watching)

```bash
./demo.sh            # preflight: builds if needed, stages Wine, launches the window
```

`demo.sh` opens a QEMU **window** (virtio-gpu). It boots into the **attacker's
canary shell**. SSH is forwarded on **:18022**, HTTP/HTTPS on :18080/:18443.

**Two-screen (cinematic) option:** keep the window as the **operator** screen and
drive the attacker from a second terminal over SSH (Act 1 note below).

**Warm-up (recommended):** the network steps (pip) are the slowest + riskiest
live. Either rehearse once so the PyPI DNS/TLS path is warm, or use the `six`
fallback (1 package) instead of `requests` (5 packages). See timings per step.

Keys: **F12** toggles the window between the **attacker canary shell** and the
**operator console (the truth view)**. `Ctrl-A X` in the launching terminal kills QEMU.

---

## ACT 1 — Deception / cyber-defense  (~3 min) · *sells the purpose*

**Frame:** "An attacker just landed a shell on this host. Watch what they see —
then watch what's actually happening."

### 1a · The attacker (window's canary shell, or `ssh root@localhost -p 18022`)

| Type | Expected | Note |
|---|---|---|
| `whoami` | `root` | they think they're root |
| `id` | `uid=0(root) gid=0(root) …` | |
| `uname -a` | `Linux alpine-host …` | believable persona |
| `cat /etc/passwd` | `root:…/bin/ash` + `lucas:…` | real-looking users |
| `cat /honey-aws-creds` | `aws_access_key_id = AKIAFAKECANARY0SOTOS` | **the bait — a canary tripwire** |
| `ls -la /` ; `ps` | a believable tree / process list | recon looks normal |
| `echo 'pwned' >> /etc/passwd` | (write does NOT persist) | **persistence attempt** |
| `cat /etc/passwd` | unchanged — no `pwned` | the host was never touched |

> SSH note: the first 2 logins are rejected, the 3rd succeeds (looks like a weak
> password) — credential capture is logged operator-side. Use
> `sshpass -p x ssh -o StrictHostKeyChecking=no root@localhost -p 18022` or just
> drive the canary shell in the window (simpler, no auth dance).

### 1b · The operator (press **F12** → truth view)

| Type | Shows |
|---|---|
| `list` | the attacker is a **sandboxed Tier-2 sotbox** — not a real shell |
| `anomaly-log` | the **canary read** (AWS-creds tripwire) + the contained write |
| `sottrace graph` | the attacker's exact file reads as a provenance graph |
| `watch` *(optional)* | **live deception monitor** — the attacker's actions in real time. F12 to exit `watch`. |

**Punchline:** "Canary read, synthetic credentials, persistence contained,
attacker boxed in Tier-2 — **the real host was never touched.**"

---

## ACT 2 — A real, usable Linux host  (~4 min) · *proves it's not a mock-up*

**Frame:** "A honeypot is supposed to be a hollow shell. Watch this one do
something no decoy can fake."

Still in the **operator console** (F12 from the canary shell), type:

```
shell --trusted
```
→ an operator busybox shell at **Tier-0e with REAL internet**. Inside it:

| Type | Expected | Time |
|---|---|---|
| `python3 -c "import sys; print('Python on sotOs', sys.version.split()[0])"` | `Python on sotOs 3.12.13` | ~5–10 s (heavy load) |
| `python3 -c "import socket,ssl; c=ssl.create_default_context(); s=c.wrap_socket(socket.create_connection(('example.com',443)),server_hostname='example.com'); s.sendall(b'GET / HTTP/1.0\r\nHost: example.com\r\n\r\n'); print(s.recv(120).split(b'\r\n')[0])` | `b'HTTP/1.0 200 OK'` | ~10 s · **real verified TLS 1.3 to the internet** |
| `pip install six` | `Successfully installed six-1.17.0` | **~2–3 min** (PyPI over the slow egress) |
| `python3 -c "import six; print('six', six.__version__)"` | `six 1.17.0` | ~5 s |
| `exit` | back to the operator console | |

> **Timing fallback:** `pip install six` (1 pkg) is the reliable choice. The
> bigger flex `pip install requests -t /tmp/sp` (5 deps) is **~5–8 min** —
> only do it if you pre-warmed it or have time. If pip stalls, fall back to the
> verified-TLS one-liner above (that alone proves the egress stack).
> Alternative pre-scripted, ~2–3 min reliable: type `egress-pip` at the operator
> console (runs `pip install six` from PyPI with progress).

**Other "real Linux" hits (pick 1 if time):** `gitdemo` (real git init/commit/log)
· `dpkg-install` (`dpkg -i` + runs a real postinst) · `gnu` (GNU coreutils/grep/sed).

**Punchline:** "Linux ABI, DNS, a verified TLS 1.3 egress with a real CA bundle,
a writable filesystem, and CPython + pip — all working together. This is a real
host that also happens to deceive."

---

## ACT 3 — Visual compat + Windows  (~3–4 min) · *the flex*

**Frame:** "And it runs real graphical apps — Linux and Windows — on a from-
scratch microkernel."

At the **operator console**, one at a time (each renders in the window):

| Type | Shows | Time |
|---|---|---|
| `gtk3-demo` | the **unmodified Alpine GTK3 demo** — a real decorated window over our Wayland compositor (no EGL) | ~30–60 s to draw |
| `doomwl` | **DOOM** over real Wayland (Chocolate Doom + SDL2, software/wl_shm) | ~60 s to frames |
| `wine-crt` | a **real Windows PE with the C runtime** — `hello from msvcrt printf on sotOs (malloc=0x…)`, exits clean, 0 host faults | ~60–90 s |

> Keep **Wine GUI (`wine-gui`) OUT of the public demo** — it's an internal spike
> (DLLs resolve, but the multi-process memory budget is unsolved). `wine-crt` is
> the green Windows result; show that.

**Closer:** "Same machine: a deception surface that contained an attacker, a real
Linux host that pip-installs from the internet, real Linux + Windows GUI/CLI
software — all inside a controlled reality on seL4."

---

## Timing budget (KVM)

| Phase | ~Time |
|---|---|
| Boot → canary shell | 30–60 s |
| Act 1 (recon + truth) | 2–3 min |
| Act 2 (trusted shell + python + pip six) | 3–4 min |
| Act 3 (gtk3-demo + doomwl + wine-crt) | 3–4 min |
| **Total** | **~10–12 min** |

## Fallbacks if something hangs
- **pip slow/stalls** → use the verified-TLS python one-liner (Act 2) as the
  egress proof; or `egress-pip` (pre-scripted). Skip `requests`.
- **a graphical demo doesn't draw** → it needs virtio-gpu; `demo.sh` enables it.
  Move on; `wine-crt` (console) always works.
- **window unresponsive after a heavy demo** → F12 to the operator console;
  if a python REPL is stuck, type `exit()`; worst case relaunch `./demo.sh`.
- **clean rebuild wiped Wine** → `tools/wine-stage.sh && just build` (demo.sh
  does this automatically).

## Avoid in the public demo
pip build-from-sdist (subprocess/slow) · `wine-gui` (spike) · arena reclaim
(internal, not visual) · dumping long logs (overwhelms — narrate, don't scroll).
