#!/usr/bin/env python3
"""A person at the guest's console: boots a Linux guest on the VM module (tools/run_linux.sh), types commands on its serial line and
checks what comes back and HOW SOON.

It exists because the monitor once handed the guest one typed byte every 64 trips round its loop, and an idle guest makes few: a third of
a second per character, with every automated stage green (none of them types).  The checks:
  - every command answers within BUDGET seconds of being typed;
  - a 200-character line pasted at once arrives whole (the 16550 has sixteen bytes; the monitor must not push onto a full queue);
  - the guest sees no hypervisor, and its clock is the host's (the CMOS clock starts at the second the monitor was built, and runs:
    never ahead of the host, and behind by no more than this run took to bring the guest up);
  - `reboot -f` ends the run through the monitor.
Exit 0 PASS, 1 FAIL, 77 SKIP (no kernel image, no busybox, or no nested virtualisation).
    guest_console_check.py [--budget 2.0] [--log FILE] [--fail-fast]        LINUX/LINUX_BZIMAGE, BUSYBOX, VMM_DEFS as run_linux.sh takes them"""
import argparse, os, select, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser()
ap.add_argument("--budget", type=float, default=2.0)
ap.add_argument("--log")
ap.add_argument("--fail-fast", action="store_true", help="stop at the first failed check (a mutant run: one is enough)")
a = ap.parse_args()
here = os.path.dirname(os.path.abspath(__file__))

def nested():
    for m in ("kvm_intel", "kvm_amd"):
        try:
            if open("/sys/module/%s/parameters/nested" % m).read().strip() in ("Y", "1"):
                return True
        except OSError:
            pass
    return False

if not os.access("/dev/kvm", os.W_OK) or not nested():
    print("SKIP · no nested virtualisation on this host"); sys.exit(77)
OUTDIR = tempfile.mkdtemp(prefix="sotk-console-")
env = dict(os.environ, OUT=OUTDIR)
T_START = time.time()                                            # before run_linux.sh builds the monitor: the guest's clock starts at that build's second
p = subprocess.Popen(["bash", os.path.join(here, "run_linux.sh")], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
import atexit, shutil, signal
os.setpgrp()                                                     # the guest (bash, then QEMU) dies with this script, however it ends
atexit.register(lambda: (signal.signal(signal.SIGTERM, signal.SIG_IGN), os.killpg(0, signal.SIGTERM), shutil.rmtree(OUTDIR, ignore_errors=True)))
buf = b""
fails = []

def pump(until, timeout, start):
    """read until `until` shows up after offset `start`; the seconds it took, or None"""
    global buf
    t0 = time.time()
    while time.time() - t0 < timeout:
        if until in buf[start:]:
            return time.time() - t0
        r, _, _ = select.select([p.stdout], [], [], 0.05)
        if r:
            d = os.read(p.stdout.fileno(), 65536)
            if not d:
                break
            buf += d
        elif p.poll() is not None:
            break
    return time.time() - t0 if until in buf[start:] else None

def run(cmd, n, budget):
    """type cmd; what it printed and the seconds until its end mark came back"""
    mark = "ENDMARK%02d" % n
    start = len(buf)
    # the output proper sits between two marks; typed, they are written BEG''MARK and END''MARK, so the terminal's echo of the line
    # (wrapped at 80 columns, anywhere) never looks like either
    p.stdin.write(("echo BEG''MARK%02d; %s; echo END''MARK%02d\n" % (n, cmd, n)).encode()); p.stdin.flush()
    dt = pump(("\n" + mark).encode(), max(budget * 10, 60), start)
    text = buf[start:].decode("latin-1").replace("\r", "")
    if dt is None or "\nBEGMARK%02d\n" % n not in text:
        return "", dt
    body = text.split("\nBEGMARK%02d\n" % n)[1].split("\n" + mark)[0].split("\n")
    return "\n".join(body).strip(), dt

def check(what, ok, detail=""):
    print("%s · %s%s" % ("OK  " if ok else "FAIL", what, (" · " + detail) if detail and not ok else ""))
    if not ok:
        fails.append(what)
        if a.fail_fast:
            p.kill()
            print("=== GUEST CONSOLE: FAIL (stopped at the first) ===")
            sys.exit(1)

T_UP = pump(b"a Linux guest on sotKernel's VM module", 180, 0)     # the seconds this run took to build the monitor and bring the guest to its shell
if T_UP is None:
    tail = buf[-400:].decode("latin-1")
    if b"set LINUX" in buf or b"cannot read the kernel image" in buf or b"set BUSYBOX" in buf:
        print("SKIP · " + tail.strip().splitlines()[-1]); p.kill(); sys.exit(77)
    print("FAIL · the guest did not reach its shell\n" + tail); p.kill(); sys.exit(1)
time.sleep(1.5)                                                  # the shell's first prompt and its cursor query
n = 0
slow = []
times = []
for cmd, want in (("uname -s", lambda o: o == "Linux"),
                  ("grep -c -w -e hypervisor -e vmx -e svm /proc/cpuinfo", lambda o: o == "0"),
                  ("echo a | cat | cat | wc -c", lambda o: o == "2"),
                  ("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo $i", lambda o: o == "20000"),
                  ("cat /sys/devices/system/clocksource/clocksource0/current_clocksource", lambda o: o == "tsc")):
    o, dt = run(cmd, n, a.budget); n += 1
    check("`%s` answers right" % cmd[:50], dt is not None and want(o), "got %r" % o)
    if dt is None or dt > a.budget:
        slow.append((cmd[:40], dt))
    times.append(dt)
print("       seconds from typing to answer: " + " ".join("never" if d is None else "%.2f" % d for d in times))
check("every command answered within %.1f s of being typed" % a.budget, not slow, "; ".join("%s: %s" % (c, "never" if d is None else "%.1f s" % d) for c, d in slow))
line = "".join("abcdefghij"[i % 10] for i in range(200))
o, dt = run("echo %s | md5sum | cut -c1-32; echo %s | wc -c" % (line, line), n, a.budget * 4); n += 1
import hashlib
check("a 200-character line pasted at once arrives whole", dt is not None and o.split() == [hashlib.md5((line + "\n").encode()).hexdigest(), "201"], "got %r in %s s" % (o[-80:], dt))
check("and within %.1f s (it is ~450 typed bytes)" % (a.budget * 4), dt is not None and dt <= a.budget * 4, "%s s" % dt)
# H-036 · The guest's clock starts at the second the monitor was BUILT, which is inside this run, and then runs.  So it is never ahead of
# the host, and it is behind by what passed between that build and the guest reading its clock chip, which is less than what this run
# took to bring the guest up.  It used to be held to ten seconds flat, and a loaded host does not give that (seen: 13 s behind with the
# machine at load 18, the change under test having nothing to do with it).  The bound is now this run's own, plus three seconds.
o, dt = run("date -u +%s", n, a.budget); n += 1
host = time.time()
try:
    behind = host - int(o)
except ValueError:
    behind = None
check("the guest's clock is the host's: never ahead, and behind by no more than this run took to bring the guest up",
      behind is not None and -1 <= behind <= T_UP + 3, "guest %r, host %d, the guest was up %.0f s into the run (T_START %d)" % (o, host, T_UP, T_START))
o, dt = run("date -u +%s; sleep 3; date -u +%s", n, a.budget + 3); n += 1
try:
    t1, t2 = (int(x) for x in o.split())
    check("three seconds of sleep are three seconds on the guest's clock", 3 <= t2 - t1 <= 4, "%d" % (t2 - t1))
except ValueError:
    check("three seconds of sleep are three seconds on the guest's clock", False, "got %r" % o)
start = len(buf)
p.stdin.write(b"reboot -f\n"); p.stdin.flush()
check("`reboot -f` ends the run through the monitor", pump(b"the guest asked for a reset", 30, start) is not None)
try:
    p.wait(15)
except subprocess.TimeoutExpired:
    p.kill()
if a.log:
    open(a.log, "wb").write(buf)
print("=== GUEST CONSOLE: %s ===" % ("FAIL (%d)" % len(fails) if fails else "PASS"))
sys.exit(1 if fails else 0)
