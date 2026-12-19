#!/usr/bin/env python3
"""F0.2 of docs/hybrid-guest-plan.md: how many times a second a Linux guest leaves to the monitor, by reason, under a few loads.

Boots the guest of tools/run_linux.sh and, around each load, sends the monitor the operator byte 0x12, which makes it print its exit
counters (vmm_main.c, host_rx_poll).  The difference between two prints over the seconds between them is the rate.  Prints a Markdown
table.  The loads are what a busybox initramfs can do: there is no disk and no network in this guest (pci=off), so there is no I/O load.
    guest_exit_rates.py [--secs 10]          LINUX/LINUX_BZIMAGE and BUSYBOX as run_linux.sh takes them"""
import argparse, os, re, select, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser()
ap.add_argument("--secs", type=int, default=10)
a = ap.parse_args()
here = os.path.dirname(os.path.abspath(__file__))
OUTDIR = tempfile.mkdtemp(prefix="sotk-rates-")
p = subprocess.Popen(["bash", os.path.join(here, "run_linux.sh")], env=dict(os.environ, OUT=OUTDIR),
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
import atexit, shutil, signal
os.setpgrp()                                                     # the guest (bash, then QEMU) dies with this script, however it ends
atexit.register(lambda: (signal.signal(signal.SIGTERM, signal.SIG_IGN), os.killpg(0, signal.SIGTERM), shutil.rmtree(OUTDIR, ignore_errors=True)))
buf = b""

def pump(until, timeout, start):
    global buf
    t0 = time.time()
    while time.time() - t0 < timeout:
        if until in buf[start:]:
            return True
        r, _, _ = select.select([p.stdout], [], [], 0.05)
        if r:
            d = os.read(p.stdout.fileno(), 65536)
            if not d:
                break
            buf += d
        elif p.poll() is not None:
            break
    return until in buf[start:]

def snap():
    pump(b"\0never\0", 0.3, len(buf))                              # take in what is already on its way
    start = len(buf)
    p.stdin.write(b"\x12"); p.stdin.flush()
    if not pump(b" end\r", 10, start):
        sys.exit("the monitor did not print its counters: %r" % buf[start:][-200:])
    m = re.search(rb"vmm: exits ms (\w+) io (\w+) hlt (\w+) intr (\w+) ept (\w+) kernel (\w+) end", buf[start:])
    return [int(x, 16) for x in m.groups()]

if not pump(b"a Linux guest on sotKernel's VM module", 180, 0):
    sys.exit("the guest did not reach its shell:\n" + buf[-300:].decode("latin-1"))
time.sleep(2)
S = a.secs
loads = [("ocioso (el intérprete espera una tecla)", "sleep %d" % S),
         ("CPU en modo usuario (bucle del intérprete)", "t=$(($(date +%%s)+%d)); while [ $(date +%%s) -lt $t ]; do i=0; while [ $i -lt 2000 ]; do i=$((i+1)); done; done" % S),
         ("llamadas al sistema y memoria (dd de /dev/zero a /dev/null)", "timeout %d dd if=/dev/zero of=/dev/null bs=4k 2>/dev/null" % S),
         ("creación de procesos (fork+exec de /bin/true)", "t=$(($(date +%%s)+%d)); while [ $(date +%%s) -lt $t ]; do /bin/true; /bin/true; /bin/true; /bin/true; done" % S),
         ("salida por la consola serie (yes a ttyS0)", "timeout %d yes 0123456789012345678901234567890123456789 | head -c 400000" % S),
         ("tmpfs: escribir y leer 32 MiB", "t=$(($(date +%%s)+%d)); while [ $(date +%%s) -lt $t ]; do dd if=/dev/zero of=/tmp/f bs=1M count=32 2>/dev/null; md5sum /tmp/f >/dev/null; rm /tmp/f; done" % S)]
rows = []
for n, (name, cmd) in enumerate(loads):
    start = len(buf)
    s0 = snap()
    p.stdin.write((cmd + " >/dev/null 2>&1; echo END''MARK%02d\n" % n if "ttyS0" not in name else cmd + "; echo; echo END''MARK%02d\n" % n).encode()); p.stdin.flush()
    if not pump(("\nENDMARK%02d" % n).encode(), S * 6 + 60, start):
        sys.exit("load %d did not finish" % n)
    s1 = snap()
    dt = (s1[0] - s0[0]) / 1000.0
    rows.append((name, dt, [(y - x) / dt for x, y in zip(s0[1:], s1[1:])]))
p.stdin.write(b"reboot -f\n"); p.stdin.flush()
pump(b"the guest asked for a reset", 20, len(buf))
try:
    p.wait(10)
except subprocess.TimeoutExpired:
    p.kill()
print("| Carga | s | E/S por puerto | HLT | interrupción del anfitrión | EPT (MMIO) | atendidas en el kernel | total |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for name, dt, r in rows:
    print("| %s | %.1f | %s | %.0f |" % (name, dt, " | ".join("%.0f" % v for v in r), sum(r)))
