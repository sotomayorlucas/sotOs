#!/usr/bin/env python3
"""guest_view.py -- follows the log of tools/run_ubuntu.sh (or run_windows.sh) and shows only what the guest says and the operator console's answers ("op: ...").
The monitor's own lines (vmm:, FB:, FD:, CD:, bench:, the OCSF events that start with "{", the spinner) are left out.  A prompt with no newline at its end is shown after 0.3 s.

    tools/guest_view.py [/tmp/ubuntu.log]        (--all keeps the monitor's lines; --events keeps the OCSF events too)
"""
import os, re, select, sys, time

args = [a for a in sys.argv[1:] if not a.startswith("--")]
path = args[0] if args else "/tmp/ubuntu.log"
keep_all = "--all" in sys.argv
keep_events = "--events" in sys.argv
NOISE = re.compile(rb"^(vmm:|FB:|FD:|CD:|PC:|TB:|AT:|LB:|kbdlog:|bench:|sotkernel:|boot:|spec:|user fault|root:|cpuid:|user:|uart:|vm:|win cfg|scsi|ports|pci hits|mmio|ioapic|idelog|ide:|disk cmds|idecfg|memmap|iNg:|\s*0x[0-9a-f]+[:/ ]|---|\s*$)")
SPIN = re.compile(rb"^[\s|/\\\-\x08]+")

def keep(line):
    s = SPIN.sub(b"", line)
    if not keep_all and line.count(b"0x") >= 2:
        return False					# the monitor's dumps: the guest's own text does not hold two hex numbers
    if s.startswith(b"{"):
        return keep_events
    return keep_all or not NOISE.match(s)

def emit(line):
    s = SPIN.sub(b"", line) if line[:1] in b" |/\\-\x08" else line
    sys.stdout.buffer.write(s)
    sys.stdout.buffer.flush()

f = open(path, "rb")
f.seek(0, os.SEEK_END if "--from-now" in sys.argv else os.SEEK_SET)
buf = b""
last = time.time()
while True:
    r, _, _ = select.select([f], [], [], 0.3)
    chunk = f.read(65536) if r else b""
    if chunk:
        buf += chunk
        last = time.time()
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if keep(line + b"\n"):
                emit(line + b"\n")
    elif buf and time.time() - last > 0.3:
        if keep(buf):
            emit(buf)
        buf = b""
