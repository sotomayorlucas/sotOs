#!/usr/bin/env python3
"""guest_view.py -- follows the log of tools/run_ubuntu.sh and shows what the GUEST says, byte for byte (a full-screen installer included), without the monitor's lines.

The monitor marks each line it writes with the byte 0x1E (a build with TAG=1, which run_ubuntu.sh sets): everything from a 0x1E up to the end of that line is the monitor's, everything else
is the guest's and goes to the terminal untouched.  The operator console's answers ("op: ...") are shown, in the middle of the screen, on a line of their own.

    tools/guest_view.py [/tmp/ubuntu.log]
      --events   also show the OCSF events ({...}) the monitor writes
      --all      also show every other line of the monitor (vmm:, FB:, ...)
      --from-now start at the end of the log, not at its beginning
      --keys F   interactive: what you type goes to the fifo F (the guest's serial console), Ctrl-\\ quits; --ready FILE holds the keys back until FILE says "GRUB typed"
      --legacy   a log written by a build without TAG=1: drop the monitor's lines by what they start with (cuts a full-screen installer: it is not made of lines)
"""
import os, re, select, sys, time

def opt(name):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None
keys_path, ready_path = opt("--keys"), opt("--ready")
args = [a for i, a in enumerate(sys.argv[1:], 1) if not a.startswith("--") and sys.argv[i - 1] not in ("--keys", "--ready")]
path = args[0] if args else "/tmp/ubuntu.log"
events, show_all, legacy = "--events" in sys.argv, "--all" in sys.argv, "--legacy" in sys.argv
out = sys.stdout.buffer
MARK = 0x1E

def show_vmm(line):
    """what to do with one line of the monitor's: bytes to print, or nothing"""
    if line.startswith(b"op: "):
        return b"\r\n" + line + b"\r"
    if show_all or (events and line.startswith(b"{")):
        return line
    return b""

f = open(path, "rb")
if "--from-now" in sys.argv:
    f.seek(0, os.SEEK_END)

if legacy:
    NOISE = re.compile(rb"^(vmm:|FB:|FD:|CD:|PC:|TB:|AT:|LB:|kbdlog:|bench:|sotkernel:|boot:|spec:|user fault|root:|cpuid:|user:|uart:|vm:|win cfg|scsi|ports|pci hits|mmio|ioapic|idelog|ide:|disk cmds|idecfg|memmap|iNg:|\s*0x[0-9a-f]+[:/ ]|---|\s*$)")
    SPIN = re.compile(rb"^[\s|/\\\-\x08]+")
    buf = b""
    while True:
        r, _, _ = select.select([f], [], [], 0.3)
        chunk = f.read(65536) if r else b""
        if chunk:
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                s = SPIN.sub(b"", line + b"\n")
                if show_all or (not s.startswith(b"{") and not NOISE.match(s) and s.count(b"0x") < 2) or (events and s.startswith(b"{")):
                    out.write(s); out.flush()
    sys.exit(0)

in_vmm = False
vline = b""
kfd = None
old_tty = None
if keys_path:
    import termios
    kfd = os.open(keys_path, os.O_RDWR)				# O_RDWR: opening a fifo for writing would wait for a reader
    if sys.stdin.isatty():
        old_tty = termios.tcgetattr(0)
        t = termios.tcgetattr(0)
        t[0] &= ~(termios.ICRNL | termios.INLCR | termios.IXON | termios.BRKINT | termios.ISTRIP)
        t[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG | termios.IEXTEN)
        termios.tcsetattr(0, termios.TCSANOW, t)		# the keys go to the guest as they are (Ctrl-C too); output stays cooked, the guest's bare newlines still return the carriage
    out.write(b"\r\n[guest_view: keys go to the guest once the VM says GRUB is typed; Ctrl-] then a command talks to the monitor; Ctrl-\\ quits]\r\n"); out.flush()

def ready():
    if not ready_path:
        return True
    try:
        return b"GRUB typed" in open(ready_path, "rb").read()
    except OSError:
        return False

try:
    was_ready = False
    while True:
        fds = [f] + ([0] if kfd is not None else [])
        r, _, _ = select.select(fds, [], [], 0.3)
        if 0 in r:
            k = os.read(0, 1024)
            if not k or b"\x1c" in k:					# Ctrl-\ : leave
                break
            if ready():
                if not was_ready:
                    was_ready = True
                os.write(kfd, k)
        chunk = f.read(65536) if f in r else b""
        if not chunk:
            continue
        g = bytearray()
        for byte in chunk:
            if in_vmm:
                vline += bytes([byte])
                if byte == 0x0A:
                    g += show_vmm(vline)
                    vline, in_vmm = b"", False
            elif byte == MARK:
                in_vmm = True
            else:
                g.append(byte)
        if g:
            out.write(bytes(g)); out.flush()
finally:
    if old_tty is not None:
        import termios
        termios.tcsetattr(0, termios.TCSADRAIN, old_tty)
        out.write(b"\r\n"); out.flush()
