#!/usr/bin/env python3
"""Talks to a QEMU human monitor on a unix socket (install_windows_kvm.sh):
    mon.py <sock> cmd <monitor command...>     one command, its reply on stdout
    mon.py <sock> keys-for <seconds> <key>     the key twice a second for that long (waits up to 30 s for the socket)
    mon.py <sock> type <text>                  the text as keystrokes (letters, digits, space : \\ . - / _)
    mon.py <sock> screendump <out.png>         the guest's screen as a PNG"""
import os, socket, struct, sys, tempfile, time, zlib

def connect(path, wait=30):
    end = time.time() + wait
    while True:
        try:
            s = socket.socket(socket.AF_UNIX); s.connect(path); s.settimeout(5); read(s); return s
        except OSError:
            if time.time() > end:
                raise
            time.sleep(0.2)

def read(s):
    b = b""
    try:
        while not b.endswith(b"(qemu) "):
            d = s.recv(65536)
            if not d:
                break
            b += d
    except socket.timeout:
        pass
    return b.decode("latin1")

def cmd(s, line):
    s.sendall(line.encode() + b"\n"); return read(s)

def ppm_to_png(src, dst):
    b = open(src, "rb").read()
    parts, i = [], 0
    while len(parts) < 4:
        while b[i:i + 1].isspace(): i += 1
        j = i
        while not b[j:j + 1].isspace(): j += 1
        parts.append(b[i:j]); i = j
    w, h = int(parts[1]), int(parts[2]); px = b[i + 1:]
    raw = b"".join(b"\0" + px[y * w * 3:(y + 1) * w * 3] for y in range(h))
    def ch(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    open(dst, "wb").write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw, 6)) + ch(b"IEND", b""))

sock, what = sys.argv[1], sys.argv[2]
s = connect(sock)
if what == "cmd":
    print(cmd(s, " ".join(sys.argv[3:])))
elif what == "keys-for":
    end = time.time() + float(sys.argv[3])
    while time.time() < end:
        cmd(s, "sendkey " + sys.argv[4]); time.sleep(0.5)
elif what == "type":
    names = {" ": "spc", ":": "shift-semicolon", "\\": "backslash", ".": "dot", "-": "minus", "/": "slash", "_": "shift-minus"}
    for c in " ".join(sys.argv[3:]):
        k = names.get(c) or (c if c.islower() or c.isdigit() else "shift-" + c.lower() if c.isupper() else None)
        if k is None:
            sys.exit("mon.py: no key for %r" % c)
        cmd(s, "sendkey " + k); time.sleep(0.08)
elif what == "screendump":
    d = tempfile.mkdtemp(); p = os.path.join(d, "s.ppm")
    cmd(s, "screendump " + p); time.sleep(0.5); ppm_to_png(p, sys.argv[3]); os.remove(p); os.rmdir(d)
else:
    sys.exit(__doc__)
