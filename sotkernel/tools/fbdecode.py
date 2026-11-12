#!/usr/bin/env python3
"""Turns the VMM's framebuffer dumps ("FB:" lines on the serial log) into PNG files: fbdecode.py <log> <prefix>."""
import re, struct, sys, zlib

def png(path, w, h, rows):
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    def ch(t, b): return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw, 6)) + ch(b"IEND", b""))

text = open(sys.argv[1], "rb").read().decode("latin1").replace("\r", "")
n = 0
for m in re.finditer(r"FB:begin 0x0*([0-9a-f]+) 0x0*([0-9a-f]+)\n(.*?)FB:end", text, re.S):
    w, h = int(m.group(1), 16), int(m.group(2), 16)
    rows, cur = [], bytearray()
    for part in m.group(3).split("\n"):
        if not part.startswith("FB:"):
            continue
        body = part[3:]
        done = body.endswith("/")
        for run in body.rstrip("/").split(","):
            if not run:
                continue
            c, k = run.split("*")
            cur += bytes.fromhex(c) * int(k, 16)
        if done:
            rows.append(cur if len(cur) == w * 3 else (cur + bytes(w * 3))[: w * 3]); cur = bytearray()
    while len(rows) < h:
        rows.append(bytearray(w * 3))
    if len(rows) >= h:
        rows = rows[:h]
        n += 1
        png("%s%d.png" % (sys.argv[2], n), w, h, rows)
        print("wrote %s%d.png (%dx%d)" % (sys.argv[2], n, w, h))
