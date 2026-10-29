#!/usr/bin/env python3
"""make_initramfs.py -- a newc cpio with /init, /proc, /dev/console and /dev/kmsg, without root (a device node is just a header).

  make_initramfs.py <init-elf> <out.cpio>
"""
import sys

def entry(name, mode, data=b"", rdev=(0, 0), ino=[1]):
    ino[0] += 1
    nm = name.encode() + b"\0"
    hdr = "070701" + "".join("%08X" % v for v in (ino[0], mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(nm), 0))
    out = hdr.encode() + nm
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(data) % 4)
    return out

init = open(sys.argv[1], "rb").read()
blob = b""
blob += entry(".", 0o040755)
blob += entry("dev", 0o040755)
blob += entry("dev/console", 0o020600, rdev=(5, 1))
blob += entry("dev/kmsg", 0o020600, rdev=(1, 11))
blob += entry("proc", 0o040755)
blob += entry("init", 0o100755, init)
blob += entry("TRAILER!!!", 0)
blob += b"\0" * (-len(blob) % 512)
open(sys.argv[2], "wb").write(blob)
