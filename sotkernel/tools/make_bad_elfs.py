#!/usr/bin/env python3
"""Hostile boot modules for the ELF loader: each is the good root image with ONE thing wrong.
Usage: make_bad_elfs.py good.elf outdir     (writes outdir/<name>.elf and prints the names)"""
import struct, sys, os
good = open(sys.argv[1], "rb").read()
out = sys.argv[2]
os.makedirs(out, exist_ok=True)
phoff = struct.unpack_from("<Q", good, 32)[0]
phentsize, phnum = struct.unpack_from("<HH", good, 54)
def ph(i): return phoff + i * phentsize
def put(name, data): open(os.path.join(out, name + ".elf"), "wb").write(data)
def patch(fmt, off, val):
    b = bytearray(good); struct.pack_into(fmt, b, off, val); return bytes(b)

put("wx_segment",      patch("<I", ph(0) + 4, 7))                       # text segment flags R+W+X
put("entry_outside",   patch("<Q", 24, 0x1000))                         # e_entry nowhere near a loaded segment
put("kernel_vaddr",    patch("<Q", ph(0) + 16, 0x100000))               # vaddr inside the identity-mapped kernel
put("filesz_gt_memsz", patch("<Q", ph(0) + 32, 1 << 20))                # filesz > memsz
put("truncated",       good[: len(good) // 3])                          # file ends inside the segments
put("phoff_overflow",  patch("<Q", 32, 0xFFFFFFFFFFFFFFF0))             # phoff + n*size wraps
put("vaddr_overflow",  patch("<Q", ph(0) + 16, 0xFFFFFFFFFFFFF000))     # vaddr + memsz wraps / leaves the user half
put("overlap",         patch("<Q", ph(1) + 16, struct.unpack_from("<Q", good, ph(0) + 16)[0]))  # two segments on one page
put("not_elf",         b"\0" * len(good))
put("wrong_machine",   patch("<H", 18, 3))                              # i386
put("no_load",         patch("<I", ph(0), 6))                           # the only text segment is now PT_PHDR
print(" ".join(sorted(f[:-4] for f in os.listdir(out))))
