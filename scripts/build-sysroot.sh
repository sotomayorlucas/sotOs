#!/usr/bin/env bash
# sotOs · bake the musl sysroot tree into sotfs.img [64,112 MiB).
# Mirror of include/sotfs/layout.h + include/sotfs/sysroot.h · keep in sync.
# USAGE: bash scripts/build-sysroot.sh <sotfs.img> <include-dir> <lib-dir>
#   <include-dir> → /usr/include (recursive);  <lib-dir> files → /usr/lib (flat)
set -euo pipefail
[ "$#" -eq 3 ] || { echo "usage: $0 <sotfs.img> <include-dir> <lib-dir>" >&2; exit 2; }
IMG="$1"; INC="$2"; LIB="$3"

python3 - "$IMG" "$INC" "$LIB" <<'PY'
import os, struct, sys
img, inc_dir, lib_dir = sys.argv[1], sys.argv[2], sys.argv[3]

SYSROOT_OFFSET = 64 * 1024 * 1024           # SOTFS_SYSROOT_OFFSET (60->64 MiB · round-11 binstore-overlap fix)
DATA_OFFSET    = SYSROOT_OFFSET + 512 * 1024 # SOTFS_SYSROOT_DATA_OFFSET (64K -> 512K header+table area)
REGION_END     = SYSROOT_OFFSET + 48 * 1024 * 1024  # SOTFS_SYSROOT_REGION_BYTES (16 -> 48 MiB)
MAGIC, VERSION = 0x52535953, 1
MAX_ENTRIES, NAME = 2048, 192               # SOTFS_SYSROOT_MAX_ENTRIES / SOTFS_SYSROOT_PATH_BYTES
DIR, FILE, LNK = 0, 1, 2                    # LNK mirrors SOTFS_SYSROOT_TYPE_LNK · not emitted yet

entries = []   # (path, type, offset, size)
blobs   = []   # (offset, bytes)
cur = DATA_OFFSET

def add_dir(relpath):
    entries.append((relpath, DIR, 0, 0))

def add_file(relpath, data):
    global cur
    off = cur
    blobs.append((off, data))
    entries.append((relpath, FILE, off, len(data)))
    cur = (off + len(data) + 4095) // 4096 * 4096   # 4 KiB-align next

# /usr/include tree (recursive)
add_dir("include")
for root, dirs, files in os.walk(inc_dir):
    rel = os.path.relpath(root, inc_dir)
    base = "include" if rel == "." else "include/" + rel.replace(os.sep, "/")
    for d in sorted(dirs):
        add_dir(base + "/" + d)
    for f in sorted(files):
        with open(os.path.join(root, f), "rb") as fh:
            add_file(base + "/" + f, fh.read())

# /usr/lib flat (libc.a, crt1.o, crti.o, crtn.o, libtcc1.a)
add_dir("lib")
for f in sorted(os.listdir(lib_dir)):
    p = os.path.join(lib_dir, f)
    if os.path.isfile(p):
        with open(p, "rb") as fh:
            add_file("lib/" + f, fh.read())

assert len(entries) <= MAX_ENTRIES, f"too many entries: {len(entries)} > {MAX_ENTRIES}"
assert cur <= REGION_END, f"sysroot overflows region: {cur} > {REGION_END}"
for p, *_ in entries:
    assert len(p.encode()) < NAME, f"path too long: {p}"

# header + entry table at SYSROOT_OFFSET
hdr = struct.pack('<IIII', MAGIC, VERSION, len(entries), 0)
tbl = b''
for path, typ, off, size in entries:
    tbl += path.encode().ljust(NAME, b'\x00') + struct.pack('<IIQQ', typ, 0, off, size)
assert len(hdr) + len(tbl) <= DATA_OFFSET - SYSROOT_OFFSET, \
    f"header+table overruns the reserved area: {len(hdr)+len(tbl)} > {DATA_OFFSET-SYSROOT_OFFSET}"

with open(img, 'r+b') as fh:
    fh.seek(SYSROOT_OFFSET); fh.write(hdr + tbl)
    for off, data in blobs:
        fh.seek(off); fh.write(data)
print(f"[sysroot-pack] {len(entries)} entries · data ends @ {cur} ({(cur-SYSROOT_OFFSET)//1024} KiB used of {(REGION_END-SYSROOT_OFFSET)//1024})")
PY
