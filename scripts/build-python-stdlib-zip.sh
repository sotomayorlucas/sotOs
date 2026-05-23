#!/usr/bin/env bash
# scripts/build-python-stdlib-zip.sh
#
# L11-γ U1 · Pack Python 3.12 stdlib into sotfs.img so the in-VM CPython
# can locate the `encodings` module (and the rest of the stdlib) at runtime
# via the VFS-backed loader (U2).
#
# LAYOUT (matches include/sotfs/layout.h):
#   [0..32)         · struct sotfs_stdlib_header { magic, version, zip_size, reserved[16] }
#   [4096..4096+N)  · python312.zip contents
#   [28 MiB..32 MiB)· WAL region (untouched)
#
# USAGE:
#   bash scripts/build-python-stdlib-zip.sh <path-to-sotfs.img>
#
# IDEMPOTENCY:
#   The script hashes the produced zip and compares it against the existing
#   header on disk (magic + zip_size + an embedded SHA-1 in `reserved[]`).
#   If they match, the writes are skipped — re-running `just build` after
#   no source change is a no-op aside from re-zipping (zip is deterministic
#   under `-X` for a stable directory tree, but stdlib mtimes from the
#   tarball are constant).
#
# REQUIREMENTS:
#   - curl, zstd, tar, zip, python3, dd, stat, sha1sum (all standard)

set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <sotfs.img>" >&2
    exit 2
fi

IMG="$1"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE_PARENT="$REPO_ROOT/external/python/install/lib"
CACHE_DIR="$CACHE_PARENT/python3.12"
ZIP_PATH="$REPO_ROOT/build/python312.zip"

# Mirror of include/sotfs/layout.h. Keep in sync.
HEADER_OFFSET=0
ZIP_OFFSET=4096
REGION_BYTES=$((28 * 1024 * 1024))
MAX_ZIP_BYTES=$((REGION_BYTES - ZIP_OFFSET))
MAGIC_LE="42 4c 54 53"   # 'B','L','T','S' (little-endian image of 0x53544c42)

if [ ! -f "$IMG" ]; then
    echo "[stdlib-pack] FATAL: image not found at $IMG" >&2
    exit 1
fi

IMG_SIZE=$(stat -c %s "$IMG")
if [ "$IMG_SIZE" -lt $((32 * 1024 * 1024)) ]; then
    echo "[stdlib-pack] FATAL: image $IMG is $IMG_SIZE bytes; expected >= 32 MiB" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 1. Acquire stdlib (download python-build-standalone tarball on first run).
# ---------------------------------------------------------------------------

if [ ! -d "$CACHE_DIR" ]; then
    echo "[stdlib-pack] cache miss · downloading python-build-standalone tarball (one-time, ~1 min)..."
    for tool in curl zstd tar; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "[stdlib-pack] FATAL: $tool not found in PATH" >&2
            exit 1
        fi
    done
    TARBALL_URL='https://github.com/astral-sh/python-build-standalone/releases/download/20260510/cpython-3.12.13%2B20260510-x86_64-unknown-linux-musl-lto%2Bstatic-full.tar.zst'
    TMPDIR=$(mktemp -d -t sotos-stdlib-XXXXXX)
    trap 'rm -rf "$TMPDIR"' EXIT
    (
        cd "$TMPDIR"
        curl -sSL -o cpython.tar.zst "$TARBALL_URL"
        zstd -d -q cpython.tar.zst -o cpython.tar
        tar xf cpython.tar
        if [ ! -d "python/install/lib/python3.12" ]; then
            echo "[stdlib-pack] FATAL: tarball layout unexpected · missing python/install/lib/python3.12" >&2
            exit 1
        fi
    )
    mkdir -p "$CACHE_PARENT"
    mv "$TMPDIR/python/install/lib/python3.12" "$CACHE_DIR"
    rm -rf "$TMPDIR"
    trap - EXIT
    echo "[stdlib-pack] stdlib cached at $CACHE_DIR"
fi

echo "[stdlib-pack] stdlib_dir=$CACHE_DIR"

# ---------------------------------------------------------------------------
# 2. Build python312.zip (excluding bytecode caches and *.pyc).
# ---------------------------------------------------------------------------

if ! command -v zip >/dev/null 2>&1; then
    echo "[stdlib-pack] FATAL: zip not found in PATH (install zip)" >&2
    exit 1
fi

mkdir -p "$(dirname "$ZIP_PATH")"
rm -f "$ZIP_PATH"
# Excluded:
#   *.pyc, __pycache__   · CPython recompiles on first import; zero benefit
#                          in shipping bytecode (and it's huge)
#   config-3.12-*        · libpython3.12.a + Makefile · build artefacts, not
#                          runtime stdlib (~58 MiB)
#   test/, *_test/       · the stdlib's own self-test suite (~32 MiB)
#   idlelib/             · Tk-based IDE shell · no Tk in sotOs
#   turtledemo/, turtle.py · graphical examples · no display
#   ensurepip/           · pip bootstrap · no network in sotOs
#   tkinter/             · Tk bindings · no display
#   site-packages/       · empty cache slot for third-party installs
( cd "$CACHE_DIR" && zip -r -q -X "$ZIP_PATH" . \
    -x '*.pyc' \
    -x '*/__pycache__/*' \
    -x 'config-3.12-*/*' \
    -x 'test/*' -x '*/test/*' -x '*/tests/*' \
    -x 'idlelib/*' \
    -x 'turtledemo/*' -x 'turtle.py' \
    -x 'ensurepip/*' \
    -x 'tkinter/*' \
    -x 'site-packages/*' \
)

ZIP_SIZE=$(stat -c %s "$ZIP_PATH")
if [ "$ZIP_SIZE" -gt "$MAX_ZIP_BYTES" ]; then
    echo "[stdlib-pack] FATAL: zip too big · $ZIP_SIZE > $MAX_ZIP_BYTES (SOTFS_STDLIB_MAX_BYTES)" >&2
    echo "[stdlib-pack] hint: grow SOTFS_STDLIB_REGION_BYTES in include/sotfs/layout.h, or prune stdlib" >&2
    exit 1
fi

ZIP_SHA1=$(sha1sum "$ZIP_PATH" | awk '{print $1}')
echo "[stdlib-pack] python312.zip · ${ZIP_SIZE} bytes · sha1=${ZIP_SHA1}"

# ---------------------------------------------------------------------------
# 3. Idempotency check: compare desired header against the image's header.
#    We embed the first 16 hex chars of the SHA-1 into the reserved[] field
#    so a re-pack of identical bytes is a no-op.
# ---------------------------------------------------------------------------

# Reserved field = 16 bytes derived from sha1 (first 32 hex chars = 16 bytes).
RESERVED_HEX="${ZIP_SHA1:0:32}"

# Read the current 32-byte header from disk for comparison.
CURRENT_HDR=$(dd if="$IMG" bs=1 count=32 status=none 2>/dev/null | xxd -p | tr -d '\n' || echo "")
DESIRED_HDR=$(python3 -c "
import struct, sys
hdr = struct.pack('<IIQ16s',
    0x53544c42,
    1,
    $ZIP_SIZE,
    bytes.fromhex('$RESERVED_HEX'))
sys.stdout.write(hdr.hex())
")

if [ "$CURRENT_HDR" = "$DESIRED_HDR" ]; then
    echo "[stdlib-pack] header unchanged · skipping image writes (idempotent)"
    echo "[stdlib-pack] done · $IMG already current"
    exit 0
fi

# ---------------------------------------------------------------------------
# 4. Write header at offset 0 and zip at offset 4096.
# ---------------------------------------------------------------------------

HDR_FILE="$ZIP_PATH.hdr"
python3 -c "
import struct, sys
with open('$HDR_FILE', 'wb') as f:
    f.write(struct.pack('<IIQ16s',
        0x53544c42,
        1,
        $ZIP_SIZE,
        bytes.fromhex('$RESERVED_HEX')))
"

dd if="$HDR_FILE" of="$IMG" bs=1 count=32 conv=notrunc seek=$HEADER_OFFSET status=none
rm -f "$HDR_FILE"

# Use 4096-byte blocks for the zip write; seek=1 → byte offset 4096.
dd if="$ZIP_PATH" of="$IMG" bs=$ZIP_OFFSET conv=notrunc seek=1 status=none

# Sanity: verify magic landed correctly.
ACTUAL_MAGIC=$(dd if="$IMG" bs=1 count=4 status=none 2>/dev/null | xxd -p)
EXPECTED_MAGIC=$(echo "$MAGIC_LE" | tr -d ' ')
if [ "$ACTUAL_MAGIC" != "$EXPECTED_MAGIC" ]; then
    echo "[stdlib-pack] FATAL: magic verify failed · got=$ACTUAL_MAGIC want=$EXPECTED_MAGIC" >&2
    exit 1
fi

ZIP_END=$((ZIP_OFFSET + ZIP_SIZE))
echo "[stdlib-pack] wrote to $IMG · header[0..32) + zip[${ZIP_OFFSET}..${ZIP_END})"
echo "[stdlib-pack] done"
