#!/bin/bash
# Reads what sot-run.cmd left in C:\sot of a Windows image, without mounting it and without root: the Windows partition is copied out
# sparse (it is the third one, at 117 MiB, in the layout autounattend.xml makes) and read with ntfsls/ntfscat.
#   read_results.sh <image> <output directory>
set -e
IMG=$1; OUT=$2
[ -r "$IMG" ] && [ -n "$OUT" ] || { echo "usage: read_results.sh <image> <output directory>" >&2; exit 2; }
mkdir -p "$OUT"
PART=$(mktemp --tmpdir="$(dirname "$IMG")" part-XXXXXX.img)
trap 'rm -f "$PART"' EXIT
dd if="$IMG" of="$PART" bs=1M skip=117 conv=sparse status=none
ntfsls -f "$PART" -p sot | tr -d '\r' > "$OUT/listing.txt"
for f in run-state.txt pafish.txt pafish.log alkhaser.txt net.txt setup-done.txt; do
	ntfscat -f "$PART" "sot/$f" > "$OUT/$f" 2>/dev/null || rm -f "$OUT/$f"
done
grep '^hi_' "$OUT/listing.txt" > "$OUT/pafish-traced.txt" || true
echo "read_results.sh: $(ls "$OUT" | tr '\n' ' ')"
