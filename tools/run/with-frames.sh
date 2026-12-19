#!/usr/bin/env bash
# sotOs · run a gate with the kernel's framed console channel recorded.
#
#   tools/run/with-frames.sh [--out DIR] tools/<name>-gate.sh [args...]
#
# The gate runs unchanged.  Every QEMU it starts also writes the framed channel
# to DIR (default evidence/frames/<gate>-<utc>/), and SOTOS_FRAMES points
# tools/serial-absent.py at the latest boot's records, which it uses only when
# they are intact and reproduce the serial log it was asked about.
# After the gate, each boot's channel is summarised; the gate's exit code is
# returned untouched -- a damaged channel is reported, it does not fail a gate
# whose own assertions passed.
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
out=""
if [ "${1:-}" = "--out" ]; then out=$2; shift 2; fi
[ $# -ge 1 ] || { echo "usage: $0 [--out DIR] <gate> [args...]" >&2; exit 2; }
gate=$1; shift
name="$(basename "$gate")"; name="${name%.*}"
[ -n "$out" ] || out="$root/evidence/frames/$name-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out" || exit 2
out="$(cd "$out" && pwd)"
echo "[with-frames] framed channel → $out"
case "$gate" in *.py) runner=python3 ;; *) runner=bash ;; esac
PATH="$root/tools/run/shim:$PATH" SOTOS_FRAMES_DIR="$out" SOTOS_FRAMES="$out/frames.log" \
    "$runner" "$gate" "$@"
rc=$?
for f in "$out"/frames-*.log; do
    [ -s "$f" ] || continue
    python3 "$root/tools/serial-frames.py" "$f" --json "${f%.log}.json" | sed -n '1p;/torn on the raw/p;/DAMAGE/p' \
        | sed "s|^|[with-frames] $(basename "$f") · |"
done
exit $rc
