#!/bin/bash
# Run an existing sotOs gate against the sotKernel images (build-sotk/) instead of the seL4 ones (build/).
# usage: sotkernel/tools/run_gate_sotk.sh tools/<name>-gate.sh [args...]
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
g="$1"; shift
tmp="$(mktemp "$root/tools/.sotk-gate-XXXXXX.sh")"
trap 'rm -f "$tmp"' EXIT
sed -e 's#build/images#build-sotk/images#g' -e 's#ninja -C build\b#ninja -C build-sotk#g' -e 's#^BUILD_DIR=build$#BUILD_DIR=build-sotk#' \
    -e 's#\bbuild/#build-sotk/#g; s#build-sotk-sotk#build-sotk#g' "$root/$g" > "$tmp"
cd "$root" && bash "$tmp" "$@"
