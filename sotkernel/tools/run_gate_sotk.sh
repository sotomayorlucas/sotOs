#!/bin/bash
# Run an existing sotOs gate against the sotKernel images (build-sotk/) instead of the seL4 ones (build/).
# usage: sotkernel/tools/run_gate_sotk.sh tools/<name>-gate.sh [args...]
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
g="$1"; shift
tmp="$(mktemp "$root/tools/.sotk-gate-XXXXXX.sh")"
trap 'rm -f "$tmp"' EXIT
sed -e 's#build/images#build-sotk/images#g' -e 's#ninja -C build\b#ninja -C build-sotk#g' -e 's#^BUILD_DIR=build$#BUILD_DIR=build-sotk#' -e 's#just build\b#ninja -C build-sotk all#g' \
    -e 's#\bbuild/#build-sotk/#g; s#build-sotk-sotk#build-sotk#g' "$root/$g" > "$tmp"
# SOTK_KERNEL=<file>: boot that kernel image instead of build-sotk/images/kernel-x86_64-pc99 (a debug build, say)
[ -n "${SOTK_KERNEL:-}" ] && sed -i "s#build-sotk/images/kernel-x86_64-pc99#$SOTK_KERNEL#g" "$tmp"
cd "$root" && bash "$tmp" "$@"
