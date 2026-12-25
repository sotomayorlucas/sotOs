#!/usr/bin/env bash
# Build the ring-0 test guest (guest/ring0.S): 4 KiB the monitor starts at the reset vector, as it would a firmware.
#   build_ring0.sh [out.bin] [-DWITH_VMX_INSNS] [-DWITH_CR4_BITS] [-DTASK_SWITCH] [-DWAIT_NMI=<seconds, roughly>] [-DNO_MONITOR] [-DCUT_DELIVERY]
# Then: BIOS=<out.bin> RAM_MIB=16 build_vmm.sh - <vmm.elf>, and boot a kernel built with SOTK_VMX=1 (or SOTK_SVM=1) with that as its root task.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/sotk-ring0.bin}"; shift || true
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
clang -target i386-unknown-none-elf -ffreestanding -nostdlib -Wall -Werror "$@" -c guest/ring0.S -o "$OBJ/ring0.o"
ld -m elf_i386 -T guest/ring0.ld -o "$OUT" "$OBJ/ring0.o"
[ "$(stat -c %s "$OUT")" = 4096 ] || { echo "build_ring0: the image is not 4096 bytes"; exit 1; }
echo "built $OUT"
