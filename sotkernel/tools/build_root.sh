#!/usr/bin/env bash
# Build the root task (the first user program) as a static ELF64.  Usage: build_root.sh [out.elf] [-D...]
#   -DROOT_WAIT_NMI=3: a root that says "root: waiting for an NMI in ring 3" and does nothing else; =0: one that says so and sleeps,
#   leaving the processor in the kernel's idle loop (the NMI stages of qemu_test.sh)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/sotk-root.elf}"
[ $# -gt 0 ] && shift
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
CF=(-target x86_64-unknown-none-elf -ffreestanding -fPIE -mno-red-zone -mno-sse -mno-mmx -mno-avx
    -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -O2 -Iinclude -Ilibsot "$@")
clang "${CF[@]}" -c root/start.S -o "$OBJ/start.o"
clang "${CF[@]}" -c root/root_main.c -o "$OBJ/root_main.o"
ld -T root/root.ld -z max-page-size=4096 -nostdlib -static -o "$OUT" "$OBJ/start.o" "$OBJ/root_main.o"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
