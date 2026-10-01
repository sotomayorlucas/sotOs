#!/usr/bin/env bash
# Build the guest-syscall benchmark root task as a static ELF64.  Usage: build_bench.sh [out.elf]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/sotk-bench.elf}"
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
CF=(-target x86_64-unknown-none-elf -ffreestanding -fPIE -mno-red-zone -mno-sse -mno-mmx -mno-avx
    -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -O2 -Iinclude -Ilibsot)
clang "${CF[@]}" -c root/start.S -o "$OBJ/start.o"
clang "${CF[@]}" -c root/root_bench.c -o "$OBJ/root_bench.o"
ld -T root/root.ld -z max-page-size=4096 -nostdlib -static -o "$OUT" "$OBJ/start.o" "$OBJ/root_bench.o"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
