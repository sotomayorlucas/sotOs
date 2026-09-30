#!/usr/bin/env bash
# Build compat/tests/api_test.c as a root-task ELF: libsotapi's headers + sotKernel's syscall layer + the decoder + a tiny crt.
#   build_test.sh [out.elf]
set -euo pipefail
cd "$(dirname "$0")"
. ./cflags.sh
OUT="${1:-/tmp/sotk-api.elf}"
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
CF=(-O2 -ffreestanding -fno-pic -fno-pie -mno-red-zone -mno-sse -mno-mmx -fno-stack-protector -fno-builtin -Wall -Wextra -DNDEBUG $SOT_INC)
for f in src/sotk_invoke.c src/sotk_crt.c tests/api_test.c; do gcc "${CF[@]}" -c "$f" -o "$OBJ/$(basename "$f").o"; done
gcc -c tests/test_start.S -o "$OBJ/start.o"
ld -T tests/test.ld -z max-page-size=4096 -nostdlib -static -o "$OUT" "$OBJ"/*.o
echo "built $OUT"
