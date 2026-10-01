#!/usr/bin/env bash
# libsot host tests (L0): pure-logic layers and the memory/process layers against a kernel model, under ASan/UBSan.
set -euo pipefail
cd "$(dirname "$0")/../../.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for t in slots_test vareserve_test vareserve_fuzz mem_test proc_test elf_test load_test proc_create_test stack_test cspace_test spawn_test space_test guest_test cpio_test; do
	gcc -fsanitize=address,undefined -Wall -Wextra -Werror -Isotkernel/include -Isotkernel "tests/host/libsot/$t.c" -o "$T/$t"
	"$T/$t"
done
