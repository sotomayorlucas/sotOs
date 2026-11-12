#!/usr/bin/env bash
# Build the freestanding kernel image (ELF64 with a PVH note, boots under QEMU -kernel).
#   build_kernel.sh [out.elf] [extra clang flags...]      e.g. -DSELFTEST_PANIC
# Sizes of the kernel tables (memory pool in pages, capabilities, arenas): SOTK_MEM_PAGES, SOTK_MAX_CAPS, SOTK_ARENA_MAX.
set -euo pipefail
cd "$(dirname "$0")/../core"
OUT="${1:-/tmp/sotk.elf}"; shift || true
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
CF=(-target x86_64-unknown-none-elf -ffreestanding -fno-pic -fno-pie -mno-red-zone -mno-sse -mno-mmx -mno-avx
    -mcmodel=kernel -I../include -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -Wframe-larger-than=1024 -O2 -I. -DMEM_PAGES=${SOTK_MEM_PAGES:-1024} -DMAX_CAPS=${SOTK_MAX_CAPS:-2048} -DARENA_MAX=${SOTK_ARENA_MAX:-64} -DMAX_SLEEP=16 -DROOT_SLOTS=${SOTK_ROOT_SLOTS:-1024} ${SOTK_EXTRA:-} -DBOOT_VIRT_OFFSET=0xFFFF800000000000ULL "$@")
objs=()
# K3 · what runs in ring 0 is what the TCB budget counts (tools/loc.py reads these two lists).  SOTK_PRODUCTION=1 leaves the
# boot-time self-tests out of the image: their ring-3 programs (user_prog.S), the portal/scheduler/IPC tests and the SMP
# stress live in ring 0 but no deployment needs them; tools/qemu_test.sh builds the full image and runs them.
KERNEL_SRCS="arch/x86_64/entry.S arch/x86_64/isr.S arch/x86_64/main.c arch/x86_64/idt.c arch/x86_64/serial.c arch/x86_64/fbcon.c
    arch/x86_64/panic.c string.c arch/x86_64/memmap.c arch/x86_64/paging.c arch/x86_64/tsc.c arch/x86_64/cpu.c arch/x86_64/cpuid.c
    arch/x86_64/vtsc.c arch/x86_64/acpi.c arch/x86_64/apic.c arch/x86_64/smp.c arch/x86_64/bkl.c arch/x86_64/trampoline.S
    arch/x86_64/uspace.c arch/x86_64/syscall.c arch/x86_64/portal.c arch/x86_64/sched.c arch/x86_64/ipc.c arch/x86_64/root.c
    arch/x86_64/objs.c arch/x86_64/irq.c arena.c kern.c kprintf.c bootalloc.c"
SELFTEST_SRCS="arch/x86_64/smp_stress.c arch/x86_64/test_portal.c arch/x86_64/test_sched.c arch/x86_64/test_ipc.c arch/x86_64/user_prog.S"
# The VMX root module (SOTK_VMX=1) is optional and counted apart from the base TCB (docs/tcb-budget.md, amendment 2026-10-29).
# One image runs on either vendor: the module that fits the CPU comes up (vm.c), the other skips itself.
VMX_SRCS="arch/x86_64/vmx.c arch/x86_64/vmx_vm.c arch/x86_64/vmx.S arch/x86_64/vmx_guest.S arch/x86_64/vm_cpu.c arch/x86_64/vm.c
    arch/x86_64/svm.c arch/x86_64/svm_vm.c arch/x86_64/svm.S arch/x86_64/svm_guest.S"
srcs="$KERNEL_SRCS"
if [ "${SOTK_PRODUCTION:-0}" = 1 ]; then CF+=(-DSOTK_PRODUCTION); else srcs="$srcs $SELFTEST_SRCS"; fi
if [ "${SOTK_VMX:-0}" = 1 ]; then CF+=(-DSOTK_VMX); srcs="$srcs $VMX_SRCS"; fi
for f in $srcs; do
    o="$OBJ/$(echo "$f" | tr / _).o"; clang "${CF[@]}" -c "$f" -o "$o"; objs+=("$o")
done
ld --no-warn-rwx-segments -T arch/x86_64/linker.ld -z max-page-size=4096 -nostdlib -static -o "$OUT" "${objs[@]}"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
