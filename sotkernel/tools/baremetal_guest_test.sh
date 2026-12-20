#!/usr/bin/env bash
# The ISO that measures a Linux guest on the VM module on a real machine (GUEST_BZIMAGE=... make_baremetal_iso.sh), rehearsed: GRUB (UEFI,
# OVMF) -> Multiboot2 -> sotKernel with the VM module -> the monitor -> Linux -> init.  On the machine the only output is the screen, with
# no scrolling, so what is checked is the LAST PAGE: init's measurement lines are on it and, with the kernel's closing lines under them, it
# is short enough for a screen of 33 rows (the fewest fbcon.c gives a common panel).  Read from the serial port, where the page starts at a
# form feed.  What this does not cover is the machine itself (docs/baremetal.md).
#   baremetal_guest_test.sh <bzImage> [mutant]      mutant: keepall (VMM built with MUT_RESULTS_KEEP_ALL: the page must be found too long)
#                                                           heap4g  (kernel built with MUT_HEAP_ABOVE_4G: it must not boot)
# The machine has 6 GiB: most of its RAM lies above 4 GiB, as on a real one.  With 2 GiB this test passed and the real machine showed
# a black screen: the kernel took its boot heap from the largest range, the one above 4 GiB, which its boot map does not reach.
set -uo pipefail
cd "$(dirname "$0")/.."
BZ=${1:?usage: baremetal_guest_test.sh <bzImage> [keepall]}; MODE=${2:-normal}
OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
for t in grub-mkrescue xorriso qemu-system-x86_64; do command -v $t >/dev/null || { echo "SKIP · $t missing"; exit 0; }; done
[ -f "$OVMF" ] && [ -f "$VARS" ] && [ -w /dev/kvm ] || { echo "SKIP · OVMF or KVM missing"; exit 0; }
QP=0; W=$(mktemp -d); trap 'kill $QP 2>/dev/null; rm -rf "$W"' EXIT
D=""; [ "$MODE" = keepall ] && D="-DMUT_RESULTS_KEEP_ALL"
K=""; [ "$MODE" = heap4g ] && K="-DMUT_HEAP_ABOVE_4G"
SOTK_KFLAGS="$K" GUEST_BZIMAGE="$BZ" VMM_DEFS="$D" bash tools/make_baremetal_iso.sh "$W/t.iso" >/dev/null 2>&1 || { echo "FAIL · build the guest ISO"; exit 1; }
cp "$VARS" "$W/vars.fd"
qemu-system-x86_64 -enable-kvm -cpu host -smp 1 -m 6144 -machine q35 -drive if=pflash,format=raw,readonly=on,file="$OVMF" -drive if=pflash,format=raw,file="$W/vars.fd" \
    -cdrom "$W/t.iso" -vga std -display none -serial file:"$W/serial.log" -no-reboot >"$W/qemu.log" 2>&1 &
QP=$!
for i in $(seq 1 120); do grep -aqE "F1 boot ok|PANIC" "$W/serial.log" 2>/dev/null && break; sleep 1; done
sleep 1
page=$(tr -d '\r' < "$W/serial.log" | sed -n '/\f--- sotHyper: what/,$p')
n=$(printf '%s\n' "$page" | wc -l)
ok=1
printf '%s\n' "$page" | grep -aq "init: rdtsc;cpuid;rdtsc after a pause, ten times: median [0-9]* mean [0-9]* worst [0-9]* backwards [0-9]*" || ok=0
printf '%s\n' "$page" | grep -aq "init: CPUID.1:ECX hypervisor=0 vmx=0" || ok=0
printf '%s\n' "$page" | grep -aq "sotkernel: F1 boot ok" || ok=0
if [ "$MODE" = heap4g ]; then
    if [ $ok = 0 ] && grep -aq "PANIC: exception 14" "$W/serial.log"; then echo "OK   · broken kernel (MUT_HEAP_ABOVE_4G: the boot heap is the largest range, wherever it is): it faults at boot with 6 GiB: caught"; exit 0; fi
    echo "FAIL · broken kernel (MUT_HEAP_ABOVE_4G): not caught"; exit 1
fi
if [ "$MODE" = keepall ]; then
    if [ $ok = 1 ] && [ "$n" -gt 33 ]; then echo "OK   · broken monitor (MUT_RESULTS_KEEP_ALL: every line of init kept): the last page is $n lines, too long for a 33-row screen: caught"; exit 0; fi
    echo "FAIL · broken monitor (MUT_RESULTS_KEEP_ALL): not caught (last page: $n lines)"; exit 1
fi
if [ $ok = 1 ] && [ "$n" -le 33 ]; then
    echo "OK   · real-hardware path with a Linux guest (UEFI rehearsal): init's measurements are on the last page ($n lines, a screen has 33 or more)"
else
    echo "FAIL · real-hardware path with a Linux guest: the measurements are not on the last page, or it is too long ($n lines, wanted <= 33)"; tail -5 "$W/serial.log"; exit 1
fi
