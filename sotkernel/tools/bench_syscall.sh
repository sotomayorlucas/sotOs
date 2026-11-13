#!/bin/bash
# bench_syscall.sh -- what a system call costs a Linux process, on QEMU/KVM alone and on this monitor with each level of vigilance.  The same init (guest/init.c, INIT_BENCH: 3000 getpid calls timed
# by the process's own TSC) and the same kernel image in every row.  Needs LINUX_BZIMAGE=<bzImage> and VT-x (nested, if this is a VM); the kernel without the root's 5 s limit (/tmp/sotk-vmk-wait.elf) is built here if it is not there.
#
#   LINUX_BZIMAGE=<bzImage> [RUNS=3] tools/bench_syscall.sh
#
# Rows:  plain    QEMU/KVM, no monitor (the process is a guest one level up from the others: a syscall does not exit, so the number is comparable)
#        none     this monitor, no vigilance
#        intercept  syscalls provoke the exit and are completed, nothing is written (the mechanism: a policy file with "allow *")
#        text     TRACE=1: every call on the console as text
#        json     TRACE=json: every call as an OCSF line
#        json-quiet  TRACE=json, the process's lines are not written (TRACE_QUIET=init)
set -e
cd "$(dirname "$0")"
: "${LINUX_BZIMAGE:?set LINUX_BZIMAGE=<bzImage>}"
RUNS=${RUNS:-3}
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
[ -e /tmp/sotk-vmk-wait.elf ] || SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk-wait.elf -DROOT_WAIT_FOREVER >/dev/null	# the test kernel without the 5 s limit on the root task
clang -target x86_64-unknown-none-elf -ffreestanding -fno-pic -fno-pie -nostdlib -static -fno-stack-protector -fno-builtin -O2 -Wall -Wextra -Werror -mno-sse -mno-mmx -DINIT_BENCH -c ../guest/init.c -o "$D/ginit.o" 2>/dev/null \
  || clang -target x86_64-unknown-none-elf -ffreestanding -fno-pic -fno-pie -nostdlib -static -fno-stack-protector -fno-builtin -O2 -Wall -Wextra -Werror -mno-sse -mno-mmx -DINIT_BENCH -c guest/init.c -o "$D/ginit.o"
ld -static -nostdlib --build-id=none -o "$D/ginit.elf" "$D/ginit.o"
python3 make_initramfs.py "$D/ginit.elf" "$D/initrd.cpio" 2>/dev/null || python3 tools/make_initramfs.py "$D/ginit.elf" "$D/initrd.cpio"
printf 'allow *\n' > "$D/allow.txt"
extract() { grep -ao 'syscall bench: 3000 getpid calls, [0-9]* ticks, [0-9]* ticks per call' | head -1 | sed 's/.*calls, \([0-9]*\) ticks, \([0-9]*\) ticks per call/\2/'; }
run_plain() { timeout 60 qemu-system-x86_64 -kernel "$LINUX_BZIMAGE" -initrd "$D/initrd.cpio" -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial stdio -no-reboot \
    -append "console=ttyS0,115200 rdinit=/init pci=off nokaslr tsc=reliable mitigations=off loglevel=7 panic=-1 reboot=k" < /dev/null 2>&1 | extract; }
run_ours() { # build-env...   QEMU runs until the process has printed its number (or 300 s), then it is stopped
    env BENCH=1 "$@" bash build_vmm.sh "$LINUX_BZIMAGE" "$D/vmm.elf" >/dev/null
    local log="$D/run.log" pid; : > "$log"
    qemu-system-x86_64 -kernel /tmp/sotk-vmk-wait.elf -initrd "$D/vmm.elf" -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial stdio \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot < /dev/null > "$log" 2>&1 &
    pid=$!
    for _ in $(seq 1 600); do grep -aq "ticks per call" "$log" && break; kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
    extract < "$log"; }
median() { sort -n | awk '{a[NR]=$1} END{ if (NR) print a[int((NR+1)/2)]; else print "?" }'; }
row() { # name cmd...
    local name=$1; shift; local v=()
    for _ in $(seq 1 "$RUNS"); do v+=("$("$@")"); done
    local med; med=$(printf '%s\n' "${v[@]}" | grep -E '^[0-9]+$' | median)
    printf '%-12s %8s ticks/call   (runs: %s)\n' "$name" "$med" "${v[*]}"
    echo "$name $med" >> "$D/res"
}
: > "$D/res"
row plain        run_plain
row none         run_ours
row intercept    run_ours SYS_POLICY="$D/allow.txt"
row text         run_ours TRACE=1
row json         run_ours TRACE=json
row json-quiet   run_ours TRACE=json TRACE_QUIET=init
python3 - "$D/res" <<'P'
import sys
r = dict(l.split() for l in open(sys.argv[1]))
try:
    base = float(r["plain"])
    print("\nrelative to plain QEMU/KVM:", ", ".join("%s x%.0f" % (k, float(v) / base) for k, v in r.items() if k != "plain" and v.isdigit()))
except (KeyError, ValueError, ZeroDivisionError):
    print("\n(no baseline to compare with)")
P
