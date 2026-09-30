#!/usr/bin/env bash
# Boots the kernel image under QEMU and checks what it printed AND how it exited.
#   * the correct kernel must print every expected line and exit 33 (isa-debug-exit 0x10);
#   * two deliberately broken kernels must DIE with exit 35 and the right diagnosis:
#       -DSELFTEST_PANIC    boot_alloc() after boot_handoff()  -> "kassert failed: !ba_frozen"
#       -DSELFTEST_WX_BUG   .text mapped writable+executable   -> the W^X audit must trip
# Runs under TCG by default; QEMU_KVM=1 also runs the correct kernel under KVM with -cpu host.
set -uo pipefail
cd "$(dirname "$0")"
fail=0
boot() {  # elf [extra qemu args]
    local elf=$1; shift
    timeout 30 qemu-system-x86_64 -kernel "$elf" -display none -serial stdio \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -m 256 "$@" 2>&1
}
expect() {  # desc rc-wanted output pattern...
    local desc=$1 want=$2 out=$3; shift 3
    if [ "$RC" != "$want" ]; then echo "FAIL · $desc: exit $RC, wanted $want"; fail=1; return; fi
    for pat in "$@"; do
        if ! echo "$out" | grep -qE -- "$pat"; then echo "FAIL · $desc: missing /$pat/"; fail=1; return; fi
    done
    echo "OK   · $desc"
}
bash build_kernel.sh /tmp/sotk-good.elf >/dev/null || { echo "FAIL · build"; exit 1; }
out=$(boot /tmp/sotk-good.elf -cpu max); RC=$?
expect "correct kernel boots, exits 33" 33 "$out" \
    "long mode|sotkernel F1" "memmap\[[0-9]\] .*RAM" "#BP and #UD delivered and returned" \
    "boot tables have [0-9]+ leaves, [1-9][0-9]* writable\+executable" \
    "kernel tables have [1-9][0-9]* leaves, 0 writable\+executable" "SMEP=1" "tsc: [0-9]+ Hz" \
    "allocator frozen" "F1 boot ok"
for n in 1 4 8; do
    out=$(boot /tmp/sotk-good.elf -cpu max -smp $n); RC=$?
    expect "SMP: -smp $n, every CPU comes up" 33 "$out" "ACPI MADT lists $n CPU" "smp: $n of $n CPUs online" "F1 boot ok"
    if [ "$n" -gt 1 ]; then
        for c in $(seq 1 $((n - 1))); do echo "$out" | grep -q "cpu $c: online" || { echo "FAIL · -smp $n: cpu $c never printed"; fail=1; }
        done
    fi
done
if [ "${QEMU_KVM:-0}" = 1 ]; then
    out=$(boot /tmp/sotk-good.elf -enable-kvm -cpu host -smp 4); RC=$?
    expect "SMP under KVM (-smp 4, -cpu host)" 33 "$out" "smp: 4 of 4 CPUs online" "F1 boot ok"
fi
if [ "${QEMU_KVM:-0}" = 1 ]; then
    out=$(boot /tmp/sotk-good.elf -enable-kvm -cpu host); RC=$?
    expect "correct kernel boots under KVM (-cpu host)" 33 "$out" "F1 boot ok" "0 writable\+executable"
fi
bash build_kernel.sh /tmp/sotk-panic.elf -DSELFTEST_PANIC >/dev/null || fail=1
out=$(boot /tmp/sotk-panic.elf -cpu max); RC=$?
expect "boot_alloc after handoff is a panic, exit 35" 35 "$out" "PANIC: kassert failed: !ba_frozen"
bash build_kernel.sh /tmp/sotk-wx.elf -DSELFTEST_WX_BUG >/dev/null || fail=1
out=$(boot /tmp/sotk-wx.elf -cpu max); RC=$?
expect "a W+X .text is caught by the audit, exit 35" 35 "$out" "PANIC: kassert failed: now.leaves > 0 && now.writable_exec == 0"
bash build_kernel.sh /tmp/sotk-sipi.elf -DSELFTEST_BAD_SIPI >/dev/null || fail=1
out=$(boot /tmp/sotk-sipi.elf -cpu max -smp 4); RC=$?
expect "a wrong SIPI vector: the AP never comes up and the kernel says so, exit 35" 35 "$out" "PANIC: kassert failed: cpus_online >= want"
exit $fail
