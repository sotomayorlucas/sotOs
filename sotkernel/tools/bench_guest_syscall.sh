#!/usr/bin/env bash
# Guest-syscall cost, three answers in one boot (root/root_bench.c), repeated.  Usage: bench_guest_syscall.sh [runs] [host-cpu] [qemu accel args...]
#   default: 10 runs, QEMU/KVM pinned to one host CPU (pick a P-core; its SMT sibling should be idle).  Prints, per mode, the min of the
#   per-run minima and the median / min / max of the per-run medians (TSC ticks).  It does NOT change governor, turbo or SMT: report them
#   with the numbers (the full isolation protocol is tools/eval/t5-syscall/RESULTS.md).
set -uo pipefail
cd "$(dirname "$0")/.."
RUNS=${1:-10}; CPU=${2:-3}; shift 2 2>/dev/null || shift $# 2>/dev/null
ACCEL=("$@"); [ ${#ACCEL[@]} -gt 0 ] || ACCEL=(-enable-kvm -cpu host)
bash tools/build_kernel.sh /tmp/sotk-bk.elf >/dev/null || exit 2
bash tools/build_bench.sh /tmp/sotk-bb.elf >/dev/null || exit 2
out=$(mktemp)
for i in $(seq 1 "$RUNS"); do
    taskset -c "$CPU" timeout 120 qemu-system-x86_64 -kernel /tmp/sotk-bk.elf -initrd /tmp/sotk-bb.elf "${ACCEL[@]}" -smp 1 -display none -serial stdio \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -m 256 </dev/null 2>&1 | grep -a -E "^[ABC] " | sed "s/^/run$i /" >> "$out"
done
echo "governor=$(cat /sys/devices/system/cpu/cpu$CPU/cpufreq/scaling_governor 2>/dev/null) no_turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null) cpu=$CPU runs=$RUNS accel=${ACCEL[*]}"
python3 - "$out" <<'P'
import re, statistics, sys, collections
d = collections.defaultdict(list)
for l in open(sys.argv[1]):
    m = re.match(r'run\d+ ([ABC]) .*?min (\d+)\s+p50 (\d+)\s+p90 (\d+)\s+p99 (\d+)', l)
    if m: d[m.group(1)].append(tuple(int(x) for x in m.groups()[1:]))
names = {'A': 'A original (REGS_WRITE + Reply)', 'B': 'B SOT_REPLY_SYSRET', 'C': 'C SYSRET + shared fault frame'}
base = None
for k in 'ABC':
    v = d.get(k, [])
    if not v: print(k, "no data"); continue
    p50 = [x[1] for x in v]; med = statistics.median(p50)
    base = base or med
    print(f"{names[k]:34} min {min(x[0] for x in v):5}  p50 median {med:7.1f} (runs {min(p50)}..{max(p50)})  vs A {100*(med-base)/base:+.1f}%")
P
rm -f "$out"
