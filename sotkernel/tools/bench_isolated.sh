#!/usr/bin/env bash
# Guest-syscall benchmark with the host isolated: governor performance, turbo off, the SMT sibling of the measured CPU offline.  Needs sudo
# (it asks once).  Everything it changes is put back on exit, also on Ctrl-C or an error.
#   bench_isolated.sh [runs] [cpu]        default: 20 runs on CPU 3
set -uo pipefail
cd "$(dirname "$0")/.."
RUNS=${1:-20}; CPU=${2:-3}
SYS=/sys/devices/system/cpu
SIB=$(cut -d, -f1- "$SYS/cpu$CPU/topology/thread_siblings_list" | tr ',' '\n' | grep -vx "$CPU" | head -1)
GOV=$(cat "$SYS/cpu$CPU/cpufreq/scaling_governor"); NT=$(cat "$SYS/intel_pstate/no_turbo" 2>/dev/null || echo "")
set_val() { echo "$2" | sudo tee "$1" >/dev/null; }
restore() {
    set_val "$SYS/cpu$CPU/cpufreq/scaling_governor" "$GOV"
    [ -n "$NT" ] && set_val "$SYS/intel_pstate/no_turbo" "$NT"
    [ -n "$SIB" ] && set_val "$SYS/cpu$SIB/online" 1
    echo "restored: governor=$GOV no_turbo=${NT:-n/a} cpu${SIB:-?}=online"
}
sudo -v || exit 1
trap restore EXIT
set_val "$SYS/cpu$CPU/cpufreq/scaling_governor" performance
[ -n "$NT" ] && set_val "$SYS/intel_pstate/no_turbo" 1
[ -n "$SIB" ] && set_val "$SYS/cpu$SIB/online" 0
echo "isolated: cpu=$CPU sibling=${SIB:-none} governor=performance turbo=off  (running $RUNS runs)"
bash tools/bench_guest_syscall.sh "$RUNS" "$CPU"
