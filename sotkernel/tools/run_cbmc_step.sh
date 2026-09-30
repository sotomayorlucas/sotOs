#!/usr/bin/env bash
# L1 inductive step for core/kern.c, in PARALLEL and split by property group.
#   run_cbmc_step.sh [op ...]     (default: 99 0..11; 99 = k_init establishes wf)
# Every (op, group) is its own CBMC run (CaDiCaL, formula slicing); JOBS of them at a time.  A run
# that hits the memory or time cap is reported as ERROR, never as OK.
#   env: EXTRA_DEFS (e.g. -DMUT_KILL_NO_EPOCH: check that a broken kernel is REJECTED)  JOBS (default 3)  CAP_MB (cap per run for groups 1-3, default 2500)  CAP4_MB (group 4, alone, default 7000)  TIMEOUT (s, default 1500)  PARTS ("1 2 3 4")
#
# MEMORY SAFETY (a previous run with 8 parallel jobs made the kernel OOM-killer take the whole session):
#   * every run is a systemd user scope with MemoryMax=CAP_MB and no swap: the cgroup kills THAT run only
#     (reported as ERROR), never the shell or anything else;
#   * every run sets its own oom_score_adj to 1000, so if the kernel does have to kill, CBMC goes first;
#   * admission control: a new run starts only when MemAvailable >= CAP_MB + 1500 MB, one admission at a
#     time with a pause so the previous run's memory shows up before the next check;
#   * a watchdog kills the biggest CBMC if MemAvailable drops under 1200 MB anyway.
set -uo pipefail
cd "$(dirname "$0")/../core"
CBMC="${CBMC:-$HOME/.local/opt/cbmc/usr/bin/cbmc}"
[ -x "$CBMC" ] || CBMC=$(command -v cbmc) || { echo "no cbmc"; exit 2; }
NAMES=(k_arena_create k_retype k_derive k_revoke k_touch k_sleep_on k_wake_all k_enter_kernel k_schedule k_arena_kill k_ipi_handler k_arena_reap)
ops=("$@"); [ ${#ops[@]} -gt 0 ] || ops=(99 0 1 2 3 4 5 6 7 8 9 10 11)
LOG=${LOGDIR:-/tmp/cbmc-step}; rm -rf "$LOG"; mkdir -p "$LOG"
export CBMC LOG CAP_MB="${CAP_MB:-2500}" TIMEOUT="${TIMEOUT:-1500}" RAMP="${RAMP:-12}"
export ARENA_MAX="${ARENA_MAX:-2}" MEM_PAGES="${MEM_PAGES:-2}" MAX_OBJS="${MAX_OBJS:-1}" MAX_CAPS="${MAX_CAPS:-2}"
export MAX_SLEEP="${MAX_SLEEP:-1}" MAX_RUNQ="${MAX_RUNQ:-1}" MAX_MBOX="${MAX_MBOX:-1}" UNWIND="${UNWIND:-5}"
avail_mb() { awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo; }
export -f avail_mb
one() {   # op part
    op=$1; part=$2
    # admission control: serialise, wait for headroom, let the memory of the previous start show up
    ( flock 9
      while [ "$(avail_mb)" -lt $(( CAP_MB + 1500 )) ]; do sleep 5; done
      sleep "${RAMP:-12}" ) 9>"$LOG/.admit"
    t0=$(date +%s)
    ( echo 1000 > /proc/self/oom_score_adj
      exec systemd-run --user --scope -q -p MemoryMax="${CAP_MB}M" -p MemorySwapMax=0 \
        timeout "$TIMEOUT" "$CBMC" cbmc_step.c kern.c arena.c -DOP="$op" -DPART="$part" \
        -DARENA_MAX=$ARENA_MAX -DMEM_PAGES=$MEM_PAGES -DMAX_OBJS=$MAX_OBJS -DMAX_CAPS=$MAX_CAPS \
        -DMAX_SLEEP=$MAX_SLEEP -DMAX_RUNQ=$MAX_RUNQ -DMAX_MBOX=$MAX_MBOX -DMAX_CPU=2 ${EXTRA_DEFS:-} \
        --object-bits 12 --unwind "$UNWIND" --unwinding-assertions --bounds-check --pointer-check \
        --signed-overflow-check --unsigned-overflow-check --slice-formula --sat-solver cadical \
        > "$LOG/op${op}_p${part}.log" 2>&1
    ) ; echo "rc=$?" >> "$LOG/op${op}_p${part}.log"
    dt=$(( $(date +%s) - t0 ))
    f="$LOG/op${op}_p${part}.log"
    if grep -q "VERIFICATION SUCCESSFUL" "$f"; then r=OK; elif grep -q "VERIFICATION FAILED" "$f"; then r=FAIL; else r=ERROR; fi
    echo "$op $part $r $dt" >> "$LOG/.done"            # one short line: atomic under O_APPEND
}
export -f one
jobs=()
for op in "${ops[@]}"; do
    if [ "$op" = 99 ]; then jobs+=("99 0"); continue; fi
    for part in ${PARTS:-1 2 3 4}; do jobs+=("$op $part"); done
done
total=${#jobs[@]}; : > "$LOG/.done"; start=$(date +%s); last=0
watchdog() {
    while :; do
        if [ "$(avail_mb)" -lt 1200 ]; then
            victim=$(ps -C cbmc -o pid= --sort=-rss | head -1)
            [ -n "$victim" ] && { echo "[watchdog] MemAvailable $(avail_mb) MB: matando cbmc $victim" >&2; kill -9 "$victim"; }
        fi
        sleep 2
    done
}
watchdog & wd=$!
trap 'kill $wd 2>/dev/null' EXIT
# Two phases so peak memory stays bounded: the small groups (1-3) JOBS at a time under CAP_MB, then the
# capability group (4, the heavy one) ALONE under CAP4_MB.
(
    printf '%s\n' "${jobs[@]}" | awk '$2 != 4' | xargs -r -P "${JOBS:-3}" -L1 bash -c 'one $0 $1'
    printf '%s\n' "${jobs[@]}" | awk '$2 == 4' | CAP_MB="${CAP4_MB:-7000}" xargs -r -P 1 -L1 bash -c 'one $0 $1'
) &
xp=$!
fmt() { printf '%dm%02ds' $(( $1 / 60 )) $(( $1 % 60 )); }
while kill -0 "$xp" 2>/dev/null; do
    sleep "${TICK:-15}"
    done_n=$(wc -l < "$LOG/.done"); el=$(( $(date +%s) - start )); run=$(pgrep -c -x cbmc || true)
    # a job's cost varies a lot (a group of loops vs. a whole operation): ETA = average job time so far
    # times the jobs left, spread over the running slots; it is an estimate, and says so.
    if [ "$done_n" -gt 0 ]; then
        avg=$(awk '{s+=$4} END {printf "%d", s/NR}' "$LOG/.done"); left=$(( total - done_n ))
        slots=$(( ${JOBS:-3} < left ? ${JOBS:-3} : (left > 0 ? left : 1) ))
        eta="~$(fmt $(( avg * left / slots ))) restante (media $(fmt "$avg")/run)"
    else eta="calculando…"; fi
    fails=$(grep -cE ' (FAIL|ERROR) ' "$LOG/.done" || true)
    echo "[avance] $done_n/$total runs · $run corriendo · transcurrido $(fmt "$el") · $eta · fallos/errores: $fails"
    # print each newly finished run
    n=$(wc -l < "$LOG/.done"); [ "$n" -gt "$last" ] && tail -n +$((last + 1)) "$LOG/.done" | awk '{printf "  [listo] op %s grupo %s -> %s (%ss)\n", $1, $2, $3, $4}'; last=$n
done
wait "$xp"
n=$(wc -l < "$LOG/.done"); [ "$n" -gt "$last" ] && tail -n +$((last + 1)) "$LOG/.done" | awk '{printf "  [listo] op %s grupo %s -> %s (%ss)\n", $1, $2, $3, $4}'
echo "[avance] terminado: $n/$total runs en $(fmt $(( $(date +%s) - start )))"
fail=0
for op in "${ops[@]}"; do
    name=$([ "$op" = 99 ] && echo k_init || echo "${NAMES[$op]}")
    parts=$([ "$op" = 99 ] && echo 0 || echo ${PARTS:-1 2 3 4}); st=OK; det=""
    for p in $parts; do
        f="$LOG/op${op}_p${p}.log"
        if grep -q "VERIFICATION SUCCESSFUL" "$f"; then :
        elif grep -q "VERIFICATION FAILED" "$f"; then st=FAIL; det+=" p$p:$(grep -E 'FAILURE' "$f" | sed 's/.*\] //' | head -3 | tr '\n' ';')"
        else st=ERROR; det+=" p$p:$(tail -2 "$f" | tr '\n' ' ' | cut -c1-80)"; fi
    done
    echo "$st · $name$det"; [ "$st" = OK ] || fail=1
done
exit $fail
