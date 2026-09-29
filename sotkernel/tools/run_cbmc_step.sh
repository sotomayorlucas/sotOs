#!/usr/bin/env bash
# L1 inductive step for core/kern.c, in PARALLEL and split by property group.
#   run_cbmc_step.sh [op ...]     (default: 99 0..11; 99 = k_init establishes wf)
# Every (op, group) is its own CBMC run (CaDiCaL, formula slicing); JOBS of them at a time.  A run
# that hits the memory or time cap is reported as ERROR, never as OK.
#   env: JOBS (default 8)  MEMKB (per run, default 4000000)  TIMEOUT (s, default 1500)  PARTS ("1 2 3 4")
set -uo pipefail
cd "$(dirname "$0")/../core"
CBMC="${CBMC:-$HOME/.local/opt/cbmc/usr/bin/cbmc}"
[ -x "$CBMC" ] || CBMC=$(command -v cbmc) || { echo "no cbmc"; exit 2; }
NAMES=(k_arena_create k_retype k_derive k_revoke k_touch k_sleep_on k_wake_all k_enter_kernel k_schedule k_arena_kill k_ipi_handler k_arena_reap)
ops=("$@"); [ ${#ops[@]} -gt 0 ] || ops=(99 0 1 2 3 4 5 6 7 8 9 10 11)
LOG=${LOGDIR:-/tmp/cbmc-step}; rm -rf "$LOG"; mkdir -p "$LOG"
export CBMC LOG MEMKB="${MEMKB:-4000000}" TIMEOUT="${TIMEOUT:-1500}"
export ARENA_MAX="${ARENA_MAX:-2}" MEM_PAGES="${MEM_PAGES:-2}" MAX_OBJS="${MAX_OBJS:-1}" MAX_CAPS="${MAX_CAPS:-2}"
export MAX_SLEEP="${MAX_SLEEP:-1}" MAX_RUNQ="${MAX_RUNQ:-1}" MAX_MBOX="${MAX_MBOX:-1}" UNWIND="${UNWIND:-5}"
one() {   # op part
    op=$1; part=$2; t0=$(date +%s)
    ( ulimit -v "$MEMKB"; timeout "$TIMEOUT" "$CBMC" cbmc_step.c kern.c arena.c -DOP="$op" -DPART="$part" \
        -DARENA_MAX=$ARENA_MAX -DMEM_PAGES=$MEM_PAGES -DMAX_OBJS=$MAX_OBJS -DMAX_CAPS=$MAX_CAPS \
        -DMAX_SLEEP=$MAX_SLEEP -DMAX_RUNQ=$MAX_RUNQ -DMAX_MBOX=$MAX_MBOX -DMAX_CPU=2 \
        --object-bits 12 --unwind "$UNWIND" --unwinding-assertions --bounds-check --pointer-check \
        --signed-overflow-check --unsigned-overflow-check --slice-formula --sat-solver cadical \
        > "$LOG/op${op}_p${part}.log" 2>&1; echo "rc=$?" >> "$LOG/op${op}_p${part}.log" )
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
printf '%s\n' "${jobs[@]}" | xargs -P "${JOBS:-8}" -L1 bash -c 'one $0 $1' &
xp=$!
fmt() { printf '%dm%02ds' $(( $1 / 60 )) $(( $1 % 60 )); }
while kill -0 "$xp" 2>/dev/null; do
    sleep "${TICK:-15}"
    done_n=$(wc -l < "$LOG/.done"); el=$(( $(date +%s) - start )); run=$(pgrep -c -x cbmc || true)
    # a job's cost varies a lot (a group of loops vs. a whole operation): ETA = average job time so far
    # times the jobs left, spread over the running slots; it is an estimate, and says so.
    if [ "$done_n" -gt 0 ]; then
        avg=$(awk '{s+=$4} END {printf "%d", s/NR}' "$LOG/.done"); left=$(( total - done_n ))
        slots=$(( ${JOBS:-8} < left ? ${JOBS:-8} : (left > 0 ? left : 1) ))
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
