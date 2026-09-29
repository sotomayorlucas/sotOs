#!/usr/bin/env bash
# L1 bounded model checking of core/kern.c with CBMC.  Usage: run_cbmc.sh [DEPTH] [extra cbmc args]
# Table sizes are shrunk with -D so the state space stays finite; the claim is exactly
# "no violation of I1..I6/Z/cdt within DEPTH operations on tables of these sizes".
set -uo pipefail
cd "$(dirname "$0")/../core"
CBMC="${CBMC:-$HOME/.local/opt/cbmc/usr/bin/cbmc}"
[ -x "$CBMC" ] || CBMC=$(command -v cbmc) || { echo "no cbmc (ver docs/tcb-budget.md)"; exit 2; }
DEPTH="${1:-4}"; shift || true
exec "$CBMC" cbmc_harness.c kern.c arena.c \
    -DDEPTH="$DEPTH" -DARENA_MAX=3 -DMEM_PAGES=4 -DMAX_OBJS=2 -DMAX_CAPS=4 -DMAX_SLEEP=2 -DMAX_RUNQ=2 -DMAX_MBOX=2 -DMAX_CPU=2 \
    --unwind $((DEPTH + 8)) --unwinding-assertions --bounds-check --pointer-check \
    --signed-overflow-check --unsigned-overflow-check "$@"
