#!/usr/bin/env bash
# L1 directed for k_delete (core/cbmc_delete.c): on a chain A > B > C, deleting any one of them reparents correctly and a later
# revoke still reaches the descendants.  The kernel as it is must verify; MUT_DELETE_ORPHANS must be REJECTED.  Takes seconds.
# (The inductive step in check_cbmc.sh cannot show this defect: it needs three capabilities and the symbolic step at four did not finish.)
set -uo pipefail
cd "$(dirname "$0")/../core"
CBMC="${CBMC:-$HOME/.local/opt/cbmc/usr/bin/cbmc}"
[ -x "$CBMC" ] || CBMC=$(command -v cbmc) || { echo "no cbmc"; exit 2; }
run() { timeout 900 "$CBMC" cbmc_delete.c kern.c arena.c -DARENA_MAX=2 -DMEM_PAGES=2 -DMAX_CAPS=4 -DMAX_SLEEP=1 -DMAX_RUNQ=1 -DMAX_MBOX=1 -DMAX_CPU=2 "$@" \
    --object-bits 12 --unwind 6 --unwinding-assertions --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --sat-solver cadical 2>&1; }
fail=0
out=$(run); echo "$out" | grep -q "VERIFICATION SUCCESSFUL" && echo "OK   · k_delete: the chain is reparented for every victim" || { echo "FAIL · k_delete does not verify"; fail=1; }
out=$(run -DMUT_DELETE_ORPHANS); echo "$out" | grep -q "VERIFICATION FAILED" && echo "OK   · MUT_DELETE_ORPHANS rejected" || { echo "FAIL · MUT_DELETE_ORPHANS was NOT rejected"; fail=1; }
exit $fail
