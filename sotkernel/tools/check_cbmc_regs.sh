#!/usr/bin/env bash
# L1 for regcheck.h (core/cbmc_regs.c, K4): every register value user space can hand the kernel and get accepted can be loaded
# in ring 0 without a fault.  Fully symbolic, no bound.  The kernel as it is must verify; MUT_REGS_GS_ANY (the GS-base panic)
# and MUT_REGS_RFLAGS_ALL must be REJECTED.  Takes seconds.
set -uo pipefail
cd "$(dirname "$0")/../core"
CBMC="${CBMC:-$HOME/.local/opt/cbmc/usr/bin/cbmc}"
[ -x "$CBMC" ] || CBMC=$(command -v cbmc) || { echo "no cbmc"; exit 2; }
run() { timeout 600 "$CBMC" cbmc_regs.c -I../include -I. "$@" --bounds-check --pointer-check --signed-overflow-check \
    --unsigned-overflow-check --sat-solver cadical 2>&1; }
fail=0
out=$(run); echo "$out" | grep -q "VERIFICATION SUCCESSFUL" && echo "OK   · regcheck: every accepted register can be loaded in ring 0" || { echo "FAIL · regcheck does not verify"; echo "$out" | grep -E "FAILURE|error" | head; fail=1; }
for m in MUT_REGS_GS_ANY MUT_REGS_RFLAGS_ALL; do
    out=$(run -D$m); echo "$out" | grep -q "VERIFICATION FAILED" && echo "OK   · $m rejected" || { echo "FAIL · $m was NOT rejected"; fail=1; }
done
exit $fail
