#!/usr/bin/env bash
# L1 for core/kern.c: (1) every operation preserves the invariant wf() from ANY well-formed state
# (inductive step, 13 x 4 property groups), and (2) four broken kernels (-DMUT_*) are REJECTED.
# Heavy (about 20 min on 22 cores, at most ~7 GB) and opt-in: `just test-sotkernel-cbmc`.  Needs CBMC
# (ver docs/tcb-budget.md; the runner sets memory caps so it cannot take the machine down).
set -uo pipefail
cd "$(dirname "$0")"
fail=0
echo "== 1. el nucleo correcto: las 14 operaciones deben verificar"
bash ./run_cbmc_step.sh 2>&1 | grep -E "^(OK|FAIL|ERROR) ·|\[avance\] terminado" || fail=1
bash -c 'exit 0'
echo "== 2. cuatro nucleos rotos: cada uno DEBE ser rechazado (si pasa, el invariante no tiene dientes)"
for spec in "KILL_NO_EPOCH 9" "REAP_NO_ACK 11" "RETYPE_NO_ZERO 1" "REVOKE_SKIP 3" "REAP_KEEP_CAPS 11"; do   # DELETE_ORPHANS (op 12) needs >= 3 caps (parent, victim, child) to show: CBMC at 4 caps did not finish in 25 min, so that mutant is rejected by spec/difftest.py (L0), not here
    set -- $spec
    out=$(EXTRA_DEFS="-DMUT_$1" LOGDIR=/tmp/cbmc-mut-$1 bash ./run_cbmc_step.sh "$2" 2>&1 | grep -E "^(OK|FAIL|ERROR) ·")
    if echo "$out" | grep -q '^FAIL ·'; then echo "OK   · MUT_$1 rechazado: $(echo "$out" | sed 's/.*\] //' | cut -c1-90)"
    else echo "FAIL · MUT_$1 NO fue rechazado: el invariante no lo ve"; fail=1; fi
done
exit $fail
