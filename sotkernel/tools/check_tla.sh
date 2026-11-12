#!/usr/bin/env bash
# Runs every BklIpi configuration and REQUIRES the expected outcome: the two correct designs must
# pass and the three defects must fail with the right diagnosis.  A model that never fails proves
# nothing, so a defect config that passes is a failure of this script.
set -uo pipefail
cd "$(dirname "$0")"
fail=0
run() {   # cfg expected-regex description
    out=$(bash ./tlc.sh "$1" BklIpi.tla 2>&1)
    if echo "$out" | grep -Eq "$2"; then echo "OK   · $1 · $3"
    else echo "FAIL · $1 · expected /$2/ · $3"; echo "$out" | grep -E "^Error|No error" | head -3; fail=1; fi
}
run BklIpi.cfg             "No error has been found"     "async kill + polling spin: no deadlock, reap safe"
run BklIpi-waits-poll.cfg  "No error has been found"     "kill waits for acks but the spin polls: also safe"
run BklIpi-defect.cfg      "Deadlock reached"            "kill waits + blind spin (IF=0): DEADLOCK, as in the design note"
run BklIpi-reap.cfg        "Invariant ReapSafe is violated"   "reap ignores acks: use-after-free"
run BklIpi-noepoch.cfg     "Invariant NoRunAfter is violated" "return-to-user skips the epoch check"
exit $fail
