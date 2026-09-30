#!/usr/bin/env bash
# L2: deductive verification of core/arena.c with Frama-C/WP (Alt-Ergo).  Two halves, and the second matters as much:
#   1. the real source with its ACSL contracts and the four theorems must be proved COMPLETELY (every goal);
#   2. five broken copies of arena.c must NOT be: a proof that also accepts a broken program proves nothing.
# Needs Frama-C (see docs/tcb-budget.md for the rootless install: opam switch `framac`).
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"
eval "$(opam env --switch=framac 2>/dev/null)" || { echo "no opam switch 'framac'"; exit 2; }
export LD_LIBRARY_PATH="$HOME/.local/gmp/usr/lib/x86_64-linux-gnu"
command -v frama-c >/dev/null || { echo "no frama-c"; exit 2; }
SRC="$(cd "$(dirname "$0")/../core" && pwd)"
fail=0

prove() {   # dir -> prints "proved total"
    (cd "$1" && timeout 600 frama-c -wp -wp-rte -wp-prover alt-ergo -wp-timeout 30 -wp-par 4 -wp-no-print \
        arena.c arena_proofs.c -cpp-extra-args="-I." 2>&1) | sed -n 's/.*Proved goals: *\([0-9]*\) \/ *\([0-9]*\).*/\1 \2/p' | tail -1
}

read -r p t <<<"$(prove "$SRC")"
if [ -n "${p:-}" ] && [ "$p" = "$t" ] && [ "$t" -gt 200 ]; then echo "OK   · arena.c: $p / $t proof goals proved (contracts, no-overflow, 4 theorems)"
else echo "FAIL · arena.c: ${p:-?} / ${t:-?} goals proved"; fail=1; fi

mutant() {   # name, python expression body that edits `s`
    local name=$1 body=$2 d; d=$(mktemp -d); cp "$SRC"/arena.c "$SRC"/arena.h "$SRC"/arena_proofs.c "$SRC"/overflow.h "$SRC"/kassert.h "$d"/
    python3 - "$d/arena.c" <<PY
import sys
p = sys.argv[1]; s = open(p).read(); o = s
$body
assert s != o, "mutation did not apply"
open(p, "w").write(s)
PY
    read -r mp mt <<<"$(prove "$d")"
    if [ -n "${mp:-}" ] && [ "$mp" != "$mt" ]; then echo "OK   · broken arena.c ($name) NOT proved: $mp / $mt"
    else echo "FAIL · broken arena.c ($name) was proved (${mp:-?} / ${mt:-?}): the proof has no teeth"; fail=1; fi
    rm -rf "$d"
}
mutant "kill does not advance the epoch" 's = s.replace("a->a_epoch++;", "(void)0;", 1)'
mutant "reuse restarts the epoch" 's = s.replace("	a->a_mark = a->a_base;\n	a->a_cpus = 0;", "	a->a_epoch = 1;\n	a->a_mark = a->a_base;\n	a->a_cpus = 0;", 1)'
mutant "reap ignores the acks" 's = s.replace("if (A_LOAD(&a->a_acks) != a->a_cpus)\n		return -1;", "", 1)'
mutant "retype without the end bound" 's = s.replace("if (end > a->a_end)\n		return -1;", "", 1)'
mutant "cap_valid ignores the epoch" 's = s.replace(" && arena_tab[id].a_epoch == c->c_epoch", "", 1)'
exit $fail
