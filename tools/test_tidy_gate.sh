#!/usr/bin/env bash
# sotOs · does tools/tidy-gate.sh actually fail when it should?
#
# A gate nobody has watched fail is a gate nobody has tested, and this tree has
# already paid for that once: `test-tls13-unit` was carried as a FAIL through a
# whole certification because nothing checked whether the failure was real.  A
# gate that guards against rot is exactly the kind that can quietly stop
# guarding -- it passes either way, which is the same signal it gives when
# everything is fine.
#
# So each failure direction is provoked on purpose and the tree is restored.
# The two source files it touches are restored from a COPY taken at the start,
# by a trap, whatever way the script ends.  The first version restored with
# `git checkout --`, which is only the file "as it was" when the file had no
# uncommitted work in it -- so it refused to run on a tree in progress, which is
# when a gate is most worth checking, and on any other tree it would have thrown
# the work away.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

KEEP=$(mktemp -d) || exit 2
cp -p src/lucas/clock.c "$KEEP/clock.c" && cp -p src/lucas/iomux.c "$KEEP/iomux.c" || exit 2
restore() {
  cp -p "$KEEP/clock.c" src/lucas/clock.c
  cp -p "$KEEP/iomux.c" src/lucas/iomux.c
}
trap 'restore; rm -rf "$KEEP"; rm -f docs/sysret-align-audit.md' EXIT

pass=0; fails=0
chk() {
  if [ "$2" = "$3" ]; then echo "  ok   $1 (exit $2)"; pass=$((pass+1))
  else echo "  FAIL $1: got exit $2, wanted $3"; fails=$((fails+1)); fi
}

echo "=== tidy-gate self test ==="
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "clean tree passes" $? 0

# 1 · a reference to a document that exists nowhere and is not on the list.
#
# The name is assembled at runtime rather than written out, because the gate
# scans tools/ too: spelling it literally here would make THIS FILE a permanent
# dangling reference and the gate would fail against a clean tree forever.  It
# did, on the first run -- the test broke the thing it was testing.
FAKE="docs/$(printf 'no-such-%s' 'doc-xyz').md"
echo "/* see $FAKE */" >> src/lucas/clock.c
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "new dangling reference fails" $? 1
restore

# 2 · a listed gap that comes back · the direction most gap lists never check
echo 'placeholder' > docs/sysret-align-audit.md
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "stale gap-list entry fails" $? 1
rm -f docs/sysret-align-audit.md

# 3 · one more marker than the baseline
echo '/* TODO: added by the tidy-gate self test */' >> src/lucas/clock.c
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "TODO growth fails" $? 1
restore

# 3b · the Spanish word is not a marker ("TODO O NADA" is "all or nothing").  Counting it is what took the
#      gate to 62 against a baseline of 21 with no marker added, and left it red for a reason nobody could fix.
echo '/* TODO O NADA: o entra TODO el lote o no entra nada */' >> src/lucas/clock.c
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "the Spanish word TODO is not a marker" $? 0
restore

# 4 · a row marked CLOSED whose file is gone
TMP=$(mktemp -d)
mv docs/eval/results-template.md "$TMP/rt.md"
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "CLOSED entry with no file fails" $? 1
mv "$TMP/rt.md" docs/eval/results-template.md; rmdir "$TMP"

# 5 · a second definition of SOTBOX_MAX_SLOTS.  Eight fallback copies said 8 while the real one said 16, and one
#     of them made the timer tick skip half the boxes.  There are none now; one coming back must fail, even
#     with the right value -- the next change of the real one would leave it behind again.
printf '#ifndef SOTBOX_MAX_SLOTS\n#define SOTBOX_MAX_SLOTS 16\n#endif\n' >> src/lucas/iomux.c
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "a second SOTBOX_MAX_SLOTS fails" $? 1
restore

bash tools/tidy-gate.sh >/dev/null 2>&1; chk "tree restored, passes again" $? 0

echo
echo "$pass passed, $fails failed"
[ "$fails" -eq 0 ] && echo "=== TIDY GATE SELF TEST: PASS ===" \
                   || echo "=== TIDY GATE SELF TEST: FAIL ==="
exit $((fails > 0))
