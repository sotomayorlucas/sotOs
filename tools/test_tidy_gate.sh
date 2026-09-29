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
# Uses `git checkout --` and explicit moves, so a crash mid-run leaves at worst
# an untracked file, never a lost edit.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

# Refuse to run against a dirty working tree: the restores below would discard
# real edits.
if ! git diff --quiet -- src/lucas/clock.c src/lucas/iomux.c docs/ 2>/dev/null; then
  echo "[tidy-test] BLOCKED: uncommitted changes in src/lucas/clock.c, iomux.c or docs/"
  exit 2
fi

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
git checkout -- src/lucas/clock.c

# 2 · a listed gap that comes back · the direction most gap lists never check
echo 'placeholder' > docs/sysret-align-audit.md
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "stale gap-list entry fails" $? 1
rm -f docs/sysret-align-audit.md

# 3 · one more marker than the baseline
echo '/* TODO: added by the tidy-gate self test */' >> src/lucas/clock.c
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "TODO growth fails" $? 1
git checkout -- src/lucas/clock.c

# 4 · a row marked CLOSED whose file is gone
TMP=$(mktemp -d)
mv docs/eval/results-template.md "$TMP/rt.md"
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "CLOSED entry with no file fails" $? 1
mv "$TMP/rt.md" docs/eval/results-template.md; rmdir "$TMP"

# 5 · a fallback SOTBOX_MAX_SLOTS that drifts from the real one.  This is the
#     check whose first version silently passed: it excluded the real header by
#     matching its PATH as text, and every fallback line names that path in its
#     own comment, so the filter deleted exactly the lines under test.  A check
#     that finds nothing looks identical to a check that finds nothing wrong.
sed -i 's/^#define SOTBOX_MAX_SLOTS 8/#define SOTBOX_MAX_SLOTS 9/' src/lucas/iomux.c
bash tools/tidy-gate.sh >/dev/null 2>&1; chk "drifted SOTBOX_MAX_SLOTS fails" $? 1
git checkout -- src/lucas/iomux.c

bash tools/tidy-gate.sh >/dev/null 2>&1; chk "tree restored, passes again" $? 0

echo
echo "$pass passed, $fails failed"
[ "$fails" -eq 0 ] && echo "=== TIDY GATE SELF TEST: PASS ===" \
                   || echo "=== TIDY GATE SELF TEST: FAIL ==="
exit $((fails > 0))
