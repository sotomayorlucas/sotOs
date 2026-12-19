#!/usr/bin/env bash
# sotOs · keep docs/known-gaps.md honest, in both directions.
#
# WHY THIS EXISTS.  The numbers I was working from were wrong -- a note said
# "164 TODO/FIXME, 6 missing docs" and the tree had 23 markers of our own and 14
# dangling document references.  Nothing in the tree could have told me they had
# drifted, so the note aged quietly into fiction and I nearly planned work off
# it.  An inventory nobody checks becomes exactly that.
#
# So this fails on BOTH kinds of drift:
#
#   NEW GAP    · a docs/*.md reference appears that neither exists nor is listed
#   STALE GAP  · a document listed as missing is now in the tree
#   TODO GROWTH· more markers than the recorded baseline
#
# The stale direction is the one worth arguing for.  A gap list that only ever
# grows is a to-do list; one that must also shrink when the work is done is a
# statement about the tree that stays true.  A stale entry is a lie that reads
# like diligence.
#
# Pure host, no build, no QEMU.  Exit: 0 PASS · 1 FAIL · 2 setup problem.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

GAPS=docs/known-gaps.md
[ -f "$GAPS" ] || { echo "[tidy] missing $GAPS"; exit 2; }

# Baseline: our own TODO/FIXME/XXX/HACK markers.  Vendored third-party sources
# are excluded -- upstream's TODOs are not our backlog and we must not "fix"
# them.  Raise this only together with a reason in the commit message.
TODO_BASELINE=${TODO_BASELINE:-8}
VENDORED='src/test/musl-x86_64/'

fail=0

# ---------------------------------------------------------------- references
# Every docs/<something>.md mentioned anywhere in the tree.
#
# Two things are NOT references to a document that should exist:
#   · a longer path that merely ends the same way.  The kernel keeps its own docs directory under sotkernel/,
#     and its TCB budget, read without that first component, was reported as a document missing from the
#     top-level docs.  The lookbehind requires the match to START the path.  (The example is not spelled out:
#     this gate scans tools/ too, and would report its own comment.)
#   · history.  The relocation map and the reconciliation table record where files USED to be, and the
#     archived README and legacy drafts are kept as they were written: old paths are the record, not a promise.
HISTORY='--exclude-dir=archive --exclude=relocations-*.json --exclude=RECONCILIATION.md'
refs=$(grep -rhoP $HISTORY '(?<![A-Za-z0-9._/-])docs/[A-Za-z0-9._/-]+\.md' \
         src include tools scripts docs justfile 2>/dev/null | sort -u)

# Everything the gap list admits is missing: a table row whose first cell is a
# backticked docs path.  Rows marked CLOSED are deliberately excluded, so a
# closed entry that is NOT actually in the tree still trips the new-gap check.
listed=$(grep -oE '^\| `docs/[A-Za-z0-9._/-]+\.md`' "$GAPS" \
         | tr -d '|` ' | sort -u)
closed=$(grep -E '^\| `docs/[A-Za-z0-9._/-]+\.md`.*CLOSED' "$GAPS" \
         | grep -oE 'docs/[A-Za-z0-9._/-]+\.md' | head -100 | sort -u)
listed_open=$(comm -23 <(echo "$listed") <(echo "$closed"))

echo "=== documents referenced but absent ==="
newgaps=0
while read -r d; do
  [ -n "$d" ] || continue
  [ -f "$d" ] && continue
  if echo "$listed_open" | grep -qx "$d"; then
    printf '  known    %s\n' "$d"
  else
    printf '  NEW GAP  %s\n' "$d"
    grep -rn $HISTORY -F "$(basename "$d")" src include tools scripts docs justfile 2>/dev/null \
      | head -2 | sed 's/^/             cited: /'
    newgaps=$((newgaps+1))
  fi
done <<< "$refs"
[ "$newgaps" -eq 0 ] && echo "  (none new)" || fail=1

echo
echo "=== gap-list entries that are no longer gaps ==="
stale=0
while read -r d; do
  [ -n "$d" ] || continue
  if [ -f "$d" ]; then
    printf '  STALE    %s exists · remove it from %s\n' "$d" "$GAPS"
    stale=$((stale+1))
  fi
done <<< "$listed_open"
[ "$stale" -eq 0 ] && echo "  (none)" || fail=1

# A CLOSED row must actually be closed, or the table is decoration.
echo
echo "=== entries marked CLOSED ==="
while read -r d; do
  [ -n "$d" ] || continue
  if [ -f "$d" ]; then printf '  ok       %s\n' "$d"
  else printf '  FAIL     %s is marked CLOSED and does not exist\n' "$d"; fail=1; fi
done <<< "$closed"

# ---------------------------------------------------------------- constants
# Eight places carried `#ifndef SOTBOX_MAX_SLOTS / #define ... 8` as a fallback for not including
# <orch/sotbox.h>, each with a comment saying it MUST equal the real one.  The real one went to 16 and the
# copies stayed at 8.  Seven were dead (the header was already included above them); the eighth sat ABOVE its
# include in signals.c, so lucas_timers_tick walked 8 of the 16 boxes and alarm()/setitimer never fired for a
# process in slots 8..15.  The copies are gone; this keeps them gone.  One definition, one place.
echo
echo "=== SOTBOX_MAX_SLOTS · defined once ==="
real=$(grep -oE '^#define SOTBOX_MAX_SLOTS +[0-9]+' include/orch/sotbox.h 2>/dev/null \
       | grep -oE '[0-9]+$')
if [ -z "$real" ]; then
  echo "  FAIL · no SOTBOX_MAX_SLOTS in include/orch/sotbox.h"; fail=1
else
  echo "  real   include/orch/sotbox.h = $real"
  copies=$(grep -rnE '^[[:space:]]*#[[:space:]]*define[[:space:]]+SOTBOX_MAX_SLOTS\b' --include=*.c --include=*.h src include dave persona 2>/dev/null \
           | grep -v '^include/orch/sotbox\.h:')
  if [ -n "$copies" ]; then
    echo "$copies" | cut -c1-140 | sed 's/^/  FAIL   second definition · /'
    fail=1
  else
    echo "  ok     no other definition"
  fi
fi

# ---------------------------------------------------------------- markers
# A marker is the word FOLLOWED BY `(` or `:` -- `TODO(tag): ...`, `FIXME: ...`.  The bare word cannot be the
# rule in this tree: half its comments are in Spanish, where "TODO" is "everything" ("TODO O NADA", "TODO
# proceso"), and the count had drifted to 62 against a baseline of 21 without one real marker being added.
# A gate that is red for a reason nobody can act on is a gate nobody reads.  The price of the stricter form is
# written down: a marker spelled any other way is not counted, so CONTRIBUTING.md asks for this spelling.
MARKER='\b(TODO|FIXME|XXX|HACK)(\([^)]*\))?:'
echo
echo "=== TODO( ): / FIXME: / XXX: / HACK: (ours only) ==="
count=$(grep -rn --include=*.c --include=*.h -E "$MARKER" src include 2>/dev/null \
        | grep -v "$VENDORED" | wc -l)
printf '  %d markers · baseline %d\n' "$count" "$TODO_BASELINE"
if [ "$count" -gt "$TODO_BASELINE" ]; then
  echo "  FAIL · grew by $((count-TODO_BASELINE)); all of them:"
  grep -rn --include=*.c --include=*.h -E "$MARKER" src include 2>/dev/null \
    | grep -v "$VENDORED" | cut -c1-160 | sed 's/^/    /'
  fail=1
elif [ "$count" -lt "$TODO_BASELINE" ]; then
  echo "  note · $((TODO_BASELINE-count)) fewer than baseline · lower TODO_BASELINE in this file"
fi

echo
[ "$fail" -eq 0 ] && echo "=== TIDY: PASS ===" || echo "=== TIDY: FAIL ==="
exit $fail
