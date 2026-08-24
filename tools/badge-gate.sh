#!/usr/bin/env bash
# sotOs · is net-synth's badge an authorisation decision, or decoration?
#
# WHY THIS EXISTS.  known-gaps §5b.  Root mints orch's main listen endpoint into
# net-synth's CSpace badged BADGE_SYNTH_RESPONSE_TO_ORCH, for two operations.
# Nothing compared that badge: `grep -rn 0xA007 src/ include/` returned four
# lines and all four were in root/main.c -- the definition, two comments and the
# mint.  There was no receiver.  So the least-trusted, attacker-facing component
# in the system reached every op label in orch's dispatcher, ORCH_OP_SPAWN_NATIVE
# and ORCH_OP_SHUTDOWN included.
#
# The badge could not be compared because its only definition lived inside
# root's main.c.  That is the general shape and it is why this gate is static:
# a badge is only an authorisation mechanism if BOTH sides can name it, and that
# is a property of the source, not of a run.
#
# WHAT IT ASSERTS:
#
#   1 · the badge is defined in a header both sides include, and root no longer
#       defines it privately (a second definition can drift from the first).
#   2 · the gate exists in orch's dispatcher and tests the badge by name.
#   3 · THE LOAD-BEARING ONE · the whitelist in orch matches, exactly, the set
#       of op labels net-synth actually sends through that cap.  A whitelist
#       that is too narrow does not fail safe -- it silently breaks SSH on the
#       next boot.  A whitelist that is too wide re-opens the hole.  The set is
#       machine-derived from net-synth's own call sites, not from the comment in
#       root that describes them (that comment said "two operations" and it was
#       right, but only checking made that a fact rather than a hope).
#
# WHAT IT DOES NOT ASSERT: that the deny branch refuses at run time.  Exercising
# it needs a net-synth built to send a forbidden op, i.e. a throwaway image.
# The runtime half that IS checkable -- that the gate never fires a FALSE
# positive -- is "BADGE-DENY absent from a healthy run's console", asserted by
# whichever full-workload gate ran last.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

BADGE=BADGE_SYNTH_RESPONSE_TO_ORCH
HDR=include/orch/proto.h
ORCH=src/orch/main.c
ROOT=src/root/main.c
fail=0

echo "=== 1 · is the badge nameable by the receiver? ==="
if grep -qE "^#define[[:space:]]+$BADGE[[:space:]]" "$HDR"; then
  echo "  ok   · $BADGE defined in $HDR (shared)"
else
  echo "  FAIL · $BADGE is not defined in $HDR -- the receiver cannot name it"; fail=1
fi
if grep -qE "^#define[[:space:]]+$BADGE[[:space:]]" "$ROOT"; then
  echo "  FAIL · $ROOT still defines $BADGE privately · two definitions can drift"; fail=1
else
  echo "  ok   · $ROOT no longer defines it privately"
fi
if grep -qE "$BADGE" "$ROOT"; then
  echo "  ok   · root still applies it (the mint is there)"
else
  echo "  FAIL · root does not apply $BADGE at all · nothing is badged"; fail=1
fi

echo
echo "=== 2 · does the receiver compare it? ==="
if grep -qE "badge[[:space:]]*==[[:space:]]*$BADGE" "$ORCH"; then
  echo "  ok   · $ORCH tests badge == $BADGE"
else
  echo "  FAIL · no 'badge == $BADGE' in $ORCH · the badge is decorative"; fail=1
fi

echo
echo "=== 3 · whitelist vs what net-synth actually sends ==="
# What orch allows: the op labels named in the deny condition.
grep -A6 "badge == $BADGE" "$ORCH" \
  | grep -oE 'op[[:space:]]*!=[[:space:]]*(ORCH|SOTFS)_OP_[A-Z_]+' \
  | grep -oE '(ORCH|SOTFS)_OP_[A-Z_]+' | sort -u > /tmp/badge_allow.txt

# What net-synth sends through the badged cap. Its Call/NBSend sites name the op
# on the seL4_MessageInfo_new that follows, so read the two lines after each.
grep -rn -A2 'seL4_\(NB\)\?Send(g_orch_callback_ep\|seL4_Call(g_orch_callback_ep' \
  --include=*.c src/net-synth/ 2>/dev/null \
  | grep -oE '(ORCH|SOTFS)_OP_[A-Z_]+' | sort -u > /tmp/badge_sent.txt
# tls_rng.c reaches the same cap through a parameter, not the global.
grep -rn -A2 'seL4_Call((seL4_CPtr)orch_ep' --include=*.c src/net-synth/ 2>/dev/null \
  | grep -oE '(ORCH|SOTFS)_OP_[A-Z_]+' | sort -u >> /tmp/badge_sent.txt
sort -u -o /tmp/badge_sent.txt /tmp/badge_sent.txt

echo "  orch allows : $(tr '\n' ' ' < /tmp/badge_allow.txt)"
echo "  synth sends : $(tr '\n' ' ' < /tmp/badge_sent.txt)"

if [ ! -s /tmp/badge_sent.txt ]; then
  echo "  INCONCLUSIVE · found no send sites in src/net-synth -- the extraction"
  echo "                 stopped matching the code, so it proves nothing."
  exit 2
fi

missing=$(comm -23 /tmp/badge_sent.txt /tmp/badge_allow.txt | tr '\n' ' ')
extra=$(comm -13 /tmp/badge_sent.txt /tmp/badge_allow.txt | tr '\n' ' ')
if [ -n "${missing// /}" ]; then
  echo "  FAIL · synth sends these and orch would REFUSE them: $missing"
  echo "         this breaks SSH on the next boot, it does not fail safe"; fail=1
fi
if [ -n "${extra// /}" ]; then
  echo "  FAIL · orch allows ops synth never sends: $extra · widen only on purpose"; fail=1
fi
[ -z "${missing// /}" ] && [ -z "${extra// /}" ] && echo "  ok   · the sets match exactly"

echo
[ "$fail" -eq 0 ] && { echo "PASS · the badge names a principal and gates the ops that principal uses"; exit 0; }
echo "FAIL"; exit 1
