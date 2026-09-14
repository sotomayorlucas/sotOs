#!/usr/bin/env bash
# sotOs · how much of a serial log actually arrived.
#
# WHY THIS MATTERS, AND HOW IT WAS FOUND
#   Chasing why one boot logged `[abi-capture] init_module` with no matching
#   `[anomaly-ext] kind=19 arg=175`, I compared eight boots.  Six had both.  One
#   had the capture without the event -- and one had the EVENT WITHOUT THE
#   CAPTURE.  Both lines come from the same unconditional code path, so a defect
#   could produce the first case but never the second.
#
#   Nothing is lost, though.  Every component formats straight to the UART one
#   seL4_DebugPutChar at a time (src/sotcrt/sotcrt.c), so a 60-char line is 60
#   preemption points; another writer's line lands INSIDE it and the first
#   writer's tail resumes a few lines down.  The missing event was there all
#   along as `ttempt) arg=175`, three lines under a line holding
#   `kind=19(privop-a`.  Torn, not dropped.
#
#   That is not a curiosity.  Twelve checks in the suite read absence out of a
#   serial log -- the four FAULT_RE scans plus eight per-gate `grep ... -eq 0`
#   checks -- and a torn line makes them PASS when they should fail, silently,
#   in the safe-looking direction.  The v1.0 cert's composite invariant ("no
#   CapFault / cspace exhausted / SIGSEGV across every gate's serial log") has
#   exactly that shape.
#
#   This tool measures the damage.  tools/serial-absent.py is what those checks
#   now use to PROVE an absence: a string is absent only if no line holds it and
#   no tear could have carried it.
#
#   The reliable channel already exists and is not the serial console: the
#   sotGuard / sottrace ring carries structured events outside this path.
#   Fault detection that must not miss belongs there.
#
# Usage:  tools/serial-log-integrity.sh <serial.log> [...]
# Exit:   0 clean · 1 damage found (advisory: absence-assertions are weakened)
set -uo pipefail

[ $# -ge 1 ] || { echo "usage: $0 <serial.log> [...]"; exit 2; }

rc=0
for LOG in "$@"; do
    [ -f "$LOG" ] || { echo "[serial-integrity] missing $LOG"; rc=1; continue; }
    lines=$(wc -l < "$LOG")

    # A well-formed line starts at column 0 with its own tag.  A SPLICE is one
    # line's tail fused to the next line's head: a tag preceded by something
    # other than start-of-line.  Those are the collisions we can see; the ones
    # we cannot see are whole lines that never arrived.
    spliced=$(grep -acE '[^[:space:]]\[(orch|lucas|synth-srv|abi|abi-capture|anomaly-ext|procd|root|sto|stats|pledge|vfs|functor)\]' "$LOG" 2>/dev/null || true)

    # A line cut mid-write: ends without the newline the writer intended, so the
    # next tag opens on the same line.  Counted separately because a truncated
    # line can still satisfy a substring grep while having lost its own content.
    truncated=$(grep -acE '\[[a-z-]+\][^\n]*\[[a-z-]+\]' "$LOG" 2>/dev/null || true)

    damage=$((spliced + truncated))
    if [ "$damage" -eq 0 ]; then
        printf '[serial-integrity] %s · %s lines · CLEAN\n' "$LOG" "$lines"
    else
        pct=$(awk -v d="$damage" -v l="$lines" 'BEGIN{ printf "%.2f", (l?100*d/l:0) }')
        printf '[serial-integrity] %s · %s lines · %s damaged (%s%%) · %s spliced, %s truncated\n' \
               "$LOG" "$lines" "$damage" "$pct" "$spliced" "$truncated"
        printf '                   absence-assertions ("-eq 0") over this log are WEAKENED:\n'
        printf '                   a line that never arrived reads exactly like a line that\n'
        printf '                   was never printed.  Prefer the sotGuard ring for anything\n'
        printf '                   that must not be missed.\n'
        rc=1
    fi
done
exit $rc
