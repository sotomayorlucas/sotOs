#!/usr/bin/env python3
"""Decide whether a string is *provably* absent from a torn serial log.

Every component formats straight to the UART one seL4_DebugPutChar at a time
(src/sotcrt/sotcrt.c: printf -> serial_emit -> one syscall per char), so a
60-char line is 60 preemption points.  When a writer is preempted mid-line
another writer's line lands INSIDE it and the first writer's tail resumes a few
lines later:

    [abi-capture] init_modul[privop] spawn privop_probe.bin rc=0
    sotos> sottrace graph
    [graph] BEGIN
    e len=22 - ROOTKIT-LOAD attempt - -EPERM

No bytes are lost -- head + tail is the original line -- but
`grep 'init_module len=22'` finds nothing.  That is precisely the failure an
absence assertion cannot survive: the string WAS emitted and the check reports
it absent, silently, in the direction that looks safe.

REPAIRING the log would mean guessing which tail belongs to which head, and a
wrong guess fabricates a line that was never emitted -- unacceptable in
evidence a certification cites.  An absence claim needs no such guess.  It only
needs to know whether ANY tear could have carried the string, and that is
decidable:

  needle N is hidden by a single tear iff, for some split N = A + B with both
  halves non-empty, some line CONTAINS A and a nearby later line BEGINS with B.

CONTAINS A, not ends-with: the interloper's text is appended to the head on the
same physical line, so the head line ends with the intruder's output rather than
with A.  Discrimination comes from the B side anyway -- a line STARTING with an
interior slice of the needle is the rare event.

Three honest answers:

  0  ABSENT        no line holds it and no tear could have carried it
  1  PRESENT       a line holds it
  2  INCONCLUSIVE  not found intact, but a tear could have hidden it

Exit 2 is the point of the tool.  It is what `grep -c ... -eq 0` reports as a
silent 0, and the reason a green gate could not be told apart from a torn one.

TEAR WINDOW.  A preempted writer resumes within a few lines, so head and tail
are close.  Measured over the logs on hand -- 13, 7 and 3260 torn lines
respectively -- head->tail distance runs p50=1-2, p90=6, p99=31, max 240.  The
default window of 512 lines is over twice the largest distance ever observed
here.  Without it the check drowns in false INCONCLUSIVEs: on a 288k-line
endurance log, 'exited code=139' matched a line holding 'exited code=1' and
another 5,700 lines later starting '39' -- not a tear, a coincidence.  Override
with SOTOS_TEAR_WINDOW when a log's writers are slower than these.

  serial-absent.py LOG NEEDLE [NEEDLE...]

Needles are LITERAL strings, not regexes -- the split reasoning is only sound
for literals.  With several needles the worst outcome wins (PRESENT beats
INCONCLUSIVE beats ABSENT), so one call can stand in for a whole FAULT_RE.
"""
import os
import sys

ABSENT, PRESENT, INCONCLUSIVE = 0, 1, 2
TEAR_WINDOW = int(os.environ.get('SOTOS_TEAR_WINDOW', '512'))


def classify(lines, needle, window=TEAR_WINDOW):
    """(verdict, evidence) for one literal needle."""
    for i, ln in enumerate(lines):
        if needle in ln:
            return PRESENT, 'line %d: %s' % (i + 1, ln.strip()[:100])

    # Not intact anywhere.  Could a single tear have split it?  Every A|B split
    # of the needle, against every line holding A with a later line inside the
    # window beginning with B.
    for cut in range(1, len(needle)):
        a, b = needle[:cut], needle[cut:]
        head = None
        for i, ln in enumerate(lines):
            if head is not None and i - head > window:
                head = None          # too far to be the same interrupted write
            if head is None:
                if a in ln:
                    head = i
                continue
            if ln.startswith(b):
                return INCONCLUSIVE, ('tear could hide it: line %d holds %r, '
                                      'line %d starts %r (%d apart)'
                                      % (head + 1, a, i + 1, b, i - head))
    return ABSENT, 'no line holds it; no tear within %d lines could carry it' % window


def main():
    if len(sys.argv) < 3:
        sys.stderr.write(__doc__)
        return 2
    path, needles = sys.argv[1], sys.argv[2:]
    try:
        with open(path, 'rb') as f:
            text = f.read().decode('utf-8', 'surrogateescape')
    except OSError as e:
        sys.stderr.write('[serial-absent] cannot read %s: %s\n' % (path, e))
        return 2
    # Serial carries CRLF; the CR belongs to no needle.
    lines = [ln.rstrip('\r') for ln in text.split('\n')]

    worst = ABSENT
    for n in needles:
        verdict, why = classify(lines, n)
        tag = {ABSENT: 'ABSENT', PRESENT: 'PRESENT',
               INCONCLUSIVE: 'INCONCLUSIVE'}[verdict]
        sys.stderr.write('[serial-absent] %-12s %r · %s\n' % (tag, n, why))
        if verdict == PRESENT:
            worst = PRESENT
        elif verdict == INCONCLUSIVE and worst != PRESENT:
            worst = INCONCLUSIVE
    return worst


if __name__ == '__main__':
    sys.exit(main())
