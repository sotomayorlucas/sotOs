#!/usr/bin/env python3
"""Decide whether a string is *provably* absent from a torn serial log.

Every component formats straight to the UART one sot_DebugPutChar at a time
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

THE FRAMED CHANNEL.  Since M-SERIAL the kernel also records every console
write as a stamped record (tools/serial-frames.py), and the gate runner keeps
that file as `frames.log` beside the serial log.  When it is there, INTACT, and
reproduces this log byte for byte, the question has an exact answer: each
writer's lines are rebuilt from its own records, so a tear cannot hide anything.
Then -- and only then -- an INCONCLUSIVE here is settled as ABSENT or PRESENT,
and an ABSENT is double-checked.  A damaged, empty or foreign frames file
changes nothing: the verdict stays what the raw log supports.  Point at another
file with SOTOS_FRAMES; SOTOS_FRAMES=none ignores it.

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


def framed_lines(path, raw):
    """Per-writer text from the framed channel, or (None, why) when it cannot be trusted."""
    choice = os.environ.get('SOTOS_FRAMES', '')
    if choice == 'none':
        return None, 'ignored (SOTOS_FRAMES=none)'
    beside = os.path.join(os.path.dirname(os.path.abspath(path)), 'frames.log')
    frames = choice if choice and os.path.isfile(choice) else beside
    if not os.path.isfile(frames):
        return None, 'no frames.log beside the log'
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'serial_frames', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'serial-frames.py'))
    sf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sf)
    with open(frames, 'rb') as f:
        data = f.read()
    report, lines = sf.analyse(data)
    if report['status'] != 'INTACT':
        return None, 'frames are %s' % report['status']
    same, why, tail = sf.agrees_with_raw(sf.parse(data)[0], raw)
    if not same:
        return None, 'frames are not this log: ' + why
    texts = ['%s | %s' % (writer, text) for _seq, writer, text in lines]
    texts += ['%s | %s' % (writer, text) for writer, text in sorted(report['open_tails'].items())]
    if tail:   # the write in flight when the boot was cut: on the console, in no record
        texts.append('unrecorded | ' + tail.decode('utf-8', 'replace').replace('\r', ''))
    return texts, '%d records · %s' % (report['records'], why)


def main():
    if len(sys.argv) < 3:
        sys.stderr.write(__doc__)
        return 2
    path, needles = sys.argv[1], sys.argv[2:]
    try:
        with open(path, 'rb') as f:
            raw = f.read()
            text = raw.decode('utf-8', 'surrogateescape')
    except OSError as e:
        sys.stderr.write('[serial-absent] cannot read %s: %s\n' % (path, e))
        return 2
    # Serial carries CRLF; the CR belongs to no needle.
    lines = [ln.rstrip('\r') for ln in text.split('\n')]

    framed, framed_why = framed_lines(path, raw)
    if framed is not None:
        sys.stderr.write('[serial-absent] framed channel usable · %s\n' % framed_why)

    worst = ABSENT
    for n in needles:
        verdict, why = classify(lines, n)
        if framed is not None and verdict != PRESENT:
            hit = next((ln for ln in framed if n in ln.split(' | ', 1)[1]), None)
            if hit is not None:
                verdict, why = PRESENT, 'framed channel, writer ' + hit[:110]
            elif verdict == INCONCLUSIVE:
                verdict, why = ABSENT, ('no writer printed it (framed channel); the raw log alone was '
                                        'inconclusive: ' + why)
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
