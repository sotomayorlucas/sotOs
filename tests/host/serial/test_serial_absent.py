#!/usr/bin/env python3
"""Host gate for tools/serial-absent.py -- the tool the suite's absence checks
now rely on, so its verdicts have to hold under the cases that motivated it.

The failure it exists to prevent: a fault string IS emitted, another writer
tears the line in half, `grep -c` returns 0, and the gate reports clean.  If
this file passes, that case is caught and the ordinary cases still behave.
"""
import importlib.util
import os
import sys

HERE = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..", "tools"))
spec = importlib.util.spec_from_file_location(
    'serial_absent', os.path.join(HERE, 'serial-absent.py'))
sa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sa)

fails = []


def check(name, got, want):
    tag = {sa.ABSENT: 'ABSENT', sa.PRESENT: 'PRESENT',
           sa.INCONCLUSIVE: 'INCONCLUSIVE'}
    if got != want:
        fails.append('%s: got %s, want %s' % (name, tag[got], tag[want]))
        print('  FAIL %-46s %s (want %s)' % (name, tag[got], tag[want]))
    else:
        print('  ok   %-46s %s' % (name, tag[got]))


def verdict(lines, needle, window=sa.TEAR_WINDOW):
    return sa.classify(lines, needle, window)[0]


# --- the ordinary cases -------------------------------------------------
check('intact line holding the needle',
      verdict(['[orch] boot', '[orch] SIGSEGV in pid 4'], 'SIGSEGV'), sa.PRESENT)
check('needle nowhere near the log',
      verdict(['[orch] boot', '[orch] all good'], 'SIGSEGV'), sa.ABSENT)

# --- the case this tool exists for --------------------------------------
# A writer emitting "[orch] SIGSEGV in pid 4" is preempted after "SIG"; the
# interloper's line is appended to the same physical line, and the tail
# resumes below.  grep -c finds nothing.
torn = ['[orch] SIG[net] listener bound port=22',
        '[orch] heartbeat',
        'SEGV in pid 4']
assert not any('SIGSEGV' in l for l in torn), 'the fixture must defeat plain grep'
check('needle torn across a nearby line', verdict(torn, 'SIGSEGV'), sa.INCONCLUSIVE)

# --- the window keeps it from crying wolf -------------------------------
# The same two halves 5,000 lines apart are a coincidence, not a tear: a
# preempted writer resumes within a few lines (measured p99=31, max 240).
far = ['[orch] exited code=1'] + ['[orch] filler'] * 5000 + ['39 something']
check('halves too far apart to be one tear',
      verdict(far, 'exited code=139'), sa.ABSENT)
check('same halves inside the window', verdict(far, 'exited code=139', 5200),
      sa.INCONCLUSIVE)

# --- a tail that merely CONTAINS the second half is not a tear ----------
# The tail must BEGIN with it; a writer resumes at the break, not mid-word.
check('second half present but not at line start',
      verdict(['[orch] SIG', '[orch] xxSEGV'], 'SIGSEGV'), sa.ABSENT)

# --- shape of real logs -------------------------------------------------
check('CR from CRLF does not mask the needle',
      verdict([l.rstrip('\r') for l in ['[orch] SIGSEGV in pid 4\r']], 'SIGSEGV'),
      sa.PRESENT)

# --- worst verdict wins across needles ----------------------------------
# Exercised through the real entry point: the exit codes are NOT ordered by
# severity (0 is ABSENT because success is 0), so the precedence lives in
# main() and testing it any other way would test a reimplementation.
def run(lines, *needles):
    import subprocess, tempfile
    with tempfile.NamedTemporaryFile('wb', suffix='.log', delete=False) as fh:
        fh.write(chr(10).join(lines).encode('utf-8', 'surrogateescape'))
        path = fh.name
    try:
        return subprocess.call([sys.executable, os.path.join(HERE, 'serial-absent.py'),
                                path] + list(needles),
                               stderr=subprocess.DEVNULL)
    finally:
        os.unlink(path)

mixed = torn + ['[orch] cspace exhausted']
check('PRESENT outranks INCONCLUSIVE across needles',
      run(mixed, 'cspace exhausted', 'SIGSEGV'), sa.PRESENT)
check('INCONCLUSIVE outranks ABSENT across needles',
      run(mixed, 'SIGSEGV', 'nothing here'), sa.INCONCLUSIVE)
check('all clear across needles',
      run(['[orch] boot'], 'SIGSEGV', 'cspace exhausted'), sa.ABSENT)

# --- arbitrary UART noise must not crash the decode ---------------------
noisy = 'x\udcff[orch] boot'          # surrogateescape from an invalid byte
check('undecodable byte in the log', verdict([noisy], 'SIGSEGV'), sa.ABSENT)

print()
if fails:
    print('FAIL %d/%d' % (len(fails), len(fails) + 0))
    sys.exit(1)
print('serial-absent: all checks passed')
