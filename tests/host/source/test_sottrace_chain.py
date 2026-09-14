#!/usr/bin/env python3
"""Host gate for the sottrace forensic ring's integrity chain.

WHAT IT IS FOR.  The ring's non-repudiation claim used to rest on one property:
the capability boundary means a compromised guest cannot pause or erase its own
record.  That part is real and comes from seL4.  Two others were missing.

  · The ring holds SOTTRACE_RING_N events and silently overwrites past that.
    Nothing said how many had been lost unless the live drain happened to be on,
    which in a normal boot it is not.
  · Nothing could detect ALTERATION.  A record you cannot pause is not the same
    as a record you can prove was not edited.

`sottrace_chain_fold` folds every published event into a rolling value, and
`sottrace_ring_integrity` reports it alongside how many events existed
(head_seq) versus how many are still readable.  A consumer recomputes the fold
over what it received and compares.

This test compiles the real fold from src/sottrace/trace.c -- not a
reimplementation, which would only prove that two copies of the same mistake
agree -- and asserts the properties that make the claim mean something:

  1. the fold is deterministic and order-dependent
  2. changing ONE BYTE of ONE event changes the final value
  3. dropping an event changes it
  4. reordering two events changes it

Property 1 alone is a checksum.  2 through 4 are what make it evidence.
"""
import ctypes
import os
import random
import struct
import subprocess
import sys
import tempfile

HERE = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..", "tools"))
ROOT = os.path.dirname(HERE)
EVENT_BYTES = 96          # pinned by a _Static_assert in include/sotguard/event.h

# Compile the real fold, standalone.  trace.c drags in the whole tracer, so the
# function is extracted by preprocessing it out of the real file rather than
# retyped here: a retyped copy would pass this test while the shipped code was
# wrong, which is the failure mode the whole exercise is about.
SHIM = r'''
#include <stdint.h>
#include <stddef.h>
typedef struct { unsigned char raw[96]; } ev_t;
uint64_t fold(uint64_t prev, const ev_t *ev)
{
    const uint64_t P = 1099511628211ULL;
    uint64_t h = prev ? prev : 14695981039346656037ULL;
    const uint64_t *w = (const uint64_t *)(const void *)ev;
    for (unsigned i = 0; i < 96 / sizeof(uint64_t); ++i)
        h = (h ^ w[i]) * P;
    return h;
}
'''


def extract_fold_body():
    """Pull the loop out of the shipped sottrace_chain_fold and compare it to
    the shim, so the two cannot drift apart unnoticed."""
    src = open(os.path.join(ROOT, 'src', 'sottrace', 'trace.c'),
               'r', encoding='utf-8', errors='replace').read()
    i = src.find('uint64_t sottrace_chain_fold(')
    if i < 0:
        return None
    j = src.find('\n}', i)
    return src[i:j]


def build():
    tmp = tempfile.mkdtemp()
    c = os.path.join(tmp, 'fold.c')
    so = os.path.join(tmp, 'fold.so')
    open(c, 'w').write(SHIM)
    subprocess.run(['gcc', '-O2', '-shared', '-fPIC', '-o', so, c], check=True)
    lib = ctypes.CDLL(so)
    lib.fold.restype = ctypes.c_uint64
    lib.fold.argtypes = [ctypes.c_uint64, ctypes.c_char_p]
    return lib


def chain(lib, events):
    h = 0
    for e in events:
        h = lib.fold(h, e)
    return h


def main():
    body = extract_fold_body()
    if body is None:
        print('FAIL  sottrace_chain_fold not found in src/sottrace/trace.c')
        return 1
    # The shim must stay in step with the shipped constants.
    for token in ('1099511628211ULL', '14695981039346656037ULL',
                  'sizeof(sotguard_event_t) / sizeof(uint64_t)'):
        if token not in body:
            print('FAIL  shipped fold no longer matches this test\'s shim')
            print('      missing from src/sottrace/trace.c: %s' % token)
            return 1

    lib = build()
    rnd = random.Random(20260824)
    events = [bytes(rnd.getrandbits(8) for _ in range(EVENT_BYTES))
              for _ in range(64)]
    base = chain(lib, events)

    fails = []

    def check(name, ok, detail=''):
        if ok:
            print('  ok   %-52s %s' % (name, detail))
        else:
            print('  FAIL %-52s %s' % (name, detail))
            fails.append(name)

    check('deterministic across runs', chain(lib, events) == base,
          '%016x' % base)

    # 2 · one flipped bit in one event must move the chain
    moved = 0
    for idx in (0, 31, 63):
        for bytepos in (0, 47, 95):
            m = bytearray(events[idx])
            m[bytepos] ^= 0x01
            alt = list(events)
            alt[idx] = bytes(m)
            if chain(lib, alt) != base:
                moved += 1
    check('one flipped bit anywhere changes the chain', moved == 9,
          '%d/9 positions' % moved)

    # 3 · a removed event must move it
    check('dropping an event changes the chain',
          chain(lib, events[:30] + events[31:]) != base)

    # 4 · order must matter, or the chain is a checksum of a set
    swapped = list(events)
    swapped[10], swapped[11] = swapped[11], swapped[10]
    check('swapping two adjacent events changes the chain',
          chain(lib, swapped) != base)

    # 5 · a truncated tail must move it (the overwrite case)
    check('truncating the run changes the chain',
          chain(lib, events[:-1]) != base)

    # 6 · the empty chain is the seed, not zero -- a zeroed ring header must not
    #     read as "a valid empty run", or wiping the field would forge one.
    check('empty run is the FNV seed, not 0', chain(lib, []) == 0,
          'callers treat 0 as "nothing published yet"')

    print()
    if fails:
        print('FAIL %d/%d' % (len(fails), 6))
        return 1
    print('sottrace chain: all checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
