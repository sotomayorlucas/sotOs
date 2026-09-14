#!/usr/bin/env python3
"""sotOs · classify every SSH connection in a serial log by how far it got.

WHY.  A failed session shows up on the host as "it timed out", which is the same
sentence for half a dozen different guest-side stories. This reads the guest's
own narrative instead and sorts each connection into where it actually stopped:

    served · shell ran and EOFd      the whole path worked
    got a shell, no EOF seen         in flight when the log ended, usually
    reached ECDH reply, no shell     stalled AFTER the key exchange
    greeted only, never KEXed        the client's KEXINIT never reached the
                                     SSH handler at all
    refused (MaxStartups)            deliberate, at capacity

The last two look identical from outside the box and have different causes. In
the 2026-08-24 four-hour run a single connection landed in "greeted only", and
its guest trace carried `CLOSE rx=1478 tx=1109` -- TCP counted the client's
KEXINIT, and no `inbound SSH req=1438` line existed anywhere. That is what
pointed at the inbound bytepipe ring dropping frames silently
(docs/known-gaps.md §3b) rather than at anything in the SSH code.

Usage:  python3 tools/audit_ssh_conns.py <serial.log|serial.log.gz>

Pure host, read-only. Exit 0 always: an inventory, not a gate.
"""
import collections
import io
import re
import subprocess
import sys


def read(path):
    if path.endswith('.gz'):
        return subprocess.run(['zcat', path],
                              capture_output=True).stdout.decode('utf-8', 'replace')
    return io.open(path, encoding='utf-8', errors='replace').read()


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip().splitlines()[-3])
        return 0
    lines = read(sys.argv[1]).split(chr(10))

    inbound = re.compile(r'inbound SSH · conn=(\d+) req=(\d+) resp=(\d+)')
    shell = re.compile(r'ssh-shell: slot=\d+ conn=(\d+)')
    eof = re.compile(r'SHELL_EOF → conn=(\d+)')
    refused = re.compile(r'refusing conn=(\d+)')

    frames, shells, eofs, refs = {}, set(), set(), set()
    for ln in lines:
        for m in inbound.finditer(ln):
            frames.setdefault(int(m.group(1)), []).append(
                (int(m.group(2)), int(m.group(3))))
        for m in shell.finditer(ln):
            shells.add(int(m.group(1)))
        for m in eof.finditer(ln):
            eofs.add(int(m.group(1)))
        for m in refused.finditer(ln):
            refs.add(int(m.group(1)))

    cls = collections.Counter()
    examples = collections.defaultdict(list)
    for c, fs in frames.items():
        resps = [r for _q, r in fs]
        if c in refs:
            k = 'refused (MaxStartups)'
        elif c in eofs:
            k = 'served · shell ran and EOFd'
        elif c in shells:
            k = 'got a shell, no EOF seen'
        elif 632 in resps:
            k = 'reached ECDH reply, no shell'
        elif 1109 in resps:
            k = 'greeted only, never KEXed'
        else:
            k = 'other'
        cls[k] += 1
        if len(examples[k]) < 6:
            examples[k].append(c)

    print('connections: %d' % len(frames))
    for k, n in cls.most_common():
        print('  %-32s %4d   e.g. conn %s' % (k, n, examples[k]))

    bad = cls['greeted only, never KEXed'] + cls['reached ECDH reply, no shell']
    if bad:
        print()
        print('%d connection(s) stopped mid-handshake · see docs/known-gaps.md §3b'
              % bad)
    return 0


if __name__ == '__main__':
    sys.exit(main())
