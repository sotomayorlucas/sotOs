#!/usr/bin/env python3
"""Compile-check source files with the exact flags of the build tree (-fsyntax-only), WITHOUT touching its outputs.
usage: syntax_check.py <build-dir> file...   (run `ninja -t compdb` data is read from the build dir)"""
import json, os, subprocess, sys, shlex
b = sys.argv[1]; files = [os.path.realpath(f) for f in sys.argv[2:]]
db = json.loads(subprocess.check_output(['ninja', '-C', b, '-t', 'compdb'], text=True))
idx = {}
for e in db:
    p = os.path.realpath(os.path.join(e['directory'], e['file'])); idx.setdefault(p, []).append(e)
bad = 0
for f in files:
    es = idx.get(f)
    if not es: print('NO COMMAND', f); continue
    for e in es:
        parts = shlex.split(e['command'])
        out = []; skip = False
        for x in parts:
            if skip: skip = False; continue
            if x == '-o': skip = True; continue
            if x in ('-MD', '-MMD') : continue
            if x in ('-MT', '-MF'): skip = True; continue
            out.append(x)
        out += ['-fsyntax-only']
        r = subprocess.run(out, cwd=e['directory'], capture_output=True, text=True)
        if r.returncode:
            bad += 1; print('FAIL', f); print('\n'.join(l for l in r.stderr.splitlines() if 'error' in l)[:1500])
        else: print('ok  ', f)
sys.exit(1 if bad else 0)
