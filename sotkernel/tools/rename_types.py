#!/usr/bin/env python3
"""M1 of the native-API migration (sotkernel/docs/native-api-design.md): the basic types get native names.
sot_CPtr -> sot_cap_t, sot_Word -> sot_word_t, sot_Error -> sot_err_t (same underlying types; typedef definitions follow the rename)."""
import os, re
ROOTS = ['src', 'dave', 'persona', 'tests', 'tools', 'scripts', 'sotkernel', 'include', 'probes', 'formal']
SKIP = {'.git', 'build', 'external', 'evidence', 'patches'}
MAP = {'sot_CPtr': 'sot_cap_t', 'sot_Word': 'sot_word_t', 'sot_Error': 'sot_err_t'}
PAT = re.compile(r'(?:\b|(?<=\\[tnr]))(' + '|'.join(MAP) + r')\b')
n = 0
for r in ROOTS:
    for dp, dn, fn in os.walk(r):
        dn[:] = [d for d in dn if d not in SKIP and not os.path.islink(os.path.join(dp, d))]
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or p.endswith('rename_types.py'): continue
            try: t = open(p, encoding='utf-8').read()
            except Exception: continue
            u = PAT.sub(lambda m: MAP[m.group(1)], t)
            if u != t: open(p, 'w', encoding='utf-8').write(u); n += 1
print('files changed:', n)
