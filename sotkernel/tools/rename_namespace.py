#!/usr/bin/env python3
"""3a of the seL4 divorce: rename the seL4_/SEL4_ identifier namespace to sot_/SOT_ across the tree we own (user space, the vendored
libsel4/seL4_libs/util_libs/sel4runtime/seL4_tools/kernel, the compat layer, tests, tools).  Same semantics, our names.
Directory names seL4_libs / seL4_tools are NOT identifiers and stay.  Third-party trees (external/, projects/musllibc) have no seL4_ tokens."""
import os, re, sys
ROOTS = ['src', 'dave', 'persona', 'tests', 'tools', 'scripts', 'sotkernel', 'CMakeLists.txt', 'justfile', 'bootstrap.sh', 'settings.cmake',
         'easy-settings.cmake', 'include', 'probes', 'formal']
SELF = 'sotkernel/tools/rename_namespace.py'
SKIP_DIRS = {'.git', 'build', 'build-sel4-archive', 'evidence', 'docs', 'patches', 'external'}
PAT = re.compile(r'\b(seL4_(?!libs\b|tools\b)\w+)|\b(SEL4_\w+)')
def sub(m):
    return 'sot_' + m.group(1)[5:] if m.group(1) else 'SOT_' + m.group(2)[5:]
changed = 0; dry = '--dry' in sys.argv
for r in ROOTS:
    paths = []
    if os.path.isfile(r): paths = [r]
    else:
        for dp, dn, fn in os.walk(r):
            dn[:] = [d for d in dn if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d))]
            paths += [os.path.join(dp, f) for f in fn]
    for p in paths:
        if os.path.islink(p) or p == SELF: continue
        try: t = open(p, encoding='utf-8').read()
        except Exception: continue
        n = PAT.sub(sub, t)
        if n != t:
            changed += 1
            if not dry: open(p, 'w', encoding='utf-8').write(n)
print('files changed:', changed)
