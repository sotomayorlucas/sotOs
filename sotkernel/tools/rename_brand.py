#!/usr/bin/env python3
"""3a (rest) of the seL4 divorce: the remaining seL4 brand in code-level names: sel4* / Sel4* / SEL4* tokens, the libsel4 library (-> libsotapi),
the bare include dir `sel4` (-> sotapi), seL4_libs/seL4_tools (-> sot_libs/sot_tools), and every file/dir name that carries them.
Prose that says "seL4" in comments is history and stays.   usage: rename_brand.py [--dry]"""
import os, re, sys, subprocess
ROOTS = ['src', 'dave', 'persona', 'tests', 'tools', 'scripts', 'sotkernel', 'CMakeLists.txt', 'justfile', 'bootstrap.sh', 'settings.cmake',
         'easy-settings.cmake', 'include', 'probes', 'formal', 'projects/sotk']
SKIP_DIRS = {'manual', '.git', 'build', 'build-sel4-archive', 'evidence', 'docs', 'patches', 'external', '.sel4_cache'}
SELF = {'sotkernel/tools/rename_brand.py', 'sotkernel/tools/rename_namespace.py'}
TOK = re.compile(r'[A-Za-z0-9_]*(?:sel4|Sel4|SEL4|seL4_libs|seL4_tools|FindseL4|seL4Config|find_package\(seL4)[A-Za-z0-9_]*')
def map_token(t):
    if t == 'libsel4': return 'libsotapi'
    if t == 'sel4': return 'sotapi'
    if t == 'sel4.h': return 'sotapi.h'
    t = t.replace('seL4_libs', 'sot_libs').replace('seL4_tools', 'sot_tools').replace('FindseL4', 'Findsotapi').replace('seL4Config', 'sotConfig')
    t = t.replace('find_package(seL4', 'find_package(sotapi')
    t = t.replace('sel4', 'sot').replace('Sel4', 'Sot').replace('SEL4', 'SOT')
    return t
def sub_text(t):
    # bare `sel4` as a word (include dir, cmake target): handled via TOK, since TOK matches the whole identifier run
    return TOK.sub(lambda m: map_token(m.group(0)), t)
if '--files' in sys.argv:          # just these files (used by bootstrap on the cloned musllibc glue)
    for f in sys.argv[sys.argv.index('--files') + 1:]:
        t = open(f, encoding='utf-8').read(); n = sub_text(t)
        if n != t: open(f, 'w', encoding='utf-8').write(n)
    sys.exit(0)
dry = '--dry' in sys.argv
def walk():
    for r in ROOTS:
        if os.path.isfile(r): yield r; continue
        for dp, dn, fn in os.walk(r):
            dn[:] = [d for d in dn if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d))]
            for f in fn: yield os.path.join(dp, f)
changed = 0; names = set()
for p in walk():
    if os.path.islink(p) or p in SELF: continue
    try: t = open(p, encoding='utf-8').read()
    except Exception: continue
    for m in TOK.finditer(t): names.add(m.group(0))
    n = sub_text(t)
    if n != t:
        changed += 1
        if not dry: open(p, 'w', encoding='utf-8').write(n)
print('files changed:', changed, ' distinct tokens:', len(names))
if dry:
    # collisions: a mapped name that already exists as an identifier elsewhere
    existing = set()
    for p in walk():
        try: t = open(p, encoding='utf-8').read()
        except Exception: continue
        existing.update(re.findall(r'[A-Za-z0-9_]+', t))
    col = sorted({map_token(n) for n in names} & {e for e in existing if not TOK.fullmatch(e)})
    print('collisions:', col[:40], len(col))
    sys.exit(0)
# file and directory names (deepest first), tracked by git mv when possible
paths = []
for r in ROOTS:
    if os.path.isfile(r): continue
    for dp, dn, fn in os.walk(r, topdown=False):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for x in fn + dn:
            full = os.path.join(dp, x)
            if TOK.search(x) and not os.path.islink(full): paths.append((dp, x))
for dp, x in paths:
    new = map_token(x) if TOK.fullmatch(x) else TOK.sub(lambda m: map_token(m.group(0)), x)
    if new != x:
        subprocess.run(['git', 'mv', os.path.join(dp, x), os.path.join(dp, new)], check=False)
        if os.path.exists(os.path.join(dp, x)): os.rename(os.path.join(dp, x), os.path.join(dp, new))
print('paths renamed:', len(paths))
