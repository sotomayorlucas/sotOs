#!/usr/bin/env python3
"""sotOs · which path-taking syscalls actually share the path resolver?

WHY THIS EXISTS.  A planned campaign called for "a single path resolver used by
every operation", on the assumption that the tree had several. Before building
one, this asks the tree.

It walks the call graph of src/lucas/ and marks a handler as routed if it
reaches lucas_resolve_path, u7_resolve_at or lucas_chdir_resolve -- directly OR
through any chain of local helpers. That last part is the whole point. The first
version of this audit matched helper names by pattern, missed handlers_abi.c's
abi_path()/abi_path_at() wrappers, and reported 41 bypassers where there are 9.
A four-fold error, in the direction of "there is a big refactor here", which is
exactly the answer that gets a month spent on it.

It is committed rather than thrown away because the answer decays: every new
path syscall either joins the resolver or quietly does not, and nothing else in
the tree notices.

Reports three buckets:

  routed      · reaches a resolver
  fd-only     · named like a path syscall but takes a descriptor (fstat, fchmod)
  UNRESOLVED  · takes a path and does not resolve it -- read each one, because
                "does not resolve" and "is broken" are different claims. Of the
                nine found in 2026-08, shm_open/shm_unlink are correct (a POSIX
                shm name is not a filesystem path) and the other seven ignore
                their path argument entirely, which is a fidelity gap and not a
                resolution one.

Pure host, no build. Exit 0 always: this is an inventory, not a gate.
"""
import io
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'lucas')
ROOT = os.path.normpath(ROOT) + os.sep

BASE = ('lucas_resolve_path', 'u7_resolve_at', 'lucas_chdir_resolve')

# Named like a path syscall, but the argument is a descriptor.
FD_ONLY = {'fstat', 'fchmod', 'fchown', 'fchdir', 'fstatfs', 'ftruncate',
           'fsetxattr', 'perf_event_open'}

PATHY = re.compile(r'open|stat|link|rename|chmod|chown|mkdir|rmdir|access|exec|'
                   r'truncate|utime|xattr|mount|chdir|readlink|mknod|statfs|symlink')


def functions(src):
    """(name, body) for every function definition with a brace body."""
    for m in re.finditer(r'^[a-zA-Z_][\w \t\*]*?\b([a-z_][a-z0-9_]*)\s*\([^;{]*?\)\s*\{',
                         src, re.M):
        i = m.end() - 1
        depth = 0
        for j in range(i, len(src)):
            if src[j] == '{':
                depth += 1
            elif src[j] == '}':
                depth -= 1
                if depth == 0:
                    yield m.group(1), src[i:j]
                    break


def main():
    if not os.path.isdir(ROOT):
        print('no such directory: %s' % ROOT)
        return 0

    graph = {}
    for fn in sorted(f for f in os.listdir(ROOT) if f.endswith('.c')):
        src = io.open(ROOT + fn, encoding='utf-8', errors='replace').read()
        for name, body in functions(src):
            entry = graph.setdefault(name, [fn, set()])
            entry[0] = fn
            entry[1] |= set(re.findall(r'\b([a-z_][a-z0-9_]{2,})\s*\(', body))

    # Transitive closure over the call graph: who can reach a resolver?
    reaches = set(BASE)
    changed = True
    while changed:
        changed = False
        for name, (_fn, calls) in graph.items():
            if name not in reaches and (calls & reaches):
                reaches.add(name)
                changed = True

    routed, fdonly, unresolved = [], [], []
    for name, (fn, calls) in sorted(graph.items()):
        if not name.startswith('lucas_sys_'):
            continue
        sysname = name[len('lucas_sys_'):]
        if not PATHY.search(sysname):
            continue
        if sysname in FD_ONLY:
            fdonly.append((sysname, fn))
        elif calls & reaches:
            routed.append((sysname, fn))
        else:
            unresolved.append((sysname, fn))

    def show(title, rows):
        print('=== %s (%d) ===' % (title, len(rows)))
        for n, f in rows:
            print('   %-18s %s' % (n, f))
        print()

    show('routed through the resolver (directly or via a wrapper)', routed)
    show('takes a descriptor, not a path', fdonly)
    show('TAKES A PATH AND DOES NOT RESOLVE IT · read each one', unresolved)

    total = len(routed) + len(fdonly) + len(unresolved)
    print('%d path-ish syscall handlers · %d routed · %d unresolved'
          % (total, len(routed), len(unresolved)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
