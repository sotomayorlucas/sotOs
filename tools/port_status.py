#!/usr/bin/env python3
"""Que commits de una rama no tienen todavia su port en la otra.

La rama seL4 (demo/sel4-arsenal-eu, sel4/hardening) y la de sotKernel
(sotkernel/native-api) no se mergean nunca: los arreglos se portan a mano y el
commit nuevo nombra al original («port de 408dddea»).  Este script lee esos
nombres en vez de comparar texto: cada hash que aparece en un mensaje se
resuelve contra el repo, asi un «port de cca5a09d» cuenta aunque el mensaje lo
diga de otra manera.

Para cada commit de ORIGEN posterior a la base comun dice:
  portado    otro commit de DESTINO lo nombra
  igual      git cherry encuentra el mismo parche en DESTINO
  vino       el commit mismo es el port de uno de DESTINO (no hay que portarlo)
  PENDIENTE  nada de lo anterior; puede no aplicar (guion del video, por ej.)

Uso: tools/port_status.py [ORIGEN] [DESTINO] [--all]
     sin argumentos: demo/sel4-arsenal-eu -> sotkernel/native-api
     --all lista tambien los portados; sale 1 si hay pendientes.
"""
import re
import subprocess
import sys

HEX = re.compile(r"\b[0-9a-f]{7,40}\b")


def git(*args):
    return subprocess.run(("git",) + args, check=True, capture_output=True,
                          text=True).stdout


def commits(base, tip):
    """[(hash, subject, body)] de base..tip, sin merges, del mas viejo al mas nuevo."""
    out = git("log", "--reverse", "--no-merges", "--format=%H%x1f%s%x1f%B%x1e",
              "%s..%s" % (base, tip))
    rows = []
    for rec in out.split("\x1e"):
        rec = rec.strip("\n")
        if rec:
            h, subj, body = rec.split("\x1f", 2)
            rows.append((h, subj, body))
    return rows


def resolve(tokens, cache):
    """Hashes completos de los tokens hex que son commits de verdad."""
    found = set()
    for t in tokens:
        if t not in cache:
            r = subprocess.run(("git", "rev-parse", "--verify", "--quiet",
                                t + "^{commit}"), capture_output=True, text=True)
            cache[t] = r.stdout.strip() if r.returncode == 0 else None
        if cache[t]:
            found.add(cache[t])
    return found


def main(argv):
    flags = [a for a in argv if a.startswith("--")]
    pos = [a for a in argv if not a.startswith("--")]
    src = pos[0] if len(pos) > 0 else "demo/sel4-arsenal-eu"
    dst = pos[1] if len(pos) > 1 else "sotkernel/native-api"
    show_all = "--all" in flags

    base = git("merge-base", src, dst).strip()
    src_rows = commits(base, src)
    dst_rows = commits(base, dst)
    dst_set = {h for h, _, _ in dst_rows}

    cache = {}
    # original (completo) -> commits de DESTINO que lo nombran
    named_by = {}
    for h, _, body in dst_rows:
        for orig in resolve(HEX.findall(body), cache):
            named_by.setdefault(orig, []).append(h)

    # git cherry: '-' = el mismo parche ya esta en DESTINO
    same_patch = set()
    for line in git("cherry", dst, src, base).splitlines():
        if line.startswith("- "):
            same_patch.add(line[2:].strip())

    pending = 0
    counts = {"portado": 0, "igual": 0, "vino": 0, "PENDIENTE": 0}
    print("%s -> %s · base %s · %d commits en origen"
          % (src, dst, base[:8], len(src_rows)))
    for h, subj, body in src_rows:
        if h in named_by:
            state, note = "portado", " ".join(x[:8] for x in named_by[h])
        elif h in same_patch:
            state, note = "igual", ""
        elif resolve(HEX.findall(body), cache) & dst_set:
            state, note = "vino", ""
        else:
            state, note = "PENDIENTE", ""
            pending += 1
        counts[state] += 1
        if state == "PENDIENTE" or show_all:
            line = "%-9s %s  %s" % (state, h[:8], subj[:100])
            print(line + ("  [%s]" % note if note else ""))
    print("resumen: " + " · ".join("%s %d" % kv for kv in counts.items()))
    return 1 if pending else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
