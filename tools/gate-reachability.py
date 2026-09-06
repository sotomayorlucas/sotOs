#!/usr/bin/env python3
"""sotOs · que gates puede correr alguien, y por que camino.

WHY THIS EXISTS
    docs/known-gaps.md dice "53 de 96 gates no tienen receta en el justfile".
    Ese numero se conto a mano una vez y nadie lo recalcula, que es la misma
    forma de error que el par 205/194 (ver tests/host/repository/test_doc_syscall_count.py).

    Y contar "sale el nombre en el justfile" da un numero equivocado en los dos
    sentidos.  Un gate puede no aparecer en el justfile y aun asi ser
    perfectamente corrible porque un runner que SI tiene receta lo invoca --
    scripts/labyrinth-validate.sh corre cinco.  Al reves, un gate puede estar
    nombrado en un comentario del justfile y no ejecutarse nunca.

    Asi que esto calcula ALCANZABILIDAD TRANSITIVA: desde las recetas de just,
    a traves de los scripts que esas recetas ejecutan, hasta los gates.  Lo que
    importa no es si el gate esta escrito en el justfile sino si existe algun
    camino por el que una persona lo corra sin conocer el arbol de memoria.

SALIDA
    Tres grupos: alcanzable directo (una receta lo nombra), alcanzable
    indirecto (un runner con receta lo invoca, y se dice cual), y huerfano.
    Solo el tercero es deuda.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def gates():
    """Todo lo que se comporta como un gate, por nombre de archivo."""
    out = set()
    for pat in ("tools/*-gate.sh", "scripts/*-gate.sh"):
        out |= {p.relative_to(ROOT).as_posix() for p in ROOT.glob(pat)}
    return sorted(out)


def recipe_bodies():
    """Cuerpo de cada receta del justfile, por nombre de receta."""
    txt = (ROOT / "justfile").read_text(encoding="utf-8", errors="replace")
    bodies, cur = {}, None
    for line in txt.splitlines():
        m = re.match(r"^([a-zA-Z0-9_-]+)(?:\s+[^:]*)?:(?!=)", line)
        if m and not line.startswith((" ", "\t")):
            cur = m.group(1)
            bodies[cur] = []
        elif cur and (line.startswith(" ") or line.startswith("\t")):
            # Un comentario no ejecuta nada.  Nombrar un gate en un comentario
            # no lo hace corrible, y contarlo inflaba la cobertura.
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                bodies[cur].append(line)
        elif not line.strip():
            pass
        else:
            cur = None
    return {k: "\n".join(v) for k, v in bodies.items()}


def script_text(rel):
    p = ROOT / rel
    if not p.exists():
        return ""
    return p.read_text(encoding="utf-8", errors="replace")


def main():
    gs = gates()
    bodies = recipe_bodies()
    alljust = "\n".join(bodies.values())

    # Runners: cualquier script que alguna receta ejecute.
    runners = set()
    for m in re.finditer(r"(scripts/[A-Za-z0-9_.-]+\.sh|tools/[A-Za-z0-9_.-]+\.(?:sh|py))",
                         alljust):
        runners.add(m.group(1))

    direct, indirect, orphan = [], [], []
    for g in gs:
        base = Path(g).name
        if base in alljust or g in alljust:
            direct.append(g)
            continue
        via = [r for r in sorted(runners)
               if r != g and (base in script_text(r) or g in script_text(r))]
        if via:
            indirect.append((g, via))
        else:
            orphan.append(g)

    print(f"[gate-reach] {len(gs)} gates - {len(direct)} directos, "
          f"{len(indirect)} indirectos, {len(orphan)} huerfanos")
    print()
    if indirect:
        print("ALCANZABLES POR UN RUNNER (no son deuda):")
        for g, via in indirect:
            print(f"  {g}  <- {', '.join(via)}")
        print()
    if orphan:
        print("HUERFANOS (nadie los corre):")
        for g in orphan:
            print(f"  {g}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
