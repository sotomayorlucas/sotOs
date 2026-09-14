#!/usr/bin/env python3
"""sotOs · barrido de anclas expuestas al empalme del serial.

POR QUE EXISTE

El serial no tiene arbitraje (docs/known-gaps.md §9g): una linea puede salir
cortada al medio con otra metida adentro. `tools/serial-normalize.py` repara la
forma dominante, pero deja fuera un ~4.5% (los intrusos que no arrancan con un
marcador `[tag] `).

Contra eso, un ancla que aparece UNA SOLA VEZ en un arranque sano es un rojo --o
peor, un gris-- esperando a que el empalme le toque esa linea. Con varias
apariciones, un empalme daña una y sobreviven las otras.

Medido: acortar el ancla NO defiende. El chequeo `virtio-blk·read` ya se habia
acortado una vez para escapar de un empalme y volvio a caerse igual, con un `[`
suelto metido adentro de lo que quedaba (§9z). El empalme cae en cualquier byte.

LA PRECONDICION ES EL CASO PEOR

Un ancla perdida da FALLA, que se ve. Una PRECONDICION perdida da 'no
ejercitado', que la suite trata como benigno: un resultado real convertido en
silencio. Un solo `sotos> validate` empalmado apago SEIS chequeos con validate
corriendo entero (§9aa).

USO

    python3 tools/smoke-anchor-sweep.py <log-de-un-arranque-sano>

El log tiene que ser el NORMALIZADO (`<log>.norm`), que es contra el que la
suite evalua. `SMOKE_KEEP_LOG=1 just smoke` lo conserva y dice donde.

QUE NO HACE

No decide por vos. Una aparicion unica no siempre se puede arreglar: `[root]
bootstrap OK` sale una vez porque el evento pasa una vez, y hacerlo repetir
seria cambiar el producto para complacer al arnes. Lo que esto da es la lista
de las expuestas, para poder mirar cuales tienen alternativa repetida que
signifique lo mismo.
"""
import re, subprocess, sys, io
from collections import Counter

SMOKE = "scripts/smoke-l1-l8.sh"

def main():
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2
    log = sys.argv[1]

    src = io.open(SMOKE, encoding="utf-8", newline="").read()
    i = src.index("declare -a CHECKS=(")
    j = src.index("\n)", i)
    body = src[i:j]

    entries = []
    for line in body.split("\n"):
        line = line.strip()
        if not line.startswith('"'):
            continue
        m = re.match(r'^"(.*)"$', line)
        if not m:
            continue
        ent = m.group(1).replace("\\\\", "\\")   # bash "\\[" -> regex "\["
        label, _, rest = ent.partition(":")
        pre = ""
        if "@@" in rest:
            rest, _, pre = rest.partition("@@")
        entries.append((label, rest, pre))

    if len(entries) < 20:
        print("PISO: se leyeron %d chequeos · el parser esta roto, no la suite"
              % len(entries))
        return 2

    def count(pat):
        if not pat:
            return None
        r = subprocess.run(["grep", "-acE", "--", pat, log],
                           capture_output=True, text=True,
                           env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        try:
            return int(r.stdout.strip() or 0)
        except ValueError:
            return -1

    rows = [(l, count(p), count(q), p, q) for l, p, q in entries]

    frag  = [r for r in rows if r[1] == 1]
    pfrag = [r for r in rows if r[2] == 1]
    zero  = [r for r in rows if r[1] == 0]

    print("chequeos: %d · log: %s\n" % (len(rows), log))
    print("=== ANCLAS DE UNA SOLA APARICION (%d de %d) ===" % (len(frag), len(rows)))
    for l, n, pn, p, q in sorted(frag):
        print("  %-28s  %s" % (l, p[:70]))
    print("\n=== PRECONDICIONES DE UNA SOLA APARICION (%d) ===" % len(pfrag))
    print("    el caso peor: si se pierde, el chequeo pasa a 'no ejercitado'")
    for l, n, pn, p, q in sorted(pfrag):
        print("  %-28s  pre: %s" % (l, q[:60]))
    if zero:
        print("\n=== ANCLAS CON CERO APARICIONES (%d) ===" % len(zero))
        print("    o el camino no se ejercito, o el ancla ya no describe al producto")
        for l, n, pn, p, q in sorted(zero):
            print("  %-28s  %s" % (l, p[:70]))
    print("\n=== reparto ===")
    for k, v in sorted(Counter(r[1] for r in rows).items()):
        print("  %6s apariciones : %d chequeo(s)" % (k, v))
    return 0

if __name__ == "__main__":
    sys.exit(main())
