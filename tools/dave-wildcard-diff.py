#!/usr/bin/env python3
r"""daVE · los COMODINES de NT (`*` `?` `<` `>` `"`) de dave/fs/wintree.c contra RtlIsNameInExpression de WINE, caso por caso.

POR QUE ESTO

NtQueryDirectoryFile filtra con la misma regla que FsRtlIsNameInExpression, y esa regla tiene rarezas heredadas del DOS (`<` no cruza el ultimo punto, `>` no come
un punto, `"` casa un punto o el final).  La suite de Wine solo toca unos pocos patrones, asi que se usa su ntdll de SEGUNDA implementacion: los mismos pares
(patron, nombre) a las dos, y se compara el veredicto.  Se prueba TODO el espacio chico (cada patron de hasta 4 simbolos contra cada nombre de hasta 5) y no una
muestra: son pocas combinaciones y las rarezas viven justo en las esquinas.

LIMITES, DICHOS
  · Wine no es Windows.  Donde las dos discrepan se decide leyendo la especificacion (MS-FSA 2.1.4.4), y la decision queda en DECIDIDOS con su razon.
  · Solo ASCII: los nombres del arbol lo son.  Con ignorecase el PATRON va en mayusculas, como lo exige NT.

USO
    tools/dave-wildcard-diff.py check   # sin Wine: dave contra el corpus guardado (lo que corre en `just test-dave`)
    tools/dave-wildcard-diff.py regen   # con Wine: espacio completo, dave contra Wine, y reescribe el corpus
    tools/dave-wildcard-diff.py windows # sin Wine: dave contra lo que MIDIO Windows (la tabla de mascaras de directory.c)
"""
import itertools, os, random, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build", "dave-wildcard")
PROBE = os.path.join(ROOT, "src", "test", "dave_wildcard_probe", "probe.c")
GOLDEN = os.path.join(ROOT, "tests", "data", "dave-wildcard-golden.txt")
FIXTURE_TSV = os.path.join(ROOT, "src", "test", "dave_wintree_unit", "fixture.tsv")
WINEPREFIX = os.path.join(os.path.expanduser("~"), ".cache", "dave-run", "wineprefix")

# Donde Wine y la especificacion discrepan y se decidio · (ignorecase, patron, nombre) -> veredicto correcto.  Vacio mientras no haya ninguno.
DECIDIDOS = {}


def h(s):
    return "".join("%02x" % ord(c) for c in s) or "_"


def build_host():
    os.makedirs(BUILD, exist_ok=True)
    data = os.path.join(BUILD, "fixture_data.h")
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "dave-gen-wintree.py"), FIXTURE_TSV, data], check=True, stdout=subprocess.DEVNULL)
    exe = os.path.join(BUILD, "probe-host")
    subprocess.run(["cc", "-O1", "-I", os.path.join(ROOT, "dave", "fs"), '-DDAVE_WT_DATA_H="%s"' % data, "-o", exe, PROBE,
                    os.path.join(ROOT, "dave", "fs", "wintree.c")], check=True)
    return exe


def build_win():
    os.makedirs(BUILD, exist_ok=True)
    exe = os.path.join(BUILD, "probe-win.exe")
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", exe, PROBE], check=True)
    return exe


def run(cmd, lines, env=None, tmo=900):
    p = subprocess.run(cmd, input="\n".join(lines) + "\n", capture_output=True, text=True, env=env, timeout=tmo)
    return p.stdout.splitlines(), p.stderr, p.returncode


def unh(x):
    return "" if x == "_" else bytes.fromhex(x).decode("ascii")


def parse(out):
    """Una linea por patron: el conjunto de nombres que devolvio."""
    return [frozenset(unh(t) for t in l.split(",")) if l != "_" else frozenset() for l in out]


def ok83(n):
    """Un nombre 8.3 valido: sin punto al principio ni al final y con a lo sumo uno."""
    return not n.startswith(".") and not n.endswith(".") and n.count(".") <= 1


def universe(wine_cmd, wine_env):
    """Los nombres que Wine REALMENTE logro crear Y que son 8.3 validos.

    Los otros no se comparan: una enumeracion de NTFS —y la de Wine— casa el patron tambien contra el NOMBRE CORTO que genera para los que no caben en 8.3
    (`.ABA` casa `*B`), y daVE no tiene nombres cortos.  Tampoco `.` y `..`, que el directorio trae y Wine trata aparte (`?` casa `..`).  Es un limite y esta
    dicho: sobre esos nombres este diferencial no dice nada."""
    cand = ["".join(t) for n in range(1, 6) for t in itertools.product(["A", "B", "."], repeat=n)]
    cand = [c for c in cand if ok83(c)]
    out, err, rc = run(wine_cmd, ["N %s" % h(n) for n in cand] + ["P %s" % h("*")], env=wine_env)
    got = parse(out[-1:])[0]
    return sorted(n for n in got if ok83(n)), len(cand)


def patterns():
    alpha = ["A", "B", ".", "*", "?", "<", ">", '"']
    return ["".join(t) for n in range(1, 5) for t in itertools.product(alpha, repeat=n)]


def collect(uni, pats):
    ls = ["N %s" % h(n) for n in uni] + ["P %s" % h(p) for p in pats]
    wine_env = dict(os.environ, WINEPREFIX=WINEPREFIX, WINEDEBUG="-all")
    host_out, _, _ = run([build_host()], ls)
    wine_out, err, rc = run(["wine64", build_win()], ls, env=wine_env)
    if len(wine_out) != len(pats) or len(host_out) != len(pats):
        sys.exit("respuestas: wine %d, host %d, esperadas %d (rc=%d)\n%s" % (len(wine_out), len(host_out), len(pats), rc, err[-300:]))
    return parse(wine_out), parse(host_out)


SKIP = {".", ".."}


def mask(names, uni):
    return sum(1 << i for i, n in enumerate(uni) if n in names)


def cmd_regen(_):
    wine_env = dict(os.environ, WINEPREFIX=WINEPREFIX, WINEDEBUG="-all")
    uni, ncand = universe(["wine64", build_win()], wine_env)
    print("universo: %d de %d nombres 8.3 candidatos existen en Wine" % (len(uni), ncand))
    pats = patterns()
    wine, host = collect(uni, pats)
    wine = [w - SKIP for w in wine]
    host = [x - SKIP for x in host]
    dif = [(p, w, o) for p, w, o in zip(pats, wine, host) if DECIDIDOS.get(p, w) != o]
    print("%d patrones · %d diferencias entre dave y Wine" % (len(pats), len(dif)))
    for p, w, o in dif[:30]:
        print("  patron=%r  solo Wine=%s  solo dave=%s" % (p, sorted(w - o), sorted(o - w)))
    with open(GOLDEN, "w") as f:
        f.write("# GENERADO por tools/dave-wildcard-diff.py regen · lo que una enumeracion de directorio de Wine devolvio\n")
        f.write("# Cada fila: patron (hex) y la mascara (hex) de que nombres del universo U devolvio.  U esta ordenado, el bit i es el nombre i.\n")
        f.write("U\t" + ",".join(uni) + "\n")
        for p, w in zip(pats, wine):
            f.write("P\t%s\t%x\n" % (h(p), mask(DECIDIDOS.get(p, w), uni)))
    return 1 if dif else 0


def cmd_check(_):
    uni, rows = [], []
    for l in open(GOLDEN):
        if l.startswith("U\t"):
            uni = l.rstrip("\n").split("\t")[1].split(",")
        elif l.startswith("P\t"):
            _, p, m = l.rstrip("\n").split("\t")
            rows.append((unh(p), int(m, 16)))
    ls = ["N %s" % h(n) for n in uni] + ["P %s" % h(p) for p, _ in rows]
    out, _, _ = run([build_host()], ls)
    host = [x - SKIP for x in parse(out)]
    bad = [(p, m, mask(o, uni)) for (p, m), o in zip(rows, host) if m != mask(o, uni)]
    print("%d patrones del corpus (universo de %d nombres) · %d diferencias" % (len(rows), len(uni), len(bad)))
    for p, m, o in bad[:20]:
        names = lambda x: [n for i, n in enumerate(uni) if x >> i & 1]
        print("  patron=%r  esperado-no-dave=%s  dave-no-esperado=%s" % (p, sorted(set(names(m)) - set(names(o))), sorted(set(names(o)) - set(names(m)))))
    return 1 if bad else 0



# ── LA TABLA QUE MIDIO WINDOWS ──────────────────────────────────────────────────────────────────────────────────────────────────────────
#
# El `directory.c` de Wine trae 77 mascaras contra 18 nombres, con lo que contesto NTFS en una maquina Windows de verdad.  No es una segunda implementacion
# sino una MEDICION, y es lo que se compara aqui (el corpus de arriba solo prueba que dave se parece a Wine).
#
# Los 18 nombres no valen todos igual.  Windows casa el patron tambien contra el NOMBRE CORTO que genera para los que no caben en 8.3, y trata `.` y `..`
# aparte; daVE no tiene nombres cortos.  Por eso se comparan los diez nombres LIMPIOS y se dejan los ocho con punto al principio, al final o solo:
#   `.` `..` `.a` `.a.a` `a.` `..a` `.aa` `a..`
# Sobre esos ocho este diferencial NO dice nada, y esta dicho.
WINDOWS_TABLE = os.path.join(ROOT, "external", "wine-tests", "dlls", "ntdll", "tests", "directory.c")
WIN_NAMES = ["longfilename.tmp", "n.tmp", "h.tmp", "s.tmp", "d.tmp", "\xe9a.tmp", "\xc9b.tmp", "ea.tmp", "ea", ".", "..", "ea.tmp.tmp", ".a", ".a.a", "a.", "..a", ".aa", "a.."]
WIN_CLEAN = {i for i, n in enumerate(WIN_NAMES) if not (n.startswith(".") or n.endswith("."))}


def cmd_windows(_):
    import re
    src = open(WINDOWS_TABLE, encoding="latin1").read()
    i0 = src.index("mask_tests[] =")
    blk = src[i0:src.index("OBJECT_ATTRIBUTES attr;", i0)]
    rows = re.findall(r'\{L"((?:[^"\\]|\\.)*)",\s*\{([0-9, ]+)\}\}', blk)
    masks = [(m.replace('\\"', '"'), [int(x) for x in v.split(",")]) for m, v in rows]
    ls = ["N %s" % h(n) for n in WIN_NAMES] + ["P %s" % h(m.upper()) for m, _ in masks]
    def unl(x):
        return "" if x == "_" else bytes.fromhex(x).decode("latin1")
    out, _, _ = run([build_host()], ls)
    bad = 0
    for (m, exp), o in zip(masks, out):
        got = set(unl(t) for t in o.split(",")) if o != "_" else set()
        for i in sorted(WIN_CLEAN):
            if (1 if WIN_NAMES[i] in got else 0) != exp[i]:
                bad += 1
                print("  mascara %r contra %r: dave=%d Windows=%d" % (m, WIN_NAMES[i], 1 - exp[i], exp[i]))
    print("%d mascaras de Windows × %d nombres limpios (%d casos) · %d diferencias" % (len(masks), len(WIN_CLEAN), len(masks) * len(WIN_CLEAN), bad))
    return 1 if bad else 0

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("check", "regen", "windows"):
        sys.exit(__doc__)
    sys.exit({"check": cmd_check, "regen": cmd_regen, "windows": cmd_windows}[sys.argv[1]](sys.argv[2:]))
