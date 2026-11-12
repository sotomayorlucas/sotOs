#!/usr/bin/env python3
"""daVE · RtlFormatMessage del ntdll nativo contra el ntdll de WINE, caso por caso.

POR QUE ESTO Y NO SOLO rtlstr.c

La suite de Wine solo toca unas ciento cincuenta combinaciones de RtlFormatMessage, y el lenguaje (inserciones `%n!formato!`, estrellas, saltos, ancho de
linea) tiene mucha rareza heredada.  Wine implementa la misma funcion y pasa esos tests, asi que su ntdll sirve de SEGUNDA implementacion: la misma entrada a
las dos y se compara estado, tamaño devuelto, buffer, argumentos consumidos y que nadie escriba fuera del buffer.  Es lo que dejo la funcion en cero
diferencias en ~2000 casos aleatorios.

LIMITES, DICHOS

  · Wine no es Windows: donde su propio test marca `todo_wine` (un hueco libre solo: Wine escribe el cero final y Windows no toca el buffer) o donde Wine
    desborda su buffer, se acepta la diferencia (`igual()`); esos casos no cuentan.  Wine se CUELGA con inserciones de tres cifras (`%123`): se descartan.
  · el diferencial necesita wine64 y mingw-w64; la COMPROBACION contra el corpus guardado no (es lo que corre en `just test-dave`).

USO
    tools/dave-fmt-diff.py check [--golden tests/data/dave-fmt-golden.txt]   # sin Wine: el nativo contra lo que Wine contesto
    tools/dave-fmt-diff.py regen [--seed 1 --n 700]                          # con Wine: reescribe el corpus
    tools/dave-fmt-diff.py fuzz  [--seed 1 --n 300 --family a|b|c|x]         # con Wine: caso nuevo, nativo contra Wine
"""
import argparse
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build", "dave-fmt")
PROBE_C = os.path.join(ROOT, "src", "test", "dave_fmt_probe", "probe.c")
NATIVE_C = os.path.join(ROOT, "dave", "nt", "native", "ntdll_native.c")
GOLDEN = os.path.join(ROOT, "tests", "data", "dave-fmt-golden.txt")
WINEPREFIX = os.path.join(os.path.expanduser("~"), ".cache", "dave-run", "wineprefix")


# ───────────────────────── casos ─────────────────────────

def h(s):
    return "".join("%04x" % ord(c) for c in s) or "_"


def line(c):
    if "args" in c and c["args"] is None:             # un puntero NULL en lugar de los argumentos
        return "F %d %d %d %d %d %s -1" % (c.get("width", 0), c.get("ignore", 0), c.get("ansi", 0), c.get("array", 0), c.get("size", 256), h(c["fmt"]))
    args = []
    for a in c.get("args", []):
        if isinstance(a, int):
            args.append("i:%x" % (a & (2**64 - 1)))
        elif isinstance(a, str):
            args.append("w:" + h(a))
        elif isinstance(a, bytes):
            args.append("a:" + (a.hex() or "_"))
        else:
            args.append("z")
    return "F %d %d %d %d %d %s %d %s" % (c.get("width", 0), c.get("ignore", 0), c.get("ansi", 0), c.get("array", 0), c.get("size", 256), h(c["fmt"]), len(args), " ".join(args))


def corpus_wine_tests():
    """Los casos de test_RtlFormatMessage de rtlstr.c (transcritos a la sonda)."""
    W = lambda f, w=0, **k: dict(fmt=f, width=w, **k)
    cs = [
        W("test"), W(""), W("%1", args=["test"]), W("%1!s!", args=["test"]), W("%1!s!", args=[b"foo"], ansi=1), W("%1!S!", args=[b"test"]), W("%1!S!", args=["foo"], ansi=1),
        W("%1!hs!%1!hS!", args=[b"test"]), W("%1!ls!%1!lS!%1!ws!%1!wS!", args=["foo"], ansi=1),
        W("%1!c!", args=[ord("a")]), W("%1!c!", args=[ord("b")], ansi=1), W("%1!C!", args=[ord("c")]), W("%1!C!", args=[ord("d")], ansi=1),
        W("%1!hc!", args=[ord("e")]), W("%1!hC!", args=[ord("f")]), W("%1!lc!", args=[ord("g")], ansi=1), W("%1!lC!", args=[ord("h")], ansi=1),
        W("%1!wc!", args=[ord("i")], ansi=1), W("%1!wC!", args=[ord("j")], ansi=1), W("%1!04X!", args=[0xbeef]), W("%1!Saa!", args=[b"test"]),
        W("%.%%%Z%n%t%r%!% "), W("%1!*.*u!,%1!*.*u!", args=[5, 3, 1, 4, 2]), W("%1!*.*u!,%3!*.*u!", args=[5, 3, 1, 6, 4, 2]),
        W("%1", args=[None]), W("%2", args=[b"abc", None], ansi=1), W("ab%1!!cd", args=["hello"]), W("abc%1!#.000000000000000000000000000x!", args=[34]),
        W("a\r\nb\rc\r\rd\r\r\ne"), W("%1!#I64x! %2!x!", args=[0x1234, 0x5678, 0xbeef]),
        W("%1!x! %2!#I64x! %3!#I64x! %4!x!", args=[0xdead, 0x1111222233334444, 0x5555666677778888, 0xbeef]),
        W("%3!#I64x! %4!#I64x! %3!x! %1!x!", args=[0xdead00000001, 2, 3, 4]), W("%2!x! %1!I64x!", args=[0x1234, 0x5678, 0xbeef]),
        W("%2!*.*I64x! %1!u! %4!u! %2!u!", args=[19, 17, 15, 13, 11, 9]), W("%2!*.*I64x! %1!u! %4!u! %2!u!", args=[19, 17, 15, 13, 11, 9, 7], array=1),
        W("%1!I64u! %2!u! %4!.*I64x! %5!I64u!", args=[19, 17, 15, 13, 11, 9, 7], array=1),
        W("%1!*.*u!,%1!*.*u!", args=[6, 4, 2, 5, 3, 1], array=1), W("%1!*.*u!,%4!*.*u!", args=[6, 4, 2, 5, 3, 1], array=1),
        W("%1!Ix! %2!QQ!", args=[0x1234]), W("%1!#llx!%2!#x!%1!#hx!", args=[0x123456, 0x789abc]),
        W("ab%0cd"), W("ab%0cd", ignore=1), W("%1!x!%r%%%n%t", ignore=1),
        W("%1", 3, args=["testing"]), W("%1%2%3", 4, args=["testing", "abcdef", "foobar"]), W("%1%2%3%4", 4, args=["test", "abcd", "abc", "def"]),
        W("%1a\nb%2", 3, args=["testing", "foo bar"]), W("a%tb%t%t%t%c%r%r%r%r%r%rdefg", 3), W("test abcd ", 4), W("test abcdef %1 foobar", 3, args=["hello"]),
        W("te st\nabc d\nfoo", 6), W("te st    ab    d\nfoo", 7), W("te\tst\t\t\t\tab\t\t\td\nfoo", 7), W("te st\n\n\r\n\nab    d\nfoo    ", 7),
        W("te st\r\nabc d\n\nfoo\rbar", 0xff), W("te st%r%nabc d%nfoo%rbar", 0xff),
        W("\x01\x02\x03\x04\a\a\a\a\b\b\b\b\t\t\t\t\v\v\v\v\f\f\f\f\r\r\r\r    a", 2),
        W("%1!u! %2!u", args=[34]), W("%1!**u!", args=[34]), W("%1!0.3+*u!", args=[34]), W("aa%1!***u!", args=[34]),
        W("abc%1!#.0000000000000000000000000000x!", args=[34]), W("abc%1!hsaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", args=[b"hello"]),
        W("abc%1", args=None, array=0), W("abc%", array=1),
    ]
    for sz in (6, 8, 10):
        cs += [W("testing", size=sz), W("%1", size=sz, args=["test"]), W("%1!x!", size=sz, args=[0x12345678]), W("ab%n", size=sz), W("%1!*s!", size=sz, args=[5, "abc"])]
    return cs


LIT = ["a", "b", "xyz", " ", "  ", "hello", "wo rld", "é", "ĉ", "0", "9", ".", "!", "-", "\n", "\r", "\r\n", "\t", "Z", "foo bar baz", "qq", "%"]
ESC = ["%n", "%r", "%t", "%%", "%.", "%!", "% ", "%Z", "%0"]
INTS = [0, 1, -1, 7, 42, 255, -255, 0x1234, 0xdeadbeef, 2**31, 2**31 - 1, 100000, 0x123456789a, -2**40]
WSTR = ["", "a", "abc", "hello world", "é ĉ", "test", "x y z w"]
NSTR = [b"", b"a", b"abc", b"hello world", b"\xe9\x80", b"test"]


def fmt_num(r, stars=0):
    flags = "".join(r.choice(["", "-", "+", " ", "#", "0"]) for _ in range(r.randint(0, 2)))
    width = r.choice(["", "", "1", "5", "10", "03"]) if not (stars and r.random() < 0.5) else "*"
    prec = r.choice(["", "", ".2", ".5", ".0", ".1"]) if not (stars and r.random() < 0.5) else ".*"
    size = r.choice(["", "", "", "l", "ll", "I64", "I", "h", "I32", "w"])
    conv = r.choice(["d", "i", "u", "x", "X", "o", "d", "u", "x"])
    tail = r.choice(["", "", "", "aa", "-", " u"])
    return flags + width + prec + size + conv + tail


def gen_a(r):
    nargs = r.randint(1, 6)
    kinds = [r.choice(["int", "int", "wstr", "nstr", "null"]) for _ in range(nargs)]
    args = [r.choice(INTS) if k == "int" else r.choice(WSTR) if k == "wstr" else r.choice(NSTR) if k == "nstr" else None for k in kinds]
    ansi = r.randint(0, 1)
    parts = []
    for _ in range(r.randint(1, 8)):
        t = r.random()
        if t < 0.35:
            parts.append(r.choice(LIT))
        elif t < 0.5:
            parts.append(r.choice(ESC))
        else:
            k = r.randint(1, nargs)
            kind = kinds[k - 1]
            if kind == "int":
                parts.append("%%%d!%s!" % (k, fmt_num(r)))
            elif kind == "null":
                parts.append("%%%d" % k if r.random() < 0.5 else "%%%d!%s!" % (k, r.choice(["s", "S", "ls", "hs", "-6s", "6s", ".2s"])))
            else:
                wide = kind == "wstr"
                convs = (["s", "ls", "ws"] if not ansi else ["S", "ls", "ws"]) if wide else (["S", "hs", "hS"] if not ansi else ["s", "hs", "hS"])
                c = r.choice(convs)
                w = r.choice(["", "", "5", "-8", "10", ".2", "8.3"])
                if r.random() < 0.3 and ((wide and not ansi) or (not wide and ansi)):
                    parts.append("%%%d" % k)
                else:
                    parts.append("%%%d!%s%s!" % (k, w, c))
    return dict(fmt="".join(parts), args=args, ansi=ansi, ignore=1 if r.random() < 0.08 else 0, array=r.randint(0, 1),
                width=r.choice([0, 0, 0, 0, 4, 7, 12, 0xff, 20, 3]), size=r.choice([256, 256, 256, 256, 40, 24, 16, 64, 12, 8]))


def gen_b(r):
    args = [r.randint(0, 11) for _ in range(r.randint(3, 9))]
    parts = []
    for _ in range(r.randint(1, 4)):
        if r.random() < 0.15:
            parts.append(r.choice(LIT + ESC))
        parts.append("%%%d!%s!" % (r.randint(1, 4), fmt_num(r, stars=1)))
        if r.random() < 0.4:
            parts.append("|")
    return dict(fmt="".join(parts), args=args, array=r.randint(0, 1), width=0, size=256)


def gen_c(r):
    bad = ["%1!s", "%1!", "%", "ab%", "%1!%", "%1!**u!", "%1!***u!", "%1!0.3+*u!", "%1!" + "a" * 28 + "s!", "%1!" + "a" * 29 + "s!", "%1!s" + "a" * 30 + "!",
           "%1!#.000000000000000000000000000x!", "%1!#.0000000000000000000000000000x!", "%1!!!", "%1!d!!", "%99!d!", "%10!d!", "%1!hhd!", "%1!lld!", "%1!I32d!", "%1!I16d!",
           "%1!5.*d!", "%1!*5d!", "%1!-*d!", "%1!.d!", "%1!.-3d!", "%1!+d!", "%1! d!", "%1!#o!", "%1!#X!", "%1!p!", "%1!%%!", "%1!5%!", "%1!Z!", "%1!5Z!"]
    f = r.choice(bad)
    if r.random() < 0.5:
        f = r.choice(LIT) + f
    if r.random() < 0.3:
        f += r.choice(LIT)
    return dict(fmt=f, args=[r.choice(INTS)] + [r.randint(0, 9) for _ in range(5)], array=r.randint(0, 1), width=r.choice([0, 0, 0, 5]), size=r.choice([256, 256, 40]))


def gen(seed, n, family="x"):
    r = random.Random(seed)
    out = []
    for _ in range(n):
        t = r.random()
        f = family if family != "x" else ("a" if t < 0.6 else "b" if t < 0.85 else "c")
        out.append({"a": gen_a, "b": gen_b, "c": gen_c}[f](r))
    return out


# ───────────────────────── ejecucion ─────────────────────────

def build_host():
    os.makedirs(BUILD, exist_ok=True)
    obj, exe = os.path.join(BUILD, "ntdll_native_host.o"), os.path.join(BUILD, "probe_host")
    subprocess.run(["cc", "-std=gnu11", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", NATIVE_C, "-o", obj], check=True)
    subprocess.run(["cc", "-std=gnu11", "-O1", "-fno-builtin", "-o", exe, PROBE_C, obj], check=True)
    return exe


def build_win():
    exe = os.path.join(BUILD, "probe_win.exe")
    os.makedirs(BUILD, exist_ok=True)
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", exe, PROBE_C], check=True)
    return exe


def _once(cmd, lines, tmo, env=None):
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env, start_new_session=True)
    try:
        out, _ = p.communicate("\n".join(lines) + "\n", timeout=tmo)
    except subprocess.TimeoutExpired:
        import signal
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.communicate()
        return None
    return [x for x in out.splitlines() if x.startswith("R ")]


def run(exe, cases, wine=False, tmo=60):
    """Una linea `R ...` por caso; `R HANG` si Wine lo colgo y `R CRASH` si la sonda murio."""
    cmd = ["wine64", exe] if wine else [exe]
    env = dict(os.environ, WINEPREFIX=WINEPREFIX, WINEDEBUG="-all") if wine else None
    lines = [line(c) for c in cases]

    def chunk(ls):
        r = _once(cmd, ls, tmo, env)
        if r is not None and len(r) == len(ls):
            return r
        if len(ls) == 1:
            return ["R HANG" if r is None else "R CRASH"]
        m = len(ls) // 2
        return chunk(ls[:m]) + chunk(ls[m:])

    out = []
    for i in range(0, len(lines), 300):
        out += chunk(lines[i:i + 300])
    return out


def igual(wine_r, host_r):
    """Igualdad tolerando SOLO las dos diferencias conocidas de Wine con Windows (ver el docstring)."""
    if wine_r == host_r:
        return True
    a, b = wine_r.split(), host_r.split()
    if len(a) < 6 or len(b) < 6:
        return False
    if a[2] == "0":                                   # Wine escribio fuera del buffer
        return True
    if a[1] == b[1] == "80000005" and a[3:5] == b[3:5]:
        ba, bb = a[5], b[5]                           # un hueco libre: Wine escribe el cero, Windows no toca nada
        if ba.endswith("0000") and "~" not in ba and bb.endswith("~1") and ba[:-4] == bb[:-2]:
            return True
    return False


def describe(c):
    return "fmt=%r width=%s ignore=%s ansi=%s array=%s size=%s args=%r" % (c["fmt"], c.get("width", 0), c.get("ignore", 0), c.get("ansi", 0), c.get("array", 0), c.get("size", 256), c.get("args"))


# ───────────────────────── subcomandos ─────────────────────────

def cmd_check(args):
    """El nativo contra el corpus guardado: cada `F` va seguida de la `R` que contesto Wine."""
    ls = open(args.golden, encoding="utf-8").read().splitlines()
    cases = [ls[i] for i in range(0, len(ls), 2)]
    wine = [ls[i + 1] for i in range(0, len(ls), 2)]
    exe = build_host()
    inp = "\n".join(cases) + "\n"
    out = subprocess.run([exe], input=inp, capture_output=True, text=True, timeout=300).stdout.splitlines()
    out = [x for x in out if x.startswith("R ")]
    if len(out) != len(cases):
        print("dave-fmt-diff · la sonda devolvio %d resultados para %d casos" % (len(out), len(cases)))
        return 1
    bad = 0
    for c, w, o in zip(cases, wine, out):
        if not igual(w, o):
            bad += 1
            if bad <= 20:
                print("DIF %s\n   wine: %s\n   host: %s" % (c, w, o))
    print("dave-fmt-diff · %d casos contra el corpus de Wine · %d diferencias" % (len(cases), bad))
    return 1 if bad else 0


def collect(seed, n, family):
    cs = corpus_wine_tests() + gen(seed, n, family)
    w = run(build_win(), cs, wine=True)
    h_ = run(build_host(), cs)
    return cs, w, h_


def cmd_fuzz(args):
    cs, w, o = collect(args.seed, args.n, args.family)
    bad = 0
    for c, a, b in zip(cs, w, o):
        if a in ("R HANG", "R CRASH") or igual(a, b):
            continue
        bad += 1
        if bad <= args.show:
            print("DIF %s\n   wine: %s\n   host: %s" % (describe(c), a, b))
    print("semilla %d · %d casos · %d diferencias" % (args.seed, len(cs), bad))
    return 1 if bad else 0


def cmd_regen(args):
    """Reescribe el corpus con lo que Wine contesta HOY, sin los casos colgados ni los que el nativo no reproduce (hay que mirarlos antes)."""
    cs, w, o = collect(args.seed, args.n, "x")
    keep, dropped, diff = [], 0, 0
    for c, a, b in zip(cs, w, o):
        if a in ("R HANG", "R CRASH"):
            dropped += 1
        elif not igual(a, b):
            diff += 1
            print("DIF (no se guarda) %s" % describe(c))
        else:
            keep.append((line(c), a))
    os.makedirs(os.path.dirname(args.golden), exist_ok=True)
    with open(args.golden, "w", encoding="utf-8") as f:
        for l, r in keep:
            f.write(l + "\n" + r + "\n")
    print("corpus: %d casos guardados, %d colgados de Wine descartados, %d con diferencia sin guardar -> %s" % (len(keep), dropped, diff, args.golden))
    return 1 if diff else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check"); p.add_argument("--golden", default=GOLDEN); p.set_defaults(fn=cmd_check)
    p = sub.add_parser("fuzz"); p.add_argument("--seed", type=int, default=1); p.add_argument("--n", type=int, default=300)
    p.add_argument("--family", default="x", choices="abcx"); p.add_argument("--show", type=int, default=15); p.set_defaults(fn=cmd_fuzz)
    p = sub.add_parser("regen"); p.add_argument("--seed", type=int, default=1); p.add_argument("--n", type=int, default=700); p.add_argument("--golden", default=GOLDEN); p.set_defaults(fn=cmd_regen)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
