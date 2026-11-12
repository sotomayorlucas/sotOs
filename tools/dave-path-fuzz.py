#!/usr/bin/env python3
"""daVE · las funciones de RUTA del ntdll nativo contra el ntdll de WINE con rutas inventadas.

`tools/dave-path-oracle.py` corre los casos que escribio la suite de Wine (296); esto inventa miles mas (separadores mezclados, puntos y espacios al final,
nombres de dispositivo, prefijos `\\\\?\\` `\\\\.\\` `\\??\\`, UNC...) y compara, para cada una, RtlDetermineDosPathNameType_U, RtlIsDosDeviceName_U, RtlGetFullPathName_U,
RtlDosPathNameToNtPathName_U (y su `_WithStatus`) del nativo contra los de Wine.  Un hallazgo puede ser del nativo, o de Wine (donde su propia suite marca `todo_wine`):
hay que mirarlo, no asumirlo.

Necesita wine64 y mingw-w64.   Uso: tools/dave-path-fuzz.py [--seed 1] [--n 3000] [--show 20] [--cmd T,V,F,N,S]
"""
import argparse
import os
import random
import subprocess
import sys
import collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build", "dave-path-fuzz")
DRIVER = os.path.join(ROOT, "src", "test", "dave_path_driver", "dave_path_driver.c")
NATIVE = os.path.join(ROOT, "dave", "nt", "native", "ntdll_native.c")
WINEPREFIX = os.path.join(os.path.expanduser("~"), ".cache", "dave-run", "wineprefix")

PREFIX = ["", "", "", "\\", "/", "C:", "c:", "D:", "C:\\", "c:/", "\\\\", "//", "\\\\.\\", "\\\\?\\", "//?/", "//./", "\\??\\", "\\\\srv\\sh\\", "\\\\?\\C:\\", "\\\\?\\UNC\\s\\h\\",
          "\\\\.\\C:\\", "z:\\", "C:\\windows\\", "\\\\?", "\\\\.", "\\??", "\\\\?\\\\", "?:\\", "1:\\"]
COMP = ["foo", "bar", "a", "b.txt", "FOO", "x.y.z", ".", "..", "...", "....", " ", "a ", "a.", "a. ", ". a", "con", "CON", "nul", "NUL", "prn", "aux", "com1", "COM9", "lpt1", "LPT0", "conin$",
        "CONOUT$", "con.txt", "nul.x", "con ", "con.", "c:", "?", "*", "a?b", "a*b", "a|b", "a<b", "a\"b", "é", "ĉ", "\u3000", "a:b", "UNC", "windows", "system32", "COM0", "lpt9", "lpt²", "comª"]
SEP = ["\\", "\\", "/", "\\\\", "//", "\\/", "/\\"]
TAIL = ["", "", "", "\\", "/", ".", " ", "\\.", "\\..", "/."]


def gen_path(r):
    n = r.choice([0, 1, 1, 2, 2, 3, 4, 6])
    parts = [r.choice(COMP) for _ in range(n)]
    s = r.choice(PREFIX)
    for i, p in enumerate(parts):
        s += p
        if i < len(parts) - 1:
            s += r.choice(SEP)
    s += r.choice(TAIL)
    return s


ECH = list("abcXYZ019") + [" ", ".", ".", "-", "_", "$", "%", "'", "@", "~", "`", "!", "(", ")", "{", "}", "^", "#", "&", "+", ",", ";", "=", "[", "]", "*", "?", "<", ">", "|", "\"", ":", "/", "\\"]


def gen_name(r):
    return "".join(r.choice(ECH) for _ in range(r.randint(1, 12))).replace("\\", "x")


def h(s):
    return "".join("%04x" % ord(c) for c in s) or "0000"


def build():
    os.makedirs(BUILD, exist_ok=True)
    obj, host, win = os.path.join(BUILD, "ntdll_native_host.o"), os.path.join(BUILD, "driver_host"), os.path.join(BUILD, "driver_win.exe")
    subprocess.run(["cc", "-std=gnu11", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", NATIVE, "-o", obj], check=True)
    subprocess.run(["cc", "-std=gnu11", "-O1", "-fno-builtin", "-w", "-o", host, DRIVER, obj], check=True)
    subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-w", "-o", win, DRIVER], check=True)
    return host, win


def run(cmd, lines, wine):
    env = dict(os.environ, WINEPREFIX=WINEPREFIX, WINEDEBUG="-all") if wine else None
    p = subprocess.run(cmd, input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=900, env=env)
    return p.stdout.splitlines()


def unhex(x):
    if x in ("-", ""):
        return ""
    return "".join(chr(int(x[i:i + 4], 16)) for i in range(0, len(x), 4))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--n", type=int, default=3000)
    ap.add_argument("--show", type=int, default=20)
    ap.add_argument("--cmd", default="T,V,F,N,S")
    a = ap.parse_args()
    r = random.Random(a.seed)
    cmds = a.cmd.split(",")
    paths = [gen_path(r) for _ in range(a.n)]
    lines = [(c, p, "%s %s" % (c, h(p))) for p in paths for c in cmds if c != "E"]
    if "E" in cmds:
        lines += [("E", n, "E " + n) for n in dict.fromkeys(gen_name(r) for _ in range(a.n))]
    host, win = build()
    ow = run(["wine64", win], [l[2] for l in lines], True)
    oh = run([host], [l[2] for l in lines], False)
    if not (len(ow) == len(oh) == len(lines)):
        print("longitudes distintas: wine %d host %d casos %d" % (len(ow), len(oh), len(lines)))
        return 2
    byc = collections.Counter(); shown = collections.Counter()
    # diferencias que NO son del nativo (se descartan, y quedan dichas):
    #   · Wine mapea la raiz sin unidad (`\foo`) a `Z:\`, y Windows a la unidad actual
    #   · una ruta que termina en un NOMBRE DE DISPOSITIVO dentro de una carpeta (`a\nul`, `1:\con`): Windows y Wine miran si la carpeta EXISTE para decidir, y el ntdll
    #     nativo no tiene sistema de archivos (los 2 hallazgos de dave-path-oracle son esto mismo)
    #   · `C:` a secas: Wine devuelve el directorio actual CON barra final y sin archivo; sin ground truth de Windows se deja el de daVE (sin barra, con archivo)
    dev = {}
    for (c, p, ln), x in zip(lines, ow):
        if c == "V":
            dev[p] = x.split()[1] not in ("0", "HANG", "CRASH") if len(x.split()) > 1 else False
    def norm(z):
        t = z.split()
        if len(t) >= 3 and t[0] == "F" and t[2].startswith("005a003a"):
            t[2] = "0043003a" + t[2][8:]
        if len(t) >= 3 and t[0] == "N" and t[2].startswith("005c003f003f005c005a003a"):
            t[2] = "005c003f003f005c0043003a" + t[2][24:]
        return " ".join(t)
    for (c, p, ln), x, y in zip(lines, ow, oh):
        if c in "NS" and dev.get(p):
            continue
        if c in "FN" and len(p) == 2 and p[1] == ":":
            continue
        if norm(x) != norm(y):
            byc[c] += 1
            if shown[c] < a.show:
                shown[c] += 1
                def pretty(z):
                    t = z.split()
                    return " ".join([t[0]] + [("%r" % unhex(v)) if len(v) >= 4 and all(ch in "0123456789abcdef" for ch in v) and len(v) % 4 == 0 and c in "FN" and i == 2 else v for i, v in enumerate(t[1:], 1)])
                print("DIF %s %r\n   wine: %s\n   host: %s" % (c, p, pretty(x), pretty(y)))
    print("semilla %d · %d rutas · diferencias por comando: %s" % (a.seed, len(paths), dict(byc) or "ninguna"))
    return 1 if byc else 0


if __name__ == "__main__":
    sys.exit(main())
