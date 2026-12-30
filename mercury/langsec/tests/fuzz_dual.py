#!/usr/bin/env python3
"""Fuzz dual de front-ends: muta a nivel de token las gramaticas de grammars/ y le da cada variante
a comic.py (en proceso) y a out/comic-rs (un proceso por orden). Exige:
  - el mismo veredicto (compila o no) y el mismo mensaje de error, letra por letra;
  - si compila: canon, emit-c, emit-rs, emit-cvm y emit-cvm1 identicos byte a byte, o el mismo
    mensaje de CvmUnsupported.
Las variantes donde comic.py termina con una excepcion que no es CompileError se cuentan aparte:
ahi no hay referencia contra la cual comparar.
uso: tests/fuzz_dual.py [N] [SEMILLA] [RUTA_A_COMIC_RS]   Sale con 1 si hay alguna diferencia."""
import os, random, re, subprocess, sys
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "comic"))
import comic as c
import emit_c, emit_rust, emit_cvm

N = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else 4
RS = sys.argv[3] if len(sys.argv) > 3 else os.path.join(ROOT, "out", "comic-rs")
TOK = re.compile(r"\s+|//[^\n]*|0x[0-9A-Fa-f_]+|[0-9][0-9_]*|[A-Za-z_][A-Za-z0-9_]*|=>|::|\.\.=|==|!=|<=|>=|<<|>>|&&|\|\||.", re.S)
POOL = ["0", "1", "2", "7", "8", "64", "255", "256", "1024", "65535", "4294967295", "4294967296", "18446744073709551615",
        "18446744073709551616", "0x10", "0xFFFF_FFFF", "u8", "u16_le", "u16_be", "u32_le", "u32_be", "u64_le", "u64_be", "bool_u8",
        "i32_le", "==", "!=", "<", "<=", ">", ">=", "+", "-", "&", "|", "^", "<<", ">>", "&&", "||", "!", "(", ")", "{", "}", "[", "]",
        ";", ":", ",", "=", "..=", "=>", "::", ".", "in", "max", "where", "field", "const", "match", "struct", "enum", "bitfield",
        "eof", "pad_zero", "entrypoint", "module", "x", "@", "0x", "0x_"]
# Reemplazos dentro de la misma clase: dejan muchas mas variantes que siguen compilando.
CLASSES = [[x for x in POOL if x[0].isdigit() and x != "0x_"] + ["3", "4", "5", "9", "12", "16", "32", "63", "100", "1023", "1025"],
           ["u8", "u16_le", "u16_be", "u32_le", "u32_be", "u64_le", "u64_be", "bool_u8"],
           ["==", "!=", "<", "<=", ">", ">="], ["+", "-", "&", "|", "^", "<<", ">>"], ["&&", "||"]]


def mutate(toks, rng):
    t = list(toks)
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        idx = [i for i, x in enumerate(t) if x.strip() and not x.startswith("//")]
        i = rng.choice(idx)
        k = rng.randrange(9)
        same = [cl for cl in CLASSES if t[i] in cl or (t[i][0].isdigit() and cl is CLASSES[0])]
        if k >= 6 and same:
            t[i] = rng.choice(same[0])
        elif k >= 6:
            continue
        elif k == 0:
            del t[i]
        elif k == 1:
            t.insert(i, t[i] + " ")
        elif k == 2:
            t[i] = rng.choice(POOL)
        elif k == 3:
            t.insert(i, rng.choice(POOL) + " ")
        elif k == 4:
            j = rng.choice(idx)
            t[i], t[j] = t[j], t[i]
        else:
            j = rng.choice(idx)
            t[i] = t[j]
    return "".join(t)


def py_side(src, path):
    """(veredicto, salidas) segun comic.py. veredicto: 'ok', el mensaje de error, o None si revienta."""
    try:
        g = c.load(src)
    except c.CompileError as e:
        return f"comic: {path}: CompileError: {e}", None
    except RecursionError:
        return None, "RecursionError"
    except Exception as e:
        return None, type(e).__name__
    outs = {"canon": c.canon(g).encode(), "emit-c": emit_c.emit(g).encode(), "emit-rs": emit_rust.emit(g).encode()}
    for cmd, fn in (("emit-cvm", lambda: emit_cvm.emit(g).encode()), ("emit-cvm1", lambda: emit_cvm.emit_bin(g))):
        try:
            outs[cmd] = fn()
        except emit_cvm.CvmUnsupported as e:
            outs[cmd] = f"comic: {path}: CvmUnsupported: {e}"
        except Exception as e:
            outs[cmd] = None  # comic.py revienta en el backend
    return "ok", outs


def rs(cmd, path):
    r = subprocess.run([RS, cmd, path], capture_output=True)
    return r.stdout if r.returncode == 0 else r.stderr.decode(errors="replace").strip()


def main():
    rng = random.Random(SEED)
    path = os.path.join(ROOT, "out", "fuzz_case.comic")
    srcs = [open(os.path.join(ROOT, "grammars", f), encoding="utf-8").read() for f in sorted(os.listdir(os.path.join(ROOT, "grammars")))]
    toks = [TOK.findall(s) for s in srcs]
    acc = rej = diff = crash = crash_be = unsup = 0
    kinds, shown = {}, 0
    for n in range(N):
        src = mutate(rng.choice(toks), rng)
        open(path, "w", encoding="utf-8").write(src)
        verdict, outs = py_side(src, path)
        got = rs("check", path)
        if verdict is None:
            crash += 1
            kinds[outs] = kinds.get(outs, 0) + 1
            if isinstance(got, bytes):  # comic-rs compila algo con lo que comic.py revienta: eso si es una diferencia
                diff += 1
                print(f"DIFERENCIA caso {n}: comic.py revienta ({outs}) y comic-rs compila")
                open(os.path.join(ROOT, "out", f"fuzz_diff_{n}.comic"), "w").write(src)
            continue
        if verdict != "ok":
            if got != verdict:
                diff += 1
                if shown < 5:
                    shown += 1
                    print(f"DIFERENCIA caso {n}:\n  comic.py: {verdict[:150]}\n  comic-rs: {str(got)[:150]}")
                open(os.path.join(ROOT, "out", f"fuzz_diff_{n}.comic"), "w").write(src)
            else:
                rej += 1
            continue
        bad = [] if isinstance(got, bytes) else ["check"]
        for cmd, want in outs.items():
            g2 = rs(cmd, path)
            if want is None:
                crash_be += 1
                kinds["backend comic-vm"] = kinds.get("backend comic-vm", 0) + 1
                if isinstance(g2, bytes):
                    bad.append(cmd + " (comic.py revienta, comic-rs emite)")
            elif g2 != want:
                bad.append(cmd)
            elif isinstance(want, str):
                unsup += 1
        if bad:
            diff += 1
            if shown < 5:
                shown += 1
                print(f"DIFERENCIA caso {n}: compilan los dos pero difieren en {bad}")
            open(os.path.join(ROOT, "out", f"fuzz_diff_{n}.comic"), "w").write(src)
        else:
            acc += 1
    print(f"fuzz dual: {N} variantes (semilla {SEED}); {acc} compilan en los dos con las 5 salidas identicas "
          f"({unsup} salidas son el mismo CvmUnsupported); {rej} rechazadas por los dos con el mismo mensaje; {diff} diferencias; "
          f"{crash} donde comic.py revienta en el front-end y {crash_be} en el backend comic-vm {kinds if kinds else ''}")
    sys.exit(1 if diff else 0)


main()
