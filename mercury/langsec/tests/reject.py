#!/usr/bin/env python3
"""Rechazo dual: cada gramatica se le da a los DOS front-ends (comic/comic.py y out/comic-rs) como
procesos separados, con las ordenes check, canon, emit-c, emit-rust|emit-rs, emit-cvm y emit-cvm1.
Se exige, orden por orden, la misma salida byte a byte, el mismo codigo de salida y el mismo mensaje
de error. Ademas cada caso declara que tiene que pasar (compilar, o fallar con cierto texto).

Las discrepancias conocidas van marcadas con py_crash: comic.py termina con una excepcion de Python
sin capturar (no con CompileError) y comic-rs da un diagnostico. Se informan aparte y no cuentan
como acuerdo.
uso: tests/reject.py [RUTA_A_COMIC_RS]   Sale con 1 si algun caso no da lo declarado."""
import os, subprocess, sys
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out", "comic-rs")
PY = [sys.executable, os.path.join(ROOT, "comic", "comic.py")]
CMDS = [("check", "check"), ("canon", "canon"), ("emit-c", "emit-c"), ("emit-rust", "emit-rs"), ("emit-cvm", "emit-cvm"), ("emit-cvm1", "emit-cvm1")]

BASE = "module t.x v1;\n{top}\nentrypoint E {{\n{body}\n eof;\n}}\n"
BIG = " ".join(f"const k{i} : u8[250] = [{', '.join(['7'] * 250)}];" for i in range(5))
# (nombre, declaraciones, cuerpo, texto esperado en el error o None, etapa donde falla, py_crash)
CASES = [
    ("control: gramatica valida", "", "field a : u8; field b : u8[a; max = 4];", None, None, False),
    ("L1 recursion (uso antes de declarar)", "struct S { field s : S; }", "field x : S;", "no declarado", "check", False),
    ("L2 alternativa sin discriminante leido", "", "match z { 1 => { } }", "no es un campo entero ya leido", "check", False),
    ("L3 arreglo sin cota max", "", "field a : u8; field b : u8[a];", "se esperaba", "check", False),
    ("L3 elemento de arreglo de 0 bytes", "struct Z { }", "field n : u8; field z : Z[n; max = 3];", "0 bytes", "check", False),
    ("L4 referencia a un campo posterior", "", "field a : u8 where a < b; field b : u8;", "no es un campo entero ya leido", "check", False),
    ("L4 mezcla de && y || sin parentesis", "", "field a : u8 where a < 3 && a > 1 || a == 9;", "mezcla", "check", False),
    ("L4 mezcla de operadores aritmeticos", "", "field a : u8 where a + 1 - 1 == 0;", "mezcla", "check", False),
    ("L4 predicado no booleano", "", "field a : u8 where a + 1;", "no es booleano", "check", False),
    ("L5 bitfield que no cubre el ancho", "bitfield B : u8 { x : 3, pad_zero : 4 }", "field b : B;", "no suman", "check", False),
    ("L5 ramas duplicadas en match", "", "field a : u8; match a { 1 => { } 1 => { } }", "rama repetida", "check", False),
    ("L5 enum con valores repetidos", "enum N : u8 { A = 1, B = 1 }", "field n : N;", "repetido", "check", False),
    ("L6 entrypoint sin eof", "", "field a : u8; }  struct Q { ", "se esperaba", "check", False),
    ("predicado insatisfacible", "", "field a : u8 where a in 9..=3;", "insatisfacible", "check", False),
    ("longitud minima mayor que max", "", "field a : u8 where a >= 10; field b : u8[a; max = 4];", "supera max", "check", False),
    ("declaracion sin uso", "struct U { field q : u8; }", "field a : u8;", "sin uso", "check", False),
    ("constante fuera del tipo", "", "const K : u8 = 300; field a : u8;", "fuera del tipo", "check", False),
    ("entero con signo (no implementado)", "", "field a : i32_le;", "no implementado", "check", False),
    ("campo repetido entre ramas", "", "field t : u8; match t { 1 => { field x : u8; } 2 => { field x : u8; } }", "repetido", "check", False),
    ("uso de un campo de otra rama", "", "field t : u8; match t { 1 => { field x : u8; } 2 => { field y : u8 where y > x; } }", "no es un campo entero ya leido", "check", False),
    # ---- v0.4: bordes para la paridad de front-ends ----
    ("v0.4 desborde en constante plegada (suma)", "const K : u64_le = 18446744073709551615 + 1;", "field a : u8;", "no es un entero valido", "check", False),
    ("v0.4 desplazamiento de 64 en constante", "const K : u8 = 1 << 64;", "field a : u8;", "no es un entero valido", "check", False),
    ("v0.4 resta negativa en constante", "const K : u8 = 1 - 2;", "field a : u8;", "no es un entero valido", "check", False),
    ("v0.4 literal mayor que u64", "", "field a : u64_le where a < 18446744073709551616;", "fuera de u64", "check", False),
    ("v0.4 mezcla anidada de && y || sin parentesis", "", "field a : u8 where (a < 9 && a > 1) || a == 20 && a != 3;", "mezcla", "check", False),
    ("v0.4 control: la misma mezcla con parentesis", "", "field a : u8 where (a < 9 && a > 1) || (a == 20 && a != 3);", None, None, False),
    ("v0.4 campo de una rama hermana en match anidado", "",
     "field t : u8; field u : u8; match t { 1 => { match u { 1 => { field x : u8; } 2 => { field y : u8 where y > x; } } } 2 => { } }",
     "no es un campo entero ya leido", "check", False),
    ("v0.4 control: campo de la rama que contiene al match anidado", "",
     "field t : u8; field u : u8; match t { 1 => { field x : u8; match u { 1 => { field y : u8 where y > x; } } } 2 => { } }", None, None, False),
    ("v0.4 doble negacion: compila y la IR conserva los dos not", "", "field a : u8 where !!(a < 9);", None, None, False),
    ("v0.4 rango negado que no deja ningun valor: compila (el analisis de intervalos no mira dentro de !)", "",
     "field a : u8 where !(a in 0..=255);", None, None, False),
    ("v0.4 rango negado y despues vacio por intervalo", "", "field a : u8 where !(a in 3..=5) && a > 255;", "insatisfacible", "check", False),
    ("v0.4 '!' sobre un entero", "", "field a : u8 where !a;", "sobre un entero", "check", False),
    ("v0.4 caracter fuera del alfabeto", "", "field a : u8 where a < 3 @ 1;", "caracter inesperado", "check", False),
    ("v0.4 const_pool de 1250 bytes: el front-end acepta, el contenedor CVM1 no", "", BIG + " field a : u8;", "no entra en los topes", "emit-cvm1", False),
    ("v0.4 predicado constante falso: solo lo rechaza el backend comic-vm", "", "field a : u8 where 1 > 2;", "predicado constante falso", "emit-cvm", False),
    ("v0.4 mas de 3 temporales: solo lo rechaza el backend comic-vm", "",
     "field a : u8; field b : u8 where ((a + b) + (a ^ b)) < ((a | b) + (a & b));", "3 temporales", "emit-cvm", False),
    # ---- discrepancias conocidas: comic.py no da un diagnostico, revienta ----
    ("v0.4 literal 0x_ sin digitos (corregido en comic.py en v0.5)", "", "field a : u8 where a < 0x_;", "sin digitos", "check", False),
    ("v0.4 max que no entra en 32 bits, SKIP_REG (corregido en comic.py en v0.5)", "", "field a : u8; field b : u8[a; max = 4294967296];", "no entra en la instruccion", "emit-cvm", False),
]


def run(argv, path):
    r = subprocess.run(argv + [path], capture_output=True)
    return r.returncode, r.stdout, r.stderr


def main():
    os.makedirs(os.path.join(ROOT, "out"), exist_ok=True)
    path = os.path.join(ROOT, "out", "reject_case.comic")
    bad = known = 0
    for name, top, body, want, stage, py_crash in CASES:
        open(path, "w", encoding="utf-8").write(BASE.format(top=top, body=body))
        notes, ok = [], True
        failed_at = None
        crashed = False
        for pc, rc in CMDS:
            p, r = run(PY + [pc], path), run([RS, rc], path)
            crash = b"Traceback" in p[2]
            if failed_at is None and (p[0] != 0 or r[0] != 0):
                failed_at = pc.replace("emit-rust", "emit-rs")
                msg = r[2].decode(errors="replace").strip()
                if want is None or want not in msg or (stage != failed_at):
                    ok = False
                    notes.append(f"{rc}: no se esperaba esta falla: {msg[:120]}")
            if crash:
                crashed = True
                if not py_crash or r[0] == 0:
                    ok = False
                    notes.append(f"{pc}: comic.py revienta: {p[2].decode(errors='replace').strip().splitlines()[-1][:100]}")
                continue
            if p != r:
                ok = False
                what = "codigo de salida" if p[0] != r[0] else ("stdout" if p[1] != r[1] else "stderr")
                notes.append(f"{rc}: los front-ends difieren en {what}: py={p[2][:90]!r} rs={r[2][:90]!r}")
        if want is not None and failed_at is None:
            ok = False
            notes.append("se esperaba un rechazo y los dos compilan")
        if py_crash:
            known += 1
            if not crashed:
                ok = False
                notes.append("figura como discrepancia conocida pero comic.py ya no revienta: actualizar el caso")
        bad += not ok
        r = run([RS, CMDS[[c[0] for c in CMDS].index(stage)][1] if stage else "check"], path)
        shown = (r[2] or r[1]).decode(errors="replace").strip().split(": ", 2)[-1][:110]
        tag = "ok " if ok else "MAL"
        print(f"{tag} {name}: {shown if want else 'compila; las 6 salidas son identicas'}" + "".join(f"\n      {n}" for n in notes))
    print(f"{len(CASES)} casos contra los dos front-ends, {bad} mal; {known} discrepancias conocidas (comic.py revienta sin diagnostico, comic-rs rechaza)")
    sys.exit(1 if bad else 0)


main()
