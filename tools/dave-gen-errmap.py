#!/usr/bin/env python3
"""daVE · genera la tabla NTSTATUS → error Win32 de RtlNtStatusToDosError.

DE DONDE SALE CADA MITAD, Y POR QUE NO DE UN SOLO SITIO

La tabla tiene dos mitades y conviene que vengan de fuentes distintas:

  · QUE NTSTATUS se empareja con QUE ERROR_ · sale de Wine
    (`dlls/ntdll/error.h`, generado por su `make_errors`), que es una
    implementacion independiente;
  · CUANTO VALE cada nombre · sale de las cabeceras de MICROSOFT de este
    disco (`shared/ntstatus.h` y `shared/winerror.h`).

Lo que NO se usa es `dlls/ntdll/tests/error.c` —el oraculo—, y eso es a
proposito: copiarle la respuesta al examen deja 518 aserciones que no pueden
volver a fallar nunca.  Con esta division, el test sigue siendo una
comprobacion de verdad: si el emparejamiento de Wine esta mal en una entrada,
el oraculo lo dice.

El formato de salida es RANGOS + desplazamiento, no pares sueltos.  No es
economia: la tabla tiene 3129 entradas y casi todas caen en corridas
contiguas; como pares serian 25 KB de blob dentro de un ntdll sintetizado que
entero mide 12.
"""
import re, sys, os

WINE = "external/wine-tests"
KIT  = "/mnt/windows/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/shared"

def _balanced(t):
    """¿Los parentesis de `t` cierran dentro de `t`?  Sin esto, quitar el par
    exterior de `(A)+(B)` produce `A)+(B`, que es otra cosa."""
    d = 0
    for ch in t:
        if ch == '(': d += 1
        elif ch == ')':
            d -= 1
            if d < 0: return False
    return d == 0

def read_defines(path, pref):
    """#define NAME  value · resuelve las cadenas de alias en varias vueltas."""
    txt = open(path, encoding="utf-8", errors="replace").read()
    raw = {}
    for m in re.finditer(r'^\s*#\s*define\s+(' + pref + r'\w*)\s+([^\r\n/]+)', txt, re.M):
        raw[m.group(1)] = m.group(2).strip()
    out = {}
    # CAST + ENVOLTORIO + PARENTESIS, en bucle y por separado.
    #
    # El primer intento lo hacia con UNA expresion regular que empezaba en
    # `\b`.  `((DWORD   )0x80000003L)` no tiene caracter de palabra en la
    # posicion 0, asi que el `\b` no casaba, el cast no se quitaba y el valor
    # se descartaba — en SILENCIO, porque un nombre sin valor simplemente no
    # entraba en el diccionario.  Se llevaba los 19 STATUS_* de excepcion,
    # entre ellos los de coma flotante.
    CAST = re.compile(r'^\(\s*(?:unsigned\s+|signed\s+|const\s+)*'
                      r'(?:long|int|short|char|DWORD|ULONG|NTSTATUS|HRESULT|LONG)'
                      r'(?:\s+(?:int|long))?\s*\)\s*')
    WRAP = re.compile(r'^(?:_HRESULT_TYPEDEF_|__MSABI_LONG|_NDIS_ERROR_TYPEDEF_)'
                      r'\s*\((.*)\)\s*$')
    def val(tok, depth=0):
        if depth > 8: return None
        tok = tok.strip()
        for _ in range(8):
            before = tok
            while tok.startswith('(') and tok.endswith(')') and _balanced(tok[1:-1]):
                tok = tok[1:-1].strip()
            m = WRAP.match(tok)
            if m: tok = m.group(1).strip()
            tok = CAST.sub('', tok).strip()
            if tok == before: break
        tok = tok.rstrip('UuLl')
        try:
            return int(tok, 0) & 0xFFFFFFFF
        except ValueError:
            pass
        if tok in raw: return val(raw[tok], depth + 1)
        return None
    for k, v in raw.items():
        n = val(v)
        if n is not None: out[k] = n
    return out

def main():
    status = read_defines(os.path.join(KIT, "ntstatus.h"), "STATUS_")
    err    = read_defines(os.path.join(KIT, "winerror.h"), "ERROR_")
    # winerror.h de Microsoft no define los WAIT_* ni unos pocos mas · los que
    # falten se completan con los de Wine, y SE DICE cuales fueron.
    err_wine = read_defines(os.path.join(WINE, "include/winerror.h"), "ERROR_")
    st_wine  = read_defines(os.path.join(WINE, "include/ntstatus.h"), "STATUS_")
    from_wine = []
    for k, v in err_wine.items():
        if k not in err: err[k] = v; from_wine.append(k)
    for k, v in st_wine.items():
        if k not in status: status[k] = v

    # El emparejamiento · de la tabla generada de Wine.  Cada entrada de
    # `error_map` lleva su NTSTATUS en hexadecimal en el comentario, y los
    # nombres NO son todos ERROR_*: hay RPC_S_*, FVE_E_*, TPM_E_*, E_* y
    # varios STATUS_* que se devuelven tal cual.
    #
    # El primer intento filtraba por el prefijo `ERROR_` y se comia 860 de las
    # 3129 entradas EN SILENCIO — la tabla salia corta y nadie lo decia.  Por
    # eso ahora se cuenta lo leido y se compara con lo que el arreglo declara.
    h = open(os.path.join(WINE, "dlls/ntdll/error.h"), encoding="utf-8").read()
    body = h[h.index("static const DWORD error_map"):]
    body = body[:body.index("\n};")]
    names = read_defines(os.path.join(KIT, "winerror.h"), "")
    # Los STATUS_* de EXCEPCION (BREAKPOINT, FLOAT_*, ARRAY_BOUNDS_EXCEEDED…)
    # no viven en ntstatus.h sino en winnt.h · faltando ese archivo se perdian
    # 19 pares, y entre ellos los de las excepciones de coma flotante, que son
    # justo las que un programa traduce cuando atrapa una.
    for _h in ("um/winnt.h", "shared/ntstatus.h"):
        _p = os.path.join(os.path.dirname(KIT), os.path.basename(KIT), "..", _h)
        _p = os.path.normpath(os.path.join(KIT, "..", _h))
        if os.path.exists(_p):
            for k, v in read_defines(_p, "").items(): names.setdefault(k, v)
    for k, v in read_defines(os.path.join(WINE, "include/winerror.h"), "").items():
        names.setdefault(k, v)
    for k, v in status.items():
        names.setdefault(k, v)
    for k, v in err.items():
        names.setdefault(k, v)

    pairs = []
    unknown_err = []
    n_lines = 0
    for m in re.finditer(r'^\s*([A-Za-z_]\w*|\d+),\s*/\*\s*([0-9a-f]{8})', body, re.M):
        n_lines += 1
        ename, sthex = m.group(1), m.group(2)
        st = int(sthex, 16)
        if ename.isdigit(): e = int(ename)
        elif ename in names: e = names[ename]
        else: unknown_err.append(ename); continue
        pairs.append((st, e))
    declared = int(re.search(r'error_map\[(\d+)\]', h).group(1))
    if n_lines != declared:
        print("[errmap] AVISO · lei %d entradas y el arreglo declara %d"
              % (n_lines, declared))
    pairs.sort()

    # RANGOS · un rango es una corrida de NTSTATUS consecutivos.  Los errores
    # dentro del rango van seguidos en el arreglo de valores.
    ranges = []
    vals = []
    for st, e in pairs:
        if ranges and st == ranges[-1][1] + 1:
            ranges[-1][1] = st
            vals.append(e)
        else:
            ranges.append([st, st, len(vals)])
            vals.append(e)

    out = sys.argv[1] if len(sys.argv) > 1 else "dave/nt/native/errmap.h"
    w = open(out, "w")
    w.write("/* GENERADO por tools/dave-gen-errmap.py · NO SE EDITA.\n"
            " *\n"
            " * La tabla de RtlNtStatusToDosError.  El EMPAREJAMIENTO sale de\n"
            " * Wine (dlls/ntdll/error.h, implementacion independiente) y los\n"
            " * VALORES de las cabeceras de Microsoft de este disco.  El oraculo\n"
            " * (dlls/ntdll/tests/error.c) NO se usa a proposito: copiarle la\n"
            " * respuesta dejaria %d aserciones que no pueden volver a fallar.\n"
            " *\n"
            " * %d pares en %d rangos. */\n"
            "#ifndef DAVE_ERRMAP_H\n#define DAVE_ERRMAP_H\n\n"
            % (len(pairs), len(pairs), len(ranges)))
    w.write("#define DAVE_ERRMAP_RANGES %d\n" % len(ranges))
    w.write("#define DAVE_ERRMAP_VALS   %d\n\n" % len(vals))
    w.write("static const struct { unsigned start, end, off; } dn_err_ranges[%d] = {\n"
            % len(ranges))
    for a, b, o in ranges:
        w.write("{0x%08Xu,0x%08Xu,%du},\n" % (a, b, o))
    # LOS VALORES VAN EN 32 BITS.
    #
    # El primer intento los guardo en `unsigned short` porque «un error Win32
    # cabe en 16 bits».  321 de ellos NO: los de facility —0xC0390002 y
    # companyia— son HRESULT enteros, y truncarlos convertia
    # ERROR_BCD_TOO_MANY_ELEMENTS (0xC0390002) en 2, que es
    # ERROR_FILE_NOT_FOUND.  Un error que se convierte en OTRO error no falla:
    # da un diagnostico equivocado, que es peor.
    big = [v for v in vals if v > 0xFFFF]
    w.write("};\n\nstatic const unsigned dn_err_vals[%d] = {\n" % len(vals))
    for i in range(0, len(vals), 8):
        w.write(",".join("0x%Xu" % v for v in vals[i:i+8]) + ",\n")
    w.write("};\n\n#endif\n")
    w.close()
    print("[errmap] %s · %d pares · %d rangos · %d valores" % (out, len(pairs), len(ranges), len(vals)))
    print("[errmap] %d valores pasan de 16 bits · van enteros" % len(big))
    if unknown_err: print("[errmap] AVISO · %d ERROR_* sin valor: %s"
                          % (len(unknown_err), ", ".join(sorted(set(unknown_err))[:8])))
    if from_wine: print("[errmap] %d ERROR_* tomados de Wine (no estan en winerror.h de MS)" % len(from_wine))

main()
