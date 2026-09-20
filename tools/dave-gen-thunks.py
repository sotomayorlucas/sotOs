#!/usr/bin/env python3
"""
daVE · HITO 7 · genera la TABLA DE THUNKS POR PARAMETRO.

POR QUE NO ALCANZA UNA REGLA GLOBAL

Un hilo de 32 bits pasa todo en la pila, de cuatro bytes en cuatro.  La misma
`Nt*` los espera en el ABI de 64.  Convertir es ensanchar, y ensanchar tiene
dos reglas que NO son la misma:

  · un PUNTERO, un ULONG, un ACCESS_MASK o un BOOLEAN se extienden con CEROS ·
    el valor de arriba es cero de verdad;
  · un HANDLE se extiende CON SIGNO · `NtCurrentProcess()` es (HANDLE)-1, que
    en 32 bits es 0xFFFFFFFF y en 64 tiene que ser 0xFFFFFFFFFFFFFFFF.  Con
    ceros queda 0x00000000FFFFFFFF, que no es «yo mismo»: es un handle que no
    existe.  Y un handle de verdad es pequenio y positivo, asi que la regla de
    signo lo deja igual — cubre los dos casos sin excepciones.

Y NO SE PUEDE DECIDIR MIRANDO EL VALOR.  0xFFFFFFFF es a la vez el
pseudo-handle «yo mismo», un ACCESS_MASK perfectamente legal (GENERIC_ALL con
todo puesto) y una direccion de la ultima pagina del espacio de 32 bits.  Hay
que saber QUE ES el argumento, y eso lo dice el prototipo.

DE DONDE SALEN LOS PROTOTIPOS

De `external/wine-tests/include/winternl.h` — LA MISMA cabecera contra la que
compilan las suites de conformidad que daVE usa de oraculo.  Escribir los
prototipos a mano probaria el thunk contra mi propia idea de las firmas, que
es justo lo que un oraculo existe para no hacer.

QUE SALE

`dave/nt_thunks.c` · una mascara de 16 bits por entrada, bit i = «el parametro
i es un HANDLE».  Va en el MISMO orden que `dave/nt_table.c` y lleva el nombre
pegado para poder comprobarlo en ejecucion: si alguien reordena la tabla y no
regenera, la comprobacion lo dice en voz alta en vez de ensanchar mal en
silencio.

Y LLEVA UNA SEGUNDA COLUMNA: `known`.

Las once `NtUser*` de WIN32K no estan en `winternl.h` —viven en otra tabla de
NT— asi que sus firmas no se pueden deducir de ahi.  Sus parametros SI incluyen
handles (un `HWND` lo es), de modo que dejarles la mascara en cero no seria
«ninguna regla»: seria LA REGLA EQUIVOCADA, aplicada en silencio.

Con `known = 0` el thunk de 32 bits se NIEGA a ensanchar y lo dice.  Es la
misma decision que «cero stubs silenciosos» toma en todas las demas capas:
entre contestar mal y contestar que no se sabe, la segunda es la unica que deja
el analisis en pie.

Uso:  tools/dave-gen-thunks.py > dave/nt_thunks.c
"""
import re, sys, pathlib, datetime

ROOT = pathlib.Path(__file__).resolve().parent.parent
HDR  = ROOT / "external/wine-tests/include/winternl.h"
TBL  = ROOT / "dave/nt_table.c"

def prototypes():
    src = HDR.read_text(errors="replace")
    out = {}
    for m in re.finditer(
            r'NTSYSAPI\s+\w[\w \*]*?\s+WINAPI\s+(Nt[A-Za-z0-9_]+)\s*\(([^;]*?)\);',
            src, re.S):
        name, args = m.group(1), ' '.join(m.group(2).split())
        out[name] = [] if args.strip() in ("void", "VOID", "") \
                       else [a.strip() for a in args.split(',')]
    return out

def table_order():
    """El orden de `dave/nt_table.c` · el id de una entrada es su indice + 1."""
    src = TBL.read_text()
    body = src[src.index("static dave_nt_entry_t g_tbl[]"):]
    return [(m.group(1), int(m.group(2)))
            for m in re.finditer(r'\bEW?\("(Nt[A-Za-z0-9_]+)"\s*,\s*(\d+)', body)]

# Un HANDLE y nada mas · `PHANDLE` y `HANDLE*` son PUNTEROS a handle, que se
# ensanchan con ceros como cualquier puntero.  Confundirlos seria extender con
# signo una direccion, que es como se llega a leer 0xFFFFFFFFFFFFFFFF.
def is_handle(t):
    t = t.replace("const", "").strip()
    return t in ("HANDLE", "HANDLE ")

def main():
    protos = prototypes()
    rows   = table_order()
    lines, sin_proto, desajuste = [], [], []

    for name, argc in rows:
        p = protos.get(name)
        if p is None:
            sin_proto.append(name)
            lines.append((name, 0, argc, None))
            continue
        if len(p) != argc:
            desajuste.append((name, argc, len(p)))
        mask = 0
        for i, t in enumerate(p):
            if i >= 16: break
            if is_handle(t): mask |= (1 << i)
        lines.append((name, mask, argc, p))

    if desajuste:
        sys.stderr.write("DESAJUSTE de argc contra winternl.h:\n")
        for n, a, b in desajuste:
            sys.stderr.write("  %-34s daVE=%d winternl=%d\n" % (n, a, b))
        return 1

    w = sys.stdout.write
    w("/* GENERADO POR tools/dave-gen-thunks.py · NO EDITAR A MANO.\n")
    w(" *\n")
    w(" * Fuente de los prototipos: external/wine-tests/include/winternl.h,\n")
    w(" * la MISMA cabecera contra la que compilan las suites de conformidad\n")
    w(" * que daVE usa de oraculo.  El porque de cada regla esta en el\n")
    w(" * generador y en dave/nt/frame.h.\n")
    w(" *\n")
    w(" * Cada fila es `{ nombre, mascara }` y el bit i de la mascara dice que\n")
    w(" * el parametro i es un HANDLE, o sea que se ensancha CON SIGNO.  El\n")
    w(" * nombre va pegado A PROPOSITO: la fila `n` tiene que corresponder al\n")
    w(" * id `n+1` de dave/nt_table.c, y si alguien reordena la tabla sin\n")
    w(" * regenerar esto, `dave_nt_thunks_check()` lo dice en voz alta en vez\n")
    w(" * de ensanchar mal en silencio.\n")
    w(" *\n")
    w(" * %d entradas · %d con prototipo · %d sin el (WIN32K no vive en\n"
      % (len(rows), len(rows) - len(sin_proto), len(sin_proto)))
    w(" * winternl.h, asi que sus HANDLE no se pueden deducir de ahi).\n")
    w(" */\n")
    w('#include "nt_thunks.h"\n\n')
    w("const dave_nt_thunk_t DAVE_NT_THUNKS[] = {\n")
    for name, mask, argc, p in lines:
        known = 1 if p is not None else 0
        note = "" if known else "   /* WIN32K · no esta en winternl.h */"
        w('    { "%s",%s0x%04Xu, %d },%s\n'
          % (name, " " * max(1, 34 - len(name)), mask, known, note))
    w("};\n\n")
    w("const unsigned DAVE_NT_THUNKS_N =\n"
      "    (unsigned)(sizeof(DAVE_NT_THUNKS) / sizeof(DAVE_NT_THUNKS[0]));\n")

    # Los accesores se EMITEN, no se agregan a mano al archivo generado.
    # Estaban escritos a mano al final y la primera regeneracion se los llevo
    # por delante: el enlace fallo con «undefined reference», que es barato,
    # pero el defecto es el de siempre — dos registros del mismo hecho, uno
    # generado y otro no, y nada que los ate.
    w("""
/* ── el acceso, y la comprobacion de que la tabla no se desalineo ──────────*/
#include "nt_table.h"
#include <string.h>

uint16_t dave_nt_thunk_hmask(uint16_t id, int *known)
{
    if (known) *known = 0;
    if (id == 0 || id > DAVE_NT_THUNKS_N) return 0;
    if (known) *known = DAVE_NT_THUNKS[id - 1].known;
    return DAVE_NT_THUNKS[id - 1].hmask;
}

unsigned dave_nt_thunks_check(void)
{
    for (unsigned i = 0; i < DAVE_NT_THUNKS_N; ++i) {
        const dave_nt_entry_t *e = dave_nt_by_id((uint16_t)(i + 1));
        if (!e || !e->name || !DAVE_NT_THUNKS[i].name ||
            strcmp(e->name, DAVE_NT_THUNKS[i].name) != 0)
            return i + 1;
    }
    { size_t n = 0; (void)dave_nt_table(&n);
      if (n != DAVE_NT_THUNKS_N) return (unsigned)DAVE_NT_THUNKS_N + 1; }
    return 0;
}
""")

    sys.stderr.write("thunks · %d entradas · %d sin prototipo\n"
                     % (len(rows), len(sin_proto)))
    for n in sin_proto:
        sys.stderr.write("   sin prototipo: %s\n" % n)
    return 0

if __name__ == "__main__":
    sys.exit(main())
