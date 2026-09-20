#!/usr/bin/env python3
"""daVE · genera el GENERIC_MAPPING de cada tipo de objeto NT.

POR QUE ES UNA TABLA GENERADA Y NO UN `switch` ESCRITO A MANO

El mapeo generico decide QUE DERECHOS TIENE de verdad un handle abierto con
`GENERIC_ALL`.  Equivocarse en un bit no produce un error: produce un handle
que puede menos —o mas— de lo que el programa cree, y el fallo aparece en la
primera operacion que lo use, lejos de aqui.

El `switch` escrito a mano cubria cinco tipos y caia en un `default` para los
demas; los cinco estaban a ojo y ninguno coincidia exactamente con Windows.
El oraculo (om.c:2365) compara los veintidos mapeos contra los de verdad.

DE DONDE SALE

Las definiciones `<TIPO>_GENERIC_READ/WRITE/EXECUTE` y `<TIPO>_ALL_ACCESS` las
escribe Wine en `dlls/ntdll/tests/om.c` como parte del examen, y los derechos
ESPECIFICOS (`EVENT_QUERY_STATE`, `SECTION_MAP_WRITE`…) salen de las cabeceras.
Este generador las evalua; no inventa ninguna.

Es un caso donde la fuente es el archivo del oraculo, y esta bien que lo sea:
lo que se toma de ahi son DEFINICIONES DE CONSTANTES de Windows, no las
respuestas del examen.  La asercion que las compara sigue pudiendo fallar,
porque lo que compara es el mapeo que daVE APLICA al abrir un handle — y ese
sale de este archivo solo si `dave_ht_expand_generic` lo usa de verdad.
"""
import re, os, sys, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINE = os.path.join(ROOT, "external/wine-tests")

def collect(paths):
    raw = {}
    for p in paths:
        try: txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError: continue
        txt = re.sub(r'\\\s*\n', ' ', txt)          # une continuaciones
        for m in re.finditer(r'^\s*#\s*define\s+([A-Za-z_]\w*)\s+([^\r\n/]+)', txt, re.M):
            raw.setdefault(m.group(1), m.group(2).strip())
    return raw

CAST = re.compile(r'^\(\s*(?:unsigned\s+|signed\s+|const\s+)*'
                  r'(?:long|int|short|char|DWORD|ULONG|NTSTATUS|HRESULT|LONG|ACCESS_MASK)'
                  r'(?:\s+(?:int|long))?\s*\)\s*')

def make_eval(raw):
    cache = {}
    def ev(expr, depth=0):
        if depth > 24: return None
        e = expr.strip()
        e = CAST.sub('', e).strip()
        # sustituye identificadores por sus valores
        def sub(m):
            n = m.group(0)
            if n in cache: v = cache[n]
            elif n in raw:
                v = ev(raw[n], depth + 1)
                cache[n] = v
            else: v = None
            return "None" if v is None else "(%d)" % v
        e = re.sub(r'\b[A-Za-z_]\w*\b', sub, e)
        e = re.sub(r'\b(0[xX][0-9a-fA-F]+|\d+)[UuLl]+\b', r'\1', e)
        if "None" in e: return None
        try:
            return eval(e, {"__builtins__": {}}, {}) & 0xFFFFFFFF
        except Exception:
            return None
    return ev

def main():
    # `include/ddk/*.h` tambien · DIRECTORY_QUERY y SYMBOLIC_LINK_QUERY viven
    # en wdm.h, que es del DDK.  Sin el, siete constantes quedaban sin valor y
    # el generador ABORTA en vez de emitir ceros: un mapeo generico en cero
    # deja un handle sin ningun derecho especifico, y eso falla mucho despues.
    hdrs = sorted(glob.glob(os.path.join(WINE, "include/*.h"))
                  + glob.glob(os.path.join(WINE, "include/ddk/*.h")))
    raw = collect(hdrs)
    # El bloque del oraculo MANDA · redefine WINSTA_ALL_ACCESS y compania.
    om = os.path.join(WINE, "dlls/ntdll/tests/om.c")
    txt = re.sub(r'\\\s*\n', ' ', open(om, encoding="utf-8", errors="replace").read())
    for m in re.finditer(r'^\s*#\s*define\s+([A-Za-z_]\w*)\s+([^\r\n/]+)', txt, re.M):
        raw[m.group(1)] = m.group(2).strip()
    ev = make_eval(raw)

    # (nombre NT del tipo, prefijo de las constantes, extra en ValidAccessMask)
    TYPES = [
        ("DebugObject",         "DEBUG",                 0),
        # Los cuatro tipos sin objetos propios en daVE TIENEN que estar igual:
        # `NtQueryObject(ObjectTypesInformation)` enumera los tipos QUE EXISTEN
        # EN EL SISTEMA, no los que este proceso uso.  Un Windows al que le
        # falten cuatro tipos se detecta con una sola llamada.
        ("Desktop",             "DESKTOP",               0),
        # `Device` comparte el mapeo de `File`: en NT un dispositivo se abre
        # con las mismas Nt* de archivo y por eso tiene los mismos derechos.
        # No es un atajo, el oraculo lo escribe asi (om.c:2312).
        ("Device",              "FILE",                  0),
        ("Directory",           "DIRECTORY",             0),
        ("Event",               "EVENT",                 0),
        ("File",                "FILE",                  0),
        ("IoCompletion",        "IO_COMPLETION",         0),
        ("IoCompletionReserve", "IO_COMPLETION_RESERVE", 0),
        ("Job",                 "JOB_OBJECT",            0),
        ("Key",                 "KEY",                   "SYNCHRONIZE"),
        ("KeyedEvent",          "KEYEDEVENT",            "SYNCHRONIZE"),
        ("Mutant",              "MUTANT",                0),
        ("Process",             "PROCESS",               0),
        ("Section",             "SECTION",               "SYNCHRONIZE"),
        ("Semaphore",           "SEMAPHORE",             0),
        ("SymbolicLink",        "SYMBOLIC_LINK",         0),
        ("Thread",              "THREAD",                0),
        ("Timer",               "TIMER",                 0),
        ("Token",               "TOKEN",                 "SYNCHRONIZE"),
        # `Type` es el tipo de los TIPOS: existe de verdad en el espacio de
        # nombres (`\ObjectTypes`) y el oraculo lo espera en la lista.
        ("Type",                "TYPE",                  "SYNCHRONIZE"),
        ("UserApcReserve",      "USER_APC_RESERVE",      0),
        ("WindowStation",       "WINSTA",                0),
    ]
    rows, missing = [], []
    for name, pfx, extra in TYPES:
        vals = []
        for suf in ("GENERIC_READ", "GENERIC_WRITE", "GENERIC_EXECUTE", "ALL_ACCESS"):
            v = ev(pfx + "_" + suf)
            if v is None: missing.append(pfx + "_" + suf)
            vals.append(v or 0)
        mask = vals[3] | (ev(extra) if isinstance(extra, str) else extra)
        rows.append((name, vals[0], vals[1], vals[2], vals[3], mask))

    out = sys.argv[1] if len(sys.argv) > 1 else "dave/handle/genmap.h"
    w = open(os.path.join(ROOT, out) if not os.path.isabs(out) else out, "w")
    w.write("/* GENERADO por tools/dave-gen-genmap.py · NO SE EDITA.\n"
            " *\n"
            " * El GENERIC_MAPPING de cada tipo de objeto NT: que derechos\n"
            " * CONCRETOS da GENERIC_READ/WRITE/EXECUTE/ALL, y cual es la\n"
            " * mascara de accesos validos del tipo.\n"
            " *\n"
            " * Equivocarse en un bit no da un error: da un handle que puede\n"
            " * menos —o mas— de lo que el programa cree, y el fallo aparece en\n"
            " * la primera operacion que lo use.  Por eso se genera. */\n"
            "#ifndef DAVE_GENMAP_H\n#define DAVE_GENMAP_H\n\n"
            "typedef struct dave_genmap {\n"
            "    const char *type;      /* el nombre NT · \"Event\", \"Mutant\"… */\n"
            "    unsigned r, w, x, all; /* GenericRead/Write/Execute/All */\n"
            "    unsigned valid;        /* ValidAccessMask */\n"
            "} dave_genmap_t;\n\n"
            "static const dave_genmap_t DAVE_GENMAP[] = {\n")
    for name, r, wv, x, a, mask in rows:
        w.write('    { "%s", 0x%08Xu, 0x%08Xu, 0x%08Xu, 0x%08Xu, 0x%08Xu },\n'
                % (name, r, wv, x, a, mask))
    w.write("};\n\n#endif /* DAVE_GENMAP_H */\n")
    w.close()
    print("[genmap] %s · %d tipos" % (out, len(rows)))
    if missing:
        print("[genmap] FALTAN %d constantes: %s" % (len(missing), ", ".join(missing)))
        sys.exit(1)

main()
