#!/usr/bin/env python3
"""
daVE · oraculo de la columna `argc` de la tabla Nt*.

POR QUE EXISTE

El despachador le pasa a cada Nt* un array de `argc` enteros.  Un argc de
menos hace que la funcion no vea su ultimo argumento; uno de mas, que lea
basura del stack.  Ninguna de las dos cosas falla donde se causo: fallan
adentro de la Nt*, con un valor absurdo, y el analisis apunta al lugar
equivocado.

La leccion del frente de syscalls de lucAs es que una superficie que ninguna
prueba cruza acumula supuestos que nadie paga hasta que algo los cruza.  Esto
la cruza: compara la tabla contra los PROTOTIPOS DE MICROSOFT, no contra lo
que el autor de la tabla recordaba.

QUE PASA CON LAS QUE NO TIENEN PROTOTIPO

Se listan.  No se dan por buenas.  `winternl.h` y `ddk/ntifs.h` son las dos
cabeceras publicas que documentan parte de la superficie nativa; el resto de
las Nt* no esta documentada por Microsoft y solo se puede verificar contra un
volcado de ntdll o contra phnt.  Marcarlas como "verificadas" porque el script
no encontro con que compararlas seria justo la clase de mentira que este
arbol viene pagando.
"""
import re, sys, os

HDRS = [
    "/mnt/windows/Users/Lucas/AppData/Local/Microsoft/WinGet/Packages/"
    "BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/"
    "mingw64/x86_64-w64-mingw32/include/ddk/ntifs.h",
    "/mnt/windows/Program Files (x86)/Windows Kits/10/Include/"
    "10.0.26100.0/um/winternl.h",
]

TABLE = os.path.join(os.path.dirname(__file__), "..", "dave", "nt_table.c")

def protos():
    """name -> {argc}.  Zw* y Nt* son la misma funcion: se normalizan."""
    out = {}
    pat = re.compile(r'\b((?:Nt|Zw)[A-Za-z0-9_]+)\s*\(([^;]*?)\)\s*;', re.S)
    found = 0
    for h in HDRS:
        if not os.path.exists(h):
            continue
        found += 1
        t = open(h, errors="ignore").read()
        t = re.sub(r'//.*', '', t)
        t = re.sub(r'/\*.*?\*/', '', t, flags=re.S)
        for m in pat.finditer(t):
            name, body = m.group(1), m.group(2).strip()
            if name.startswith("Zw"):
                name = "Nt" + name[2:]
            if body.upper() in ("VOID", ""):
                n = 0
            else:
                d = n = 0
                n = 1
                for ch in body:
                    if ch in "([":
                        d += 1
                    elif ch in ")]":
                        d -= 1
                    elif ch == "," and d == 0:
                        n += 1
            out.setdefault(name, set()).add(n)
    return out, found

def main():
    p, nh = protos()
    if nh == 0:
        print("dave-argc-check · SIN ORACULO EN ESTA MAQUINA")
        print("  No hay cabeceras de Microsoft donde mirar, asi que la columna")
        print("  argc queda SIN VERIFICAR.  Eso no es un aprobado.")
        return 0

    ent = re.findall(r'E\("(\w+)",\s*(\d+)', open(TABLE).read())
    ok, bad, miss = [], [], []
    for name, ac in ent:
        ac = int(ac)
        if name not in p:
            miss.append(name)
        elif ac in p[name]:
            ok.append(name)
        else:
            bad.append((name, ac, sorted(p[name])))

    for name, ac, hdr in bad:
        print(f"  DIVERGE · {name}: tabla={ac} cabecera={hdr}")

    print(f"dave-argc-check · {len(ent)} entradas · "
          f"{len(ok)} verificadas contra cabeceras de Microsoft · "
          f"{len(bad)} divergen · {len(miss)} sin prototipo publico")
    if miss:
        print("  sin prototipo (NO son 'correctas', son NO VERIFICADAS):")
        for i in range(0, len(miss), 4):
            print("    " + "  ".join(f"{m:<34}" for m in miss[i:i+4]).rstrip())
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
