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

# Exportadas por ntdll pero SIN `syscall` en x64: son `jmp` a codigo de usuario
# que lee KUSER_SHARED_DATA.  No es un error de la tabla de daVE — es un hecho
# de Windows, y esta aca con su motivo para que nadie lo "arregle" borrando las
# entradas ni lo tape agregandolas a una tabla de numeros que no existen.
# Decodificado de ntdll 10.0.26100.9444 · ver docs/dave-findings.md.
NO_SYSCALL_X64 = {
    "NtGetTickCount":    "lee KUSER_SHARED_DATA 0x7FFE0320/0x7FFE0004 en usuario",
    "NtQuerySystemTime": "lee KUSER_SHARED_DATA 0x7FFE0014 en usuario",
}

def real_syscall_names():
    """Los nombres que SI son syscalls, segun las tablas generadas."""
    names = set()
    d = os.path.join(os.path.dirname(__file__), "..", "dave")
    for f in os.listdir(d):
        if f.startswith("nt_syscalls_") and f.endswith(".c"):
            names |= set(re.findall(r'"(Nt\w+)"', open(os.path.join(d, f)).read()))
    return names

def check_names(ent):
    """Un nombre de la tabla que no existe en ningun ntdll real es inventado.

    Es la otra mitad del oraculo: argc verifica la FORMA de la llamada y esto
    verifica que la llamada EXISTA.  Un nombre inventado no falla nunca — la
    entrada simplemente no se usa — y por eso puede quedarse años."""
    real = real_syscall_names()
    if not real:
        print("  (sin tablas de syscalls generadas · nombres SIN VERIFICAR)")
        return 0
    unknown = [n for n, _ in ent if n not in real and n not in NO_SYSCALL_X64]
    known_ns = [n for n, _ in ent if n in NO_SYSCALL_X64]
    print(f"  nombres · {len(ent) - len(unknown) - len(known_ns)} son syscalls reales · "
          f"{len(known_ns)} exportadas sin syscall (esperadas) · "
          f"{len(unknown)} NO aparecen en ningun ntdll")
    for n in known_ns:
        print(f"    sin syscall · {n}: {NO_SYSCALL_X64[n]}")
    for n in unknown:
        print(f"    DESCONOCIDA · {n}: no existe en ningun ntdll extraido")
    return 1 if unknown else 0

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
          f"{len(ok)} argc verificados contra cabeceras de Microsoft · "
          f"{len(bad)} divergen · {len(miss)} sin prototipo publico")
    rc_names = check_names(ent)
    if miss:
        print("  sin prototipo (NO son 'correctas', son NO VERIFICADAS):")
        for i in range(0, len(miss), 4):
            print("    " + "  ".join(f"{m:<34}" for m in miss[i:i+4]).rstrip())
    return 1 if (bad or rc_names) else 0

if __name__ == "__main__":
    sys.exit(main())
