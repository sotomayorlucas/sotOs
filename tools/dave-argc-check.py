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
    # In-tree oracle first: `external/wine-tests/include/winternl.h` is the SAME
    # header the wine suites (daVE's conformance oracle) compile against, and the
    # one dave-gen-thunks.py already trusts for HANDLE classification.  Keeping it
    # first means the argc check still RUNS on a box without the /mnt/windows Kits.
    os.path.join(os.path.dirname(__file__), "..", "external",
                 "wine-tests", "include", "winternl.h"),
    # The win32k NtUser* live in ntuser.h (not winternl.h) — their argc is the
    # EW(...) entries in nt_table.c.  Without this header those 20 entries are
    # silently skipped, which is exactly the "unverified but looks verified" gap
    # this oracle exists to close.
    os.path.join(os.path.dirname(__file__), "..", "external",
                 "wine-tests", "include", "ntuser.h"),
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

# argc que NO sale de una cabecera sino del desensamblado de win32u.dll: phnt
# (y por lo tanto wine-tests/ntuser.h) PADDEE la firma de NtUserCreateWindowEx
# a 17 con dos parametros de relleno que la syscall real no consume.  La syscall
# toma QUINCE (docs/dave-oracle.md: «NtUserCreateWindowEx toma quince»).  No es
# un error de daVE; es el oraculo de la cabecera que esta de mas.
#    tabla -> argc que la syscall real consume
#    hdr   -> argc que la cabecera declara (se reporta y se justifica)
KNOWN_ARGC_PADDED = {
    "NtUserCreateWindowEx": (15, 17, "win32u.dll consume 15; ntuser.h padea a 17"),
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

NTSTATUS_H = ("/mnt/windows/Program Files (x86)/Windows Kits/10/Include/"
              "10.0.26100.0/shared/ntstatus.h")
# In-tree fallback · wine-tests ships its own ntstatus.h, so the value check
# still RUNS without the Windows Kits mount.
NTSTATUS_H_IN_TREE = os.path.join(os.path.dirname(__file__), "..", "external",
                                  "wine-tests", "include", "ntstatus.h")

def check_statuses():
    """Cada DAVE_STATUS_* / DAVE_NT_STATUS_* contra shared/ntstatus.h.

    Un NTSTATUS equivocado es la divergencia mas silenciosa que hay: el
    programa invitado comprueba un valor concreto —STATUS_OBJECT_NAME_EXISTS
    para saber si ya hay otra copia suya, STATUS_PARTIAL_COPY para saber hasta
    donde llego una lectura— y uno parecido pero distinto le hace tomar la
    rama que no es.  No falla: se comporta distinto."""
    ntstatus_h = NTSTATUS_H if os.path.exists(NTSTATUS_H) else NTSTATUS_H_IN_TREE
    if not os.path.exists(ntstatus_h):
        print("  (sin ntstatus.h · los NTSTATUS quedan SIN VERIFICAR)")
        return 0
    real = {}
    # wine-tests ntstatus.h writes `((NTSTATUS) 0x… )` (space after the cast);
    # the Windows Kits writes `((NTSTATUS)0x…L)`.  Allow the optional space and
    # suffix so BOTH oracles parse.
    for m in re.finditer(r'#define\s+(STATUS_\w+)\s+\(\(NTSTATUS\)\s*(0x[0-9A-Fa-f]+)L?\)',
                         open(ntstatus_h, errors="ignore").read()):
        real.setdefault(m.group(1), int(m.group(2), 16))

    root = os.path.join(os.path.dirname(__file__), "..", "dave")
    ours = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if not fn.endswith((".h", ".c")):
                continue
            txt = open(os.path.join(dp, fn), errors="ignore").read()
            for m in re.finditer(
                    r'#define\s+DAVE_(?:NT_)?(STATUS_\w+)\s+(0x[0-9A-Fa-f]+)u?', txt):
                ours.setdefault(m.group(1), int(m.group(2), 16))

    ok, bad, miss = 0, [], []
    for name, val in sorted(ours.items()):
        if name not in real:
            miss.append(name)
        elif real[name] == val:
            ok += 1
        else:
            bad.append((name, val, real[name]))
    print(f"  NTSTATUS · {ok} verificados contra shared/ntstatus.h · "
          f"{len(bad)} divergen · {len(miss)} sin entrada")
    for name, v, r in bad:
        print(f"    DIVERGE · DAVE_{name} = 0x{v:08X} · ntstatus.h dice 0x{r:08X}")
    for name in miss:
        print(f"    sin entrada · DAVE_{name} (NO es 'correcto', es NO VERIFICADO)")
    return 1 if bad else 0

def main():
    p, nh = protos()
    if nh == 0:
        print("dave-argc-check · SIN ORACULO EN ESTA MAQUINA")
        print("  No hay cabeceras de Microsoft donde mirar, asi que la columna")
        print("  argc queda SIN VERIFICAR.  Eso no es un aprobado.")
        return 0

    ent = re.findall(r'EW?\("(\w+)",\s*(\d+)', open(TABLE).read())
    ok, bad, miss = [], [], []
    padded = []   # KNOWN_ARGC_PADDED · la cabecera padea, la syscall no
    for name, ac in ent:
        ac = int(ac)
        if name not in p:
            miss.append(name)
        elif ac in p[name]:
            ok.append(name)
        elif name in KNOWN_ARGC_PADDED and ac == KNOWN_ARGC_PADDED[name][0]:
            padded.append((name, ac, KNOWN_ARGC_PADDED[name][1],
                           KNOWN_ARGC_PADDED[name][2]))
        else:
            bad.append((name, ac, sorted(p[name])))

    for name, ac, hdr in bad:
        print(f"  DIVERGE · {name}: tabla={ac} cabecera={hdr}")
    for name, ac, hdr, why in padded:
        print(f"  padeado · {name}: tabla={ac} cabecera={hdr} · {why}")

    print(f"dave-argc-check · {len(ent)} entradas · "
          f"{len(ok)} argc verificados contra cabeceras de Microsoft · "
          f"{len(bad)} divergen · {len(padded)} padeados por la cabecera · "
          f"{len(miss)} sin prototipo publico")
    rc_names = check_names(ent)
    rc_st = check_statuses()
    if miss:
        print("  sin prototipo (NO son 'correctas', son NO VERIFICADAS):")
        for i in range(0, len(miss), 4):
            print("    " + "  ".join(f"{m:<34}" for m in miss[i:i+4]).rstrip())
    return 1 if (bad or rc_names or rc_st) else 0

if __name__ == "__main__":
    sys.exit(main())
