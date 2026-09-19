#!/usr/bin/env python3
"""
daVE · extrae los numeros de syscall de un ntdll.dll REAL.

POR QUE NO SE INVENTAN

No existe "el numero de NtWriteFile": existe uno por build de Windows.  Un
binario que hace `syscall` crudo —tecnica comun para saltear los hooks de
userland— llega con el numero de SU build.  Si daVE despachara con numeros
recordados, ejecutaria la funcion EQUIVOCADA justo para la muestra que mas
importa analizar bien, y eso no se nota: se analiza mal.

DE DONDE SALEN

Del propio ntdll.  Cada stub nativo empieza igual:

    4C 8B D1              mov r10, rcx
    B8 xx xx xx xx        mov eax, <numero de syscall>

Se recorre la tabla de EXPORTACIONES, se filtran los Nt*/Zw* y se lee el
inmediato.  Los exports que no son stubs (NtdllDefWindowProc_A y companyia)
no encajan con el patron y quedan fuera solos.

Nt* y Zw* son la misma funcion en modo usuario y tienen que dar el MISMO
numero.  Si alguna vez no coinciden, esto lo dice en vez de elegir una.

Uso:  tools/dave-extract-syscalls.py <ntdll.dll> [salida.c]
"""
import struct, sys, os, hashlib

def sections(d, pe, optsz, nsec):
    out, so = [], pe + 24 + optsz
    for i in range(nsec):
        b = so + i * 40
        vs, va, rs, ro = struct.unpack_from("<IIII", d, b + 8)
        out.append((va, vs, ro, rs))
    return out

def make_r2o(secs):
    def r2o(rva):
        for va, vs, ro, rs in secs:
            if va <= rva < va + max(vs, rs):
                return ro + (rva - va)
        return None
    return r2o

def extract(path):
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    if d[pe:pe+4] != b"PE\0\0":
        raise SystemExit("no es un PE")
    mach, nsec = struct.unpack_from("<HH", d, pe + 4)
    optsz = struct.unpack_from("<H", d, pe + 20)[0]
    if mach != 0x8664:
        raise SystemExit("solo x64 · este ntdll es machine=0x%x" % mach)
    if struct.unpack_from("<H", d, pe + 24)[0] != 0x20B:
        raise SystemExit("no es PE32+")

    r2o = make_r2o(sections(d, pe, optsz, nsec))
    exprva = struct.unpack_from("<I", d, pe + 24 + 112)[0]
    e = r2o(exprva)
    nname = struct.unpack_from("<I", d, e + 24)[0]
    afun, anam, aord = struct.unpack_from("<III", d, e + 28)
    of, on, oo = r2o(afun), r2o(anam), r2o(aord)

    nt, zw = {}, {}
    for i in range(nname):
        p = r2o(struct.unpack_from("<I", d, on + 4 * i)[0])
        nm = d[p:d.index(b"\0", p)].decode()
        pre = nm[:2]
        if pre not in ("Nt", "Zw"):
            continue
        ordi = struct.unpack_from("<H", d, oo + 2 * i)[0]
        fo = r2o(struct.unpack_from("<I", d, of + 4 * ordi)[0])
        if fo is None:
            continue
        st = d[fo:fo+8]
        # mov r10, rcx ; mov eax, imm32
        if st[0:3] != b"\x4c\x8b\xd1" or st[3] != 0xB8:
            continue
        (nt if pre == "Nt" else zw)[nm[2:]] = struct.unpack_from("<I", d, fo + 4)[0]

    # version · VS_FIXEDFILEINFO empieza con la firma 0xFEEF04BD
    i = d.find(struct.pack("<I", 0xFEEF04BD))
    ver = None
    if i > 0:
        ms, ls = struct.unpack_from("<II", d, i + 8)
        ver = (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)

    disagree = sorted(k for k in nt if k in zw and nt[k] != zw[k])
    return nt, zw, disagree, ver, hashlib.sha256(d).hexdigest()

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    src = sys.argv[1]
    nt, zw, dis, ver, sha = extract(src)

    if dis:
        print("Nt* y Zw* NO coinciden · se aborta en vez de elegir una:")
        for k in dis:
            print("  %s: Nt=%d Zw=%d" % (k, nt[k], zw[k]))
        return 1

    build = ver[2] if ver else 0
    rows = sorted(((v, "Nt" + k) for k, v in nt.items()))
    print("%s · version %s · %d stubs · sha256 %s"
          % (os.path.basename(src),
             ".".join(map(str, ver)) if ver else "(desconocida)",
             len(rows), sha[:16]))
    # Solo-Zw: un stub que existe como Zw y no como Nt seria una rareza; se dice.
    only_zw = sorted(set(zw) - set(nt))
    if only_zw:
        print("  solo como Zw (%d): %s" % (len(only_zw), ", ".join(only_zw[:8])))

    if len(sys.argv) < 3:
        return 0
    out = sys.argv[2]
    with open(out, "w") as f:
        f.write('/*\n'
                ' * daVE · numeros de syscall de un build REAL · GENERADO.\n'
                ' *\n'
                ' * No editar a mano.  Se regenera con:\n'
                ' *   tools/dave-extract-syscalls.py <ntdll.dll> %s\n'
                ' *\n'
                ' * Origen de estos numeros, que es lo que los hace utilizables:\n'
                ' *   archivo   %s\n'
                ' *   version   %s\n'
                ' *   sha256    %s\n'
                ' *   stubs     %d\n'
                ' *\n'
                ' * La procedencia esta aca y no en un README porque un numero de\n'
                ' * syscall sin el build del que salio no significa nada: despachar\n'
                ' * con la tabla de otro build ejecuta la funcion equivocada.\n'
                ' */\n'
                % (out, src, ".".join(map(str, ver)) if ver else "?", sha, len(rows)))
        f.write('#include "nt_syscalls.h"\n\n')
        f.write("static const dave_raw_syscall_t g_rows[] = {\n")
        for n, nm in rows:
            f.write('    { %5d, "%s" },\n' % (n, nm))
        f.write("};\n\n")
        f.write("const dave_syscall_build_t dave_syscalls_build_%d = {\n"
                "    .build = %d,\n"
                "    .version = \"%s\",\n"
                "    .sha256 = \"%s\",\n"
                "    .rows = g_rows,\n"
                "    .n = sizeof(g_rows) / sizeof(g_rows[0]),\n"
                "};\n" % (build, build,
                          ".".join(map(str, ver)) if ver else "?", sha))
    print("  escrito %s · %d filas" % (out, len(rows)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
