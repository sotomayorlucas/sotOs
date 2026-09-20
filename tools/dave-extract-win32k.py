#!/usr/bin/env python3
"""
daVE · extrae los numeros de syscall de WIN32K de un win32u.dll REAL.

POR QUE HAY UNA SEGUNDA TABLA

NT tiene DOS tablas de syscalls.  La de ntdll (ssdt) y la de win32k
(shadow ssdt), que es donde vive todo lo de ventanas, mensajes y dibujo.  Se
distinguen por un bit del numero: en x64, los de win32k llevan 0x1000 puesto.

Eso no es un detalle de implementacion sino LA razon por la que el Hito 6 se
puede hacer sin inventar nada: `NtUserCreateWindowEx` es una syscall de
verdad, con su numero de verdad, y ese numero esta en win32u.dll — que es el
ntdll de las ventanas.

Si daVE inventara numeros para su GUI, un binario que haga `syscall` crudo
contra win32k —que los hay, por el mismo motivo que contra ntdll: saltear
hooks— llegaria con el numero de SU build y daVE ejecutaria otra cosa.

DE DONDE SALEN

Del propio win32u.  Cada stub es identico al de ntdll:

    4C 8B D1              mov r10, rcx
    B8 xx xx xx xx        mov eax, <numero>

Uso:  tools/dave-extract-win32k.py <win32u.dll> [salida.c]
"""
import struct, sys, os, hashlib

def rva2off(secs, r):
    for va, vs, ra, rs in secs:
        if va <= r < va + max(vs, rs): return ra + (r - va)
    return None

def extract(path):
    d = open(path, "rb").read()
    sha = hashlib.sha256(d).hexdigest()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    optsz = struct.unpack_from("<H", d, pe + 20)[0]
    opt = pe + 24
    secs = []
    for i in range(nsec):
        o = opt + optsz + i * 40
        vs, va, rs, ra = struct.unpack_from("<IIII", d, o + 8)
        secs.append((va, vs, ra, rs))
    edir = struct.unpack_from("<I", d, opt + 112)[0]
    eo = rva2off(secs, edir)
    nnam = struct.unpack_from("<I", d, eo + 24)[0]
    afun, anam, aord = struct.unpack_from("<III", d, eo + 28)
    out = {}
    for i in range(nnam):
        nr = struct.unpack_from("<I", d, rva2off(secs, anam) + i * 4)[0]
        o = rva2off(secs, nr); e = d.index(b"\0", o); nm = d[o:e].decode()
        oi = struct.unpack_from("<H", d, rva2off(secs, aord) + i * 2)[0]
        fr = struct.unpack_from("<I", d, rva2off(secs, afun) + oi * 4)[0]
        fo = rva2off(secs, fr)
        if fo is None: continue
        b = d[fo:fo + 8]
        if len(b) < 8 or b[0:3] != b"\x4c\x8b\xd1" or b[3] != 0xB8: continue
        out[nm] = struct.unpack_from("<I", b, 4)[0]
    return out, sha

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    src = sys.argv[1]
    tbl, sha = extract(src)
    rows = sorted((v, k) for k, v in tbl.items())
    # EL BIT 0x1000 · si algun stub NO lo lleva, no es de win32k y algo se
    # entendio mal.  Se dice en vez de meterlo en la tabla igual.
    raros = [(n, nm) for n, nm in rows if not (n & 0x1000)]
    print("%s · %d stubs de win32k · sha256 %s"
          % (os.path.basename(src), len(rows), sha[:16]))
    if raros:
        print("  SIN el bit 0x1000 (%d) · no son de win32k: %s"
              % (len(raros), ", ".join(nm for _, nm in raros[:6])))
    if len(sys.argv) < 3: return 0
    out = sys.argv[2]
    with open(out, "w") as f:
        f.write('/*\n'
                ' * daVE · numeros de syscall de WIN32K · GENERADO.\n'
                ' *\n'
                ' * No editar a mano.  Se regenera con:\n'
                ' *   tools/dave-extract-win32k.py <win32u.dll> %s\n'
                ' *\n'
                ' *   archivo   %s\n'
                ' *   sha256    %s\n'
                ' *   stubs     %d\n'
                ' *\n'
                ' * Es la SEGUNDA tabla de NT · la de ventanas y dibujo.  Se\n'
                ' * distingue por el bit 0x1000 del numero, y por eso el Hito 6\n'
                ' * se puede hacer sin inventar nada: NtUserCreateWindowEx es una\n'
                ' * syscall de verdad y su numero esta aqui.\n'
                ' */\n' % (out, src, sha, len(rows)))
        f.write('#include "nt_syscalls.h"\n\n')
        f.write("static const dave_raw_syscall_t g_w32[] = {\n")
        for n, nm in rows:
            f.write('    { %5d, "%s" },\n' % (n, nm))
        f.write("};\n\n")
        f.write("const dave_raw_syscall_t *dave_win32k_rows(size_t *n)\n"
                "{ *n = sizeof(g_w32) / sizeof(g_w32[0]); return g_w32; }\n")
    print("  → %s" % out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
