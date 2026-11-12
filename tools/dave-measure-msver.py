#!/usr/bin/env python3
"""daVE · K2 · MIDE el recurso de version de las DLL de Windows que daVE reemplaza por las de Wine, y lo guarda en
tools/data/msver.json para que tools/dave-dewine.py escriba en cada DLL limpiada los valores REALES (no unos de memoria).

Solo sale lo que Microsoft pone en el recurso de version (empresa, descripcion, version, nombres, copyright, producto): ningun
dato de la instalacion ni de la persona.  Uso: tools/dave-measure-msver.py /mnt/windows"""
import json, os, struct, sys

DLLS = ["kernelbase", "kernel32", "msvcrt", "ucrtbase", "advapi32", "sechost", "version", "sspicli", "netutils"]
KEYS = ["CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright", "OriginalFilename",
        "ProductName", "ProductVersion"]


def version_blob(b):
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    ns = struct.unpack_from("<H", b, pe + 6)[0]; so = struct.unpack_from("<H", b, pe + 20)[0]
    opt = pe + 24; dd = opt + (112 if struct.unpack_from("<H", b, opt)[0] == 0x20B else 96)
    secs = [struct.unpack_from("<IIII", b, pe + 24 + so + i * 40 + 8) for i in range(ns)]
    def r2o(r):
        for vs, va, rs, ro in secs:
            if va <= r < va + max(vs, rs): return ro + r - va
    rva, _ = struct.unpack_from("<II", b, dd + 16)
    if not rva: return None
    base = r2o(rva)
    def walk(off, path):
        nn, ni = struct.unpack_from("<HH", b, off + 12)
        for i in range(nn + ni):
            nid, ofs = struct.unpack_from("<II", b, off + 16 + i * 8)
            if ofs & 0x80000000:
                r = walk(base + (ofs & 0x7FFFFFFF), path + [nid])
                if r: return r
            elif path and path[0] == 16:
                drva, dsz = struct.unpack_from("<II", b, base + ofs)
                return b[r2o(drva):r2o(drva) + dsz]
    return walk(base, [])


def parse(v):
    out = {}
    ffi = v.find(struct.pack("<I", 0xFEEF04BD))
    ms, ls = struct.unpack_from("<II", v, ffi + 8)
    out["version"] = [ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF]
    for k in KEYS:
        kk = k.encode("utf-16-le") + b"\0\0"; i = v.find(kk)
        if i < 0: continue
        j = i + len(kk)
        while j % 4: j += 1
        e = j
        while e + 1 < len(v) and v[e:e + 2] != b"\0\0": e += 2
        out[k] = v[j:e].decode("utf-16-le")
    return out


def main():
    root = sys.argv[1]
    sysdir = os.path.join(root, "Windows", "System32")
    names = {n.lower(): n for n in os.listdir(sysdir)}
    res = {}
    for d in DLLS:
        fn = names.get(d + ".dll")
        b = open(os.path.join(sysdir, fn), "rb").read()
        v = version_blob(b)
        res[d + ".dll"] = parse(v)
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "msver.json"), "w") as f:
        json.dump({"_origen": "MEDIDO por tools/dave-measure-msver.py · Windows\\System32 de la instalacion montada",
                   "dll": res}, f, ensure_ascii=False, indent=1)
    for k, v in res.items():
        print(f"{k:14s} {'.'.join(map(str, v['version']))} · {v.get('FileDescription')}")


main()
