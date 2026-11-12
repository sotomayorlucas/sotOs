#!/usr/bin/env python3
"""daVE · K2 · le saca la marca de Wine a una DLL PE de Wine, en sitio.

daVE reutiliza las DLL PE de Wine (K1) y una muestra que busque Wine las reconoce al instante: el stub DOS dice «Wine builtin
DLL», kernel32 exporta `wine_get_unix_file_name` (la deteccion clasica), los recursos de version dicen «Wine kernel DLL» en 37
idiomas, `GetCurrentHwProfileA` devuelve «Wine Profile», y las secciones DWARF traen rutas `/usr/src/wine-10.0…`.  Esto lo
quita SIN recompilar y sin tocar codigo (salvo un parche de patron exacto, abajo), sobre un archivo YA pasado por
`strip --strip-all` (la depuracion DWARF y la tabla de simbolos COFF son el 90 % de las cadenas).

Lo que hace, en orden, y por que cada paso es seguro:
  1. stub DOS estandar de Microsoft en 0x40..e_lfanew.
  2. cabecera PE: linker 14.38, versiones de SO/imagen/subsistema 10.0, fecha estable derivada del contenido, checksum PE
     recalculado AL FINAL (como lo calcula imagehlp).
  3. secciones con nombre de GNU (.rodata, .xdata, .bss, y la /N que deja strip al borrar la tabla de cadenas) → nombres
     del enlazador de Microsoft.  Son etiquetas: el cargador no las mira.
  4. canales de depuracion de Wine: cada `struct __wine_debug_channel { flags=0xff; name[15] }` pasa a flags=0.  Con eso
     TRACE/WARN/FIXME/ERR quedan cortados por la prueba en linea de los flags y ninguna llamada a __wine_dbg_* se ejecuta.
  5. importaciones `__wine_dbg_*` / `wine_*` de ntdll: el nombre se reescribe en sitio por el de una funcion REAL de ntdll
     que esa DLL no importe (EtwEventEnabled para get_channel_flags, que ademas devuelve 0 si alguna vez se llamara; syscalls
     que daVE no modela para el resto: codigo muerto tras el paso 4).
  6. exportaciones `wine_*` / `__wine_*`: se sacan de la tabla de NOMBRES (siguen como ordinales sin nombre, que es lo que
     queda de cualquier funcion interna); GetProcAddress por nombre devuelve NULL, como en Windows.
  7. parches de codigo con patron EXACTO (si el patron no esta, no se toca nada y se dice): GetCurrentHwProfileA arma
     «Wine Profile» con dos movabs → «Profile 1», el nombre por defecto de Windows.
  8. recursos de version (RT_VERSION, todos los idiomas): se reescriben con los valores de Microsoft de esa DLL.
  9. lo que quede de wine/Wine/WINE en secciones de DATOS (nunca .text), ASCII y UTF-16: mismo largo, msvc/Msvc/MSVC.
     Son claves de registro de configuracion de Wine, variables de entorno WINE*, mensajes de depuracion, nombres de
     servicios de Wine: ninguno existe en Windows, asi que cambiarles el nombre no cambia el comportamiento.

Uso: dave-dewine.py ENTRADA SALIDA   (imprime un informe; sale con 1 si queda alguna marca)
"""
import re, struct, sys, zlib

TOKEN = re.compile(rb"wine|Wine|WINE")
TOKEN16 = re.compile(rb"w\x00i\x00n\x00e\x00|W\x00i\x00n\x00e\x00|W\x00I\x00N\x00E\x00")
REPL = {b"wine": b"msvc", b"Wine": b"Msvc", b"WINE": b"MSVC"}

MS_DOS_STUB = (bytes.fromhex("0e1fba0e00b409cd21b8014ccd21") +
               b"This program cannot be run in DOS mode.\r\r\n$")
MS_DOS_STUB += b"\0" * (64 - len(MS_DOS_STUB))

SEC_RENAME = {".rodata": ".mrdata", ".xdata": ".gfids", ".bss": ".didat"}

# 7 · parches de codigo · (dll, patron, reemplazo, que es)
CODE_PATCHES = [
    ("advapi32.dll",
     b"\x48\xb8Wine Pro\x49\x89\x42\x2b\x48\xb8Profile\x00",
     b"\x48\xb8Profile \x49\x89\x42\x2b\x48\xb8le 1\x00\x00\x00\x00",
     "GetCurrentHwProfileA: «Wine Profile» → «Profile 1»"),
    # EL TICK · Wine guarda MILISEGUNDOS en KUSER_SHARED_DATA.TickCount (con TickCountMultiplier = 1 << 24) y su GetTickCount/
    # GetTickCount64 devuelven el campo crudo.  daVE escribe la pagina de WINDOWS (tick de 15,625 ms, multiplicador 0x0FA00000;
    # dave/nt/kuser.h), y con la cuenta de Wine Sleep(1500) duraba 96 ms de tick y tres dias de encendida eran 4,6 horas (medido
    # con evadeprobe.exe).  Se reemplazan por la cuenta de Windows, ms = (TickCount * TickCountMultiplier) >> 24, en el lugar de
    # la funcion y su relleno (nop/int3, nunca codigo de otra).  kernel32 trae su PROPIA copia (no reenvia a kernelbase): las dos.
    (("kernelbase.dll", "kernel32.dll"),
     bytes.fromhex("f30f1efa" "8b042520 03fe7f" "c3" "90" "66662e0f1f840000000000"),
     bytes.fromhex("f30f1efa"
                   "8b042520 03fe7f"            # mov eax, [TickCount.LowPart]
                   "f7242504 00fe7f"            # mul dword [TickCountMultiplier]   · edx:eax = LowPart * mult
                   "0facd018"                   # shrd eax, edx, 24                 · lo que hace GetTickCount de Windows
                   "c3" "90"),
     "GetTickCount: el tick con el multiplicador de la pagina (como Windows)"),
    (("kernelbase.dll", "kernel32.dll"),
     bytes.fromhex("f30f1efa" "0f1f4000"
                   "8b042524 03fe7f" "8b0c2520 03fe7f" "8b142528 03fe7f" "39d0" "75e7" "48c1e020" "4809c8" "c3"
                   "0f1f4000" "66662e0f1f840000000000"),
     bytes.fromhex("f30f1efa"
                   "8b042524 03fe7f"            # 1: mov eax, [TickCount.High1Time]
                   "8b0c2520 03fe7f"            #    mov ecx, [TickCount.LowPart]
                   "3b042528 03fe7f"            #    cmp eax, [TickCount.High2Time]
                   "75e9"                       #    jne 1b
                   "48c1e020" "4809c8"          #    rax = High1:Low
                   "8b0c250400fe7f"             #    mov ecx, [TickCountMultiplier]
                   "48f7e1" "480facd018"        #    rdx:rax = rax * rcx ; rax = (rdx:rax) >> 24
                   "c3") + b"\x90" * 6,
     "GetTickCount64: el tick con el multiplicador de la pagina (como Windows)"),
]

# 8 · el recurso de version de cada DLL, MEDIDO en una instalacion de Windows 11 (tools/dave-measure-msver.py → tools/data/msver.json):
# todos los campos tal cual, version incluida.  Sin la medicion no se reescribe el recurso (se dice): poner valores de memoria
# fue lo que hubo hasta medir, y tenia mal la version de las nueve DLL.
import json as _json, os as _os
_MSVER_PATH = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "data", "msver.json")
MS_VER = _json.load(open(_MSVER_PATH, encoding="utf-8"))["dll"] if _os.path.exists(_MSVER_PATH) else {}

# 5 · reemplazos de importaciones (nombres REALES de ntdll).  get_channel_flags → EtwEventEnabled (devuelve FALSE: «nadie
# escucha», lo que daria un canal apagado); el resto, syscalls que daVE no modela, en orden de preferencia.
IMPORT_FIRST = {b"__wine_dbg_get_channel_flags": b"EtwEventEnabled"}
IMPORT_POOL = [b"NtSerializeBoot", b"NtYieldExecution", b"NtFlushWriteBuffer", b"NtIsUILanguageComitted",
               b"NtGetCurrentProcessorNumber", b"NtTestAlert", b"NtDrawText", b"NtLoadKey3", b"NtListenPort",
               b"NtCompactKeys", b"NtStartProfile", b"NtStopProfile"]


class PE:
    def __init__(self, b):
        self.b = bytearray(b)
        self.pe = struct.unpack_from("<I", self.b, 0x3C)[0]
        assert self.b[self.pe:self.pe + 4] == b"PE\0\0", "no es PE"
        self.ns = struct.unpack_from("<H", self.b, self.pe + 6)[0]
        self.so = struct.unpack_from("<H", self.b, self.pe + 20)[0]
        self.opt = self.pe + 24
        assert struct.unpack_from("<H", self.b, self.opt)[0] == 0x20B, "solo PE32+"
        self.secs = []
        for i in range(self.ns):
            o = self.opt + self.so + i * 40
            vs, va, rs, ro = struct.unpack_from("<IIII", self.b, o + 8)
            ch = struct.unpack_from("<I", self.b, o + 36)[0]
            self.secs.append(dict(hdr=o, name=self.b[o:o + 8].rstrip(b"\0").decode(errors="replace"),
                                  va=va, vs=vs, ro=ro, rs=rs, ch=ch))

    def dd(self, i):
        return struct.unpack_from("<II", self.b, self.opt + 112 + i * 8)

    def r2o(self, rva):
        for s in self.secs:
            if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
                return s["ro"] + rva - s["va"]
        return None

    def sec_of(self, off):
        for s in self.secs:
            if s["ro"] <= off < s["ro"] + s["rs"]:
                return s
        return None

    def cstr(self, off):
        e = self.b.index(b"\0", off)
        return bytes(self.b[off:e])


def step_dos(p, log):
    if p.pe < 0x80:
        log.append("stub DOS · e_lfanew < 0x80, no entra el estandar · SIN TOCAR"); return
    p.b[0x40:0x80] = MS_DOS_STUB
    p.b[0x80:p.pe] = b"\0" * (p.pe - 0x80)
    log.append("stub DOS · el de Microsoft")


def step_header(p, log):
    o = p.opt
    p.b[o + 2] = 14; p.b[o + 3] = 38                     # MajorLinker / MinorLinker
    struct.pack_into("<HH", p.b, o + 40, 10, 0)          # MajorOperatingSystemVersion
    struct.pack_into("<HH", p.b, o + 44, 10, 0)          # MajorImageVersion
    struct.pack_into("<HH", p.b, o + 48, 10, 0)          # MajorSubsystemVersion
    ts = zlib.crc32(bytes(p.b[p.opt + p.so + p.ns * 40:])) | 0x80000000   # estable, del contenido, como /Brepro
    struct.pack_into("<I", p.b, p.pe + 8, ts & 0xFFFFFFFF)
    log.append(f"cabecera · linker 14.38 · SO/imagen/subsistema 10.0 · fecha 0x{ts & 0xFFFFFFFF:08x}")


def step_sections(p, log):
    used = {s["name"] for s in p.secs}
    n = 0
    for s in p.secs:
        new = SEC_RENAME.get(s["name"])
        if s["name"].startswith("/"):
            new = ".00cfg"
        if new and new not in used:
            p.b[s["hdr"]:s["hdr"] + 8] = new.encode().ljust(8, b"\0")
            used.add(new); n += 1
    log.append(f"secciones · {n} renombradas (GNU → enlazador de Microsoft)")


def step_channels(p, log):
    n = 0
    for s in p.secs:
        if s["ch"] & 0x20000000 or not (s["ch"] & 0x80000000):   # ejecutable o no escribible: los canales viven en .data
            continue
        seg = bytes(p.b[s["ro"]:s["ro"] + s["rs"]])
        for m in re.finditer(rb"\xff([a-z0-9_]{1,14})\x00", seg):
            st = m.start()
            if st % 8 or st + 16 > len(seg):
                continue
            if any(seg[st + 2 + len(m.group(1)):st + 16]):
                continue
            p.b[s["ro"] + st] = 0
            n += 1
    log.append(f"canales de depuracion · {n} apagados (flags 0xff → 0)")
    return n


def step_imports(p, log):
    rva, sz = p.dd(1)
    if not rva:
        return
    off = p.r2o(rva)
    imported = set(); entries = []
    while True:
        oft, ts, fc, name_rva, ft = struct.unpack_from("<IIIII", p.b, off)
        if not name_rva:
            break
        dll = p.cstr(p.r2o(name_rva)).lower()
        th = p.r2o(oft or ft)
        while True:
            v = struct.unpack_from("<Q", p.b, th)[0]
            if not v:
                break
            if not v >> 63:
                hn = p.r2o(v & 0x7FFFFFFF)
                nm = p.cstr(hn + 2)
                imported.add(nm); entries.append((dll, nm, hn + 2))
            th += 8
        off += 20
    pool = [x for x in IMPORT_POOL if x not in imported]
    ren = []
    for dll, nm, at in entries:
        if not TOKEN.search(nm):
            continue
        new = IMPORT_FIRST.get(nm)
        if new is None or new in imported or len(new) > len(nm):
            new = next((x for x in pool if len(x) <= len(nm)), None)
            if new is None:
                raise SystemExit(f"sin reemplazo de largo <= {len(nm)} para {nm!r}")
            pool.remove(new)
        imported.add(new)
        p.b[at:at + len(nm)] = new.ljust(len(nm), b"\0")
        ren.append(f"{dll.decode()}!{nm.decode()}→{new.decode()}")
    log.append(f"importaciones · {len(ren)} renombradas" + (": " + ", ".join(ren) if ren else ""))


def step_exports(p, log):
    rva, sz = p.dd(0)
    if not rva:
        return
    ed = p.r2o(rva)
    base, nfun, nname, afun, anam, aord = struct.unpack_from("<IIIIII", p.b, ed + 16)
    names, ords = [], []
    for i in range(nname):
        nrva = struct.unpack_from("<I", p.b, p.r2o(anam) + i * 4)[0]
        names.append(nrva); ords.append(struct.unpack_from("<H", p.b, p.r2o(aord) + i * 2)[0])
    keep, gone = [], []
    for nrva, o in zip(names, ords):
        nm = p.cstr(p.r2o(nrva))
        if TOKEN.search(nm):
            gone.append(nm.decode())
            no = p.r2o(nrva); p.b[no:no + len(nm)] = b"\0" * len(nm)   # el nombre desaparece del archivo tambien
        else:
            keep.append((nrva, o))
    for i, (nrva, o) in enumerate(keep):
        struct.pack_into("<I", p.b, p.r2o(anam) + i * 4, nrva)
        struct.pack_into("<H", p.b, p.r2o(aord) + i * 2, o)
    for i in range(len(keep), nname):
        struct.pack_into("<I", p.b, p.r2o(anam) + i * 4, 0)
        struct.pack_into("<H", p.b, p.r2o(aord) + i * 2, 0)
    struct.pack_into("<I", p.b, ed + 24, len(keep))
    log.append(f"exportaciones · {len(gone)} sacadas de la tabla de nombres" + (": " + ", ".join(gone) if gone else ""))


def step_code(p, dllname, log):
    for dll, pat, rep, what in CODE_PATCHES:
        if dllname not in ((dll,) if isinstance(dll, str) else dll):
            continue
        assert len(pat) == len(rep)
        i = bytes(p.b).find(pat)
        if i < 0:
            log.append(f"parche de codigo · NO ENCONTRADO · {what} · sin tocar"); continue
        s = p.sec_of(i)
        if not s or not (s["ch"] & 0x20000000):
            log.append(f"parche de codigo · el patron no esta en codigo · {what} · sin tocar"); continue
        p.b[i:i + len(pat)] = rep
        log.append(f"parche de codigo · {what}")


def u16z(s):
    return s.encode("utf-16-le") + b"\0\0"


def pad4(b):
    return b + b"\0" * (-len(b) % 4)


def vs_node(key, value=b"", wtype=0, children=b"", value_len=None):
    body = pad4(struct.pack("<HHH", 0, 0, 0) + u16z(key))
    body = pad4(body + value) + children
    vl = (len(value) // 2 if wtype == 1 else len(value)) if value_len is None else value_len
    return struct.pack("<HHH", len(body), vl, wtype) + body[6:]


def build_version(dllname):
    m = MS_VER[dllname]
    a, b, c, d = m["version"]
    ffi = struct.pack("<13I", 0xFEEF04BD, 0x00010000, (a << 16) | b, (c << 16) | d, (a << 16) | b, (c << 16) | d,
                      0x3F, 0, 0x00040004, 2, 0, 0, 0)
    keys = ["CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright", "OriginalFilename",
            "ProductName", "ProductVersion"]
    st = b"".join(pad4(vs_node(k, u16z(m[k]), 1)) for k in keys if k in m)
    table = vs_node("040904B0", b"", 1, st)
    sfi = vs_node("StringFileInfo", b"", 1, pad4(table))
    var = vs_node("Translation", struct.pack("<HH", 0x0409, 0x04B0), 0)
    vfi = vs_node("VarFileInfo", b"", 1, pad4(var))
    return vs_node("VS_VERSION_INFO", ffi, 0, pad4(sfi) + vfi)


def step_version(p, dllname, log):
    """Todas las hojas RT_VERSION (una por idioma) apuntan a UNA copia del bloque de Microsoft.  El bloque (~900 B) no entra en
    el hueco de una hoja de Wine (~870 B), asi que va en un tramo CONTIGUO de los datos viejos de version o, si no hay, en la
    holgura al final de .rsrc; lo viejo se pone a cero.  Que varios idiomas compartan los mismos datos es legal en el formato."""
    rva, sz = p.dd(2)
    if not rva:
        return
    if dllname not in MS_VER:
        log.append("recurso de version · SIN MEDICION (tools/data/msver.json) · queda el de origen limpiado"); return
    base = p.r2o(rva)
    blob = build_version(dllname)
    leaves = []                                            # (entrada de datos, rva, tamaño)
    used_end = 0

    def walk(off, path):
        nonlocal used_end
        nn, ni = struct.unpack_from("<HH", p.b, off + 12)
        used_end = max(used_end, off + 16 + (nn + ni) * 8)
        for i in range(nn + ni):
            nid, ofs = struct.unpack_from("<II", p.b, off + 16 + i * 8)
            if nid & 0x80000000:                           # nombre: cuenta para el uso
                no = base + (nid & 0x7FFFFFFF)
                ln = struct.unpack_from("<H", p.b, no)[0]
                used_end = max(used_end, no + 2 + ln * 2)
            if ofs & 0x80000000:
                walk(base + (ofs & 0x7FFFFFFF), path + [nid])
            else:
                de = base + ofs
                drva, dsz = struct.unpack_from("<II", p.b, de)
                used_end = max(used_end, de + 16, p.r2o(drva) + dsz)
                if path and path[0] == 16:
                    leaves.append((de, drva, dsz))
    walk(base, [])
    if not leaves:
        return
    # 1 · un tramo contiguo de datos de version viejos
    rs = sorted(leaves, key=lambda x: x[1])
    at = None
    for i in range(len(rs)):
        start = rs[i][1]; end = start + rs[i][2]
        for j in range(i + 1, len(rs) + 1):
            if end - start >= len(blob):
                at = start; break
            if j == len(rs) or rs[j][1] > ((end + 7) & ~7):
                break
            end = rs[j][1] + rs[j][2]
        if at is not None:
            break
    where = "datos viejos"
    # 2 · la holgura al final de .rsrc
    if at is None:
        sec = p.sec_of(base)
        lim = sec["ro"] + min(sec["rs"], sec["vs"])
        start_off = (used_end + 15) & ~15
        if start_off + len(blob) <= lim:
            at = sec["va"] + start_off - sec["ro"]; where = "holgura de .rsrc"
    # 3 · agrandar .rsrc dentro del hueco VIRTUAL que ya tiene hasta la seccion siguiente.  En el archivo se insertan bytes
    #     detras de sus datos y se corren los PointerToRawData de las que vienen despues; SizeOfImage no cambia (el hueco ya
    #     estaba reservado por la alineacion de seccion).  No hay punteros de ARCHIVO que corregir: sin certificado (dir 4) y
    #     sin tabla de simbolos (strip).
    if at is None:
        sec = p.sec_of(base)
        start_off = (used_end + 15) & ~15
        need_vs = start_off - sec["ro"] + len(blob)
        nxt = min((x["va"] for x in p.secs if x["va"] > sec["va"]), default=None)
        cert = p.dd(4)
        if nxt is not None and sec["va"] + need_vs <= nxt and not cert[0]:
            falign = struct.unpack_from("<I", p.b, p.opt + 36)[0]
            if need_vs > sec["rs"]:
                delta = (need_vs - sec["rs"] + falign - 1) // falign * falign
                ins = sec["ro"] + sec["rs"]
                p.b[ins:ins] = b"\0" * delta
                for x in p.secs:
                    if x is not sec and x["ro"] >= ins and x["rs"]:
                        x["ro"] += delta; struct.pack_into("<I", p.b, x["hdr"] + 20, x["ro"])
                sec["rs"] += delta; struct.pack_into("<I", p.b, sec["hdr"] + 16, sec["rs"])
                sid = struct.unpack_from("<I", p.b, p.opt + 8)[0]
                struct.pack_into("<I", p.b, p.opt + 8, sid + delta)          # SizeOfInitializedData
            if need_vs > sec["vs"]:
                sec["vs"] = need_vs; struct.pack_into("<I", p.b, sec["hdr"] + 8, sec["vs"])
            at = sec["va"] + start_off - sec["ro"]; where = ".rsrc agrandada en su hueco virtual"
    if at is None:
        log.append(f"recurso de version · NO ENTRA ({len(blob)} B) · sin tocar"); return
    for de, drva, dsz in leaves:                           # lo viejo, a cero
        do = p.r2o(drva); p.b[do:do + dsz] = b"\0" * dsz
    ao = p.r2o(at)
    p.b[ao:ao + len(blob)] = blob
    for de, drva, dsz in leaves:
        struct.pack_into("<II", p.b, de, at, len(blob))
    log.append(f"recurso de version · {len(leaves)} idiomas → una copia de los valores de Microsoft ({len(blob)} B, en {where})")


# 9a · variables de entorno de Wine que tienen equivalente REAL en Windows · se redirigen a la de Windows, mismo largo con ceros
# al final (la cadena es una literal terminada en cero: lo que sobra no se lee).  GetUserNameW de Wine lee WINEUSERNAME; con el
# paso 9 a secas pasaba a MSVCUSERNAME, que no existe en ningun entorno, y whoami.exe imprimia el usuario VACIO (medido).  En
# Windows GetUserNameW sale del token y no del entorno: la divergencia es que un programa que cambie USERNAME se ve a si mismo
# con otro nombre.  Es la misma variable que el entorno de la persona ya declara (dave/nt/peb.c).
ENV_REDIRECT = [(b"WINEUSERNAME", b"USERNAME")]

def step_envnames(p, log):
    n = 0
    for s in p.secs:
        if s["ch"] & 0x20000000:                           # nunca codigo
            continue
        a, e = s["ro"], s["ro"] + s["rs"]
        for old, new in ENV_REDIRECT:
            for o8, n8 in ((old + b"\0", new + b"\0" * (len(old) - len(new) + 1)),
                           (old.decode().encode("utf-16le") + b"\0\0",
                            new.decode().encode("utf-16le") + b"\0\0" * (len(old) - len(new) + 1))):
                seg = bytes(p.b[a:e]); i = seg.find(o8)
                while i >= 0:
                    p.b[a + i:a + i + len(o8)] = n8; n += 1
                    i = seg.find(o8, i + len(o8))
    if n: log.append(f"variables de entorno · {n} WINEUSERNAME → USERNAME")

def step_strings(p, log):
    n8 = n16 = 0
    for s in p.secs:
        if s["ch"] & 0x20000000:                           # nunca codigo
            continue
        a, e = s["ro"], s["ro"] + s["rs"]
        seg = bytes(p.b[a:e])
        for m in TOKEN.finditer(seg):
            p.b[a + m.start():a + m.end()] = REPL[m.group(0)]; n8 += 1
        seg = bytes(p.b[a:e])
        for m in TOKEN16.finditer(seg):
            w = m.group(0)[::2]
            p.b[a + m.start():a + m.end()] = b"".join(bytes([c, 0]) for c in REPL[w]); n16 += 1
    log.append(f"cadenas de datos · {n8} ASCII y {n16} UTF-16 (wine→msvc, mismo largo)")


def pe_checksum(b, csum_off):
    s = 0
    n = len(b)
    data = bytes(b) + (b"\0" if n % 2 else b"")
    for i in range(0, len(data), 2):
        if i == csum_off or i == csum_off + 2:
            continue
        s += data[i] | (data[i + 1] << 8)
        s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (s + n) & 0xFFFFFFFF


def residual(b):
    return len(TOKEN.findall(b)) + len(TOKEN16.findall(b))


def main():
    src, dst = sys.argv[1], sys.argv[2]
    name = dst.rsplit("/", 1)[-1].lower()
    p = PE(open(src, "rb").read())
    log = []
    step_dos(p, log)
    step_sections(p, log)
    step_channels(p, log)
    step_imports(p, log)
    step_exports(p, log)
    step_code(p, name, log)
    step_version(p, name, log)
    step_envnames(p, log)
    step_strings(p, log)
    step_header(p, log)
    cs = p.opt + 64
    struct.pack_into("<I", p.b, cs, pe_checksum(p.b, cs))
    open(dst, "wb").write(p.b)
    left = residual(bytes(p.b))
    print(f"[dave-dewine] {name} · " + " · ".join(log))
    print(f"[dave-dewine] {name} · quedan {left} marcas wine/Wine/WINE (ASCII+UTF-16)")
    sys.exit(1 if left else 0)


if __name__ == "__main__":
    main()
