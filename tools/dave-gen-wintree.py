#!/usr/bin/env python3
r"""daVE · el ARBOL DE ARCHIVOS DE WINDOWS como DATO · de una especificacion TSV a `dave/fs/wintree_data.h`.

Por que existe: ver dave/fs/wintree.h.  Este generador es el UNICO que conoce el formato del dato (indices, orden de los hijos,
tamaños de 40 bits, textos); el modulo en C solo lo lee.  Cambiar el orden de un directorio a mano rompe la biseccion sin dar error,
asi que el dato NO se edita: se regenera.

La ESPECIFICACION es un TSV, una linea por entrada, y es lo que se revisa y se commitea:

    ruta <TAB> tipo <TAB> tamaño <TAB> atributos <TAB> mtime <TAB> ctime <TAB> contenido

  ruta       `C:\Windows\System32\kernel32.dll` (sin prefijo \??\; la raiz es `C:\`)
  tipo       `d` directorio · `f` archivo
  tamaño     bytes (decimal) · 0 para un directorio
  atributos  hex de FILE_ATTRIBUTE_* SIN el bit de directorio (0x2 oculto, 0x4 sistema, 0x1 solo lectura, 0x20 archivo)
  mtime/ctime  segundos desde 1970
  contenido  `zero` · `rand` · `pe[:dll|exe|gui|sys|dll32|exe32|gui32]` · `text:<nombre>`  (el texto sale de tools/data/wintree-text/<nombre>.txt)

Las lineas que empiezan con `#` son comentarios.  Un directorio que solo aparece como PADRE de otra entrada se crea solo, con las
fechas de su hijo mas antiguo: asi la especificacion puede listar solo archivos.

Comprobaciones que hace antes de escribir nada (un dato que no las cumple no se genera):
  · nombres ASCII, sin `\`, sin componentes vacios ni `.`/`..`, sin caracteres que NT prohibe en un nombre
  · sin dos hermanos que difieran solo en mayusculas
  · un archivo no hace de directorio · un texto existe y su tamaño ES el del archivo
  · como mucho 65.535 entradas (los indices son de 16 bits)

Usage:  tools/dave-gen-wintree.py [spec.tsv] [salida.h]
"""
import hashlib, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "data", "wintree.tsv")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "dave", "fs", "wintree_data.h")
TEXTDIR = os.path.join(HERE, "data", "wintree-text")
BAD = set('"*/:<>?|\\')

C_ZERO, C_TEXT, C_PE, C_RAND = 0, 1, 2, 3
PE_AUX = {"dll": 1, "exe": 0, "gui": 2, "sys": 4, "dll32": 9, "exe32": 8, "gui32": 10}      # el bit 8 es «de 32 bits» (lo que trae SysWOW64)



def wt_upper(s):
    """La MISMA regla que dave_wt_upcase (dave/fs/wintree.c): a-z y las acentuadas de Latin-1 0xE0-0xFE salvo 0xF7."""
    out = []
    for ch in s:
        o = ord(ch)
        if 0x61 <= o <= 0x7A or (0xE0 <= o <= 0xFE and o != 0xF7):
            o -= 32
        out.append(chr(o))
    return "".join(out)

def die(msg):
    sys.exit(f"dave-gen-wintree: {msg}")


texts, text_ids = [], {}


def text_id(name):
    if name not in text_ids:
        path = os.path.join(TEXTDIR, name + ".txt")
        if not os.path.exists(path):
            die(f"el texto `{name}` no existe ({path})")
        text_ids[name] = len(texts)
        with open(path, "rb") as fh:
            texts.append(fh.read())
    return text_ids[name]


def blob_id(data):
    """Un contenido GENERADO aca (un .lnk) · va con los textos: el modulo en C solo ve bytes."""
    key = "\0blob:" + hashlib.sha256(data).hexdigest()
    if key not in text_ids:
        text_ids[key] = len(texts)
        texts.append(data)
    return text_ids[key]


def lnk_bytes(target, when):
    """Un acceso directo de Windows MINIMO y valido ([MS-SHLLINK]): ShellLinkHeader + LinkInfo con VolumeID y LocalBasePath.  Es lo
    que deja el Explorador en `Recent` al abrir un documento; un parser (LECmd, una muestra que lee el ultimo documento) lo recorre
    entero.  Los tiempos son los del archivo destino."""
    import struct
    ft = (int(when) + 11644473600) * 10000000
    flags = 0x2 | 0x80                                               # HasLinkInfo | IsUnicode
    attrs = 0x10 if target.endswith("\\") else 0x20
    hdr = struct.pack("<I16sII3QIIIHH8x", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), flags, attrs,
                      ft, ft, ft, 0 if attrs == 0x10 else 24576, 0, 1, 0, 0)
    path = target.rstrip("\\").encode("latin-1") + b"\0"
    vol = struct.pack("<IIII", 16 + 1, 3, 0x5A3C91E4, 16) + b"\0"       # VolumeID: fijo, DRIVE_FIXED, serie, etiqueta vacia
    li_hdr = 0x1C
    vol_off = li_hdr
    base_off = vol_off + len(vol)
    suf_off = base_off + len(path)
    body = vol + path + b"\0"
    li = struct.pack("<IIIIIII", li_hdr + len(body), li_hdr, 1, vol_off, base_off, 0, suf_off) + body
    return hdr + li + b"\0\0\0\0"                                  # TerminalBlock


class Node:
    __slots__ = ("name", "parent", "is_dir", "size", "attrs", "mtime", "ctime", "kind", "aux", "kids", "idx", "explicit", "kids_sorted")

    def __init__(self, name, parent, is_dir):
        self.name, self.parent, self.is_dir = name, parent, is_dir
        self.size = self.attrs = self.mtime = self.ctime = self.aux = 0
        self.kind = C_ZERO
        self.kids = {}
        self.idx = -1
        self.explicit = False
        self.kids_sorted = []


# EL PERFIL ES EL DE LA PERSONA WINDOWS · USERNAME, USERPROFILE y LookupAccountSidW nombran al usuario de persona/*.toml (os =
# "windows"); un arbol con OTRO perfil le da a una muestra un %USERPROFILE% que no existe.  Si no coincide no se genera nada.
def _persona_user():
    import glob, re
    for f in sorted(glob.glob(os.path.join(HERE, "..", "persona", "*.toml"))):
        kv = dict(re.findall(r'^(\w+)\s*=\s*"([^"]*)"', open(f, encoding="utf-8").read(), re.M))
        if kv.get("os") == "windows" and kv.get("user"):
            return kv["user"]
    return None
_pu = _persona_user()

# LA ACTIVIDAD DEL USUARIO · el arbol medido sale de una instalacion recien hecha (o filtrada por privacidad): sin documentos recientes y
# con el escritorio vacio, que es el sello de una imagen de sandbox (evadeprobe.exe lo cuenta).  `wintree-activity.tsv` es una capa
# DECLARADA y SINTETICA encima del arbol medido —no se confunde con el: va en otro archivo y la cabecera de la salida la nombra—, con
# `%USER%` en lugar del usuario de la persona y el contenido `lnk:<destino>` (un .lnk valido generado aca, tamaño `-`).
ACTIVITY = os.path.join(HERE, "data", "wintree-activity.tsv")
SPECS = [SPEC]
if os.path.abspath(SPEC) == os.path.abspath(os.path.join(HERE, "data", "wintree.tsv")) and os.path.exists(ACTIVITY):
    SPECS.append(ACTIVITY)

root = Node("", None, True)
root.explicit = True
n_lines = 0
lines = []
for _spec in SPECS:
    with open(_spec, "rb") as fh:
        _txt = fh.read().decode("utf-8")
    if _spec == ACTIVITY:
        if not _pu: die(f"{ACTIVITY}: usa %USER% y no hay persona Windows")
        _txt = _txt.replace("%USER%", _pu)
    lines += [(_spec, ln, line) for ln, line in enumerate(_txt.splitlines(), 1)]
for SPEC_, ln, line in lines:
    if not line.strip() or line.startswith("#"):
        continue
    f = line.split("\t")
    if len(f) != 7:
        die(f"{SPEC_}:{ln}: se esperaban 7 columnas, hay {len(f)}")
    path, typ, size, attrs, mt, ct, content = f
    if not (path[:3].upper() == "C:\\"):
        die(f"{SPEC_}:{ln}: la ruta tiene que empezar por C:\\ ({path!r})")
    parts = [p for p in path[3:].split("\\")] if path[3:] else []
    if path.endswith("\\") and path != "C:\\":
        die(f"{SPEC_}:{ln}: barra final")
    cur = root
    for i, comp in enumerate(parts):
        if not comp or comp in (".", ".."):
            die(f"{SPEC_}:{ln}: componente invalido en {path!r}")
        # Latin-1 (0xA0-0xFF) si: una instalacion en español trae «Menú Inicio», «Mis imágenes».  Fuera de Latin-1, no: el
        # arbol de daVE guarda nombres de un byte (fs_wide_to_latin1).
        if any((c in BAD) or ord(c) < 32 or 126 < ord(c) < 0xA0 or ord(c) > 0xFF for c in comp):
            die(f"{SPEC_}:{ln}: caracter no permitido en {comp!r}")
        key = wt_upper(comp)
        last = i == len(parts) - 1
        nxt = cur.kids.get(key)
        if nxt is None:
            nxt = Node(comp, cur, (typ == "d") if last else True)
            cur.kids[key] = nxt
        elif last and nxt.explicit:
            die(f"{SPEC_}:{ln}: {path!r} repetido")
        if not last and not nxt.is_dir:
            die(f"{SPEC_}:{ln}: un archivo hace de directorio en {path!r}")
        if last and nxt.is_dir != (typ == "d"):
            die(f"{SPEC_}:{ln}: {path!r} es a la vez archivo y directorio")
        cur = nxt
    if not parts:
        continue                                             # la raiz: nada que fijar
    cur.explicit = True
    cur.attrs = int(attrs, 16) & ~0x10
    cur.mtime, cur.ctime = int(mt), int(ct)
    if typ == "f":
        if content.startswith("lnk:"):
            cur.kind, cur.aux = C_TEXT, blob_id(lnk_bytes(content[4:].replace("%USER%", _pu or ""), mt))
            cur.size = len(texts[cur.aux])
            n_lines += 1
            continue
        cur.size = int(size)
        if cur.size >= 1 << 40:
            die(f"{SPEC_}:{ln}: tamaño demasiado grande")
        kind, _, arg = content.partition(":")
        if kind == "zero": cur.kind = C_ZERO
        elif kind == "rand": cur.kind = C_RAND
        elif kind == "pe":
            cur.kind, cur.aux = C_PE, PE_AUX.get(arg or "exe", None)
            if cur.aux is None: die(f"{SPEC_}:{ln}: pe:{arg} desconocido")
        elif kind == "text":
            cur.kind, cur.aux = C_TEXT, text_id(arg)
            if len(texts[cur.aux]) != cur.size:
                die(f"{SPEC_}:{ln}: el texto `{arg}` mide {len(texts[cur.aux])} y la linea dice {cur.size}")
        else:
            die(f"{SPEC_}:{ln}: contenido desconocido {content!r}")
    n_lines += 1

# Solo el arbol MEDIDO (la especificacion por defecto): los fixtures de las pruebas tienen su propio perfil.
if _pu and os.path.abspath(SPEC) == os.path.abspath(os.path.join(HERE, "data", "wintree.tsv")):
    _users = next((k for k in root.kids.values() if k.name.lower() == "users"), None)
    _prof = _users and next((k for k in _users.kids.values() if k.name.lower() == _pu.lower() and k.is_dir), None)
    if not _prof:
        die(f"{SPEC}: no esta el perfil C:\\Users\\{_pu} de la persona Windows (regenerar con tools/dave-walk-windows.py)")

# Los directorios implicitos toman las fechas de su hijo mas antiguo.
def settle(n):
    for k in n.kids.values():
        settle(k)
    if n.is_dir and not n.explicit and n.kids:
        n.mtime = min(k.mtime for k in n.kids.values())
        n.ctime = min(k.ctime for k in n.kids.values())
settle(root)
if not root.mtime:
    root.mtime = root.ctime = min(k.ctime for k in root.kids.values() if k.ctime) if root.kids else 0

# Indices por NIVELES: los hijos de cada directorio quedan contiguos y en el orden de NTFS (mayusculas, por valor).
order = [root]
root.idx = 0
q = [root]
while q:
    nxt = []
    for d in q:
        kids = [d.kids[k] for k in sorted(d.kids)]
        d.kids_sorted = kids
        for k in kids:
            k.idx = len(order)
            order.append(k)
            if k.is_dir:
                nxt.append(k)
    q = nxt
if len(order) > 65535:
    die(f"demasiadas entradas: {len(order)} (el indice es de 16 bits)")

names = bytearray()
rows = []
for n in order:
    off = len(names)
    names += n.name.encode("latin-1") + b"\0"
    kids = n.kids_sorted
    first = kids[0].idx if kids else 0
    par = n.parent.idx if n.parent else 0
    rows.append((off, n.size & 0xFFFFFFFF, n.mtime, n.ctime, par, first, len(kids), n.attrs,
                 1 if n.is_dir else 0, n.kind, n.aux, (n.size >> 32) & 0xFF))

def _spec_line(path):
    b = open(path, "rb").read()
    return f"{os.path.relpath(path, os.path.join(HERE, '..'))} · {len(b)} bytes · sha256 {hashlib.sha256(b).hexdigest()}"
spec_lines = "\n *                  ".join(_spec_line(x) + (" (capa SINTETICA de actividad)" if x == ACTIVITY else "") for x in SPECS)
newest = max([n.mtime for n in order] + [n.ctime for n in order] + [0])
n_dir = sum(1 for n in order if n.is_dir)
total = sum(n.size for n in order)
lines = []
for r in rows:
    lines.append("    {%d,%d,%d,%d,%d,%d,%d,0x%04X,%d,%d,%d,%d}," % r)


def cstr(b):
    out = []
    for c in b:
        out.append({10: "\\n", 13: "\\r", 9: "\\t", 34: '\\"', 92: "\\\\"}.get(c, chr(c) if 32 <= c < 127 else "\\%03o" % c))
    return "".join(out)


tx = []
for i, t in enumerate(texts):
    chunks = [t[j:j + 64] for j in range(0, len(t), 64)] or [b""]
    tx.append("    /* %d */ " % i + "\n        ".join('"%s"' % cstr(c) for c in chunks) + ",")
with open(OUT, "w") as outf:
  outf.write(f"""/* GENERADO por tools/dave-gen-wintree.py · NO se edita.
 *
 * El arbol de archivos de Windows de daVE (ver dave/fs/wintree.h).
 *   especificacion : {spec_lines}
 *   entradas       : {len(order)} ({n_dir} directorios, {len(order) - n_dir} archivos) · {total} bytes en total
 *   textos         : {len(texts)}
 * De donde sale cada columna de la especificacion esta dicho en la cabecera de ESA especificacion. */
#ifndef DAVE_WINTREE_DATA_H
#define DAVE_WINTREE_DATA_H
#include "wintree.h"

const uint32_t dave_wt_n = {len(order)}u;
/* La fecha mas NUEVA de todo el arbol (segundos desde 1970) · el reloj de la maquina tiene que ser posterior a ella, o los archivos son del futuro. */
const uint32_t dave_wt_newest = {newest}u;

const dave_wt_entry_t dave_wt_ent[{len(order)}] = {{
{chr(10).join(lines)}
}};

const char dave_wt_names[{len(names) + 1}] =
{chr(10).join('    "%s"' % cstr(bytes(names[i:i + 48])) for i in range(0, len(names), 48)) if names else '    ""'};

static const unsigned dave_wt_ntexts = {len(texts)}u;
static const char *const dave_wt_texts[{max(len(texts), 1)}] = {{
{chr(10).join(tx) if tx else '    ""'}
}};
static const uint32_t dave_wt_text_len[{max(len(texts), 1)}] = {{ {", ".join(str(len(t)) + "u" for t in texts) if texts else "0u"} }};

#endif /* DAVE_WINTREE_DATA_H */
""")
print(f"OK · {os.path.relpath(OUT)} · {len(order)} entradas ({n_dir} dirs) · {total} bytes · {len(texts)} textos · {len(SPECS)} especificacion(es)")
