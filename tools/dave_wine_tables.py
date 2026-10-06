#!/usr/bin/env python3
"""daVE · lee las TABLAS de casos de la suite ntdll de Wine (external/wine-tests/dlls/ntdll/tests/*.c), sin modificarla.

El oraculo es codigo C que se compila a un .exe y corre en la VM (10 minutos por vuelta).  Las funciones PURAS de ntdll —rutas, cadenas, entorno— tienen sus casos escritos como tablas
`static const struct test tests[] = { {"c:/test", "c:\\test", "test"}, … };` dentro de ese mismo archivo.  Este modulo las saca de ahi MECANICAMENTE (no se copian a mano a ningun lado) para
correrlas contra el codigo nativo de daVE compilado en el host, en un segundo, y ver el hallazgo antes de gastar una vuelta de VM.  La VM sigue siendo la que manda: esto es el atajo, no el juez.

Un inicializador es una lista de campos entre llaves; un campo es: una cadena C (varias literales adyacentes se juntan, con o sin prefijo `L`), un numero, NULL/TRUE/FALSE, o un identificador.
"""
import re

_TOK = re.compile(r'''
    (?P<str>L?"(?:[^"\\]|\\.)*")        |
    (?P<chr>'(?:[^'\\]|\\.)')          |
    (?P<num>-?0x[0-9a-fA-F]+|-?\d+)     |
    (?P<id>[A-Za-z_][A-Za-z0-9_]*)      |
    (?P<punct>[{},])                    |
    (?P<skip>/\*.*?\*/|//[^\n]*|\s+)    |
    (?P<other>.)
''', re.X | re.S)

_ESC = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", '"': '"', "'": "'", "0": "\0"}


def c_string(lit):
    """Decodifica UNA literal C (con prefijo L opcional) a `str`."""
    if lit.startswith("L"):
        lit = lit[1:]
    body = lit[1:-1]
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out.append(c); i += 1; continue
        i += 1
        e = body[i]
        if e == "x":
            j = i + 1
            while j < len(body) and body[j] in "0123456789abcdefABCDEF":
                j += 1
            out.append(chr(int(body[i + 1:j], 16))); i = j
        elif e in "01234567":
            j = i
            while j < len(body) and j < i + 3 and body[j] in "01234567":
                j += 1
            out.append(chr(int(body[i:j], 8))); i = j
        else:
            out.append(_ESC.get(e, e)); i += 1
    return "".join(out)


def _tokens(text):
    for m in _TOK.finditer(text):
        k = m.lastgroup
        if k == "skip":
            continue
        yield k, m.group()


def parse_initializer(text, start):
    """`text[start]` es la llave de apertura de un inicializador de arreglo de estructuras. Devuelve (lista_de_tuplas, indice_despues)."""
    assert text[start] == "{"
    toks = list(_tokens(text[start:]))
    pos = 0
    depth = 0
    rows, cur, pending = [], None, []
    consumed = 0
    # recorrido por tokens, llevando la cuenta de caracteres para devolver el final
    for m in _TOK.finditer(text, start):
        k = m.lastgroup
        t = m.group()
        if k == "skip":
            continue
        consumed = m.end()
        if k == "punct" and t == "{":
            depth += 1
            if depth == 2:
                cur, pending = [], []
        elif k == "punct" and t == "}":
            if depth == 2:
                if pending:
                    cur.append(pending); pending = []
                rows.append(tuple(_val(p) for p in cur))
                cur = None
            depth -= 1
            if depth == 0:
                return rows, consumed
        elif k == "punct" and t == ",":
            if depth == 2 and pending:
                cur.append(pending); pending = []
        elif depth == 2:
            pending.append((k, t))
        # depth 1: separadores entre filas; se ignora
    raise ValueError("inicializador sin cerrar")


def c_int(t):
    """Una literal entera de C (`0x80000000U`, `07654321`, `12`) → int."""
    t = t.rstrip("uUlL")
    if t[:1] in "+-" and len(t) > 1:     # el tokenizador pega el signo a la literal
        return -c_int(t[1:]) if t[0] == "-" else c_int(t[1:])
    if t.lower().startswith("0x"):
        return int(t, 16)
    if len(t) > 1 and t[0] == "0":
        return int(t, 8)
    return int(t)


def _val(parts):
    """Una lista de tokens de un campo → valor Python."""
    merged = []
    for k, t in parts:   # `0x80000000U` sale del tokenizador como un numero y un identificador: el sufijo es parte de la literal
        if merged and merged[-1][0] == "num" and k == "id" and re.fullmatch(r"[uUlL]+", t):
            continue
        merged.append((k, t))
    parts = merged
    if len(parts) == 1 and parts[0][0] == "chr":
        return ord(c_string('"' + parts[0][1][1:-1] + '"'))
    if all(k == "str" for k, _ in parts):
        return "".join(c_string(t) for _, t in parts)
    if len(parts) == 1:
        k, t = parts[0]
        if k == "num":
            return c_int(t)
        if k == "id":
            return {"NULL": None, "TRUE": True, "FALSE": False}.get(t, t)
    if len(parts) == 2 and parts[0] == ("punct", "-") and parts[1][0] == "num":
        return -c_int(parts[1][1])
    # expresiones (p. ej. `2 /*not set*/` ya sin comentario es un num; `ARRAY` etc.): se dejan como texto
    return " ".join(t for _, t in parts)


def table_after(source, func, marker_regex):
    """La tabla cuyo inicializador sigue a `marker_regex` DENTRO de la funcion `func`."""
    f = re.search(r"static void %s\(void\)\s*\{" % re.escape(func), source)
    if not f:
        raise KeyError(func)
    m = re.compile(marker_regex).search(source, f.end())
    if not m:
        raise KeyError(marker_regex)
    brace = source.index("{", m.end())
    rows, _ = parse_initializer(source, brace)
    return rows


def load(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    # `#if 0 ... #endif` (codigo apagado de los propios tests, p. ej. una fila que se cuelga en XP japones) no es parte de ninguna tabla.
    return re.sub(r"^[ \t]*#[ \t]*if[ \t]+0\b.*?^[ \t]*#[ \t]*endif\b[^\n]*\n", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S | re.M)


def int_array(source, name):
    """El arreglo plano `static const unsigned short NAME[N] = { 0x…, … };` → lista de enteros."""
    m = re.search(r"static const [A-Za-z_ ]+ %s\[[^\]]*\]\s*=\s*\{" % re.escape(name), source)
    if not m:
        raise KeyError(name)
    end = source.index("};", m.end())
    body = re.sub(r"/\*.*?\*/", "", source[m.end():end], flags=re.S)
    return [int(x, 0) for x in re.findall(r"0[xX][0-9a-fA-F]+|\d+", body)]


def emit_c_header(path_c, out_h):
    """Escribe en `out_h` las tablas de ctype del oraculo (`wctypes`, `ctypes`) como arreglos C, para la prueba de host."""
    src = load(path_c)
    with open(out_h, "w") as f:
        for n in ("wctypes", "ctypes"):
            v = int_array(src, n)
            v += [0] * (256 - len(v))
            f.write("static const unsigned short wine_%s[256] = {%s};\n" % (n, ",".join(str(x) for x in v)))


def _u32(v):
    return v & 0xFFFFFFFF


def _bytes(v):
    return ",".join(str(x) for x in (v or [0]))


def emit_rtlstr_header(path_c, out_h):
    """Las tablas de rtlstr.c de la suite de Wine que la prueba de host necesita, como arreglos C con LARGOS explicitos (los bytes pueden ser cualquier cosa)."""
    src = load(path_c)
    st = {"STATUS_SUCCESS": "0x00000000", "STATUS_SOME_NOT_MAPPED": "0x00000107", "STATUS_INVALID_PARAMETER": "0xC000000D",
          "STATUS_BUFFER_OVERFLOW": "0x80000005", "STATUS_BUFFER_TOO_SMALL": "0xC0000023", "STATUS_NO_MEMORY": "0xC0000017"}
    with open(out_h, "w") as f:
        f.write("/* generado por tools/dave_wine_tables.py a partir de rtlstr.c de Wine · no se edita */\n")
        f.write("struct wine_u2u8 { unsigned short uni[160]; unsigned n16; unsigned char utf8[160]; unsigned n8; unsigned status; };\n")
        f.write("static const struct wine_u2u8 wine_unicode_to_utf8[] = {\n")
        for uni, utf8, status in nested(src, r"static const struct unicode_to_utf8_test unicode_to_utf8\[\]\s*="):
            n16 = uni.index(0) if 0 in uni else len(uni)
            b = utf8.encode("latin-1")
            f.write("  {{%s}, %d, {%s}, %d, %s},\n" % (_bytes(uni[:n16]), n16, _bytes(b), len(b), st[status]))
        f.write("};\n")
        f.write("struct wine_u82u { unsigned char utf8[160]; unsigned n8; unsigned short uni[160]; unsigned n16; unsigned status; };\n")
        f.write("static const struct wine_u82u wine_utf8_to_unicode[] = {\n")
        for utf8, uni, status in nested(src, r"static const struct utf8_to_unicode_test utf8_to_unicode\[\]\s*="):
            b = utf8.encode("latin-1")
            n16 = uni.index(0) if 0 in uni else len(uni)
            f.write("  {{%s}, %d, {%s}, %d, %s},\n" % (_bytes(b), len(b), _bytes(uni[:n16]), n16, st[status]))
        f.write("};\n")
        # cadena -> entero: {base, texto, valor, resultado, alternativa}
        f.write("struct wine_s2i { int base; unsigned char s[48]; unsigned slen; unsigned value; unsigned status; unsigned alt; };\n")
        f.write("static const struct wine_s2i wine_str2int[] = {\n")
        for r in nested(src, r"static const str2int_t str2int\[\]\s*="):
            b = r[1].encode("latin-1")
            alt = st[r[4]] if len(r) > 4 else "0"
            f.write("  {%d, {%s}, %d, 0x%08X, %s, %s},\n" % (r[0], _bytes(b), len(b), _u32(r[2]), st[r[3]], alt))
        f.write("};\n")
        # entero -> cadena: {base, valor, Length, MaximumLength, Buffer[35], resultado, broken_len}
        f.write("struct wine_i2s { int base; unsigned value; unsigned Length; unsigned MaximumLength; unsigned char buf[36]; unsigned status; unsigned broken_len; };\n")
        f.write("static const struct wine_i2s wine_int2str[] = {\n")
        for r in nested(src, r"static const int2str_t int2str\[\]\s*="):
            b = r[4].encode("latin-1")
            assert len(b) >= 35, r
            f.write("  {%d, 0x%08X, %d, %d, {%s}, %s, %d},\n" % (r[0], _u32(r[1]), r[2], r[3], _bytes(b[:35]), st[r[5]], r[6] if len(r) > 6 else 0))
        f.write("};\n")
        # RtlDuplicateUnicodeString
        f.write("struct wine_dup { int add; unsigned sl, sm, sbs; int sb_null; unsigned char sb[48]; unsigned dl, dm, dbs; int db_null; unsigned char db[48]; unsigned rl, rm, rbs; int rb_null; unsigned char rb[48]; unsigned status; };\n")
        f.write("static const struct wine_dup wine_dupl_ustr[] = {\n")
        for r in nested(src, r"static const dupl_ustr_t dupl_ustr\[\]\s*="):
            f.write("  {%d, %d, %d, %d, %d, {%s}, %d, %d, %d, %d, {%s}, %d, %d, %d, %d, {%s}, %s},\n" % (
                r[0], r[1], r[2], r[3], r[4] is None, _bytes((r[4] or "").encode("latin-1")), r[5], r[6], r[7], r[8] is None, _bytes((r[8] or "").encode("latin-1")),
                r[9], r[10], r[11], r[12] is None, _bytes((r[12] or "").encode("latin-1")), st[r[13]]))
        f.write("};\n")
        # RtlUnicodeStringToAnsiString
        f.write("struct wine_u2a { int al, am, abs_; int ab_null; unsigned char ab[16]; int ul, um, ubs; int ub_null; unsigned char ub[16]; int doalloc; int rl, rm, rbs; unsigned char rb[16]; unsigned status; int broken_len; };\n")
        f.write("static const struct wine_u2a wine_ustr2astr[] = {\n")
        for r in nested(src, r"static const ustr2astr_t ustr2astr\[\]\s*="):
            f.write("  {%d, %d, %d, %d, {%s}, %d, %d, %d, %d, {%s}, %d, %d, %d, %d, {%s}, %s, %d},\n" % (
                r[0], r[1], r[2], r[3] is None, _bytes((r[3] or "").encode("latin-1")), r[4], r[5], r[6], r[7] is None, _bytes((r[7] or "").encode("latin-1")),
                int(bool(r[8])), r[9], r[10], r[11], _bytes((r[12] or "").encode("latin-1")), st[r[13]], r[14] if len(r) > 14 else 0))
        f.write("};\n")
        # RtlFindCharInUnicodeString
        f.write("struct wine_find { int flags; int m_null; unsigned char m[40]; int s_null; unsigned char s[40]; unsigned pos; unsigned status; };\n")
        f.write("static const struct wine_find wine_find_ch[] = {\n")
        for r in nested(src, r"static const find_ch_in_ustr_t find_ch_in_ustr\[\]\s*="):
            f.write("  {%d, %d, {%s}, %d, {%s}, %d, %s},\n" % (r[0], r[1] is None, _bytes((r[1] or "").encode("latin-1")), r[2] is None, _bytes((r[2] or "").encode("latin-1")),
                                                              r[3], {"STATUS_SUCCESS": "0", "STATUS_NOT_FOUND": "0xC0000225"}[r[4]]))
        f.write("};\n")


def emit_printf_header(path_c, out_h):
    """La tabla de `test_printf_format` de string.c (formatos de printf con todas las combinaciones de modificadores) como filas de C."""
    src = load(path_c)
    rows = nested(src, r"    tests\[\] =\s*(?=\{\s*\{ \"%qu\")")
    sizes = {"ULONG": 4, "ULONG64": 8, "ULONG_PTR": 8, "SHORT": 2, "BYTE": 1}

    def size_of(v):
        if isinstance(v, int):
            return v
        m = re.fullmatch(r"sizeof \( (\w+) \)", v)
        return sizes[m.group(1)]

    def wide(v):
        return ",".join(str(ord(c)) for c in v) + ("," if v else "") + "0"

    with open(out_h, "w") as f:
        f.write("/* generado por tools/dave_wine_tables.py a partir de string.c de Wine (test_printf_format) · no se edita */\n")
        f.write("struct wine_pf { const char *spec; unsigned arg_size; unsigned char expected[40]; int has_expw; unsigned short expw[40]; int arg_kind; unsigned long long arg; unsigned short astr[16]; int argw_kind; unsigned short argw[16]; unsigned char argw_n[16]; };\n")
        f.write("static const struct wine_pf wine_printf[] = {\n")
        for r in rows:
            spec, asz, exp, expw, arg, argw = (r + [None] * 6)[:6]
            kind, ival, astr = 0, 0, "0"
            if isinstance(arg, str):
                m = re.fullmatch(r'\( ULONG_PTR \) (L?)"(.*)"', arg)
                kind = 2 if m.group(1) == "L" else 1
                astr = wide(m.group(2))
            else:
                ival = arg
            argw_kind, argw_s, argw_n = 0, "0", "0"
            if argw is not None:
                # un `L"..."` llega como texto ya decodificado: el oraculo usa "str" (estrecha) o L"str" (ancha) segun la fila; aqui el ancho no se distingue, se marca por la columna
                argw_kind = 1 if kind == 1 else 2        # la columna trae el puntero del OTRO ancho: ancho si el argumento de printf es estrecho, y al reves
                argw_s = wide(argw)
                argw_n = ",".join(str(ord(c)) for c in argw) + ("," if argw else "") + "0"
            f.write('  {"%s", %d, {%s}, %d, {%s}, %d, %dull, {%s}, %d, {%s}, {%s}},\n' % (
                spec.replace("\\", "\\\\").replace('"', '\\"'), size_of(asz), ",".join(str(ord(c) & 0xFF) for c in exp) + ("," if exp else "") + "0",
                expw is not None, wide(expw) if expw is not None else "0", kind, ival & 0xFFFFFFFFFFFFFFFF, astr, argw_kind, argw_s, argw_n))
        f.write("};\n")


def nested(source, decl_regex):
    """Un inicializador ANIDADO (filas con arreglos adentro, p. ej. `{ "…", { '-',0x7f,0 }, STATUS_X }`) → lista de listas.
    Los campos son: cadena (`str`), numero o caracter (`int`), identificador (`str` con prefijo `@`), o una lista."""
    m = re.compile(decl_regex).search(source)
    if not m:
        raise KeyError(decl_regex)
    start = source.index("{", m.end())
    toks = []
    for t in _TOK.finditer(source, start):
        k = t.lastgroup
        if k == "skip":
            continue
        toks.append((k, t.group()))
        if k == "punct" and t.group() == "}" and _depth(toks) == 0:
            break
    pos = [0]

    def parse_list():
        assert toks[pos[0]] == ("punct", "{")
        pos[0] += 1
        out, cur = [], []
        def flush():
            if cur:
                out.append(_val(list(cur)) if not (len(cur) == 1 and isinstance(cur[0], list)) else cur[0])
                cur.clear()
        while True:
            k, t = toks[pos[0]]
            if k == "punct" and t == "{":
                cur.append(parse_list()); continue
            pos[0] += 1
            if k == "punct" and t == "}":
                flush(); return out
            if k == "punct" and t == ",":
                flush(); continue
            cur.append((k, t))
    return parse_list()


def _depth(toks):
    d = 0
    for k, t in toks:
        if k == "punct" and t == "{": d += 1
        elif k == "punct" and t == "}": d -= 1
    return d


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 3 and sys.argv[3] == "printf":
        emit_printf_header(sys.argv[1], sys.argv[2])
    elif len(sys.argv) > 3 and sys.argv[3] in ("utf8", "rtlstr"):
        emit_rtlstr_header(sys.argv[1], sys.argv[2])
    else:
        emit_c_header(sys.argv[1], sys.argv[2])
