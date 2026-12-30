#!/usr/bin/env python3
"""comic v0: compilador de contratos de frontera de MercuriOS (prototipo en Python).

Este archivo tiene el front-end, la IR canonica y el grammar_hash, las cotas estaticas, y un
interprete de referencia (parse / serialize) que fija la semantica normativa de spec/COMIC-v0.md.
Los backends (emit_c, emit_rust, emit_cvm) estan en archivos aparte y no reutilizan el interprete.
"""
import hashlib, re, sys

OK, TRUNC, TRAIL, CONST, ENUM, PAD, BOOL, WHERE, ARITH, MATCH, COUNT, TOOLONG, CAP, TAPE = range(14)
NAMES = "OK TRUNC TRAIL CONST ENUM PAD BOOL WHERE ARITH MATCH COUNT TOOLONG CAP TAPE".split()
PRIMS = {"u8": (1, 0), "u16_le": (2, 1), "u16_be": (2, 0), "u32_le": (4, 1), "u32_be": (4, 0),
         "u64_le": (8, 1), "u64_be": (8, 0), "bool_u8": (1, 0)}
UINTS = [p for p in PRIMS if p != "bool_u8"]
HARD_MAX = 1 << 30
U64 = (1 << 64) - 1
SIGNED = ("i16_le", "i32_le", "i64_le")
KEYWORDS = {"module", "const", "enum", "bitfield", "struct", "entrypoint", "field", "match", "where",
            "eof", "in", "max", "pad_zero"} | set(PRIMS) | set(SIGNED)
TOK = re.compile(r"\s+|//[^\n]*|(?P<num>0x[0-9A-Fa-f_]+|[0-9][0-9_]*)|(?P<id>[A-Za-z_][A-Za-z0-9_]*)"
                 r"|(?P<p>=>|::|\.\.=|==|!=|<=|>=|<<|>>|&&|\|\||[{}\[\]();:,=.<>!+\-&|^])")
ARITH_OPS = {"+": "add", "-": "sub", "&": "and", "|": "or", "^": "xor", "<<": "shl", ">>": "shr"}
CMP_OPS = {"==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge"}


class CompileError(Exception):
    pass


class Fail(Exception):
    def __init__(self, st):
        self.st = st


def lex(src):
    out, i, line = [], 0, 1
    while i < len(src):
        m = TOK.match(src, i)
        if not m:
            raise CompileError(f"linea {line}: caracter inesperado {src[i]!r}")
        line += src[i:m.end()].count("\n")
        i = m.end()
        if m.lastgroup == "num":
            t = m.group().replace("_", "")
            if t == "0x":
                raise CompileError(f"linea {line}: literal hexadecimal sin digitos '{m.group()}'")
            out.append(("num", int(t, 16) if t.startswith("0x") else int(t), line))
        elif m.lastgroup:
            out.append((m.lastgroup, m.group(), line))
    return out


class P:
    def __init__(self, src):
        self.t, self.i = lex(src), 0

    def err(self, m):
        ln = self.t[min(self.i, len(self.t) - 1)][2] if self.t else 1
        raise CompileError(f"linea {ln}: {m}")

    def peek(self):
        return self.t[self.i][:2] if self.i < len(self.t) else (None, None)

    def at(self, v):
        return self.peek()[1] == v and self.peek()[0] != "num"

    def eat(self, v):
        if not self.at(v):
            self.err(f"se esperaba '{v}'")
        self.i += 1

    def opt(self, v):
        if self.at(v):
            self.i += 1
            return True
        return False

    def ident(self):
        k, v = self.peek()
        if k != "id":
            self.err("se esperaba un identificador")
        self.i += 1
        return v

    def num(self):
        k, v = self.peek()
        if k != "num":
            self.err("se esperaba un numero")
        self.i += 1
        if v > U64:
            self.err("literal fuera de u64")
        return v


class G:
    pass


def load(src):
    p = P(src)
    g = G()
    g.consts, g.enums, g.bits, g.structs, g.fields, g.entry = {}, {}, {}, {}, [], None
    p.eat("module")
    name = [p.ident()]
    while p.opt("."):
        name.append(p.ident())
    g.module = ".".join(name)
    v = p.ident()
    if not re.fullmatch(r"v[0-9]+", v):
        p.err("se esperaba la version, por ejemplo v1")
    g.version = int(v[1:])
    p.eat(";")
    top = set()

    def declare(n):
        if n in KEYWORDS or n in top:
            p.err(f"nombre reservado o repetido '{n}'")
        top.add(n)

    def uint_type():
        t = p.ident()
        if t not in UINTS:
            p.err(f"'{t}' no es un tipo entero sin signo")
        return t

    # Expresiones: devuelven (tipo, arbol) con tipo 'i' (u64) o 'b' (booleano).
    def atom(scope):
        k, v = p.peek()
        if k == "num":
            return "i", ("lit", p.num())
        if p.opt("("):
            e = expr(scope)
            p.eat(")")
            return e
        n = p.ident()
        if p.opt("::"):
            m = p.ident()
            if n not in g.enums or m not in dict(g.enums[n][1]):
                p.err(f"'{n}::{m}' no existe")
            return "i", ("lit", dict(g.enums[n][1])[m])
        if n in g.consts:
            return "i", ("lit", g.consts[n])
        if n not in scope:
            p.err(f"'{n}' no es un campo entero ya leido ni una constante")
        return "i", ("ref", n)

    def arith(scope):
        t, e = atom(scope)
        first = None
        while p.peek()[0] == "p" and p.peek()[1] in ARITH_OPS:
            op = p.peek()[1]
            if first not in (None, op):
                p.err("mezcla de operadores aritmeticos sin parentesis")
            first = op
            p.i += 1
            t2, e2 = atom(scope)
            if t != "i" or t2 != "i":
                p.err("operador aritmetico sobre un booleano")
            e = (ARITH_OPS[op], e, e2)
        return t, e

    def cmp_(scope):
        if p.opt("!"):
            t, e = cmp_(scope)
            if t != "b":
                p.err("'!' sobre un entero")
            return "b", ("not", e)
        t, e = arith(scope)
        if p.peek()[0] == "p" and p.peek()[1] in CMP_OPS:
            op = p.peek()[1]
            p.i += 1
            t2, e2 = arith(scope)
            if t != "i" or t2 != "i":
                p.err("comparacion sobre un booleano")
            return "b", (CMP_OPS[op], e, e2)
        if p.opt("in"):
            ta, a = arith(scope)
            p.eat("..=")
            tb, b = arith(scope)
            if (t, ta, tb) != ("i", "i", "i"):
                p.err("'in' sobre un booleano")
            return "b", ("in", e, a, b)
        return t, e

    def expr(scope):
        t, e = cmp_(scope)
        first = None
        while p.peek() in (("p", "&&"), ("p", "||")):
            op = p.peek()[1]
            if first not in (None, op):
                p.err("mezcla de && y || sin parentesis")
            first = op
            p.i += 1
            t2, e2 = cmp_(scope)
            if t != "b" or t2 != "b":
                p.err("operador logico sobre un entero")
            e = ("land" if op == "&&" else "lor", e, e2)
        return t, e

    def const_expr():
        t, e = expr({})
        try:
            if t != "i":
                raise Fail(ARITH)
            return ev(e, {})
        except Fail:
            p.err("la expresion constante no es un entero valido")

    def enc(prim, v):
        w, le = PRIMS[prim]
        if v >= 1 << (8 * w) or (prim == "bool_u8" and v > 1):
            p.err("constante fuera del tipo")
        return v.to_bytes(w, "little" if le else "big")

    def items(names, scope, closer):
        out = []
        while not p.at(closer):
            if p.opt("const"):
                n = p.ident()
                if n in names or n in KEYWORDS:
                    p.err(f"nombre repetido '{n}'")
                names.add(n)
                p.eat(":")
                t = p.ident()
                if t not in PRIMS:
                    p.err(f"tipo de constante invalido '{t}'")
                if p.opt("["):
                    if t != "u8":
                        p.err("solo u8[N] puede ser constante de bytes")
                    cnt = p.num()
                    p.eat("]")
                    p.eat("=")
                    p.eat("[")
                    bs = []
                    while not p.at("]"):
                        bs.append(p.num())
                        if not p.opt(","):
                            break
                    p.eat("]")
                    if len(bs) != cnt or cnt == 0 or any(x > 255 for x in bs):
                        p.err("la constante no coincide con u8[N]")
                    data = bytes(bs)
                else:
                    p.eat("=")
                    data = enc(t, const_expr())
                p.eat(";")
                out.append(("const", n, data))
            elif p.opt("field"):
                n = p.ident()
                if n in names or n in KEYWORDS or n in g.consts:
                    p.err(f"nombre reservado o repetido '{n}'")
                names.add(n)
                p.eat(":")
                t = p.ident()
                if t in SIGNED:
                    p.err("enteros con signo: no implementado en v0")
                ln = None
                if p.opt("["):
                    if p.peek()[0] == "num":
                        ln = ("lit", p.num())
                        if ln[1] == 0:
                            p.err("arreglo de 0 elementos")
                    else:
                        r = p.ident()
                        if r not in scope:
                            p.err(f"'{r}' no es un campo entero ya leido")
                        p.eat(";")
                        p.eat("max")
                        p.eat("=")
                        ln = ("ref", r, p.num())
                    p.eat("]")
                    if p.at("["):
                        p.err("arreglos anidados: no implementado en v0")
                if ln is None and t in g.structs:
                    out.append(("sub", n, t))
                elif ln is not None and t in g.structs:
                    out.append(("array", n, t, ln))
                elif ln is not None and t == "u8":
                    g.fields.append(n)
                    out.append(("field", n, len(g.fields) - 1, ("bytes", ln), None))
                elif ln is not None:
                    p.err("solo se admiten arreglos de u8 o de struct en v0")
                else:
                    if t in PRIMS:
                        kind = ("int", t)
                    elif t in g.enums:
                        kind = ("enum", t)
                    elif t in g.bits:
                        kind = ("bits", t)
                    else:
                        p.err(f"tipo '{t}' no declarado antes de usarse")
                    g.fields.append(n)
                    scope[n] = kind
                    wh = None
                    if p.opt("where"):
                        tt, wh = expr(scope)
                        if tt != "b":
                            p.err("el predicado where no es booleano")
                    out.append(("field", n, len(g.fields) - 1, kind, wh))
                if p.at("where"):
                    p.err("where solo se admite en campos enteros")
                p.eat(";")
            elif p.opt("match"):
                on = p.ident()
                if on not in scope:
                    p.err(f"'{on}' no es un campo entero ya leido")
                p.eat("{")
                arms = []
                while not p.at("}"):
                    if p.peek()[0] == "num":
                        v = p.num()
                    else:
                        e = p.ident()
                        p.eat("::")
                        m = p.ident()
                        if scope[on] != ("enum", e) or m not in dict(g.enums[e][1]):
                            p.err(f"'{e}::{m}' no es un valor del discriminante")
                        v = dict(g.enums[e][1])[m]
                    if any(a[0] == v for a in arms):
                        p.err(f"rama repetida {v}")
                    p.eat("=>")
                    p.eat("{")
                    body = items(names, dict(scope), "}")
                    p.eat("}")
                    arms.append((v, body))
                p.eat("}")
                if not arms:
                    p.err("match sin ramas")
                out.append(("match", on, sorted(arms, key=lambda a: a[0])))
            else:
                p.err("se esperaba const, field, match o el cierre")
        return out

    while p.peek()[0] is not None:
        if g.entry:
            p.err("el entrypoint debe ser la ultima declaracion")
        if p.opt("const"):
            n = p.ident()
            declare(n)
            p.eat(":")
            t = p.ident()
            if t not in PRIMS:
                p.err("tipo de constante invalido")
            p.eat("=")
            v = const_expr()
            enc(t, v)
            p.eat(";")
            g.consts[n] = v
        elif p.opt("enum"):
            n = p.ident()
            declare(n)
            p.eat(":")
            base = uint_type()
            p.eat("{")
            ms = []
            while not p.at("}"):
                m = p.ident()
                p.eat("=")
                v = p.num()
                if v >= 1 << (8 * PRIMS[base][0]) or any(m == a or v == b for a, b in ms):
                    p.err(f"miembro invalido o repetido '{m}'")
                ms.append((m, v))
                if not p.opt(","):
                    break
            p.eat("}")
            if not ms:
                p.err("enum vacio")
            g.enums[n] = (base, sorted(ms, key=lambda x: x[1]))
        elif p.opt("bitfield"):
            n = p.ident()
            declare(n)
            p.eat(":")
            base = uint_type()
            p.eat("{")
            its, seen = [], set()
            while not p.at("}"):
                m = p.ident()
                p.eat(":")
                w = p.num()
                if w == 0 or (m != "pad_zero" and m in seen):
                    p.err(f"item de bitfield invalido '{m}'")
                seen.add(m)
                its.append((m, w))
                if not p.opt(","):
                    break
            p.eat("}")
            if sum(w for _, w in its) != 8 * PRIMS[base][0]:
                p.err("los bits del bitfield no suman el ancho del tipo base")
            g.bits[n] = (base, its)
        elif p.at("struct") or p.at("entrypoint"):
            is_entry = p.ident() == "entrypoint"
            n = p.ident()
            declare(n)
            p.eat("{")
            body = items(set(), {}, "eof" if is_entry else "}")
            if is_entry:
                p.eat("eof")
                p.eat(";")
                g.entry = n
            p.eat("}")
            g.structs[n] = body
        else:
            p.err("se esperaba const, enum, bitfield, struct o entrypoint")
    if not g.entry:
        raise CompileError("falta el entrypoint")
    analyze(g)
    return g


def padmask(g, n):
    """Mascara de los bits pad_zero. El primer item ocupa los bits menos significativos."""
    mask, sh = 0, 0
    for m, w in g.bits[n][1]:
        if m == "pad_zero":
            mask |= ((1 << w) - 1) << sh
        sh += w
    return mask


def base_of(g, kind):
    return kind[1] if kind[0] == "int" else (g.enums[kind[1]][0] if kind[0] == "enum" else g.bits[kind[1]][0])


def natural(g, kind):
    k, t = kind
    if k == "int":
        return (0, 1) if t == "bool_u8" else (0, (1 << (8 * PRIMS[t][0])) - 1)
    if k == "enum":
        return g.enums[t][1][0][1], g.enums[t][1][-1][1]
    return 0, ((1 << (8 * PRIMS[g.bits[t][0]][0])) - 1) & ~padmask(g, t)


def interval(g, name, kind, wh):
    """Intervalo [lo, hi] del campo, deducido solo de conjuntos de nivel superior de la forma
    campo OP literal o campo in a..=b. Es una cota valida (nunca mas estrecha que la real)."""
    lo, hi = natural(g, kind)

    def walk(e):
        nonlocal lo, hi
        if e[0] == "land":
            walk(e[1])
            walk(e[2])
        elif e[0] == "in" and e[1] == ("ref", name) and e[2][0] == "lit" and e[3][0] == "lit":
            lo, hi = max(lo, e[2][1]), min(hi, e[3][1])
        elif e[0] in CMP_OPS.values() and e[1] == ("ref", name) and e[2][0] == "lit":
            c = e[2][1]
            if e[0] == "eq":
                lo, hi = max(lo, c), min(hi, c)
            elif e[0] == "le":
                hi = min(hi, c)
            elif e[0] == "lt":
                hi = min(hi, c - 1)
            elif e[0] == "ge":
                lo = max(lo, c)
            elif e[0] == "gt":
                lo = max(lo, c + 1)
    if wh:
        walk(wh)
    return lo, hi


def analyze(g):
    """Cotas estaticas de bytes, eventos y profundidad; L3; uso de todas las declaraciones."""
    g.info, used = {}, set()

    def size(body, ivs):
        mn = mx = evs = depth = 0
        for it in body:
            if it[0] == "const":
                a = b = len(it[2])
                e = 0
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                e = 1
                if kind[0] == "bytes":
                    ln = kind[1]
                    if ln[0] == "lit":
                        a = b = ln[1]
                    else:
                        lo, hi = ivs[ln[1]]
                        if lo > ln[2]:
                            raise CompileError(f"campo '{n}': la longitud minima supera max")
                        a, b = lo, min(hi, ln[2])
                else:
                    if kind[0] in ("enum", "bits"):
                        used.add(kind[1])
                    ivs[n] = interval(g, n, kind, wh)
                    if ivs[n][0] > ivs[n][1]:
                        raise CompileError(f"campo '{n}': predicado insatisfacible")
                    a = b = PRIMS[base_of(g, kind)][0]
            elif it[0] in ("sub", "array"):
                used.add(it[2])
                smn, smx, sev, sd = g.info[it[2]]
                depth = max(depth, sd)
                if it[0] == "sub":
                    a, b, e = smn, smx, sev
                else:
                    if smn == 0:
                        raise CompileError(f"arreglo '{it[1]}': el elemento puede ocupar 0 bytes (L3)")
                    ln = it[3]
                    if ln[0] == "lit":
                        lo = hi = ln[1]
                    else:
                        lo, hi = ivs[ln[1]]
                        if lo > ln[2]:
                            raise CompileError(f"arreglo '{it[1]}': la cantidad minima supera max")
                        hi = min(hi, ln[2])
                    a, b, e = lo * smn, hi * smx, hi * sev
            else:
                rs = [size(body2, dict(ivs)) for _, body2 in it[2]]
                a, b, e = min(r[0] for r in rs), max(r[1] for r in rs), max(r[2] for r in rs)
                depth = max([depth] + [r[3] for r in rs])
            mn, mx, evs = mn + a, mx + b, evs + e
        return mn, mx, evs, depth

    for n, body in g.structs.items():
        r = size(body, {})
        g.info[n] = (r[0], r[1], r[2], r[3] + 1)
    for n in list(g.structs) + list(g.enums) + list(g.bits):
        if n != g.entry and n not in used:
            raise CompileError(f"declaracion sin uso '{n}'")
    g.min, g.max, g.ev_max, g.depth = g.info[g.entry]
    if g.max > HARD_MAX:
        raise CompileError(f"MAX_BYTES {g.max} supera el limite de v0 ({HARD_MAX})")
    if g.max == 0:
        raise CompileError("el entrypoint no consume bytes")


def canon(g):
    """IR canonica. El grammar_hash es SHA-256 de este texto."""
    out, done = [], set()

    def ex(e):
        if e[0] == "lit":
            return str(e[1])
        if e[0] == "ref":
            return "$" + e[1]
        return "(" + " ".join([e[0]] + [ex(x) for x in e[1:]]) + ")"

    def ln(l):
        return str(l[1]) if l[0] == "lit" else f"${l[1]} max {l[2]}"

    def need(n):
        if n in done:
            return
        done.add(n)
        if n in g.enums:
            out.append(f"enum {n} {g.enums[n][0]} " + " ".join(f"{m}={v}" for m, v in g.enums[n][1]))
        elif n in g.bits:
            out.append(f"bitfield {n} {g.bits[n][0]} " + " ".join(f"{m}:{w}" for m, w in g.bits[n][1]))
        else:
            lines = body(g.structs[n])
            out.extend([f"struct {n}"] + lines + ["endstruct"])

    def body(items):
        ls = []
        for it in items:
            if it[0] == "const":
                ls.append(f"const {it[1]} {it[2].hex()}")
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                if kind[0] == "bytes":
                    k = "bytes " + ln(kind[1])
                elif kind[0] == "int":
                    k = kind[1]
                else:
                    need(kind[1])
                    k = f"{kind[0]} {kind[1]}"
                ls.append(f"field {n} {k}" + (f" where {ex(wh)}" if wh else ""))
            elif it[0] == "sub":
                need(it[2])
                ls.append(f"sub {it[1]} {it[2]}")
            elif it[0] == "array":
                need(it[2])
                ls.append(f"array {it[1]} {it[2]} {ln(it[3])}")
            else:
                ls.append(f"match ${it[1]}")
                for v, b in it[2]:
                    ls.extend([f"arm {v}"] + body(b) + ["endarm"])
                ls.append("endmatch")
        return ls

    entry = body(g.structs[g.entry])
    return "\n".join(["comic-ir 0", f"module {g.module} {g.version}"] + out + [f"entry {g.entry}"] + entry + ["endentry"]) + "\n"


def ghash(g):
    return hashlib.sha256(canon(g).encode()).hexdigest()


def ev(e, env):
    """Evalua un predicado. Aritmetica u64 verificada: desborde o desplazamiento >= 64 -> ARITH."""
    k = e[0]
    if k == "lit":
        return e[1]
    if k == "ref":
        return env[e[1]]
    if k == "land":
        return ev(e[1], env) and ev(e[2], env)
    if k == "lor":
        return ev(e[1], env) or ev(e[2], env)
    if k == "not":
        return not ev(e[1], env)
    if k == "in":
        x, a, b = ev(e[1], env), ev(e[2], env), ev(e[3], env)
        return a <= x <= b
    a, b = ev(e[1], env), ev(e[2], env)
    if k == "add":
        if a + b > U64:
            raise Fail(ARITH)
        return a + b
    if k == "sub":
        if a < b:
            raise Fail(ARITH)
        return a - b
    if k in ("shl", "shr"):
        if b >= 64:
            raise Fail(ARITH)
        return (a << b) & U64 if k == "shl" else a >> b
    return {"and": a & b, "or": a | b, "xor": a ^ b, "eq": a == b, "ne": a != b, "lt": a < b, "le": a <= b,
            "gt": a > b, "ge": a >= b}[k]


def check_val(g, kind, v):
    if kind == ("int", "bool_u8") and v > 1:
        raise Fail(BOOL)
    if kind[0] == "enum" and v not in [x for _, x in g.enums[kind[1]][1]]:
        raise Fail(ENUM)
    if kind[0] == "bits" and v & padmask(g, kind[1]):
        raise Fail(PAD)


def first_false(e, env):
    """Diagnostico, no normativo: indice del primer conjunto de primer nivel que es falso."""
    cs = []

    def flat(x):
        if x[0] == "land":
            flat(x[1]); flat(x[2])
        else:
            cs.append(x)
    flat(e)
    for i, x in enumerate(cs):
        if not ev(x, env):
            return i
    return len(cs)


def parse(g, b, cap=None):
    """Devuelve (status, err_at, eventos). Evento = (field_id, off, len, val)."""
    if len(b) > g.max:
        return TOOLONG, g.max, []
    st = {"pos": 0, "at": 0}
    evs = []
    parse.why = None  # (field_id, conjunto) del ultimo E_WHERE: solo para huellas de shadow

    def emit(fid, off, ln, val):
        if cap is not None and len(evs) >= cap:
            raise Fail(CAP)
        evs.append((fid, off, ln, val))

    def run(items, env):
        for it in items:
            st["at"] = pos = st["pos"]
            if it[0] == "const":
                if len(it[2]) > len(b) - pos:
                    raise Fail(TRUNC)
                if b[pos:pos + len(it[2])] != it[2]:
                    raise Fail(CONST)
                st["pos"] += len(it[2])
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                if kind[0] == "bytes":
                    ln = kind[1]
                    cnt = ln[1] if ln[0] == "lit" else env[ln[1]]
                    if ln[0] == "ref" and cnt > ln[2]:
                        raise Fail(COUNT)
                    if cnt > len(b) - pos:
                        raise Fail(TRUNC)
                    emit(fid, pos, cnt, 0)
                    st["pos"] += cnt
                else:
                    w, le = PRIMS[base_of(g, kind)]
                    if w > len(b) - pos:
                        raise Fail(TRUNC)
                    v = int.from_bytes(b[pos:pos + w], "little" if le else "big")
                    st["pos"] += w
                    check_val(g, kind, v)
                    env[n] = v
                    if wh is not None and not ev(wh, env):
                        parse.why = (fid, first_false(wh, env))
                        raise Fail(WHERE)
                    emit(fid, pos, w, v)
            elif it[0] == "sub":
                run(g.structs[it[2]], {})
            elif it[0] == "array":
                ln = it[3]
                cnt = ln[1] if ln[0] == "lit" else env[ln[1]]
                if ln[0] == "ref" and cnt > ln[2]:
                    raise Fail(COUNT)
                for _ in range(cnt):
                    run(g.structs[it[2]], {})
            else:
                arm = [body for v, body in it[2] if v == env[it[1]]]
                if not arm:
                    raise Fail(MATCH)
                run(arm[0], env)

    try:
        run(g.structs[g.entry], {})
    except Fail as f:
        return f.st, st["at"], []
    if st["pos"] != len(b):
        return TRAIL, st["pos"], []
    return OK, st["pos"], evs


def serialize(g, evs, src, cap=None):
    """Devuelve (status, bytes). Rechaza toda cinta que no corresponda a un mensaje valido."""
    cap = g.max if cap is None else min(cap, g.max)
    out = bytearray()
    i = [0]

    def nxt(fid):
        if i[0] >= len(evs) or evs[i[0]][0] != fid:
            raise Fail(TAPE)
        i[0] += 1
        return evs[i[0] - 1]

    def put(data):
        if len(data) > cap - len(out):
            raise Fail(CAP)
        out.extend(data)

    def run(items, env):
        for it in items:
            if it[0] == "const":
                put(it[2])
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                e = nxt(fid)
                if kind[0] == "bytes":
                    ln = kind[1]
                    cnt = ln[1] if ln[0] == "lit" else env[ln[1]]
                    if ln[0] == "ref" and cnt > ln[2]:
                        raise Fail(COUNT)
                    if e[2] != cnt or e[3] != 0 or e[1] + e[2] > len(src):
                        raise Fail(TAPE)
                    put(src[e[1]:e[1] + e[2]])
                else:
                    w, le = PRIMS[base_of(g, kind)]
                    v = e[3]
                    if e[2] != w or v >= 1 << (8 * w):
                        raise Fail(TAPE)
                    check_val(g, kind, v)
                    env[n] = v
                    if wh is not None and not ev(wh, env):
                        raise Fail(WHERE)
                    put(v.to_bytes(w, "little" if le else "big"))
            elif it[0] == "sub":
                run(g.structs[it[2]], {})
            elif it[0] == "array":
                ln = it[3]
                cnt = ln[1] if ln[0] == "lit" else env[ln[1]]
                if ln[0] == "ref" and cnt > ln[2]:
                    raise Fail(COUNT)
                for _ in range(cnt):
                    run(g.structs[it[2]], {})
            else:
                arm = [body for v, body in it[2] if v == env[it[1]]]
                if not arm:
                    raise Fail(MATCH)
                run(arm[0], env)

    try:
        run(g.structs[g.entry], {})
    except Fail as f:
        return f.st, b""
    if i[0] != len(evs):
        return TAPE, b""
    return OK, bytes(out)


def lits(e, acc):
    if e[0] == "lit":
        acc.add(e[1])
    elif e[0] != "ref":
        for x in e[1:]:
            lits(x, acc)
    return acc


def refs_of(e):
    if e[0] == "ref":
        return {e[1]}
    if e[0] == "lit":
        return set()
    return set().union(*[refs_of(x) for x in e[1:]])


def gen(g, rng, big=False):
    """Genera un mensaje valido al azar: muestreo con rechazo sobre los predicados, mas una
    reparacion hacia atras para igualdades con un campo anterior (p. ej. length == bc + 7): se
    reescribe el campo anterior y el mensaje completo se valida al final con parse()."""
    buf = bytearray()

    def repair(wh, env, offs, n):
        cs = []

        def flat(x):
            if x[0] == "land":
                flat(x[1]); flat(x[2])
            else:
                cs.append(x)
        flat(wh)
        for x in cs:
            try:
                if ev(x, env):
                    continue
                if x[0] != "eq":
                    return False
                for a, b in ((x[1], x[2]), (x[2], x[1])):
                    if a[0] == "ref" and a[1] != n and a[1] in offs:
                        v = ev(b, env)
                        off, w, le = offs[a[1]]
                        if v >= 1 << (8 * w):
                            return False
                        env[a[1]] = v
                        buf[off:off + w] = v.to_bytes(w, "little" if le else "big")
                        break
                else:
                    return False
            except Fail:
                return False
        try:
            return bool(ev(wh, env))
        except Fail:
            return False

    def run(items, env, offs):
        arms = {it[1]: [v for v, _ in it[2]] for it in items if it[0] == "match"}
        lens = {}
        for it in items:
            if it[0] == "field" and it[3][0] == "bytes" and it[3][1][0] == "ref":
                lens[it[3][1][1]] = it[3][1][2]
            if it[0] == "array" and it[3][0] == "ref":
                lens[it[3][1]] = it[3][2]
        for it in items:
            if it[0] == "const":
                buf.extend(it[2])
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                if kind[0] == "bytes":
                    ln = kind[1]
                    cnt = ln[1] if ln[0] == "lit" else env[ln[1]]
                    buf.extend(rng.randbytes(cnt) if rng.random() < 0.7 else bytes(cnt))
                    continue
                w, le = PRIMS[base_of(g, kind)]
                lo, hi = interval(g, n, kind, wh)
                ls = sorted(lits(wh, set())) if wh else []
                pool = [lo, hi, lo + 1, hi - 1] + ls + list(env.values())
                pool += [x + d for x in env.values() for d in [1, 2, 1000] + ls]
                if kind[0] == "enum":
                    pool = [v for _, v in g.enums[kind[1]][1]]
                if n in arms:
                    pool = arms[n]
                forced = []  # igualdades campo == expresion sobre campos ya leidos
                cs = []

                def flat(x):
                    if x[0] == "land":
                        flat(x[1]); flat(x[2])
                    else:
                        cs.append(x)
                if wh is not None:
                    flat(wh)
                for x in cs:
                    for a_, b_ in ((x[1], x[2]), (x[2], x[1])) if x[0] == "eq" else ():
                        if a_ == ("ref", n) and n not in refs_of(b_):
                            try:
                                forced.append(ev(b_, env))
                            except (Fail, KeyError):
                                pass
                for t in range(400):
                    r = rng.random()
                    if t < len(forced):
                        v = forced[t]
                    elif n in lens and not big:
                        v = lo + rng.randrange(0, 6) if r < 0.8 else rng.choice([lo, min(hi, lens[n])])
                    elif r < 0.5 or n in arms or kind[0] == "enum":
                        v = rng.choice(pool)
                    else:
                        v = rng.randint(lo, max(lo, min(hi, lens.get(n, hi))))
                    if not 0 <= v < 1 << (8 * w) or (n in lens and v > lens[n]):
                        continue
                    try:
                        check_val(g, kind, v)
                        env[n] = v
                        if wh is None or ev(wh, env):
                            break
                    except Fail:
                        continue
                    saved = (dict(env), bytes(buf))
                    if repair(wh, env, offs, n):
                        break
                    env.clear(); env.update(saved[0]); buf[:] = saved[1]
                else:
                    raise CompileError(f"no pude generar un valor valido para '{n}'")
                offs[n] = (len(buf), w, le)
                buf.extend(v.to_bytes(w, "little" if le else "big"))
            elif it[0] == "sub":
                run(g.structs[it[2]], {}, {})
            elif it[0] == "array":
                ln = it[3]
                for _ in range(ln[1] if ln[0] == "lit" else env[ln[1]]):
                    run(g.structs[it[2]], {}, {})
            else:
                run(dict(it[2])[env[it[1]]], env, offs)
    for _ in range(400):
        del buf[:]
        try:
            run(g.structs[g.entry], {}, {})
        except CompileError:
            continue
        if parse(g, bytes(buf))[0] == OK:
            return bytes(buf)
    raise CompileError("no pude generar un mensaje valido")


def prefix(g):
    return g.module.replace(".", "_") + f"_v{g.version}"


def main():
    if len(sys.argv) != 3:
        sys.exit("uso: comic.py check|canon|hash|emit-c|emit-rust|emit-cvm|emit-cvm1 ARCHIVO.comic")
    cmd, path = sys.argv[1], sys.argv[2]
    try:
        g = load(open(path, encoding="utf-8").read())
        if cmd == "canon":
            sys.stdout.write(canon(g))
        elif cmd == "hash":
            print(ghash(g))
        elif cmd == "prefix":
            print(prefix(g))
        elif cmd == "check":
            print(f"ok {g.module} v{g.version} entry={g.entry} bytes={g.min}..{g.max} eventos<={g.ev_max} "
                  f"profundidad={g.depth} campos={len(g.fields)} hash={ghash(g)}")
        elif cmd == "emit-cvm1":  # contenedor binario CVM1 (v0.2), por stdout
            import importlib
            sys.stdout.buffer.write(importlib.import_module("emit_cvm").emit_bin(g))
        elif cmd in ("emit-c", "emit-rust", "emit-cvm"):
            import importlib
            sys.stdout.write(importlib.import_module(cmd.replace("-", "_")).emit(g))
        else:
            sys.exit(f"orden desconocida '{cmd}'")
    except Exception as e:
        if type(e).__name__ not in ("CompileError", "CvmUnsupported"):
            raise
        sys.exit(f"comic: {path}: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
