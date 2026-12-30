"""Backend comic-vm (bytecode CVM1 del hilo mas JMP_IF_CMP de v0.1). Emite las cuatro tablas del
programa como modulo Rust para alimentar el verificador y el interprete de cvm/mod.rs.

Los predicados se pasan a forma normal negada y se bajan con saltos condicionales hacia adelante.
Se rechaza con CvmUnsupported, con el motivo, lo que no entra en la maquina:
  - mas de 12 campos enteros referenciados por otros items de un mismo contrato (16 registros);
  - expresiones que necesitan mas de 3 temporales; lazos con cota mayor que 1024.
"""
from comic import PRIMS, CompileError, base_of, padmask, ghash, ev, Fail

OPS = {"add": 0, "sub": 1, "and": 2, "or": 3, "xor": 4, "shl": 5, "shr": 6}
CMPS = {"eq": 0, "ne": 1, "lt": 2, "le": 3, "gt": 4, "ge": 5}
FLIP = {"eq": "eq", "ne": "ne", "lt": "gt", "le": "ge", "gt": "lt", "ge": "le"}
NEG = {"eq": "ne", "ne": "eq", "lt": "ge", "le": "gt", "gt": "le", "ge": "lt"}
SCRATCH, TEMPS, NREGS = 15, (12, 13, 14), 12
MNEMO = {1: "EXPECT_BYTES", 2: "READ_UINT", 3: "SKIP_FIXED", 4: "SKIP_REG", 5: "CHECK_MASK_EQ", 6: "CHECK_RANGE",
         7: "ALU_CHECKED", 8: "CMP_FAIL", 9: "MATCH_JUMP", 10: "LOOP_BEGIN", 11: "LOOP_END", 12: "ASSERT_EOF", 13: "JMP_IF_CMP"}


class CvmUnsupported(CompileError):
    pass


def insn(op, a=0, b=0, c=0):
    if not (0 <= a < 256 and 0 <= b < 65536 and 0 <= c < 1 << 32):
        raise CvmUnsupported(f"un operando no entra en la instruccion (op {op}, a {a}, b {b}, c {c})")
    return op | a << 8 | b << 16 | c << 32


def fold(e):
    """Reduce subarboles constantes."""
    if e[0] in ("lit", "ref"):
        return e
    xs = [fold(x) for x in e[1:]]
    if all(x[0] == "lit" for x in xs) and e[0] in OPS:
        try:
            return ("lit", ev((e[0],) + tuple(xs), {}))
        except Fail:
            raise CvmUnsupported("aritmetica constante que desborda")
    return (e[0],) + tuple(xs)


def refs(e, acc):
    if e[0] == "ref":
        acc.add(e[1])
    elif e[0] != "lit":
        for x in e[1:]:
            refs(x, acc)
    return acc


class Asm:
    def __init__(self, g):
        self.g, self.code, self.imm, self.jumps, self.consts = g, [], [], [], bytearray()
        self.nreg = 0

    def k(self, v):
        if v not in self.imm:
            self.imm.append(v)
        if len(self.imm) > 512:
            raise CvmUnsupported("mas de 512 constantes")
        return self.imm.index(v)

    def emit(self, *a):
        self.code.append(insn(*a))
        return len(self.code) - 1

    def table(self, reg, values):
        """MATCH_JUMP en modo tabla; devuelve los indices de las entradas para completar destinos."""
        if len(values) > 64:
            raise CvmUnsupported(f"tabla de saltos de {len(values)} entradas (maximo 64)")
        base = len(self.jumps)
        self.jumps += [[v, None] for v in sorted(values)]
        self.emit(9, reg, len(values), base)
        return {v: base + i for i, v in enumerate(sorted(values))}

    def jump_fwd(self):
        return self.emit(9, 0x10, 0, 0)

    def patch_jump(self, pc, target):
        self.code[pc] = insn(9, 0x10, target, 0)

    # ---- structs ----
    def body(self, items, regs):
        g = self.g
        used = set()
        for it in items:
            pass
        regs = dict(regs)

        def referenced(name, items):
            for it in items:
                if it[0] == "field":
                    if it[3][0] == "bytes" and it[3][1][0] == "ref" and it[3][1][1] == name:
                        return True
                    if it[4] is not None and it[1] != name and name in refs(it[4], set()):
                        return True
                elif it[0] == "array" and it[3][0] == "ref" and it[3][1] == name:
                    return True
                elif it[0] == "match":
                    if it[1] == name or any(referenced(name, b) for _, b in it[2]):
                        return True
            return False

        for idx, it in enumerate(items):
            if it[0] == "const":
                off = len(self.consts)
                self.consts += it[2]
                self.emit(1, 0, len(it[2]), off)
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                if kind[0] == "bytes":
                    ln = kind[1]
                    if ln[0] == "lit":
                        self.emit(3, 0, 0, ln[1])
                    else:
                        if ln[2] == 0:
                            raise CvmUnsupported("SKIP_REG exige max >= 1")
                        self.emit(4, regs[ln[1]], fid, ln[2])
                    continue
                if referenced(n, items[idx + 1:]):
                    if self.nreg >= NREGS:
                        raise CvmUnsupported("mas de 12 campos enteros referenciados (16 registros)")
                    r = self.nreg
                    self.nreg += 1
                else:
                    r = SCRATCH
                regs[n] = r
                w, le = PRIMS[base_of(g, kind)]
                self.emit(2, r | {1: 0, 2: 1, 4: 2, 8: 3}[w] << 4 | (0 if le or w == 1 else 1) << 6)
                if kind == ("int", "bool_u8"):
                    self.emit(6, r, fid, self.k(1) << 16 | self.k(0))
                elif kind[0] == "enum":
                    t = self.table(r, [v for _, v in g.enums[kind[1]][1]])
                    for i in t.values():
                        self.jumps[i][1] = len(self.code)
                elif kind[0] == "bits" and padmask(g, kind[1]):
                    self.emit(5, r, fid, self.k(0) << 16 | self.k(padmask(g, kind[1])))
                if wh is not None:
                    self.ntemp = 0
                    self.must(nnf(fold(wh)), regs, fid, kind)
            elif it[0] == "sub":
                self.body(g.structs[it[2]], {})
            elif it[0] == "array":
                ln = it[3]
                if ln[0] == "lit":
                    for _ in range(ln[1]):
                        self.body(g.structs[it[2]], {})
                else:
                    if not 1 <= ln[2] <= 1024:
                        raise CvmUnsupported("LOOP_BEGIN exige una cota entre 1 y 1024")
                    begin = self.emit(10, regs[ln[1]], 0, ln[2])
                    self.body(g.structs[it[2]], {})
                    end = self.emit(11, 0, begin + 1, 0)
                    self.code[begin] = insn(10, regs[ln[1]], end, ln[2])
            else:
                t = self.table(regs[it[1]], [v for v, _ in it[2]])
                pend = []
                for i, (v, b) in enumerate(it[2]):
                    self.jumps[t[v]][1] = len(self.code)
                    save = self.nreg
                    self.body(b, regs)
                    self.nreg = save
                    if i != len(it[2]) - 1:
                        pend.append(self.jump_fwd())
                for pc in pend:
                    self.patch_jump(pc, len(self.code))
            if len(self.code) > 510:
                raise CvmUnsupported("mas de 512 instrucciones")

    # ---- predicados ----
    def val(self, e, regs, fid):
        if e[0] == "ref":
            return regs[e[1]]
        if e[0] == "lit":
            raise CvmUnsupported("no hay instruccion para cargar una constante en un registro")
        op, x, y = e
        if op not in OPS:
            raise CvmUnsupported("valor booleano usado como entero")
        if x[0] == "lit" and op in ("add", "and", "or", "xor"):
            x, y = y, x
        if x[0] == "lit":  # no hay carga de inmediato: t = y ^ y; t = t + literal
            ry = self.val(y, regs, fid)
            if self.ntemp >= len(TEMPS):
                raise CvmUnsupported("expresion demasiado profunda para 3 temporales")
            rx = TEMPS[self.ntemp]
            self.ntemp += 1
            self.emit(7, rx | ry << 4, OPS["xor"] | ry << 4, fid << 16)
            self.emit(7, rx | rx << 4, OPS["add"] | 1 << 8, fid << 16 | self.k(x[1]))
        else:
            rx = self.val(x, regs, fid)
            ry = None if y[0] == "lit" else self.val(y, regs, fid)
        if self.ntemp >= len(TEMPS):
            raise CvmUnsupported("expresion demasiado profunda para 3 temporales")
        dst = TEMPS[self.ntemp]
        self.ntemp += 1
        if ry is None:
            self.emit(7, dst | rx << 4, OPS[op] | 1 << 8, fid << 16 | self.k(y[1]))
        else:
            self.emit(7, dst | rx << 4, OPS[op] | ry << 4, fid << 16)
        return dst

    # ---- booleanos: NNF + saltos condicionales hacia adelante (JMP_IF_CMP, v0.1) ----
    def leaf(self, k, a, b, regs, fid):
        """Deja listos los operandos de una comparacion; devuelve (campo a, campo b, campo c)."""
        if a[0] == "lit" and b[0] == "lit":
            raise CvmUnsupported("comparacion entre constantes dentro de un predicado")
        if a[0] == "lit":
            a, b, k = b, a, FLIP[k]
        ra = self.val(a, regs, fid)
        if b[0] == "lit":
            return ra, CMPS[k] | 1 << 3, self.k(b[1])
        return ra | self.val(b, regs, fid) << 4, CMPS[k], 0

    def jcmp(self, k, a, b, regs, fid, label):
        save = self.ntemp
        fa, fb, fc = self.leaf(k, a, b, regs, fid)
        self.ntemp = save
        label.append(self.emit(13, fa, fb, fc))

    def bind(self, label):
        t = len(self.code)
        if t > 4095:
            raise CvmUnsupported("destino de salto fuera de 12 bits")
        for pc in label:
            self.code[pc] |= t << 20

    def operands(self, e, regs, fid):
        """Evalua x, lo, hi de un `in` antes de cualquier salto: la referencia los evalua siempre."""
        out = []
        for x in e[1:]:
            out.append(x if x[0] == "lit" else ("reg", self.val(x, regs, fid)))
        return out

    def jt(self, e, regs, fid, label):
        """Salta a label si e es verdadero; si es falso sigue de largo."""
        k = e[0]
        if k == "lor":
            self.jt(e[1], regs, fid, label)
            self.jt(e[2], regs, fid, label)
        elif k == "land":
            f = []
            self.jt(nnf(e[1], True), regs, fid, f)
            self.jt(e[2], regs, fid, label)
            self.bind(f)
        elif k in CMPS:
            self.jcmp(k, e[1], e[2], regs, fid, label)
        elif k in ("in", "nin"):
            save = self.ntemp
            x, lo, hi = self.operands(e, regs, fid)
            regs2 = dict(regs)
            ex = [("ref", f"${i}") if o[0] == "reg" else o for i, o in enumerate((x, lo, hi))]
            for i, o in enumerate((x, lo, hi)):
                if o[0] == "reg":
                    regs2[f"${i}"] = o[1]
            if k == "nin":
                self.jcmp("lt", ex[0], ex[1], regs2, fid, label)
                self.jcmp("gt", ex[0], ex[2], regs2, fid, label)
            else:
                f = []
                self.jcmp("lt", ex[0], ex[1], regs2, fid, f)
                self.jcmp("le", ex[0], ex[2], regs2, fid, label)
                self.bind(f)
            self.ntemp = save
        else:
            raise CvmUnsupported(f"predicado no soportado: {k}")

    def must(self, e, regs, fid, kind):
        k = e[0]
        if k == "land":
            self.must(e[1], regs, fid, kind)
            self.must(e[2], regs, fid, kind)
        elif k == "lor":
            ok = []
            self.jt(e[1], regs, fid, ok)
            self.must(e[2], regs, fid, kind)
            self.bind(ok)
        elif k in CMPS:
            if e[1][0] == "lit" and e[2][0] == "lit":
                if not ev(e, {}):
                    raise CvmUnsupported("predicado constante falso")
                return
            save = self.ntemp
            fa, fb, fc = self.leaf(k, e[1], e[2], regs, fid)
            self.ntemp = save
            self.emit(8, fa, fb, fid << 16 | fc)
        elif k == "in":
            if e[2][0] == "lit" and e[3][0] == "lit" and e[2][1] <= e[3][1] and e[1][0] != "lit":
                save = self.ntemp
                self.emit(6, self.val(e[1], regs, fid), fid, self.k(e[3][1]) << 16 | self.k(e[2][1]))
                self.ntemp = save
            else:
                self.must(("ge", e[1], e[2]), regs, fid, kind)
                self.must(("le", e[1], e[3]), regs, fid, kind)
        elif k == "nin":
            ok = []
            self.jt(e, regs, fid, ok)
            # ninguna de las dos comparaciones fue verdadera: el valor esta dentro del rango prohibido
            r = self.val(e[1], regs, fid) if e[1][0] != "lit" else None
            if r is None:
                raise CvmUnsupported("rango negado sobre una constante")
            self.emit(8, r | r << 4, CMPS["ne"], fid << 16)  # r != r: falla siempre
            self.bind(ok)
        else:
            raise CvmUnsupported(f"predicado no soportado: {k}")


def nnf(e, neg=False):
    """Forma normal negada: empuja ! hasta las hojas. Conserva el orden de evaluacion."""
    k = e[0]
    if k == "not":
        return nnf(e[1], not neg)
    if k in ("land", "lor"):
        k2 = k if not neg else ("lor" if k == "land" else "land")
        return (k2, nnf(e[1], neg), nnf(e[2], neg))
    if k in CMPS:
        return (NEG[k] if neg else k, e[1], e[2])
    if k in ("in", "nin"):
        return (("nin" if k == "in" else "in") if neg else k, e[1], e[2], e[3])
    raise CvmUnsupported(f"predicado no soportado: {k}")


def kinds_of(g):
    out = {}

    def walk(items):
        for it in items:
            if it[0] == "field" and it[3][0] != "bytes":
                out[it[1]] = it[3]
            elif it[0] == "match":
                for _, b in it[2]:
                    walk(b)
    for b in g.structs.values():
        walk(b)
    return out


def assemble(g):
    a = Asm(g)
    a.kinds = kinds_of(g)  # los nombres pueden repetirse entre structs; solo se usa para dominios
    a.body(g.structs[g.entry], {})
    a.emit(12)
    return a


def emit(g):
    a = assemble(g)
    dis = []
    for pc, i in enumerate(a.code):
        dis.append(f"//   {pc:3d}: {MNEMO[i & 255]:14s} a=0x{(i >> 8) & 255:02x} b={(i >> 16) & 65535} c=0x{i >> 32:x}")
    o = [f"// GENERADO por comic v0 (backend comic-vm). No editar.\n// modulo: {g.module} v{g.version}, entrypoint {g.entry}",
         f"// grammar_hash (SHA-256 de la IR canonica): {ghash(g)}"] + dis + [
         f"pub const MIN_BYTES: usize = {g.min};", f"pub const MAX_BYTES: usize = {g.max};",
         f"pub static CODE: [u64; {len(a.code)}] = [{', '.join(hex(x) for x in a.code)}];",
         f"pub static IMM: [u64; {len(a.imm)}] = [{', '.join(str(x) for x in a.imm)}];",
         f"pub static JUMPS: [(u64, u16); {len(a.jumps)}] = [{', '.join(f'({v}, {t})' for v, t in a.jumps)}];",
         f"pub static CONSTS: [u8; {len(a.consts)}] = [{', '.join(str(x) for x in a.consts)}];"]
    return "\n".join(o) + "\n"


# ---- v0.2: contenedor binario CVM1 ----
MAX_TOTAL_STEPS = 16384


def step_bound(code, jumps):
    """Cota de pasos del programa, calculada aca de forma independiente de verify() (cvm/mod.rs).
    El cargador exige verified.max_steps <= declared_max_steps; las pruebas exigen igualdad."""
    n = len(code)
    steps, stack, top = [None] * n, [], 0

    def prop(d, st):
        steps[d] = st if steps[d] is None else max(steps[d], st)
    steps[0] = 0
    for pc, i in enumerate(code):
        op, a, b, c = i & 255, (i >> 8) & 255, (i >> 16) & 0xFFFF, i >> 32
        cur = steps[pc]
        ft = True
        if op == 13:
            prop(b >> 4, cur + 1)
        elif op == 9:
            ft = False
            for t in ([b] if (a >> 4) & 1 else [t for _, t in jumps[c:c + b]]):
                prop(t, cur + 1)
        elif op == 10:
            stack.append((cur, c))
            prop(b + 1, cur + 1)
            prop(pc + 1, 0)
            ft = False
        elif op == 11:
            entry, bound = stack.pop()
            prop(pc + 1, entry + 1 + (cur + 1) * bound)
            ft = False
        elif op == 12:
            top = max(top, cur + 1)
            ft = False
        if ft:
            prop(pc + 1, cur + 1)
    return top


def pool_unused(code, n_imm, n_jump, n_const):
    """Entradas de los pools que ninguna instruccion referencia (v0.3: cvm_load las rechaza).
    Calculo independiente del de vm_verify.rs."""
    imm, jmp, con = set(), set(), set()
    for i in code:
        op, a, b, c = i & 255, (i >> 8) & 255, (i >> 16) & 0xFFFF, i >> 32
        if op == 1:
            con.update(range(c, c + b))
        elif op in (5, 6):
            imm.update((c & 0xFFFF, c >> 16))
        elif op == 7 and (b >> 8) & 1:
            imm.add(c & 0xFFFF)
        elif op in (8, 13) and (b >> 3) & 1:
            imm.add(c & 0xFFFF)
        elif op == 9 and not (a >> 4) & 1:
            jmp.update(range(c, c + b))
    return ([("imm", k) for k in range(n_imm) if k not in imm] + [("jump", k) for k in range(n_jump) if k not in jmp]
            + [("const", k) for k in range(n_const) if k not in con])


def emit_bin(g):
    """Contenedor CVM1: cabecera de 64 bytes little-endian + code + imm_pool + jump_table + const_pool."""
    import struct
    a = assemble(g)
    st = step_bound(a.code, a.jumps)
    if not (1 <= len(a.code) <= 512 and len(a.imm) <= 512 and len(a.jumps) <= 256 and len(a.consts) <= 1024 and st <= MAX_TOTAL_STEPS and g.max <= 1 << 30):
        raise CvmUnsupported("el programa no entra en los topes del contenedor CVM1")
    dead = pool_unused(a.code, len(a.imm), len(a.jumps), len(a.consts))
    if dead:
        raise CvmUnsupported(f"contenedor no canonico: entradas sin referenciar {dead}")
    h = b"CVM1" + struct.pack("<BBHHHIIIII", 1, 0, len(a.code), len(a.imm), len(a.jumps), len(a.consts), g.min, g.max, st, 0) + bytes.fromhex(ghash(g))
    assert len(h) == 64
    return (h + b"".join(struct.pack("<Q", x) for x in a.code) + b"".join(struct.pack("<Q", x) for x in a.imm)
            + b"".join(struct.pack("<QH6x", v, t) for v, t in a.jumps) + bytes(a.consts))
