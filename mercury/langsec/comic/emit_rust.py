"""Backend Rust de comic v0. El modulo generado no usa std ni alloc ni unsafe; se incluye con
include!() dentro de un mod. No usa el interprete de referencia."""
from comic import PRIMS, base_of, padmask, ghash

RT = r'''
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Ev { pub id: u16, pub off: u32, pub len: u32, pub val: u64 }
pub const OK: u8 = 0; pub const E_TRUNC: u8 = 1; pub const E_TRAIL: u8 = 2; pub const E_CONST: u8 = 3;
pub const E_ENUM: u8 = 4; pub const E_PAD: u8 = 5; pub const E_BOOL: u8 = 6; pub const E_WHERE: u8 = 7;
pub const E_ARITH: u8 = 8; pub const E_MATCH: u8 = 9; pub const E_COUNT: u8 = 10; pub const E_TOOLONG: u8 = 11;
pub const E_CAP: u8 = 12; pub const E_TAPE: u8 = 13;

struct Rd<'a, 'b> { b: &'a [u8], pos: usize, at: usize, ev: &'b mut [Ev], n: usize, emit: bool }
impl<'a, 'b> Rd<'a, 'b> {
    fn int(&mut self, w: usize, le: bool) -> Result<u64, u8> {
        let s = self.b.get(self.pos..).and_then(|r| r.get(..w)).ok_or(E_TRUNC)?;
        let mut x = 0u64;
        for (i, y) in s.iter().enumerate() {
            x |= (*y as u64) << (8 * if le { i } else { w - 1 - i });
        }
        self.pos += w;
        Ok(x)
    }
    fn konst(&mut self, k: &[u8]) -> Result<(), u8> {
        let s = self.b.get(self.pos..).and_then(|r| r.get(..k.len())).ok_or(E_TRUNC)?;
        if s != k { return Err(E_CONST); }
        self.pos += k.len();
        Ok(())
    }
    fn emit(&mut self, id: u16, off: usize, len: usize, val: u64) -> Result<(), u8> {
        if !self.emit { return Ok(()); }
        let e = self.ev.get_mut(self.n).ok_or(E_CAP)?;
        *e = Ev { id, off: off as u32, len: len as u32, val };
        self.n += 1;
        Ok(())
    }
    fn bytes(&mut self, id: u16, n: u64) -> Result<(), u8> {
        if n > (self.b.len() - self.pos) as u64 { return Err(E_TRUNC); }
        self.emit(id, self.pos, n as usize, 0)?;
        self.pos += n as usize;
        Ok(())
    }
}
struct Wr<'a> { ev: &'a [Ev], i: usize, src: &'a [u8], out: &'a mut [u8], pos: usize }
impl<'a> Wr<'a> {
    fn next(&mut self, id: u16) -> Result<Ev, u8> {
        let e = *self.ev.get(self.i).ok_or(E_TAPE)?;
        if e.id != id { return Err(E_TAPE); }
        self.i += 1;
        Ok(e)
    }
    fn put(&mut self, w: usize, le: bool, v: u64) -> Result<(), u8> {
        let d = self.out.get_mut(self.pos..).and_then(|r| r.get_mut(..w)).ok_or(E_CAP)?;
        for (i, y) in d.iter_mut().enumerate() {
            *y = (v >> (8 * if le { i } else { w - 1 - i })) as u8;
        }
        self.pos += w;
        Ok(())
    }
    fn put_const(&mut self, k: &[u8]) -> Result<(), u8> {
        let d = self.out.get_mut(self.pos..).and_then(|r| r.get_mut(..k.len())).ok_or(E_CAP)?;
        d.copy_from_slice(k);
        self.pos += k.len();
        Ok(())
    }
    fn put_bytes(&mut self, e: Ev, n: u64) -> Result<(), u8> {
        if e.len as u64 != n || e.val != 0 { return Err(E_TAPE); }
        let s = self.src.get(e.off as usize..).and_then(|r| r.get(..e.len as usize)).ok_or(E_TAPE)?;
        let d = self.out.get_mut(self.pos..).and_then(|r| r.get_mut(..s.len())).ok_or(E_CAP)?;
        d.copy_from_slice(s);
        self.pos += s.len();
        Ok(())
    }
}
fn ck_add(a: u64, b: u64) -> Result<u64, u8> { a.checked_add(b).ok_or(E_ARITH) }
fn ck_sub(a: u64, b: u64) -> Result<u64, u8> { a.checked_sub(b).ok_or(E_ARITH) }
fn ck_shl(a: u64, b: u64) -> Result<u64, u8> { if b >= 64 { Err(E_ARITH) } else { Ok(a << b) } }
fn ck_shr(a: u64, b: u64) -> Result<u64, u8> { if b >= 64 { Err(E_ARITH) } else { Ok(a >> b) } }
fn within(x: u64, a: u64, b: u64) -> bool { a <= x && x <= b }
'''

BIN = {"and": "&", "or": "|", "xor": "^", "eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def ex(e):
    k = e[0]
    if k == "lit":
        return f"{e[1]}u64"
    if k == "ref":
        return "v_" + e[1]
    if k in ("add", "sub", "shl", "shr"):
        return f"ck_{k}({arg(e[1])}, {arg(e[2])})?"
    if k == "in":
        return f"within({arg(e[1])}, {arg(e[2])}, {arg(e[3])})"
    if k == "not":
        return f"(!{ex(e[1])})"
    if k in ("land", "lor"):
        return f"({ex(e[1])} {'&&' if k == 'land' else '||'} {ex(e[2])})"
    return f"({ex(e[1])} {BIN[k]} {ex(e[2])})"


def arg(e):
    """Argumento de funcion: sin los parentesis exteriores (rustc -D warnings los rechaza)."""
    s = ex(e)
    return s[1:-1] if e[0] in BIN or e[0] in ("land", "lor", "not") else s


def emit(g):
    h = ghash(g)
    o = [f"// GENERADO por comic v0. No editar.\n// modulo: {g.module} v{g.version}, entrypoint {g.entry}\n"
         f"// grammar_hash (SHA-256 de la IR canonica): {h}",
         f"pub const GRAMMAR_HASH: [u8; 32] = [{', '.join('0x' + h[i:i + 2] for i in range(0, 64, 2))}];",
         f"pub const MIN_BYTES: usize = {g.min};", f"pub const MAX_BYTES: usize = {g.max};",
         f"pub const EV_MAX: usize = {g.ev_max};", f"pub const DEPTH: usize = {g.depth};"]
    o += [f"pub const F_{n.upper()}: u16 = {i};" for i, n in enumerate(g.fields)] + [RT]

    def checks(kind, v):
        if kind == ("int", "bool_u8"):
            return [f"if {v} > 1 {{ return Err(E_BOOL); }}"]
        if kind[0] == "enum":
            return [f"match {v} {{ {' | '.join(str(x) for _, x in g.enums[kind[1]][1])} => {{}} _ => return Err(E_ENUM) }}"]
        if kind[0] == "bits" and padmask(g, kind[1]):
            return [f"if {v} & {padmask(g, kind[1])}u64 != 0 {{ return Err(E_PAD); }}"]
        return []

    def count(ln):
        if ln[0] == "lit":
            return f"{ln[1]}u64", []
        return "v_" + ln[1], [f"if v_{ln[1]} > {ln[2]}u64 {{ return Err(E_COUNT); }}"]

    def body(items, rd, ind):
        ls = []
        x = "c" if rd else "w"
        for it in items:
            if rd:
                ls.append("c.at = c.pos;")
            if it[0] == "const":
                k = "&[" + ", ".join(str(b) for b in it[2]) + "]"
                ls.append(f"c.konst({k})?;" if rd else f"w.put_const({k})?;")
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                idn = f"F_{n.upper()}"
                if kind[0] == "bytes":
                    cnt, chk = count(kind[1])
                    if rd:
                        ls += chk + [f"c.bytes({idn}, {cnt})?;"]
                    else:
                        ls += [f"let e = w.next({idn})?;"] + chk + [f"w.put_bytes(e, {cnt})?;"]
                else:
                    w, le = PRIMS[base_of(g, kind)]
                    v = "v_" + n
                    b = "true" if le else "false"
                    if rd:
                        ls.append(f"let {v}: u64 = c.int({w}, {b})?;")
                    else:
                        ls.append(f"let e = w.next({idn})?;")
                        ls.append(f"let {v}: u64 = e.val;")
                        ls.append(f"if e.len != {w}{f' || {v} >> {8 * w} != 0' if w < 8 else ''} {{ return Err(E_TAPE); }}")
                    ls += checks(kind, v)
                    if wh:
                        ls.append(f"if !{ex(wh)} {{ return Err(E_WHERE); }}")
                    ls.append(f"c.emit({idn}, c.at, {w}, {v})?;" if rd else f"w.put({w}, {b}, {v})?;")
            elif it[0] == "sub":
                ls.append(f"{'r' if rd else 'w'}_{it[2].lower()}({x})?;")
            elif it[0] == "array":
                cnt, chk = count(it[3])
                ls += chk + [f"for _ in 0..{cnt} {{ {'r' if rd else 'w'}_{it[2].lower()}({x})?; }}"]
            else:
                ls.append(f"match v_{it[1]} {{")
                for v, b in it[2]:
                    ls.append(f"    {v} => {{")
                    ls += body(b, rd, "        ")
                    ls.append("    }")
                ls.append("    _ => return Err(E_MATCH),")
                ls.append("}")
        return [ind + l for l in ls]

    for n, items in g.structs.items():
        o.append(f"fn r_{n.lower()}(c: &mut Rd) -> Result<(), u8> {{\n" + "\n".join(body(items, True, "    ")) + "\n    Ok(())\n}")
        o.append(f"fn w_{n.lower()}(w: &mut Wr) -> Result<(), u8> {{\n" + "\n".join(body(items, False, "    ")) + "\n    Ok(())\n}")
    e = g.entry.lower()
    o.append(f'''
fn run(b: &[u8], ev: &mut [Ev], emit: bool) -> Result<usize, (u8, usize)> {{
    if b.len() > MAX_BYTES {{ return Err((E_TOOLONG, MAX_BYTES)); }}
    let mut c = Rd {{ b, pos: 0, at: 0, ev, n: 0, emit }};
    if let Err(s) = r_{e}(&mut c) {{ return Err((s, c.at)); }}
    if c.pos != b.len() {{ return Err((E_TRAIL, c.pos)); }}
    Ok(c.n)
}}
/// Analiza el buffer completo y deja la cinta de eventos en ev. Err = (status, err_at).
pub fn parse(b: &[u8], ev: &mut [Ev]) -> Result<usize, (u8, usize)> {{ run(b, ev, true) }}
/// Solo decide aceptar o rechazar.
pub fn validate(b: &[u8]) -> Result<(), (u8, usize)> {{ run(b, &mut [], false).map(|_| ()) }}
/// Serializa la cinta. Los eventos de bytes apuntan a src. Rechaza toda cinta invalida.
pub fn encode(ev: &[Ev], src: &[u8], out: &mut [u8]) -> Result<usize, u8> {{
    let cap = if out.len() > MAX_BYTES {{ MAX_BYTES }} else {{ out.len() }};
    let mut w = Wr {{ ev, i: 0, src, out: &mut out[..cap], pos: 0 }};
    w_{e}(&mut w)?;
    if w.i != ev.len() {{ return Err(E_TAPE); }}
    Ok(w.pos)
}}''')
    return "\n".join(o) + "\n"
