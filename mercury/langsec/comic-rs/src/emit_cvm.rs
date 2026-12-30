// Backend comic-vm: ensambla el programa (code, imm_pool, jump_table, const_pool) y lo entrega como
// tablas Rust (`emit`) o como contenedor binario CVM1 (`emit_bin`).
// Los predicados pasan a forma normal negada y bajan con JMP_IF_CMP, siempre hacia adelante.
// La cota de pasos y la canonicidad de los pools se calculan aca, sin usar cvm/vm_verify.rs.
use crate::ast::*;
use crate::canon::{hash_bytes, hash_hex};

const SCRATCH: u8 = 15;
const TEMPS: [u8; 3] = [12, 13, 14];
const NREGS: u8 = 12;
const MAX_TOTAL_STEPS: u64 = 16384;
const MNEMO: [&str; 14] = [
    "?",
    "EXPECT_BYTES",
    "READ_UINT",
    "SKIP_FIXED",
    "SKIP_REG",
    "CHECK_MASK_EQ",
    "CHECK_RANGE",
    "ALU_CHECKED",
    "CMP_FAIL",
    "MATCH_JUMP",
    "LOOP_BEGIN",
    "LOOP_END",
    "ASSERT_EOF",
    "JMP_IF_CMP",
];

type R<T> = Result<T, String>;

fn unsupported<T>(m: impl AsRef<str>) -> R<T> {
    Err(m.as_ref().to_string())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Cmp {
    fn code(self) -> u64 {
        self as u64
    }
    /// La misma comparacion con los operandos intercambiados.
    fn flip(self) -> Cmp {
        match self {
            Cmp::Lt => Cmp::Gt,
            Cmp::Le => Cmp::Ge,
            Cmp::Gt => Cmp::Lt,
            Cmp::Ge => Cmp::Le,
            c => c,
        }
    }
    fn negate(self) -> Cmp {
        match self {
            Cmp::Eq => Cmp::Ne,
            Cmp::Ne => Cmp::Eq,
            Cmp::Lt => Cmp::Ge,
            Cmp::Le => Cmp::Gt,
            Cmp::Gt => Cmp::Le,
            Cmp::Ge => Cmp::Lt,
        }
    }
    fn holds(self, a: u64, b: u64) -> bool {
        match self {
            Cmp::Eq => a == b,
            Cmp::Ne => a != b,
            Cmp::Lt => a < b,
            Cmp::Le => a <= b,
            Cmp::Gt => a > b,
            Cmp::Ge => a >= b,
        }
    }
}

fn alu(op: Op) -> u64 {
    match op {
        Op::Add => 0,
        Op::Sub => 1,
        Op::And => 2,
        Op::Or => 3,
        Op::Xor => 4,
        Op::Shl => 5,
        _ => 6,
    }
}

/// Valor entero: literal, campo, registro ya calculado o una operacion.
#[derive(Clone, Debug)]
enum V {
    Lit(u64),
    Ref(String),
    Reg(u8),
    Alu(Op, Box<V>, Box<V>),
}

/// Predicado. `Nin` es un rango negado; solo aparece despues de `nnf`.
#[derive(Clone, Debug)]
enum B {
    Cmp(Cmp, V, V),
    In(V, V, V),
    Nin(V, V, V),
    And(Box<B>, Box<B>),
    Or(Box<B>, Box<B>),
    Not(Box<B>),
}

/// Convierte un valor del AST y reduce los subarboles constantes.
fn value(e: &Expr) -> R<V> {
    match e {
        Expr::Lit(v) => Ok(V::Lit(*v)),
        Expr::Ref(n) => Ok(V::Ref(n.clone())),
        Expr::Bin(op, a, b) if op.is_arith() => {
            let (a, b) = (value(a)?, value(b)?);
            if let (V::Lit(x), V::Lit(y)) = (&a, &b) {
                let folded = Expr::Bin(*op, Box::new(Expr::Lit(*x)), Box::new(Expr::Lit(*y)));
                return match eval(&folded, &|_| 0) {
                    Ok(v) => Ok(V::Lit(v.int())),
                    Err(ArithFail) => unsupported("aritmetica constante que desborda"),
                };
            }
            Ok(V::Alu(*op, Box::new(a), Box::new(b)))
        }
        _ => unsupported("valor booleano usado como entero"),
    }
}

fn pred(e: &Expr) -> R<B> {
    match e {
        Expr::Not(x) => Ok(B::Not(Box::new(pred(x)?))),
        Expr::In(x, a, b) => Ok(B::In(value(x)?, value(a)?, value(b)?)),
        Expr::Bin(Op::Land, a, b) => Ok(B::And(Box::new(pred(a)?), Box::new(pred(b)?))),
        Expr::Bin(Op::Lor, a, b) => Ok(B::Or(Box::new(pred(a)?), Box::new(pred(b)?))),
        Expr::Bin(op, a, b) if op.is_cmp() => {
            let c = match op {
                Op::Eq => Cmp::Eq,
                Op::Ne => Cmp::Ne,
                Op::Lt => Cmp::Lt,
                Op::Le => Cmp::Le,
                Op::Gt => Cmp::Gt,
                _ => Cmp::Ge,
            };
            Ok(B::Cmp(c, value(a)?, value(b)?))
        }
        Expr::Bin(op, _, _) => unsupported(format!("predicado no soportado: {}", op.name())),
        Expr::Lit(_) => unsupported("predicado no soportado: lit"),
        Expr::Ref(_) => unsupported("predicado no soportado: ref"),
    }
}

/// Forma normal negada: empuja la negacion hasta las hojas sin cambiar el orden de evaluacion.
fn nnf(e: &B, neg: bool) -> B {
    match e {
        B::Not(x) => nnf(x, !neg),
        B::And(a, b) | B::Or(a, b) => {
            let is_and = matches!(e, B::And(..)) != neg;
            let (a, b) = (Box::new(nnf(a, neg)), Box::new(nnf(b, neg)));
            if is_and { B::And(a, b) } else { B::Or(a, b) }
        }
        B::Cmp(c, a, b) => B::Cmp(if neg { c.negate() } else { *c }, a.clone(), b.clone()),
        B::In(x, a, b) | B::Nin(x, a, b) => {
            let is_in = matches!(e, B::In(..)) != neg;
            if is_in { B::In(x.clone(), a.clone(), b.clone()) } else { B::Nin(x.clone(), a.clone(), b.clone()) }
        }
    }
}

fn refs(e: &Expr, name: &str) -> bool {
    match e {
        Expr::Lit(_) => false,
        Expr::Ref(n) => n == name,
        Expr::Not(x) => refs(x, name),
        Expr::Bin(_, a, b) => refs(a, name) || refs(b, name),
        Expr::In(x, a, b) => refs(x, name) || refs(a, name) || refs(b, name),
    }
}

/// Algun item posterior del mismo struct usa el campo `name` (longitud, cantidad, discriminante o
/// predicado de otro campo)?
fn referenced(name: &str, items: &[Item]) -> bool {
    items.iter().any(|it| match it {
        Item::Bytes { len: Len::Ref(r, _), .. } | Item::Array { len: Len::Ref(r, _), .. } => r == name,
        Item::Int { name: n, wh: Some(e), .. } => n != name && refs(e, name),
        Item::Match { on, arms } => on == name || arms.iter().any(|(_, b)| referenced(name, b)),
        _ => false,
    })
}

type Regs = Vec<(String, u8)>;

fn reg_of(regs: &Regs, n: &str) -> R<u8> {
    match regs.iter().rev().find(|(k, _)| k == n) {
        Some((_, r)) => Ok(*r),
        None => unsupported(format!("interno: campo '{n}' sin registro")),
    }
}

pub struct Asm<'a> {
    g: &'a Grammar,
    pub code: Vec<u64>,
    pub imm: Vec<u64>,
    pub jumps: Vec<(u64, u64)>,
    pub consts: Vec<u8>,
    nreg: u8,
    ntemp: usize,
}

type Label = Vec<usize>;

impl Asm<'_> {
    fn emit(&mut self, op: u64, a: u64, b: u64, c: u64) -> R<usize> {
        if a >= 1 << 8 || b >= 1 << 16 || c >= 1 << 32 {
            return unsupported(format!("un operando no entra en la instruccion (op {op}, a {a}, b {b}, c {c})"));
        }
        self.code.push(op | a << 8 | b << 16 | c << 32);
        Ok(self.code.len() - 1)
    }

    /// Indice de la constante en imm_pool; la agrega si no estaba.
    fn k(&mut self, v: u64) -> R<u64> {
        if let Some(i) = self.imm.iter().position(|x| *x == v) {
            return Ok(i as u64);
        }
        self.imm.push(v);
        if self.imm.len() > 512 {
            return unsupported("mas de 512 constantes");
        }
        Ok(self.imm.len() as u64 - 1)
    }

    /// MATCH_JUMP en modo tabla sobre valores ya ordenados; devuelve el indice de la primera entrada.
    fn table(&mut self, reg: u8, values: &[u64]) -> R<usize> {
        if values.len() > 64 {
            return unsupported(format!("tabla de saltos de {} entradas (maximo 64)", values.len()));
        }
        let base = self.jumps.len();
        self.jumps.extend(values.iter().map(|v| (*v, 0)));
        self.emit(9, reg as u64, values.len() as u64, base as u64)?;
        Ok(base)
    }

    fn temp(&mut self) -> R<u8> {
        if self.ntemp >= TEMPS.len() {
            return unsupported("expresion demasiado profunda para 3 temporales");
        }
        self.ntemp += 1;
        Ok(TEMPS[self.ntemp - 1])
    }

    // ---- structs ----
    fn body(&mut self, items: &[Item], outer: &Regs) -> R<()> {
        let g = self.g;
        let mut regs = outer.clone();
        for (idx, it) in items.iter().enumerate() {
            match it {
                Item::Const { data, .. } => {
                    let off = self.consts.len();
                    self.consts.extend_from_slice(data);
                    self.emit(1, 0, data.len() as u64, off as u64)?;
                }
                Item::Bytes { fid, len, .. } => {
                    match len {
                        Len::Lit(n) => self.emit(3, 0, 0, *n)?,
                        Len::Ref(r, mx) => {
                            if *mx == 0 {
                                return unsupported("SKIP_REG exige max >= 1");
                            }
                            self.emit(4, reg_of(&regs, r)? as u64, *fid as u64, *mx)?
                        }
                    };
                    continue;
                }
                Item::Int { name, fid, kind, wh } => {
                    let fid = *fid as u64;
                    let r = if referenced(name, &items[idx + 1..]) {
                        if self.nreg >= NREGS {
                            return unsupported("mas de 12 campos enteros referenciados (16 registros)");
                        }
                        self.nreg += 1;
                        self.nreg - 1
                    } else {
                        SCRATCH
                    };
                    regs.push((name.clone(), r));
                    let prim = g.base_of(kind);
                    let wcode = match prim.width() {
                        1 => 0,
                        2 => 1,
                        4 => 2,
                        _ => 3,
                    };
                    let be = if prim.le() || prim.width() == 1 { 0 } else { 1 };
                    self.emit(2, r as u64 | wcode << 4 | be << 6, 0, 0)?;
                    match kind {
                        Kind::Int(Prim::BoolU8) => {
                            let hi = self.k(1)?;
                            let lo = self.k(0)?;
                            self.emit(6, r as u64, fid, hi << 16 | lo)?;
                        }
                        Kind::Enum(n) => {
                            let values: Vec<u64> = g.enum_(n).map(|e| e.2.iter().map(|(_, v)| *v).collect()).unwrap_or_default();
                            let base = self.table(r, &values)?;
                            let next = self.code.len() as u64;
                            for j in &mut self.jumps[base..base + values.len()] {
                                j.1 = next;
                            }
                        }
                        Kind::Bits(n) if g.padmask(n) != 0 => {
                            let want = self.k(0)?;
                            let mask = self.k(g.padmask(n))?;
                            self.emit(5, r as u64, fid, want << 16 | mask)?;
                        }
                        _ => {}
                    }
                    if let Some(e) = wh {
                        self.ntemp = 0;
                        let p = nnf(&pred(e)?, false);
                        self.must(&p, &regs, fid)?;
                    }
                }
                Item::Sub { ty, .. } => self.body(g.struct_(ty).map(|v| v.as_slice()).unwrap_or(&[]), &Vec::new())?,
                Item::Array { ty, len, .. } => {
                    let elem = g.struct_(ty).map(|v| v.as_slice()).unwrap_or(&[]);
                    match len {
                        Len::Lit(n) => {
                            for _ in 0..*n {
                                self.body(elem, &Vec::new())?;
                            }
                        }
                        Len::Ref(r, mx) => {
                            if !(1..=1024).contains(mx) {
                                return unsupported("LOOP_BEGIN exige una cota entre 1 y 1024");
                            }
                            let reg = reg_of(&regs, r)? as u64;
                            let begin = self.emit(10, reg, 0, *mx)?;
                            self.body(elem, &Vec::new())?;
                            let end = self.emit(11, 0, begin as u64 + 1, 0)?;
                            if end >= 1 << 16 {
                                return unsupported("mas de 512 instrucciones");
                            }
                            self.code[begin] = 10 | reg << 8 | (end as u64) << 16 | *mx << 32;
                        }
                    }
                }
                Item::Match { on, arms } => {
                    let values: Vec<u64> = arms.iter().map(|a| a.0).collect();
                    let base = self.table(reg_of(&regs, on)?, &values)?;
                    let mut pend: Vec<usize> = Vec::new();
                    for (i, (_, b)) in arms.iter().enumerate() {
                        self.jumps[base + i].1 = self.code.len() as u64;
                        let save = self.nreg;
                        self.body(b, &regs)?;
                        self.nreg = save;
                        if i != arms.len() - 1 {
                            pend.push(self.emit(9, 0x10, 0, 0)?);
                        }
                    }
                    let target = self.code.len() as u64;
                    if target >= 1 << 16 {
                        return unsupported("mas de 512 instrucciones");
                    }
                    for pc in pend {
                        self.code[pc] = 9 | 0x10 << 8 | target << 16;
                    }
                }
            }
            if self.code.len() > 510 {
                return unsupported("mas de 512 instrucciones");
            }
        }
        Ok(())
    }

    // ---- valores ----
    /// Deja el valor en un registro y lo devuelve. No hay carga de inmediato: una constante a la
    /// izquierda de una operacion no conmutativa se arma con `t = y ^ y; t = t + constante`.
    fn val(&mut self, e: &V, regs: &Regs, fid: u64) -> R<u8> {
        let (op, x, y) = match e {
            V::Reg(r) => return Ok(*r),
            V::Ref(n) => return reg_of(regs, n),
            V::Lit(_) => return unsupported("no hay instruccion para cargar una constante en un registro"),
            V::Alu(op, x, y) => (*op, &**x, &**y),
        };
        let commutes = matches!(op, Op::Add | Op::And | Op::Or | Op::Xor);
        let (x, y) = if matches!(x, V::Lit(_)) && commutes { (y, x) } else { (x, y) };
        let (rx, ry) = if let V::Lit(c) = x {
            let ry = self.val(y, regs, fid)?;
            let rx = self.temp()?;
            self.emit(7, (rx | ry << 4) as u64, alu(Op::Xor) | (ry as u64) << 4, fid << 16)?;
            let k = self.k(*c)?;
            self.emit(7, (rx | rx << 4) as u64, alu(Op::Add) | 1 << 8, fid << 16 | k)?;
            (rx, Some(ry))
        } else {
            let rx = self.val(x, regs, fid)?;
            let ry = if matches!(y, V::Lit(_)) { None } else { Some(self.val(y, regs, fid)?) };
            (rx, ry)
        };
        let dst = self.temp()?;
        match (ry, y) {
            (None, V::Lit(c)) => {
                let k = self.k(*c)?;
                self.emit(7, (dst | rx << 4) as u64, alu(op) | 1 << 8, fid << 16 | k)?;
            }
            (ry, _) => {
                let ry = ry.unwrap_or(0) as u64;
                self.emit(7, (dst | rx << 4) as u64, alu(op) | ry << 4, fid << 16)?;
            }
        }
        Ok(dst)
    }

    // ---- predicados ----
    /// Deja listos los operandos de una comparacion; devuelve los campos (a, b, c) de la instruccion.
    fn leaf(&mut self, k: Cmp, a: &V, b: &V, regs: &Regs, fid: u64) -> R<(u64, u64, u64)> {
        let (k, a, b) = match (a, b) {
            (V::Lit(_), V::Lit(_)) => return unsupported("comparacion entre constantes dentro de un predicado"),
            (V::Lit(_), _) => (k.flip(), b, a),
            _ => (k, a, b),
        };
        let ra = self.val(a, regs, fid)? as u64;
        if let V::Lit(c) = b {
            let idx = self.k(*c)?;
            return Ok((ra, k.code() | 1 << 3, idx));
        }
        let rb = self.val(b, regs, fid)? as u64;
        Ok((ra | rb << 4, k.code(), 0))
    }

    fn jcmp(&mut self, k: Cmp, a: &V, b: &V, regs: &Regs, fid: u64, label: &mut Label) -> R<()> {
        let save = self.ntemp;
        let (fa, fb, fc) = self.leaf(k, a, b, regs, fid)?;
        self.ntemp = save;
        label.push(self.emit(13, fa, fb, fc)?);
        Ok(())
    }

    /// Fija el destino de los saltos pendientes en la proxima instruccion.
    fn bind(&mut self, label: &Label) -> R<()> {
        let t = self.code.len() as u64;
        if t > 4095 {
            return unsupported("destino de salto fuera de 12 bits");
        }
        for pc in label {
            self.code[*pc] |= t << 20;
        }
        Ok(())
    }

    /// Evalua x, lo y hi de un rango antes de cualquier salto, como hace la referencia.
    fn operands(&mut self, vs: [&V; 3], regs: &Regs, fid: u64) -> R<[V; 3]> {
        let mut out = [V::Lit(0), V::Lit(0), V::Lit(0)];
        for (i, v) in vs.iter().enumerate() {
            out[i] = match v {
                V::Lit(c) => V::Lit(*c),
                other => V::Reg(self.val(other, regs, fid)?),
            };
        }
        Ok(out)
    }

    /// Salta a `label` si el predicado es verdadero; si es falso sigue de largo.
    fn jt(&mut self, e: &B, regs: &Regs, fid: u64, label: &mut Label) -> R<()> {
        match e {
            B::Or(a, b) => {
                self.jt(a, regs, fid, label)?;
                self.jt(b, regs, fid, label)
            }
            B::And(a, b) => {
                let mut f = Label::new();
                self.jt(&nnf(a, true), regs, fid, &mut f)?;
                self.jt(b, regs, fid, label)?;
                self.bind(&f)
            }
            B::Cmp(k, a, b) => self.jcmp(*k, a, b, regs, fid, label),
            B::In(x, lo, hi) | B::Nin(x, lo, hi) => {
                let save = self.ntemp;
                let [x, lo, hi] = self.operands([x, lo, hi], regs, fid)?;
                if matches!(e, B::Nin(..)) {
                    self.jcmp(Cmp::Lt, &x, &lo, regs, fid, label)?;
                    self.jcmp(Cmp::Gt, &x, &hi, regs, fid, label)?;
                } else {
                    let mut f = Label::new();
                    self.jcmp(Cmp::Lt, &x, &lo, regs, fid, &mut f)?;
                    self.jcmp(Cmp::Le, &x, &hi, regs, fid, label)?;
                    self.bind(&f)?;
                }
                self.ntemp = save;
                Ok(())
            }
            B::Not(_) => unsupported("predicado no soportado: not"),
        }
    }

    /// Exige el predicado: si es falso el programa falla en este campo.
    fn must(&mut self, e: &B, regs: &Regs, fid: u64) -> R<()> {
        match e {
            B::And(a, b) => {
                self.must(a, regs, fid)?;
                self.must(b, regs, fid)
            }
            B::Or(a, b) => {
                let mut ok = Label::new();
                self.jt(a, regs, fid, &mut ok)?;
                self.must(b, regs, fid)?;
                self.bind(&ok)
            }
            B::Cmp(k, V::Lit(a), V::Lit(b)) => {
                if k.holds(*a, *b) { Ok(()) } else { unsupported("predicado constante falso") }
            }
            B::Cmp(k, a, b) => {
                let save = self.ntemp;
                let (fa, fb, fc) = self.leaf(*k, a, b, regs, fid)?;
                self.ntemp = save;
                self.emit(8, fa, fb, fid << 16 | fc).map(|_| ())
            }
            B::In(x, V::Lit(lo), V::Lit(hi)) if lo <= hi && !matches!(x, V::Lit(_)) => {
                let save = self.ntemp;
                let r = self.val(x, regs, fid)? as u64;
                let khi = self.k(*hi)?;
                let klo = self.k(*lo)?;
                self.emit(6, r, fid, khi << 16 | klo)?;
                self.ntemp = save;
                Ok(())
            }
            B::In(x, lo, hi) => {
                self.must(&B::Cmp(Cmp::Ge, x.clone(), lo.clone()), regs, fid)?;
                self.must(&B::Cmp(Cmp::Le, x.clone(), hi.clone()), regs, fid)
            }
            B::Nin(x, _, _) => {
                let mut ok = Label::new();
                self.jt(e, regs, fid, &mut ok)?;
                // Ninguna de las dos comparaciones fue verdadera: el valor esta en el rango prohibido.
                if matches!(x, V::Lit(_)) {
                    return unsupported("rango negado sobre una constante");
                }
                let r = self.val(x, regs, fid)? as u64;
                self.emit(8, r | r << 4, Cmp::Ne.code(), fid << 16)?;
                self.bind(&ok)
            }
            B::Not(_) => unsupported("predicado no soportado: not"),
        }
    }
}

pub fn assemble(g: &Grammar) -> R<Asm<'_>> {
    let mut a = Asm { g, code: Vec::new(), imm: Vec::new(), jumps: Vec::new(), consts: Vec::new(), nreg: 0, ntemp: 0 };
    a.body(g.struct_(&g.entry).map(|v| v.as_slice()).unwrap_or(&[]), &Vec::new())?;
    a.emit(12, 0, 0, 0)?;
    Ok(a)
}

fn fields(i: u64) -> (u64, u64, u64, u64) {
    (i & 255, (i >> 8) & 255, (i >> 16) & 0xFFFF, i >> 32)
}

/// Tablas del programa como modulo Rust, con el desensamblado en comentarios.
pub fn emit(g: &Grammar) -> R<String> {
    let a = assemble(g)?;
    let mut o = vec![
        format!("// GENERADO por comic v0 (backend comic-vm). No editar.\n// modulo: {} v{}, entrypoint {}", g.module, g.version, g.entry),
        format!("// grammar_hash (SHA-256 de la IR canonica): {}", hash_hex(g)),
    ];
    for (pc, i) in a.code.iter().enumerate() {
        let (op, fa, fb, fc) = fields(*i);
        o.push(format!("//   {pc:3}: {:14} a=0x{fa:02x} b={fb} c=0x{fc:x}", MNEMO[op as usize]));
    }
    let list = |v: Vec<String>| v.join(", ");
    o.push(format!("pub const MIN_BYTES: usize = {};", g.total.min));
    o.push(format!("pub const MAX_BYTES: usize = {};", g.total.max));
    o.push(format!("pub static CODE: [u64; {}] = [{}];", a.code.len(), list(a.code.iter().map(|x| format!("{x:#x}")).collect())));
    o.push(format!("pub static IMM: [u64; {}] = [{}];", a.imm.len(), list(a.imm.iter().map(|x| x.to_string()).collect())));
    o.push(format!("pub static JUMPS: [(u64, u16); {}] = [{}];", a.jumps.len(), list(a.jumps.iter().map(|(v, t)| format!("({v}, {t})")).collect())));
    o.push(format!("pub static CONSTS: [u8; {}] = [{}];", a.consts.len(), list(a.consts.iter().map(|x| x.to_string()).collect())));
    Ok(o.join("\n") + "\n")
}

/// Cota de pasos del programa: el mayor numero de instrucciones que puede ejecutar una corrida.
/// El cargador exige que la declarada no sea menor que la que calcula `verify()`.
pub fn step_bound(code: &[u64], jumps: &[(u64, u64)]) -> R<u64> {
    let n = code.len();
    let mut steps: Vec<Option<u64>> = vec![None; n + 1];
    let mut stack: Vec<(u64, u64)> = Vec::new();
    let mut top = 0u64;
    steps[0] = Some(0);
    fn prop(steps: &mut [Option<u64>], d: u64, st: u64) -> R<()> {
        match steps.get_mut(d as usize) {
            Some(s) => {
                *s = Some(s.map_or(st, |old| old.max(st)));
                Ok(())
            }
            None => unsupported("interno: salto fuera del programa"),
        }
    }
    for (pc, i) in code.iter().enumerate() {
        let (op, a, b, c) = fields(*i);
        let cur = match steps[pc] {
            Some(s) => s,
            None => return unsupported("interno: instruccion inalcanzable"),
        };
        let next = pc as u64 + 1;
        let mut fallthrough = true;
        match op {
            13 => prop(&mut steps, b >> 4, cur + 1)?,
            9 => {
                fallthrough = false;
                if (a >> 4) & 1 == 1 {
                    prop(&mut steps, b, cur + 1)?;
                } else {
                    for j in jumps.iter().skip(c as usize).take(b as usize) {
                        prop(&mut steps, j.1, cur + 1)?;
                    }
                }
            }
            10 => {
                stack.push((cur, c));
                prop(&mut steps, b + 1, cur + 1)?;
                prop(&mut steps, next, 0)?;
                fallthrough = false;
            }
            11 => {
                let (entry, bound) = match stack.pop() {
                    Some(x) => x,
                    None => return unsupported("interno: LOOP_END sin LOOP_BEGIN"),
                };
                prop(&mut steps, next, entry + 1 + (cur + 1) * bound)?;
                fallthrough = false;
            }
            12 => {
                top = top.max(cur + 1);
                fallthrough = false;
            }
            _ => {}
        }
        if fallthrough {
            prop(&mut steps, next, cur + 1)?;
        }
    }
    Ok(top)
}

/// Entradas de los pools que ninguna instruccion referencia, con el formato de la referencia.
pub fn pool_unused(code: &[u64], n_imm: usize, n_jump: usize, n_const: usize) -> Vec<String> {
    let (mut imm, mut jmp, mut con) = (vec![false; n_imm], vec![false; n_jump], vec![false; n_const]);
    let mark = |v: &mut Vec<bool>, from: u64, count: u64| {
        for k in from..from.saturating_add(count) {
            if let Some(s) = v.get_mut(k as usize) {
                *s = true;
            }
        }
    };
    for i in code {
        let (op, a, b, c) = fields(*i);
        match op {
            1 => mark(&mut con, c, b),
            5 | 6 => {
                mark(&mut imm, c & 0xFFFF, 1);
                mark(&mut imm, c >> 16, 1);
            }
            7 if (b >> 8) & 1 == 1 => mark(&mut imm, c & 0xFFFF, 1),
            8 | 13 if (b >> 3) & 1 == 1 => mark(&mut imm, c & 0xFFFF, 1),
            9 if (a >> 4) & 1 == 0 => mark(&mut jmp, c, b),
            _ => {}
        }
    }
    let dead = |name: &str, v: &Vec<bool>| -> Vec<String> { v.iter().enumerate().filter(|(_, u)| !**u).map(|(k, _)| format!("('{name}', {k})")).collect() };
    let mut out = dead("imm", &imm);
    out.extend(dead("jump", &jmp));
    out.extend(dead("const", &con));
    out
}

/// Contenedor CVM1: cabecera de 64 bytes little-endian, code, imm_pool, jump_table y const_pool.
pub fn emit_bin(g: &Grammar) -> R<Vec<u8>> {
    let a = assemble(g)?;
    let st = step_bound(&a.code, &a.jumps)?;
    let fits = (1..=512).contains(&a.code.len())
        && a.imm.len() <= 512
        && a.jumps.len() <= 256
        && a.consts.len() <= 1024
        && st <= MAX_TOTAL_STEPS
        && g.total.max <= 1 << 30;
    if !fits {
        return unsupported("el programa no entra en los topes del contenedor CVM1");
    }
    let dead = pool_unused(&a.code, a.imm.len(), a.jumps.len(), a.consts.len());
    if !dead.is_empty() {
        return unsupported(format!("contenedor no canonico: entradas sin referenciar [{}]", dead.join(", ")));
    }
    let mut h: Vec<u8> = b"CVM1".to_vec();
    h.extend_from_slice(&[1, 0]);
    h.extend_from_slice(&(a.code.len() as u16).to_le_bytes());
    h.extend_from_slice(&(a.imm.len() as u16).to_le_bytes());
    h.extend_from_slice(&(a.jumps.len() as u16).to_le_bytes());
    h.extend_from_slice(&(a.consts.len() as u32).to_le_bytes());
    h.extend_from_slice(&(g.total.min as u32).to_le_bytes());
    h.extend_from_slice(&(g.total.max as u32).to_le_bytes());
    h.extend_from_slice(&(st as u32).to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    h.extend_from_slice(&hash_bytes(g));
    for x in a.code.iter().chain(a.imm.iter()) {
        h.extend_from_slice(&x.to_le_bytes());
    }
    for (v, t) in &a.jumps {
        h.extend_from_slice(&v.to_le_bytes());
        h.extend_from_slice(&(*t as u16).to_le_bytes());
        h.extend_from_slice(&[0u8; 6]);
    }
    h.extend_from_slice(&a.consts);
    Ok(h)
}
