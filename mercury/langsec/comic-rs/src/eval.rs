// Interprete propio de comic-rs: reconoce y arma la cinta de eventos (`parse`) y serializa una
// cinta (`encode`). Camina el arbol de la gramatica; no comparte codigo con los backends.
use crate::ast::*;

pub const OK: u8 = 0;
pub const E_TRUNC: u8 = 1;
pub const E_TRAIL: u8 = 2;
pub const E_CONST: u8 = 3;
pub const E_ENUM: u8 = 4;
pub const E_PAD: u8 = 5;
pub const E_BOOL: u8 = 6;
pub const E_WHERE: u8 = 7;
pub const E_ARITH: u8 = 8;
pub const E_MATCH: u8 = 9;
pub const E_COUNT: u8 = 10;
pub const E_TOOLONG: u8 = 11;
pub const E_CAP: u8 = 12;
pub const E_TAPE: u8 = 13;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ev {
    pub id: u64,
    pub off: u64,
    pub len: u64,
    pub val: u64,
}

/// Valores de los campos enteros del struct en curso.
type Env = Vec<(String, u64)>;

fn get(env: &Env, n: &str) -> u64 {
    env.iter().rev().find(|(k, _)| k == n).map(|(_, v)| *v).unwrap_or(0)
}

/// Chequeos propios del tipo: booleano, miembro de enum, bits de relleno.
fn domain(g: &Grammar, kind: &Kind, v: u64) -> Result<(), u8> {
    match kind {
        Kind::Int(Prim::BoolU8) if v > 1 => Err(E_BOOL),
        Kind::Enum(n) if !g.enum_(n).is_some_and(|e| e.2.iter().any(|(_, x)| *x == v)) => Err(E_ENUM),
        Kind::Bits(n) if v & g.padmask(n) != 0 => Err(E_PAD),
        _ => Ok(()),
    }
}

fn holds(wh: &Option<Expr>, env: &Env) -> Result<(), u8> {
    match wh {
        None => Ok(()),
        Some(e) => match eval(e, &|n| get(env, n)) {
            Err(ArithFail) => Err(E_ARITH),
            Ok(v) if v.truth() => Ok(()),
            Ok(_) => Err(E_WHERE),
        },
    }
}

/// Cantidad de repeticiones o de bytes; E_COUNT si la referencia supera su `max`.
fn count(len: &Len, env: &Env) -> Result<u64, u8> {
    match len {
        Len::Lit(n) => Ok(*n),
        Len::Ref(r, mx) => {
            let c = get(env, r);
            if c > *mx { Err(E_COUNT) } else { Ok(c) }
        }
    }
}

struct Reader<'a> {
    g: &'a Grammar,
    b: &'a [u8],
    pos: usize,
    at: usize,
    evs: Vec<Ev>,
    cap: Option<usize>,
}

impl Reader<'_> {
    fn left(&self) -> u64 {
        (self.b.len() - self.pos) as u64
    }
    fn emit(&mut self, id: usize, off: usize, len: u64, val: u64) -> Result<(), u8> {
        if self.cap.is_some_and(|c| self.evs.len() >= c) {
            return Err(E_CAP);
        }
        self.evs.push(Ev { id: id as u64, off: off as u64, len, val });
        Ok(())
    }
    fn run(&mut self, items: &[Item], env: &mut Env) -> Result<(), u8> {
        for it in items {
            self.at = self.pos;
            let start = self.pos;
            match it {
                Item::Const { data, .. } => {
                    if data.len() as u64 > self.left() {
                        return Err(E_TRUNC);
                    }
                    if self.b[start..start + data.len()] != data[..] {
                        return Err(E_CONST);
                    }
                    self.pos += data.len();
                }
                Item::Bytes { fid, len, .. } => {
                    let n = count(len, env)?;
                    if n > self.left() {
                        return Err(E_TRUNC);
                    }
                    self.emit(*fid, start, n, 0)?;
                    self.pos += n as usize;
                }
                Item::Int { name, fid, kind, wh } => {
                    let p = self.g.base_of(kind);
                    let w = p.width();
                    if w as u64 > self.left() {
                        return Err(E_TRUNC);
                    }
                    let mut v: u64 = 0;
                    for (i, byte) in self.b[start..start + w].iter().enumerate() {
                        let sh = if p.le() { i } else { w - 1 - i };
                        v |= (*byte as u64) << (8 * sh);
                    }
                    self.pos += w;
                    domain(self.g, kind, v)?;
                    env.push((name.clone(), v));
                    holds(wh, env)?;
                    self.emit(*fid, start, w as u64, v)?;
                }
                Item::Sub { ty, .. } => {
                    let body = self.g.struct_(ty).ok_or(E_MATCH)?;
                    self.run(body, &mut Vec::new())?;
                }
                Item::Array { ty, len, .. } => {
                    let n = count(len, env)?;
                    let body = self.g.struct_(ty).ok_or(E_MATCH)?;
                    for _ in 0..n {
                        self.run(body, &mut Vec::new())?;
                    }
                }
                Item::Match { on, arms } => {
                    let d = get(env, on);
                    let arm = arms.iter().find(|a| a.0 == d).ok_or(E_MATCH)?;
                    self.run(&arm.1, env)?;
                }
            }
        }
        Ok(())
    }
}

/// Devuelve (status, err_at, cinta). La cinta solo se entrega si status == OK.
pub fn parse(g: &Grammar, b: &[u8], cap: Option<usize>) -> (u8, u64, Vec<Ev>) {
    if b.len() as u128 > g.total.max {
        return (E_TOOLONG, g.total.max as u64, Vec::new());
    }
    let mut r = Reader { g, b, pos: 0, at: 0, evs: Vec::new(), cap };
    let entry = g.struct_(&g.entry).map(|v| v.as_slice()).unwrap_or(&[]);
    match r.run(entry, &mut Vec::new()) {
        Err(st) => (st, r.at as u64, Vec::new()),
        Ok(()) if r.pos != b.len() => (E_TRAIL, r.pos as u64, Vec::new()),
        Ok(()) => (OK, r.pos as u64, r.evs),
    }
}

struct Writer<'a> {
    g: &'a Grammar,
    evs: &'a [Ev],
    i: usize,
    src: &'a [u8],
    out: Vec<u8>,
    cap: u128,
}

impl Writer<'_> {
    fn next(&mut self, fid: usize) -> Result<Ev, u8> {
        match self.evs.get(self.i) {
            Some(e) if e.id == fid as u64 => {
                self.i += 1;
                Ok(*e)
            }
            _ => Err(E_TAPE),
        }
    }
    fn put(&mut self, data: &[u8]) -> Result<(), u8> {
        if data.len() as u128 > self.cap - self.out.len() as u128 {
            return Err(E_CAP);
        }
        self.out.extend_from_slice(data);
        Ok(())
    }
    fn run(&mut self, items: &[Item], env: &mut Env) -> Result<(), u8> {
        for it in items {
            match it {
                Item::Const { data, .. } => self.put(data)?,
                Item::Bytes { fid, len, .. } => {
                    let e = self.next(*fid)?;
                    let n = count(len, env)?;
                    let end = e.off as u128 + e.len as u128;
                    if e.len != n || e.val != 0 || end > self.src.len() as u128 {
                        return Err(E_TAPE);
                    }
                    let src = self.src;
                    self.put(&src[e.off as usize..end as usize])?;
                }
                Item::Int { name, fid, kind, wh } => {
                    let e = self.next(*fid)?;
                    let p = self.g.base_of(kind);
                    let w = p.width();
                    if e.len != w as u64 || e.val > p.mask() {
                        return Err(E_TAPE);
                    }
                    domain(self.g, kind, e.val)?;
                    env.push((name.clone(), e.val));
                    holds(wh, env)?;
                    let mut bytes = e.val.to_le_bytes()[..w].to_vec();
                    if !p.le() {
                        bytes.reverse();
                    }
                    self.put(&bytes)?;
                }
                Item::Sub { ty, .. } => {
                    let body = self.g.struct_(ty).ok_or(E_MATCH)?;
                    self.run(body, &mut Vec::new())?;
                }
                Item::Array { ty, len, .. } => {
                    let n = count(len, env)?;
                    let body = self.g.struct_(ty).ok_or(E_MATCH)?;
                    for _ in 0..n {
                        self.run(body, &mut Vec::new())?;
                    }
                }
                Item::Match { on, arms } => {
                    let d = get(env, on);
                    let arm = arms.iter().find(|a| a.0 == d).ok_or(E_MATCH)?;
                    self.run(&arm.1, env)?;
                }
            }
        }
        Ok(())
    }
}

/// Serializa la cinta; los eventos de bytes apuntan a `src`. Rechaza toda cinta que no
/// corresponda a un mensaje valido.
pub fn encode(g: &Grammar, evs: &[Ev], src: &[u8], cap: Option<u128>) -> (u8, Vec<u8>) {
    let cap = cap.map_or(g.total.max, |c| c.min(g.total.max));
    let mut w = Writer { g, evs, i: 0, src, out: Vec::new(), cap };
    let entry = g.struct_(&g.entry).map(|v| v.as_slice()).unwrap_or(&[]);
    match w.run(entry, &mut Vec::new()) {
        Err(st) => (st, Vec::new()),
        Ok(()) if w.i != evs.len() => (E_TAPE, Vec::new()),
        Ok(()) => (OK, w.out),
    }
}
