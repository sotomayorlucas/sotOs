// Analisis estatico: intervalos de los campos enteros, cotas de bytes, eventos y profundidad,
// progreso de los arreglos (L3) y uso de todas las declaraciones.
use crate::ast::*;

pub const HARD_MAX: u128 = 1 << 30;

/// Intervalo cerrado; puede quedar vacio (lo > hi), por eso lleva signo.
pub type Iv = (i128, i128);
pub type Ivs = Vec<(String, Iv)>;

pub fn iv_of(ivs: &Ivs, n: &str) -> Iv {
    ivs.iter().rev().find(|(k, _)| k == n).map(|(_, v)| *v).unwrap_or((0, u64::MAX as i128))
}

fn natural(g: &Grammar, kind: &Kind) -> Iv {
    match kind {
        Kind::Int(Prim::BoolU8) => (0, 1),
        Kind::Int(p) => (0, p.mask() as i128),
        Kind::Enum(n) => {
            let ms = &g.enum_(n).expect("enum declarado").2;
            (ms[0].1 as i128, ms[ms.len() - 1].1 as i128)
        }
        Kind::Bits(n) => (0, (g.base_of(kind).mask() & !g.padmask(n)) as i128),
    }
}

/// Cota del campo deducida solo de los conjuntos de primer nivel `campo OP literal` y
/// `campo in literal..=literal`. Nunca es mas estrecha que el conjunto real de valores.
pub fn interval(g: &Grammar, name: &str, kind: &Kind, wh: Option<&Expr>) -> Iv {
    fn walk(e: &Expr, name: &str, iv: &mut Iv) {
        let is_me = |x: &Expr| matches!(x, Expr::Ref(n) if n == name);
        match e {
            Expr::Bin(Op::Land, a, b) => {
                walk(a, name, iv);
                walk(b, name, iv);
            }
            Expr::In(x, a, b) if is_me(x) => {
                if let (Expr::Lit(a), Expr::Lit(b)) = (&**a, &**b) {
                    *iv = (iv.0.max(*a as i128), iv.1.min(*b as i128));
                }
            }
            Expr::Bin(op, x, c) if op.is_cmp() && is_me(x) => {
                if let Expr::Lit(c) = &**c {
                    let c = *c as i128;
                    match op {
                        Op::Eq => *iv = (iv.0.max(c), iv.1.min(c)),
                        Op::Le => iv.1 = iv.1.min(c),
                        Op::Lt => iv.1 = iv.1.min(c - 1),
                        Op::Ge => iv.0 = iv.0.max(c),
                        Op::Gt => iv.0 = iv.0.max(c + 1),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let mut iv = natural(g, kind);
    if let Some(e) = wh {
        walk(e, name, &mut iv);
    }
    iv
}

struct An<'a> {
    g: &'a Grammar,
    info: Vec<(String, Info)>,
    used: Vec<String>,
}

impl An<'_> {
    /// Rango de repeticiones de una longitud; error si el minimo ya supera `max`.
    fn count(&self, ln: &Len, ivs: &Ivs, what: &str, name: &str, msg: &str) -> Result<(u128, u128), String> {
        match ln {
            Len::Lit(n) => Ok((*n as u128, *n as u128)),
            Len::Ref(r, mx) => {
                let (lo, hi) = iv_of(ivs, r);
                if lo > *mx as i128 {
                    return Err(format!("{what} '{name}': {msg}"));
                }
                Ok((lo as u128, hi.min(*mx as i128) as u128))
            }
        }
    }

    fn size(&mut self, body: &[Item], ivs: &mut Ivs) -> Result<Info, String> {
        let mut t = Info::default();
        for it in body {
            let (a, b, e) = match it {
                Item::Const { data, .. } => (data.len() as u128, data.len() as u128, 0),
                Item::Bytes { name, len, .. } => {
                    let (lo, hi) = self.count(len, ivs, "campo", name, "la longitud minima supera max")?;
                    (lo, hi, 1)
                }
                Item::Int { name, kind, wh, .. } => {
                    if let Kind::Enum(n) | Kind::Bits(n) = kind {
                        self.used.push(n.clone());
                    }
                    let iv = interval(self.g, name, kind, wh.as_ref());
                    ivs.push((name.clone(), iv));
                    if iv.0 > iv.1 {
                        return Err(format!("campo '{name}': predicado insatisfacible"));
                    }
                    let w = self.g.base_of(kind).width() as u128;
                    (w, w, 1)
                }
                Item::Sub { ty, .. } => {
                    self.used.push(ty.clone());
                    let s = self.info.iter().find(|x| x.0 == *ty).map(|x| x.1).unwrap_or_default();
                    t.depth = t.depth.max(s.depth);
                    (s.min, s.max, s.ev)
                }
                Item::Array { name, ty, len } => {
                    self.used.push(ty.clone());
                    let s = self.info.iter().find(|x| x.0 == *ty).map(|x| x.1).unwrap_or_default();
                    t.depth = t.depth.max(s.depth);
                    if s.min == 0 {
                        return Err(format!("arreglo '{name}': el elemento puede ocupar 0 bytes (L3)"));
                    }
                    let (lo, hi) = self.count(len, ivs, "arreglo", name, "la cantidad minima supera max")?;
                    (lo.saturating_mul(s.min), hi.saturating_mul(s.max), hi.saturating_mul(s.ev))
                }
                Item::Match { arms, .. } => {
                    let mut rs = Vec::new();
                    for (_, b) in arms {
                        rs.push(self.size(b, &mut ivs.clone())?);
                    }
                    for r in &rs {
                        t.depth = t.depth.max(r.depth);
                    }
                    (
                        rs.iter().map(|r| r.min).min().unwrap_or(0),
                        rs.iter().map(|r| r.max).max().unwrap_or(0),
                        rs.iter().map(|r| r.ev).max().unwrap_or(0),
                    )
                }
            };
            t.min = t.min.saturating_add(a);
            t.max = t.max.saturating_add(b);
            t.ev = t.ev.saturating_add(e);
        }
        Ok(t)
    }
}

pub fn analyze(g: &mut Grammar) -> Result<(), String> {
    let mut an = An { g, info: Vec::new(), used: Vec::new() };
    for (n, body) in &g.structs {
        let mut r = an.size(body, &mut Vec::new())?;
        r.depth += 1;
        an.info.push((n.clone(), r));
    }
    let declared = g.structs.iter().map(|s| &s.0).chain(g.enums.iter().map(|e| &e.0)).chain(g.bits.iter().map(|b| &b.0));
    for n in declared {
        if *n != g.entry && !an.used.contains(n) {
            return Err(format!("declaracion sin uso '{n}'"));
        }
    }
    let (info, _) = (an.info, an.used);
    let total = info.iter().find(|x| x.0 == g.entry).map(|x| x.1).unwrap_or_default();
    if total.max > HARD_MAX {
        return Err(format!("MAX_BYTES {} supera el limite de v0 ({HARD_MAX})", total.max));
    }
    if total.max == 0 {
        return Err("el entrypoint no consume bytes".to_string());
    }
    g.info = info;
    g.total = total;
    Ok(())
}
