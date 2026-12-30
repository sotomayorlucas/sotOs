// Backend Rust: modulo sin std, sin alloc y sin unsafe, pensado para include!() dentro de un mod.
// El texto del runtime (rt_rs.txt) es el mismo que usa comic.py: es parte del formato de salida.
use crate::ast::*;
use crate::canon::hash_hex;

const RT: &str = include_str!("rt_rs.txt");

fn bin(op: Op) -> &'static str {
    match op {
        Op::And => "&",
        Op::Or => "|",
        Op::Xor => "^",
        Op::Eq => "==",
        Op::Ne => "!=",
        Op::Lt => "<",
        Op::Le => "<=",
        Op::Gt => ">",
        Op::Ge => ">=",
        Op::Land => "&&",
        Op::Lor => "||",
        _ => "?",
    }
}

fn checked(op: Op) -> bool {
    matches!(op, Op::Add | Op::Sub | Op::Shl | Op::Shr)
}

fn ex(e: &Expr) -> String {
    match e {
        Expr::Lit(v) => format!("{v}u64"),
        Expr::Ref(n) => format!("v_{n}"),
        Expr::Bin(op, a, b) if checked(*op) => format!("ck_{}({}, {})?", op.name(), arg(a), arg(b)),
        Expr::In(x, a, b) => format!("within({}, {}, {})", arg(x), arg(a), arg(b)),
        Expr::Not(x) => format!("(!{})", ex(x)),
        Expr::Bin(op, a, b) => format!("({} {} {})", ex(a), bin(*op), ex(b)),
    }
}

/// Argumento de funcion: sin los parentesis exteriores (rustc -D warnings los rechaza).
fn arg(e: &Expr) -> String {
    let s = ex(e);
    let wrapped = match e {
        Expr::Not(_) => true,
        Expr::Bin(op, _, _) => !checked(*op),
        _ => false,
    };
    if wrapped { s[1..s.len() - 1].to_string() } else { s }
}

struct Em<'a> {
    g: &'a Grammar,
}

impl Em<'_> {
    fn checks(&self, kind: &Kind, v: &str) -> Vec<String> {
        match kind {
            Kind::Int(Prim::BoolU8) => vec![format!("if {v} > 1 {{ return Err(E_BOOL); }}")],
            Kind::Enum(n) => {
                let ms: Vec<String> = self.g.enum_(n).map(|e| e.2.iter().map(|(_, x)| x.to_string()).collect()).unwrap_or_default();
                vec![format!("match {v} {{ {} => {{}} _ => return Err(E_ENUM) }}", ms.join(" | "))]
            }
            Kind::Bits(n) if self.g.padmask(n) != 0 => vec![format!("if {v} & {}u64 != 0 {{ return Err(E_PAD); }}", self.g.padmask(n))],
            _ => vec![],
        }
    }

    fn count(&self, len: &Len) -> (String, Vec<String>) {
        match len {
            Len::Lit(n) => (format!("{n}u64"), vec![]),
            Len::Ref(r, mx) => (format!("v_{r}"), vec![format!("if v_{r} > {mx}u64 {{ return Err(E_COUNT); }}")]),
        }
    }

    fn body(&self, items: &[Item], rd: bool, ind: &str) -> Vec<String> {
        let mut ls: Vec<String> = Vec::new();
        let (fnk, x) = if rd { ("r", "c") } else { ("w", "w") };
        for it in items {
            if rd {
                ls.push("c.at = c.pos;".to_string());
            }
            match it {
                Item::Const { data, .. } => {
                    let bytes: Vec<String> = data.iter().map(|b| b.to_string()).collect();
                    let k = format!("&[{}]", bytes.join(", "));
                    ls.push(if rd { format!("c.konst({k})?;") } else { format!("w.put_const({k})?;") });
                }
                Item::Bytes { name, len, .. } => {
                    let idn = format!("F_{}", name.to_uppercase());
                    let (cnt, chk) = self.count(len);
                    if rd {
                        ls.extend(chk);
                        ls.push(format!("c.bytes({idn}, {cnt})?;"));
                    } else {
                        ls.push(format!("let e = w.next({idn})?;"));
                        ls.extend(chk);
                        ls.push(format!("w.put_bytes(e, {cnt})?;"));
                    }
                }
                Item::Int { name, kind, wh, .. } => {
                    let idn = format!("F_{}", name.to_uppercase());
                    let prim = self.g.base_of(kind);
                    let (w, b) = (prim.width(), if prim.le() { "true" } else { "false" });
                    let v = format!("v_{name}");
                    if rd {
                        ls.push(format!("let {v}: u64 = c.int({w}, {b})?;"));
                    } else {
                        ls.push(format!("let e = w.next({idn})?;"));
                        ls.push(format!("let {v}: u64 = e.val;"));
                        let hi = if w < 8 { format!(" || {v} >> {} != 0", 8 * w) } else { String::new() };
                        ls.push(format!("if e.len != {w}{hi} {{ return Err(E_TAPE); }}"));
                    }
                    ls.extend(self.checks(kind, &v));
                    if let Some(e) = wh {
                        ls.push(format!("if !{} {{ return Err(E_WHERE); }}", ex(e)));
                    }
                    ls.push(if rd { format!("c.emit({idn}, c.at, {w}, {v})?;") } else { format!("w.put({w}, {b}, {v})?;") });
                }
                Item::Sub { ty, .. } => ls.push(format!("{fnk}_{}({x})?;", ty.to_lowercase())),
                Item::Array { ty, len, .. } => {
                    let (cnt, chk) = self.count(len);
                    ls.extend(chk);
                    ls.push(format!("for _ in 0..{cnt} {{ {fnk}_{}({x})?; }}", ty.to_lowercase()));
                }
                Item::Match { on, arms } => {
                    ls.push(format!("match v_{on} {{"));
                    for (v, b) in arms {
                        ls.push(format!("    {v} => {{"));
                        ls.extend(self.body(b, rd, "        "));
                        ls.push("    }".to_string());
                    }
                    ls.push("    _ => return Err(E_MATCH),".to_string());
                    ls.push("}".to_string());
                }
            }
        }
        ls.into_iter().map(|l| format!("{ind}{l}")).collect()
    }
}

pub fn emit(g: &Grammar) -> String {
    let h = hash_hex(g);
    let hb: Vec<String> = (0..32).map(|i| format!("0x{}", &h[2 * i..2 * i + 2])).collect();
    let mut o: Vec<String> = vec![
        format!(
            "// GENERADO por comic v0. No editar.\n// modulo: {} v{}, entrypoint {}\n// grammar_hash (SHA-256 de la IR canonica): {h}",
            g.module, g.version, g.entry
        ),
        format!("pub const GRAMMAR_HASH: [u8; 32] = [{}];", hb.join(", ")),
        format!("pub const MIN_BYTES: usize = {};", g.total.min),
        format!("pub const MAX_BYTES: usize = {};", g.total.max),
        format!("pub const EV_MAX: usize = {};", g.total.ev),
        format!("pub const DEPTH: usize = {};", g.total.depth),
    ];
    for (i, n) in g.fields.iter().enumerate() {
        o.push(format!("pub const F_{}: u16 = {i};", n.to_uppercase()));
    }
    o.push(RT.to_string());
    let em = Em { g };
    for (n, items) in &g.structs {
        let low = n.to_lowercase();
        o.push(format!("fn r_{low}(c: &mut Rd) -> Result<(), u8> {{\n{}\n    Ok(())\n}}", em.body(items, true, "    ").join("\n")));
        o.push(format!("fn w_{low}(w: &mut Wr) -> Result<(), u8> {{\n{}\n    Ok(())\n}}", em.body(items, false, "    ").join("\n")));
    }
    let e = g.entry.to_lowercase();
    o.push(format!(
        r#"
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
}}"#
    ));
    o.join("\n") + "\n"
}
