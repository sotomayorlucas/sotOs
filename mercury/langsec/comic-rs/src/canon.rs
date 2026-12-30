// IR canonica (texto) y grammar_hash = SHA-256 de ese texto.
// Las declaraciones salen en el orden en que el entrypoint las necesita, cada una una sola vez.
use crate::ast::*;

mod sha {
    include!("../../cvm/sha256.rs");
}

fn ex(e: &Expr) -> String {
    match e {
        Expr::Lit(v) => v.to_string(),
        Expr::Ref(n) => format!("${n}"),
        Expr::Not(x) => format!("(not {})", ex(x)),
        Expr::Bin(op, a, b) => format!("({} {} {})", op.name(), ex(a), ex(b)),
        Expr::In(x, a, b) => format!("(in {} {} {})", ex(x), ex(a), ex(b)),
    }
}

fn ln(l: &Len) -> String {
    match l {
        Len::Lit(n) => n.to_string(),
        Len::Ref(r, mx) => format!("${r} max {mx}"),
    }
}

struct Canon<'a> {
    g: &'a Grammar,
    out: Vec<String>,
    done: Vec<String>,
}

impl Canon<'_> {
    fn need(&mut self, n: &str) {
        if self.done.iter().any(|d| d == n) {
            return;
        }
        self.done.push(n.to_string());
        if let Some((_, base, ms)) = self.g.enum_(n) {
            let ms: Vec<String> = ms.iter().map(|(m, v)| format!("{m}={v}")).collect();
            self.out.push(format!("enum {n} {} {}", base.name(), ms.join(" ")));
        } else if let Some((_, base, its)) = self.g.bits_(n) {
            let its: Vec<String> = its.iter().map(|(m, w)| format!("{m}:{w}")).collect();
            self.out.push(format!("bitfield {n} {} {}", base.name(), its.join(" ")));
        } else if let Some(items) = self.g.struct_(n) {
            let lines = self.body(items);
            self.out.push(format!("struct {n}"));
            self.out.extend(lines);
            self.out.push("endstruct".to_string());
        }
    }

    fn body(&mut self, items: &[Item]) -> Vec<String> {
        let mut ls = Vec::new();
        for it in items {
            match it {
                Item::Const { name, data } => {
                    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
                    ls.push(format!("const {name} {hex}"));
                }
                Item::Bytes { name, len, .. } => ls.push(format!("field {name} bytes {}", ln(len))),
                Item::Int { name, kind, wh, .. } => {
                    let k = match kind {
                        Kind::Int(p) => p.name().to_string(),
                        Kind::Enum(n) => {
                            self.need(n);
                            format!("enum {n}")
                        }
                        Kind::Bits(n) => {
                            self.need(n);
                            format!("bits {n}")
                        }
                    };
                    let w = wh.as_ref().map(|e| format!(" where {}", ex(e))).unwrap_or_default();
                    ls.push(format!("field {name} {k}{w}"));
                }
                Item::Sub { name, ty } => {
                    self.need(ty);
                    ls.push(format!("sub {name} {ty}"));
                }
                Item::Array { name, ty, len } => {
                    self.need(ty);
                    ls.push(format!("array {name} {ty} {}", ln(len)));
                }
                Item::Match { on, arms } => {
                    ls.push(format!("match ${on}"));
                    for (v, b) in arms {
                        ls.push(format!("arm {v}"));
                        ls.extend(self.body(b));
                        ls.push("endarm".to_string());
                    }
                    ls.push("endmatch".to_string());
                }
            }
        }
        ls
    }
}

pub fn canon(g: &Grammar) -> String {
    let mut c = Canon { g, out: Vec::new(), done: Vec::new() };
    let entry = c.body(g.struct_(&g.entry).map(|v| v.as_slice()).unwrap_or(&[]));
    let mut all = vec!["comic-ir 0".to_string(), format!("module {} {}", g.module, g.version)];
    all.extend(c.out);
    all.push(format!("entry {}", g.entry));
    all.extend(entry);
    all.push("endentry".to_string());
    all.join("\n") + "\n"
}

pub fn hash_bytes(g: &Grammar) -> [u8; 32] {
    sha::sha256(canon(g).as_bytes())
}

pub fn hash_hex(g: &Grammar) -> String {
    hash_bytes(g).iter().map(|b| format!("{b:02x}")).collect()
}
