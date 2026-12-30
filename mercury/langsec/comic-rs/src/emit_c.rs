// Backend C: C11 freestanding (solo <stdint.h> y <stddef.h>), sin heap, sin recursion, sin VLAs.
// El texto del runtime (rt_c.txt) es el mismo que usa comic.py: es parte del formato de salida.
use crate::ast::*;
use crate::canon::hash_hex;
use crate::check::{interval, iv_of, Ivs};

const RT: &str = include_str!("rt_c.txt");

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

fn ex(e: &Expr) -> String {
    match e {
        Expr::Lit(v) => format!("UINT64_C({v})"),
        Expr::Ref(n) => format!("v_{n}"),
        Expr::Bin(op @ (Op::Add | Op::Sub | Op::Shl | Op::Shr), a, b) => format!("comic_{}(&f, {}, {})", op.name(), ex(a), ex(b)),
        Expr::In(x, a, b) => format!("comic_in({}, {}, {})", ex(x), ex(a), ex(b)),
        Expr::Not(x) => format!("(!{})", ex(x)),
        Expr::Bin(op, a, b) => format!("({} {} {})", ex(a), bin(*op), ex(b)),
    }
}

/// Nombres de los campos enteros de un struct, incluidas las ramas de sus match.
fn int_names(items: &[Item], out: &mut Vec<String>) {
    for it in items {
        match it {
            Item::Int { name, .. } => out.push(name.clone()),
            Item::Match { arms, .. } => arms.iter().for_each(|(_, b)| int_names(b, out)),
            _ => {}
        }
    }
}

/// Mayor cantidad de iteraciones de cualquier lazo del codigo generado, mas 1.
fn unwind(g: &Grammar, enc: bool) -> i128 {
    fn reps(len: &Len, ivs: &Ivs) -> i128 {
        match len {
            Len::Lit(n) => *n as i128,
            Len::Ref(r, mx) => (*mx as i128).min(iv_of(ivs, r).1),
        }
    }
    fn walk(g: &Grammar, enc: bool, items: &[Item], ivs: &mut Ivs, m: &mut i128) {
        for it in items {
            match it {
                Item::Const { data, .. } => *m = (*m).max(data.len() as i128),
                Item::Int { name, kind, wh, .. } => ivs.push((name.clone(), interval(g, name, kind, wh.as_ref()))),
                Item::Bytes { len, .. } if enc => *m = (*m).max(reps(len, ivs)),
                Item::Array { len, .. } => *m = (*m).max(reps(len, ivs)),
                Item::Match { arms, .. } => arms.iter().for_each(|(_, b)| walk(g, enc, b, &mut ivs.clone(), m)),
                _ => {}
            }
        }
    }
    let mut m = 8;
    for (_, body) in &g.structs {
        walk(g, enc, body, &mut Vec::new(), &mut m);
    }
    m + 1
}

struct Em<'a> {
    g: &'a Grammar,
    p: String,
    up: String,
    nconst: usize,
}

impl Em<'_> {
    fn checks(&self, kind: &Kind, v: &str) -> Vec<String> {
        match kind {
            Kind::Int(Prim::BoolU8) => vec![format!("if ({v} > 1) return COMIC_E_BOOL;")],
            Kind::Enum(n) => {
                let cs: Vec<String> = self.g.enum_(n).map(|e| e.2.iter().map(|(_, x)| format!("case {x}:")).collect()).unwrap_or_default();
                vec![format!("switch ({v}) {{ {} break; default: return COMIC_E_ENUM; }}", cs.join(" "))]
            }
            Kind::Bits(n) if self.g.padmask(n) != 0 => vec![format!("if ({v} & UINT64_C({})) return COMIC_E_PAD;", self.g.padmask(n))],
            _ => vec![],
        }
    }

    fn count(&self, len: &Len) -> (String, Vec<String>) {
        match len {
            Len::Lit(n) => (format!("UINT64_C({n})"), vec![]),
            Len::Ref(r, mx) => (format!("v_{r}"), vec![format!("if (v_{r} > UINT64_C({mx})) return COMIC_E_COUNT;")]),
        }
    }

    fn body(&mut self, items: &[Item], rd: bool, ind: &str) -> Vec<String> {
        let mut ls: Vec<String> = Vec::new();
        let (p, up) = (self.p.clone(), self.up.clone());
        let (fnk, ctx) = if rd { ("r", "c") } else { ("w", "w") };
        for it in items {
            if rd {
                ls.push("c->at = c->pos;".to_string());
            }
            match it {
                Item::Const { data, .. } => {
                    let k = format!("{p}_k{}", self.nconst);
                    self.nconst += 1;
                    let bytes: Vec<String> = data.iter().map(|x| x.to_string()).collect();
                    ls.push(format!("{{ static const uint8_t {k}[{}] = {{{}}};", data.len(), bytes.join(",")));
                    let call = if rd { "const(c" } else { "put_const(w" };
                    ls.push(format!("  if ((s = comic_{call}, {k}, {}))) return s; }}", data.len()));
                }
                Item::Bytes { name, len, .. } => {
                    let idn = format!("{up}_F_{name}");
                    let (cnt, chk) = self.count(len);
                    if rd {
                        ls.extend(chk);
                        ls.push(format!("if ((s = comic_bytes(c, {idn}, {cnt}))) return s;"));
                    } else {
                        ls.push(format!("if ((s = comic_next(w, {idn}, &e))) return s;"));
                        ls.extend(chk);
                        ls.push(format!("if ((s = comic_put_bytes(w, e, {cnt}))) return s;"));
                    }
                }
                Item::Int { name, kind, wh, .. } => {
                    let idn = format!("{up}_F_{name}");
                    let prim = self.g.base_of(kind);
                    let (w, le) = (prim.width(), prim.le() as u8);
                    let v = format!("v_{name}");
                    if rd {
                        ls.push(format!("if ((s = comic_int(c, {w}, {le}, &{v}))) return s;"));
                    } else {
                        ls.push(format!("if ((s = comic_next(w, {idn}, &e))) return s;"));
                        ls.push(format!("{v} = e->val;"));
                        let hi = if w < 8 { format!(" || ({v} >> {})", 8 * w) } else { String::new() };
                        ls.push(format!("if (e->len != {w}{hi}) return COMIC_E_TAPE;"));
                    }
                    ls.extend(self.checks(kind, &v));
                    if let Some(e) = wh {
                        ls.push(format!("{{ int f = 0; int ok = {}; if (f) return COMIC_E_ARITH; if (!ok) return COMIC_E_WHERE; }}", ex(e)));
                    }
                    ls.push(if rd {
                        format!("if ((s = comic_emit(c, {idn}, c->at, {w}, {v}))) return s;")
                    } else {
                        format!("if ((s = comic_put(w, {w}, {le}, {v}))) return s;")
                    });
                }
                Item::Sub { ty, .. } => ls.push(format!("if ((s = {p}_{fnk}_{ty}({ctx}))) return s;")),
                Item::Array { ty, len, .. } => {
                    let (cnt, chk) = self.count(len);
                    ls.extend(chk);
                    ls.push(format!("for (uint64_t i = 0; i < {cnt}; i++) {{ if ((s = {p}_{fnk}_{ty}({ctx}))) return s; }}"));
                }
                Item::Match { on, arms } => {
                    ls.push(format!("switch (v_{on}) {{"));
                    for (v, b) in arms {
                        ls.push(format!("  case {v}: {{"));
                        ls.extend(self.body(b, rd, "    "));
                        ls.push("  } break;".to_string());
                    }
                    ls.push("  default: return COMIC_E_MATCH;".to_string());
                    ls.push("}".to_string());
                }
            }
        }
        ls.into_iter().map(|l| format!("{ind}{l}")).collect()
    }
}

pub fn emit(g: &Grammar) -> String {
    let p = g.prefix();
    let up = p.to_uppercase();
    let h = hash_hex(g);
    let hb: Vec<String> = (0..32).map(|i| format!("0x{}", &h[2 * i..2 * i + 2])).collect();
    let mut o: Vec<String> = vec![
        format!(
            "/* GENERADO por comic v0. No editar.\n * modulo: {} v{}, entrypoint {}\n * grammar_hash (SHA-256 de la IR canonica): {h}\n */",
            g.module, g.version, g.entry
        ),
        RT.to_string(),
        format!("#define {up}_MIN_BYTES {}u", g.total.min),
        format!("#define {up}_MAX_BYTES {}u", g.total.max),
        format!("#define {up}_EV_MAX {}u", g.total.ev),
        format!("#define {up}_DEPTH {}u", g.total.depth),
        format!("#define {up}_UNWIND_PARSE {}u  /* mayor cota de lazo del reconocedor, mas 1 */", unwind(g, false)),
        format!("#define {up}_UNWIND_ENCODE {}u  /* idem, incluyendo las copias del serializador */", unwind(g, true)),
        format!("static const uint8_t {up}_GRAMMAR_HASH[32] = {{{}}};", hb.join(",")),
        "enum {".to_string(),
    ];
    for (i, n) in g.fields.iter().enumerate() {
        o.push(format!("  {up}_F_{n} = {i},"));
    }
    o.push("};".to_string());
    let mut em = Em { g, p: p.clone(), up: up.clone(), nconst: 0 };
    for (n, items) in &g.structs {
        let mut names = Vec::new();
        int_names(items, &mut names);
        let vs: String = names.iter().map(|x| format!("  uint64_t v_{x} = 0; (void)v_{x};\n")).collect();
        let rb = em.body(items, true, "  ").join("\n");
        o.push(format!("static int {p}_r_{n}(comic_rd *c) {{\n  int s = 0; (void)s; (void)c;\n{vs}{rb}\n  return COMIC_OK;\n}}"));
        let wb = em.body(items, false, "  ").join("\n");
        o.push(format!(
            "static int {p}_w_{n}(comic_wr *w) {{\n  int s = 0; const comic_ev *e = 0; (void)s; (void)e; (void)w;\n{vs}{wb}\n  return COMIC_OK;\n}}"
        ));
    }
    let e = &g.entry;
    o.push(format!(
        r#"
/* Analiza b[0..len) completo. Con ev == 0 solo reconoce. Devuelve COMIC_OK o el primer error en
 * orden de cable; *err_at recibe el offset del item que fallo. */
static inline int {p}_parse(const uint8_t *b, size_t len, comic_ev *ev, size_t cap, size_t *n, size_t *err_at) {{
  size_t dummy;
  if (!err_at) err_at = &dummy;
  if (len > {up}_MAX_BYTES) {{ *err_at = {up}_MAX_BYTES; return COMIC_E_TOOLONG; }}
  comic_rd c = {{ b, 0, (uint32_t)len, 0, ev, 0, cap > 0xffffffffu ? 0xffffffffu : (uint32_t)cap, ev != 0 }};
  int s = {p}_r_{e}(&c);
  if (s) {{ *err_at = c.at; return s; }}
  *err_at = c.pos;
  if (c.pos != c.end) return COMIC_E_TRAIL;
  if (n) *n = c.n;
  return COMIC_OK;
}}
static inline int {p}_validate(const uint8_t *b, size_t len, size_t *err_at) {{ return {p}_parse(b, len, 0, 0, 0, err_at); }}
/* Serializa la cinta ev[0..n). Los eventos de bytes apuntan a src. Rechaza toda cinta invalida. */
static inline int {p}_encode(const comic_ev *ev, size_t n, const uint8_t *src, size_t srclen, uint8_t *out, size_t cap, size_t *outlen) {{
  if (n > 0xffffffffu || srclen > 0xffffffffu) return COMIC_E_TAPE;
  comic_wr w = {{ ev, (uint32_t)n, 0, src, (uint32_t)srclen, out, 0, cap > {up}_MAX_BYTES ? {up}_MAX_BYTES : (uint32_t)cap }};
  int s = {p}_w_{e}(&w);
  if (s) return s;
  if (w.i != w.n) return COMIC_E_TAPE;
  *outlen = w.pos;
  return COMIC_OK;
}}"#
    ));
    o.join("\n") + "\n"
}
