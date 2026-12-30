// Parser descendente de comic. Resuelve nombres mientras lee (L1: todo se declara antes de usarse),
// tipa las expresiones (entero o booleano) y pliega las expresiones constantes.
use crate::ast::*;
use crate::lexer::{lex, Tok, Token};

const SIGNED: [&str; 3] = ["i16_le", "i32_le", "i64_le"];
const WORDS: [&str; 13] =
    ["module", "const", "enum", "bitfield", "struct", "entrypoint", "field", "match", "where", "eof", "in", "max", "pad_zero"];

fn is_keyword(n: &str) -> bool {
    WORDS.contains(&n) || SIGNED.contains(&n) || Prim::from_name(n).is_some()
}

type R<T> = Result<T, String>;
/// Campos enteros visibles en un punto de un struct, con su tipo.
type Scope = Vec<(String, Kind)>;

fn lookup<'a>(scope: &'a Scope, n: &str) -> Option<&'a Kind> {
    scope.iter().rev().find(|(k, _)| k == n).map(|(_, v)| v)
}

struct Parser {
    t: Vec<Token>,
    i: usize,
    g: Grammar,
}

impl Parser {
    fn err<T>(&self, m: impl AsRef<str>) -> R<T> {
        let line = if self.t.is_empty() { 1 } else { self.t[self.i.min(self.t.len() - 1)].line };
        Err(format!("linea {line}: {}", m.as_ref()))
    }
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i).map(|t| &t.tok)
    }
    fn at(&self, v: &str) -> bool {
        match self.peek() {
            Some(Tok::Id(s)) => s == v,
            Some(Tok::P(p)) => *p == v,
            _ => false,
        }
    }
    fn eat(&mut self, v: &str) -> R<()> {
        if !self.at(v) {
            return self.err(format!("se esperaba '{v}'"));
        }
        self.i += 1;
        Ok(())
    }
    fn opt(&mut self, v: &str) -> bool {
        let hit = self.at(v);
        if hit {
            self.i += 1;
        }
        hit
    }
    fn ident(&mut self) -> R<String> {
        match self.peek() {
            Some(Tok::Id(s)) => {
                let s = s.clone();
                self.i += 1;
                Ok(s)
            }
            _ => self.err("se esperaba un identificador"),
        }
    }
    fn is_num(&self) -> bool {
        matches!(self.peek(), Some(Tok::Num(_)))
    }
    fn num(&mut self) -> R<u64> {
        match self.peek() {
            Some(Tok::Num(v)) => {
                let v = *v;
                self.i += 1;
                match v {
                    Some(x) => Ok(x),
                    None => self.err("literal fuera de u64"),
                }
            }
            _ => self.err("se esperaba un numero"),
        }
    }
    fn punct(&self) -> Option<&'static str> {
        match self.peek() {
            Some(Tok::P(p)) => Some(p),
            _ => None,
        }
    }

    // ---- expresiones: devuelven (es_booleano, arbol) ----
    fn atom(&mut self, scope: &Scope) -> R<(bool, Expr)> {
        if self.is_num() {
            return Ok((false, Expr::Lit(self.num()?)));
        }
        if self.opt("(") {
            let e = self.expr(scope)?;
            self.eat(")")?;
            return Ok(e);
        }
        let n = self.ident()?;
        if self.opt("::") {
            let m = self.ident()?;
            let v = self.g.enum_(&n).and_then(|e| e.2.iter().find(|(k, _)| *k == m)).map(|(_, v)| *v);
            return match v {
                Some(v) => Ok((false, Expr::Lit(v))),
                None => self.err(format!("'{n}::{m}' no existe")),
            };
        }
        if let Some(v) = self.g.konst(&n) {
            return Ok((false, Expr::Lit(v)));
        }
        if lookup(scope, &n).is_none() {
            return self.err(format!("'{n}' no es un campo entero ya leido ni una constante"));
        }
        Ok((false, Expr::Ref(n)))
    }

    fn arith(&mut self, scope: &Scope) -> R<(bool, Expr)> {
        let (t, mut e) = self.atom(scope)?;
        let mut first: Option<&'static str> = None;
        while let Some(p) = self.punct() {
            let op = match p {
                "+" => Op::Add,
                "-" => Op::Sub,
                "&" => Op::And,
                "|" => Op::Or,
                "^" => Op::Xor,
                "<<" => Op::Shl,
                ">>" => Op::Shr,
                _ => break,
            };
            if first.is_some_and(|f| f != p) {
                return self.err("mezcla de operadores aritmeticos sin parentesis");
            }
            first = Some(p);
            self.i += 1;
            let (t2, e2) = self.atom(scope)?;
            if t || t2 {
                return self.err("operador aritmetico sobre un booleano");
            }
            e = Expr::Bin(op, Box::new(e), Box::new(e2));
        }
        Ok((t, e))
    }

    fn cmp(&mut self, scope: &Scope) -> R<(bool, Expr)> {
        if self.opt("!") {
            let (t, e) = self.cmp(scope)?;
            if !t {
                return self.err("'!' sobre un entero");
            }
            return Ok((true, Expr::Not(Box::new(e))));
        }
        let (t, e) = self.arith(scope)?;
        let op = match self.punct() {
            Some("==") => Some(Op::Eq),
            Some("!=") => Some(Op::Ne),
            Some("<") => Some(Op::Lt),
            Some("<=") => Some(Op::Le),
            Some(">") => Some(Op::Gt),
            Some(">=") => Some(Op::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.i += 1;
            let (t2, e2) = self.arith(scope)?;
            if t || t2 {
                return self.err("comparacion sobre un booleano");
            }
            return Ok((true, Expr::Bin(op, Box::new(e), Box::new(e2))));
        }
        if self.opt("in") {
            let (ta, a) = self.arith(scope)?;
            self.eat("..=")?;
            let (tb, b) = self.arith(scope)?;
            if t || ta || tb {
                return self.err("'in' sobre un booleano");
            }
            return Ok((true, Expr::In(Box::new(e), Box::new(a), Box::new(b))));
        }
        Ok((t, e))
    }

    fn expr(&mut self, scope: &Scope) -> R<(bool, Expr)> {
        let (t, mut e) = self.cmp(scope)?;
        let mut first: Option<&'static str> = None;
        while let Some(p) = self.punct() {
            if p != "&&" && p != "||" {
                break;
            }
            if first.is_some_and(|f| f != p) {
                return self.err("mezcla de && y || sin parentesis");
            }
            first = Some(p);
            self.i += 1;
            let (t2, e2) = self.cmp(scope)?;
            if !t || !t2 {
                return self.err("operador logico sobre un entero");
            }
            e = Expr::Bin(if p == "&&" { Op::Land } else { Op::Lor }, Box::new(e), Box::new(e2));
        }
        Ok((t, e))
    }

    fn const_expr(&mut self) -> R<u64> {
        let (t, e) = self.expr(&Vec::new())?;
        match (t, eval(&e, &|_| 0)) {
            (false, Ok(Val::I(v))) => Ok(v),
            _ => self.err("la expresion constante no es un entero valido"),
        }
    }

    /// Bytes de una constante de tipo primitivo, en el orden del cable.
    fn encode(&self, prim: Prim, v: u64) -> R<Vec<u8>> {
        if v > prim.mask() || (prim == Prim::BoolU8 && v > 1) {
            return self.err("constante fuera del tipo");
        }
        let le = v.to_le_bytes();
        let mut out: Vec<u8> = le[..prim.width()].to_vec();
        if !prim.le() {
            out.reverse();
        }
        Ok(out)
    }

    fn length(&mut self, scope: &Scope) -> R<Option<Len>> {
        if !self.opt("[") {
            return Ok(None);
        }
        let ln = if self.is_num() {
            let n = self.num()?;
            if n == 0 {
                return self.err("arreglo de 0 elementos");
            }
            Len::Lit(n)
        } else {
            let r = self.ident()?;
            if lookup(scope, &r).is_none() {
                return self.err(format!("'{r}' no es un campo entero ya leido"));
            }
            self.eat(";")?;
            self.eat("max")?;
            self.eat("=")?;
            Len::Ref(r, self.num()?)
        };
        self.eat("]")?;
        if self.at("[") {
            return self.err("arreglos anidados: no implementado en v0");
        }
        Ok(Some(ln))
    }

    fn items(&mut self, names: &mut Vec<String>, scope: &mut Scope, closer: &str) -> R<Vec<Item>> {
        let mut out = Vec::new();
        while !self.at(closer) {
            if self.opt("const") {
                let n = self.ident()?;
                if names.contains(&n) || is_keyword(&n) {
                    return self.err(format!("nombre repetido '{n}'"));
                }
                names.push(n.clone());
                self.eat(":")?;
                let t = self.ident()?;
                let prim = match Prim::from_name(&t) {
                    Some(p) => p,
                    None => return self.err(format!("tipo de constante invalido '{t}'")),
                };
                let data = if self.opt("[") {
                    if prim != Prim::U8 {
                        return self.err("solo u8[N] puede ser constante de bytes");
                    }
                    let cnt = self.num()?;
                    self.eat("]")?;
                    self.eat("=")?;
                    self.eat("[")?;
                    let mut bs = Vec::new();
                    while !self.at("]") {
                        bs.push(self.num()?);
                        if !self.opt(",") {
                            break;
                        }
                    }
                    self.eat("]")?;
                    if bs.len() as u64 != cnt || cnt == 0 || bs.iter().any(|x| *x > 255) {
                        return self.err("la constante no coincide con u8[N]");
                    }
                    bs.iter().map(|x| *x as u8).collect()
                } else {
                    self.eat("=")?;
                    let v = self.const_expr()?;
                    self.encode(prim, v)?
                };
                self.eat(";")?;
                out.push(Item::Const { name: n, data });
            } else if self.opt("field") {
                let n = self.ident()?;
                if names.contains(&n) || is_keyword(&n) || self.g.konst(&n).is_some() {
                    return self.err(format!("nombre reservado o repetido '{n}'"));
                }
                names.push(n.clone());
                self.eat(":")?;
                let t = self.ident()?;
                if SIGNED.contains(&t.as_str()) {
                    return self.err("enteros con signo: no implementado en v0");
                }
                let ln = self.length(scope)?;
                let is_struct = self.g.struct_(&t).is_some();
                match ln {
                    None if is_struct => out.push(Item::Sub { name: n, ty: t }),
                    Some(len) if is_struct => out.push(Item::Array { name: n, ty: t, len }),
                    Some(len) if t == "u8" => {
                        self.g.fields.push(n.clone());
                        out.push(Item::Bytes { name: n, fid: self.g.fields.len() - 1, len });
                    }
                    Some(_) => return self.err("solo se admiten arreglos de u8 o de struct en v0"),
                    None => {
                        let kind = if let Some(p) = Prim::from_name(&t) {
                            Kind::Int(p)
                        } else if self.g.enum_(&t).is_some() {
                            Kind::Enum(t)
                        } else if self.g.bits_(&t).is_some() {
                            Kind::Bits(t)
                        } else {
                            return self.err(format!("tipo '{t}' no declarado antes de usarse"));
                        };
                        self.g.fields.push(n.clone());
                        let fid = self.g.fields.len() - 1;
                        scope.push((n.clone(), kind.clone()));
                        let mut wh = None;
                        if self.opt("where") {
                            let (tt, e) = self.expr(scope)?;
                            if !tt {
                                return self.err("el predicado where no es booleano");
                            }
                            wh = Some(e);
                        }
                        out.push(Item::Int { name: n, fid, kind, wh });
                    }
                }
                if self.at("where") {
                    return self.err("where solo se admite en campos enteros");
                }
                self.eat(";")?;
            } else if self.opt("match") {
                let on = self.ident()?;
                let on_kind = match lookup(scope, &on) {
                    Some(k) => k.clone(),
                    None => return self.err(format!("'{on}' no es un campo entero ya leido")),
                };
                self.eat("{")?;
                let mut arms: Vec<(u64, Vec<Item>)> = Vec::new();
                while !self.at("}") {
                    let v = if self.is_num() {
                        self.num()?
                    } else {
                        let e = self.ident()?;
                        self.eat("::")?;
                        let m = self.ident()?;
                        let member = if on_kind == Kind::Enum(e.clone()) {
                            self.g.enum_(&e).and_then(|d| d.2.iter().find(|(k, _)| *k == m)).map(|(_, v)| *v)
                        } else {
                            None
                        };
                        match member {
                            Some(v) => v,
                            None => return self.err(format!("'{e}::{m}' no es un valor del discriminante")),
                        }
                    };
                    if arms.iter().any(|a| a.0 == v) {
                        return self.err(format!("rama repetida {v}"));
                    }
                    self.eat("=>")?;
                    self.eat("{")?;
                    let mut inner = scope.clone();
                    let body = self.items(names, &mut inner, "}")?;
                    self.eat("}")?;
                    arms.push((v, body));
                }
                self.eat("}")?;
                if arms.is_empty() {
                    return self.err("match sin ramas");
                }
                arms.sort_by_key(|a| a.0);
                out.push(Item::Match { on, arms });
            } else {
                return self.err("se esperaba const, field, match o el cierre");
            }
        }
        Ok(out)
    }

    fn uint_type(&mut self) -> R<Prim> {
        let t = self.ident()?;
        match Prim::from_name(&t) {
            Some(p) if p != Prim::BoolU8 => Ok(p),
            _ => self.err(format!("'{t}' no es un tipo entero sin signo")),
        }
    }

    fn declare(&self, top: &mut Vec<String>, n: &str) -> R<()> {
        if is_keyword(n) || top.iter().any(|t| t == n) {
            return self.err(format!("nombre reservado o repetido '{n}'"));
        }
        top.push(n.to_string());
        Ok(())
    }

    fn module(&mut self) -> R<()> {
        self.eat("module")?;
        let mut name = vec![self.ident()?];
        while self.opt(".") {
            name.push(self.ident()?);
        }
        self.g.module = name.join(".");
        let v = self.ident()?;
        let digits = v.strip_prefix('v').unwrap_or("");
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return self.err("se esperaba la version, por ejemplo v1");
        }
        let trimmed = digits.trim_start_matches('0');
        self.g.version = if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() };
        self.eat(";")
    }

    fn top(&mut self) -> R<()> {
        self.module()?;
        let mut top: Vec<String> = Vec::new();
        while self.peek().is_some() {
            if !self.g.entry.is_empty() {
                return self.err("el entrypoint debe ser la ultima declaracion");
            }
            if self.opt("const") {
                let n = self.ident()?;
                self.declare(&mut top, &n)?;
                self.eat(":")?;
                let t = self.ident()?;
                let prim = match Prim::from_name(&t) {
                    Some(p) => p,
                    None => return self.err("tipo de constante invalido"),
                };
                self.eat("=")?;
                let v = self.const_expr()?;
                self.encode(prim, v)?;
                self.eat(";")?;
                self.g.consts.push((n, v));
            } else if self.opt("enum") {
                let n = self.ident()?;
                self.declare(&mut top, &n)?;
                self.eat(":")?;
                let base = self.uint_type()?;
                self.eat("{")?;
                let mut ms: Vec<(String, u64)> = Vec::new();
                while !self.at("}") {
                    let m = self.ident()?;
                    self.eat("=")?;
                    let v = self.num()?;
                    if v > base.mask() || ms.iter().any(|(a, b)| *a == m || *b == v) {
                        return self.err(format!("miembro invalido o repetido '{m}'"));
                    }
                    ms.push((m, v));
                    if !self.opt(",") {
                        break;
                    }
                }
                self.eat("}")?;
                if ms.is_empty() {
                    return self.err("enum vacio");
                }
                ms.sort_by_key(|m| m.1);
                self.g.enums.push((n, base, ms));
            } else if self.opt("bitfield") {
                let n = self.ident()?;
                self.declare(&mut top, &n)?;
                self.eat(":")?;
                let base = self.uint_type()?;
                self.eat("{")?;
                let mut its: Vec<(String, u64)> = Vec::new();
                while !self.at("}") {
                    let m = self.ident()?;
                    self.eat(":")?;
                    let w = self.num()?;
                    if w == 0 || (m != "pad_zero" && its.iter().any(|(a, _)| *a == m)) {
                        return self.err(format!("item de bitfield invalido '{m}'"));
                    }
                    its.push((m, w));
                    if !self.opt(",") {
                        break;
                    }
                }
                self.eat("}")?;
                let total: u128 = its.iter().map(|(_, w)| *w as u128).sum();
                if total != 8 * base.width() as u128 {
                    return self.err("los bits del bitfield no suman el ancho del tipo base");
                }
                self.g.bits.push((n, base, its));
            } else if self.at("struct") || self.at("entrypoint") {
                let is_entry = self.ident()? == "entrypoint";
                let n = self.ident()?;
                self.declare(&mut top, &n)?;
                self.eat("{")?;
                let body = self.items(&mut Vec::new(), &mut Vec::new(), if is_entry { "eof" } else { "}" })?;
                if is_entry {
                    self.eat("eof")?;
                    self.eat(";")?;
                    self.g.entry = n.clone();
                }
                self.eat("}")?;
                self.g.structs.push((n, body));
            } else {
                return self.err("se esperaba const, enum, bitfield, struct o entrypoint");
            }
        }
        if self.g.entry.is_empty() {
            return Err("falta el entrypoint".to_string());
        }
        Ok(())
    }
}

/// Lee una gramatica. No calcula cotas: eso es `check::analyze`.
pub fn parse(src: &str) -> Result<Grammar, String> {
    let mut p = Parser { t: lex(src)?, i: 0, g: Grammar::default() };
    p.top()?;
    Ok(p.g)
}
