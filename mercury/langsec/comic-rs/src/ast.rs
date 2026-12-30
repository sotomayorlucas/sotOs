// Arbol de una gramatica comic ya resuelta (nombres ligados, constantes plegadas por el parser).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prim {
    U8,
    U16Le,
    U16Be,
    U32Le,
    U32Be,
    U64Le,
    U64Be,
    BoolU8,
}

pub const PRIM_NAMES: [(&str, Prim); 8] = [
    ("u8", Prim::U8),
    ("u16_le", Prim::U16Le),
    ("u16_be", Prim::U16Be),
    ("u32_le", Prim::U32Le),
    ("u32_be", Prim::U32Be),
    ("u64_le", Prim::U64Le),
    ("u64_be", Prim::U64Be),
    ("bool_u8", Prim::BoolU8),
];

impl Prim {
    pub fn from_name(s: &str) -> Option<Prim> {
        PRIM_NAMES.iter().find(|(n, _)| *n == s).map(|(_, p)| *p)
    }
    pub fn name(self) -> &'static str {
        PRIM_NAMES.iter().find(|(_, p)| *p == self).map(|(n, _)| *n).unwrap_or("?")
    }
    pub fn width(self) -> usize {
        match self {
            Prim::U8 | Prim::BoolU8 => 1,
            Prim::U16Le | Prim::U16Be => 2,
            Prim::U32Le | Prim::U32Be => 4,
            Prim::U64Le | Prim::U64Be => 8,
        }
    }
    /// Little-endian segun la tabla del lenguaje (los de un byte figuran como "no LE").
    pub fn le(self) -> bool {
        matches!(self, Prim::U16Le | Prim::U32Le | Prim::U64Le)
    }
    /// Mayor valor representable en el ancho del tipo.
    pub fn mask(self) -> u64 {
        if self.width() == 8 { u64::MAX } else { (1u64 << (8 * self.width())) - 1 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Land,
    Lor,
}

impl Op {
    pub fn name(self) -> &'static str {
        match self {
            Op::Add => "add",
            Op::Sub => "sub",
            Op::And => "and",
            Op::Or => "or",
            Op::Xor => "xor",
            Op::Shl => "shl",
            Op::Shr => "shr",
            Op::Eq => "eq",
            Op::Ne => "ne",
            Op::Lt => "lt",
            Op::Le => "le",
            Op::Gt => "gt",
            Op::Ge => "ge",
            Op::Land => "land",
            Op::Lor => "lor",
        }
    }
    pub fn is_arith(self) -> bool {
        matches!(self, Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr)
    }
    pub fn is_cmp(self) -> bool {
        matches!(self, Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Expr {
    Lit(u64),
    Ref(String),
    Not(Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    In(Box<Expr>, Box<Expr>, Box<Expr>),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Len {
    Lit(u64),
    Ref(String, u64),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Kind {
    Int(Prim),
    Enum(String),
    Bits(String),
}

#[derive(Clone, Debug)]
pub enum Item {
    Const { name: String, data: Vec<u8> },
    Bytes { name: String, fid: usize, len: Len },
    Int { name: String, fid: usize, kind: Kind, wh: Option<Expr> },
    Sub { name: String, ty: String },
    Array { name: String, ty: String, len: Len },
    Match { on: String, arms: Vec<(u64, Vec<Item>)> },
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Info {
    pub min: u128,
    pub max: u128,
    pub ev: u128,
    pub depth: u128,
}

#[derive(Debug, Default)]
pub struct Grammar {
    pub module: String,
    pub version: String,
    pub consts: Vec<(String, u64)>,
    /// (nombre, tipo base, miembros ordenados por valor)
    pub enums: Vec<(String, Prim, Vec<(String, u64)>)>,
    /// (nombre, tipo base, items en orden de declaracion: el primero ocupa los bits bajos)
    pub bits: Vec<(String, Prim, Vec<(String, u64)>)>,
    pub structs: Vec<(String, Vec<Item>)>,
    pub fields: Vec<String>,
    pub entry: String,
    pub info: Vec<(String, Info)>,
    pub total: Info,
}

impl Grammar {
    pub fn konst(&self, n: &str) -> Option<u64> {
        self.consts.iter().find(|(k, _)| k == n).map(|(_, v)| *v)
    }
    pub fn enum_(&self, n: &str) -> Option<&(String, Prim, Vec<(String, u64)>)> {
        self.enums.iter().find(|e| e.0 == n)
    }
    pub fn bits_(&self, n: &str) -> Option<&(String, Prim, Vec<(String, u64)>)> {
        self.bits.iter().find(|e| e.0 == n)
    }
    pub fn struct_(&self, n: &str) -> Option<&Vec<Item>> {
        self.structs.iter().find(|s| s.0 == n).map(|s| &s.1)
    }
    pub fn base_of(&self, k: &Kind) -> Prim {
        match k {
            Kind::Int(p) => *p,
            Kind::Enum(n) => self.enum_(n).map(|e| e.1).unwrap_or(Prim::U8),
            Kind::Bits(n) => self.bits_(n).map(|e| e.1).unwrap_or(Prim::U8),
        }
    }
    /// Mascara de los bits pad_zero de un bitfield.
    pub fn padmask(&self, n: &str) -> u64 {
        let mut mask: u128 = 0;
        let mut sh: u32 = 0;
        if let Some((_, _, items)) = self.bits_(n) {
            for (m, w) in items {
                if m == "pad_zero" {
                    mask |= ((1u128 << *w) - 1) << sh;
                }
                sh += *w as u32;
            }
        }
        mask as u64
    }
    pub fn prefix(&self) -> String {
        format!("{}_v{}", self.module.replace('.', "_"), self.version)
    }
}

/// Valor de una expresion: entero u64 o booleano.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Val {
    I(u64),
    B(bool),
}

impl Val {
    pub fn int(self) -> u64 {
        match self {
            Val::I(v) => v,
            Val::B(b) => b as u64,
        }
    }
    pub fn truth(self) -> bool {
        match self {
            Val::I(v) => v != 0,
            Val::B(b) => b,
        }
    }
}

/// Error de aritmetica verificada (desborde, resta negativa, desplazamiento >= 64).
pub struct ArithFail;

/// Evaluador de expresiones sobre un entorno nombre -> valor. `&&` y `||` cortan.
pub fn eval(e: &Expr, env: &dyn Fn(&str) -> u64) -> Result<Val, ArithFail> {
    Ok(match e {
        Expr::Lit(v) => Val::I(*v),
        Expr::Ref(n) => Val::I(env(n)),
        Expr::Not(x) => Val::B(!eval(x, env)?.truth()),
        Expr::In(x, a, b) => {
            let (x, a, b) = (eval(x, env)?.int(), eval(a, env)?.int(), eval(b, env)?.int());
            Val::B(a <= x && x <= b)
        }
        Expr::Bin(Op::Land, a, b) => Val::B(eval(a, env)?.truth() && eval(b, env)?.truth()),
        Expr::Bin(Op::Lor, a, b) => Val::B(eval(a, env)?.truth() || eval(b, env)?.truth()),
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval(a, env)?.int(), eval(b, env)?.int());
            match op {
                Op::Add => Val::I(a.checked_add(b).ok_or(ArithFail)?),
                Op::Sub => Val::I(a.checked_sub(b).ok_or(ArithFail)?),
                Op::Shl => Val::I(if b >= 64 { return Err(ArithFail) } else { a << b }),
                Op::Shr => Val::I(if b >= 64 { return Err(ArithFail) } else { a >> b }),
                Op::And => Val::I(a & b),
                Op::Or => Val::I(a | b),
                Op::Xor => Val::I(a ^ b),
                Op::Eq => Val::B(a == b),
                Op::Ne => Val::B(a != b),
                Op::Lt => Val::B(a < b),
                Op::Le => Val::B(a <= b),
                Op::Gt => Val::B(a > b),
                Op::Ge => Val::B(a >= b),
                Op::Land | Op::Lor => Val::B(false),
            }
        }
    })
}
