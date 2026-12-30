// Lexer de comic: espacios, comentarios //, numeros decimales o 0x con '_', identificadores ASCII
// y puntuacion (los operadores de dos y tres caracteres ganan sobre los de uno).

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Tok {
    /// None: el literal no entra en u64 (el error se da al consumirlo, como en la referencia).
    Num(Option<u64>),
    Id(String),
    P(&'static str),
}

pub struct Token {
    pub tok: Tok,
    pub line: usize,
}

const PUNCT: [&str; 30] = [
    "..=", "=>", "::", "==", "!=", "<=", ">=", "<<", ">>", "&&", "||", "{", "}", "[", "]", "(", ")", ";", ":", ",", "=", ".", "<", ">",
    "!", "+", "-", "&", "|", "^",
];

fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Texto de un caracter como lo imprime repr() de Python para los casos comunes.
fn repr(c: char) -> String {
    match c {
        '\'' => "\"'\"".to_string(),
        '\\' => "'\\\\'".to_string(),
        '\t' => "'\\t'".to_string(),
        '\r' => "'\\r'".to_string(),
        '\n' => "'\\n'".to_string(),
        c if (c as u32) < 0x20 || c as u32 == 0x7f => format!("'\\x{:02x}'", c as u32),
        c => format!("'{c}'"),
    }
}

fn number(text: &str) -> Result<Option<u64>, String> {
    let t: String = text.chars().filter(|c| *c != '_').collect();
    let (digits, radix) = match t.strip_prefix("0x") {
        Some(h) => (h, 16u32),
        None => (t.as_str(), 10u32),
    };
    if digits.is_empty() {
        return Err(format!("literal hexadecimal sin digitos '{text}'"));
    }
    let mut v: u64 = 0;
    for d in digits.chars() {
        let d = d.to_digit(radix).unwrap_or(0) as u64;
        v = match v.checked_mul(radix as u64).and_then(|x| x.checked_add(d)) {
            Some(x) => x,
            None => return Ok(None),
        };
    }
    Ok(Some(v))
}

pub fn lex(src: &str) -> Result<Vec<Token>, String> {
    let s: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    while i < s.len() {
        let c = s[i];
        if is_space(c) {
            if c == '\n' {
                line += 1;
            }
            i += 1;
        } else if c == '/' && s.get(i + 1) == Some(&'/') {
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
        } else if c.is_ascii_digit() {
            let start = i;
            let hex = c == '0' && s.get(i + 1) == Some(&'x') && s.get(i + 2).is_some_and(|d| d.is_ascii_hexdigit() || *d == '_');
            if hex {
                i += 2;
                while i < s.len() && (s[i].is_ascii_hexdigit() || s[i] == '_') {
                    i += 1;
                }
            } else {
                while i < s.len() && (s[i].is_ascii_digit() || s[i] == '_') {
                    i += 1;
                }
            }
            let text: String = s[start..i].iter().collect();
            let v = number(&text).map_err(|m| format!("linea {line}: {m}"))?;
            out.push(Token { tok: Tok::Num(v), line });
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < s.len() && (s[i].is_ascii_alphanumeric() || s[i] == '_') {
                i += 1;
            }
            out.push(Token { tok: Tok::Id(s[start..i].iter().collect()), line });
        } else {
            let rest: String = s[i..(i + 3).min(s.len())].iter().collect();
            match PUNCT.iter().find(|p| rest.starts_with(**p)) {
                Some(p) => {
                    out.push(Token { tok: Tok::P(p), line });
                    i += p.len();
                }
                None => return Err(format!("linea {line}: caracter inesperado {}", repr(c))),
            }
        }
    }
    Ok(out)
}
