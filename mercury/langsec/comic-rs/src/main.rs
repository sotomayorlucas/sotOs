// comic-rs: compilador de contratos de frontera de MercuriOS.
// Segundo front-end, escrito aparte de comic/comic.py; las pruebas exigen que los dos den la misma
// IR canonica, el mismo grammar_hash y los mismos artefactos. Solo std, sin dependencias.
#![forbid(unsafe_code)]

mod ast;
mod canon;
mod check;
mod emit_c;
mod emit_cvm;
mod emit_rs;
mod eval;
mod lexer;
mod parser;

use std::io::{self, BufRead, Read, Write};

const USAGE: &str = "uso: comic-rs check|canon|hash|prefix|emit-c|emit-rs|emit-cvm|emit-cvm1|eval ARCHIVO.comic";

/// Lee y analiza una gramatica. El error ya trae la clase, como en la referencia.
fn load(path: &str) -> Result<ast::Grammar, String> {
    let mut src = String::new();
    std::fs::File::open(path).and_then(|mut f| f.read_to_string(&mut src)).map_err(|e| format!("CompileError: no se pudo leer: {e}"))?;
    let mut g = parser::parse(&src).map_err(|m| format!("CompileError: {m}"))?;
    check::analyze(&mut g).map_err(|m| format!("CompileError: {m}"))?;
    Ok(g)
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0)).collect()
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() { "-".to_string() } else { b.iter().map(|x| format!("{x:02x}")).collect() }
}

/// Protocolo de tests/driver.c: una linea `P <hex>` o `S <hex> id:off:len:val ...` por caso.
fn eval_lines(g: &ast::Grammar) -> io::Result<()> {
    let so = io::stdout();
    let mut so = io::BufWriter::new(so.lock());
    let ev_cap = (g.total.ev + 8) as usize;
    let out_cap = g.total.max + 64;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut it = line.split(' ');
        let kind = it.next().unwrap_or("");
        let inp = unhex(it.next().unwrap_or("-"));
        if kind == "P" {
            let (st, at, evs) = eval::parse(g, &inp, Some(ev_cap));
            let (v, _, _) = eval::parse(g, &inp, None);
            write!(so, "P {st} {at} {v}")?;
            if st == eval::OK {
                for e in &evs {
                    write!(so, " {}:{}:{}:{}", e.id, e.off, e.len, e.val)?;
                }
                let (s2, o) = eval::encode(g, &evs, &inp, Some(out_cap));
                write!(so, " | {s2} {}", (s2 == eval::OK && o == inp) as u8)?;
            }
            writeln!(so)?;
        } else if kind == "S" {
            let tape: Vec<eval::Ev> = it
                .filter(|t| !t.is_empty())
                .map(|t| {
                    let f: Vec<u64> = t.split(':').map(|x| x.parse().unwrap_or(0)).collect();
                    eval::Ev { id: f[0], off: f[1], len: f[2], val: f[3] }
                })
                .collect();
            let (st, o) = eval::encode(g, &tape, &inp, Some(out_cap));
            if st == eval::OK {
                writeln!(so, "S 0 {}", hex(&o))?;
            } else {
                writeln!(so, "S {st} ")?;
            }
        }
    }
    Ok(())
}

fn run(cmd: &str, path: &str) -> Result<(), String> {
    let g = load(path)?;
    let cvm = |r: Result<String, String>| r.map_err(|m| format!("CvmUnsupported: {m}"));
    let text = match cmd {
        "canon" => canon::canon(&g),
        "hash" => canon::hash_hex(&g) + "\n",
        "prefix" => g.prefix() + "\n",
        "check" => format!(
            "ok {} v{} entry={} bytes={}..{} eventos<={} profundidad={} campos={} hash={}\n",
            g.module,
            g.version,
            g.entry,
            g.total.min,
            g.total.max,
            g.total.ev,
            g.total.depth,
            g.fields.len(),
            canon::hash_hex(&g)
        ),
        "emit-c" => emit_c::emit(&g),
        "emit-rs" | "emit-rust" => emit_rs::emit(&g),
        "emit-cvm" => cvm(emit_cvm::emit(&g))?,
        "emit-cvm1" => {
            let bin = emit_cvm::emit_bin(&g).map_err(|m| format!("CvmUnsupported: {m}"))?;
            return io::stdout().write_all(&bin).map_err(|e| format!("CompileError: {e}"));
        }
        "eval" => return eval_lines(&g).map_err(|e| format!("CompileError: {e}")),
        _ => {
            eprintln!("orden desconocida '{cmd}'");
            std::process::exit(1);
        }
    };
    io::stdout().write_all(text.as_bytes()).map_err(|e| format!("CompileError: {e}"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("{USAGE}");
        std::process::exit(1);
    }
    if let Err(m) = run(&args[1], &args[2]) {
        eprintln!("comic: {}: {m}", args[2]);
        std::process::exit(1);
    }
}
