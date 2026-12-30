// Driver generico en Rust: mismo protocolo que driver.c. COMIC_GEN apunta al modulo generado.
use std::io::{self, BufRead, Write};
#[allow(dead_code, unused_variables, non_upper_case_globals)]
mod g {
    include!(env!("COMIC_GEN"));
}
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { return vec![]; }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn main() {
    let mut ev = vec![g::Ev::default(); g::EV_MAX + 8];
    let mut out = vec![0u8; g::MAX_BYTES + 64];
    let so = io::stdout();
    let mut so = io::BufWriter::new(so.lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split(' ');
        let kind = it.next().unwrap();
        let inp = unhex(it.next().unwrap_or("-"));
        if kind == "P" {
            let v = match g::validate(&inp) { Ok(()) => 0, Err((s, _)) => s };
            match g::parse(&inp, &mut ev) {
                Err((s, at)) => writeln!(so, "P {s} {at} {v}").unwrap(),
                Ok(n) => {
                    write!(so, "P 0 {} {v}", inp.len()).unwrap();
                    for e in &ev[..n] { write!(so, " {}:{}:{}:{}", e.id, e.off, e.len, e.val).unwrap(); }
                    let (s2, eq) = match g::encode(&ev[..n], &inp, &mut out) { Ok(l) => (0, out[..l] == inp[..]), Err(s) => (s, false) };
                    writeln!(so, " | {s2} {}", eq as u8).unwrap();
                }
            }
        } else if kind == "S" {
            let tape: Vec<g::Ev> = it.filter(|t| !t.is_empty()).map(|t| {
                let f: Vec<u64> = t.split(':').map(|x| x.parse().unwrap()).collect();
                g::Ev { id: f[0] as u16, off: f[1] as u32, len: f[2] as u32, val: f[3] }
            }).collect();
            match g::encode(&tape, &inp, &mut out) {
                Err(s) => writeln!(so, "S {s} ").unwrap(),
                Ok(l) => {
                    let h: String = out[..l].iter().map(|b| format!("{b:02x}")).collect();
                    writeln!(so, "S 0 {}", if l == 0 { "-".into() } else { h }).unwrap()
                }
            }
        }
    }
}
