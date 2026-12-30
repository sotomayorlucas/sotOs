// SHA-256 propio (cvm/sha256.rs) contra digests de referencia. Lee de stdin lineas "<hex del mensaje> <hex del digest>"
// ("-" es el mensaje vacio) que genera tests/sha_vectors.py con hashlib (OpenSSL). Sale con 1 si alguno difiere.
// Alcance: compara con otra implementacion en los largos dados; no es una auditoria ni una prueba.
#![forbid(unsafe_code)]
use std::io::{self, BufRead};
#[allow(dead_code, unused_imports)]
mod vm {
    include!(env!("COMIC_VM"));
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { return vec![]; }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn main() {
    let (mut n, mut bad, mut lens) = (0, 0, std::collections::BTreeSet::new());
    for l in io::stdin().lock().lines().map(|l| l.unwrap()) {
        let mut it = l.split_whitespace();
        let (m, want) = (unhex(it.next().unwrap()), it.next().unwrap());
        let got: String = vm::sha256(&m).iter().map(|x| format!("{x:02x}")).collect();
        n += 1;
        lens.insert(m.len());
        if got != want { bad += 1; if bad < 6 { println!("MAL sha256 de {} bytes", m.len()); } }
    }
    let edge = [0usize, 55, 56, 63, 64, 119, 120, 128].iter().filter(|x| lens.contains(x)).count();
    println!("sha256: {n} mensajes, {} largos distintos, {edge} de 8 largos de borde de bloque, {bad} mal", lens.len());
    std::process::exit(if bad > 0 || edge != 8 { 1 } else { 0 });
}
