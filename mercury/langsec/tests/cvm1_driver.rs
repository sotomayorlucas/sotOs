// Carga un contenedor .cvm1 con cvm_load() y compara slot.check() con el reconocedor nativo sobre
// los casos "P <hex>" de stdin. Tambien imprime los hashes, para contrastarlos desde afuera.
//   cvm1_driver ARCHIVO.cvm1
// COMIC_GEN apunta al reconocedor nativo generado; COMIC_VM, a la maquina (cvm/mod.rs).
#![forbid(unsafe_code)]
use std::io::{self, BufRead};
#[allow(dead_code, unused_imports)]
mod vm {
    include!(env!("COMIC_VM"));
}
#[allow(dead_code, unused_variables, non_upper_case_globals)]
mod g {
    include!(env!("COMIC_GEN"));
}
use vm::*;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { return vec![]; }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut slot = Box::new(CvmSlot::new());
    if let Err(e) = cvm_load(&bytes, &mut slot) { println!("CARGA {e:?}"); std::process::exit(2); }
    let prog = slot.program().unwrap();
    println!("cvm_load ok: {} bytes, code_len={} min_bytes={} (vm {}) max_bytes={} declared_max_steps={} (verify {})",
        bytes.len(), prog.code_len(), slot.min_bytes, slot.verified_min_bytes(), slot.max_bytes, slot.declared_max_steps, slot.verified_max_steps());
    println!("ir_hash={}", hex(&slot.ir_hash));
    println!("bytecode_hash={}", hex(&slot.bytecode_hash));
    let mut bad = 0;
    // la cota de pasos del emisor (Python) y la de verify() (Rust) son dos calculos independientes
    if slot.declared_max_steps != slot.verified_max_steps() { println!("COTA DE PASOS DISTINTA"); bad += 1; }
    let mut n = 0;
    for l in io::stdin().lock().lines().map(|l| l.unwrap()).filter(|l| l.starts_with("P ")) {
        let b = unhex(l[2..].trim());
        n += 1;
        let native = g::validate(&b).is_ok();
        match slot.check(&b) {
            Err(e @ (VmError::FuelExhausted | VmError::InternalInvariant)) => { println!("BUG {e:?}"); bad += 1; }
            r => if r.is_ok() != native { bad += 1; if bad < 4 { println!("DIFERENCIA vm={} nativo={native} len={}", r.is_ok(), b.len()); } }
        }
    }
    println!("{n} entradas, {bad} diferencias contenedor/nativo");
    std::process::exit(if bad > 0 { 1 } else { 0 });
}
