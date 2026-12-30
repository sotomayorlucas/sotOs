// Corre un contrato en comic-vm (cvm/mod.rs) y lo compara con el reconocedor nativo generado.
//   cvm_driver            lee casos "P <hex>" por stdin; imprime 0/1 (acepta/rechaza) por linea
//   cvm_driver fuzz N S   muta el bytecode N veces (semilla S); todo mutante que verify() acepte se
//                         ejecuta sobre las entradas de stdin; FuelExhausted, InternalInvariant o un
//                         panico son fallas del verificador
//   cvm_driver bench R    mide ns por mensaje, VM contra nativo, R repeticiones del corpus de stdin
// COMIC_CVM y COMIC_GEN apuntan a los modulos generados; COMIC_VM, a la maquina (cvm/mod.rs).
#![forbid(unsafe_code)]
use std::io::{self, BufRead};
use std::time::Instant;
#[allow(dead_code, unused_imports)]
mod vm {
    include!(env!("COMIC_VM"));
}
#[allow(dead_code, unused_variables, non_upper_case_globals)]
mod g {
    include!(env!("COMIC_GEN"));
}
mod p {
    include!(env!("COMIC_CVM"));
}
use vm::*;

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { return vec![]; }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn arms(j: &[(u64, u16)]) -> Vec<JumpArm> {
    j.iter().map(|&(value, target_pc)| JumpArm { value, target_pc, pad: [0; 6] }).collect()
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let inputs: Vec<Vec<u8>> = io::stdin().lock().lines().map(|l| l.unwrap())
        .filter(|l| l.starts_with("P ")).map(|l| unhex(l[2..].trim())).collect();
    let jt = arms(&p::JUMPS);
    let prog = match verify(RawProgram { code: &p::CODE, imm_pool: &p::IMM, jump_table: &jt, const_pool: &p::CONSTS }) {
        Ok(v) => v,
        Err(e) => { println!("VERIFY {e:?}"); std::process::exit(2) }
    };
    eprintln!("verify ok: code_len={} imm={} jumps={} consts={} max_steps={} min_bytes(vm)={} MIN_BYTES(comic)={} MAX_BYTES={}",
        prog.code_len(), p::IMM.len(), jt.len(), p::CONSTS.len(), prog.max_steps, prog.min_bytes, p::MIN_BYTES, p::MAX_BYTES);
    let vm_accepts = |b: &[u8]| -> Result<bool, VmError> {
        if b.len() > p::MAX_BYTES { return Ok(false); } // el rechazo O(1) por max_bytes vive en la GTable
        match run(&prog, b) {
            Ok(()) => Ok(true),
            Err(e @ (VmError::FuelExhausted | VmError::InternalInvariant)) => Err(e),
            Err(_) => Ok(false),
        }
    };
    match args.get(1).map(|s| s.as_str()) {
        None => {
            let mut bad = 0;
            for b in &inputs {
                let native = g::validate(b).is_ok();
                match vm_accepts(b) {
                    Ok(v) => { println!("{}", if v { 0 } else { 1 }); if v != native { bad += 1; eprintln!("DIFERENCIA vm={v} nativo={native} len={}", b.len()); } }
                    Err(e) => { println!("BUG {e:?}"); bad += 1; }
                }
            }
            eprintln!("{} entradas, {} diferencias vm/nativo", inputs.len(), bad);
            std::process::exit(if bad > 0 { 1 } else { 0 });
        }
        Some("fuzz") => {
            let n: u64 = args[2].parse().unwrap();
            let mut r = Rng(args[3].parse::<u64>().unwrap().wrapping_mul(0x9E3779B97F4A7C15) | 1);
            let (mut accepted, mut runs, mut bugs, mut same) = (0u64, 0u64, 0u64, 0u64);
            for _ in 0..n {
                let mut code = p::CODE.to_vec();
                let mut imm = p::IMM.to_vec();
                let mut jt2 = jt.clone();
                for _ in 0..(1 + r.below(3)) {
                    let i = r.below(code.len() as u64) as usize;
                    match r.below(9) {
                        0 => code[i] ^= 1 << r.below(64),
                        1 => code[i] = (code[i] & !0xFF) | (1 + r.below(12)),
                        2 => code[i] = (code[i] & !0xFFFF_0000) | (r.below(code.len() as u64 + 2) << 16),
                        3 => code[i] = (code[i] & 0xFFFF_FFFF) | (r.below(1100) << 32),
                        4 => { let j = r.below(code.len() as u64) as usize; code.swap(i, j); }
                        5 => { if code.len() > 2 { code.remove(i); } }
                        6 => { let x = code[r.below(code.len() as u64) as usize]; code.insert(i, x); }
                        7 => { if !imm.is_empty() { let j = r.below(imm.len() as u64) as usize; imm[j] = r.next() >> r.below(64); } }
                        _ => { if !jt2.is_empty() { let j = r.below(jt2.len() as u64) as usize; if r.below(2) == 0 { jt2[j].target_pc = r.below(code.len() as u64 + 2) as u16 } else { jt2[j].value = r.below(300) } } }
                    }
                }
                if code == p::CODE && imm == p::IMM && jt2 == jt { same += 1; continue; }
                if let Ok(vp) = verify(RawProgram { code: &code, imm_pool: &imm, jump_table: &jt2, const_pool: &p::CONSTS }) {
                    accepted += 1;
                    for b in inputs.iter().step_by(7) {
                        runs += 1;
                        if let Err(e @ (VmError::FuelExhausted | VmError::InternalInvariant)) = run(&vp, b) {
                            bugs += 1;
                            if bugs <= 3 { println!("BUG {e:?} code={code:x?} imm={imm:?} jumps={:?} input={b:02x?}", jt2.iter().map(|a| (a.value, a.target_pc)).collect::<Vec<_>>()); }
                        }
                    }
                }
            }
            println!("fuzz: {n} mutantes, {same} identicos al original, {accepted} aceptados por verify, {runs} ejecuciones, {bugs} fallas");
            std::process::exit(if bugs > 0 { 1 } else { 0 });
        }
        Some("bench") => {
            let reps: usize = args[2].parse().unwrap();
            let bytes: usize = inputs.iter().map(|b| b.len()).sum();
            let (mut acc_vm, mut acc_nat) = (0usize, 0usize);
            let t = Instant::now();
            for _ in 0..reps { for b in &inputs { acc_vm += vm_accepts(std::hint::black_box(b)).unwrap() as usize; } }
            let dv = t.elapsed();
            let t = Instant::now();
            for _ in 0..reps { for b in &inputs { acc_nat += g::validate(std::hint::black_box(b)).is_ok() as usize; } }
            let dn = t.elapsed();
            assert_eq!(acc_vm, acc_nat);
            let m = (reps * inputs.len()) as f64;
            println!("bench: {} mensajes x {reps}, {:.1} bytes promedio; comic-vm {:.1} ns/mensaje, nativo {:.1} ns/mensaje, razon {:.1}x",
                inputs.len(), bytes as f64 / inputs.len() as f64, dv.as_nanos() as f64 / m, dn.as_nanos() as f64 / m, dv.as_secs_f64() / dn.as_secs_f64());
        }
        _ => std::process::exit(2),
    }
}
