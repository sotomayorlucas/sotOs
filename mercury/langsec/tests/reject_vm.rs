// Bytecodes adversarios escritos a mano para verify() de comic-vm: al menos un caso minimo por
// cada variante de VerifyError, mas programas de control que deben aceptarse.
// Es el analogo de tests/reject.py para el verificador. COMIC_VM apunta a la maquina (cvm/mod.rs).
// Sale con 1 si algun caso no da exactamente la variante esperada.
#![forbid(unsafe_code)]
#[allow(dead_code, unused_imports)]
mod vm {
    include!(env!("COMIC_VM"));
}
use vm::*;

fn i(op: u8, a: u64, b: u64, c: u64) -> u64 { op as u64 | a << 8 | b << 16 | c << 32 }
fn read(r: u64) -> u64 { i(OP_READ_UINT, r, 0, 0) } // u8 al registro r
fn eof() -> u64 { i(OP_ASSERT_EOF, 0, 0, 0) }
fn jmp(t: u64) -> u64 { i(OP_MATCH_JUMP, 0x10, t, 0) }
fn table(r: u64, count: u64, start: u64) -> u64 { i(OP_MATCH_JUMP, r, count, start) }
fn lbegin(r: u64, end: u64, bound: u64) -> u64 { i(OP_LOOP_BEGIN, r, end, bound) }
fn lend(begin: u64) -> u64 { i(OP_LOOP_END, 0, begin + 1, 0) }
fn cmp_imm(r: u64, cmp: u64, idx: u64) -> u64 { i(OP_CMP_FAIL, r, cmp | 8, idx) }
fn jif_imm(r: u64, cmp: u64, idx: u64, t: u64) -> u64 { i(OP_JMP_IF_CMP, r, cmp | 8 | t << 4, idx) }
fn jif_reg(r1: u64, r2: u64, cmp: u64, t: u64) -> u64 { i(OP_JMP_IF_CMP, r1 | r2 << 4, cmp | t << 4, 0) }

fn kind(e: &VerifyError) -> &'static str {
    match e {
        VerifyError::EmptyOrTooLarge => "EmptyOrTooLarge",
        VerifyError::DeadCode { .. } => "DeadCode",
        VerifyError::InvalidOpcode { .. } => "InvalidOpcode",
        VerifyError::NonCanonicalBits { .. } => "NonCanonicalBits",
        VerifyError::PoolOutOfBounds { .. } => "PoolOutOfBounds",
        VerifyError::UninitializedReg { .. } => "UninitializedReg",
        VerifyError::InvalidJumpTarget { .. } => "InvalidJumpTarget",
        VerifyError::UnsortedMatchTable { .. } => "UnsortedMatchTable",
        VerifyError::InvalidRange { .. } => "InvalidRange",
        VerifyError::LoopDepthExceeded { .. } => "LoopDepthExceeded",
        VerifyError::LoopStructureInvalid { .. } => "LoopStructureInvalid",
        VerifyError::ZeroProgressLoop { .. } => "ZeroProgressLoop",
        VerifyError::StepBudgetExceeded { .. } => "StepBudgetExceeded",
        VerifyError::MissingTerminalEof => "MissingTerminalEof",
    }
}

struct Case { name: &'static str, want: &'static str, code: Vec<u64>, imm: Vec<u64>, jt: Vec<(u64, u16)>, pad: u8, consts: Vec<u8> }

fn c(name: &'static str, want: &'static str, code: Vec<u64>) -> Case {
    Case { name, want, code, imm: vec![0, 5, 9], jt: vec![], pad: 0, consts: vec![0xAA, 0xBB] }
}

fn main() {
    let mut cases = vec![
        // ---- controles: deben aceptarse ----
        c("control: leer un byte y terminar", "ok", vec![read(0), eof()]),
        c("control: lazo que consume", "ok", vec![read(0), lbegin(0, 3, 4), read(15), lend(1), eof()]),
        c("control: salto condicional a LOOP_END despues de consumir", "ok",
          vec![read(0), lbegin(0, 5, 4), read(1), jif_imm(1, 0, 1, 5), read(15), lend(1), eof()]),
        c("control: salto condicional que une dos ramas con el mismo registro", "ok",
          vec![read(0), jif_imm(0, 0, 1, 3), cmp_imm(0, 2, 2), read(1), cmp_imm(1, 1, 0), eof()]),
        // ---- EmptyOrTooLarge ----
        c("programa vacio", "EmptyOrTooLarge", vec![]),
        c("513 instrucciones", "EmptyOrTooLarge", { let mut v = vec![read(0); 512]; v.push(eof()); v }),
        // ---- MissingTerminalEof ----
        c("sin ASSERT_EOF final", "MissingTerminalEof", vec![read(0), read(1)]),
        // ---- DeadCode ----
        c("instruccion inalcanzable tras un salto", "DeadCode", vec![jmp(2), read(0), eof()]),
        // ---- InvalidOpcode ----
        c("opcode 0x00", "InvalidOpcode", vec![i(0, 0, 0, 0), eof()]),
        c("opcode 0x0E", "InvalidOpcode", vec![i(0x0E, 0, 0, 0), eof()]),
        // ---- NonCanonicalBits ----
        c("READ_UINT con bits reservados en b", "NonCanonicalBits", vec![i(OP_READ_UINT, 0, 1, 0), eof()]),
        c("READ_UINT de 1 byte marcado big-endian", "NonCanonicalBits", vec![i(OP_READ_UINT, 0x40, 0, 0), eof()]),
        c("ASSERT_EOF con operando", "NonCanonicalBits", vec![read(0), i(OP_ASSERT_EOF, 1, 0, 0)]),
        c("CMP_FAIL con comparador 6", "NonCanonicalBits", vec![read(0), cmp_imm(0, 6, 0), eof()]),
        c("JMP_IF_CMP con comparador 7", "NonCanonicalBits", vec![read(0), jif_imm(0, 7, 0, 2), eof()]),
        c("JMP_IF_CMP con bits altos en c", "NonCanonicalBits", vec![read(0), i(OP_JMP_IF_CMP, 0, 8 | 2 << 4, 1 << 16), eof()]),
        c("JMP_IF_CMP entre registros con imm_idx distinto de 0", "NonCanonicalBits",
          vec![read(0), i(OP_JMP_IF_CMP, 0, 2 << 4, 1), eof()]),
        // ---- PoolOutOfBounds ----
        c("EXPECT_BYTES fuera del pool de constantes", "PoolOutOfBounds", vec![i(OP_EXPECT_BYTES, 0, 3, 0), eof()]),
        c("CHECK_RANGE con indice de inmediato inexistente", "PoolOutOfBounds", vec![read(0), i(OP_CHECK_RANGE, 0, 0, 7 << 16), eof()]),
        c("MATCH_JUMP con tabla fuera de rango", "PoolOutOfBounds", vec![read(0), table(0, 2, 0), eof()]),
        c("JMP_IF_CMP con indice de inmediato inexistente", "PoolOutOfBounds", vec![read(0), jif_imm(0, 0, 3, 2), eof()]),
        // ---- UninitializedReg ----
        c("comparar un registro nunca leido", "UninitializedReg", vec![read(0), cmp_imm(3, 0, 0), eof()]),
        c("JMP_IF_CMP sobre un registro nunca leido", "UninitializedReg", vec![read(0), jif_reg(0, 4, 0, 2), eof()]),
        c("registro leido en una sola rama de JMP_IF_CMP", "UninitializedReg",
          vec![read(0), jif_imm(0, 0, 1, 3), read(1), cmp_imm(1, 0, 0), eof()]),
        // ---- InvalidJumpTarget ----
        c("salto incondicional hacia atras", "InvalidJumpTarget", vec![read(0), jmp(0), eof()]),
        c("salto incondicional a si mismo", "InvalidJumpTarget", vec![read(0), jmp(1), eof()]),
        c("salto mas alla del final", "InvalidJumpTarget", vec![read(0), jmp(3), eof()]),
        c("JMP_IF_CMP hacia atras", "InvalidJumpTarget", vec![read(0), read(1), jif_imm(0, 0, 0, 1), eof()]),
        c("JMP_IF_CMP a si mismo", "InvalidJumpTarget", vec![read(0), jif_imm(0, 0, 0, 1), eof()]),
        c("JMP_IF_CMP mas alla del final", "InvalidJumpTarget", vec![read(0), jif_imm(0, 0, 0, 3), eof()]),
        c("salto incondicional hacia afuera de un lazo", "InvalidJumpTarget",
          vec![read(0), lbegin(0, 4, 4), read(15), jmp(5), lend(1), eof()]),
        c("JMP_IF_CMP hacia afuera de un lazo", "InvalidJumpTarget",
          vec![read(0), lbegin(0, 4, 4), read(1), jif_imm(1, 0, 0, 5), lend(1), read(2), eof()]),
        // ---- LoopStructureInvalid ----
        c("JMP_IF_CMP hacia adentro de un lazo", "LoopStructureInvalid",
          vec![read(0), jif_imm(0, 0, 0, 3), lbegin(0, 4, 4), read(15), lend(2), eof()]),
        c("salto incondicional al LOOP_END desde afuera", "LoopStructureInvalid",
          vec![read(0), jif_imm(0, 0, 0, 4), lbegin(0, 4, 4), read(15), lend(2), eof()]),
        c("LOOP_END sin LOOP_BEGIN", "LoopStructureInvalid", vec![read(0), lend(0), eof()]),
        c("lazo con cuerpo vacio", "LoopStructureInvalid", vec![read(0), lbegin(0, 2, 4), lend(1), eof()]),
        c("LOOP_END que vuelve a otro lugar", "LoopStructureInvalid",
          vec![read(0), lbegin(0, 3, 4), read(15), i(OP_LOOP_END, 0, 1, 0), eof()]),
        c("lazos solapados", "LoopStructureInvalid",
          vec![read(0), lbegin(0, 4, 4), read(15), lbegin(0, 6, 4), lend(1), read(15), lend(3), eof()]),
        c("lazo sin cerrar", "LoopStructureInvalid", vec![read(0), lbegin(0, 3, 4), read(15), read(15), eof()]),
        // ---- LoopDepthExceeded ----
        c("cinco lazos anidados", "LoopDepthExceeded", vec![read(0),
          lbegin(0, 11, 2), lbegin(0, 10, 2), lbegin(0, 9, 2), lbegin(0, 8, 2), lbegin(0, 7, 2),
          read(15), lend(5), lend(4), lend(3), lend(2), lend(1), eof()]),
        // ---- ZeroProgressLoop (ley L3) ----
        c("lazo que no consume bytes", "ZeroProgressLoop", vec![read(0), lbegin(0, 3, 4), cmp_imm(0, 1, 2), lend(1), eof()]),
        c("lazo que solo consume por SKIP_REG (puede ser 0)", "ZeroProgressLoop",
          vec![read(0), lbegin(0, 3, 4), i(OP_SKIP_REG, 0, 0, 9), lend(1), eof()]),
        c("lazo con una rama que saltea la lectura (JMP_IF_CMP)", "ZeroProgressLoop",
          vec![read(0), lbegin(0, 4, 4), jif_imm(0, 0, 1, 4), read(15), lend(1), eof()]),
        c("lazo con una rama de tabla que no consume", "ZeroProgressLoop", Vec::new()), // se completa abajo
        c("lazo externo cuyo unico consumo es un lazo interno (que puede dar 0 vueltas)", "ZeroProgressLoop",
          vec![read(0), lbegin(0, 5, 4), lbegin(0, 4, 4), read(15), lend(2), lend(1), eof()]),
        // ---- StepBudgetExceeded ----
        c("dos lazos anidados de 1024", "StepBudgetExceeded",
          vec![read(0), lbegin(0, 6, 1024), read(15), lbegin(0, 5, 1024), read(15), lend(3), lend(1), eof()]),
        // ---- UnsortedMatchTable, InvalidRange, relleno de tabla ----
        c("tabla de saltos desordenada", "UnsortedMatchTable", Vec::new()),
        c("tabla de saltos con valor repetido", "UnsortedMatchTable", Vec::new()),
        c("entrada de tabla con relleno distinto de cero", "NonCanonicalBits", Vec::new()),
        c("registro leido en una sola rama de una tabla", "UninitializedReg", Vec::new()),
        c("CHECK_RANGE con minimo mayor que maximo", "InvalidRange", vec![read(0), i(OP_CHECK_RANGE, 0, 0, 1 << 16 | 2), eof()]),
    ];
    for k in cases.iter_mut() {
        match k.name {
            "lazo con una rama de tabla que no consume" => {
                k.code = vec![read(0), lbegin(0, 4, 4), table(0, 2, 0), read(15), lend(1), eof()];
                k.jt = vec![(1, 3), (2, 4)];
            }
            "tabla de saltos desordenada" => { k.code = vec![read(0), table(0, 2, 0), read(1), eof()]; k.jt = vec![(2, 2), (1, 3)]; }
            "tabla de saltos con valor repetido" => { k.code = vec![read(0), table(0, 2, 0), read(1), eof()]; k.jt = vec![(1, 2), (1, 3)]; }
            "entrada de tabla con relleno distinto de cero" => { k.code = vec![read(0), table(0, 1, 0), eof()]; k.jt = vec![(1, 2)]; k.pad = 1; }
            "registro leido en una sola rama de una tabla" => {
                k.code = vec![read(0), table(0, 2, 0), read(1), jmp(5), read(2), cmp_imm(1, 0, 0), eof()];
                k.jt = vec![(1, 2), (2, 4)];
            }
            _ => {}
        }
    }
    let mut bad = 0;
    let mut seen = std::collections::BTreeSet::new();
    for k in &cases {
        let jt: Vec<JumpArm> = k.jt.iter().map(|&(value, target_pc)| JumpArm { value, target_pc, pad: [k.pad, 0, 0, 0, 0, 0] }).collect();
        let got = match verify(RawProgram { code: &k.code, imm_pool: &k.imm, jump_table: &jt, const_pool: &k.consts }) {
            Ok(_) => "ok".to_string(),
            Err(e) => { seen.insert(kind(&e)); format!("{e:?}") }
        };
        let ok = if k.want == "ok" { got == "ok" } else { got.starts_with(k.want) };
        if !ok { bad += 1; }
        println!("{} {}: esperado {}, verify dio {}", if ok { "ok " } else { "MAL" }, k.name, k.want, got);
    }
    println!("{} casos, {} mal, {} de 14 variantes de VerifyError ejercitadas", cases.len(), bad, seen.len());
    let (n2, bad2, kinds2) = container_cases();
    println!("{} casos de contenedor CVM1, {} mal, {} de {} variantes de CvmLoadError ejercitadas", n2, bad2, kinds2, LOAD_KINDS);
    std::process::exit(if bad > 0 || seen.len() != 14 || bad2 > 0 || kinds2 != LOAD_KINDS { 1 } else { 0 });
}

// ---- v0.2: contenedores CVM1 adversarios para cvm_load() ----
const LOAD_KINDS: usize = 21;
fn expect(off: u64, len: u64) -> u64 { i(OP_EXPECT_BYTES, 0, len, off) }

#[derive(Clone)]
struct Img { code: Vec<u64>, imm: Vec<u64>, jt: Vec<(u64, u16, u8)>, consts: Vec<u8>, min: u32, max: u32, steps: u32 }

fn pack(m: &Img) -> Vec<u8> {
    let mut o = b"CVM1".to_vec();
    o.extend([1u8, 0]);
    o.extend((m.code.len() as u16).to_le_bytes());
    o.extend((m.imm.len() as u16).to_le_bytes());
    o.extend((m.jt.len() as u16).to_le_bytes());
    o.extend((m.consts.len() as u32).to_le_bytes());
    o.extend(m.min.to_le_bytes());
    o.extend(m.max.to_le_bytes());
    o.extend(m.steps.to_le_bytes());
    o.extend(0u32.to_le_bytes());
    o.extend([0x11u8; 32]);
    for x in &m.code { o.extend(x.to_le_bytes()); }
    for x in &m.imm { o.extend(x.to_le_bytes()); }
    for &(v, t, pad) in &m.jt { o.extend(v.to_le_bytes()); o.extend(t.to_le_bytes()); o.extend([pad, 0, 0, 0, 0, 0]); }
    o.extend(&m.consts);
    o
}

fn load_kind(e: &CvmLoadError) -> &'static str {
    match e {
        CvmLoadError::TooShort => "TooShort",
        CvmLoadError::BadMagic => "BadMagic",
        CvmLoadError::BadVersion => "BadVersion",
        CvmLoadError::BadFlags => "BadFlags",
        CvmLoadError::BadReserved => "BadReserved",
        CvmLoadError::BadCodeLen => "BadCodeLen",
        CvmLoadError::BadImmCount => "BadImmCount",
        CvmLoadError::BadJumpCount => "BadJumpCount",
        CvmLoadError::BadConstLen => "BadConstLen",
        CvmLoadError::Truncated { .. } => "Truncated",
        CvmLoadError::TrailingBytes { .. } => "TrailingBytes",
        CvmLoadError::JumpPadNonZero { .. } => "JumpPadNonZero",
        CvmLoadError::BadMaxBytes => "BadMaxBytes",
        CvmLoadError::MinAboveMax => "MinAboveMax",
        CvmLoadError::MinBelowVerified { .. } => "MinBelowVerified",
        CvmLoadError::StepsAboveLimit => "StepsAboveLimit",
        CvmLoadError::StepsBelowVerified { .. } => "StepsBelowVerified",
        CvmLoadError::Verify(_) => "Verify",
        CvmLoadError::UnusedImm { .. } => "UnusedImm",
        CvmLoadError::UnusedJumpArm { .. } => "UnusedJumpArm",
        CvmLoadError::UnusedConstByte { .. } => "UnusedConstByte",
    }
}

fn container_cases() -> (usize, usize, usize) {
    // Programa base (v0.3, canonico: cada entrada de cada pool esta referenciada): lee un u8, exige
    // que sea imm[0] = 1, salta por tabla de una entrada (valor 1), exige el byte const[0] = 0xAA, EOF.
    // Acepta exactamente [0x01, 0xAA]. verify() da min_bytes = 2 y max_steps = 5.
    // (El programa base de v0.2 tenia un inmediato y tres constantes que nadie usaba: hoy se rechaza.)
    let base = Img { code: vec![read(0), cmp_imm(0, 0, 0), table(0, 1, 0), expect(0, 1), eof()], imm: vec![1], jt: vec![(1, 3, 0)], consts: vec![0xAA], min: 2, max: 2, steps: 5 };
    let good = pack(&base);
    let (o_imm, o_jt, o_const) = (64 + 5 * 8, 64 + 5 * 8 + 8, 64 + 5 * 8 + 8 + 16);
    let with = |f: &dyn Fn(&mut Vec<u8>)| { let mut v = good.clone(); f(&mut v); v };
    let img = |f: &dyn Fn(&mut Img)| { let mut m = base.clone(); f(&mut m); pack(&m) };
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("control: contenedor base", "ok", good.clone()),
        ("control: cotas semanticas mas holgadas que las de verify (min 2, max 4, pasos 16384)", "ok", img(&|m| { m.max = 4; m.steps = 16384; })),
        ("archivo vacio", "TooShort", vec![]),
        ("63 bytes de cabecera", "TooShort", good[..63].to_vec()),
        ("magic CVM2", "BadMagic", with(&|v| v[3] = b'2')),
        ("version 2", "BadVersion", with(&|v| v[4] = 2)),
        ("version 0", "BadVersion", with(&|v| v[4] = 0)),
        ("flags 1", "BadFlags", with(&|v| v[5] = 1)),
        ("reserved distinto de cero", "BadReserved", with(&|v| v[31] = 0x80)),
        ("code_len 0", "BadCodeLen", with(&|v| { v[6] = 0; v[7] = 0; })),
        ("code_len 513", "BadCodeLen", with(&|v| { v[6] = 1; v[7] = 2; })),
        ("imm_count 513", "BadImmCount", with(&|v| { v[8] = 1; v[9] = 2; })),
        ("jump_arm_count 257", "BadJumpCount", with(&|v| { v[10] = 1; v[11] = 1; })),
        ("const_len 1025", "BadConstLen", with(&|v| { v[12] = 1; v[13] = 4; })),
        ("const_len 16385 (el tope de v0.2 mas uno)", "BadConstLen", with(&|v| { v[12] = 1; v[13] = 0x40; })),
        ("control: const_len 1024, todo referenciado por un EXPECT_BYTES", "ok",
         pack(&Img { code: vec![expect(0, 1024), eof()], imm: vec![], jt: vec![], consts: vec![0x5A; 1024], min: 1024, max: 1024, steps: 2 })),
        ("const_len 2^32 - 1", "BadConstLen", with(&|v| { v[12] = 255; v[13] = 255; v[14] = 255; v[15] = 255; })),
        ("truncado dentro de code", "Truncated { section: 0 }", good[..o_imm - 1].to_vec()),
        ("solo la cabecera", "Truncated { section: 0 }", good[..64].to_vec()),
        ("truncado dentro de imm_pool", "Truncated { section: 1 }", good[..o_imm + 3].to_vec()),
        ("truncado dentro de jump_table", "Truncated { section: 2 }", good[..o_jt + 9].to_vec()),
        ("truncado dentro de const_pool", "Truncated { section: 3 }", good[..good.len() - 1].to_vec()),
        ("un byte sobrante al final", "TrailingBytes { extra: 1 }", with(&|v| v.push(0))),
        ("const_len declarado de menos (la cola sobra)", "TrailingBytes { extra: 1 }", with(&|v| v[12] = 0)),
        ("JumpArm.pad distinto de cero", "JumpPadNonZero { index: 0 }", img(&|m| m.jt[0].2 = 1)),
        ("JumpArm.pad distinto de cero en una entrada que el codigo no usa", "JumpPadNonZero { index: 1 }", img(&|m| m.jt.push((9, 3, 1)))),
        ("ultimo byte del pad distinto de cero", "JumpPadNonZero", with(&|v| v[o_const - 1] = 1)),
        ("max_bytes 2^30 + 1", "BadMaxBytes", img(&|m| m.max = (1 << 30) + 1)),
        ("header.min_bytes mayor que header.max_bytes", "MinAboveMax", img(&|m| { m.min = 5; m.max = 4; })),
        ("header.min_bytes menor que el de verify", "MinBelowVerified { verified: 2 }", img(&|m| m.min = 1)),
        ("declared_max_steps mayor que MAX_TOTAL_STEPS", "StepsAboveLimit", img(&|m| m.steps = 16385)),
        ("declared_max_steps menor que el de verify", "StepsBelowVerified { verified: 5 }", img(&|m| m.steps = 4)),
        ("declared_max_steps 0", "StepsBelowVerified", img(&|m| m.steps = 0)),
        ("programa que verify() rechaza: sin EOF final", "Verify(MissingTerminalEof)", img(&|m| m.code[4] = read(1))),
        ("programa que verify() rechaza: destino de tabla invalido", "Verify(InvalidJumpTarget", img(&|m| m.jt[0].1 = 9)),
        // ---- v0.3: pools canonicos ----
        ("inmediato que ninguna instruccion referencia", "UnusedImm { index: 1 }", img(&|m| m.imm.push(7))),
        ("inmediato sin referenciar en el medio del pool", "UnusedImm { index: 0 }", img(&|m| { m.imm.insert(0, 7); m.code[1] = cmp_imm(0, 0, 1); })),
        ("entrada de jump_table que ninguna tabla referencia", "UnusedJumpArm { index: 1 }", img(&|m| m.jt.push((9, 3, 0)))),
        ("entrada de jump_table sin referenciar antes de la tabla usada", "UnusedJumpArm { index: 0 }", img(&|m| { m.jt.insert(0, (9, 3, 0)); m.code[2] = table(0, 1, 1); })),
        ("byte de const_pool sin referenciar al final", "UnusedConstByte { index: 1 }", img(&|m| m.consts.push(0xBB))),
        ("byte de const_pool sin referenciar al principio", "UnusedConstByte { index: 0 }", img(&|m| { m.consts.insert(0, 0xBB); m.code[3] = expect(1, 1); })),
        ("byte de const_pool sin referenciar entre dos EXPECT_BYTES", "UnusedConstByte { index: 1 }",
         pack(&Img { code: vec![expect(0, 1), expect(2, 1), eof()], imm: vec![], jt: vec![], consts: vec![1, 2, 3], min: 2, max: 2, steps: 3 })),
        ("control: dos EXPECT_BYTES que se solapan cubren todo el pool", "ok",
         pack(&Img { code: vec![expect(0, 2), expect(1, 2), eof()], imm: vec![], jt: vec![], consts: vec![1, 2, 3], min: 4, max: 4, steps: 3 })),
        ("control: el mismo inmediato usado por dos instrucciones", "ok", img(&|m| { m.code.insert(1, cmp_imm(0, 0, 0)); m.code[3] = table(0, 1, 0); m.jt[0].1 = 4; m.steps = 6; })),
    ];
    let mut slot = Box::new(CvmSlot::new());
    let (mut bad, mut seen) = (0, std::collections::BTreeSet::new());
    for (name, want, bytes) in &cases {
        let got = match cvm_load(bytes, &mut slot) {
            Ok(()) => "ok".to_string(),
            Err(e) => { seen.insert(load_kind(&e)); format!("{e:?}") }
        };
        // tras una carga fallida el slot no entrega programa; tras una buena, si
        let state_ok = slot.program().is_some() == (got == "ok") && slot.is_loaded() == (got == "ok");
        let ok = (if *want == "ok" { got == "ok" } else { got.starts_with(want) }) && state_ok;
        if !ok { bad += 1; }
        println!("{} {}: esperado {}, cvm_load dio {}{}", if ok { "ok " } else { "MAL" }, name, want, got, if state_ok { "" } else { " [estado del slot incoherente]" });
    }
    // el programa base acepta exactamente [0x01, 0xAA] y nada mas
    assert!(cvm_load(&good, &mut slot).is_ok());
    for (inp, want) in [(&[1u8, 0xAA][..], true), (&[2u8, 0xAA][..], false), (&[1u8, 0xAB][..], false), (&[][..], false), (&[1u8][..], false), (&[1u8, 0xAA, 1][..], false)] {
        if slot.check(inp).is_ok() != want { bad += 1; println!("MAL check({inp:?}) deberia dar {want}"); }
    }
    // cotas semanticas de la cabecera: con min_bytes = 3 el unico mensaje del programa ya no entra
    assert!(cvm_load(&img(&|m| { m.min = 3; m.max = 4; }), &mut slot).is_ok());
    if slot.check(&[1u8, 0xAA]).is_ok() { bad += 1; println!("MAL check() no aplica header.min_bytes"); }
    if slot.check_len(2).is_ok() || slot.check_len(3).is_err() || slot.check_len(5).is_ok() { bad += 1; println!("MAL check_len()"); }
    // SHA-256 propio contra vectores conocidos (FIPS 180-4: "", "abc", y 56 bytes que fuerzan dos bloques)
    let hx = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    for (m, want) in [(&b""[..], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                      (&b"abc"[..], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                      (&b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..], "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")] {
        if hx(sha256(m)) != want { bad += 1; println!("MAL sha256 de {} bytes", m.len()); }
    }
    (cases.len(), bad, seen.len())
}
