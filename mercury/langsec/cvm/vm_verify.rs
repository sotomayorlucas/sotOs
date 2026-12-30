// comic-vm, plano de control: verificador `verify()` y cargador del contenedor CVM1 (`cvm_load`).
// Corre al registrar una gramatica (SYS_GTABLE_REGISTER), nunca en la ruta del IPC.
// El modulo que lo incluye aporta `use super::vm_run::*` y `use super::sha256::sha256` (mod.rs).

pub struct RawProgram<'a> {
    pub code: &'a [u64],
    pub imm_pool: &'a [u64],
    pub jump_table: &'a [JumpArm],
    pub const_pool: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    EmptyOrTooLarge,
    DeadCode { pc: usize },
    InvalidOpcode { pc: usize },
    NonCanonicalBits { pc: usize },
    PoolOutOfBounds { pc: usize },
    UninitializedReg { pc: usize, reg: u8 },
    InvalidJumpTarget { pc: usize },
    UnsortedMatchTable { pc: usize },
    InvalidRange { pc: usize },
    LoopDepthExceeded { pc: usize },
    LoopStructureInvalid { pc: usize },
    ZeroProgressLoop { pc: usize },
    StepBudgetExceeded { pc: usize },
    MissingTerminalEof,
}

#[derive(Clone, Copy, Default)]
struct VerifyLoopCtx {
    begin_pc: u16,
    end_pc: u16,
    max_bound: u32,
    entry_steps: u32,
    entry_min_bytes: u32,
    entry_mask: u16,
}

struct Bitset512([u64; 8]);
impl Bitset512 {
    const fn new() -> Self { Self([0u64; 8]) }
    #[inline] fn set(&mut self, idx: usize) { self.0[idx >> 6] |= 1u64 << (idx & 63); }
    #[inline] fn get(&self, idx: usize) -> bool { (self.0[idx >> 6] & (1u64 << (idx & 63))) != 0 }
    fn any_in_range(&self, lo: usize, hi_incl: usize) -> bool {
        let mut i = lo;
        while i <= hi_incl {
            if self.get(i) { return true; }
            i += 1;
        }
        false
    }
}

/// v0.3: que entradas de los pools referencia el codigo. Tres bitsets fijos en pila (64 + 32 + 128 B).
/// Un indice fuera de la capacidad no se marca: `verify()` acepta pools de cualquier largo y
/// `cvm_load` ya acoto los suyos a MAX_IMM, MAX_JUMPS y MAX_CONSTS antes de llamar.
struct PoolUse {
    imm: [u64; MAX_IMM / 64],
    jump: [u64; MAX_JUMPS / 64],
    konst: [u64; MAX_CONSTS / 64],
}

fn mark(bits: &mut [u64], idx: usize) {
    if let Some(w) = bits.get_mut(idx >> 6) { *w |= 1u64 << (idx & 63); }
}

/// Primer indice en 0..count que nadie marco.
fn first_unmarked(bits: &[u64], count: usize) -> Option<usize> {
    let mut i = 0;
    while i < count {
        if (bits[i >> 6] & (1u64 << (i & 63))) == 0 { return Some(i); }
        i += 1;
    }
    None
}

/// Verificador en una sola pasada O(|code|). Cero heap.
pub fn verify<'a>(raw: RawProgram<'a>) -> Result<VerifiedProgram<'a>, VerifyError> {
    let mut used = PoolUse { imm: [0; MAX_IMM / 64], jump: [0; MAX_JUMPS / 64], konst: [0; MAX_CONSTS / 64] };
    verify_tracked(raw, &mut used)
}

/// La misma pasada, dejando en `used` las entradas de los pools que el codigo referencia.
fn verify_tracked<'a>(raw: RawProgram<'a>, used: &mut PoolUse) -> Result<VerifiedProgram<'a>, VerifyError> {
    let n = raw.code.len();
    if n == 0 || n > MAX_INSNS {
        return Err(VerifyError::EmptyOrTooLarge);
    }
    if op(raw.code[n - 1]) != OP_ASSERT_EOF {
        return Err(VerifyError::MissingTerminalEof);
    }

    let mut reachable = Bitset512::new();
    let mut pending_targets = Bitset512::new();
    let mut init_regs = [0u16; MAX_INSNS];
    let mut min_bytes = [0u32; MAX_INSNS];
    let mut steps = [0u32; MAX_INSNS];

    let mut loop_stack = [VerifyLoopCtx::default(); MAX_LOOP_DEPTH];
    let mut loop_depth: usize = 0;

    reachable.set(0);
    let mut global_max_steps: u32 = 0;
    let mut global_min_bytes: u32 = u32::MAX;

    let propagate = |dst: usize,
                     mask: u16,
                     mbytes: u32,
                     st: u32,
                     reach: &mut Bitset512,
                     iregs: &mut [u16; MAX_INSNS],
                     mb: &mut [u32; MAX_INSNS],
                     sp: &mut [u32; MAX_INSNS]|
     -> Result<(), VerifyError> {
        if st > MAX_TOTAL_STEPS {
            return Err(VerifyError::StepBudgetExceeded { pc: dst });
        }
        if !reach.get(dst) {
            reach.set(dst);
            iregs[dst] = mask;
            mb[dst] = mbytes;
            sp[dst] = st;
        } else {
            iregs[dst] &= mask;
            if mbytes < mb[dst] { mb[dst] = mbytes; }
            if st > sp[dst] { sp[dst] = st; }
        }
        Ok(())
    };

    let mut pc: usize = 0;
    while pc < n {
        if !reachable.get(pc) {
            return Err(VerifyError::DeadCode { pc });
        }
        let insn = raw.code[pc];
        let opcode = op(insn);
        let fa = a(insn);
        let fb = b(insn);
        let fc = c(insn);

        let cur_mask = init_regs[pc];
        let cur_mb = min_bytes[pc];
        let cur_st = steps[pc];
        let next_st = cur_st.checked_add(1).ok_or(VerifyError::StepBudgetExceeded { pc })?;

        let reg_ok = |r: u8| -> Result<(), VerifyError> {
            if (cur_mask & (1u16 << r)) == 0 {
                Err(VerifyError::UninitializedReg { pc, reg: r })
            } else {
                Ok(())
            }
        };

        let check_fwd = |target: usize, depth: usize, lstack: &[VerifyLoopCtx; MAX_LOOP_DEPTH]|
         -> Result<(), VerifyError> {
            if target <= pc || target >= n {
                return Err(VerifyError::InvalidJumpTarget { pc });
            }
            if depth > 0 && target > lstack[depth - 1].end_pc as usize {
                return Err(VerifyError::InvalidJumpTarget { pc });
            }
            Ok(())
        };

        let mut out_mask = cur_mask;
        let mut out_mb = cur_mb;
        let mut fallthrough = true;

        match opcode {
            OP_EXPECT_BYTES => {
                if fa != 0 || fb == 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                let end = (fc as usize).checked_add(fb as usize).ok_or(VerifyError::PoolOutOfBounds { pc })?;
                if end > raw.const_pool.len() {
                    return Err(VerifyError::PoolOutOfBounds { pc });
                }
                let mut k = fc as usize;
                while k < end { mark(&mut used.konst, k); k += 1; }
                out_mb = cur_mb.saturating_add(fb as u32);
            }
            OP_READ_UINT => {
                let dst = fa & 0x0F;
                let width_code = (fa >> 4) & 0x03;
                let be = (fa >> 6) & 0x01;
                if (fa & 0x80) != 0 || fb != 0 || fc != 0 || (width_code == 0 && be != 0) {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                let width = 1u32 << width_code;
                out_mask |= 1u16 << dst;
                out_mb = cur_mb.saturating_add(width);
            }
            OP_SKIP_FIXED => {
                if fa != 0 || fb != 0 || fc == 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                out_mb = cur_mb.saturating_add(fc);
            }
            OP_SKIP_REG => {
                if (fa & 0xF0) != 0 || fc == 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(fa & 0x0F)?;
                // regs[r] puede ser 0 => aporta 0 bytes garantizados a out_mb
            }
            OP_CHECK_MASK => {
                if (fa & 0xF0) != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(fa & 0x0F)?;
                let mask_idx = (fc & 0xFFFF) as usize;
                let exp_idx = (fc >> 16) as usize;
                if mask_idx >= raw.imm_pool.len() || exp_idx >= raw.imm_pool.len() {
                    return Err(VerifyError::PoolOutOfBounds { pc });
                }
                mark(&mut used.imm, mask_idx);
                mark(&mut used.imm, exp_idx);
            }
            OP_CHECK_RANGE => {
                if (fa & 0xF0) != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(fa & 0x0F)?;
                let min_idx = (fc & 0xFFFF) as usize;
                let max_idx = (fc >> 16) as usize;
                if min_idx >= raw.imm_pool.len() || max_idx >= raw.imm_pool.len() {
                    return Err(VerifyError::PoolOutOfBounds { pc });
                }
                if raw.imm_pool[min_idx] > raw.imm_pool[max_idx] {
                    return Err(VerifyError::InvalidRange { pc });
                }
                mark(&mut used.imm, min_idx);
                mark(&mut used.imm, max_idx);
            }
            OP_ALU_CHECKED => {
                let dst = fa & 0x0F;
                let r1 = (fa >> 4) & 0x0F;
                let subop = (fb & 0x0F) as u8;
                let r2 = ((fb >> 4) & 0x0F) as u8;
                let use_imm = ((fb >> 8) & 0x01) != 0;
                if subop > 6 || (fb & 0xFE00) != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(r1)?;
                let imm_idx = (fc & 0xFFFF) as usize;
                if use_imm {
                    if r2 != 0 || imm_idx >= raw.imm_pool.len() {
                        return Err(VerifyError::PoolOutOfBounds { pc });
                    }
                    mark(&mut used.imm, imm_idx);
                } else {
                    if imm_idx != 0 {
                        return Err(VerifyError::NonCanonicalBits { pc });
                    }
                    reg_ok(r2)?;
                }
                out_mask |= 1u16 << dst;
            }
            OP_CMP_FAIL => {
                let r1 = fa & 0x0F;
                let r2 = (fa >> 4) & 0x0F;
                let cmp_op = (fb & 0x07) as u8;
                let use_imm = ((fb >> 3) & 0x01) != 0;
                if cmp_op > 5 || (fb & 0xFFF0) != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(r1)?;
                let imm_idx = (fc & 0xFFFF) as usize;
                if use_imm {
                    if r2 != 0 || imm_idx >= raw.imm_pool.len() {
                        return Err(VerifyError::PoolOutOfBounds { pc });
                    }
                    mark(&mut used.imm, imm_idx);
                } else {
                    if imm_idx != 0 {
                        return Err(VerifyError::NonCanonicalBits { pc });
                    }
                    reg_ok(r2)?;
                }
            }
            OP_JMP_IF_CMP => { // v0.1
                let r1 = fa & 0x0F;
                let r2 = (fa >> 4) & 0x0F;
                let cmp_op = (fb & 0x07) as u8;
                let use_imm = ((fb >> 3) & 0x01) != 0;
                let tgt = (fb >> 4) as usize;
                if cmp_op > 5 || (fc >> 16) != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(r1)?;
                let imm_idx = (fc & 0xFFFF) as usize;
                if use_imm {
                    if r2 != 0 || imm_idx >= raw.imm_pool.len() {
                        return Err(VerifyError::PoolOutOfBounds { pc });
                    }
                    mark(&mut used.imm, imm_idx);
                } else {
                    if imm_idx != 0 {
                        return Err(VerifyError::NonCanonicalBits { pc });
                    }
                    reg_ok(r2)?;
                }
                check_fwd(tgt, loop_depth, &loop_stack)?;
                pending_targets.set(tgt);
                propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;
                // fallthrough queda en true: la rama falsa sigue en pc + 1
            }
            OP_MATCH_JUMP => {
                let disc = fa & 0x0F;
                let mode = (fa >> 4) & 0x01;
                if (fa & 0xE0) != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                fallthrough = false;
                if mode == 1 {
                    if disc != 0 || fc != 0 {
                        return Err(VerifyError::NonCanonicalBits { pc });
                    }
                    let tgt = fb as usize;
                    check_fwd(tgt, loop_depth, &loop_stack)?;
                    pending_targets.set(tgt);
                    propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;
                } else {
                    reg_ok(disc)?;
                    let count = fb as usize;
                    let start = fc as usize;
                    if count == 0 || count > MAX_MATCH_ARMS {
                        return Err(VerifyError::NonCanonicalBits { pc });
                    }
                    let end = start.checked_add(count).ok_or(VerifyError::PoolOutOfBounds { pc })?;
                    if end > raw.jump_table.len() {
                        return Err(VerifyError::PoolOutOfBounds { pc });
                    }
                    let mut i = start;
                    while i < end {
                        let arm = raw.jump_table[i];
                        mark(&mut used.jump, i);
                        if arm.pad != [0u8; 6] {
                            return Err(VerifyError::NonCanonicalBits { pc });
                        }
                        if i > start && arm.value <= raw.jump_table[i - 1].value {
                            return Err(VerifyError::UnsortedMatchTable { pc });
                        }
                        let tgt = arm.target_pc as usize;
                        check_fwd(tgt, loop_depth, &loop_stack)?;
                        pending_targets.set(tgt);
                        propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;
                        i += 1;
                    }
                }
            }
            OP_LOOP_BEGIN => {
                if (fa & 0xF0) != 0 || fc == 0 || fc > MAX_LOOP_BOUND {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                reg_ok(fa & 0x0F)?;
                if loop_depth >= MAX_LOOP_DEPTH {
                    return Err(VerifyError::LoopDepthExceeded { pc });
                }
                let end_pc = fb as usize;
                // Requiere al menos 1 instrucción en el cuerpo y espacio para ASSERT_EOF luego
                if end_pc <= pc + 1 || end_pc + 1 >= n {
                    return Err(VerifyError::LoopStructureInvalid { pc });
                }
                if loop_depth > 0 && end_pc >= loop_stack[loop_depth - 1].end_pc as usize {
                    return Err(VerifyError::LoopStructureInvalid { pc });
                }
                // Ningún salto previo puede entrar al interior de este lazo
                if pending_targets.any_in_range(pc + 1, end_pc) {
                    return Err(VerifyError::LoopStructureInvalid { pc });
                }

                loop_stack[loop_depth] = VerifyLoopCtx {
                    begin_pc: pc as u16,
                    end_pc: end_pc as u16,
                    max_bound: fc,
                    entry_steps: cur_st,
                    entry_min_bytes: cur_mb,
                    entry_mask: cur_mask,
                };
                loop_depth += 1;

                // Camino bypass (count == 0) hacia end_pc + 1
                pending_targets.set(end_pc + 1);
                propagate(end_pc + 1, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;

                // Entrada al cuerpo con contadores relativos reiniciados a 0
                propagate(pc + 1, cur_mask, 0, 0, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;
                fallthrough = false;
            }
            OP_LOOP_END => {
                if fa != 0 || fc != 0 || loop_depth == 0 {
                    return Err(VerifyError::LoopStructureInvalid { pc });
                }
                let ctx = loop_stack[loop_depth - 1];
                if pc != ctx.end_pc as usize || fb != ctx.begin_pc + 1 {
                    return Err(VerifyError::LoopStructureInvalid { pc });
                }
                // Ley L3: toda ruta en el cuerpo debe consumir al menos 1 byte
                if cur_mb == 0 {
                    return Err(VerifyError::ZeroProgressLoop { pc });
                }
                let iter_steps = cur_st.checked_add(1).ok_or(VerifyError::StepBudgetExceeded { pc })?;
                let body_total = iter_steps.checked_mul(ctx.max_bound).ok_or(VerifyError::StepBudgetExceeded { pc })?;
                let after_steps = ctx.entry_steps
                    .checked_add(1)
                    .and_then(|v| v.checked_add(body_total))
                    .ok_or(VerifyError::StepBudgetExceeded { pc })?;

                loop_depth -= 1;
                propagate(pc + 1, ctx.entry_mask, ctx.entry_min_bytes, after_steps, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;
                fallthrough = false;
            }
            OP_ASSERT_EOF => {
                if fa != 0 || fb != 0 || fc != 0 {
                    return Err(VerifyError::NonCanonicalBits { pc });
                }
                if loop_depth != 0 {
                    return Err(VerifyError::LoopStructureInvalid { pc });
                }
                if next_st > global_max_steps { global_max_steps = next_st; }
                if cur_mb < global_min_bytes { global_min_bytes = cur_mb; }
                fallthrough = false;
            }
            _ => return Err(VerifyError::InvalidOpcode { pc }),
        }

        if fallthrough {
            if pc + 1 >= n {
                return Err(VerifyError::MissingTerminalEof);
            }
            propagate(pc + 1, out_mask, out_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;
        }
        pc += 1;
    }

    if loop_depth != 0 {
        return Err(VerifyError::LoopStructureInvalid { pc: n - 1 });
    }

    Ok(VerifiedProgram {
        code: raw.code,
        imm_pool: raw.imm_pool,
        jump_table: raw.jump_table,
        const_pool: raw.const_pool,
        max_steps: global_max_steps,
        min_bytes: global_min_bytes,
    })
}

// ============================================================================================
// v0.2: contenedor binario CVM1 y cargador.
//
// Cabecera de 64 bytes, little-endian:
//    0..4  magic "CVM1"      4 version = 1      5 flags = 0
//    6..8  code_len (1..=512)      8..10 imm_count (0..=512)     10..12 jump_arm_count (0..=256)
//   12..16 const_len (0..=1024)   16..20 min_bytes              20..24 max_bytes (<= 2^30)
//   24..28 declared_max_steps (<= MAX_TOTAL_STEPS)               28..32 reserved = 0
//   32..64 ir_hash = SHA-256 de la IR canonica de comic
// Sigue, sin relleno ni bytes sobrantes: code (8 B c/u), imm_pool (8 B c/u), jump_table (16 B c/u:
// value u64, target_pc u16, 6 bytes en cero) y const_pool.
// min_bytes y max_bytes son las cotas SEMANTICAS de comic: el cargador exige
// verified.min_bytes <= min_bytes <= max_bytes y verified.max_steps <= declared_max_steps.
// v0.3: el contenedor es CANONICO. Toda entrada de imm_pool, toda entrada de jump_table y todo byte
// de const_pool tiene que estar referenciado por alguna instruccion; si no, dos archivos distintos
// representarian el mismo programa con distinto bytecode_hash. MAX_CONSTS baja de 16384 a 1024.
// ============================================================================================

pub const MAX_IMM: usize = 512;
pub const MAX_JUMPS: usize = 256;
pub const MAX_CONSTS: usize = 1024;
pub const CVM1_HEADER: usize = 64;
pub const CVM1_MAX_BYTES: u32 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CvmLoadError {
    TooShort,
    BadMagic,
    BadVersion,
    BadFlags,
    BadReserved,
    BadCodeLen,
    BadImmCount,
    BadJumpCount,
    BadConstLen,
    /// 0 = code, 1 = imm_pool, 2 = jump_table, 3 = const_pool
    Truncated { section: u8 },
    TrailingBytes { extra: usize },
    JumpPadNonZero { index: usize },
    BadMaxBytes,
    MinAboveMax,
    MinBelowVerified { verified: u32 },
    StepsAboveLimit,
    StepsBelowVerified { verified: u32 },
    Verify(VerifyError),
    /// v0.3: entrada o byte de un pool que ninguna instruccion referencia (primer indice)
    UnusedImm { index: usize },
    UnusedJumpArm { index: usize },
    UnusedConstByte { index: usize },
}

/// Slot de la GTable: buffers fijos, sin heap. Solo `cvm_load` lo deja en estado cargado.
pub struct CvmSlot {
    code: [u64; MAX_INSNS],
    imm_pool: [u64; MAX_IMM],
    jump_table: [JumpArm; MAX_JUMPS],
    const_pool: [u8; MAX_CONSTS],
    code_len: usize,
    imm_count: usize,
    jump_count: usize,
    const_len: usize,
    loaded: bool,
    verified_max_steps: u32,
    verified_min_bytes: u32,
    pub min_bytes: u32,
    pub max_bytes: u32,
    pub declared_max_steps: u32,
    pub ir_hash: [u8; 32],
    pub bytecode_hash: [u8; 32],
}

fn le16(b: &[u8], at: usize) -> u16 { u16::from_le_bytes([b[at], b[at + 1]]) }
fn le32(b: &[u8], at: usize) -> u32 { u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) }
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3], b[at + 4], b[at + 5], b[at + 6], b[at + 7]])
}

impl CvmSlot {
    pub const fn new() -> Self {
        CvmSlot {
            code: [0; MAX_INSNS], imm_pool: [0; MAX_IMM],
            jump_table: [JumpArm { value: 0, target_pc: 0, pad: [0; 6] }; MAX_JUMPS],
            const_pool: [0; MAX_CONSTS],
            code_len: 0, imm_count: 0, jump_count: 0, const_len: 0, loaded: false,
            verified_max_steps: 0, verified_min_bytes: 0, min_bytes: 0, max_bytes: 0, declared_max_steps: 0,
            ir_hash: [0; 32], bytecode_hash: [0; 32],
        }
    }
    pub fn is_loaded(&self) -> bool { self.loaded }
    pub fn verified_max_steps(&self) -> u32 { self.verified_max_steps }
    pub fn verified_min_bytes(&self) -> u32 { self.verified_min_bytes }

    /// Token verificado del programa cargado. Un slot sin cargar no entrega programa.
    pub fn program(&self) -> Option<VerifiedProgram<'_>> {
        if !self.loaded { return None; }
        Some(VerifiedProgram {
            code: &self.code[..self.code_len],
            imm_pool: &self.imm_pool[..self.imm_count],
            jump_table: &self.jump_table[..self.jump_count],
            const_pool: &self.const_pool[..self.const_len],
            max_steps: self.verified_max_steps,
            min_bytes: self.verified_min_bytes,
        })
    }

    /// Frontera completa: rechazo O(1) por las cotas semanticas de la cabecera y despues la maquina.
    pub fn check(&self, input: &[u8]) -> Result<(), VmError> {
        let prog = match self.program() { Some(p) => p, None => return Err(VmError::InternalInvariant) };
        self.check_len(input.len())?;
        run(&prog, input)
    }

    /// La parte O(1) de `check`: solo mira el largo. El kernel la llama antes de tocar el mensaje.
    pub fn check_len(&self, len: usize) -> Result<(), VmError> {
        if !self.loaded { return Err(VmError::InternalInvariant); }
        if len < self.min_bytes as usize {
            return Err(VmError::Truncated { at: len });
        }
        if len > self.max_bytes as usize {
            return Err(VmError::TrailingBytes { at: self.max_bytes as usize, remaining: len - self.max_bytes as usize });
        }
        Ok(())
    }
}

/// Carga un contenedor CVM1 en `slot`. Si falla, el slot queda sin cargar.
pub fn cvm_load(bytes: &[u8], slot: &mut CvmSlot) -> Result<(), CvmLoadError> {
    slot.loaded = false;
    if bytes.len() < CVM1_HEADER { return Err(CvmLoadError::TooShort); }
    if bytes[0..4] != *b"CVM1" { return Err(CvmLoadError::BadMagic); }
    if bytes[4] != 1 { return Err(CvmLoadError::BadVersion); }
    if bytes[5] != 0 { return Err(CvmLoadError::BadFlags); }
    let code_len = le16(bytes, 6) as usize;
    let imm_count = le16(bytes, 8) as usize;
    let jump_count = le16(bytes, 10) as usize;
    let const_len = le32(bytes, 12) as usize;
    let min_bytes = le32(bytes, 16);
    let max_bytes = le32(bytes, 20);
    let declared = le32(bytes, 24);
    if le32(bytes, 28) != 0 { return Err(CvmLoadError::BadReserved); }
    if code_len == 0 || code_len > MAX_INSNS { return Err(CvmLoadError::BadCodeLen); }
    if imm_count > MAX_IMM { return Err(CvmLoadError::BadImmCount); }
    if jump_count > MAX_JUMPS { return Err(CvmLoadError::BadJumpCount); }
    if const_len > MAX_CONSTS { return Err(CvmLoadError::BadConstLen); }
    if max_bytes > CVM1_MAX_BYTES { return Err(CvmLoadError::BadMaxBytes); }
    if min_bytes > max_bytes { return Err(CvmLoadError::MinAboveMax); }
    if declared > MAX_TOTAL_STEPS { return Err(CvmLoadError::StepsAboveLimit); }
    // Longitud exacta: los topes de arriba acotan la suma muy por debajo de usize::MAX.
    let o_imm = CVM1_HEADER + code_len * 8;
    let o_jump = o_imm + imm_count * 8;
    let o_const = o_jump + jump_count * 16;
    let total = o_const + const_len;
    if bytes.len() < total {
        let section = if bytes.len() < o_imm { 0 } else if bytes.len() < o_jump { 1 } else if bytes.len() < o_const { 2 } else { 3 };
        return Err(CvmLoadError::Truncated { section });
    }
    if bytes.len() > total { return Err(CvmLoadError::TrailingBytes { extra: bytes.len() - total }); }
    let mut i = 0;
    while i < code_len { slot.code[i] = le64(bytes, CVM1_HEADER + i * 8); i += 1; }
    i = 0;
    while i < imm_count { slot.imm_pool[i] = le64(bytes, o_imm + i * 8); i += 1; }
    i = 0;
    while i < jump_count {
        let at = o_jump + i * 16;
        let mut pad = [0u8; 6];
        pad.copy_from_slice(&bytes[at + 10..at + 16]);
        if pad != [0u8; 6] { return Err(CvmLoadError::JumpPadNonZero { index: i }); }
        slot.jump_table[i] = JumpArm { value: le64(bytes, at), target_pc: le16(bytes, at + 8), pad };
        i += 1;
    }
    slot.const_pool[..const_len].copy_from_slice(&bytes[o_const..total]);
    let mut used = PoolUse { imm: [0; MAX_IMM / 64], jump: [0; MAX_JUMPS / 64], konst: [0; MAX_CONSTS / 64] };
    let (vsteps, vmin) = match verify_tracked(RawProgram {
        code: &slot.code[..code_len], imm_pool: &slot.imm_pool[..imm_count],
        jump_table: &slot.jump_table[..jump_count], const_pool: &slot.const_pool[..const_len],
    }, &mut used) {
        Ok(v) => (v.max_steps, v.min_bytes),
        Err(e) => return Err(CvmLoadError::Verify(e)),
    };
    if let Some(index) = first_unmarked(&used.imm, imm_count) { return Err(CvmLoadError::UnusedImm { index }); }
    if let Some(index) = first_unmarked(&used.jump, jump_count) { return Err(CvmLoadError::UnusedJumpArm { index }); }
    if let Some(index) = first_unmarked(&used.konst, const_len) { return Err(CvmLoadError::UnusedConstByte { index }); }
    if min_bytes < vmin { return Err(CvmLoadError::MinBelowVerified { verified: vmin }); }
    if declared < vsteps { return Err(CvmLoadError::StepsBelowVerified { verified: vsteps }); }
    slot.code_len = code_len;
    slot.imm_count = imm_count;
    slot.jump_count = jump_count;
    slot.const_len = const_len;
    slot.verified_max_steps = vsteps;
    slot.verified_min_bytes = vmin;
    slot.min_bytes = min_bytes;
    slot.max_bytes = max_bytes;
    slot.declared_max_steps = declared;
    slot.ir_hash.copy_from_slice(&bytes[32..64]);
    slot.bytecode_hash = sha256(bytes);
    slot.loaded = true;
    Ok(())
}
