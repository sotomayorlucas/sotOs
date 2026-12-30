// comic-vm, ruta caliente: formato de instruccion, token VerifiedProgram e interprete `run`.
// Es lo unico de comic-vm que corre en cada cap_send_local. No depende de vm_verify ni de sha256.
// Transcripto del hilo del 30/12/2026; v0.1 agrego el opcode 0x0D JMP_IF_CMP; v0.3 solo lo separo
// de vm.rs, sin cambios de comportamiento.

pub const MAX_INSNS: usize = 512;
pub const MAX_LOOP_DEPTH: usize = 4;
pub const MAX_LOOP_BOUND: u32 = 1024;
pub const MAX_TOTAL_STEPS: u32 = 16_384;
pub const MAX_MATCH_ARMS: usize = 64;

pub const OP_EXPECT_BYTES: u8 = 0x01;
pub const OP_READ_UINT: u8    = 0x02;
pub const OP_SKIP_FIXED: u8   = 0x03;
pub const OP_SKIP_REG: u8     = 0x04;
pub const OP_CHECK_MASK: u8   = 0x05;
pub const OP_CHECK_RANGE: u8  = 0x06;
pub const OP_ALU_CHECKED: u8  = 0x07;
pub const OP_CMP_FAIL: u8     = 0x08;
pub const OP_MATCH_JUMP: u8   = 0x09;
pub const OP_LOOP_BEGIN: u8   = 0x0A;
pub const OP_LOOP_END: u8     = 0x0B;
pub const OP_ASSERT_EOF: u8   = 0x0C;
// v0.1: a = r2:4 | r1:4;  b = target_pc:12 | imm:1 | cmp:3 (cmp en los bits bajos, como CMP_FAIL);
// c = imm_idx (bits altos en 0). Si la comparacion es verdadera salta a target_pc; si no, sigue en pc + 1.
pub const OP_JMP_IF_CMP: u8   = 0x0D;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JumpArm {
    pub value: u64,
    pub target_pc: u16,
    pub pad: [u8; 6],
}

/// Token sellado: solo `verify()` (vm_verify) lo construye; los campos no salen del modulo cvm.
pub struct VerifiedProgram<'a> {
    pub(super) code: &'a [u64],
    pub(super) imm_pool: &'a [u64],
    pub(super) jump_table: &'a [JumpArm],
    pub(super) const_pool: &'a [u8],
    pub max_steps: u32,
    pub min_bytes: u32,
}

impl<'a> VerifiedProgram<'a> {
    pub fn code_len(&self) -> usize { self.code.len() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmError {
    Truncated { at: usize },
    ConstMismatch { at: usize },
    NonCanonicalPadding { at: usize, field_id: u16 },
    ConstraintViolation { at: usize, field_id: u16 },
    ArithmeticOverflow { at: usize, field_id: u16 },
    InvalidDiscriminant { at: usize, value: u64 },
    TrailingBytes { at: usize, remaining: usize },
    // Errores defensivos: Kani demuestra que son INALCANZABLES en un VerifiedProgram
    FuelExhausted,
    InternalInvariant,
}

// --- Decodificación de campos de 64 bits ---
#[inline] pub(super) const fn op(i: u64) -> u8 { (i & 0xFF) as u8 }
#[inline] pub(super) const fn a(i: u64) -> u8 { ((i >> 8) & 0xFF) as u8 }
#[inline] pub(super) const fn b(i: u64) -> u16 { ((i >> 16) & 0xFFFF) as u16 }
#[inline] pub(super) const fn c(i: u64) -> u32 { (i >> 32) as u32 }

#[derive(Clone, Copy, Default)]
struct LoopFrame {
    remaining: u32,
    start_pc: u16,
}

/// Intérprete in-kernel sin heap (~200 B de stack). Cero unsafe, cero panic!.
pub fn run(prog: &VerifiedProgram<'_>, input: &[u8]) -> Result<(), VmError> {
    if input.len() < prog.min_bytes as usize {
        return Err(VmError::Truncated { at: input.len() });
    }

    let mut regs = [0u64; 16];
    let mut loop_stack = [LoopFrame::default(); MAX_LOOP_DEPTH];
    let mut loop_sp: usize = 0;

    let mut pos: usize = 0;
    let mut pc: usize = 0;
    let mut fuel: u32 = prog.max_steps;

    loop {
        if fuel == 0 {
            return Err(VmError::FuelExhausted);
        }
        fuel -= 1;

        let insn = *prog.code.get(pc).ok_or(VmError::InternalInvariant)?;
        let opcode = op(insn);
        let fa = a(insn);
        let fb = b(insn);
        let fc = c(insn);

        match opcode {
            OP_EXPECT_BYTES => {
                let len = fb as usize;
                let rem = input.len().checked_sub(pos).ok_or(VmError::Truncated { at: pos })?;
                if rem < len {
                    return Err(VmError::Truncated { at: pos });
                }
                let expected = prog.const_pool
                    .get(fc as usize..(fc as usize) + len)
                    .ok_or(VmError::InternalInvariant)?;
                let actual = input.get(pos..pos + len).ok_or(VmError::Truncated { at: pos })?;
                if actual != expected {
                    return Err(VmError::ConstMismatch { at: pos });
                }
                pos += len;
                pc += 1;
            }
            OP_READ_UINT => {
                let dst = (fa & 0x0F) as usize;
                let width_code = (fa >> 4) & 0x03;
                let be = ((fa >> 6) & 0x01) != 0;
                let width = 1usize << width_code;
                let rem = input.len().checked_sub(pos).ok_or(VmError::Truncated { at: pos })?;
                if rem < width {
                    return Err(VmError::Truncated { at: pos });
                }
                let sl = input.get(pos..pos + width).ok_or(VmError::Truncated { at: pos })?;
                let val: u64 = match (width_code, be) {
                    (0, _)     => sl[0] as u64,
                    (1, false) => u16::from_le_bytes([sl[0], sl[1]]) as u64,
                    (1, true)  => u16::from_be_bytes([sl[0], sl[1]]) as u64,
                    (2, false) => u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]) as u64,
                    (2, true)  => u32::from_be_bytes([sl[0], sl[1], sl[2], sl[3]]) as u64,
                    (3, false) => u64::from_le_bytes([sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7]]),
                    (3, true)  => u64::from_be_bytes([sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7]]),
                    _          => return Err(VmError::InternalInvariant),
                };
                regs[dst] = val;
                pos += width;
                pc += 1;
            }
            OP_SKIP_FIXED => {
                let len = fc as usize;
                let rem = input.len().checked_sub(pos).ok_or(VmError::Truncated { at: pos })?;
                if rem < len {
                    return Err(VmError::Truncated { at: pos });
                }
                pos += len;
                pc += 1;
            }
            OP_SKIP_REG => {
                let r = (fa & 0x0F) as usize;
                let val = regs[r];
                if val > fc as u64 {
                    return Err(VmError::ConstraintViolation { at: pos, field_id: fb });
                }
                let len = val as usize;
                let rem = input.len().checked_sub(pos).ok_or(VmError::Truncated { at: pos })?;
                if rem < len {
                    return Err(VmError::Truncated { at: pos });
                }
                pos += len;
                pc += 1;
            }
            OP_CHECK_MASK => {
                let r = (fa & 0x0F) as usize;
                let mask = *prog.imm_pool.get((fc & 0xFFFF) as usize).ok_or(VmError::InternalInvariant)?;
                let exp = *prog.imm_pool.get((fc >> 16) as usize).ok_or(VmError::InternalInvariant)?;
                if (regs[r] & mask) != exp {
                    return Err(VmError::NonCanonicalPadding { at: pos, field_id: fb });
                }
                pc += 1;
            }
            OP_CHECK_RANGE => {
                let r = (fa & 0x0F) as usize;
                let lo = *prog.imm_pool.get((fc & 0xFFFF) as usize).ok_or(VmError::InternalInvariant)?;
                let hi = *prog.imm_pool.get((fc >> 16) as usize).ok_or(VmError::InternalInvariant)?;
                let v = regs[r];
                if v < lo || v > hi {
                    return Err(VmError::ConstraintViolation { at: pos, field_id: fb });
                }
                pc += 1;
            }
            OP_ALU_CHECKED => {
                let dst = (fa & 0x0F) as usize;
                let lhs = regs[((fa >> 4) & 0x0F) as usize];
                let subop = (fb & 0x0F) as u8;
                let use_imm = ((fb >> 8) & 0x01) != 0;
                let field_id = (fc >> 16) as u16;
                let rhs = if use_imm {
                    *prog.imm_pool.get((fc & 0xFFFF) as usize).ok_or(VmError::InternalInvariant)?
                } else {
                    regs[((fb >> 4) & 0x0F) as usize]
                };
                let res = match subop {
                    0 => lhs.checked_add(rhs).ok_or(VmError::ArithmeticOverflow { at: pos, field_id })?,
                    1 => lhs.checked_sub(rhs).ok_or(VmError::ArithmeticOverflow { at: pos, field_id })?,
                    2 => lhs & rhs,
                    3 => lhs | rhs,
                    4 => lhs ^ rhs,
                    5 => {
                        if rhs >= 64 { return Err(VmError::ArithmeticOverflow { at: pos, field_id }); }
                        lhs << rhs
                    }
                    6 => {
                        if rhs >= 64 { return Err(VmError::ArithmeticOverflow { at: pos, field_id }); }
                        lhs >> rhs
                    }
                    _ => return Err(VmError::InternalInvariant),
                };
                regs[dst] = res;
                pc += 1;
            }
            OP_CMP_FAIL => {
                let lhs = regs[(fa & 0x0F) as usize];
                let cmp_op = (fb & 0x07) as u8;
                let use_imm = ((fb >> 3) & 0x01) != 0;
                let field_id = (fc >> 16) as u16;
                let rhs = if use_imm {
                    *prog.imm_pool.get((fc & 0xFFFF) as usize).ok_or(VmError::InternalInvariant)?
                } else {
                    regs[((fa >> 4) & 0x0F) as usize]
                };
                let ok = match cmp_op {
                    0 => lhs == rhs,
                    1 => lhs != rhs,
                    2 => lhs < rhs,
                    3 => lhs <= rhs,
                    4 => lhs > rhs,
                    5 => lhs >= rhs,
                    _ => return Err(VmError::InternalInvariant),
                };
                if !ok {
                    return Err(VmError::ConstraintViolation { at: pos, field_id });
                }
                pc += 1;
            }
            OP_JMP_IF_CMP => { // v0.1
                let lhs = regs[(fa & 0x0F) as usize];
                let cmp_op = (fb & 0x07) as u8;
                let use_imm = ((fb >> 3) & 0x01) != 0;
                let rhs = if use_imm {
                    *prog.imm_pool.get((fc & 0xFFFF) as usize).ok_or(VmError::InternalInvariant)?
                } else {
                    regs[((fa >> 4) & 0x0F) as usize]
                };
                let taken = match cmp_op {
                    0 => lhs == rhs,
                    1 => lhs != rhs,
                    2 => lhs < rhs,
                    3 => lhs <= rhs,
                    4 => lhs > rhs,
                    5 => lhs >= rhs,
                    _ => return Err(VmError::InternalInvariant),
                };
                pc = if taken { (fb >> 4) as usize } else { pc + 1 };
            }
            OP_MATCH_JUMP => {
                let mode = (fa >> 4) & 0x01;
                if mode == 1 {
                    pc = fb as usize;
                } else {
                    let key = regs[(fa & 0x0F) as usize];
                    let start = fc as usize;
                    let arms = prog.jump_table
                        .get(start..start + fb as usize)
                        .ok_or(VmError::InternalInvariant)?;
                    // Búsqueda binaria O(log k) sin recursión sobre tabla ordenada
                    let mut lo: usize = 0;
                    let mut hi: usize = arms.len();
                    let mut found: Option<usize> = None;
                    while lo < hi {
                        let mid = lo + ((hi - lo) >> 1);
                        let v = arms[mid].value;
                        if v == key {
                            found = Some(arms[mid].target_pc as usize);
                            break;
                        } else if v < key {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    pc = found.ok_or(VmError::InvalidDiscriminant { at: pos, value: key })?;
                }
            }
            OP_LOOP_BEGIN => {
                let cnt = regs[(fa & 0x0F) as usize];
                if cnt > fc as u64 {
                    return Err(VmError::ConstraintViolation { at: pos, field_id: 0 });
                }
                if cnt == 0 {
                    pc = (fb as usize) + 1;
                } else {
                    if loop_sp >= MAX_LOOP_DEPTH {
                        return Err(VmError::InternalInvariant);
                    }
                    loop_stack[loop_sp] = LoopFrame {
                        remaining: cnt as u32,
                        start_pc: (pc + 1) as u16,
                    };
                    loop_sp += 1;
                    pc += 1;
                }
            }
            OP_LOOP_END => {
                if loop_sp == 0 {
                    return Err(VmError::InternalInvariant);
                }
                let top = &mut loop_stack[loop_sp - 1];
                top.remaining -= 1;
                if top.remaining > 0 {
                    pc = fb as usize;
                } else {
                    loop_sp -= 1;
                    pc += 1;
                }
            }
            OP_ASSERT_EOF => {
                return if pos == input.len() {
                    Ok(())
                } else {
                    Err(VmError::TrailingBytes { at: pos, remaining: input.len() - pos })
                };
            }
            _ => return Err(VmError::InternalInvariant),
        }
    }
}
