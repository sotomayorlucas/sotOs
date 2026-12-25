/*
 * vmm_mmio_decode.h -- the instruction decoder of vmm_mmio.c, as a pure function: bytes and mode in, what the access is out.
 *
 * It includes nothing of the VMM (no sot.h, no guest memory, no device), so the same file is compiled on the host under ASan/UBSan
 * and driven with a table of encodings (tests/host/source/vmm_mmio_decode_test.c, `just test-vmm-mmio-decode`).
 */
#ifndef VMM_MMIO_DECODE_H
#define VMM_MMIO_DECODE_H

#include <stdint.h>

#define MMIO_INSN_MAX	15		/* the longest x86 instruction, and how many bytes the caller fetches */

enum mmio_mode {			/* the code segment's default size: CS.L, else CS.D */
	MMIO_MODE_16 = 0,
	MMIO_MODE_32 = 1,
	MMIO_MODE_64 = 2
};

struct mmio_insn {
	uint64_t	imm;		/* has_imm: the value stored (MOV r/m, imm; sign-extended to 64 bits when size is 8) */
	uint8_t		len;		/* the whole instruction, 1..15: how far rip moves */
	uint8_t		size;		/* the memory operand: 1, 2, 4 or 8 bytes */
	uint8_t		dsz;		/* the operand size of the instruction (2, 4 or 8): the register MOVZX/MOVSX fills */
	uint8_t		reg;		/* 0..15, hardware order (rax rcx rdx rbx rsp rbp rsi rdi r8..r15) */
	uint8_t		rex;		/* the REX byte, 0 = none: without it, byte registers 4..7 are AH CH DH BH */
	uint8_t		write;		/* 1 = a store to the device, 0 = a load from it */
	uint8_t		ext;		/* 1 = MOVZX / MOVSX: `size` bytes are read and extended into a `dsz` register */
	uint8_t		sign;		/* ext: 1 = MOVSX */
	uint8_t		has_imm;	/* write: the value is `imm`, not a register */
};

/*
 * c[0..n) are the instruction's bytes from rip (at most MMIO_INSN_MAX are looked at; bytes past n read as 0, as a fetch that stopped
 * at an unreadable page leaves them).  instr_len is the length the CPU reported (Intel's VMX), or 0 when it reported none (AMD's SVM on
 * a nested page fault): then the length is worked out from the ModRM form.  Returns 0 and fills *out, or -1: not an instruction this
 * decoder serves.
 */
int	mmio_decode(const uint8_t *c, unsigned n, enum mmio_mode mode, unsigned instr_len, struct mmio_insn *out);

#endif
