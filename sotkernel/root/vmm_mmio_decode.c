/*
 * vmm_mmio_decode.c -- which of MOV / MOVZX / MOVSX touched a device's memory, decoded just far enough: the operand size, the
 * register, load or store, the immediate and the length.  The address needs no decoding (the CPU reported the guest-physical one).
 * Anything else (a read-modify-write like OR [mem], reg, which would also need RFLAGS) is refused: the list grows when a guest shows
 * a new one.
 *
 * Pure: no VMM header, no global, no guest memory.  See vmm_mmio_decode.h.  The -DMUT_MMIO_DECODE_* variants are the defects the
 * host test must detect; they are never built into the VMM.
 */
#include "vmm_mmio_decode.h"

/*
 * The length of a ModRM-encoded instruction, for a CPU that does not report it: AMD's SVM gives no instruction length for a nested
 * page fault (instr_len = 0), Intel's VMX does.  c[] holds the instruction's bytes from rip, `at` is the index of its ModRM byte
 * (prefixes, REX and opcode come before it), `imm` is the size of the immediate that follows the operand (0, 1, 2 or 4).  The address
 * size is 32 or 64 bits: the ModRM forms are the same for both (in 64-bit mode mod 00 r/m 101 is rip + disp32).  Returns the whole
 * length, `at` included.
 */
static unsigned
modrm_insn_len(const uint8_t *c, unsigned at, unsigned imm)
{
	unsigned mod = c[at] >> 6, rm = c[at] & 7, n = at + 1;		/* past the ModRM byte */

	if (mod == 3)
		return n + imm;						/* a register: nothing more */
#ifndef MUT_MMIO_DECODE_NO_SIB
	if (rm == 4 && (c[n++] & 7) == 5 && mod == 0)
		n += 4;							/* SIB with no base: disp32 */
#endif
	if (mod == 0 && rm == 5)
		n += 4;							/* disp32 (rip-relative in 64-bit mode) */
	else if (mod == 1)
		n += 1;
	else if (mod == 2)
		n += 4;
	return n + imm;
}

int
mmio_decode(const uint8_t *in, unsigned n, enum mmio_mode mode, unsigned instr_len, struct mmio_insn *out)
{
	uint8_t c[MMIO_INSN_MAX + 1];					/* c[15] stays 0: it ends the prefix loop */
	unsigned i = 0, size, reg, dsz, len, immsz = 0;
	int opsz16 = 0, asz = 0, rex = 0, write = 0, ext = 0, sign = 0, moffs = 0;
	int code64 = mode == MMIO_MODE_64, code32 = mode == MMIO_MODE_32;
	uint8_t op, modrm;
	uint64_t imm = 0;

	for (unsigned k = 0; k < sizeof(c); k++)
		c[k] = k < n && k < MMIO_INSN_MAX ? in[k] : 0;
	if (instr_len > MMIO_INSN_MAX)
		return -1;
	for (;; i++) {
		if (c[i] == 0x66)
			opsz16 = 1;
		else if (c[i] == 0x67)
			asz = 1;
		else if (c[i] == 0xF2 || c[i] == 0xF3 || c[i] == 0xF0 || c[i] == 0x2E || c[i] == 0x36 || c[i] == 0x3E ||
		    c[i] == 0x26 || c[i] == 0x64 || c[i] == 0x65)
			;
		else
			break;
	}
	if ((c[i] & 0xF0) == 0x40)
		rex = c[i++];
	op = c[i++];
	dsz = (rex & 8) ? 8 : opsz16 ? 2 : 4;
	if (op == 0x0F) {						/* MOVZX / MOVSX */
		uint8_t o2 = c[i++];

		if (o2 != 0xB6 && o2 != 0xB7 && o2 != 0xBE && o2 != 0xBF)
			return -1;
		size = (o2 & 1) ? 2 : 1;
		sign = o2 >= 0xBE;
		ext = 1;
		modrm = c[i];
		reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
	} else if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B) {
		size = (op & 1) ? dsz : 1;
		write = op < 0x8A;
		modrm = c[i];
		reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
	} else if (op >= 0xA0 && op <= 0xA3) {				/* MOV AL/AX/EAX, moffs and back: the address is in the instruction */
		size = (op & 1) ? dsz : 1;
		write = op >= 0xA2;
		reg = 0;
		modrm = 0;
		moffs = 1;
	} else if (op == 0xC6 || op == 0xC7) {
		size = op == 0xC6 ? 1 : dsz;
		immsz = size == 1 ? 1 : size == 2 ? 2 : 4;
		write = 1;
		modrm = c[i];
		if (((modrm >> 3) & 7) != 0)
			return -1;
		reg = 0;
	} else {
		return -1;
	}
#ifdef MUT_MMIO_DECODE_NO_REXR
	reg &= 7;
#endif
	if (instr_len)
		len = instr_len;
	else if (!code64 && !code32)
		return -1;				/* 16-bit code: its ModRM forms are another table, and no firmware does MMIO from it here */
	else if (moffs)
		len = i + (code64 ? (asz ? 4 : 8) : (asz ? 2 : 4));
	else if (code32 && asz)
		return -1;				/* 16-bit addressing from 32-bit code */
	else
		len = modrm_insn_len(c, i, immsz);
	if (len == 0 || len > MMIO_INSN_MAX)
		return -1;
	if (immsz) {							/* the immediate is the last bytes of the instruction */
#ifndef MUT_MMIO_DECODE_NO_IMMCHECK
		if (len < immsz)
			return -1;					/* a reported length shorter than the immediate: nothing to index */
#endif
		for (unsigned k = 0; k < immsz; k++)
			imm |= (uint64_t)c[len - immsz + k] << (8 * k);
		if (size == 8 && (imm & 0x80000000ULL))
			imm |= 0xFFFFFFFF00000000ULL;
	}
	out->imm = imm;
	out->len = (uint8_t)len;
	out->size = (uint8_t)size;
	out->dsz = (uint8_t)dsz;
	out->reg = (uint8_t)reg;
	out->rex = (uint8_t)rex;
	out->write = (uint8_t)write;
	out->ext = (uint8_t)ext;
	out->sign = (uint8_t)sign;
	out->has_imm = immsz != 0;
	return 0;
}
