/*
 * vmm_mmio_decode_unit.c -- sotkernel/root/vmm_mmio_decode.c (the VMM's MMIO instruction decoder) on the host, under ASan/UBSan.
 *
 * Three parts:
 *   1. a table of encodings.  The expected values are written from the x86 encoding rules (Intel SDM vol. 2, MOV / MOVZX / MOVSX),
 *      not from the decoder's output.  Every case is decoded from a heap copy of exactly its length, so a read past the bytes the
 *      caller handed over is an ASan report.
 *   2. what the decoder does today that the architecture does not (PINNED): kept as it is because the item that split the decoder
 *      out promised no change of behaviour.  Fixing one of these means changing its row knowingly.
 *   3. every byte string of a deterministic pseudo-random family, in the three modes and with every reported length: the result stays
 *      inside its ranges, and an instruction decoded without a reported length (AMD) decodes the same when the length the decoder
 *      worked out is reported back (Intel).
 *
 * just test-vmm-mmio-decode-unit builds it, and then three broken decoders (-DMUT_MMIO_DECODE_*) that this test must fail on.  The
 * same recipe then drives the whole handler, as it was before the decoder was split out and as it is, over the family of part 3
 * (mmio_exit_drive.c).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vmm_mmio_decode.h"
#include "mmio_family.h"

#define M16	MMIO_MODE_16
#define M32	MMIO_MODE_32
#define M64	MMIO_MODE_64
#define BAD	(-1)

struct tcase {
	const char	*name;
	enum mmio_mode	mode;
	unsigned	ilen;		/* the length the CPU reported; 0 = none */
	unsigned	n;
	uint8_t		b[16];
	int		rc;		/* 0 or BAD; the rest is compared only when 0 */
	unsigned	len, size, dsz, reg;
	int		write, ext, sign, has_imm;
	uint64_t	imm;
	int		rex;		/* 1 = a REX byte was seen */
};

#define RD(len, size, dsz, reg, rex)		0, len, size, dsz, reg, 0, 0, 0, 0, 0, rex
#define WR(len, size, dsz, reg, rex)		0, len, size, dsz, reg, 1, 0, 0, 0, 0, rex
#define ZX(len, size, dsz, reg, rex)		0, len, size, dsz, reg, 0, 1, 0, 0, 0, rex
#define SX(len, size, dsz, reg, rex)		0, len, size, dsz, reg, 0, 1, 1, 0, 0, rex
#define IM(len, size, dsz, imm, rex)		0, len, size, dsz, 0, 1, 0, 0, 1, imm, rex
#define NO					BAD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

static const struct tcase cases[] = {
	/* ---- MOV r, r/m and MOV r/m, r: 8, 16, 32 and 64 bits, with and without REX ---- */
	{ "mov eax,[rdi]",		M64, 0, 2, { 0x8B, 0x07 },				RD(2, 4, 4, 0, 0) },
	{ "mov [rdi],ecx",		M64, 0, 2, { 0x89, 0x0F },				WR(2, 4, 4, 1, 0) },
	{ "mov al,[rdi]",		M64, 0, 2, { 0x8A, 0x07 },				RD(2, 1, 4, 0, 0) },
	{ "mov [rdi],ah",		M64, 0, 2, { 0x88, 0x27 },				WR(2, 1, 4, 4, 0) },
	{ "mov [rdi],sil",		M64, 0, 3, { 0x40, 0x88, 0x37 },			WR(3, 1, 4, 6, 1) },
	{ "mov ax,[rdi]",		M64, 0, 3, { 0x66, 0x8B, 0x07 },			RD(3, 2, 2, 0, 0) },
	{ "mov [rdi],dx",		M64, 0, 3, { 0x66, 0x89, 0x17 },			WR(3, 2, 2, 2, 0) },
	{ "mov rax,[rdi]",		M64, 0, 3, { 0x48, 0x8B, 0x07 },			RD(3, 8, 8, 0, 1) },
	{ "mov [rdi],rbx",		M64, 0, 3, { 0x48, 0x89, 0x1F },			WR(3, 8, 8, 3, 1) },
	{ "mov r15,[rdi]",		M64, 0, 3, { 0x4C, 0x8B, 0x3F },			RD(3, 8, 8, 15, 1) },
	{ "mov [rdi],r8d",		M64, 0, 3, { 0x44, 0x89, 0x07 },			WR(3, 4, 4, 8, 1) },
	{ "mov [rdi],r9b",		M64, 0, 3, { 0x44, 0x88, 0x0F },			WR(3, 1, 4, 9, 1) },
	{ "mov r10w,[r9]",		M64, 0, 4, { 0x66, 0x45, 0x8B, 0x11 },			RD(4, 2, 2, 10, 1) },
	{ "66 + REX.W: W wins",		M64, 0, 4, { 0x66, 0x48, 0x8B, 0x07 },			RD(4, 8, 8, 0, 1) },
	{ "mov eax,gs:[rdi]",		M64, 0, 3, { 0x65, 0x8B, 0x07 },			RD(3, 4, 4, 0, 0) },
	{ "mov eax,[edi] (67)",		M64, 0, 3, { 0x67, 0x8B, 0x07 },			RD(3, 4, 4, 0, 0) },
	{ "mov eax,[edi] 32-bit",	M32, 0, 2, { 0x8B, 0x07 },				RD(2, 4, 4, 0, 0) },
	{ "mov [esi],bx 32-bit",	M32, 0, 3, { 0x66, 0x89, 0x1E },			WR(3, 2, 2, 3, 0) },

	/* ---- the ModRM forms, when the CPU reports no length (AMD) ---- */
	{ "disp8",			M64, 0, 3, { 0x8B, 0x47, 0x10 },			RD(3, 4, 4, 0, 0) },
	{ "disp32",			M64, 0, 6, { 0x8B, 0x87, 0x00, 0x01, 0x00, 0x00 },	RD(6, 4, 4, 0, 0) },
	{ "rip + disp32",		M64, 0, 6, { 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00 },	RD(6, 4, 4, 0, 0) },
	{ "disp32 absolute, 32-bit",	M32, 0, 6, { 0x8B, 0x0D, 0x20, 0x00, 0xE0, 0xFE },	RD(6, 4, 4, 1, 0) },
	{ "SIB base+index",		M64, 0, 3, { 0x8B, 0x04, 0x0B },			RD(3, 4, 4, 0, 0) },
	{ "SIB + disp8",		M64, 0, 4, { 0x8B, 0x44, 0x0B, 0x10 },			RD(4, 4, 4, 0, 0) },
	{ "SIB + disp32",		M64, 0, 7, { 0x8B, 0x84, 0x0B, 0x00, 0x01, 0x00, 0x00 }, RD(7, 4, 4, 0, 0) },
	{ "SIB, no base: disp32",	M64, 0, 7, { 0x8B, 0x04, 0x25, 0x20, 0x00, 0xE0, 0xFE }, RD(7, 4, 4, 0, 0) },
	{ "SIB rbp + disp8",		M64, 0, 4, { 0x8B, 0x44, 0x25, 0x10 },			RD(4, 4, 4, 0, 0) },
	{ "gs: REX.W SIB disp32",	M64, 0, 9, { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0 }, RD(9, 8, 8, 0, 1) },
	{ "bytes past n read as 0",	M64, 0, 2, { 0x8B, 0x05 },				RD(6, 4, 4, 0, 0) },

	/* ---- the length the CPU reported (Intel) is the length, whatever the ModRM form ---- */
	{ "reported: disp32",		M64, 6, 6, { 0x8B, 0x87, 0x00, 0x01, 0x00, 0x00 },	RD(6, 4, 4, 0, 0) },
	{ "reported: 67 in 32-bit",	M32, 3, 3, { 0x67, 0x8B, 0x07 },			RD(3, 4, 4, 0, 0) },
	{ "reported: imm after disp8",	M64, 7, 7, { 0xC7, 0x47, 0x10, 0x78, 0x56, 0x34, 0x12 }, IM(7, 4, 4, 0x12345678ULL, 0) },

	/* ---- MOVZX / MOVSX ---- */
	{ "movzx eax,byte[rdi]",	M64, 0, 3, { 0x0F, 0xB6, 0x07 },			ZX(3, 1, 4, 0, 0) },
	{ "movzx ecx,word[rdi]",	M64, 0, 3, { 0x0F, 0xB7, 0x0F },			ZX(3, 2, 4, 1, 0) },
	{ "movsx eax,byte[rdi]",	M64, 0, 3, { 0x0F, 0xBE, 0x07 },			SX(3, 1, 4, 0, 0) },
	{ "movsx edx,word[rdi]",	M64, 0, 3, { 0x0F, 0xBF, 0x17 },			SX(3, 2, 4, 2, 0) },
	{ "movzx rax,byte[rdi]",	M64, 0, 4, { 0x48, 0x0F, 0xB6, 0x07 },			ZX(4, 1, 8, 0, 1) },
	{ "movzx ax,byte[rdi]",		M64, 0, 4, { 0x66, 0x0F, 0xB6, 0x07 },			ZX(4, 1, 2, 0, 0) },
	{ "movzx r8d,byte[rdi]",	M64, 0, 4, { 0x44, 0x0F, 0xB6, 0x07 },			ZX(4, 1, 4, 8, 1) },
	{ "movsx r15,word[rdi]",	M64, 0, 4, { 0x4C, 0x0F, 0xBF, 0x3F },			SX(4, 2, 8, 15, 1) },
	{ "movzx eax,byte[disp32]",	M32, 0, 7, { 0x0F, 0xB6, 0x05, 0x20, 0x00, 0xE0, 0xFE },	ZX(7, 1, 4, 0, 0) },

	/* ---- MOV r/m, imm: the immediate is the last bytes ---- */
	{ "mov dword[rdi],imm32",	M64, 0, 6, { 0xC7, 0x07, 0x78, 0x56, 0x34, 0x12 },	IM(6, 4, 4, 0x12345678ULL, 0) },
	{ "mov byte[rdi],imm8",		M64, 0, 3, { 0xC6, 0x07, 0xAB },			IM(3, 1, 4, 0xABULL, 0) },
	{ "mov word[rdi],imm16",	M64, 0, 5, { 0x66, 0xC7, 0x07, 0x34, 0x12 },		IM(5, 2, 2, 0x1234ULL, 0) },
	{ "mov qword[rdi],imm32 <0",	M64, 0, 7, { 0x48, 0xC7, 0x07, 0x00, 0x00, 0x00, 0x80 }, IM(7, 8, 8, 0xFFFFFFFF80000000ULL, 1) },
	{ "mov qword[rdi],imm32 >0",	M64, 0, 7, { 0x48, 0xC7, 0x07, 0xFF, 0xFF, 0xFF, 0x7F }, IM(7, 8, 8, 0x7FFFFFFFULL, 1) },
	{ "mov dword[disp32],imm32",	M64, 0, 10, { 0xC7, 0x87, 0xB0, 0, 0, 0, 0xEF, 0xBE, 0xAD, 0xDE }, IM(10, 4, 4, 0xDEADBEEFULL, 0) },
	{ "mov dword[abs],imm32",	M64, 0, 11, { 0xC7, 0x04, 0x25, 0xB0, 0x00, 0xE0, 0xFE, 0x01, 0, 0, 0 }, IM(11, 4, 4, 1ULL, 0) },
	{ "mov dword[abs],imm32 32b",	M32, 0, 10, { 0xC7, 0x05, 0xB0, 0x00, 0xE0, 0xFE, 0x02, 0, 0, 0 }, IM(10, 4, 4, 2ULL, 0) },

	/* ---- MOV accumulator, moffs: the address is in the instruction ---- */
	{ "mov eax,moffs64",		M64, 0, 9, { 0xA1, 0x20, 0, 0xE0, 0xFE, 0, 0, 0, 0 },	RD(9, 4, 4, 0, 0) },
	{ "mov moffs64,eax",		M64, 0, 9, { 0xA3, 0x20, 0, 0xE0, 0xFE, 0, 0, 0, 0 },	WR(9, 4, 4, 0, 0) },
	{ "mov al,moffs64",		M64, 0, 9, { 0xA0, 0x20, 0, 0xE0, 0xFE, 0, 0, 0, 0 },	RD(9, 1, 4, 0, 0) },
	{ "mov moffs64,al",		M64, 0, 9, { 0xA2, 0x20, 0, 0xE0, 0xFE, 0, 0, 0, 0 },	WR(9, 1, 4, 0, 0) },
	{ "mov ax,moffs64",		M64, 0, 10, { 0x66, 0xA1, 0x20, 0, 0xE0, 0xFE, 0, 0, 0, 0 }, RD(10, 2, 2, 0, 0) },
	{ "mov rax,moffs64",		M64, 0, 10, { 0x48, 0xA1, 0x20, 0, 0xE0, 0xFE, 0, 0, 0, 0 }, RD(10, 8, 8, 0, 1) },
	{ "mov eax,moffs32 (67)",	M64, 0, 6, { 0x67, 0xA1, 0x20, 0, 0xE0, 0xFE },		RD(6, 4, 4, 0, 0) },
	{ "mov eax,moffs32 32-bit",	M32, 0, 5, { 0xA1, 0x20, 0, 0xE0, 0xFE },		RD(5, 4, 4, 0, 0) },
	{ "mov eax,moffs16 32-bit 67",	M32, 0, 4, { 0x67, 0xA1, 0x20, 0x00 },			RD(4, 4, 4, 0, 0) },

	/* ---- refused today ---- */
	{ "or [rdi],eax",		M64, 0, 2, { 0x09, 0x07 },				NO },
	{ "add [rdi],eax",		M64, 0, 2, { 0x01, 0x07 },				NO },
	{ "or dword[rdi],imm8",		M64, 0, 3, { 0x83, 0x0F, 0x01 },			NO },
	{ "cmp byte[rdi],0",		M64, 0, 3, { 0x80, 0x3F, 0x00 },			NO },
	{ "test [rdi],al",		M64, 0, 2, { 0x84, 0x07 },				NO },
	{ "xchg [rdi],eax",		M64, 0, 2, { 0x87, 0x07 },				NO },
	{ "push qword[rdi]",		M64, 0, 2, { 0xFF, 0x37 },				NO },
	{ "lock cmpxchg [rdi],ecx",	M64, 0, 4, { 0xF0, 0x0F, 0xB1, 0x0F },			NO },
	{ "movups xmm0,[rdi]",		M64, 0, 3, { 0x0F, 0x10, 0x07 },			NO },
	{ "movq mm0,[rdi]",		M64, 0, 3, { 0x0F, 0x6F, 0x07 },			NO },
	{ "rep movsd",			M64, 0, 2, { 0xF3, 0xA5 },				NO },
	{ "stosd",			M64, 0, 1, { 0xAB },					NO },
	{ "C7 /1 is not MOV",		M64, 0, 6, { 0xC7, 0x0F, 1, 2, 3, 4 },			NO },
	{ "C6 /7 is not MOV",		M64, 0, 3, { 0xC6, 0x3F, 0x01 },			NO },
	{ "no bytes at all",		M64, 0, 0, { 0 },					NO },
	{ "16-bit code, no length",	M16, 0, 2, { 0x8B, 0x07 },				NO },
	{ "67 in 32-bit, no length",	M32, 0, 3, { 0x67, 0x8B, 0x07 },			NO },
	{ "reported length 16",		M64, 16, 2, { 0x8B, 0x07 },				NO },
	{ "moffs longer than 15",	M64, 0, 15, { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xA1, 1, 2, 3, 4, 5, 6, 7 }, NO },
	{ "15 prefixes",		M64, 0, 15, { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66 }, NO },
	{ "ModRM would be byte 16",	M64, 0, 15, { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x8B }, NO },
	/* a reported length shorter than the immediate: before the decoder was split out this indexed the bytes at len - 4, below the
	 * buffer.  A CPU does not report such a length, so no served instruction changed; the row is here for the bound. */
	{ "imm32, reported length 2",	M64, 2, 6, { 0xC7, 0x07, 0x78, 0x56, 0x34, 0x12 },	NO },
	{ "imm16, reported length 1",	M64, 1, 5, { 0x66, 0xC7, 0x07, 0x34, 0x12 },		NO },

	/* ---- the longest instruction that fits ---- */
	{ "13 prefixes + mov",		M64, 0, 15, { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x8B, 0x07 }, RD(15, 2, 2, 0, 0) },

	/* ---- PINNED: today's behaviour where it is not the architecture's (see the head of this file) ---- */
	/* outside 64-bit mode 0x40..0x4F are INC/DEC, not REX: `inc eax; mov eax,[edi]` is taken as one REX-prefixed MOV */
	{ "PINNED 40 is REX in 32-bit",	M32, 0, 3, { 0x40, 0x8B, 0x07 },			RD(3, 4, 4, 0, 1) },
	/* in 16-bit code the default operand size is 16 bits (this is mov ax,[bx]) and ModRM 07 is [bx]; it is served as a 32-bit load */
	{ "PINNED 16-bit code is 32",	M16, 2, 2, { 0x8B, 0x07 },				RD(2, 4, 4, 0, 0) },
	/* a reported length that holds the immediate but not the opcode and ModRM before it: the "immediate" is taken from them */
	{ "PINNED imm over the opcode",	M64, 5, 6, { 0xC7, 0x07, 0x78, 0x56, 0x34, 0x12 },	IM(5, 4, 4, 0x34567807ULL, 0) },
	/* a register operand (mod 3) cannot fault on a device; it is not refused */
	{ "PINNED mod 3 accepted",	M64, 0, 2, { 0x8B, 0xC1 },				RD(2, 4, 4, 0, 0) },
};

static int fails;

static int
decode_exact(const uint8_t *b, unsigned n, enum mmio_mode mode, unsigned ilen, struct mmio_insn *o)
{
	uint8_t *h = malloc(n ? n : 1);					/* exactly n bytes: one more read is an ASan report */
	int rc;

	if (!h)
		abort();
	memcpy(h, b, n);
	rc = mmio_decode(n ? h : h + 1, n, mode, ilen, o);		/* n = 0: a pointer that may not be read at all */
	free(h);
	return rc;
}

static void
run_table(void)
{
	for (unsigned t = 0; t < sizeof(cases) / sizeof(cases[0]); t++) {
		const struct tcase *c = &cases[t];
		struct mmio_insn o;
		int rc;

		memset(&o, 0xA5, sizeof(o));
		rc = decode_exact(c->b, c->n, c->mode, c->ilen, &o);
		if (rc != c->rc) {
			printf("FAIL · %s: rc %d, expected %d\n", c->name, rc, c->rc);
			fails++;
			continue;
		}
		if (rc != 0)
			continue;
		if (o.len != c->len || o.size != c->size || o.dsz != c->dsz || o.reg != c->reg || o.write != c->write ||
		    o.ext != c->ext || o.sign != c->sign || o.has_imm != c->has_imm || o.imm != c->imm || (o.rex != 0) != c->rex) {
			printf("FAIL · %s: len %u size %u dsz %u reg %u write %u ext %u sign %u has_imm %u imm %llx rex %x\n"
			    "       expected: len %u size %u dsz %u reg %u write %d ext %d sign %d has_imm %d imm %llx rex %d\n",
			    c->name, o.len, o.size, o.dsz, o.reg, o.write, o.ext, o.sign, o.has_imm, (unsigned long long)o.imm, o.rex,
			    c->len, c->size, c->dsz, c->reg, c->write, c->ext, c->sign, c->has_imm, (unsigned long long)c->imm, c->rex);
			fails++;
		}
	}
}

static int
same(const struct mmio_insn *a, const struct mmio_insn *b)
{
	return a->imm == b->imm && a->len == b->len && a->size == b->size && a->dsz == b->dsz && a->reg == b->reg && a->rex == b->rex &&
	    a->write == b->write && a->ext == b->ext && a->sign == b->sign && a->has_imm == b->has_imm;
}

static unsigned
run_random(unsigned rounds)
{
	unsigned served = 0;

	for (unsigned r = 0; r < rounds; r++) {
		uint8_t b[FAMILY_BYTES];
		unsigned n, m;
		enum mmio_mode mode;

		family_round(b, &n, &m);
		mode = (enum mmio_mode)m;
		for (unsigned ilen = 0; ilen <= MMIO_INSN_MAX + 1; ilen++) {
			struct mmio_insn o, o2;
			const char *why = NULL;

			if (decode_exact(b, n, mode, ilen, &o) != 0)
				continue;
			served++;
			if (o.len < 1 || o.len > MMIO_INSN_MAX || (ilen && o.len != ilen))
				why = "len";
			else if (o.size != 1 && o.size != 2 && o.size != 4 && o.size != 8)
				why = "size";
			else if (o.dsz != 2 && o.dsz != 4 && o.dsz != 8)
				why = "dsz";
			else if (o.reg > 15)
				why = "reg";
			else if ((o.ext && o.write) || (o.has_imm && !o.write) || (o.sign && !o.ext))
				why = "flags";
			else if (ilen == 0 && (decode_exact(b, n, mode, o.len, &o2) != 0 || !same(&o, &o2)))
				why = "with its own length reported back it decodes differently";
			if (why) {
				printf("FAIL · random round %u mode %d ilen %u n %u (%s): bytes", r, (int)mode, ilen, n, why);
				for (unsigned k = 0; k < n; k++)
					printf(" %02x", b[k]);
				printf("\n");
				if (++fails > 20)
					return served;
			}
		}
	}
	return served;
}

int
main(void)
{
	unsigned served;

	run_table();
	served = run_random(FAMILY_ROUNDS);
	if (served < 1000) {						/* a family that never reaches the decoder's end proves nothing */
		printf("FAIL · only %u random strings were served\n", served);
		fails++;
	}
	if (fails) {
		printf("vmm_mmio_decode_unit: %d FAILED\n", fails);
		return 1;
	}
	printf("vmm_mmio_decode_unit: OK · %u table cases, %u random decodes served\n", (unsigned)(sizeof(cases) / sizeof(cases[0])), served);
	return 0;
}
