/* Host unit · the VMM's MMIO handler (sotkernel/root/vmm_mmio.c), whole, as it was before its instruction decoder was split out and as
 * it is now (H-001), over the same family of byte strings the decoder's own test uses (mmio_family.h).
 *
 * The handler's file is compiled INTO this one behind a vmm.h that is this file's, as vmm_hpet_unit.c does: -DMMIO_C names it.  Built
 * twice, once on the file as git has it before the split (-DBEFORE_SPLIT) and once on the tree's, the two programs must print the same
 * lines.  What a guest and a device could tell apart is what goes into those lines: whether the access was served, how far rip moves,
 * which register is written with what, and every call the device saw with its value.  The registers and the device's answer are
 * patterns in which a wrong size, a wrong register or a missing sign extension shows.
 *
 * One difference is admitted and it is not compared: MOV r/m, imm with a reported length shorter than its immediate.  The old code
 * took the immediate from before its buffer there (c[len - 4] with len under 4); the new one refuses the instruction.  No CPU reports
 * such a length.  Which strings those are is worked out here, by neither decoder; the old program does not run them, and the new one
 * must refuse each without touching the device. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sotk/abi.h>
#include "mmio_family.h"

#define VMM_H
uint8_t *ram;
uint64_t tsc_hz;
#define rdtsc() (0ULL)
#define RAM_MIB_ 16
#define RAM_BYTES_ ((uint64_t)RAM_MIB_ << 20)
#define LAPIC_BASE 0xFEE00000ULL
#define IOAPIC_BASE 0xFEC00000ULL

static uint64_t tale = 1469598103934665603ULL;			/* FNV-1a over everything that could be told apart */
static unsigned dev_calls;
static void
mix(uint64_t v)
{
	for (int k = 0; k < 8; k++) {
		tale ^= (v >> (8 * k)) & 0xFF;
		tale *= 1099511628211ULL;
	}
}
static void ioapic_irq(unsigned gsi, int level) { (void)gsi; (void)level; }
static uint32_t lapic_read(uint32_t off) { dev_calls++; mix('R'); mix(off); return 0x8A9B8CDEu ^ (off * 0x01010101u); }	/* every byte and word negative */
static void lapic_write(uint32_t off, uint32_t v) { dev_calls++; mix('W'); mix(off); mix(v); }
static uint32_t ioapic_read(uint32_t off) { (void)off; return 0; }
static void ioapic_write(uint32_t off, uint32_t v) { (void)off; (void)v; }
static void sot_puts(const char *s) { (void)s; }
static void sot_puthex(uint64_t v) { (void)v; }
int mmio_exit(const struct sot_vm_run *run, struct sot_vm_run *next);
int guest_gva_to_gpa(const struct sot_vm_run *r, uint64_t va, uint64_t *pa);
void hpet_poll(void);
uint64_t hpet_deadline(void);
void hpet_dump(void);
int ahci_owns(uint64_t gpa) { (void)gpa; return 0; }
uint64_t ahci_read(uint64_t off) { (void)off; return 0; }
void ahci_write(uint64_t off, uint64_t v) { (void)off; (void)v; }
uint64_t pci_ahci_bar(void) { return 0; }
int net_owns(uint64_t gpa) { (void)gpa; return 0; }
uint64_t pci_net_bar(void) { return 0; }
uint32_t net_read(uint32_t off) { (void)off; return 0; }
void net_write(uint32_t off, uint32_t v) { (void)off; (void)v; }

/* the guest's memory: the bytes the round handed over, at rip, and nothing else (a fetch past them stops, as at an unreadable page) */
#define RIP_BASE 0x7000ULL
static uint8_t insn[FAMILY_BYTES];
static unsigned insn_n;
static void *
gpa_ptr(uint64_t gpa, uint64_t n)
{
	(void)n;
	return gpa >= RIP_BASE && gpa < RIP_BASE + insn_n ? &insn[gpa - RIP_BASE] : NULL;
}

#include MMIO_C

/* MOV r/m, imm (C6 /0, C7 /0) whose reported length is shorter than its immediate: read off the bytes the way the encoding is laid
 * out (prefixes, an optional REX, the opcode, ModRM), by neither decoder. */
static int
admitted(const uint8_t *b, unsigned n, unsigned ilen)
{
	uint8_t c[FAMILY_BYTES + 2] = { 0 };
	unsigned i = 0, immsz;
	int opsz16 = 0, rexw = 0;

	memcpy(c, b, n);
	if (n == 0 || ilen == 0 || ilen > FAMILY_BYTES)
		return 0;
	while (c[i] == 0x66 || c[i] == 0x67 || c[i] == 0xF2 || c[i] == 0xF3 || c[i] == 0xF0 || c[i] == 0x2E || c[i] == 0x36 ||
	    c[i] == 0x3E || c[i] == 0x26 || c[i] == 0x64 || c[i] == 0x65) {
		if (c[i] == 0x66)
			opsz16 = 1;
		i++;
	}
	if ((c[i] & 0xF0) == 0x40)
		rexw = c[i++] & 8;
	if (c[i] != 0xC6 && c[i] != 0xC7)
		return 0;
	if (((c[i + 1] >> 3) & 7) != 0)
		return 0;
	immsz = c[i] == 0xC6 ? 1 : (opsz16 && !rexw) ? 2 : 4;
	return ilen < immsz;
}

int
main(void)
{
	unsigned served = 0, refused = 0, admit = 0;

	for (unsigned round = 0; round < FAMILY_ROUNDS; round++) {
		uint8_t b[FAMILY_BYTES];
		unsigned n, mode;

		family_round(b, &n, &mode);
		memcpy(insn, b, sizeof(insn));
		insn_n = n;
		for (unsigned ilen = 0; ilen <= FAMILY_BYTES + 1; ilen++) {
			struct sot_vm_run r, next;
			unsigned before = dev_calls;
			int rc;

			if (admitted(b, n, ilen)) {
#ifndef BEFORE_SPLIT
				memset(&r, 0, sizeof(r));
				r.rip = RIP_BASE;
				r.cs_ar = mode == 2 ? 1u << 13 : mode == 1 ? 1u << 14 : 0;
				r.gpa = LAPIC_BASE + 0x80 + (round & 3);
				r.instr_len = ilen;
				if (mmio_exit(&r, &next) != -1 || dev_calls != before) {
					printf("FAIL · round %u, reported length %u: a MOV r/m, imm shorter than its immediate is not refused\n", round, ilen);
					return 1;
				}
#endif
				mix('A');
				admit++;
				continue;
			}
			memset(&r, 0, sizeof(r));
			memset(&next, 0xEE, sizeof(next));
			r.rip = RIP_BASE;
			r.cs_ar = mode == 2 ? 1u << 13 : mode == 1 ? 1u << 14 : 0;			/* CS.L, else CS.D */
			r.gpa = LAPIC_BASE + 0x80 + (round & 3);				/* the low bits pick the byte a narrow read gets */
			r.instr_len = ilen;
			for (unsigned k = 0; k < 16; k++)
				r.gpr[k] = 0x8182838485868788ULL * (k + 1) ^ 0x0F1E2D3C4B5A6978ULL;
			rc = mmio_exit(&r, &next);
			mix((uint64_t)(int64_t)rc);
			if (rc == 0) {
				mix(next.rip_adv);
				mix(next.wr_valid);
				mix(next.wr_reg);
				mix(next.wr_val);
				served++;
			} else {
				if (dev_calls != before) {
					printf("FAIL · round %u, reported length %u: a refused instruction touched the device\n", round, ilen);
					return 1;
				}
				refused++;
			}
		}
		if ((round + 1) % 20000 == 0)
			printf("after %6u rounds: %016llx · served %u, refused %u, admitted and not compared %u, device calls %u\n", round + 1,
			    (unsigned long long)tale, served, refused, admit, dev_calls);
	}
	if (served < 1000 || admit < 100) {		/* a family that never gets to the handler's end, or never to the admitted case, shows nothing */
		printf("FAIL · the family served %u and reached the admitted case %u times\n", served, admit);
		return 1;
	}
	return 0;
}
