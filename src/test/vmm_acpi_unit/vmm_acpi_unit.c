/* Host unit · the ACPI tables the VMM gives its guest (sotkernel/root/vmm_acpi.c), with no guest and no kernel.
 *
 * The builder is compiled INTO this file behind a vmm.h that is this file's.  Two ways the tables reach a guest, both checked:
 *
 *   direct   (a Linux booted with no firmware): acpi_build() writes them into guest memory with absolute pointers.
 *   firmware (SeaBIOS, OVMF): acpi_fwcfg() publishes three files and a loader script; the firmware places the files where it likes
 *            and runs the script, which patches the pointers and the checksums.  Here the script is RUN, by a loader written
 *            from the interface's description, at two different placements and with each firmware's arithmetic for a checksum
 *            (SeaBIOS subtracts the range's sum from the byte that is there; OVMF stores the range's negated sum).
 *
 * In both, what is asserted is what an OS's ACPI code checks before it trusts a table: signatures, lengths, checksums, pointers that
 * land on the table they claim, AML whose every package length nests exactly, resource templates that parse to their end tag, and
 * address ranges whose minimum, maximum and length agree (Windows stops with ACPI_BIOS_ERROR on one that does not).  And that the
 * numbers in the tables are the ones the device models answer at: the PM block, the HPET, the interrupt lines.
 *
 * Built with -DRAM_MIB_=2560 too (the PCI window moves above the RAM) and with -DBIOS_BYTES=0x400000 (a firmware of OVMF's size: the
 * PM block at 0xB000).  The builder writes packed tables through casts, as x86 allows: the alignment check is off for this test.
 *
 * -DMUT_ACPI_COM1_AT_ROOT (the serial port beside PCI0 with its ports inside PCI0's window, as it was: H-016),
 * -DMUT_ACPI_RSDP_NO_SUM (the script leaves the RSDP's checksum to nobody), -DMUT_ACPI_SUM_NOT_ZEROED (a checksum byte left in a range
 * the script sums), -DMUT_ACPI_BAD_PKGLEN (a package length one short) and -DMUT_ACPI_PCI_WINDOW (the PCI memory window's length off
 * by one page) must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#ifndef RAM_MIB_
#define RAM_MIB_	128
#endif
#define RAM_BYTES_	((uint64_t)RAM_MIB_ << 20)
#define LAPIC_BASE	0xFEE00000ULL
#define IOAPIC_BASE	0xFEC00000ULL
static uint8_t guest_ram[1 << 20];
uint8_t *ram = guest_ram;
static uint32_t pm_preset;
void pc_pm_preset(uint32_t base) { pm_preset = base; }
static struct { char name[56]; const uint8_t *data; uint32_t len; } fw[8];
static unsigned nfw;
void fwcfg_add(const char *name, const uint8_t *data, uint32_t len) { snprintf(fw[nfw].name, sizeof(fw[nfw].name), "%s", name); fw[nfw].data = data; fw[nfw].len = len; nfw++; }
void sot_puts(const char *s) { (void)s; }
/* the firmware image, as the monitor's build links it in: only its size is read (OVMF programs the PM block at 0xB000, SeaBIOS at 0x600) */
#ifndef BIOS_BYTES
#define BIOS_BYTES	0x20000
#endif
#define STR_(x)	#x
#define STR(x)	STR_(x)
__asm__(".pushsection .rodata\n.globl bios_img\n.globl bios_img_end\nbios_img:\n.fill " STR(BIOS_BYTES) ",1,0\nbios_img_end:\n.byte 0\n.popsection\n");
#define FW_PM_BASE	(BIOS_BYTES > 0x40000 ? 0xB000u : 0x600u)
uint64_t acpi_build(void);
void acpi_fwcfg(void);

#include "../../../sotkernel/root/vmm_acpi.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-acpi-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint8_t sum(const uint8_t *p, uint32_t n) { uint8_t s = 0; while (n--) s = (uint8_t)(s + *p++); return s; }

/* ---- AML: the few opcodes the builder emits; anything else, or a length that does not nest, is a failure ---- */
struct name { char path[40]; int kind; uint32_t val; const uint8_t *buf; unsigned len; };	/* kind: 'd' dword, 'b' byte, 'B' buffer, 'P' package, 'D' device */
static struct name names[64];
static unsigned nnames;

static unsigned
pkg(const uint8_t *p, unsigned *len)
{
	unsigned follow = p[0] >> 6;

	if (follow == 0) {
		*len = p[0] & 0x3F;
		return 1;
	}
	CHECK((p[0] & 0x30) == 0);					/* bits 5:4 are reserved in a multi-byte length */
	*len = p[0] & 0x0F;
	for (unsigned i = 0; i < follow; i++)
		*len |= (unsigned)p[1 + i] << (4 + 8 * i);
	return 1 + follow;
}

static void
note(const char *path, const char *seg, int kind, uint32_t val, const uint8_t *buf, unsigned len)
{
	CHECK(nnames < 64);
	snprintf(names[nnames].path, sizeof(names[nnames].path), "%s%s%.4s", path, path[0] && path[strlen(path) - 1] != '\\' ? "." : "", seg);
	names[nnames].kind = kind; names[nnames].val = val; names[nnames].buf = buf; names[nnames].len = len;
	nnames++;
}

static int isseg(const uint8_t *p) { for (int i = 0; i < 4; i++) if (!((p[i] >= 'A' && p[i] <= 'Z') || p[i] == '_' || (i && p[i] >= '0' && p[i] <= '9'))) return 0; return 1; }

static void
termlist(const uint8_t *p, const uint8_t *end, const char *path)
{
	while (p < end) {
		unsigned len, n;
		char sub[40];

		if (p[0] == 0x10) {					/* Scope: only \_SB_ */
			n = pkg(p + 1, &len);
			CHECK(p + 1 + len <= end && memcmp(p + 1 + n, "\\_SB_", 5) == 0);
			termlist(p + 1 + n + 5, p + 1 + len, "\\_SB_");
			p += 1 + len;
		} else if (p[0] == 0x5B && p[1] == 0x82) {		/* Device */
			n = pkg(p + 2, &len);
			CHECK(p + 2 + len <= end && isseg(p + 2 + n));
			note(path, (const char *)p + 2 + n, 'D', 0, NULL, 0);
			snprintf(sub, sizeof(sub), "%s", names[nnames - 1].path);
			termlist(p + 2 + n + 4, p + 2 + len, sub);
			p += 2 + len;
		} else if (p[0] == 0x08) {				/* Name */
			const uint8_t *seg = p + 1, *d = p + 5;

			CHECK(d < end && isseg(seg));
			if (d[0] == 0x0C) {
				CHECK(d + 5 <= end);
				note(path, (const char *)seg, 'd', rd32(d + 1), NULL, 0);
				p = d + 5;
			} else if (d[0] == 0x0A) {
				CHECK(d + 2 <= end);
				note(path, (const char *)seg, 'b', d[1], NULL, 0);
				p = d + 2;
			} else if (d[0] == 0x11) {			/* Buffer: its size as a byte constant, then exactly that many bytes */
				n = pkg(d + 1, &len);
				CHECK(d + 1 + len <= end && d[1 + n] == 0x0A);
				CHECK(d[1 + n + 1] == len - n - 2);
				note(path, (const char *)seg, 'B', 0, d + 1 + n + 2, len - n - 2);
				p = d + 1 + len;
			} else if (d[0] == 0x12) {			/* Package of small integers */
				const uint8_t *e, *pe;
				unsigned cnt = 0;

				n = pkg(d + 1, &len);
				CHECK(d + 1 + len <= end);
				pe = d + 1 + len;
				note(path, (const char *)seg, 'P', d[1 + n], d + 1 + n + 1, 0);
				for (e = d + 1 + n + 1; e < pe; cnt++) {
					CHECK(e[0] == 0x0A || e[0] == 0x00 || e[0] == 0x01);
					e += e[0] == 0x0A ? 2 : 1;
				}
				CHECK(e == pe && cnt == d[1 + n]);	/* as many elements as it says, to the byte */
				names[nnames - 1].len = (unsigned)(pe - names[nnames - 1].buf);
				p = pe;
			} else {
				CHECK(!"a data object the test does not know");
			}
		} else {
			CHECK(!"an opcode the test does not know");
		}
	}
	CHECK(p == end);						/* the list ends where its package said it would */
}

static const struct name *
find(const char *path)
{
	for (unsigned i = 0; i < nnames; i++)
		if (strcmp(names[i].path, path) == 0)
			return &names[i];
	return NULL;
}

/* ---- resource templates ---- */
struct res { unsigned nio, nirq, nmem, nspace; uint16_t io[4], iolen[4], irq; uint32_t mem, memlen; uint64_t smin[8], smax[8], slen[8]; uint8_t stype[8]; };

static void
crs(const struct name *nm, struct res *r)
{
	const uint8_t *p, *end;

	memset(r, 0, sizeof(*r));
	CHECK(nm && nm->kind == 'B' && nm->len >= 2);
	p = nm->buf;
	end = p + nm->len;
	for (;;) {
		CHECK(p < end);
		if (p[0] & 0x80) {					/* a large item: a 16-bit length */
			unsigned l = rd16(p + 1);

			CHECK(p + 3 + l <= end);
			if (p[0] == 0x86) {				/* fixed 32-bit memory */
				CHECK(l == 9);
				r->mem = rd32(p + 4); r->memlen = rd32(p + 8); r->nmem++;
			} else if (p[0] == 0x88 || p[0] == 0x87) {	/* word / dword address space: granularity, min, max, translation, length */
				unsigned w = p[0] == 0x88 ? 2 : 4, k = r->nspace++;

				CHECK(k < 8 && l == 3 + 5 * w);
				r->stype[k] = p[3];
				r->smin[k] = w == 2 ? rd16(p + 6 + w) : rd32(p + 6 + w);
				r->smax[k] = w == 2 ? rd16(p + 6 + 2 * w) : rd32(p + 6 + 2 * w);
				r->slen[k] = w == 2 ? rd16(p + 6 + 4 * w) : rd32(p + 6 + 4 * w);
			} else {
				CHECK(!"a large resource the test does not know");
			}
			p += 3 + l;
		} else {
			unsigned type = (p[0] >> 3) & 0xF, l = p[0] & 7;

			CHECK(p + 1 + l <= end);
			if (type == 0x8) {				/* I/O port */
				CHECK(l == 7 && r->nio < 4 && rd16(p + 2) == rd16(p + 4));	/* a fixed place: minimum = maximum */
				r->io[r->nio] = rd16(p + 2); r->iolen[r->nio] = p[7]; r->nio++;
			} else if (type == 0x4) {			/* IRQ */
				CHECK(l == 2 || l == 3);
				r->irq |= rd16(p + 1); r->nirq++;
			} else if (type == 0xF) {			/* the end tag: the last thing in the buffer */
				CHECK(l == 1 && p + 2 == end);
				return;
			} else {
				CHECK(!"a small resource the test does not know");
			}
			p += 1 + l;
		}
	}
}

/* a table with the standard header at t: signature, a length that fits its slot, a sum of zero */
static void
table_ok(const uint8_t *t, const char *sig, uint32_t slot)
{
	CHECK(memcmp(t, sig, 4) == 0);
	CHECK(rd32(t + 4) >= 36 && rd32(t + 4) <= slot);
	CHECK(sum(t, rd32(t + 4)) == 0);
}

/* everything an OS reads, given where the tables are: mem + off is the byte at guest-physical `gpa + off` */
static void
check_tables(const uint8_t *blk, uint64_t gpa, uint32_t pm_base, int firmware)
{
	const uint8_t *fadt = blk + TBL_FADT, *madt = blk + TBL_MADT, *dsdt = blk + TBL_DSDT, *hpet = blk + TBL_HPET, *e;
	struct res r;

	/* the slots do not run into each other */
	table_ok(blk + TBL_XSDT, "XSDT", TBL_RSDT - TBL_XSDT);
	table_ok(blk + TBL_RSDT, "RSDT", TBL_FADT - TBL_RSDT);
	table_ok(fadt, "FACP", TBL_MADT - TBL_FADT);
	table_ok(madt, "APIC", TBL_DSDT - TBL_MADT);
	table_ok(dsdt, "DSDT", TBL_HPET - TBL_DSDT);
	table_ok(hpet, "HPET", TBL_FACS - TBL_HPET);
	CHECK(memcmp(blk + TBL_FACS, "FACS", 4) == 0 && rd32(blk + TBL_FACS + 4) == 64 && TBL_FACS + 64 <= TBL_LEN);

	/* the two root tables list the same three, 32 and 64 bits */
	CHECK(rd32(blk + TBL_RSDT + 4) == 36 + 3 * 4 && rd32(blk + TBL_XSDT + 4) == 36 + 3 * 8);
	CHECK(rd32(blk + TBL_RSDT + 36) == gpa + TBL_FADT && rd32(blk + TBL_RSDT + 40) == gpa + TBL_MADT && rd32(blk + TBL_RSDT + 44) == gpa + TBL_HPET);
	if (!firmware)								/* a firmware uses the RSDT alone (RSDP revision 0), and the script patches only that one */
		CHECK(rd64(blk + TBL_XSDT + 36) == gpa + TBL_FADT && rd64(blk + TBL_XSDT + 44) == gpa + TBL_MADT && rd64(blk + TBL_XSDT + 52) == gpa + TBL_HPET);

	/* FADT, revision 3: the PM block where the chipset model answers, the widths the model has, reset through 0xCF9 */
	CHECK(fadt[8] == 3 && rd32(fadt + 4) == 244);
	/* The FADT names its DSDT and its FACS on both paths.  With a firmware the script's ADD_POINTER put the addresses there (SeaBIOS runs
	 * the script and nothing more: until H-028 these two stayed zero there, and only OVMF, which links them itself, had a whole FADT). */
	(void)firmware;
	CHECK(rd32(fadt + 40) == gpa + TBL_DSDT && rd32(fadt + 36) == gpa + TBL_FACS);
	CHECK(rd16(fadt + 46) == 9);						/* the SCI */
	CHECK(rd32(fadt + 56) == pm_base && rd32(fadt + 64) == pm_base + 4 && rd32(fadt + 76) == pm_base + 8);
	CHECK(fadt[88] == 4 && fadt[89] == 2 && fadt[91] == 4);			/* PM1 event 4 bytes, control 2, timer 4 */
	CHECK(rd32(fadt + 80) == pm_base - 0x20 && fadt[92] == 4);
	CHECK(fadt[148] == 1 && fadt[149] == 32 && rd64(fadt + 152) == pm_base);		/* the extended addresses say the same */
	CHECK(fadt[172] == 1 && fadt[173] == 16 && rd64(fadt + 176) == pm_base + 4);
	CHECK(fadt[208] == 1 && fadt[209] == 32 && rd64(fadt + 212) == pm_base + 8);
	CHECK(fadt[116] == 1 && fadt[117] == 8 && rd64(fadt + 120) == 0xCF9 && fadt[128] == 6 && (rd32(fadt + 112) & (1u << 10)));
	CHECK(!(rd32(fadt + 112) & (1u << 20)));					/* not hardware-reduced: there IS a PM1 block, and \_S5 goes through it */
	CHECK(rd16(fadt + 109) & 2);						/* an 8042 */

	/* MADT: one processor, one I/O APIC from GSI 0, the timer's line moved to pin 2, NMI on LINT1; the entries fill it exactly */
	CHECK(rd32(madt + 36) == LAPIC_BASE && (rd32(madt + 40) & 1));
	e = madt + 44;
	CHECK(e[0] == 0 && e[1] == 8 && e[3] == 0 && (rd32(e + 4) & 1));
	e += e[1];
	CHECK(e[0] == 1 && e[1] == 12 && rd32(e + 4) == IOAPIC_BASE && rd32(e + 8) == 0);
	e += e[1];
	CHECK(e[0] == 2 && e[1] == 10 && e[2] == 0 && e[3] == 0 && rd32(e + 4) == 2);	/* IRQ 0 is GSI 2: what vmm_pic.h's pic_line does */
	e += e[1];
	CHECK(e[0] == 4 && e[1] == 6 && e[2] == 0xFF && e[5] == 1);
	e += e[1];
	CHECK(e == madt + rd32(madt + 4));

	/* HPET: where vmm_mmio.c answers, with the block id its capability register reads */
	CHECK(rd32(hpet + 36) == 0x8086A201 && hpet[40] == 0 && rd64(hpet + 44) == 0xFED00000ULL);

	/* DSDT: every length nests, and the namespace is the machine the monitor models */
	nnames = 0;
	termlist(dsdt + 36, dsdt + rd32(dsdt + 4), "\\");
	{
/* H-016 · the mutant's namespace is listed as the mutant builds it, so that what catches it is the rule further down and not this list */
#ifdef MUT_ACPI_COM1_AT_ROOT
#define COM1_PATH "\\_SB_.COM1"
#else
#define COM1_PATH "\\_SB_.PCI0.ISA_.COM1"
#endif
		static const char *dev[] = { COM1_PATH, "\\_SB_.HPET", "\\_SB_.PCI0", "\\_SB_.PCI0.ISA_", "\\_SB_.PCI0.ISA_.PIC_", "\\_SB_.PCI0.ISA_.TMR_",
			"\\_SB_.PCI0.ISA_.RTC_", "\\_SB_.PCI0.ISA_.KBD_", "\\_SB_.PCI0.ISA_.MOU_" };
		unsigned ndev = 0;

		for (unsigned i = 0; i < sizeof(dev) / sizeof(dev[0]); i++)
			CHECK(find(dev[i]) && find(dev[i])->kind == 'D');
		for (unsigned i = 0; i < nnames; i++)
			ndev += names[i].kind == 'D';
		CHECK(ndev == sizeof(dev) / sizeof(dev[0]));			/* and no device nobody models */
	}
	CHECK(find(COM1_PATH "._HID")->val == 0x0105D041u && find("\\_SB_.PCI0._HID")->val == 0x030AD041u && find("\\_SB_.HPET._HID")->val == 0x0301D041u);
	crs(find(COM1_PATH "._CRS"), &r);
	CHECK(r.nio == 1 && r.io[0] == 0x3F8 && r.iolen[0] == 8 && r.irq == 1u << 4);
	crs(find("\\_SB_.HPET._CRS"), &r);
	CHECK(r.nmem == 1 && r.mem == rd64(hpet + 44) && r.memlen == 0x400);	/* the same address the HPET table gives */
	crs(find("\\_SB_.PCI0.ISA_.PIC_._CRS"), &r);
	CHECK(r.nio == 2 && r.io[0] == 0x20 && r.io[1] == 0xA0 && r.irq == 1u << 2);
	crs(find("\\_SB_.PCI0.ISA_.TMR_._CRS"), &r);
	CHECK(r.nio == 1 && r.io[0] == 0x40 && r.iolen[0] == 4 && r.irq == 1u << 0);
	crs(find("\\_SB_.PCI0.ISA_.RTC_._CRS"), &r);
	CHECK(r.nio == 1 && r.io[0] == 0x70 && r.iolen[0] == 2 && r.irq == 1u << 8);
	crs(find("\\_SB_.PCI0.ISA_.KBD_._CRS"), &r);
	CHECK(r.nio == 2 && r.io[0] == 0x60 && r.io[1] == 0x64 && r.irq == 1u << 1);
	crs(find("\\_SB_.PCI0.ISA_.MOU_._CRS"), &r);
	CHECK(r.nio == 0 && r.irq == 1u << 12);
	crs(find("\\_SB_.PCI0._CRS"), &r);
	CHECK(r.nio == 1 && r.io[0] == 0xCF8 && r.iolen[0] == 8 && r.nspace == 5);
	for (unsigned k = 0; k < r.nspace; k++)					/* a range whose three numbers disagree is what Windows stops for */
		CHECK(r.smax[k] >= r.smin[k] && r.smax[k] - r.smin[k] + 1 == r.slen[k]);
	CHECK(r.stype[0] == 2 && r.smin[0] == 0 && r.smax[0] == 255);		/* buses */
	CHECK(r.stype[1] == 1 && r.smax[1] == 0xCF7 && r.stype[2] == 1 && r.smin[2] == 0xD00 && r.smax[2] == 0xFFFF);	/* I/O, around the configuration ports */
	CHECK(r.stype[3] == 0 && r.smin[3] == 0xA0000 && r.smax[3] == 0xBFFFF);
	CHECK(r.stype[4] == 0 && r.smin[4] >= RAM_BYTES_ && r.smax[4] == IOAPIC_BASE - 1);	/* PCI memory: above the RAM, up to the APICs */
	/* H-016 · A device that does not hang from PCI0 claims no port and no address inside a window PCI0 hands down to its own devices (r is
	 * still PCI0's _CRS here).  An OS gives that range to the bridge; the sibling that asks for a piece of it is refused.  COM1 at
	 * \_SB with ports 0x3F8..0x3FF, inside the bridge's 0..0xCF7, was the case. */
	for (unsigned i = 0; i < nnames; i++) {
		size_t l = strlen(names[i].path);
		struct res d;

		if (names[i].kind != 'B' || l < 5 || strcmp(names[i].path + l - 5, "._CRS") != 0 || strncmp(names[i].path, "\\_SB_.PCI0", 10) == 0)
			continue;
		crs(&names[i], &d);
		for (unsigned k = 0; k < r.nspace; k++) {
			for (unsigned j = 0; j < d.nio; j++)
				CHECK(r.stype[k] != 1 || d.io[j] > r.smax[k] || d.io[j] + d.iolen[j] - 1u < r.smin[k]);
			CHECK(r.stype[k] != 0 || d.nmem == 0 || d.mem > r.smax[k] || (uint64_t)d.mem + d.memlen - 1 < r.smin[k]);
		}
	}

	/* \_S5: the package an OS reads to turn the machine off, with the type the PM block waits for (vmm_pm.h) */
	{
		const struct name *s5 = find("\\_S5_");

		CHECK(s5 && s5->kind == 'P' && s5->val == 4 && s5->len == 6);
		CHECK(s5->buf[0] == 0x0A && s5->buf[1] == PM_S5_TYP && s5->buf[2] == 0x0A && s5->buf[3] == PM_S5_TYP && s5->buf[4] == 0 && s5->buf[5] == 0);
		CHECK(pm_powers_off((uint32_t)s5->buf[1] << 10 | PM_SLP_EN));
	}
}

/* ---- the firmware's side of "etc/table-loader", written from the interface: ALLOCATE, ADD_POINTER, ADD_CHECKSUM ---- */
static struct { const char *name; uint8_t *copy; uint64_t base; uint32_t len; int allocated; } placed[4];
static unsigned nplaced;
static unsigned ptr_dsdt, ptr_facs, fadt_patched, fadt_summed;

static int
file_of(const uint8_t *name56)
{
	CHECK(memchr(name56, 0, 56) != NULL);
	for (unsigned i = 0; i < nplaced; i++)
		if (strcmp(placed[i].name, (const char *)name56) == 0)
			return (int)i;
	CHECK(!"the script names a file that was not published");
	return -1;
}

static void
run_loader(const uint8_t *script, uint32_t len, const uint64_t *bases, int ovmf)
{
	CHECK(len % 128 == 0 && len > 0);
	for (uint32_t o = 0; o < len; o += 128) {
		const uint8_t *c = script + o;
		int f = file_of(c + 4), s;
		uint32_t off, start, n;
		uint64_t v;

		switch (rd32(c)) {
		case 1:								/* ALLOCATE: file[56], alignment, zone (1 high, 2 the F segment) */
			CHECK(!placed[f].allocated && (c[64] == 1 || c[64] == 2));
			CHECK(rd32(c + 60) && (rd32(c + 60) & (rd32(c + 60) - 1)) == 0 && bases[f] % rd32(c + 60) == 0);
			CHECK(c[64] == 2 ? bases[f] >= 0xF0000 && bases[f] + placed[f].len <= 0x100000 : bases[f] >= 0x100000);
			placed[f].base = bases[f];
			placed[f].allocated = 1;
			break;
		case 2:								/* ADD_POINTER: dest[56], src[56], offset, size */
			s = file_of(c + 60);
			off = rd32(c + 116);
			CHECK(placed[f].allocated && placed[s].allocated);
			CHECK((c[120] == 4 || c[120] == 8) && off + c[120] <= placed[f].len);
			v = 0;
			memcpy(&v, placed[f].copy + off, c[120]);
			CHECK(v < placed[s].len);				/* before the patch it is an offset into the source file */
			if (strcmp(placed[s].name, "etc/acpi/tables") == 0 && v == TBL_DSDT)
				ptr_dsdt++;
			if (strcmp(placed[s].name, "etc/acpi/tables") == 0 && v == TBL_FACS)
				ptr_facs++;
			if (strcmp(placed[f].name, "etc/acpi/tables") == 0 && off >= TBL_FADT && off < TBL_FADT + 244)
				fadt_patched = 1;
			v += placed[s].base;
			memcpy(placed[f].copy + off, &v, c[120]);
			break;
		case 3:								/* ADD_CHECKSUM: file[56], result offset, start, length */
			off = rd32(c + 60); start = rd32(c + 64); n = rd32(c + 68);
			CHECK(placed[f].allocated && start + n <= placed[f].len && off >= start && off < start + n);
			if (strcmp(placed[f].name, "etc/acpi/tables") == 0 && start == TBL_FADT) {
				CHECK(fadt_patched);			/* the FADT is summed after its pointers are patched, never before: SeaBIOS runs the commands in order */
				fadt_summed++;
			}
			if (ovmf)						/* the range's negated sum, stored: right only if the byte was zero */
				placed[f].copy[off] = (uint8_t)(0 - sum(placed[f].copy + start, n));
			else							/* SeaBIOS: the range's sum, subtracted from the byte that is there */
				placed[f].copy[off] = (uint8_t)(placed[f].copy[off] - sum(placed[f].copy + start, n));
			break;
		default:
			CHECK(!"a loader command the test does not know");
		}
	}
}

static void
firmware_at(uint64_t tables_base, uint64_t rsdp_base, int ovmf)
{
	static uint8_t tcopy[TBL_LEN], rcopy[36];
	const uint8_t *script = NULL;
	uint32_t slen = 0;
	uint64_t bases[4] = { 0 };

	nplaced = 0;
	for (unsigned i = 0; i < nfw; i++) {
		if (strcmp(fw[i].name, "etc/table-loader") == 0) {
			script = fw[i].data; slen = fw[i].len;
			continue;
		}
		CHECK(nplaced < 2);
		placed[nplaced].name = fw[i].name; placed[nplaced].len = fw[i].len; placed[nplaced].allocated = 0;
		if (strcmp(fw[i].name, "etc/acpi/tables") == 0) {
			CHECK(fw[i].len == TBL_LEN);
			placed[nplaced].copy = tcopy; bases[nplaced] = tables_base;
		} else {
			CHECK(strcmp(fw[i].name, "etc/acpi/rsdp") == 0 && fw[i].len == 20);
			placed[nplaced].copy = rcopy; bases[nplaced] = rsdp_base;
		}
		memcpy(placed[nplaced].copy, fw[i].data, fw[i].len);
		nplaced++;
	}
	CHECK(script && nplaced == 2);
	ptr_dsdt = ptr_facs = fadt_patched = fadt_summed = 0;
	run_loader(script, slen, bases, ovmf);
	/* each of the two is what exactly one pointer leads to: OVMF installs a table once per pointer that reaches it, and one that no
	 * pointer reaches it never sees */
	CHECK(ptr_dsdt == 1 && ptr_facs == 1 && fadt_summed == 1);

	/* what a loader looking for ACPI 1.0 finds: the RSDP in the F segment, valid, pointing at the RSDT where the tables went.
	 * (SeaBIOS leaves this one where an OS scans for it; OVMF writes its own and never shows it.) */
	CHECK(memcmp(rcopy, "RSD PTR ", 8) == 0 && rcopy[15] == 0);
	CHECK(rd32(rcopy + 16) == tables_base + TBL_RSDT);
	CHECK(sum(rcopy, 20) == 0);
	/* nothing is left in the blob's tail: the two slots that used to carry the DSDT's and the FACS's addresses there are gone */
	for (uint32_t o = TBL_FACS + 64; o < TBL_LEN; o++)
		CHECK(tcopy[o] == 0);
	check_tables(tcopy, tables_base, FW_PM_BASE, 1);
}

int
main(void)
{
	uint64_t rsdp;

	/* direct: the RSDP at a fixed place below 1 MiB, revision 2, both checksums, both root tables */
	rsdp = acpi_build();
	CHECK(rsdp == 0xE0000 && pm_preset == 0x600);				/* with no firmware the monitor programs the PM block itself, at the address the FADT gives */
	CHECK(memcmp(ram + rsdp, "RSD PTR ", 8) == 0 && ram[rsdp + 15] == 2 && rd32(ram + rsdp + 20) == 36);
	CHECK(sum(ram + rsdp, 20) == 0 && sum(ram + rsdp, 36) == 0);
	CHECK(rd32(ram + rsdp + 16) == TBL_GPA + TBL_RSDT && rd64(ram + rsdp + 24) == TBL_GPA + TBL_XSDT);
	CHECK(TBL_GPA + TBL_LEN <= 0x100000 && RSDP_GPA + 36 <= TBL_GPA);
	check_tables(ram + TBL_GPA, TBL_GPA, 0x600, 0);

	/* firmware: the same script, run with the files in two different places */
	acpi_fwcfg();
	CHECK(nfw == 3);
	firmware_at(0x07FE0000, 0xF5A20, 0);
	firmware_at(0xBFFD0000, 0xFDB10, 0);
	firmware_at(0x07FE0000, 0xF5A20, 1);
	firmware_at(0xBFFD0000, 0xFDB10, 1);

	printf("[vmm-acpi-unit] %lu checks passed\n", checks);
	return 0;
}
