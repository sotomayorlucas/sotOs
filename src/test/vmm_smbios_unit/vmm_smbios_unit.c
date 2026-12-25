/* vmm_smbios_unit.c -- host test of the guest's SMBIOS table (sotkernel/root/vmm_smbios.c, which feeds dave/deception/smbios.c).
 *
 * No guest: the table is built for four processors (CPUID answered here: a current Intel with a base-frequency leaf, an older Intel
 * whose name is padded on the left and carries its speed, an AMD with its own cache leaf and a name padded on the right, and a
 * processor that gives no name and no caches) and read back the way a firmware and an operating system read it: the entry point and
 * its two sums, the structures one by one, each string where its structure says, every handle a structure names.  What the machine IS
 * must be the virtual machine's (the processor's name and signature, its caches, the RAM as one module, mapped whole); who it SAYS it
 * is must be vmm_machine.h's.  Both ways of handing it over are run: the two fw_cfg files, and the copy in the F segment.
 *
 * The check the monitor runs after a firmware (-DVMM_TEST_ACPI) is run here too, on good tables by its three roads (F segment, UEFI
 * with the 32-bit entry point, UEFI with the 64-bit one) and on hostile ones: every address and length in an entry point is the
 * guest's word.  The guest's memory here is one megabyte allocated to the byte, so a read past it is the sanitizer's.
 *
 * Built with -DRAM_MIB_=2560 and -DRAM_MIB_=65536 too (a module too big for the 16-bit size field).
 *
 * -DMUT_SMBIOS_ANCHOR_LEN (the entry point's length is not the table's), -DMUT_SMBIOS_COUNT (it counts one structure too many),
 * -DMUT_SMBIOS_RAM_FIXED (a gigabyte whatever the guest has), -DMUT_SMBIOS_NOT_PLACED (nothing in the F segment),
 * -DMUT_SMBIOS_BRAND_RAW (the processor's name with CPUID's padding) and -DMUT_SMBIOS_ADDR_TRUSTED (the check follows the entry
 * point's address without asking whether it is the guest's memory) must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#define VMM_TEST_ACPI
#define VMM_CPUID_STUB
#ifndef RAM_MIB_
#define RAM_MIB_	128
#endif
#define RAM_BYTES_	((uint64_t)RAM_MIB_ << 20)
#define LOW		(1u << 20)
uint8_t *ram;
static struct { char name[56]; const uint8_t *data; uint32_t len; } fw[8];
static unsigned nfw;
void fwcfg_add(const char *name, const uint8_t *data, uint32_t len) { snprintf(fw[nfw].name, sizeof(fw[nfw].name), "%s", name); fw[nfw].data = data; fw[nfw].len = len; nfw++; }
static char said[4096];
static size_t nsaid;
void sot_puts(const char *s) { size_t l = strlen(s); if (nsaid + l < sizeof(said)) { memcpy(said + nsaid, s, l + 1); nsaid += l; } }
void sot_puthex(uint64_t v) { char b[24]; snprintf(b, sizeof(b), "0x%016llx", (unsigned long long)v); sot_puts(b); }
uint8_t *gpa_ptr(uint64_t gpa, uint64_t n) { return gpa <= LOW && n <= LOW - gpa ? ram + gpa : NULL; }
static uint64_t cfg21, cfg30;
uint64_t uefi_cfg_table(const uint8_t guid[16]) { return guid[0] == 0x31 ? cfg21 : guid[0] == 0x44 ? cfg30 : 0; }
void smbios_fwcfg(void);
void smbios_place(void);
void smbios_firmware_check(void);

/* the processors */
struct cache { uint32_t type, level, ways, line, sets; };
struct cpu {
	uint32_t maxl, maxe;
	char vendor[13];
	uint32_t sig, edx, mhz16;
	char brand[49];
	struct cache c[5];
	/* and what the table must say of it */
	const char *name, *maker;
	uint8_t family;
	uint16_t mhz;
	uint32_t kb[3];
	uint8_t assoc[3];
};
static const struct cpu cpus[4] = {
	{ 0x23, 0x80000008u, "GenuineIntel", 0x000A06A4, 0xBFEBFBFF, 3000, "Intel(R) Core(TM) Ultra 7 155H",
	  { { 1, 1, 12, 64, 64 }, { 2, 1, 16, 64, 64 }, { 3, 2, 16, 64, 2048 }, { 3, 3, 12, 64, 32768 }, { 0, 0, 0, 0, 0 } },
	  "Intel(R) Core(TM) Ultra 7 155H", "Intel(R) Corporation", 0x02, 3000, { 48, 2048, 24576 }, { 0x09, 0x08, 0x09 } },
	{ 0x0D, 0x80000008u, "GenuineIntel", 0x000906ED, 0xBFEBFBFF, 0, "      Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz",
	  { { 1, 1, 8, 64, 64 }, { 2, 1, 8, 64, 64 }, { 3, 2, 4, 64, 1024 }, { 3, 3, 16, 64, 12288 }, { 0, 0, 0, 0, 0 } },
	  "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz", "Intel(R) Corporation", 0xC6, 3600, { 32, 256, 12288 }, { 0x07, 0x05, 0x08 } },
	{ 0x10, 0x8000001Eu, "AuthenticAMD", 0x00A20F12, 0x178BFBFF, 0, "AMD Ryzen 7 5800X 8-Core Processor             ",
	  { { 1, 1, 8, 64, 64 }, { 2, 1, 8, 64, 64 }, { 3, 2, 8, 64, 1024 }, { 3, 3, 16, 64, 32768 }, { 0, 0, 0, 0, 0 } },
	  "AMD Ryzen 7 5800X 8-Core Processor", "Advanced Micro Devices, Inc.", 0x02, 0, { 32, 512, 32768 }, { 0x07, 0x07, 0x08 } },
	{ 0x01, 0, "GenuineIntel", 0x00000663, 0x0781ABFD, 0, "", { { 0, 0, 0, 0, 0 } },
	  "Unknown", "Intel(R) Corporation", 0x02, 0, { 0, 0, 0 }, { 0, 0, 0 } },
};
static const struct cpu *cpu;

static void
vmm_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
	memset(r, 0, 16);
	if (leaf == 0) {
		r[0] = cpu->maxl;
		memcpy(&r[1], cpu->vendor, 4); memcpy(&r[3], cpu->vendor + 4, 4); memcpy(&r[2], cpu->vendor + 8, 4);
	} else if (leaf == 1) {
		r[0] = cpu->sig; r[3] = cpu->edx;
	} else if (leaf == 0x16 && cpu->maxl >= 0x16) {
		r[0] = cpu->mhz16;
	} else if (leaf == 0x80000000u) {
		r[0] = cpu->maxe;
	} else if (leaf >= 0x80000002u && leaf <= 0x80000004u && cpu->maxe >= 0x80000004u) {
		memcpy(r, cpu->brand + 16 * (leaf - 0x80000002u), 16);
	} else if (leaf == (cpu->vendor[0] == 'A' ? 0x8000001Du : 4u) && sub < 5 && cpu->c[sub].type) {
		r[0] = cpu->c[sub].type | cpu->c[sub].level << 5;
		r[1] = (cpu->c[sub].ways - 1) << 22 | (cpu->c[sub].line - 1);
		r[2] = cpu->c[sub].sets - 1;
	}
}

#include "../../../sotkernel/root/vmm_smbios.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-smbios-unit] FAIL line %d (processor %d): %s\n", __LINE__, (int)(cpu - cpus), #c); exit(1); } } while (0)

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint8_t sum(const uint8_t *p, uint32_t n) { uint8_t s = 0; while (n--) s = (uint8_t)(s + *p++); return s; }

/* one structure as a reader meets it */
struct st { const uint8_t *p; unsigned fl, nstr, size; const char *str[8]; };
static struct st sts[32];
static unsigned nst, biggest;

static void
walk(const uint8_t *t, uint32_t len)
{
	uint32_t o = 0;

	nst = biggest = 0;
	while (o < len) {
		struct st *s = &sts[nst];
		uint32_t q;

		CHECK(nst < 32 && o + 4 <= len);
		s->p = t + o; s->fl = t[o + 1]; s->nstr = 0;
		CHECK(s->fl >= 4 && o + s->fl + 2 <= len);
		for (q = o + s->fl; t[q]; q++) {
			CHECK(s->nstr < 8);
			s->str[s->nstr++] = (const char *)t + q;
			while (t[q]) {
				CHECK(t[q] >= 0x20 && t[q] < 0x7F);			/* a string is printable text */
				CHECK(++q < len);
			}
			CHECK(q + 1 < len);
		}
		q += s->nstr ? 1 : 2;
		CHECK(q <= len && t[q - 1] == 0 && t[q - 2] == 0);
		s->size = q - o;
		if (s->size > biggest)
			biggest = s->size;
		for (unsigned k = 0; k < nst; k++)
			CHECK(rd16(sts[k].p + 2) != rd16(s->p + 2));			/* no two structures share a handle */
		nst++;
		if (t[o] == 127) {
			CHECK(q == len);						/* the end-of-table is the end of the table */
			return;
		}
		o = q;
	}
	CHECK(!"the table has no end-of-table");
}

static const struct st *
of(unsigned type, unsigned nth)
{
	for (unsigned i = 0; i < nst; i++)
		if (sts[i].p[0] == type && !nth--)
			return &sts[i];
	return NULL;
}

/* the string a structure names in the byte at `off` of its formatted area ("" when it names none) */
static const char *
S(const struct st *s, unsigned off)
{
	unsigned i = s->p[off];

	CHECK(off < s->fl && i <= s->nstr);
	return i ? s->str[i - 1] : "";
}

static uint32_t cache_kb(uint16_t v) { return v & 0x8000 ? (uint32_t)(v & 0x7FFF) << 6 : v; }

/* the table of fw_cfg, read whole; returns its length */
static uint32_t
read_table(const uint8_t *t, uint32_t len, const uint8_t *ep)
{
	const struct st *t0, *t1, *t2, *t3, *t4, *t16, *t17, *t19, *t20;
	unsigned ncache = 0, want;
	uint8_t uuid[16];
	unsigned u[16];

	walk(t, len);
	/* the entry point: the 31 bytes of SMBIOS 2.1, saying 2.8, with the table's own numbers */
	CHECK(!memcmp(ep, "_SM_", 4) && ep[5] == 31 && ep[6] == 2 && ep[7] == 8 && ep[10] == 0 && !memcmp(ep + 16, "_DMI_", 5) && ep[30] == 0x28);
	CHECK(sum(ep, 31) == 0 && sum(ep + 16, 15) == 0);
	CHECK(rd16(ep + 22) == len);
	CHECK(rd16(ep + 28) == nst);
	CHECK(rd16(ep + 8) == biggest);

	for (unsigned i = 0; i < 3; i++)
		ncache += cpu->kb[i] != 0;
	want = 5 + ncache + 4 + 1;							/* 0..4, the caches, 16 17 19 20, 127 */
	CHECK(nst == want);
	t0 = of(0, 0); t1 = of(1, 0); t2 = of(2, 0); t3 = of(3, 0); t4 = of(4, 0); t16 = of(16, 0); t17 = of(17, 0); t19 = of(19, 0); t20 = of(20, 0);
	CHECK(t0 && t1 && t2 && t3 && t4 && t16 && t17 && t19 && t20 && of(127, 0));
	CHECK(!of(0, 1) && !of(1, 1) && !of(4, 1) && !of(17, 1) && !of(20, 1) && !of(7, ncache));

	/* who it says it is: vmm_machine.h */
	CHECK(t0->fl == 0x18 && !strcmp(S(t0, 4), VMM_BIOS_VENDOR) && !strcmp(S(t0, 5), VMM_BIOS_VERSION) && !strcmp(S(t0, 8), VMM_BIOS_DATE));
	CHECK(strlen(VMM_BIOS_DATE) == 10 && VMM_BIOS_DATE[2] == '/' && VMM_BIOS_DATE[5] == '/');
	CHECK(t1->fl == 0x1B && !strcmp(S(t1, 4), VMM_SYS_MANUFACTURER) && !strcmp(S(t1, 5), VMM_SYS_PRODUCT) && !strcmp(S(t1, 6), VMM_SYS_VERSION) && !strcmp(S(t1, 7), VMM_SYS_SERIAL));
	CHECK(sscanf(VMM_SYS_UUID, "%2x%2x%2x%2x-%2x%2x-%2x%2x-%2x%2x-%2x%2x%2x%2x%2x%2x", &u[3], &u[2], &u[1], &u[0], &u[5], &u[4], &u[7], &u[6],
	    &u[8], &u[9], &u[10], &u[11], &u[12], &u[13], &u[14], &u[15]) == 16);	/* the first three fields little-endian, as SMBIOS stores them */
	for (unsigned i = 0; i < 16; i++)
		uuid[i] = (uint8_t)u[i];
	CHECK(!memcmp(t1->p + 8, uuid, 16));
	CHECK(t2->fl == 0x0F && !strcmp(S(t2, 4), VMM_BOARD_MANUFACTURER) && !strcmp(S(t2, 5), VMM_BOARD_PRODUCT) && !strcmp(S(t2, 6), VMM_BOARD_VERSION) && !strcmp(S(t2, 7), VMM_BOARD_SERIAL));
	CHECK(rd16(t2->p + 11) == rd16(t3->p + 2));					/* the board sits in that chassis */
	CHECK(t3->fl == 0x15 && !strcmp(S(t3, 4), VMM_CHASSIS_MANUFACTURER) && t3->p[5] == VMM_CHASSIS_TYPE);

	/* what it is: the processor CPUID describes, one of it */
	CHECK(t4->fl == 0x2A && !strcmp(S(t4, 0x10), cpu->name) && !strcmp(S(t4, 7), cpu->maker));
	CHECK(t4->p[6] == cpu->family && rd32(t4->p + 8) == cpu->sig && rd32(t4->p + 12) == cpu->edx);
	CHECK(rd16(t4->p + 0x14) == cpu->mhz && rd16(t4->p + 0x16) == cpu->mhz);
	CHECK(t4->p[0x23] == 1 && t4->p[0x24] == 1 && t4->p[0x25] == 1);
	for (unsigned i = 0, k = 0; i < 3; i++) {
		const struct st *c;

		if (!cpu->kb[i]) {
			CHECK(rd16(t4->p + 0x1A + 2 * i) == 0xFFFF);
			continue;
		}
		c = of(7, k++);
		CHECK(c && c->fl == 0x13 && rd16(t4->p + 0x1A + 2 * i) == rd16(c->p + 2));	/* the processor names its cache of that level */
		CHECK((rd16(c->p + 5) & 7) == i && (rd16(c->p + 5) & 0x80));		/* that level, enabled */
		CHECK(cache_kb(rd16(c->p + 7)) == cpu->kb[i] && cache_kb(rd16(c->p + 9)) == cpu->kb[i]);
		CHECK(c->p[0x12] == cpu->assoc[i] && c->p[0x11] == (i ? 5 : 4));
		CHECK(S(c, 4)[0] == 'L' && S(c, 4)[1] == (char)('1' + i));
	}

	/* its memory: one module, the guest's RAM, mapped whole */
	CHECK(t16->fl == 0x17 && rd16(t16->p + 0x0D) == 1 && of(17, 0) && !of(16, 1) && !of(19, 1));
	CHECK(t17->fl == 0x28 && rd16(t17->p + 4) == rd16(t16->p + 2) && !strcmp(S(t17, 0x10), VMM_MEM_LOCATOR) && !strcmp(S(t17, 0x11), VMM_MEM_BANK));
	{
		uint32_t sz = rd16(t17->p + 12), mib = sz == 0x7FFF ? rd32(t17->p + 28) : sz;

		CHECK(sz != 0 && sz != 0xFFFF && !(sz & 0x8000));
		CHECK(RAM_MIB_ < 0x7FFF ? sz == RAM_MIB_ : sz == 0x7FFF);
		CHECK(mib == RAM_MIB_);
	}
	CHECK(t19->fl == 0x1F && rd32(t19->p + 4) == 0 && rd32(t19->p + 8) == (uint32_t)((RAM_BYTES_ >> 10) - 1) && rd16(t19->p + 12) == rd16(t16->p + 2) && t19->p[14] == 1);
	CHECK(t20->fl == 0x23 && rd32(t20->p + 4) == 0 && rd32(t20->p + 8) == (uint32_t)((RAM_BYTES_ >> 10) - 1));
	CHECK(rd16(t20->p + 12) == rd16(t17->p + 2) && rd16(t20->p + 14) == rd16(t19->p + 2) && t20->p[16] == 1 && t20->p[17] == 0 && t20->p[18] == 0);
	return len;
}

static int
verdict(void)
{
	nsaid = 0; said[0] = 0;
	smbios_firmware_check();
	CHECK(strstr(said, "vmm: SMBIOS check: all of it holds\n") || strstr(said, "vmm: SMBIOS check: FAILED\n"));
	CHECK(!(strstr(said, "all of it holds") && strstr(said, "FAILED")));
	return strstr(said, "all of it holds") != NULL;
}

/* a 32-bit entry point at `at`, for a table of `len` bytes at `tbl`, with good sums */
static void
ep21(uint32_t at, uint32_t tbl, uint32_t len)
{
	uint8_t *e = ram + at;

	memset(e, 0, 31);
	memcpy(e, "_SM_", 4); e[5] = 31; e[6] = 2; e[7] = 8; memcpy(e + 16, "_DMI_", 5);
	memcpy(e + 22, &len, 2); memcpy(e + 24, &tbl, 4);
	e[21] = (uint8_t)(0 - sum(e + 16, 15));
	e[4] = (uint8_t)(0 - sum(e, 31));
}

int
main(void)
{
	static uint8_t first[2048];
	uint32_t len0 = 0;

	ram = malloc(LOW);
	if (!ram)
		return 2;
	for (cpu = cpus; cpu < cpus + 4; cpu++) {
		const uint8_t *t, *ep;
		uint32_t len;

		/* with a firmware: two files, the table and its anchor (the address is the firmware's to fill) */
		nfw = 0;
		smbios_fwcfg();
		CHECK(nfw == 2 && !strcmp(fw[0].name, "etc/smbios/smbios-tables") && !strcmp(fw[1].name, "etc/smbios/smbios-anchor") && fw[1].len == 31);
		t = fw[0].data; ep = fw[1].data;
		len = read_table(t, fw[0].len, ep);
		CHECK(rd32(ep + 24) == 0);
		if (cpu == cpus) {
			memcpy(first, t, len);
			len0 = len;
		}

		/* with none: the entry point at 0xF0000, where Linux scans, the table behind it, and nothing else touched */
		memset(ram, 0, LOW);
		smbios_place();
		CHECK(rd32(ram + 0xF0000 + 24) == 0xF0020);
		CHECK(read_table(ram + 0xF0020, len, ram + 0xF0000) == len && !memcmp(ram + 0xF0020, t, len));
		for (uint32_t a = 0; a < LOW; a++)
			if (a < 0xF0000 || (a >= 0xF0000 + 31 && a < 0xF0020) || a >= 0xF0020 + len)
				CHECK(ram[a] == 0);

		/* the monitor's own check, by its three roads */
		cfg21 = cfg30 = 0;
		CHECK(verdict() && strstr(said, "(in the F segment), the 32-bit one, well formed"));
		memcpy(ram + 0x80000, ram + 0xF0000, 31);				/* a UEFI firmware: no entry point in the F segment, one behind the configuration table */
		memset(ram + 0xF0000, 0, 31);
		CHECK(!verdict() && strstr(said, "no entry point"));
		cfg21 = 0x80000;
		CHECK(verdict() && strstr(said, "(from the UEFI configuration table), the 32-bit one, well formed"));
		cfg21 = 0; cfg30 = 0x80000;
		smbios_build_entry3(ram + 0x80000, len, 0xF0020);
		CHECK(verdict() && strstr(said, "(from the UEFI configuration table), the 64-bit one, well formed"));

		/* and what it must refuse.  A sum that is off: */
		ram[0x80000 + 9] ^= 1;
		CHECK(!verdict() && strstr(said, "MALFORMED or NOT summing to zero"));
		smbios_build_entry3(ram + 0x80000, len, 0xF0020);
		/* another machine's identity, or another amount of memory: */
		ram[0xF0020 + (of(1, 0)->str[0] - (const char *)(ram + 0xF0020))] ^= 0x20;
		CHECK(!verdict() && strstr(said, "NOT the monitor's identity"));
		memcpy(ram + 0xF0020, t, len);
		ram[0xF0020 + (of(17, 0)->p - (ram + 0xF0020)) + 12] ^= 1;
		CHECK(!verdict() && strstr(said, "NOT the guest's RAM"));
		memcpy(ram + 0xF0020, t, len);
		/* a structure fewer (the end-of-table moved up over the last one), and no end at all: */
		{
			uint32_t last = (uint32_t)(sts[nst - 2].p - (ram + 0xF0020));

			memcpy(ram + 0xF0020 + last, "\x7F\x04\x00\x7F\x00\x00", 6);
			cfg30 = 0; cfg21 = 0x80000;
			ep21(0x80000, 0xF0020, last + 6);
			CHECK(!verdict() && strstr(said, "NOT as many as the monitor built"));
			memcpy(ram + 0xF0020, t, len);
			ep21(0x80000, 0xF0020, len - 6);
			CHECK(!verdict() && strstr(said, "do NOT end in an end-of-table"));
		}
		/* an address that is not the guest's memory, a table that runs off it, a length nothing can have: */
		ep21(0x80000, 0xFFFFFFF0u, len);
		CHECK(!verdict() && strstr(said, "does not lead to a table inside the guest's memory"));
		memset(ram + LOW - 16, 'A', 16);
		ram[LOW - 16] = 1; ram[LOW - 15] = 4;
		ep21(0x80000, LOW - 16, 0x400);
		CHECK(!verdict() && strstr(said, "does not lead to a table inside the guest's memory"));
		ep21(0x80000, LOW - 16, 16);						/* inside, and its one structure never ends: not followed past the table */
		CHECK(!verdict() && strstr(said, "do NOT end in an end-of-table"));
		ep21(0x80000, 0xF0020, 3);
		CHECK(!verdict());
		cfg21 = 0x100000 - 8;							/* an entry point that itself runs off the memory */
		CHECK(!verdict() && strstr(said, "no entry point"));
	}
	/* the same machine with another processor is another table, and with the same one the same */
	cpu = cpus;
	nfw = 0;
	smbios_fwcfg();
	CHECK(fw[0].len == len0 && !memcmp(fw[0].data, first, len0));
	printf("[vmm-smbios-unit] %lu checks passed (%u MiB)\n", checks, (unsigned)RAM_MIB_);
	free(ram);
	return 0;
}
