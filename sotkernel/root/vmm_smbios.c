/* vmm_smbios.c -- the guest's SMBIOS (DMI) table: which machine this is, as a firmware tells an operating system.
 *
 * H-018 · A guest had none, and Windows' WMI answered sixteen of al-khaser's hardware queries with nothing.  The table comes from the
 * builder daVE's personas already use (dave/deception/smbios.c: one builder for every table this tree serves), fed from two sources:
 *   - what the virtual machine IS: the processor's name, signature and caches as CPUID gives them to this monitor, which is what the
 *     guest's own CPUID answers; one processor; the guest's RAM, as one module;
 *   - who it SAYS it is: the strings of vmm_machine.h, which are a choice, kept in one place.
 * It reaches the guest the way a PC's does.  With a firmware: two fw_cfg files (etc/smbios/smbios-tables and -anchor), which SeaBIOS
 * copies into the F segment and OVMF installs through its SMBIOS protocol.  With none (the Linux guest, booted directly): the entry
 * point at 0xF0000, where Linux scans for it, and the table behind it.
 *
 * The entry point is the 32-bit one (_SM_) and says version 2.8: the version whose structure lengths the builder writes, and an anchor
 * both firmwares take (OVMF refuses a _SM_ anchor whose major version is not 2).
 *
 * Not here: the structures that describe a BOARD (connectors, slots, probes, the fan).  Ten of the sixteen queries read those, and
 * which connectors a machine has is part of which machine it is: they wait for that choice.
 */
#include "vmm.h"
#include "vmm_machine.h"
#include "../../dave/deception/smbios.h"

#define SMBIOS_GPA	0xF0000u	/* no firmware: the entry point here, the table 32 bytes on */

#ifndef VMM_CPUID_STUB			/* the host test answers CPUID itself, with three processors' worth of leaves */
static void
vmm_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
	__asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}
#endif

static uint8_t sm_tbl[2048], sm_ep[31];
static uint32_t sm_len;

static int
has(const char *s, const char *sub)
{
	for (; *s; s++) {
		unsigned i = 0;

		while (sub[i] && s[i] == sub[i])
			i++;
		if (!sub[i])
			return 1;
	}
	return 0;
}

/* "... @ 3.60GHz" at the end of a processor's name -> 3600; 0 when the name gives no speed */
static uint16_t
brand_mhz(const char *s)
{
	uint32_t whole = 0, frac = 0, scale = 100;

	while (*s && *s != '@')
		s++;
	if (!*s)
		return 0;
	for (s++; *s == ' '; s++)
		;
	if (*s < '0' || *s > '9')
		return 0;
	for (; *s >= '0' && *s <= '9' && whole < 100; s++)
		whole = whole * 10 + (uint32_t)(*s - '0');
	if (*s == '.')
		for (s++; *s >= '0' && *s <= '9'; s++, scale /= 10)
			frac += (uint32_t)(*s - '0') * scale;
	return s[0] == 'G' && s[1] == 'H' && s[2] == 'z' && whole < 60 ? (uint16_t)(whole * 1000 + frac) : 0;
}

/* the SMBIOS associativity code of a cache of `ways` ways */
static uint8_t
assoc(uint32_t ways)
{
	static const struct { uint8_t ways, code; } t[] = { { 1, 0x03 }, { 2, 0x04 }, { 4, 0x05 }, { 8, 0x07 }, { 12, 0x09 }, { 16, 0x08 },
		{ 20, 0x0E }, { 24, 0x0A }, { 32, 0x0B }, { 48, 0x0C }, { 64, 0x0D } };

	for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++)
		if (t[i].ways == ways)
			return t[i].code;
	return 0x01;									/* other */
}

static void
identity(struct smbios_id *id)
{
	static char brand[49];
	uint32_t r[4], maxl, maxe, amd, leaf;
	unsigned n = 0, b = 0;

	memset(id, 0, sizeof(*id));
	id->bios_vendor = VMM_BIOS_VENDOR; id->bios_version = VMM_BIOS_VERSION; id->bios_date = VMM_BIOS_DATE;
	id->sys_manufacturer = VMM_SYS_MANUFACTURER; id->sys_product = VMM_SYS_PRODUCT; id->sys_version = VMM_SYS_VERSION; id->sys_serial = VMM_SYS_SERIAL;
	(void)smbios_uuid_parse(VMM_SYS_UUID, id->sys_uuid);
	id->board_manufacturer = VMM_BOARD_MANUFACTURER; id->board_product = VMM_BOARD_PRODUCT; id->board_version = VMM_BOARD_VERSION; id->board_serial = VMM_BOARD_SERIAL;
	id->chassis_manufacturer = VMM_CHASSIS_MANUFACTURER; id->chassis_type = VMM_CHASSIS_TYPE;

	/* the processor: what CPUID says here is what it says to the guest */
	vmm_cpuid(0, 0, r);
	maxl = r[0];
	amd = r[1] == 0x68747541u;							/* "Auth"enticAMD */
	vmm_cpuid(1, 0, r);
	id->cpu_signature = r[0];
	id->cpu_features = r[3];
	vmm_cpuid(0x80000000u, 0, r);
	maxe = r[0];
	if (maxe >= 0x80000004u) {
		char raw[48];

		for (uint32_t l = 0; l < 3; l++) {
			vmm_cpuid(0x80000002u + l, 0, r);
			memcpy(raw + 16 * l, r, 16);
		}
#ifndef MUT_SMBIOS_BRAND_RAW							/* the name as CPUID pads it: blanks before it on some Intel models, after it on AMD's */
		while (b < 48 && raw[b] == ' ')
			b++;
#endif
		while (b < 48 && raw[b])
			brand[n++] = raw[b++];
#ifndef MUT_SMBIOS_BRAND_RAW
		while (n && brand[n - 1] == ' ')
			n--;
#endif
	}
	brand[n] = 0;
	id->cpu_version = n ? brand : "Unknown";
	id->cpu_manufacturer = amd ? "Advanced Micro Devices, Inc." : "Intel(R) Corporation";
	id->cpu_family = has(brand, "Xeon") ? 0xB3 : has(brand, "Core(TM) i7") ? 0xC6 : has(brand, "Core(TM) i5") ? 0xCD :
	    has(brand, "Core(TM) i3") ? 0xCE : has(brand, "Core(TM) i9") ? 0xCF : 0x02;	/* a family the table has a number for, or "unknown" */
	if (maxl >= 0x16) {
		vmm_cpuid(0x16, 0, r);
		id->cpu_mhz = (uint16_t)r[0];						/* the base frequency */
	}
	if (!id->cpu_mhz)
		id->cpu_mhz = brand_mhz(brand);
	id->cpu_cores = id->cpu_threads = 1;						/* the guest has one processor */

	/* its caches: the deterministic cache parameters (leaf 4; AMD's copy of it is 0x8000001D), the data or unified cache of each level */
	leaf = amd ? 0x8000001Du : 4;
	if (amd ? maxe >= leaf : maxl >= leaf)
		for (uint32_t i = 0; i < 16; i++) {
			uint32_t type, level, ways;

			vmm_cpuid(leaf, i, r);
			type = r[0] & 0x1F;
			level = (r[0] >> 5) & 7;
			if (!type)
				break;
			if (level < 1 || level > 3 || type == 2)
				continue;
			ways = (r[1] >> 22) + 1;
			id->cache_kb[level - 1] = (uint32_t)(((uint64_t)ways * (((r[1] >> 12) & 0x3FF) + 1) * ((r[1] & 0xFFF) + 1) * ((uint64_t)r[2] + 1)) >> 10);
			id->cache_assoc[level - 1] = assoc(ways);
		}

	/* its memory: the guest's RAM, one module */
#ifdef MUT_SMBIOS_RAM_FIXED
	id->ram_bytes = 1ull << 30;
#else
	id->ram_bytes = RAM_BYTES_;
#endif
	id->mem_slots = 1;
	id->mem_mapped = 1;
	id->mem_locator[0] = VMM_MEM_LOCATOR; id->mem_bank[0] = VMM_MEM_BANK;
	id->mem_type = VMM_MEM_TYPE; id->mem_speed = VMM_MEM_SPEED;
	id->mem_manufacturer = VMM_MEM_MANUFACTURER; id->mem_part = VMM_MEM_PART;
}

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* The 32-bit entry point (31 bytes) of the table in sm_tbl, which sits -- or will sit -- at guest-physical `at`.  With a firmware `at` is
 * 0: SeaBIOS writes the address it copied the table to and sums again, OVMF builds an entry point of its own. */
static void
anchor(uint8_t *ep, uint32_t at)
{
	uint32_t count = 0, biggest = 0;
	uint8_t sum = 0;

	for (uint32_t o = 0; o + 4 <= sm_len; count++) {
		uint32_t e = o + sm_tbl[o + 1];

		while (e + 1 < sm_len && (sm_tbl[e] || sm_tbl[e + 1]))		/* the strings, to the double NUL */
			e++;
		e += 2;
		if (e - o > biggest)
			biggest = e - o;
		o = e;
	}
#ifdef MUT_SMBIOS_COUNT
	count++;
#endif
	memset(ep, 0, 31);
	memcpy(ep, "_SM_", 4);
	ep[5] = 31;
	ep[6] = 2; ep[7] = 8;								/* SMBIOS 2.8 */
	w16(ep + 8, biggest);
	memcpy(ep + 16, "_DMI_", 5);
#ifdef MUT_SMBIOS_ANCHOR_LEN							/* a length that is not the table's: both firmwares refuse the pair */
	w16(ep + 22, sm_len - 1);
#else
	w16(ep + 22, sm_len);
#endif
	w16(ep + 24, at); w16(ep + 26, at >> 16);
	w16(ep + 28, count);
	ep[30] = 0x28;
	for (unsigned i = 16; i < 31; i++)
		sum = (uint8_t)(sum + ep[i]);
	ep[21] = (uint8_t)(0 - sum);							/* "_DMI_" and what follows sum to zero */
	sum = 0;
	for (unsigned i = 0; i < 31; i++)
		sum = (uint8_t)(sum + ep[i]);
	ep[4] = (uint8_t)(0 - sum);							/* and so does the whole */
}

static void
table(void)
{
	struct smbios_id id;

	identity(&id);
	sm_len = (uint32_t)smbios_build_table(&id, sm_tbl, sizeof(sm_tbl));
}

void
smbios_fwcfg(void)
{
	table();
	if (!sm_len)
		return;
	anchor(sm_ep, 0);
	fwcfg_add("etc/smbios/smbios-tables", sm_tbl, sm_len);
	fwcfg_add("etc/smbios/smbios-anchor", sm_ep, sizeof(sm_ep));
}

void
smbios_place(void)
{
#ifndef MUT_SMBIOS_NOT_PLACED
	table();
	if (!sm_len)
		return;
	anchor(ram + SMBIOS_GPA, SMBIOS_GPA + 32);
	memcpy(ram + SMBIOS_GPA + 32, sm_tbl, sm_len);
#endif
}

#ifdef VMM_TEST_ACPI
/* What the firmware left, read the way an operating system reads it: the entry point (a BIOS's in the F segment, a UEFI firmware's
 * through its configuration table, in either of the two layouts), its sums, then the structures one by one to the end-of-table.  Every
 * address and length in it is the guest's word: none is followed outside the range it was checked against. */
static void
say(const char *what, const uint8_t *s)
{
	char b[48];
	unsigned n = 0;

	for (; s && n < sizeof(b) - 1 && s[n] >= 0x20 && s[n] < 0x7F; n++)
		b[n] = (char)s[n];
	b[n] = 0;
	sot_puts(what); sot_puts("\""); sot_puts(b); sot_puts("\"");
}

static int
same(const uint8_t *s, const char *want)
{
	unsigned i = 0;

	if (!s)
		return 0;
	while (want[i] && s[i] == (uint8_t)want[i])
		i++;
	return !want[i] && !s[i];
}

void
smbios_firmware_check(void)
{
	static const uint8_t g21[16] = { 0x31, 0x2D, 0x9D, 0xEB, 0x88, 0x2D, 0xD3, 0x11, 0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D };
	static const uint8_t g30[16] = { 0x44, 0x15, 0xFD, 0xF2, 0x94, 0x97, 0x2C, 0x4A, 0x99, 0x2E, 0xE5, 0xBB, 0xCF, 0x20, 0xE3, 0x94 };
	const uint8_t *p, *t, *vendor = 0, *maker = 0, *product = 0;
	uint64_t ep = 0, at = 0, mib = 0;
	uint32_t len = 0, o = 0, n = 0, built = 0;
	unsigned uefi = 0, v3 = 0, ok = 1, ended = 0;
	uint8_t sum = 0, sum2 = 0;

	for (uint32_t a = 0xF0000; a < 0x100000 && !ep; a += 16)
		if (ram[a] == '_' && ram[a + 1] == 'S' && ram[a + 2] == 'M' && ram[a + 3] == '_' && ram[a + 16] == '_' && ram[a + 17] == 'D')
			ep = a;
	if (!ep && (ep = uefi_cfg_table(g21)))
		uefi = 1;
	if (!ep && (ep = uefi_cfg_table(g30)))
		uefi = v3 = 1;
	if (!ep || !(p = gpa_ptr(ep, 31))) {
		sot_puts("vmm: SMBIOS check: no entry point, neither in the F segment nor from a UEFI system table\nvmm: SMBIOS check: FAILED\n");
		return;
	}
	if (v3) {									/* _SM3_: 24 bytes, one sum, a 64-bit address and the table's largest size */
		for (unsigned i = 0; i < 24; i++)
			sum = (uint8_t)(sum + p[i]);
		ok &= p[0] == '_' && p[1] == 'S' && p[2] == 'M' && p[3] == '3' && p[4] == '_' && p[6] == 24;
		len = *(const uint32_t *)(p + 12);
		at = *(const uint64_t *)(p + 16);
	} else {									/* _SM_: 31 bytes, two sums, a 32-bit address and the table's length */
		for (unsigned i = 0; i < 31; i++)
			sum = (uint8_t)(sum + p[i]);
		for (unsigned i = 16; i < 31; i++)
			sum2 = (uint8_t)(sum2 + p[i]);
		ok &= p[0] == '_' && p[1] == 'S' && p[2] == 'M' && p[3] == '_' && p[5] == 31 && p[16] == '_' && p[17] == 'D' && p[18] == 'M' && p[19] == 'I' && p[20] == '_';
		len = *(const uint16_t *)(p + 22);
		at = *(const uint32_t *)(p + 24);
	}
	ok &= sum == 0 && sum2 == 0;
	sot_puts("vmm: SMBIOS check: entry point at "); sot_puthex(ep);
	sot_puts(uefi ? " (from the UEFI configuration table)" : " (in the F segment)");
	sot_puts(v3 ? ", the 64-bit one" : ", the 32-bit one");
	sot_puts(ok ? ", well formed and summing to zero\n" : ", MALFORMED or NOT summing to zero\n");
#ifdef MUT_SMBIOS_ADDR_TRUSTED							/* the entry point's address followed as it comes */
	t = ram + at;
	if (len < 4) {
#else
	if (len < 4 || len > 0x10000 || !(t = gpa_ptr(at, len))) {
#endif
		sot_puts("vmm: SMBIOS check: the entry point does not lead to a table inside the guest's memory\nvmm: SMBIOS check: FAILED\n");
		return;
	}
	while (!ended && o + 4 <= len) {
		uint32_t fl = t[o + 1], q, nstr = 0;
		const uint8_t *str[4] = { 0, 0, 0, 0 };

		if (fl < 4 || o + fl + 2 > len)						/* a structure's own length is the guest's word like the rest: its formatted area and the two NULs lie inside the table, or it is not read */
			break;
		for (q = o + fl; q < len && t[q]; q++) {				/* its strings: each one, then its NUL */
			if (nstr < 4)
				str[nstr] = t + q;
			nstr++;
			while (q < len && t[q])
				q++;
		}
		q += nstr ? 1 : 2;							/* the NUL that ends the list (two when there is no string) */
		if (q > len)
			break;								/* it runs off the table: not a structure */
#define STR(off) (fl > (off) && t[o + (off)] >= 1 && t[o + (off)] <= 4 && t[o + (off)] <= nstr ? str[t[o + (off)] - 1] : 0)
		if (t[o] == 0)
			vendor = STR(4);
		if (t[o] == 1) {
			maker = STR(4);
			product = STR(5);
		}
#undef STR
		if (t[o] == 17 && fl >= 0x15) {						/* a memory device: megabytes, or kilobytes with bit 15, or the 32-bit field */
			uint32_t sz = *(const uint16_t *)(t + o + 12);

			if (sz == 0x7FFF && fl >= 0x20)
				mib += *(const uint32_t *)(t + o + 28) & 0x7FFFFFFFu;
			else if (sz != 0xFFFF)
				mib += sz & 0x8000 ? (sz & 0x7FFF) >> 10 : sz;
		}
		ended = t[o] == 127;
		n++;
		o = q;
	}
	for (uint32_t b = 0; b + 4 <= sm_len; built++) {				/* as many as this monitor handed over */
		uint32_t e = b + sm_tbl[b + 1];

		while (e + 1 < sm_len && (sm_tbl[e] || sm_tbl[e + 1]))
			e++;
		b = e + 2;
	}
	sot_puts("vmm: SMBIOS check: "); sot_puthex(n); sot_puts(" structures in "); sot_puthex(len);
	sot_puts(!ended ? " bytes, and they do NOT end in an end-of-table\n" : n == built ? " bytes, as many as the monitor built, the last an end-of-table\n" :
	    " bytes, NOT as many as the monitor built\n");
	ok &= ended && n == built;
	say("vmm: SMBIOS check: the system is ", maker); say(" ", product); say(", its BIOS ", vendor);
	if (same(maker, VMM_SYS_MANUFACTURER) && same(product, VMM_SYS_PRODUCT) && same(vendor, VMM_BIOS_VENDOR)) {
		sot_puts(": the monitor's identity\n");
	} else {
		sot_puts(": NOT the monitor's identity\n");
		ok = 0;
	}
	sot_puts("vmm: SMBIOS check: the memory devices add up to "); sot_puthex(mib);
	sot_puts(mib == RAM_BYTES_ >> 20 ? " MiB: the guest's RAM\n" : " MiB: NOT the guest's RAM\n");
	ok &= mib == RAM_BYTES_ >> 20;
	sot_puts(ok ? "vmm: SMBIOS check: all of it holds\n" : "vmm: SMBIOS check: FAILED\n");
}
#endif
