/*
 * acpi.c -- RSDP -> XSDT/RSDT -> MADT.  Firmware is not trusted: every table is checksummed, every length
 * and offset is checked against the table it lives in before it is read.
 */
#include <stddef.h>
#include <stdint.h>

#include "acpi.h"
#include "../../kprintf.h"

struct sdt_header {
	char		sig[4];
	uint32_t	length;
	uint8_t		revision;
	uint8_t		checksum;
	char		oem[6], oem_table[8];
	uint32_t	oem_rev, creator, creator_rev;
} __attribute__((packed));

uint32_t acpi_ioapic_addr, acpi_ioapic_gsi_base;

static int
sum_ok(const void *p, uint32_t n)
{
	const uint8_t *b = p;
	uint8_t s = 0;

	while (n--)
		s = (uint8_t)(s + *b++);
	return s == 0;
}

static const uint8_t *
scan_rsdp(uint64_t lo, uint64_t hi)
{
	for (uint64_t a = lo; a + 20 <= hi; a += 16) {
		const uint8_t *p = (const uint8_t *)a;

		if (p[0] == 'R' && p[1] == 'S' && p[2] == 'D' && p[3] == ' ' && p[4] == 'P' && p[5] == 'T' &&
		    p[6] == 'R' && p[7] == ' ' && sum_ok(p, 20))
			return p;
	}
	return NULL;
}

static const struct sdt_header *
find_table(const struct sdt_header *root, int wide, const char *sig)
{
	uint32_t n, esz = wide ? 8 : 4;

	if (root->length < sizeof(*root) || !sum_ok(root, root->length))
		return NULL;
	n = (root->length - sizeof(*root)) / esz;
	for (uint32_t i = 0; i < n; i++) {
		const uint8_t *e = (const uint8_t *)root + sizeof(*root) + (size_t)i * esz;
		uint64_t addr = wide ? *(const uint64_t *)e : *(const uint32_t *)e;
		const struct sdt_header *t = (const struct sdt_header *)addr;

		if (t->sig[0] == sig[0] && t->sig[1] == sig[1] && t->sig[2] == sig[2] && t->sig[3] == sig[3] &&
		    t->length >= sizeof(*t) && sum_ok(t, t->length))
			return t;
	}
	return NULL;
}

unsigned
acpi_find_cpus(uint64_t rsdp_hint, uint32_t *apic_ids, unsigned max)
{
	const uint8_t *rsdp = NULL;
	const struct sdt_header *root, *madt;
	const uint8_t *e, *end;
	unsigned n = 0;
	int wide;

	if (rsdp_hint != 0)
		rsdp = scan_rsdp(rsdp_hint & ~15ULL, (rsdp_hint & ~15ULL) + 32);	/* the loop needs 20 bytes at each step: 16 never ran it */
	if (rsdp == NULL)
		rsdp = scan_rsdp(0xE0000, 0x100000);		/* the BIOS area */
	if (rsdp == NULL)
		return 0;
	wide = rsdp[15] >= 2 && *(const uint64_t *)(rsdp + 24) != 0;
	root = (const struct sdt_header *)(wide ? *(const uint64_t *)(rsdp + 24) : *(const uint32_t *)(rsdp + 16));
	madt = find_table(root, wide, "APIC");
	if (madt == NULL)
		return 0;
	e = (const uint8_t *)madt + sizeof(*madt) + 8;		/* local APIC address + flags */
	end = (const uint8_t *)madt + madt->length;
	while (e + 2 <= end && e[1] >= 2 && e + e[1] <= end && n < max) {
		if (e[0] == 1 && e[1] >= 12 && acpi_ioapic_addr == 0) {	/* I/O APIC */
			acpi_ioapic_addr = *(const uint32_t *)(e + 4);
			acpi_ioapic_gsi_base = *(const uint32_t *)(e + 8);
		} else if (e[0] == 0 && e[1] >= 8) {			/* processor local APIC */
			if (e[4] & 1)				/* enabled */
				apic_ids[n++] = e[3];
		} else if (e[0] == 9 && e[1] >= 16) {		/* processor local x2APIC */
			if (*(const uint32_t *)(e + 8) & 1)
				apic_ids[n++] = *(const uint32_t *)(e + 4);
		}
		e += e[1];
	}
	return n;
}
