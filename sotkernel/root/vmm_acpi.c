/*
 * vmm_acpi.c -- the ACPI tables of the machine the VMM presents, built into guest memory.
 *
 * Hardware-reduced ACPI (FADT flag): no PM1/GPE blocks, no SMI port, no PM timer to emulate.  Tables: RSDP, XSDT, FADT, MADT (one
 * local APIC, one I/O APIC, the PIT on pin 2 as on a PC) and a DSDT whose AML is assembled by the few helpers below -- there is
 * no iasl here, and the namespace is small.
 */
#include "vmm.h"

#define RSDP_GPA	0xE0000
#define XSDT_GPA	0xE0100
#define FADT_GPA	0xE0200
#define MADT_GPA	0xE0400
#define DSDT_GPA	0xE0800

static void
header(uint8_t *t, const char *sig, uint32_t len, uint8_t rev)
{
	memset(t, 0, 36);
	memcpy(t, sig, 4);
	*(uint32_t *)(t + 4) = len;
	t[8] = rev;
	memcpy(t + 10, "SOTK  ", 6);
	memcpy(t + 16, "SOTVMM  ", 8);
	*(uint32_t *)(t + 24) = 1;
	memcpy(t + 28, "SOTK", 4);
	*(uint32_t *)(t + 32) = 1;
}

static void
checksum(uint8_t *t, uint32_t len, unsigned at)
{
	uint8_t s = 0;

	t[at] = 0;
	for (uint32_t i = 0; i < len; i++)
		s = (uint8_t)(s + t[i]);
	t[at] = (uint8_t)(0 - s);
}

/* ---- a little AML ---- */
static unsigned
pkglen(uint8_t *o, unsigned content)
{
	if (content + 1 < 0x40) {
		o[0] = (uint8_t)(content + 1);
		return 1;
	}
	o[0] = (uint8_t)(0x40 | ((content + 2) & 0xF));
	o[1] = (uint8_t)((content + 2) >> 4);
	return 2;
}

static unsigned
aml_name_dword(uint8_t *o, const char *nm, uint32_t v)
{
	o[0] = 0x08;
	memcpy(o + 1, nm, 4);
	o[5] = 0x0C;
	memcpy(o + 6, &v, 4);
	return 10;
}

static unsigned
aml_name_byte(uint8_t *o, const char *nm, uint8_t v)
{
	o[0] = 0x08;
	memcpy(o + 1, nm, 4);
	o[5] = 0x0A;
	o[6] = v;
	return 7;
}

static unsigned
aml_name_buf(uint8_t *o, const char *nm, const uint8_t *d, unsigned n)
{
	unsigned k = 5;

	o[0] = 0x08;
	memcpy(o + 1, nm, 4);
	o[k++] = 0x11;
	k += pkglen(o + k, 2 + n);
	o[k++] = 0x0A;
	o[k++] = (uint8_t)n;
	memcpy(o + k, d, n);
	return k + n;
}

static unsigned
aml_device(uint8_t *o, const char *nm, const uint8_t *body, unsigned n)
{
	unsigned k = 0;

	o[k++] = 0x5B;
	o[k++] = 0x82;
	k += pkglen(o + k, 4 + n);
	memcpy(o + k, nm, 4);
	k += 4;
	memcpy(o + k, body, n);
	return k + n;
}

static unsigned
aml_scope_sb(uint8_t *o, const uint8_t *body, unsigned n)
{
	unsigned k = 0;

	o[k++] = 0x10;
	k += pkglen(o + k, 5 + n);
	memcpy(o + k, "\\_SB_", 5);
	k += 5;
	memcpy(o + k, body, n);
	return k + n;
}

#define EISA_PNP0501	0x0105D041u	/* a 16550 */

uint64_t
acpi_build(void)
{
	uint8_t *rsdp = ram + RSDP_GPA, *xsdt = ram + XSDT_GPA, *fadt = ram + FADT_GPA, *madt = ram + MADT_GPA, *dsdt = ram + DSDT_GPA;
	uint8_t com1[64], dev[128], sb[160], res[16];
	unsigned n, k;

	/* DSDT: \_SB.COM1, a 16550 at 0x3F8 on IRQ 4 */
	k = 0;
	memcpy(res, "\x47\x01\xF8\x03\xF8\x03\x01\x08\x22\x10\x00\x79\x00", 13);
	n = 0;
	n += aml_name_dword(com1 + n, "_HID", EISA_PNP0501);
	n += aml_name_byte(com1 + n, "_UID", 1);
	n += aml_name_buf(com1 + n, "_CRS", res, 13);
	k = aml_device(dev, "COM1", com1, n);
	n = aml_scope_sb(sb, dev, k);
	header(dsdt, "DSDT", 36 + n, 2);
	memcpy(dsdt + 36, sb, n);
	checksum(dsdt, 36 + n, 9);

	/* MADT */
	{
		uint8_t *e = madt + 44;

		header(madt, "APIC", 0, 3);
		*(uint32_t *)(madt + 36) = (uint32_t)LAPIC_BASE;
		*(uint32_t *)(madt + 40) = 1;				/* PCAT_COMPAT: there are 8259s too */
		e[0] = 0; e[1] = 8; e[2] = 0; e[3] = 0; *(uint32_t *)(e + 4) = 1;				/* local APIC 0, enabled */
		e += 8;
		e[0] = 1; e[1] = 12; e[2] = 0; e[3] = 0; *(uint32_t *)(e + 4) = (uint32_t)IOAPIC_BASE; *(uint32_t *)(e + 8) = 0;	/* I/O APIC 0, GSI 0.. */
		e += 12;
		e[0] = 2; e[1] = 10; e[2] = 0; e[3] = 0; *(uint32_t *)(e + 4) = 2; *(uint16_t *)(e + 8) = 0;	/* IRQ 0 (the PIT) is GSI 2 */
		e += 10;
		e[0] = 4; e[1] = 6; e[2] = 0xFF; *(uint16_t *)(e + 3) = 0; e[5] = 1;				/* NMI on LINT1 of every processor */
		e += 6;
		*(uint32_t *)(madt + 4) = (uint32_t)(e - madt);
		checksum(madt, (uint32_t)(e - madt), 9);
	}

	/* FADT: hardware-reduced, reset through port 0xCF9 */
	header(fadt, "FACP", 276, 6);
	memset(fadt + 36, 0, 276 - 36);
	*(uint32_t *)(fadt + 40) = DSDT_GPA;
	*(uint16_t *)(fadt + 46) = 9;
	*(uint32_t *)(fadt + 112) = (1u << 20) | (1u << 10);			/* HW_REDUCED_ACPI | RESET_REG_SUP */
	fadt[116] = 1; fadt[117] = 8; fadt[118] = 0; fadt[119] = 1;			/* RESET_REG: system I/O, 8 bits */
	*(uint64_t *)(fadt + 120) = 0xCF9;
	fadt[128] = 0x06;								/* RESET_VALUE */
	fadt[131] = 0;									/* minor version */
	*(uint64_t *)(fadt + 140) = DSDT_GPA;
	checksum(fadt, 276, 9);

	/* XSDT: FADT and MADT */
	header(xsdt, "XSDT", 36 + 16, 1);
	*(uint64_t *)(xsdt + 36) = FADT_GPA;
	*(uint64_t *)(xsdt + 44) = MADT_GPA;
	checksum(xsdt, 36 + 16, 9);

	/* RSDP v2 */
	memset(rsdp, 0, 36);
	memcpy(rsdp, "RSD PTR ", 8);
	memcpy(rsdp + 9, "SOTK  ", 6);
	rsdp[15] = 2;
	*(uint32_t *)(rsdp + 20) = 36;
	*(uint64_t *)(rsdp + 24) = XSDT_GPA;
	checksum(rsdp, 20, 8);
	{
		uint8_t s = 0;

		rsdp[32] = 0;
		for (unsigned i = 0; i < 36; i++)
			s = (uint8_t)(s + rsdp[i]);
		rsdp[32] = (uint8_t)(0 - s);
	}
	return RSDP_GPA;
}
