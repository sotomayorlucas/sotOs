/*
 * vmm_acpi.c -- the ACPI tables of the machine the VMM presents, built into guest memory.
 *
 * Hardware-reduced ACPI (FADT flag): no PM1/GPE blocks, no SMI port, no PM timer to emulate.  Tables: RSDP, XSDT, FADT, MADT (one
 * local APIC, one I/O APIC, the PIT on pin 2 as on a PC) and a DSDT whose AML is assembled by the few helpers below -- there is
 * no iasl here, and the namespace is small.
 */
#include "vmm.h"
#include "vmm_pm.h"

#define RSDP_GPA	0xE0000		/* Linux (no firmware): RSDP at 0xE0000 and the tables behind it */
#define TBL_GPA		0xE0100
#define TBL_XSDT	0x000		/* inside a table block: XSDT, FADT, MADT, DSDT */
#define TBL_RSDT	0x080
#define TBL_FADT	0x100
#define TBL_MADT	0x300
#define TBL_DSDT	0x700
#define TBL_HPET	0x1700
#define TBL_FACS	0x1740
#define TBL_LEN		0x1800
#define HPET_BASE	0xFED00000ULL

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
#ifdef MUT_ACPI_BAD_PKGLEN
		o[0] = (uint8_t)content;
#else
		o[0] = (uint8_t)(content + 1);
#endif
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

/* a device with a PNP id, an optional unique id and an optional _CRS (resource template, already encoded, end tag included) */
static unsigned
dev_pnp(uint8_t *o, const char *nm, uint32_t hid, int uid, const uint8_t *crs, unsigned ncrs)
{
	static uint8_t body[256];
	unsigned n = 0;

	n += aml_name_dword(body + n, "_HID", hid);
	if (uid >= 0)
		n += aml_name_byte(body + n, "_UID", (uint8_t)uid);
	if (ncrs)
		n += aml_name_buf(body + n, "_CRS", crs, ncrs);
	return aml_device(o, nm, body, n);
}

#define EISA_PNP0501	0x0105D041u	/* a 16550 */

/* the four tables laid out in blk; every pointer in them is gpa + offset (gpa = 0: the firmware's table loader adds the base).
 * hw_reduced: a machine with no ACPI fixed hardware (no PM timer, no HPET).  fw: a firmware places the tables, and its loader script
 * turns every pointer, the FADT's two included, from an offset into an address. */
static void
tables(uint8_t *blk, uint64_t gpa, int hw_reduced, int fw, uint32_t pm_base)
{
	uint8_t *xsdt = blk + TBL_XSDT, *fadt = blk + TBL_FADT, *madt = blk + TBL_MADT, *dsdt = blk + TBL_DSDT;
	unsigned flen;
	/* DSDT: \\_SB.PCI0 -- the PCI root an OS looks for first -- with the ISA bridge's devices, COM1 (a 16550 at 0x3F8 on IRQ 4) among them */
	{
		static uint8_t dev[0x400], sb[0x1000], pci[0x600], isa[0x400], one[0x200];
		static const uint8_t res[13] = { 0x47, 0x01, 0xF8, 0x03, 0xF8, 0x03, 0x01, 0x08, 0x22, 0x10, 0x00, 0x79, 0x00 };
		static const uint8_t pic_crs[] = { 0x47,1,0x20,0,0x20,0,1,2, 0x47,1,0xA0,0,0xA0,0,1,2, 0x22,0x04,0, 0x79,0 };
		static const uint8_t tmr_crs[] = { 0x47,1,0x40,0,0x40,0,1,4, 0x22,0x01,0, 0x79,0 };
		static const uint8_t rtc_crs[] = { 0x47,1,0x70,0,0x70,0,1,2, 0x22,0x00,0x01, 0x79,0 };
		static const uint8_t kbd_crs[] = { 0x47,1,0x60,0,0x60,0,1,1, 0x47,1,0x64,0,0x64,0,1,1, 0x22,0x02,0, 0x79,0 };
		static const uint8_t mou_crs[] = { 0x22,0x00,0x10, 0x79,0 };					/* PS/2 mouse: IRQ 12 */
/* The PCI memory window starts at 2 GiB, or at 3 GiB for a guest with more than 2 GiB of RAM: a window that covers RAM is an error
 * Windows stops for (ACPI_BIOS_ERROR 0xA5, parameter 2: seen with 2560 MiB).  OVMF places the BARs at 3 GiB in that case. */
#define PCI_LO	(RAM_BYTES_ > 0x80000000ULL ? 0xC0000000u : 0x80000000u)
#ifdef MUT_ACPI_PCI_WINDOW
#define PCI_LEN1	0x10			/* the window's length one page longer than maximum - minimum + 1 */
#else
#define PCI_LEN1	0
#endif
_Static_assert(RAM_BYTES_ <= 0xC0000000ULL, "guest RAM above 3 GiB would lie under the PCI window: split it across 4 GiB first");
		static const uint8_t pci_crs[] = {
			0x88,0x0D,0, 2,0x0C,0, 0,0, 0,0, 0xFF,0, 0,0, 0,1,					/* buses 0..255 */
			0x47,1,0xF8,0x0C,0xF8,0x0C,1,8,							/* the configuration ports */
			0x88,0x0D,0, 1,0x0C,3, 0,0, 0,0,0xF7,0x0C, 0,0, 0xF8,0x0C,				/* I/O below them */
			0x88,0x0D,0, 1,0x0C,3, 0,0, 0,0x0D,0xFF,0xFF, 0,0, 0,0xF3,				/* and above */
			0x87,0x17,0, 0,0x0C,3, 0,0,0,0, 0,0,0x0A,0, 0xFF,0xFF,0x0B,0, 0,0,0,0, 0,0,2,0,		/* the VGA window */
			0x87,0x17,0, 0,0x0C,3, 0,0,0,0, 0,0,0,PCI_LO >> 24, 0xFF,0xFF,0xBF,0xFE, 0,0,0,0, 0,PCI_LEN1,0xC0,(0xFEC00000u - PCI_LO) >> 24,	/* PCI memory, where the firmware puts BARs, up to the APICs */
			0x79,0 };
		unsigned n, k, m;

		k = 0;
#ifdef MUT_ACPI_COM1_AT_ROOT					/* the serial port a sibling of PCI0, as it was */
		k += dev_pnp(dev + k, "COM1", EISA_PNP0501, 1, res, 13);
#endif

		if (!hw_reduced) {
			static const uint8_t hpet_crs[] = { 0x86, 0x09, 0x00, 0x01, 0x00, 0x00, 0xD0, 0xFE, 0x00, 0x04, 0x00, 0x00, 0x79, 0x00 };

			k += dev_pnp(dev + k, "HPET", 0x0301D041u, 0, hpet_crs, sizeof(hpet_crs));	/* PNP0103 */
		}


		m = 0;
		m += dev_pnp(isa + m, "PIC_", 0x0000D041u, -1, pic_crs, sizeof(pic_crs));
		m += dev_pnp(isa + m, "TMR_", 0x0001D041u, -1, tmr_crs, sizeof(tmr_crs));
		m += dev_pnp(isa + m, "RTC_", 0x000BD041u, -1, rtc_crs, sizeof(rtc_crs));
		m += dev_pnp(isa + m, "KBD_", 0x0303D041u, -1, kbd_crs, sizeof(kbd_crs));		/* PS/2 under the ISA bridge, as on a PC: PCI0's I/O window covers 0x60 */
		m += dev_pnp(isa + m, "MOU_", 0x130FD041u, -1, mou_crs, sizeof(mou_crs));
/* H-016 · COM1 under the ISA bridge, like the keyboard.  It used to hang from \_SB, beside PCI0, while PCI0's _CRS hands ports 0..0xCF7 down
 * to PCI0's own devices: a sibling that asks for 0x3F8 asks for a piece of what the bridge was given.  Windows 10 on this machine has no
 * COM1 at all ("The system cannot find the file specified"); this placement is the suspect, NOT confirmed in Windows.  A PC's firmware
 * describes its serial port under the bridge, and the host test now holds every device to that rule. */
#ifndef MUT_ACPI_COM1_AT_ROOT
		m += dev_pnp(isa + m, "COM1", EISA_PNP0501, 1, res, 13);
#endif

		{
			static uint8_t ib[0x420];
			unsigned q = aml_name_dword(ib, "_ADR", 0x00010000);

			memcpy(ib + q, isa, m);
			q = aml_device(one, "ISA_", ib, q + m);
			n = 0;
			n += aml_name_dword(pci + n, "_HID", 0x030AD041u);			/* PNP0A03: PCI */
			n += aml_name_dword(pci + n, "_ADR", 0);
			n += aml_name_byte(pci + n, "_UID", 0);
			n += aml_name_byte(pci + n, "_BBN", 0);
			n += aml_name_buf(pci + n, "_CRS", pci_crs, sizeof(pci_crs));
			memcpy(pci + n, one, q);
			n += q;
		}
		{
			static uint8_t pdev[0x700];
			unsigned pk = aml_device(pdev, "PCI0", pci, n);

			memcpy(dev + k, pdev, pk);
			k += pk;
		}
		n = aml_scope_sb(sb, dev, k);
		if (!hw_reduced)						/* \\_S5, after the scope: how an OS turns this machine off (vmm_pm.h) */
			n += pm_s5_aml(sb + n);
		header(dsdt, "DSDT", 36 + n, 2);
		memcpy(dsdt + 36, sb, n);
		checksum(dsdt, 36 + n, 9);
	}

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
	(void)fw;								/* the tables are the same with a firmware or without; only gpa differs (0 with one) */
	flen = hw_reduced ? 276 : 244;						/* a PC's FADT is the ACPI 3.0 one QEMU gives (revision 3, 244 bytes): the firmware accepts it */
	header(fadt, "FACP", flen, hw_reduced ? 6 : 3);
	memset(fadt + 36, 0, flen - 36);
#ifdef MUT_ACPI_FADT_NO_DSDT
	if (hw_reduced || !fw)							/* as it was: with a firmware the FADT named neither its DSDT nor its FACS */
#endif
	*(uint32_t *)(fadt + 40) = gpa + TBL_DSDT;				/* with a firmware gpa is 0: an offset into the file, which the script's ADD_POINTER turns into an address (acpi_fwcfg) */
	*(uint16_t *)(fadt + 46) = 9;
	if (hw_reduced) {
		*(uint32_t *)(fadt + 112) = (1u << 20) | (1u << 10);		/* HW_REDUCED_ACPI | RESET_REG_SUP */
	} else {								/* a PC's fixed hardware: what Windows' loader times itself with is the PM timer */
		const uint32_t blk_io[3] = { pm_base, pm_base + 4, pm_base + 8 };	/* PM1a_EVT (4), PM1a_CNT (2), PM_TMR (4): where the firmware puts the PIIX4's block */

		*(uint32_t *)(fadt + 48) = 0xB2;					/* SMI_CMD, as QEMU's: writing ACPI_ENABLE gets SCI_EN, which the PM block already reads set */
		fadt[52] = 0xF1; fadt[53] = 0xF0;						/* ACPI_ENABLE, ACPI_DISABLE */
		*(uint32_t *)(fadt + 80) = pm_base - 0x20;				/* GPE0 block (4 bytes, nothing ever signals) */
		fadt[92] = 4;
		*(uint16_t *)(fadt + 44) = 1;
		*(uint32_t *)(fadt + 56) = blk_io[0];
		*(uint32_t *)(fadt + 64) = blk_io[1];
		*(uint32_t *)(fadt + 76) = blk_io[2];
		fadt[88] = 4; fadt[89] = 2; fadt[91] = 4;
		*(uint16_t *)(fadt + 94) = 0x0FFF; *(uint16_t *)(fadt + 96) = 0x0FFF;	/* no C2/C3 */
		*(uint16_t *)(fadt + 109) = 3;					/* IAPC_BOOT_ARCH: legacy devices, an 8042 */
		*(uint32_t *)(fadt + 112) = (1u << 0) | (1u << 2) | (1u << 4) | (1u << 5) | (1u << 10);	/* WBINVD, PROC_C1, PWR/SLP_BUTTON (none fixed), RESET_REG_SUP */
		for (unsigned k = 0; k < 3; k++) {
			uint8_t *g = fadt + (k == 0 ? 148 : k == 1 ? 172 : 208);

			g[0] = 1; g[1] = k == 1 ? 16 : 32; g[2] = 0; g[3] = 0;	/* system I/O */
			*(uint64_t *)(g + 4) = blk_io[k];
		}
	}
	fadt[116] = 1; fadt[117] = 8; fadt[118] = 0; fadt[119] = 1;			/* RESET_REG: system I/O, 8 bits */
	*(uint64_t *)(fadt + 120) = 0xCF9;
	fadt[128] = 0x06;								/* RESET_VALUE */
	fadt[131] = 0;									/* minor version */
	if (hw_reduced)								/* the spec wants at most one of DSDT and X_DSDT; the firmware path gives the 32-bit one only, as QEMU does */
		*(uint64_t *)(fadt + 140) = gpa + TBL_DSDT;
	if (!hw_reduced) {								/* a PC's FADT points at its FACS (the firmware's waking vector and lock); OVMF refuses a FADT without one */
		uint8_t *f = blk + TBL_FACS;

		memset(f, 0, 64);
		memcpy(f, "FACS", 4);
		*(uint32_t *)(f + 4) = 64;
		f[32] = 2;								/* version */
#ifdef MUT_ACPI_FADT_NO_DSDT
		if (!fw)
#endif
		*(uint32_t *)(fadt + 36) = (uint32_t)(gpa + TBL_FACS);			/* FIRMWARE_CTRL */
	}
	checksum(fadt, flen, 9);

	/* RSDT: the same, 32-bit (a loader that wants an RSDP's rsdt_address finds one).  Both list the HPET: a PC has one, and on AMD a Linux
	 * guest needs it -- with no CPUID leaf 0x15 there, the TSC is calibrated against the PIT, whose 15000-poll minimum a VM's port exits do not
	 * reach, and the HPET is the reference it falls back to (on Intel the leaf gives the frequency and the HPET is one more clock source). */
	{
		unsigned ne = 3;

		header(blk + TBL_RSDT, "RSDT", 36 + 4 * ne, 1);
		*(uint32_t *)(blk + TBL_RSDT + 36) = (uint32_t)(gpa + TBL_FADT);
		*(uint32_t *)(blk + TBL_RSDT + 40) = (uint32_t)(gpa + TBL_MADT);
		*(uint32_t *)(blk + TBL_RSDT + 44) = (uint32_t)(gpa + TBL_HPET);
		checksum(blk + TBL_RSDT, 36 + 4 * ne, 9);

		/* XSDT */
		header(xsdt, "XSDT", 36 + 8 * ne, 1);
		*(uint64_t *)(xsdt + 36) = gpa + TBL_FADT;
		*(uint64_t *)(xsdt + 44) = gpa + TBL_MADT;
		*(uint64_t *)(xsdt + 52) = gpa + TBL_HPET;
		checksum(xsdt, 36 + 8 * ne, 9);
	}

	/* HPET: one block, 64-bit counter, three timers; the MMIO model is in vmm_mmio.c */
	{
		uint8_t *h = blk + TBL_HPET;

		header(h, "HPET", 56, 1);
		*(uint32_t *)(h + 36) = 0x8086A201;				/* event timer block id: rev 1, 2 timers (+1), 64-bit, PCI vendor 0x8086 */
		h[40] = 0; h[41] = 64; h[42] = 0; h[43] = 0;			/* GAS: system memory */
		*(uint64_t *)(h + 44) = HPET_BASE;
		h[52] = 0;
		*(uint16_t *)(h + 53) = 0x80;
		h[55] = 0;
		checksum(h, 56, 9);
	}
}

static void
rsdp_make(uint8_t *rsdp, uint64_t xsdt, uint32_t rsdt, int v2)
{
	/* RSDP: v2 for Linux; the firmware path is ACPI 1.0's (revision 0, the RSDT alone), as QEMU's is */
	memset(rsdp, 0, 36);
	memcpy(rsdp, "RSD PTR ", 8);
	memcpy(rsdp + 9, "SOTK  ", 6);
	rsdp[15] = v2 ? 2 : 0;
	*(uint32_t *)(rsdp + 16) = rsdt;
	if (v2) {
		*(uint32_t *)(rsdp + 20) = 36;
		*(uint64_t *)(rsdp + 24) = xsdt;
	}
	checksum(rsdp, 20, 8);
	if (v2) {
		uint8_t s = 0;

		rsdp[32] = 0;
		for (unsigned i = 0; i < 36; i++)
			s = (uint8_t)(s + rsdp[i]);
		rsdp[32] = (uint8_t)(0 - s);
	}
}

uint64_t
acpi_build(void)
{
	pc_pm_preset(0x600);				/* what a firmware would have done: the PIIX4's PM block at 0x600, enabled */
	tables(ram + TBL_GPA, TBL_GPA, 0, 0, 0x600);	/* a PC: the PM timer and the HPET (on AMD, Linux has no CPUID leaf to read the TSC rate from) */
	rsdp_make(ram + RSDP_GPA, TBL_GPA, TBL_GPA + TBL_RSDT, 1);
	return RSDP_GPA;
}

/* With a firmware (SeaBIOS) the tables travel the way QEMU's do: three fw_cfg files, and a loader script SeaBIOS runs -- it places the
 * tables in high memory, the RSDP in the F segment (where a loader like Windows' bootmgr looks for it), and patches the pointers and
 * checksums.  Each command is 128 bytes: u32 command, then ALLOC {file[56], align, zone}, ADD_POINTER {dest[56], src[56], offset, size},
 * ADD_CHECKSUM {file[56], result, start, length}. */
extern const uint8_t bios_img[], bios_img_end[];
static uint8_t blob_tables[TBL_LEN], blob_rsdp[36], blob_loader[20 * 128];
static unsigned loader_n;

static uint8_t *
loader_cmd(unsigned cmd, const char *a)
{
	uint8_t *c = blob_loader + loader_n++ * 128;

	*(uint32_t *)c = cmd;
	for (unsigned i = 0; a[i]; i++)
		c[4 + i] = (uint8_t)a[i];
	return c;
}

static void
loader_ptr(const char *dest, const char *src, uint32_t off, uint8_t size)
{
	uint8_t *c = loader_cmd(2, dest);

	for (unsigned i = 0; src[i]; i++)
		c[60 + i] = (uint8_t)src[i];
	*(uint32_t *)(c + 116) = off;
	c[120] = size;
}

static void
loader_sum(const char *file, uint32_t result, uint32_t start, uint32_t len)
{
	uint8_t *c = loader_cmd(3, file);

	*(uint32_t *)(c + 60) = result;
	*(uint32_t *)(c + 64) = start;
	*(uint32_t *)(c + 68) = len;
}

void
acpi_fwcfg(void)
{
	static const char T[] = "etc/acpi/tables", R[] = "etc/acpi/rsdp";
	uint8_t *c;

	tables(blob_tables, 0, 0, 1, (unsigned long)(bios_img_end - bios_img) > 0x40000 ? 0xB000 : 0x600);	/* OVMF programs PMBA to 0xB000, SeaBIOS to 0x600 */
	rsdp_make(blob_rsdp, TBL_XSDT, TBL_RSDT, 0);
#ifdef MUT_ACPI_DSDT_UNREACHED							/* nothing in the script leads to the DSDT or to the FACS: no firmware ever sees them */
	*(uint32_t *)(blob_tables + TBL_FADT + 40) = 0;
	*(uint32_t *)(blob_tables + TBL_FADT + 36) = 0;
#endif
#ifndef MUT_ACPI_SUM_NOT_ZEROED
	blob_tables[TBL_FADT + 9] = 0;						/* the loader's ADD_CHECKSUM writes 0 - sum(range) with the old byte still in it: a field that carries its own sum comes out wrong */
	blob_tables[TBL_RSDT + 9] = 0;
	blob_rsdp[8] = 0;
#endif
	c = loader_cmd(1, T); *(uint32_t *)(c + 60) = 64; c[64] = 1;		/* tables: 64-aligned, high memory */
	c = loader_cmd(1, R); *(uint32_t *)(c + 60) = 16; c[64] = 2;		/* RSDP: 16-aligned, F segment */
	loader_ptr(R, T, 16, 4);						/* RSDP.rsdt += where the tables went */
	loader_ptr(T, T, TBL_RSDT + 36, 4);					/* RSDT entries */
	loader_ptr(T, T, TBL_RSDT + 40, 4);
	loader_ptr(T, T, TBL_RSDT + 44, 4);
#ifdef MUT_ACPI_FADT_NO_DSDT
	*(uint32_t *)(blob_tables + TBL_LEN - 16) = TBL_DSDT;			/* as it was: two pointer slots in the unused tail of the blob, which only OVMF made anything of */
	*(uint32_t *)(blob_tables + TBL_LEN - 8) = TBL_FACS;
	loader_ptr(T, T, TBL_LEN - 16, 4);
	loader_ptr(T, T, TBL_LEN - 8, 4);
#elif !defined(MUT_ACPI_DSDT_UNREACHED)
	/* The FADT's own two pointers, as QEMU's script has them.  SeaBIOS runs the script and nothing more, so this is how the FADT it
	 * leaves comes to name a DSDT and a FACS.  OVMF installs every table an ADD_POINTER leads to and links the two into its own FADT:
	 * the DSDT first and the FACS second, the order it has always met them in here. */
	loader_ptr(T, T, TBL_FADT + 40, 4);
	loader_ptr(T, T, TBL_FADT + 36, 4);
#endif
	fwcfg_add(T, blob_tables, TBL_LEN);
	fwcfg_add(R, blob_rsdp, 20);
	/* the checksums: the pointers moved, the sums with them (XSDT and FADT hold pointers; MADT and DSDT do not; the RSDP's extended sum too) */
	loader_sum(T, TBL_RSDT + 9, TBL_RSDT, 48);
	loader_sum(T, TBL_FADT + 9, TBL_FADT, 244);
#ifndef MUT_ACPI_RSDP_NO_SUM
	loader_sum(R, 8, 0, 20);						/* the RSDP's own sum: its RSDT field moved, and its sum byte was zeroed above.  SeaBIOS leaves this RSDP where an OS scans for one */
#endif
	fwcfg_add("etc/table-loader", blob_loader, loader_n * 128);
#ifdef VMM_HOOKBIOS
	{
		static const char hx[] = "0123456789abcdef";

		for (unsigned part = 0; part < 2; part++) {
			const uint8_t *b = part ? blob_loader : blob_tables;
			unsigned n = part ? loader_n * 128 : TBL_LEN;

			for (unsigned o = 0; o < n; o += 32) {
				char ln[80]; unsigned q = 0;

				ln[q++] = part ? 'L' : 'T'; ln[q++] = 'B'; ln[q++] = ':';
				for (unsigned k = 0; k < 32 && o + k < n; k++) { ln[q++] = hx[b[o + k] >> 4]; ln[q++] = hx[b[o + k] & 15]; }
				ln[q++] = '\n'; ln[q] = 0;
				sot_puts(ln);
			}
		}
	}
#endif
}

#ifdef VMM_TEST_ACPI
/* What an operating system does before it trusts the tables a firmware left (tools/qemu_test.sh).  A BIOS leaves its RSDP in the F
 * segment; a UEFI firmware hangs it from the configuration table of its system table.  From the RSDP: the root table (the XSDT when the
 * RSDP has one, as an OS prefers it), each table it lists, and from the FADT its DSDT and its FACS.  Every address in that chain is the
 * guest's by now, so every step goes through gpa_ptr. */
static int
tbl_at(uint64_t gpa, const char *sig, uint32_t *len)
{
	const uint8_t *h = gpa_ptr(gpa, 36), *t;
	uint8_t sum = 0;

	if (!h || h[0] != (uint8_t)sig[0] || h[1] != (uint8_t)sig[1] || h[2] != (uint8_t)sig[2] || h[3] != (uint8_t)sig[3])
		return 0;
	*len = *(const uint32_t *)(h + 4);
	if (*len < 36 || *len > 0x10000 || !(t = gpa_ptr(gpa, *len)))
		return 0;
	for (uint32_t i = 0; i < *len; i++)
		sum = (uint8_t)(sum + t[i]);
	return sum == 0;
}

static uint32_t
crc32_zeroing(const uint8_t *p, unsigned n, unsigned hole)			/* the CRC-32 of n bytes, with the four at hole read as zero: how a UEFI table header is summed */
{
	uint32_t c = 0xFFFFFFFFu;

	for (unsigned i = 0; i < n; i++) {
		c ^= i >= hole && i < hole + 4 ? 0 : p[i];
		for (int k = 0; k < 8; k++)
			c = c & 1 ? (c >> 1) ^ 0xEDB88320u : c >> 1;
	}
	return ~c;
}

/* What a UEFI firmware published under a GUID (the RSDP under the ACPI 2.0 one; vmm_smbios.c asks for the SMBIOS entry points): the
 * system table is the one block that starts "IBI SYST", is 120 bytes by its own header and carries the CRC-32 of itself (stale copies
 * and the template in the firmware's image do not); its configuration table pairs GUIDs with pointers.  Searched from the top of the
 * RAM, where such a firmware allocates. */
uint64_t
uefi_cfg_table(const uint8_t guid[16])
{
	for (uint64_t a = RAM_BYTES_ - 128; a >= 0x100000; a -= 8) {
		const uint8_t *st = ram + a, *ct;
		uint64_t n, at;

		if (*(const uint64_t *)st != 0x5453595320494249ULL || *(const uint32_t *)(st + 12) != 120)
			continue;
		if (crc32_zeroing(st, 120, 16) != *(const uint32_t *)(st + 16))
			continue;
		n = *(const uint64_t *)(st + 104);
		at = *(const uint64_t *)(st + 112);
		if (n > 64 || !(ct = gpa_ptr(at, n * 24)))
			continue;
		for (uint64_t i = 0; i < n; i++) {
			unsigned same = 1;

			for (unsigned k = 0; k < 16; k++)
				same &= ct[i * 24 + k] == guid[k];
			if (same)
				return *(const uint64_t *)(ct + i * 24 + 16);
		}
	}
	return 0;
}

static uint64_t
uefi_rsdp(void)
{
	static const uint8_t acpi20[16] = { 0x71, 0xE8, 0x68, 0x88, 0xF1, 0xE4, 0xD3, 0x11, 0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81 };

	return uefi_cfg_table(acpi20);
}

void
acpi_firmware_check(void)
{
	static const char *const want[3] = { "FACP", "APIC", "HPET" };
	uint64_t rsdp = 0, root = 0, fadt = 0, dsdt, facs;
	uint32_t len = 0, flen = 0, n, esz = 4;
	const uint8_t *p;
	unsigned found = 0, ok = 1, uefi = 0;
	uint8_t sum = 0;

	for (uint64_t a = 0xF0000; a < 0x100000 && !rsdp; a += 16)
		if (*(const uint64_t *)(ram + a) == 0x2052545020445352ULL)	/* "RSD PTR " */
			rsdp = a;
	if (!rsdp && (rsdp = uefi_rsdp()))
		uefi = 1;
	if (!rsdp || !(p = gpa_ptr(rsdp, 36)) || *(const uint64_t *)p != 0x2052545020445352ULL) {
		sot_puts("vmm: ACPI check: no RSDP, neither in the F segment nor from a UEFI system table\nvmm: ACPI check: FAILED\n");
		return;
	}
	for (unsigned i = 0; i < 20; i++)
		sum = (uint8_t)(sum + p[i]);
	sot_puts("vmm: ACPI check: RSDP at "); sot_puthex(rsdp);
	sot_puts(uefi ? " (from the UEFI configuration table)" : " (in the F segment)");
	sot_puts(sum == 0 ? ", its 20 bytes sum to zero\n" : ", its 20 bytes DO NOT sum to zero\n");
	ok &= sum == 0;
	if (p[15] >= 2 && *(const uint64_t *)(p + 24) && tbl_at(*(const uint64_t *)(p + 24), "XSDT", &len)) {
		root = *(const uint64_t *)(p + 24);
		esz = 8;
	} else if (tbl_at(*(const uint32_t *)(p + 16), "RSDT", &len)) {
		root = *(const uint32_t *)(p + 16);
	} else {
		sot_puts("vmm: ACPI check: the RSDP does not lead to a root table with a good length and sum\nvmm: ACPI check: FAILED\n");
		return;
	}
	n = (len - 36) / esz;
	p = gpa_ptr(root, len);
	for (uint32_t i = 0; i < n; i++) {
		uint64_t e = esz == 8 ? *(const uint64_t *)(p + 36 + 8 * i) : *(const uint32_t *)(p + 36 + 4 * i);
		uint32_t tl = 0;

		for (unsigned k = 0; k < 3; k++)
			if (tbl_at(e, want[k], &tl)) {
				found |= 1u << k;
				if (k == 0) {
					fadt = e;
					flen = tl;
				}
			}
	}
	sot_puts(esz == 8 ? "vmm: ACPI check: the XSDT lists " : "vmm: ACPI check: the RSDT lists "); sot_puthex(n);
	sot_puts(found == 7 ? " tables; FADT, MADT and HPET are among them, each with a good sum\n" : " tables; FADT, MADT or HPET is MISSING or has a bad sum\n");
	ok &= found == 7;
	if (fadt && (p = gpa_ptr(fadt, flen))) {
		dsdt = *(const uint32_t *)(p + 40);
		facs = *(const uint32_t *)(p + 36);
		if (!dsdt && flen >= 148)					/* the 64-bit fields of a FADT of revision 3 or later, for a firmware that fills only those */
			dsdt = *(const uint64_t *)(p + 140);
		if (!facs && flen >= 140)
			facs = *(const uint64_t *)(p + 132);
		if (!dsdt) {
			sot_puts("vmm: ACPI check: the FADT has no DSDT\n");
			ok = 0;
		} else if (tbl_at(dsdt, "DSDT", &len)) {
			sot_puts("vmm: ACPI check: the FADT leads to a DSDT of "); sot_puthex(len); sot_puts(" bytes with a good sum\n");
		} else {
			sot_puts("vmm: ACPI check: what the FADT calls its DSDT is NOT one\n");
			ok = 0;
		}
		p = facs ? gpa_ptr(facs, 64) : 0;
		if (p && p[0] == 'F' && p[1] == 'A' && p[2] == 'C' && p[3] == 'S' && *(const uint32_t *)(p + 4) >= 64) {
			sot_puts("vmm: ACPI check: the FADT leads to a FACS\n");
		} else {
			sot_puts(facs ? "vmm: ACPI check: what the FADT calls its FACS is NOT one\n" : "vmm: ACPI check: the FADT has no FACS\n");
			ok = 0;
		}
	}
	sot_puts(ok ? "vmm: ACPI check: all of it holds\n" : "vmm: ACPI check: FAILED\n");
}
#endif
