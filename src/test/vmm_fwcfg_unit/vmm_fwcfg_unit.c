/* Host unit · the monitor's fw_cfg device (sotkernel/root/vmm_pc.c), the channel a firmware reads its tables through and the only
 * device where the guest gives the monitor an address AND a length of its own choosing.  No guest, no kernel.
 *
 * vmm_pc.c is compiled INTO this file behind a vmm.h that is this file's; the guest's RAM is a heap block of exactly its size (under
 * ASan a byte outside it is a crash) and gpa_ptr() is the monitor's own gpa_lookup() over it.
 *
 *   what a firmware does   the signature byte by byte, the directory, a file read by DMA in two pieces, a skip, the one writable
 *                          file written, each answer compared with the file that was published;
 *   what it must not do    write a read-only file, write past the end of the writable one, read into a range that leaves the RAM;
 *   what a hostile guest   moves the position to within a length of 2^32 and writes (position + length wraps to a small number),
 *   does                   names a transfer buffer or a control block within a length of 2^64 (address + length wraps the same way).
 *
 * -DMUT_FWCFG_WRITE_WRAPS (position + length compared as a 32-bit sum, as it was) and -DMUT_GPA_SUM_WRAPS (gpa + n compared as a sum,
 * as it was) must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#include "vmm_gpa.h"
#define RAM_LEN		0x200000ULL
static uint8_t *guest_ram;
uint64_t tsc_hz = 1000000000ULL, guest_ram_bytes = RAM_LEN;
int guest_done, guest_off;
static uint64_t rdtsc(void) { return 0; }
static void ioapic_irq(unsigned gsi, int level) { (void)gsi; (void)level; }
static void kbd_irq(int level) { (void)level; }
static void apic_msi(unsigned vec) { (void)vec; }
void vmm_console_putc(char c) { (void)c; }
static void acpi_fwcfg(void) { }				/* the tables' three files have their own test (vmm_acpi_unit) */
static void smbios_fwcfg(void) { }			/* and so do the SMBIOS table's two (vmm_smbios_unit) */
static uint8_t *gpa_ptr(uint64_t gpa, uint64_t n) { return gpa_lookup(gpa, n, guest_ram, RAM_LEN, 0, 0, 0); }
void fwcfg_add(const char *name, const uint8_t *data, uint32_t len);
void fwcfg_add_rw(const char *name, uint8_t *data, uint32_t len);
int pc_io_in(uint32_t port, uint32_t size, uint32_t *v);
int pc_io_out(uint32_t port, uint32_t size, uint32_t v);
void pc_init(void);
void pc_pm_preset(uint32_t base);
void pit2_ctl(uint8_t v);
void pit2_write(uint8_t v);
uint32_t pit2_read(void);
int ahci_owns(uint64_t gpa);
void pci_ahci_irq(void);

#include "../../../sotkernel/root/vmm_pc.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-fwcfg-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

#define CTL_ERR		1u
#define CTL_READ	2u
#define CTL_SKIP	4u
#define CTL_SELECT	8u
#define CTL_WRITE	16u
#define SEL(s)		((uint32_t)(s) << 16 | CTL_SELECT)

static void be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t rbe32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* the guest's side of a DMA transfer: the two address registers take the address big-endian, high half first */
static void
dma_at(uint64_t ctl_gpa)
{
	CHECK(pc_io_out(0x514, 4, bswap32((uint32_t)(ctl_gpa >> 32))) == 1);
	CHECK(pc_io_out(0x518, 4, bswap32((uint32_t)ctl_gpa)) == 1);
}

#define CTL_GPA		0x1000ULL				/* where this guest keeps its control block */
/* one transfer; returns the control word the device leaves: 0 done, 1 refused */
static uint32_t
dma(uint32_t ctl, uint32_t len, uint64_t addr)
{
	uint8_t *d = guest_ram + CTL_GPA;

	be32(d, ctl); be32(d + 4, len); be32(d + 8, (uint32_t)(addr >> 32)); be32(d + 12, (uint32_t)addr);
	dma_at(CTL_GPA);
	return rbe32(d);
}

static uint8_t ro_file[300], full[RAM_LEN];

/* the guest's RAM is as it was when `full` was copied, but for the control block, which this test rewrites for every transfer */
static int
ram_untouched(void)
{
	return memcmp(full, guest_ram, CTL_GPA) == 0 && memcmp(full + CTL_GPA + 16, guest_ram + CTL_GPA + 16, RAM_LEN - CTL_GPA - 16) == 0;
}
static const uint8_t ramfb_new[28] = { 0, 0, 0, 0, 0x7F, 0, 0, 0, 'X', 'R', '2', '4', 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0, 0x10, 0 };

int
main(void)
{
	uint32_t v;
	uint8_t *buf;
	unsigned nfiles;

	guest_ram = malloc(RAM_LEN);
	CHECK(guest_ram != 0);
	memset(guest_ram, 0xEE, RAM_LEN);
	buf = guest_ram + 0x10000;
	for (unsigned i = 0; i < sizeof(ro_file); i++)
		ro_file[i] = (uint8_t)(i * 7 + 1);
	pc_init();							/* etc/sercon-port, then etc/ramfb (writable) */
	fwcfg_add("test/ro", ro_file, sizeof(ro_file));
	nfiles = fw_nfiles;
	CHECK(nfiles == 3);

	/* ---- what a firmware does ---- */
	/* the signature through the two byte ports, and nothing after its four bytes */
	CHECK(pc_io_out(0x510, 2, 0x0000) == 1);
	{
		static const char q[] = "QEMU";

		for (unsigned i = 0; i < 6; i++) {
			CHECK(pc_io_in(0x511, 1, &v) == 1);
			CHECK(v == (i < 4 ? (uint32_t)q[i] : 0));
		}
	}
	CHECK(pc_io_in(0x510, 2, &v) == 1 && v == 0x0000);
	CHECK(pc_io_in(0x514, 4, &v) == 1 && v == 0x554D4551);		/* "QEMU" where the DMA address goes: there is a DMA interface */
	CHECK(dma(SEL(0x0001) | CTL_READ, 4, 0x10000) == 0 && buf[0] == 3 && buf[1] == 0);	/* and the feature bits say so */

	/* the directory: a count, then one entry a file -- size, selector, name -- all big-endian */
	memset(buf, 0xEE, 0x1000);
	CHECK(dma(SEL(0x0019) | CTL_READ, 4 + nfiles * 64, 0x10000) == 0);
	CHECK(rbe32(buf) == nfiles);
	CHECK(rbe32(buf + 4) == 2 && buf[4 + 4] == 0 && buf[4 + 5] == 0x20 && strcmp((char *)buf + 4 + 8, "etc/sercon-port") == 0);
	CHECK(rbe32(buf + 68) == 28 && buf[68 + 5] == 0x21 && strcmp((char *)buf + 68 + 8, "etc/ramfb") == 0);
	CHECK(rbe32(buf + 132) == 300 && buf[132 + 5] == 0x22 && strcmp((char *)buf + 132 + 8, "test/ro") == 0);
	CHECK(buf[4 + nfiles * 64] == 0xEE);				/* and not a byte more than was asked for */

	/* a file in two pieces: the position carries over; past its end it reads as zeros */
	memset(buf, 0xEE, 0x1000);
	CHECK(dma(SEL(0x22) | CTL_READ, 100, 0x10000) == 0);
	CHECK(dma(CTL_READ, 250, 0x10000 + 100) == 0);
	CHECK(memcmp(buf, ro_file, 300) == 0);
	for (unsigned i = 300; i < 350; i++)
		CHECK(buf[i] == 0);
	CHECK(buf[350] == 0xEE);
	/* a skip moves the position and nothing else */
	CHECK(dma(SEL(0x22) | CTL_SKIP, 290, 0) == 0);
	CHECK(dma(CTL_READ, 10, 0x10000) == 0 && memcmp(buf, ro_file + 290, 10) == 0);
	/* a selector nobody has reads as zeros, as on QEMU */
	memset(buf, 0xEE, 16);
	CHECK(dma(SEL(0x7777) | CTL_READ, 8, 0x10000) == 0 && buf[0] == 0 && buf[7] == 0 && buf[8] == 0xEE);
	/* a transfer that ends on the RAM's last byte */
	CHECK(dma(SEL(0x22) | CTL_READ, 300, RAM_LEN - 300) == 0 && memcmp(guest_ram + RAM_LEN - 300, ro_file, 300) == 0);

	/* the writable file: all of it, then in two halves */
	memcpy(buf, ramfb_new, 28);
	CHECK(dma(SEL(0x21) | CTL_WRITE, 28, 0x10000) == 0);
	CHECK(memcmp(ramfb_cfg, ramfb_new, 28) == 0);
	memset(buf, 0x11, 14);
	CHECK(dma(SEL(0x21) | CTL_WRITE, 14, 0x10000) == 0);
	memset(buf, 0x22, 14);
	CHECK(dma(CTL_WRITE, 14, 0x10000) == 0);
	for (unsigned i = 0; i < 28; i++)
		CHECK(ramfb_cfg[i] == (i < 14 ? 0x11 : 0x22));

	/* ---- what it must not do: refused, with the error bit, and nothing changed ---- */
	memset(buf, 0x33, 0x400);
	CHECK(dma(SEL(0x22) | CTL_WRITE, 16, 0x10000) == CTL_ERR);	/* a file that is not writable */
	CHECK(ro_file[0] == 1 && ro_file[15] == 15 * 7 + 1);
	CHECK(dma(SEL(0x0000) | CTL_WRITE, 4, 0x10000) == CTL_ERR);	/* an item that is not a file */
	CHECK(dma(SEL(0x21) | CTL_WRITE, 29, 0x10000) == CTL_ERR);	/* one byte more than the file holds */
	CHECK(dma(SEL(0x21) | CTL_SKIP, 1, 0) == 0);
	CHECK(dma(CTL_WRITE, 28, 0x10000) == CTL_ERR);			/* its whole length, from one byte in */
	CHECK(dma(SEL(0x21) | CTL_SKIP, 28, 0) == 0);
	CHECK(dma(CTL_WRITE, 1, 0x10000) == CTL_ERR);			/* from its end */
	for (unsigned i = 0; i < 28; i++)
		CHECK(ramfb_cfg[i] == (i < 14 ? 0x11 : 0x22));
	memcpy(full, guest_ram, RAM_LEN);
	CHECK(dma(SEL(0x22) | CTL_READ, 300, RAM_LEN - 299) == CTL_ERR);	/* one byte over the RAM's end */
	CHECK(dma(SEL(0x22) | CTL_READ, 300, RAM_LEN) == CTL_ERR);
	CHECK(dma(SEL(0x22) | CTL_READ, 0x80000000u, 0x10000) == CTL_ERR);	/* longer than the RAM */
	CHECK(dma(SEL(0x21) | CTL_WRITE, 28, RAM_LEN - 27) == CTL_ERR);
	CHECK(ram_untouched());

	/* ---- what a hostile guest does ---- */
	/* position + length: 0xFFFFFFF0 + 0x20 is 0x10 in 32 bits, which is inside a 28-byte file */
	CHECK(dma(SEL(0x21) | CTL_SKIP, 0xFFFFFFF0u, 0) == 0);
	CHECK(dma(CTL_WRITE, 0x20, 0x10000) == CTL_ERR);
	CHECK(dma(SEL(0x21) | CTL_SKIP, 0x1000, 0) == 0);
	CHECK(dma(CTL_WRITE, 0xFFFFF010u, 0x10000) == CTL_ERR);
	CHECK(dma(SEL(0x21) | CTL_SKIP, 0xFFFFFFFFu, 0) == 0);
	CHECK(dma(CTL_WRITE, 1, 0x10000) == CTL_ERR);
	CHECK(dma(CTL_READ, 4, 0x20000) == 0 && rbe32(guest_ram + 0x20000) == 0);	/* reading from there: zeros */
	memset(guest_ram + 0x20000, 0xEE, 4);
	/* address + length: a buffer that ends at 2^64, at 2^64 + 15, and one that starts in the RAM and is 2^64 long */
	CHECK(dma(SEL(0x22) | CTL_READ, 0x1000, 0ULL - 0x1000) == CTL_ERR);
	CHECK(dma(SEL(0x22) | CTL_READ, 0x20, ~0ULL - 0x10) == CTL_ERR);
	CHECK(dma(SEL(0x22) | CTL_READ, 0xFFFFFFFFu, 0ULL - 0xFFFFFFFFULL) == CTL_ERR);
	CHECK(dma(SEL(0x21) | CTL_WRITE, 28, 0ULL - 28) == CTL_ERR);
	CHECK(dma(SEL(0x21) | CTL_WRITE, 28, ~0ULL) == CTL_ERR);
	/* the control block itself out of reach: nothing to answer into, and nothing done */
	dma_at(~0ULL - 7);
	dma_at(0ULL - 16);
	dma_at(RAM_LEN - 15);
	dma_at(0xFFFFFFFFFFFFF000ULL);
	CHECK(ram_untouched());
	for (unsigned i = 0; i < 28; i++)
		CHECK(ramfb_cfg[i] == (i < 14 ? 0x11 : 0x22));
	for (unsigned i = 0; i < sizeof(ro_file); i++)
		CHECK(ro_file[i] == (uint8_t)(i * 7 + 1));

	/* ---- the table of files is full: one more is not published, and the last one does not turn writable ---- */
	{
		static uint8_t extra[4];

		while (fw_nfiles < FW_MAXFILES)
			fwcfg_add("test/fill", ro_file, 8);
		fwcfg_add_rw("test/one-too-many", extra, sizeof(extra));
		CHECK(fw_nfiles == FW_MAXFILES);
		memset(buf, 0x44, 8);
		CHECK(dma(SEL(0x20 + FW_MAXFILES - 1) | CTL_WRITE, 8, 0x10000) == CTL_ERR);
		CHECK(ro_file[0] == 1);
	}

	printf("[vmm-fwcfg-unit] %lu checks passed\n", checks);
	return 0;
}
