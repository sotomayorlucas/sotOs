/* Host unit · the monitor's IDE channels and their ATAPI CD-ROM (sotkernel/root/vmm_ide.c).  No guest, no kernel.
 *
 * vmm_ide.c is compiled INTO this file behind a vmm.h that is this file's.  The disc is a heap block of exactly its size behind the disk
 * layer's contract (what does not fit is refused whole, and counted: the model is meant never to ask), and the transfer buffer is the
 * model's own, so under ASan a byte outside either is a crash.
 *
 *   what a BIOS and a driver do   find the drive by its signature and IDENTIFY PACKET, find nothing on the other three places, send a
 *                                 packet by programmed I/O and take the data in DRQ blocks of at most the byte count they asked for, with
 *                                 16 and 32-bit reads; INQUIRY, READ CAPACITY, TOC and reads of one sector to more than the transfer
 *                                 buffer holds, each compared with the disc;
 *   what a failed command says    a read past the end is refused before the disk is asked, and REQUEST SENSE then says why; an unreadable
 *                                 sector, also in the middle of a long read;
 *   what a hostile guest does     60000 random accesses to every port, with every command byte.
 *
 * What it found in the model, fixed with it: REQUEST SENSE cleared the reason before answering, so the guest was told "no sense" after
 * every error; GET EVENT STATUS, MODE SENSE and GET CONFIGURATION sent more than the allocation length; with an odd byte count each
 * block after the first arrived one byte off; a READ(12) of 4 GiB or more wrapped and ended early with no error.
 *
 * -DMUT_IDE_SENSE_LOST, -DMUT_IDE_ALLOC_IGNORED, -DMUT_IDE_ODD_LIMIT, -DMUT_IDE_COUNT_WRAPS (the four as they were), -DMUT_IDE_NO_LBA_BOUND
 * and -DMUT_IDE_WINDOW_STALE (a long read is not refilled) must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#define CD_SECTS 700u				/* 2048-byte sectors: more than twice the model's transfer buffer */
static uint8_t *cd;
static uint64_t cd_claims = CD_SECTS * 2048ULL;	/* what blk_bytes() says: the capacity test needs a bigger disc than it is worth allocating */
static unsigned long asked_beyond, irqs[2];
static int irq_level[2];
static uint64_t bad512 = ~0ULL;			/* a 512-byte sector that cannot be read */

static void ioapic_irq(unsigned gsi, int level) { if (level && !irq_level[gsi - 14]) irqs[gsi - 14]++; irq_level[gsi - 14] = level; }
static uint64_t blk_bytes(void) { return cd_claims; }
static int
blk_read(uint64_t lba512, void *dst, unsigned nsect)
{
	if (lba512 > CD_SECTS * 4ULL || nsect > CD_SECTS * 4ULL - lba512) {
		asked_beyond++;
		return -1;
	}
	if (bad512 >= lba512 && bad512 < lba512 + nsect)
		return -2;
	memcpy(dst, cd + lba512 * 512, (size_t)nsect * 512);
	return 0;
}

void ide_init(int have_cd);
int ide_io_in(uint32_t port, uint32_t size, uint32_t *v);
int ide_io_out(uint32_t port, uint32_t size, uint32_t v);
#include "../../../sotkernel/root/vmm_ide.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-ide-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

/* ---- the host's side of the wire */
enum { DATA = 0x1F0, ERR, NSECT, SECTN, LCYL, HCYL, DEV, CMD, CTL = 0x3F6 };
static uint32_t in(uint32_t p, unsigned size) { uint32_t v = 0xDEADBEEF; CHECK(ide_io_in(p, size, &v)); return v; }
static void out(uint32_t p, uint32_t v) { CHECK(ide_io_out(p, 1, v)); }

/* a packet command; its data goes to buf.  Returns the bytes taken, or -(0x100 | error register) when it ends in error */
static long
packet(const uint8_t *cdb, unsigned limit, unsigned width, uint8_t *buf, size_t room)
{
	size_t got = 0;
	int odd = 0;

	out(DEV, 0xA0);
	out(LCYL, limit & 0xFF);
	out(HCYL, limit >> 8);
	out(CMD, 0xA0);
	CHECK((in(CTL, 1) & (ST_DRQ | ST_BSY | ST_ERR)) == ST_DRQ && in(NSECT, 1) == 1);	/* it wants the command */
	for (unsigned i = 0; i < 12; i += 2)
		CHECK(ide_io_out(DATA, 2, cdb[i] | (uint32_t)cdb[i + 1] << 8));
	for (;;) {
		uint32_t st = in(CMD, 1), n;

		if (st & ST_ERR) { CHECK((st & ST_DRQ) == 0); return -(long)(0x100 | in(ERR, 1)); }
		if (!(st & ST_DRQ)) { CHECK(in(NSECT, 1) == 3); return (long)got; }
		CHECK(in(NSECT, 1) == 2);
		n = in(LCYL, 1) | in(HCYL, 1) << 8;
		CHECK(n > 0 && n <= (limit ? limit : 0xFFFE));
		CHECK(!odd);						/* only the last block may have an odd length (ATA/ATAPI, byte count) */
		odd = n & 1;
		CHECK(got + n <= room);
		for (uint32_t k = 0; k < n; k += width) {
			uint32_t v = in(DATA, width);

			for (unsigned b = 0; b < width && k + b < n; b++)
				buf[got++] = (uint8_t)(v >> (8 * b));
		}
	}
}

static uint8_t *big;					/* room for the longest read */
#define BIG (CD_SECTS * 2048UL)

static long
rd(uint32_t lba, uint32_t cnt, unsigned limit, unsigned width, int twelve)
{
	uint8_t c[12] = { twelve ? 0xA8 : 0x28, 0, (uint8_t)(lba >> 24), (uint8_t)(lba >> 16), (uint8_t)(lba >> 8), (uint8_t)lba };

	if (twelve) { c[6] = (uint8_t)(cnt >> 24); c[7] = (uint8_t)(cnt >> 16); c[8] = (uint8_t)(cnt >> 8); c[9] = (uint8_t)cnt; }
	else { c[7] = (uint8_t)(cnt >> 8); c[8] = (uint8_t)cnt; }
	return packet(c, limit, width, big, BIG);
}

/* what REQUEST SENSE says: key << 8 | additional code */
static unsigned
sense(void)
{
	uint8_t c[12] = { 0x03, 0, 0, 0, 18 }, s[18];

	CHECK(packet(c, 0xFFFE, 2, s, sizeof s) == 18 && s[0] == 0x70 && s[7] == 10);
	return (unsigned)s[2] << 8 | s[12];
}

static void
t_find(void)
{
	/* the drive answers to its signature after a reset, and to IDENTIFY PACKET; plain IDENTIFY is aborted with the signature */
	out(CTL, 4); out(CTL, 0);
	out(DEV, 0xA0);
	CHECK(in(NSECT, 1) == 1 && in(SECTN, 1) == 1 && in(LCYL, 1) == 0x14 && in(HCYL, 1) == 0xEB);
	out(CMD, 0xEC);
	CHECK((in(CMD, 1) & ST_ERR) && in(ERR, 1) == 4 && in(LCYL, 1) == 0x14 && in(HCYL, 1) == 0xEB);
	out(CMD, 0xA1);
	CHECK(in(CMD, 1) & ST_DRQ);
	uint16_t id[256];
	for (unsigned i = 0; i < 256; i++) id[i] = (uint16_t)in(DATA, 2);
	CHECK(!(in(CMD, 1) & ST_DRQ));
	CHECK((id[0] & 0xC000) == 0x8000 && ((id[0] >> 8) & 31) == 5 && (id[0] & 3) == 0);	/* ATAPI, CD-ROM, 12-byte packets */
	CHECK((id[27] >> 8) == 'S' && (id[27] & 0xFF) == 'O');					/* the model name, a character per half */
	/* nothing on the slave nor on the second channel: the echo test of a BIOS reads zeros, and a command is not answered */
	const struct { uint32_t base; uint8_t dev; } none[] = { { 0x1F0, 0xB0 }, { 0x170, 0xA0 }, { 0x170, 0xB0 } };
	for (unsigned i = 0; i < 3; i++) {
		out(none[i].base + 6, none[i].dev);
		out(none[i].base + 2, 0x55); out(none[i].base + 3, 0xAA);
		CHECK(in(none[i].base + 2, 1) == 0 && in(none[i].base + 3, 1) == 0 && in(none[i].base + 7, 1) == 0);
		out(none[i].base + 7, 0xA1);
		CHECK(in(none[i].base + 7, 1) == 0 && in(none[i].base, 2) == 0);
	}
	uint32_t v;
	CHECK(ide_io_in(0x1EF, 1, &v) == 0 && ide_io_in(0x1F8, 1, &v) == 0 && ide_io_out(0x3F7, 1, 0) == 0);	/* not its ports */
}

static void
t_small(void)
{
	uint8_t inq[12] = { 0x12, 0, 0, 0, 36 }, cap[12] = { 0x25 }, toc[12] = { 0x43 }, b[64];

	CHECK(packet(inq, 0xFFFE, 2, b, sizeof b) == 36 && b[0] == 5 && b[1] == 0x80);
	inq[4] = 5;
	CHECK(packet(inq, 0xFFFE, 2, b, sizeof b) == 5);			/* no more than it was given room for */
	CHECK(packet(cap, 8, 4, b, sizeof b) == 8);
	CHECK(((uint32_t)b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]) == CD_SECTS - 1 && b[6] == 8 && b[7] == 0);
	toc[8] = 20;
	CHECK(packet(toc, 0xFFFE, 2, b, sizeof b) == 20 && b[2] == 1 && b[14] == 0xAA);
	CHECK(((uint32_t)b[16] << 24 | b[17] << 16 | b[18] << 8 | b[19]) == CD_SECTS);
	/* the three that answer a header: the allocation length is a limit for them too */
	const struct { uint8_t op; } hdr[] = { { 0x4A }, { 0x5A }, { 0x46 } };
	for (unsigned i = 0; i < 3; i++)
		for (unsigned room = 0; room <= 16; room += 2) {
			uint8_t c[12] = { hdr[i].op, 1 };

			c[8] = (uint8_t)room;
			CHECK(packet(c, 0xFFFE, 2, b, sizeof b) == (long)(room < 8 ? room : 8));
		}
	uint8_t odd[12] = { 0x5B };
	CHECK(packet(odd, 0xFFFE, 2, b, sizeof b) == -(0x100 | 0x50) && sense() == 0x520);	/* an operation it does not know */
}

static void
t_reads(void)
{
	static const uint32_t cnts[] = { 1, 2, 31, 32, 33, 255, 256, 257, 600, CD_SECTS };	/* the buffer holds 256 */
	static const unsigned limits[] = { 2048, 0xFFFE, 0, 512, 4096, 0xFFFF, 2047, 6 };

	for (unsigned i = 0; i < sizeof cnts / sizeof cnts[0]; i++)
		for (unsigned l = 0; l < sizeof limits / sizeof limits[0]; l++) {
			const uint32_t cnt = cnts[i], lba = (CD_SECTS - cnt) / 2;

			if (limits[l] == 6 && cnt > 2) continue;		/* slow, and says nothing new */
			memset(big, 0x5A, BIG);
			CHECK(rd(lba, cnt, limits[l], l & 1 ? 4 : 2, l & 1) == (long)(cnt * 2048));
			CHECK(memcmp(big, cd + lba * 2048UL, cnt * 2048UL) == 0);
		}
	CHECK(rd(5, 0, 0xFFFE, 2, 0) == 0);					/* zero blocks is not an error, nor data */
	const unsigned long before = irqs[0];
	CHECK(rd(3, 4, 2048, 2, 0) == 8192);
	CHECK(irqs[0] == before + 5);						/* one per block and one for the end */
}

static void
t_errors(void)
{
	CHECK(rd(CD_SECTS, 1, 2048, 2, 0) == -(0x100 | 0x50) && sense() == 0x521);		/* past the end: which, and why */
	CHECK(sense() == 0);									/* said once */
	CHECK(rd(CD_SECTS - 1, 2, 2048, 2, 1) == -(0x100 | 0x50) && sense() == 0x521);
	CHECK(rd(0xFFFFFFFF, 0xFFFFFFFF, 2048, 2, 1) == -(0x100 | 0x50) && sense() == 0x521);
	CHECK(rd(CD_SECTS - 1, 1, 2048, 2, 0) == 2048);						/* and the last one is readable */
	bad512 = 40 * 4 + 2;
	CHECK(rd(40, 1, 2048, 2, 0) == -(0x100 | 0x30) && sense() == 0x311);			/* a scratch */
	CHECK(rd(41, 1, 2048, 2, 0) == 2048 && sense() == 0);					/* any other command forgets it */
	bad512 = 500 * 4;									/* and in the middle of a read that is served in windows */
	CHECK(rd(100, 500, 0xFFFE, 2, 0) == -(0x100 | 0x30) && sense() == 0x311);
	bad512 = ~0ULL;
	/* a count of bytes that does not fit in 32 bits, on a disc that claims to be that big */
	cd_claims = 0x300000ULL * 2048;
	ide_init(1);
	CHECK(rd(0, 0x200001, 2048, 2, 1) == -(0x100 | 0x50) && sense() == 0x524);
	cd_claims = CD_SECTS * 2048ULL;
	ide_init(1);
	CHECK(asked_beyond == 0);
}

static uint32_t rng = 1;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

static void
t_hostile(void)
{
	static const uint8_t ops[] = { 0x28, 0xA8, 0x43, 0x03, 0x12, 0x25, 0x46, 0x4A, 0x5A, 0x00, 0xFF };

	for (unsigned i = 0; i < 60000; i++) {
		const uint32_t base = rnd() % 5 ? 0x1F0 : 0x170, reg = rnd() % 8, v = rnd();
		uint32_t t;

		if (rnd() % 3 == 0) (void)ide_io_in(base + reg, 1u << rnd() % 3, &t);
		else if (rnd() % 4) (void)ide_io_out(base + reg, reg ? 1 : 1u << rnd() % 3, reg == 7 && rnd() % 2 ? 0xA0 : v);
		else {									/* a whole packet with random fields */
			(void)ide_io_out(0x1F6, 1, 0xA0); (void)ide_io_out(0x1F7, 1, 0xA0);
			(void)ide_io_out(0x1F0, 4, (v & 0xFFFFFF00) | ops[rnd() % sizeof ops]);
			(void)ide_io_out(0x1F0, 4, rnd() % 2 ? rnd() % 0x400 << 24 : rnd());
			(void)ide_io_out(0x1F0, 4, rnd());
			for (unsigned k = rnd() % 2000; k; k--) (void)ide_io_in(0x1F0, 4, &t);
		}
	}
	/* and it still works */
	out(CTL, 4); out(CTL, 0);
	CHECK(rd(7, 3, 2048, 2, 0) == 6144 && memcmp(big, cd + 7 * 2048, 6144) == 0);
}

int
main(void)
{
	cd = malloc(CD_SECTS * 2048UL); big = malloc(BIG);
	for (unsigned long i = 0; i < CD_SECTS * 2048UL; i++) cd[i] = (uint8_t)(i * 2654435761u >> 21 ^ i >> 11);
	ide_init(1);
	t_find(); t_small(); t_reads(); t_errors(); t_hostile();
	printf("[vmm-ide-unit] PASS: %lu checks\n", checks);
	free(cd); free(big);
	return 0;
}
