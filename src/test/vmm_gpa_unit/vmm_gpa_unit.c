/* Host unit · the monitor's check of a range the guest names (sotkernel/root/vmm_gpa.h), the function behind gpa_ptr().
 *
 * The RAM and the ROM are two heap blocks of exactly their size: under ASan a pointer one byte outside either is a crash, so every
 * pointer the lookup returns is touched at its first and last byte.  Three kinds of input:
 *
 *   the edges         the last byte, one past it, a range that ends exactly at the end, an empty range at the end;
 *   sums that wrap    an address within n of 2^64 -- gpa + n is then a small number, the one the old check compared;
 *   200 000 at random around the edges and around 2^64, each against the same question asked in 128 bits.
 *
 * -DMUT_GPA_SUM_WRAPS (the check as it was: gpa + n <= size) must make it die. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vmm_gpa.h"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-gpa-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

#define RAM_LEN		0x300000ULL			/* 3 MiB of RAM from 0 */
#define ROM_AT		0xFFFC0000ULL			/* a 256 KiB ROM that ends at 4 GiB */
#define ROM_LEN		0x40000ULL
static uint8_t *ram_p, *rom_p;

static uint64_t seed = 0x9E3779B97F4A7C15ULL;
static uint64_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }

/* the same question, asked where nothing can wrap */
static int
model(uint64_t at, uint64_t n, uint64_t base, uint64_t len)
{
	return at >= base && (unsigned __int128)at + n <= (unsigned __int128)base + len;
}

static uint8_t *
look(uint64_t gpa, uint64_t n, int rom)
{
	uint8_t *p = gpa_lookup(gpa, n, ram_p, RAM_LEN, rom ? rom_p : 0, ROM_AT, ROM_LEN);
	int in_ram = model(gpa, n, 0, RAM_LEN), in_rom = rom && model(gpa, n, ROM_AT, ROM_LEN);

	CHECK((p != 0) == (in_ram || in_rom));
	if (p && in_ram)
		CHECK(p == ram_p + gpa);
	if (p && !in_ram)
		CHECK(p == rom_p + (gpa - ROM_AT));
	if (p && n) {						/* what a device does next: use all n bytes */
		volatile uint8_t a = p[0], b = p[n - 1];

		(void)a; (void)b;
		p[0] ^= 0; p[n - 1] ^= 0;
	}
	return p;
}

int
main(void)
{
	static const uint64_t edge[] = { 0, 1, 0xFFF, 0x1000, RAM_LEN - 1, RAM_LEN, RAM_LEN + 1, ROM_AT - 1, ROM_AT, ROM_AT + 1,
		ROM_AT + ROM_LEN - 1, ROM_AT + ROM_LEN, ROM_AT + ROM_LEN + 1, 1ULL << 52, 1ULL << 63, ~0ULL - 0x1000, ~0ULL - 1, ~0ULL };
	static const uint64_t size[] = { 0, 1, 2, 8, 16, 0x80, 0x1000, 0x10000, ROM_LEN, ROM_LEN + 1, RAM_LEN - 1, RAM_LEN, RAM_LEN + 1,
		0x400000, 0xFFFFFFFFULL, 1ULL << 32, 1ULL << 63, ~0ULL - 0x1000, ~0ULL };
	const unsigned ne = sizeof(edge) / sizeof(edge[0]), ns = sizeof(size) / sizeof(size[0]);

	ram_p = malloc(RAM_LEN);
	rom_p = malloc(ROM_LEN);
	CHECK(ram_p && rom_p);
	memset(ram_p, 0, RAM_LEN);
	memset(rom_p, 0, ROM_LEN);

	/* the edges, said one by one */
	CHECK(look(0, RAM_LEN, 0) == ram_p);				/* all of it */
	CHECK(look(RAM_LEN - 1, 1, 0) == ram_p + RAM_LEN - 1);		/* its last byte */
	CHECK(look(RAM_LEN - 1, 2, 0) == 0);				/* one byte over */
	CHECK(look(RAM_LEN, 1, 0) == 0);
	CHECK(look(RAM_LEN, 0, 0) == ram_p + RAM_LEN);			/* nothing, at the end: a pointer nobody may use, as before */
	CHECK(look(0, RAM_LEN + 1, 0) == 0);
	CHECK(look(ROM_AT, 16, 0) == 0);				/* no ROM, no ROM range */
	CHECK(look(ROM_AT, ROM_LEN, 1) == rom_p);
	CHECK(look(ROM_AT + ROM_LEN - 16, 16, 1) == rom_p + ROM_LEN - 16);
	CHECK(look(ROM_AT + ROM_LEN - 16, 17, 1) == 0);			/* over 4 GiB */
	CHECK(look(ROM_AT - 1, 2, 1) == 0);				/* straddling its start */
	CHECK(look(RAM_LEN - 8, ROM_AT, 1) == 0);			/* from the RAM into the ROM, across the hole between them */

	/* sums that wrap: what a guest writes into a descriptor to get a pointer below the RAM */
	CHECK(look(~0ULL, 16, 1) == 0);					/* gpa + n = 15 */
	CHECK(look(~0ULL - 0xFFF, 0x1000, 1) == 0);			/* gpa + n = 0 */
	CHECK(look(0ULL - 0x400000, 0x400000, 1) == 0);			/* an AHCI PRDT entry's largest buffer, ending at 2^64 */
	CHECK(look(0ULL - 0xFFFFFFFFULL, 0xFFFFFFFFULL, 1) == 0);	/* a fw_cfg DMA transfer's largest length */
	CHECK(look(0x1000, ~0ULL, 1) == 0);				/* and the other way: a length near 2^64 */
	CHECK(look(ROM_AT + 0x100, 0ULL - 0x80, 1) == 0);		/* inside the ROM, the sum wraps to just below where it started */
	CHECK(look(~0ULL - 15, 0x90000000ULL, 1) == 0);			/* the sum lands between the RAM's end and the ROM's */

	for (unsigned i = 0; i < ne; i++)
		for (unsigned j = 0; j < ns; j++) {
			look(edge[i], size[j], 0);
			look(edge[i], size[j], 1);
			look(edge[i] - size[j], size[j], 1);		/* ends exactly at the edge, from wherever that starts */
		}

	for (unsigned k = 0; k < 200000; k++) {
		uint64_t r = rnd(), at = edge[r % ne] + (int64_t)(rnd() % 0x2001) - 0x1000, n;

		switch ((r >> 8) % 4) {
		case 0: n = rnd() % 0x2000; break;
		case 1: n = size[(r >> 16) % ns] + (int64_t)(rnd() % 33) - 16; break;
		case 2: n = 0ULL - at + (int64_t)(rnd() % 65) - 32; break;	/* at + n around 2^64 */
		default: n = rnd(); break;
		}
		look(at, n, (int)(r >> 40) & 1);
	}

	/* span_in on its own, as the fw_cfg file uses it: a position the guest moved, a length it chose, 32 bits each */
	CHECK(span_in(0, 28, 0, 28) && !span_in(1, 28, 0, 28) && span_in(28, 0, 0, 28) && !span_in(29, 0, 0, 28));
	CHECK(!span_in(0xFFFFFFF0u, 0x20, 0, 28));			/* in 32 bits this pair sums to 0x10 */
	CHECK(!span_in(0x1000, 0xFFFFF010u, 0, 28));

	printf("[vmm-gpa-unit] %lu checks passed\n", checks);
	return 0;
}
