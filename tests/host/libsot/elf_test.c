/* L0: sot_elf_parse on a good image, targeted hostile ones, and a mutation fuzz under ASan (reads must stay inside the buffer). */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sot/elf.h>

static void p16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static void p32(uint8_t *p, uint32_t v) { p16(p, v); p16(p + 2, v >> 16); }
static void p64(uint8_t *p, uint64_t v) { p32(p, v); p32(p + 4, v >> 32); }

#define IMG 1024
static void
good(uint8_t *b)
{
	memset(b, 0, IMG);
	memcpy(b, "\x7f" "ELF", 4);
	b[4] = 2; b[5] = 1; b[6] = 1;
	p16(b + 16, 2); p16(b + 18, 62);
	p64(b + 24, 0x401010);				/* entry */
	p64(b + 32, 64);				/* phoff */
	p16(b + 54, 56); p16(b + 56, 2);
	/* text: RX at 0x401000, 0x200 bytes from file offset 0x100 */
	p32(b + 64, 1); p32(b + 68, 5); p64(b + 72, 0x100); p64(b + 80, 0x401000); p64(b + 96, 0x200); p64(b + 104, 0x200);
	/* data: RW at 0x402000, 0x80 file bytes, 0x3000 in memory (bss) */
	p32(b + 120, 1); p32(b + 124, 6); p64(b + 128, 0x300); p64(b + 136, 0x402000); p64(b + 152, 0x80); p64(b + 160, 0x3000);
}

int main(void)
{
	uint8_t b[IMG], c[IMG];
	struct sot_elf_plan pl;

	good(b);
	assert(sot_elf_parse(b, IMG, &pl) == 0 && pl.nseg == 2 && pl.entry == 0x401010);
	assert(pl.seg[0].va == 0x401000 && pl.seg[0].pages == 1 && pl.seg[0].rights == 5);
	assert(pl.seg[1].va == 0x402000 && pl.seg[1].pages == 3 && pl.seg[1].rights == 3 && pl.seg[1].filesz == 0x80);

	memcpy(c, b, IMG); p32(c + 68, 7);					assert(sot_elf_parse(c, IMG, &pl) == -1);	/* W+X */
	memcpy(c, b, IMG); p64(c + 24, 0x402000);				assert(sot_elf_parse(c, IMG, &pl) == -1);	/* entry in data */
	memcpy(c, b, IMG); p64(c + 104, 0x100);				assert(sot_elf_parse(c, IMG, &pl) == -1);	/* filesz > memsz */
	memcpy(c, b, IMG); p64(c + 72, IMG - 0x10);				assert(sot_elf_parse(c, IMG, &pl) == -1);	/* file bytes past the image */
	memcpy(c, b, IMG); p64(c + 72, ~0ULL - 4);				assert(sot_elf_parse(c, IMG, &pl) == -1);	/* offset overflow */
	memcpy(c, b, IMG); p64(c + 80, SOT_ELF_USER_TOP - 0x100);		assert(sot_elf_parse(c, IMG, &pl) == -1);	/* into kernel space */
	memcpy(c, b, IMG); p64(c + 136, 0x401800);				assert(sot_elf_parse(c, IMG, &pl) == -1);	/* shares a page */
	memcpy(c, b, IMG); p64(c + 32, IMG);					assert(sot_elf_parse(c, IMG, &pl) == -1);	/* phdrs past the end */
	memcpy(c, b, IMG); p16(c + 56, 0);					assert(sot_elf_parse(c, IMG, &pl) == -1);	/* no phdrs */
	memcpy(c, b, IMG); p64(c + 160, 1ULL << 40);				assert(sot_elf_parse(c, IMG, &pl) == -1);	/* 1 TiB of bss */
	memcpy(c, b, IMG); p16(c + 16, 3);					assert(sot_elf_parse(c, IMG, &pl) == -1);	/* ET_DYN */
	for (size_t n = 0; n < 64; n++)						assert(sot_elf_parse(b, n, &pl) == -1);	/* truncated headers */

	int accepted = 0;
	srand(7);
	for (int it = 0; it < 200000; it++) {					/* mutate, parse an exact-size heap copy so ASan sees overreads */
		size_t n = (rand() % 8 == 0) ? (size_t)(1 + rand() % (IMG - 1)) : IMG;
		uint8_t *h = malloc(n);
		memcpy(h, b, n);
		for (int k = 0, m = 1 + rand() % 4; k < m; k++)
			h[(rand() & 1 ? (size_t)rand() % (n < 176 ? n : 176) : (size_t)rand() % n)] = (uint8_t)rand();
		if (sot_elf_parse(h, n, &pl) == 0) {				/* anything accepted must honour its own promises */
			accepted++;
			assert(pl.nseg >= 1 && pl.nseg <= SOT_ELF_MAXSEG);
			for (unsigned i = 0; i < pl.nseg; i++) {
				assert(pl.seg[i].off + pl.seg[i].filesz <= n);
				assert(pl.seg[i].va + pl.seg[i].pages * SOT_ELF_PAGE <= SOT_ELF_USER_TOP);
				assert((pl.seg[i].rights & 6) != 6);				/* never W+X */
				assert(pl.seg[i].filesz <= pl.seg[i].pages * SOT_ELF_PAGE);
			}
		}
		free(h);
	}
	printf("elf_test: ok (%d mutants accepted)\n", accepted);
	return 0;
}
