/* L0: sot_elf_load against a kernel model that keeps page CONTENTS: the child must see the file bytes and zero elsewhere (bss), with the
 * segment's rights; any failure (RETYPE or MAP, 1st..Nth) must leave nothing behind. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 64
static uint8_t page[MAXS][4096];
static int live[MAXS], mapped[MAXS];
static uint64_t va_of[MAXS], vs_of[MAXS], rt_of[MAXS];
static int calls, fail_at;

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	if ((op == SOT_OBJ_RETYPE2 || op == SOT_OBJ_MAP) && fail_at && ++calls == fail_at)
		return -1;
	switch (op) {
	case SOT_OBJ_RETYPE2: {
		struct sot_retype *rt = (struct sot_retype *)a;
		assert(rt->dst_idx < MAXS && !live[rt->dst_idx]);
		live[rt->dst_idx] = 1;
		memset(page[rt->dst_idx], 0, 4096);		/* the kernel hands out zeroed pages */
		return 0;
	}
	case SOT_OBJ_MAP:
		assert(a < MAXS && live[a] && !mapped[a]);	/* one mapping at a time per capability */
		mapped[a] = 1; va_of[a] = b; rt_of[a] = c; vs_of[a] = d;
		return 0;
	case SOT_OBJ_UNMAP:
		for (int i = 0; i < MAXS; i++)
			if (mapped[i] && va_of[i] == a && vs_of[i] == b)
				mapped[i] = 0;
		return 0;
	case SOT_OBJ_DELETE:
		assert(live[a] && !mapped[a]);
		live[a] = 0;
		return 0;
	}
	return -1;
}

static uint8_t *
frame_ptr(uint64_t va)
{
	for (int i = 0; i < MAXS; i++)
		if (mapped[i] && va_of[i] == va && vs_of[i] == SOT_CNODE_SELF)
			return page[i];
	assert(!"scratch address is not mapped");
	return 0;
}

#define SOT_OBJ_FN model
#define SOT_FRAME_PTR(va) frame_ptr(va)
#include <sot/load.h>

static int count(const int *v) { int n = 0; for (int i = 0; i < MAXS; i++) n += v[i]; return n; }

static void p16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static void p32(uint8_t *p, uint32_t v) { p16(p, v); p16(p + 2, v >> 16); }
static void p64(uint8_t *p, uint64_t v) { p32(p, v); p32(p + 4, v >> 32); }

int main(void)
{
	uint8_t img[1024];
	struct sot_elf_plan pl;

	memset(img, 0, sizeof img);
	memcpy(img, "\x7f" "ELF", 4);
	img[4] = 2; img[5] = 1; img[6] = 1;
	p16(img + 16, 2); p16(img + 18, 62); p64(img + 24, 0x401010); p64(img + 32, 64); p16(img + 54, 56); p16(img + 56, 2);
	p32(img + 64, 1); p32(img + 68, 5); p64(img + 72, 0x100); p64(img + 80, 0x401000); p64(img + 96, 0x200); p64(img + 104, 0x200);
	p32(img + 120, 1); p32(img + 124, 6); p64(img + 128, 0x300); p64(img + 136, 0x402100); p64(img + 152, 0x80); p64(img + 160, 0x2000);
	for (int i = 0; i < 0x200; i++) img[0x100 + i] = 0xA0 + (i & 15);
	for (int i = 0; i < 0x80; i++) img[0x300 + i] = 0x50 + (i & 7);
	assert(sot_elf_parse(img, sizeof img, &pl) == 0);
	assert(pl.nseg == 2 && pl.seg[1].pages == 3);		/* 0x402100 + 0x2000 spans 3 pages: the in-page offset counts */

	for (int f = 0; f <= 14; f++) {				/* 4 pages = 8 injectable calls (RETYPE + child MAP each... plus scratch MAPs = 12) */
		uint64_t fl[MAXS], frames[8], fva[8], n, rc;
		sot_va_range_t mr[4], pr[4];
		sot_mem_t m;
		sot_proc_t p;

		memset(live, 0, sizeof live); memset(mapped, 0, sizeof mapped);
		calls = 0; fail_at = f;
		sot_slots_init(&m.slots, 10, 40, fl, MAXS);
		sot_vareserve_init(&m.va, mr, 4);
		m.ut = 0;
		p.vspace = 77;
		sot_vareserve_init(&p.va, pr, 4);
		rc = (uint64_t)sot_elf_load(&m, &p, img, &pl, 0x7000000, frames, fva, 8, &n);
		if (f == 0 || f > 12) {
			assert(rc == 0 && n == 4 && count(mapped) == 4 && count(live) == 4);
			for (int i = 0; i < 4; i++) {			/* the child's view: find the page mapped at each address */
				int found = 0;
				for (int j = 0; j < MAXS; j++)
					if (mapped[j] && vs_of[j] == 77 && va_of[j] == fva[i]) {
						found = 1;
						if (fva[i] == 0x401000) {
							assert(rt_of[j] == (SOT_R | SOT_X));
							assert(page[j][0] == 0xA0 && page[j][0x1ff] == 0xA0 + (0x1ff & 15) && page[j][0x200] == 0);
						} else {
							assert(rt_of[j] == (SOT_R | SOT_W));
							if (fva[i] == 0x402000) {
								assert(page[j][0xff] == 0 && page[j][0x100] == 0x50 && page[j][0x17f] == 0x50 + (0x7f & 7) && page[j][0x180] == 0);
							} else {
								for (int k = 0; k < 4096; k++)
									assert(page[j][k] == 0);	/* pure bss */
							}
						}
					}
				assert(found);
			}
			sot_elf_unload(&m, &p, &pl, frames, fva, n);
		} else {
			assert(rc == (uint64_t)-1 && n == 0);
		}
		assert(count(live) == 0 && count(mapped) == 0);
		assert(sot_slots_live(&m.slots) == 0 && p.va.n == 0 && m.va.n == 0);
	}
	{							/* more pages than the caller has room for */
		uint64_t fl[MAXS], frames[2], fva[2], n;
		sot_va_range_t mr[4], pr[4];
		sot_mem_t m;
		sot_proc_t p;

		memset(live, 0, sizeof live); memset(mapped, 0, sizeof mapped);
		fail_at = 0;
		sot_slots_init(&m.slots, 10, 40, fl, MAXS);
		sot_vareserve_init(&m.va, mr, 4);
		sot_vareserve_init(&p.va, pr, 4);
		p.vspace = 77;
		assert(sot_elf_load(&m, &p, img, &pl, 0x7000000, frames, fva, 2, &n) == -1 && count(live) == 0);
	}
	printf("load_test: ok\n");
	return 0;
}
