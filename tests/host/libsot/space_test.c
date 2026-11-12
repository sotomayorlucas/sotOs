/* L0: sot_space against a kernel model, fuzzed against a plain shadow map, with failure injection on MAP. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 1024
static int live[MAXS], mapped[MAXS];
static uint64_t va_of[MAXS], vs_of[MAXS], rt_of[MAXS];
static int fail_map;			/* fail the next MAP when > 0: counts down */

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	switch (op) {
	case SOT_OBJ_RETYPE2: {
		struct sot_retype *r = (struct sot_retype *)a;
		assert(!live[r->dst_idx]);
		live[r->dst_idx] = 1;
		return 0;
	}
	case SOT_OBJ_MAP:
		if (fail_map && --fail_map == 0)
			return -1;
		assert(a < MAXS && live[a]);
		if (c & SOT_MAP_REMAP) {			/* remap: the same frame, where it already is */
			assert(mapped[a] && va_of[a] == b && vs_of[a] == d);
			rt_of[a] = c & ~(uint64_t)SOT_MAP_REMAP;
			return 0;
		}
		assert(!mapped[a]);
		for (int i = 0; i < MAXS; i++)
			assert(!(mapped[i] && va_of[i] == b && vs_of[i] == d));
		mapped[a] = 1; va_of[a] = b; vs_of[a] = d; rt_of[a] = c;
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

#define SOT_OBJ_FN model
#include <sot/space.h>

int main(void)
{
	enum { NPAGES = 200, CAP = 512 };
	static struct sot_pg tab[CAP];
	static struct sot_pg small_tab[64];
	static sot_va_range_t vr[4];
	static uint64_t fl[MAXS];
	sot_space_t s;
	sot_mem_t m;
	int shadow[NPAGES];			/* -1 = unmapped, else the frame slot */
	uint32_t shadow_r[NPAGES];

	srand(11);
	for (int cfgi = 0; cfgi < 2; cfgi++)
	for (int round = 0; round < 300; round++) {
		struct sot_pg *T = cfgi ? small_tab : tab;
		size_t C = cfgi ? 64 : CAP;
		int NP = cfgi ? 100 : NPAGES;		/* the small table cannot hold them all: it fills, refuses, and churns tombstones */
		memset(live, 0, sizeof live); memset(mapped, 0, sizeof mapped);
		sot_space_init(&s, 77, T, C, vr, 4);
		sot_slots_init(&m.slots, 10, 10 + 600, fl, MAXS);
		sot_vareserve_init(&m.va, vr, 4);
		m.ut = 3;
		for (int i = 0; i < NPAGES; i++) shadow[i] = -1;
		for (int op = 0; op < 400; op++) {
			int pg = rand() % NP;
			uint64_t va = 0x10000000ULL + (uint64_t)pg * 4096;
			uint32_t r = (rand() & 1) ? (SOT_R | SOT_W) : SOT_R;
			uint64_t f;

			switch (rand() % 4) {
			case 0: {				/* new page, sometimes with the MAP failing */
				fail_map = (rand() % 5 == 0) ? 1 : 0;
				int rc = sot_space_new_page(&s, &m, va, r, &f);
				fail_map = 0;
				if (shadow[pg] >= 0) { assert(rc == -1); break; }
				if (rc == 0) { shadow[pg] = (int)f; shadow_r[pg] = r; }
				else assert(sot_space_find(&s, va) == 0);	/* a failure (injected, or a full table) leaves no record */
				break;
			}
			case 1:				/* unmap, then the frame is dropped like an munmap would */
				if (sot_space_unmap_page(&s, va, &f) == 0) {
					assert(shadow[pg] == (int)f);
					sot_frame_drop(&m, f);
					shadow[pg] = -1;
				} else assert(shadow[pg] < 0);
				break;
			case 2: {				/* mprotect */
				int rc = sot_space_protect_page(&s, va, r);
				assert((rc == 0) == (shadow[pg] >= 0));
				if (rc == 0) shadow_r[pg] = r;
				break;
			}
			default: {				/* lookup agrees */
				struct sot_pg *p = sot_space_find(&s, va);
				assert((p != 0) == (shadow[pg] >= 0));
				if (p) assert((int)p->frame == shadow[pg] && p->rights == shadow_r[pg]);
			}
			}
			assert((s.n + s.dead) * 4 <= s.cap * 3);			/* never fuller than 3/4, so a probe always ends */
			size_t nl = 0, nd = 0;
			for (size_t i = 0; i < s.cap; i++) { nl += s.tab[i].key != 0 && s.tab[i].key != SOT_PG_DEAD; nd += s.tab[i].key == SOT_PG_DEAD; }
			assert(nl == s.n && nd == s.dead);			/* the counters are the truth about the table */
		}
		int live_pages = 0;
		for (int i = 0; i < NP; i++) live_pages += shadow[i] >= 0;
		assert((int)s.n == live_pages);
		for (int i = 0; i < MAXS; i++)			/* the kernel's view matches ours: mapped exactly where recorded, with the recorded rights */
			if (mapped[i]) {
				struct sot_pg *p = sot_space_find(&s, va_of[i]);
				assert(p && p->frame == (uint64_t)i && vs_of[i] == 77 && rt_of[i] == p->rights);
			}
	}
	printf("space_test: ok\n");
	return 0;
}
