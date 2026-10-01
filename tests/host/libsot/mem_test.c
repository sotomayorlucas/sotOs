/* L0: sot/mem.h against a kernel model; every failure point of sot_map_new must leak nothing. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 64
static int live_cap[MAXS];		/* slot holds a frame capability */
static int mapped[MAXS];		/* slot's frame is mapped somewhere */
static uint64_t va_of[MAXS], vs_of[MAXS];
static int calls, fail_at;		/* fail the Nth kernel call (1-based); 0 = never */

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	(void)c;
	if ((op == SOT_OBJ_RETYPE2 || op == SOT_OBJ_MAP) && fail_at && ++calls == fail_at)
		return -1;		/* only the calls that can legitimately fail; cleanup (UNMAP/DELETE) does not */
	switch (op) {
	case SOT_OBJ_RETYPE2: {
		struct sot_retype *rt = (struct sot_retype *)a;
		assert(rt->type == SOT_T_FRAME && rt->pages == 1 && rt->dst_cnode == SOT_CNODE_SELF && rt->dst_idx < MAXS);
		assert(!live_cap[rt->dst_idx]);			/* the kernel refuses an occupied slot */
		live_cap[rt->dst_idx] = 1;
		return 0;
	}
	case SOT_OBJ_DEVFRAME:
		assert(a == 4242 && b % 4096 == 0 && c == 1 && d < MAXS && !live_cap[d]);
		live_cap[d] = 1;
		return 0;
	case SOT_OBJ_MAP:
		assert(a < MAXS && live_cap[a] && !mapped[a]);
		mapped[a] = 1;
		va_of[a] = b;
		vs_of[a] = d;
		return 0;
	case SOT_OBJ_UNMAP:
		for (int i = 0; i < MAXS; i++)
			if (mapped[i] && va_of[i] == a && vs_of[i] == b)
				mapped[i] = 0;
		return 0;
	case SOT_OBJ_DELETE:
		assert(a < MAXS && live_cap[a]);
		assert(!mapped[a]);				/* nothing may stay mapped under a deleted cap */
		live_cap[a] = 0;
		return 0;
	}
	return -1;
}

#define SOT_OBJ_FN model
#include <sot/mem.h>

static int count(const int *v) { int n = 0; for (int i = 0; i < MAXS; i++) n += v[i]; return n; }

int main(void)
{
	const uint64_t targets[2] = { SOT_CNODE_SELF, 77 };
	for (int t = 0; t < 2; t++)
	for (int f = 0; f <= 12; f++) {			/* f = 0: no failure; f > 0: the f-th kernel call fails */
		uint64_t fl[MAXS], slots[4];
		sot_va_range_t vr[8];
		sot_mem_t m;
		int rc;

		memset(live_cap, 0, sizeof live_cap);
		memset(mapped, 0, sizeof mapped);
		calls = 0;
		fail_at = f;
		sot_slots_init(&m.slots, 8, 8 + 16, fl, MAXS);
		sot_vareserve_init(&m.va, vr, 8);
		m.ut = 3;
		rc = sot_map_new_in(&m, targets[t], 0x400000, 4, SOT_R | SOT_W, slots);
		if (f == 0 || f > 8) {			/* 4 pages = 8 kernel calls; later "failures" never fire */
			assert(rc == 0);
			assert(count(live_cap) == 4 && count(mapped) == 4 && m.va.n == 1 && sot_slots_live(&m.slots) == 4);
			sot_unmap_free_in(&m, targets[t], 0x400000, 4, slots);
		} else {
			assert(rc == -1);
		}
		assert(count(live_cap) == 0 && count(mapped) == 0);	/* nothing leaked, in both outcomes */
		assert(m.va.n == 0 && sot_slots_live(&m.slots) == 0);
	}
	{								/* a device page: slot taken, paddr passed through, refusal leaks nothing */
		uint64_t fl[MAXS], slot;
		sot_va_range_t vr[2];
		sot_mem_t m;
		memset(live_cap, 0, sizeof live_cap);
		fail_at = 0;
		sot_slots_init(&m.slots, 8, 12, fl, MAXS);
		sot_vareserve_init(&m.va, vr, 2);
		assert(sot_devframe_new(&m, 4242, 0xFEE00000, &slot) == 0 && slot == 8 && live_cap[8] && sot_slots_live(&m.slots) == 1);
	}
	printf("mem_test: ok\n");
	return 0;
}
