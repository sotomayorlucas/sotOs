/* L0: sot_proc_map_frames against a kernel model; a failure at any COPY/MAP must leak nothing and leave OUR frames alone. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 64
static int live_cap[MAXS], mapped[MAXS];
static uint64_t va_of[MAXS], vs_of[MAXS], rights_of[MAXS];
static int calls, fail_at;

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	if ((op == SOT_OBJ_COPY || op == SOT_OBJ_MAP) && fail_at && ++calls == fail_at)
		return -1;
	switch (op) {
	case SOT_OBJ_COPY:
		assert(a < MAXS && live_cap[a] && b < MAXS && !live_cap[b]);
		live_cap[b] = 1;
		rights_of[b] = c;		/* the derived capability carries the mask */
		(void)d;
		return 0;
	case SOT_OBJ_MAP:
		assert(a < MAXS && live_cap[a] && !mapped[a]);
		assert((c & ~rights_of[a]) == 0);	/* never more rights than the capability has */
		mapped[a] = 1; va_of[a] = b; vs_of[a] = d;
		return 0;
	case SOT_OBJ_UNMAP:
		for (int i = 0; i < MAXS; i++)
			if (mapped[i] && va_of[i] == a && vs_of[i] == b)
				mapped[i] = 0;
		return 0;
	case SOT_OBJ_DELETE:
		assert(a < MAXS && live_cap[a] && !mapped[a]);
		live_cap[a] = 0;
		return 0;
	}
	return -1;
}

#define SOT_OBJ_FN model
#include <sot/proc.h>

static int count(const int *v) { int n = 0; for (int i = 0; i < MAXS; i++) n += v[i]; return n; }

int main(void)
{
	for (int f = 0; f <= 10; f++) {		/* 3 frames = 6 injectable calls (COPY, MAP each) */
		uint64_t fl[MAXS], out[3], frames[3] = { 1, 2, 3 };
		sot_va_range_t mr[4], pr[4];
		sot_mem_t m;
		sot_proc_t p;
		int rc;

		memset(live_cap, 0, sizeof live_cap);
		memset(mapped, 0, sizeof mapped);
		live_cap[1] = live_cap[2] = live_cap[3] = 1;	/* our own frames */
		for (int i = 1; i <= 3; i++)
			rights_of[i] = SOT_R | SOT_W;
		calls = 0;
		fail_at = f;
		sot_slots_init(&m.slots, 10, 20, fl, MAXS);
		sot_vareserve_init(&m.va, mr, 4);
		m.ut = 0;
		p.vspace = 77;
		sot_vareserve_init(&p.va, pr, 4);
		rc = sot_proc_map_frames(&m, &p, 0x600000, frames, 3, SOT_R, out);
		if (f == 0 || f > 6) {
			assert(rc == 0);
			assert(count(mapped) == 3 && sot_slots_live(&m.slots) == 3 && p.va.n == 1);
			sot_proc_unmap_frames(&m, &p, 0x600000, 3, out);
		} else {
			assert(rc == -1);
		}
		assert(count(mapped) == 0);
		assert(count(live_cap) == 3 && live_cap[1] && live_cap[2] && live_cap[3]);	/* OUR frames survive, nothing else does */
		assert(sot_slots_live(&m.slots) == 0 && p.va.n == 0);
	}
	printf("proc_test: ok\n");
	return 0;
}
