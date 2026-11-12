/* L0: sot_proc_create all-or-nothing (a failure at the 1st, 2nd or 3rd object leaves nothing), and sot_proc_start's arguments. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 64
static int live[MAXS];
static int calls, fail_at;
static struct sot_tcb_cfg last_cfg;
static int resumed;

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	(void)b; (void)c; (void)d;
	if (op == SOT_OBJ_RETYPE2 && fail_at && ++calls == fail_at)
		return -1;
	switch (op) {
	case SOT_OBJ_RETYPE2: {
		struct sot_retype *rt = (struct sot_retype *)a;
		assert(rt->dst_cnode == SOT_CNODE_SELF && rt->dst_idx < MAXS && !live[rt->dst_idx]);
		assert(rt->type == SOT_T_CNODE || rt->type == SOT_T_VSPACE || rt->type == SOT_T_TCB);
		live[rt->dst_idx] = 1;
		return 0;
	}
	case SOT_OBJ_DELETE:
		assert(a < MAXS && live[a]);
		live[a] = 0;
		return 0;
	case SOT_OBJ_TCB_CONFIGURE:
		last_cfg = *(struct sot_tcb_cfg *)b;
		return 0;
	case SOT_OBJ_TCB_RESUME:
		resumed = 1;
		return 0;
	}
	return -1;
}

#define SOT_OBJ_FN model
#include <sot/proc.h>

static int count(void) { int n = 0; for (int i = 0; i < MAXS; i++) n += live[i]; return n; }

int main(void)
{
	for (int f = 0; f <= 4; f++) {			/* 3 injectable calls; f = 4 never fires */
		uint64_t fl[MAXS];
		sot_va_range_t pr[4], mr[4];
		sot_mem_t m;
		sot_proc_t p;
		int rc;

		memset(live, 0, sizeof live);
		calls = 0; fail_at = f; resumed = 0;
		sot_slots_init(&m.slots, 10, 30, fl, MAXS);
		sot_vareserve_init(&m.va, mr, 4);
		m.ut = 3;
		rc = sot_proc_create(&m, &p, 12, pr, 4);
		if (f == 0 || f == 4) {
			assert(rc == 0 && count() == 3 && p.cnode && p.vspace && p.tcb);
			assert(p.cnode != p.vspace && p.vspace != p.tcb && p.cnode != p.tcb);
			assert(sot_proc_start(&p, 0x400000, 0x7ffffff000ULL, 10, 3) == 0 && resumed);
			assert(last_cfg.cnode == p.cnode && last_cfg.vspace == p.vspace && last_cfg.entry == 0x400000 && last_cfg.fault == 3);
			assert(last_cfg.mask == SOT_CFG_ALL && last_cfg.prio == 10 && last_cfg.sp == 0x7ffffff000ULL);
			sot_proc_destroy(&m, &p);
		} else {
			assert(rc == -1 && !resumed);
		}
		assert(count() == 0 && sot_slots_live(&m.slots) == 0);
	}
	printf("proc_create_test: ok\n");
	return 0;
}
