/* L0: sot_guest on a content-keeping kernel model: pages are zero, recycling zeroes, peeks see exactly the guest's bytes, failures leak nothing. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 2048
#define NPG 600
static uint8_t pg[NPG][4096];
static int npg;
static int live[MAXS], pgi[MAXS], mapped[MAXS];
static uint64_t va_of[MAXS], vs_of[MAXS];
static int calls, fail_at;

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	if ((op == SOT_OBJ_RETYPE2 || op == SOT_OBJ_MAP || op == SOT_OBJ_COPY) && fail_at && ++calls == fail_at)
		return -1;
	switch (op) {
	case SOT_OBJ_RETYPE2: {
		struct sot_retype *r = (struct sot_retype *)a;
		assert(!live[r->dst_idx] && npg < NPG);
		live[r->dst_idx] = 1; pgi[r->dst_idx] = npg;
		memset(pg[npg++], 0, 4096);			/* a fresh frame is zero */
		return 0;
	}
	case SOT_OBJ_COPY:
		assert(live[a] && !live[b]);
		live[b] = 1; pgi[b] = pgi[a];
		(void)c; (void)d;
		return 0;
	case SOT_OBJ_MAP:
		assert(live[a] && !mapped[a]);
		for (int i = 0; i < MAXS; i++)
			assert(!(mapped[i] && va_of[i] == b && vs_of[i] == d));
		mapped[a] = 1; va_of[a] = b; vs_of[a] = d;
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
frame_ptr(uint64_t va)				/* what OUR space has at va */
{
	for (int i = 0; i < MAXS; i++)
		if (mapped[i] && va_of[i] == va && vs_of[i] == SOT_CNODE_SELF)
			return pg[pgi[i]];
	assert(!"nothing of ours at that address");
	return 0;
}
static uint8_t *guest_ptr(uint64_t vs, uint64_t va)	/* what the guest has at va */
{
	for (int i = 0; i < MAXS; i++)
		if (mapped[i] && va_of[i] == (va & ~4095ULL) && vs_of[i] == vs)
			return pg[pgi[i]] + (va & 4095);
	return 0;
}

#define SOT_OBJ_FN model
#define SOT_FRAME_PTR(va) frame_ptr(va)
#include <sot/guest.h>

static int count(const int *v) { int n = 0; for (int i = 0; i < MAXS; i++) n += v[i]; return n; }

static struct sot_pg tab[128];
static sot_va_range_t vr[4], mvr[4];
static uint64_t fl[MAXS];

static void setup(sot_guest_t *g)
{
	memset(live, 0, sizeof live); memset(mapped, 0, sizeof mapped);
	npg = 0; calls = 0; fail_at = 0;
	g->nrecycle = 0; g->fresh = g->reused = 0;
	sot_space_init(&g->space, 77, tab, 128, vr, 4);
	sot_slots_init(&g->mem.slots, 10, 10 + 1500, fl, MAXS);
	sot_vareserve_init(&g->mem.va, mvr, 4);
	g->mem.ut = 3;
}

int main(void)
{
	static sot_guest_t g;
	uint64_t tmp[8], np;
	uint8_t *p;

	setup(&g);
	assert(sot_guest_pages(&g, 0x400000, 3, SOT_R | SOT_W) == 0 && g.fresh == 3 && g.space.n == 3);
	assert(*guest_ptr(77, 0x400000) == 0);			/* zero pages */
	/* peek: write through orch's window, the guest sees it across the page boundary */
	assert(sot_guest_peek(&g, 0x400ff0, 0x30, 0x7000000, tmp, &np, &p) == 0 && np == 2);
	for (int i = 0; i < 0x30; i++) p[i] = (uint8_t)(0xA0 + i);
	sot_guest_unpeek(&g, 0x7000000, tmp, np);
	assert(*guest_ptr(77, 0x400ff0) == 0xA0 && *guest_ptr(77, 0x401000) == 0xA0 + 0x10 && *guest_ptr(77, 0x40101f) == 0xA0 + 0x2f);
	for (int i = 0; i < MAXS; i++) assert(!(mapped[i] && vs_of[i] == SOT_CNODE_SELF));	/* no window left mapped */
	assert(sot_guest_peek(&g, 0x500000, 16, 0x7000000, tmp, &np, &p) == -1);			/* an unmapped page cannot be peeked */
	/* munmap with zeroing, then the frame comes back clean through the recycle list */
	assert(sot_guest_unmap(&g, 0x400000, 0x7000000) == 0 && g.nrecycle == 1);
	for (int i = 0; i < MAXS; i++) assert(!(mapped[i] && vs_of[i] == SOT_CNODE_SELF));	/* the zeroing window was taken down again */
	assert(sot_guest_page(&g, 0x600000, SOT_R | SOT_W) == 0 && g.reused == 1 && g.nrecycle == 0);
	for (int k = 0; k < 4096; k++)
		assert(guest_ptr(77, 0x600000)[k] == 0);				/* the recycled page is entirely zero: the old bytes are gone */
	/* all-or-nothing runs: fail the Nth kernel call of a 5-page run and nothing may be left over */
	for (int f = 1; f <= 12; f++) {
		setup(&g);
		fail_at = f;
		int rc = sot_guest_pages(&g, 0x800000, 5, SOT_R | SOT_W);
		fail_at = 0;
		if (rc == -1) {
			assert(g.space.n == 0 && count(mapped) == 0 && sot_slots_live(&g.mem.slots) == (uint64_t)g.nrecycle);
			assert(count(live) == g.nrecycle);			/* only frames parked on the recycle list remain */
		} else {
			assert(g.space.n == 5);
		}
	}
	printf("guest_test: ok\n");
	return 0;
}
