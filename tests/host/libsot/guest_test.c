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
	sot_space_init(&g->own, 77, tab, 128, vr, 4);
	g->space = &g->own;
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
	assert(sot_guest_pages(&g, 0x400000, 3, SOT_R | SOT_W) == 0 && g.fresh == 3 && g.space->n == 3);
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
			assert(g.space->n == 0 && count(mapped) == 0 && sot_slots_live(&g.mem.slots) == (uint64_t)g.nrecycle);
			assert(count(live) == g.nrecycle);			/* only frames parked on the recycle list remain */
		} else {
			assert(g.space->n == 5);
		}
	}
	/* write/read across a page boundary, and an ELF loaded into the guest */
	setup(&g);
	assert(sot_guest_pages(&g, 0x400000, 3, SOT_R | SOT_W) == 0);
	{
		uint8_t out[6000], back[6000];
		for (int i = 0; i < 6000; i++) out[i] = (uint8_t)(i * 7 + 1);
		assert(sot_guest_write(&g, 0x400f00, out, sizeof out, 0x7000000) == 0);
		assert(sot_guest_read(&g, 0x400f00, back, sizeof back, 0x7000000) == 0 && memcmp(out, back, sizeof out) == 0);
		assert(*guest_ptr(77, 0x400f00) == out[0] && *guest_ptr(77, 0x401000) == out[0x100]);
		assert(sot_guest_write(&g, 0x402f00, out, 400, 0x7000000) == -1);		/* runs past the last mapped page */
		for (int i = 0; i < MAXS; i++) assert(!(mapped[i] && vs_of[i] == SOT_CNODE_SELF));	/* no window left, even after the failure */
	}
	{
		static uint8_t img[1024];
		struct sot_elf_plan pl;
		setup(&g);
		memcpy(img, "\x7f" "ELF", 4);
		img[4] = 2; img[5] = 1; img[6] = 1; img[16] = 2; img[18] = 62; img[24] = 0x10; img[25] = 0x10; img[26] = 0x40; img[32] = 64; img[54] = 56; img[56] = 2;
		img[64] = 1; img[68] = 5; img[72] = 0x00; img[73] = 0x01; img[80] = 0x00; img[81] = 0x10; img[82] = 0x40; img[96] = 0x20; img[104] = 0x20;
		img[120] = 1; img[124] = 6; img[128] = 0x40; img[129] = 0x01; img[136] = 0x00; img[137] = 0x20; img[138] = 0x40; img[152] = 0x10; img[160] = 0x00; img[161] = 0x20;
		for (int i = 0; i < 0x20; i++) img[0x100 + i] = 0xC0 + i;
		for (int i = 0; i < 0x10; i++) img[0x140 + i] = 0x50 + i;
		assert(sot_elf_parse(img, sizeof img, &pl) == 0);
		assert(sot_guest_elf_load(&g, img, &pl, 0x7000000) == 0);
		assert(g.space->n == 3 && *guest_ptr(77, 0x401000) == 0xC0 && *guest_ptr(77, 0x40101f) == 0xDF && *guest_ptr(77, 0x401020) == 0);
		assert(*guest_ptr(77, 0x402000) == 0x50 && *guest_ptr(77, 0x40200f) == 0x5f && *guest_ptr(77, 0x402010) == 0);
		assert(sot_vareserve_find(&g.space->va, 0x401800)->rights == (SOT_R | SOT_X) && sot_vareserve_find(&g.space->va, 0x402000)->rights == (SOT_R | SOT_W));
		/* failure at every kernel call of a fresh load: nothing may remain */
		for (int f = 1; f <= 24; f++) {
			setup(&g);
			fail_at = f;
			int rc = sot_guest_elf_load(&g, img, &pl, 0x7000000);
			fail_at = 0;
			if (rc != 0) assert(g.space->n == 0 && g.space->va.n == 0 && count(mapped) == 0);
			if (rc != 0)					/* a frame parked on the recycle list is handed out as "zeroed": it must be, whatever the load had written */
				for (int i = 0; i < g.nrecycle; i++)
					for (int k = 0; k < 4096; k++)
						assert(pg[pgi[g.recycle[i]]][k] == 0);
		}
	}
	printf("guest_test: ok\n");
	return 0;
}
