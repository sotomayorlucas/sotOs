/* Host unit · the page cache of shared mappings as a pure table (include/lucas/page_cache.h; design step M1).
 *
 * Direct cases for each rule of a page's life, and then a long random run checked operation by operation against a model that is a
 * plain array searched from the start.  -DMUT_PC_PUT_NO_DEC (a put that does not count down) and -DMUT_PC_TRUNC_KEEPS (a truncate
 * that reports the pages but leaves them in the table) must each make it die. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define PAGE_CACHE_N 64					/* small, so that "full" and bucket collisions are easy to reach */
#include <lucas/page_cache.h>

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[page-cache-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static struct page_cache pc;

/* the model: every live page, in no order */
static struct { uint64_t ino, frame; uint32_t session, page, refs; int dirty, used; } model[PAGE_CACHE_N];

static int
model_find(uint32_t s, uint64_t ino, uint32_t page)
{
	for (int i = 0; i < PAGE_CACHE_N; i++)
		if (model[i].used && model[i].ino == ino && model[i].page == page && model[i].session == s)
			return i;
	return -1;
}

static uint32_t rnd_state = 0x5071C0DE;
static uint32_t rnd(void) { rnd_state ^= rnd_state << 13; rnd_state ^= rnd_state >> 17; rnd_state ^= rnd_state << 5; return rnd_state; }

static void
same_as_model(void)
{
	unsigned live = 0;

	for (int i = 0; i < PAGE_CACHE_N; i++) {
		struct page_cache_ent *e;

		if (!model[i].used)
			continue;
		live++;
		e = page_cache_find(&pc, model[i].session, model[i].ino, model[i].page);
		CHECK(e && e->refs == model[i].refs && e->dirty == model[i].dirty && e->frame == model[i].frame);
	}
	CHECK(pc.used == live);
}

int
main(void)
{
	struct page_cache_ent *a, *b, *list[PAGE_CACHE_N];
	struct page_cache_gone gone[PAGE_CACHE_N];
	uint64_t frame = 0;
	int fresh;

	/* find, get, put: a clean page leaves when its last mapping does, and hands its frame back */
	page_cache_init(&pc);
	CHECK(page_cache_find(&pc, 0, 7, 3) == NULL && pc.used == 0);
	a = page_cache_get(&pc, 0, 7, 3, &fresh);
	CHECK(a && fresh && a->refs == 1 && !a->dirty && pc.used == 1);
	a->frame = 0xF00D;
	CHECK(page_cache_find(&pc, 0, 7, 3) == a && a->refs == 1);		/* a look does not count as a mapping */
	b = page_cache_get(&pc, 0, 7, 3, &fresh);
	CHECK(b == a && !fresh && a->refs == 2);				/* the second mapper shares the first one's page */
	CHECK(page_cache_ref(a) == PAGE_CACHE_KEPT && a->refs == 3);		/* fork */
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_KEPT && a->refs == 2 && frame == 0);
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_KEPT && a->refs == 1);
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_FREED && frame == 0xF00D);
	CHECK(pc.used == 0 && page_cache_find(&pc, 0, 7, 3) == NULL);
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_ERR);		/* an entry that is gone cannot be put again */
	CHECK(page_cache_ref(a) == PAGE_CACHE_ERR && page_cache_written(&pc, a, &frame) == PAGE_CACHE_ERR);
	CHECK(page_cache_put(&pc, NULL, &frame) == PAGE_CACHE_ERR);

	/* the key is all three: another session, inode or page is another page */
	a = page_cache_get(&pc, 0, 7, 3, &fresh);
	CHECK(page_cache_get(&pc, 1, 7, 3, &fresh) != a && fresh);		/* two sessions do not share memory */
	CHECK(page_cache_get(&pc, 0, 8, 3, &fresh) != a && fresh);
	CHECK(page_cache_get(&pc, 0, 7, 4, &fresh) != a && fresh);
	CHECK(pc.used == 4 && a->refs == 1);

	/* a dirty page outlives its last mapping until it is written; written while mapped, it stays */
	page_cache_init(&pc);
	a = page_cache_get(&pc, 0, 9, 0, &fresh);
	a->frame = 0xAA;
	page_cache_dirty(a);
	frame = 0;
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_WRITEBACK && frame == 0 && pc.used == 1);
	CHECK(page_cache_find(&pc, 0, 9, 0) == a && a->refs == 0);
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_ERR);		/* nobody holds it: there is nothing to put */
	b = page_cache_get(&pc, 0, 9, 0, &fresh);				/* mapped again before the write: the same page, not a fresh one */
	CHECK(b == a && !fresh && a->refs == 1 && a->dirty);
	CHECK(page_cache_written(&pc, a, &frame) == PAGE_CACHE_KEPT && !a->dirty && pc.used == 1);	/* msync */
	page_cache_dirty(a);
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_WRITEBACK);
	CHECK(page_cache_written(&pc, a, &frame) == PAGE_CACHE_FREED && frame == 0xAA && pc.used == 0);

	/* the dirty pages of one inode, and only of it; the count is the whole of them even when the list is short */
	page_cache_init(&pc);
	for (uint32_t p = 0; p < 10; p++) {
		a = page_cache_get(&pc, 0, 5, p, &fresh);
		if (p % 2)
			page_cache_dirty(a);
	}
	page_cache_dirty(page_cache_get(&pc, 0, 6, 1, &fresh));
	page_cache_dirty(page_cache_get(&pc, 2, 5, 1, &fresh));
	CHECK(page_cache_list_dirty(&pc, 0, 5, list, PAGE_CACHE_N) == 5);
	for (unsigned i = 0; i < 5; i++)
		CHECK(list[i]->ino == 5 && list[i]->session == 0 && list[i]->page % 2 == 1 && list[i]->dirty);
	list[2] = NULL;
	CHECK(page_cache_list_dirty(&pc, 0, 5, list, 2) == 5 && list[2] == NULL);
	CHECK(page_cache_list_dirty(&pc, 0, 99, list, PAGE_CACHE_N) == 0);

	/* truncate: the pages from the new end on leave at once, mapped and dirty included; the ones before it, and other files, stay */
	CHECK(page_cache_truncate(&pc, 0, 5, 4, gone, PAGE_CACHE_N) == 6);
	for (unsigned i = 0; i < 6; i++)
		CHECK(gone[i].page >= 4 && gone[i].refs == 1);
	for (uint32_t p = 0; p < 10; p++)
		CHECK((page_cache_find(&pc, 0, 5, p) != NULL) == (p < 4));
	CHECK(pc.used == 6 && page_cache_find(&pc, 0, 6, 1) && page_cache_find(&pc, 2, 5, 1));
	CHECK(page_cache_list_dirty(&pc, 0, 5, list, PAGE_CACHE_N) == 2);
	CHECK(page_cache_truncate(&pc, 0, 5, 4, gone, PAGE_CACHE_N) == 0);	/* again: nothing left to detach */
	CHECK(page_cache_truncate(&pc, 0, 5, 0, gone, 3) == 3);			/* a short buffer: three now, the rest on the next call */
	CHECK(page_cache_truncate(&pc, 0, 5, 0, gone, 3) == 1 && pc.used == 2);

	/* full: no page is evicted to make room, the mapper is refused; a page already there can still be shared */
	page_cache_init(&pc);
	for (uint32_t p = 0; p < PAGE_CACHE_N; p++)
		CHECK(page_cache_get(&pc, 0, 1, p, &fresh) && fresh);
	CHECK(page_cache_get(&pc, 0, 1, PAGE_CACHE_N, &fresh) == NULL && !fresh && pc.used == PAGE_CACHE_N);
	CHECK(page_cache_get(&pc, 0, 1, 5, &fresh) && !fresh);
	a = page_cache_find(&pc, 0, 1, 9);
	CHECK(page_cache_put(&pc, a, &frame) == PAGE_CACHE_FREED);		/* one leaves, one fits */
	CHECK(page_cache_get(&pc, 0, 1, PAGE_CACHE_N, &fresh) && fresh);
	a = page_cache_find(&pc, 0, 1, 5);					/* the count cannot wrap */
	a->refs = UINT32_MAX;
	CHECK(page_cache_ref(a) == PAGE_CACHE_ERR && page_cache_get(&pc, 0, 1, 5, &fresh) == NULL && a->refs == UINT32_MAX);

	/* a long random run against the model: few inodes and pages, so that every path is taken many times */
	page_cache_init(&pc);
	for (unsigned step = 0; step < 200000; step++) {
		uint32_t s = rnd() % 2, page = rnd() % 12;
		uint64_t ino = 1 + rnd() % 4;
		int m = model_find(s, ino, page);
		struct page_cache_ent *e = page_cache_find(&pc, s, ino, page);
		unsigned op = rnd() % 16;

		CHECK((e != NULL) == (m >= 0));
		if (op < 6) {							/* map */
			struct page_cache_ent *g = page_cache_get(&pc, s, ino, page, &fresh);

			if (m >= 0) {
				CHECK(g == e && !fresh);
				model[m].refs++;
			} else {
				int slot = -1;

				for (int i = 0; i < PAGE_CACHE_N && slot < 0; i++)
					if (!model[i].used)
						slot = i;
				CHECK((g != NULL) == (slot >= 0));
				if (g) {
					CHECK(fresh);
					g->frame = 0x1000 + step;
					model[slot].used = 1; model[slot].ino = ino; model[slot].session = s; model[slot].page = page;
					model[slot].refs = 1; model[slot].dirty = 0; model[slot].frame = g->frame;
				}
			}
		} else if (op < 11 && e) {					/* unmap */
			int r = page_cache_put(&pc, e, &frame);

			if (model[m].refs == 0) {
				CHECK(r == PAGE_CACHE_ERR);
			} else if (--model[m].refs) {
				CHECK(r == PAGE_CACHE_KEPT);
			} else if (model[m].dirty) {
				CHECK(r == PAGE_CACHE_WRITEBACK);
			} else {
				CHECK(r == PAGE_CACHE_FREED && frame == model[m].frame);
				model[m].used = 0;
			}
		} else if (op < 13 && e) {					/* a write through the mapping */
			page_cache_dirty(e);
			model[m].dirty = 1;
		} else if (op < 15 && e) {					/* it reached the file */
			int r = page_cache_written(&pc, e, &frame);

			model[m].dirty = 0;
			if (model[m].refs) {
				CHECK(r == PAGE_CACHE_KEPT);
			} else {
				CHECK(r == PAGE_CACHE_FREED && frame == model[m].frame);
				model[m].used = 0;
			}
		} else if (op == 15 && rnd() % 8 == 0) {			/* the file shrinks */
			unsigned want = 0, got = page_cache_truncate(&pc, s, ino, page, gone, PAGE_CACHE_N), ndirty = 0;

			for (int i = 0; i < PAGE_CACHE_N; i++)
				if (model[i].used && model[i].ino == ino && model[i].session == s && model[i].page >= page) {
					unsigned k;

					for (k = 0; k < got && !(gone[k].page == model[i].page && gone[k].frame == model[i].frame && gone[k].refs == model[i].refs); k++)
						;
					CHECK(k < got);
					model[i].used = 0;
					want++;
				}
			CHECK(got == want);
			for (int i = 0; i < PAGE_CACHE_N; i++)
				ndirty += model[i].used && model[i].dirty && model[i].ino == ino && model[i].session == s;
			CHECK(page_cache_list_dirty(&pc, s, ino, NULL, 0) == ndirty);
		}
		if (step % 64 == 0)
			same_as_model();
	}
	same_as_model();

	printf("[page-cache-unit] %lu checks passed\n", checks);
	return 0;
}
