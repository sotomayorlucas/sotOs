#ifndef LUCAS_PAGE_CACHE_H
#define LUCAS_PAGE_CACHE_H
/* The page cache of shared file mappings, as a pure table (docs/architecture/04-mmap-compartido.md, step M1).
 *
 * Key: (session, inode, page number).  Value: an opaque frame identifier, how many mappings use the page, and whether it has to go
 * back to the file.  The session is part of the key because a cache page is shared state: two intruders in different sessions that map
 * the same path must not share memory.  Session 0 is the real system.
 *
 * No frames, no kernel, no allocation: the caller owns a struct page_cache and does everything this table only decides --
 * seeding a new page, writing a dirty one back, unmapping, freeing the frame.  Nothing here is wired to handlers_mem.c yet.
 *
 * The life of a page:
 *   page_cache_get     finds or makes the entry and counts one more mapping.  A new entry (*fresh) has no frame yet: the caller sets
 *                      e->frame and seeds it.  A full table is NULL (-ENOMEM to the mapper): mapped pages are never evicted.
 *   page_cache_ref     one more mapping of a page already held (fork: the child gets a copy of the capability, not of the page).
 *   page_cache_dirty   the page must be written back before it can go.
 *   page_cache_put     one mapping less.  At zero, a clean page leaves the table and its frame is handed back to be freed; a dirty
 *                      one stays, held by nobody, until page_cache_written says it reached the file.
 *   page_cache_truncate  the pages past a new end of file leave the table at once, mapped or not: the caller unmaps each from every
 *                      space that has it (the SIGBUS path) and frees the frame.  Their contents are not written back.
 */
#include <stdint.h>
#include <stddef.h>

#ifndef PAGE_CACHE_N
#define PAGE_CACHE_N		2048		/* entries: 8 MiB of 4 KiB pages */
#endif
#define PAGE_CACHE_BUCKETS	(PAGE_CACHE_N / 2)

struct page_cache_ent {
	uint64_t ino, frame;
	uint32_t session, page, refs;
	uint16_t next;				/* 1 + index of the next entry in the bucket, or in the free list; 0 ends it */
	uint8_t used, dirty;
};

struct page_cache {
	struct page_cache_ent e[PAGE_CACHE_N];
	uint16_t bucket[PAGE_CACHE_BUCKETS], free;
	uint32_t used;
};

enum { PAGE_CACHE_KEPT = 0, PAGE_CACHE_FREED = 1, PAGE_CACHE_WRITEBACK = 2, PAGE_CACHE_ERR = -1 };

/* a page that left the table in a truncate: its frame, and how many mappings still had it */
struct page_cache_gone {
	uint64_t frame;
	uint32_t page, refs;
};

static inline void
page_cache_init(struct page_cache *pc)
{
	for (unsigned i = 0; i < PAGE_CACHE_BUCKETS; i++)
		pc->bucket[i] = 0;
	for (unsigned i = 0; i < PAGE_CACHE_N; i++) {
		pc->e[i].used = 0;
		pc->e[i].next = (uint16_t)(i + 1 < PAGE_CACHE_N ? i + 2 : 0);
	}
	pc->free = 1;
	pc->used = 0;
}

static inline unsigned
page_cache_hash_(uint32_t session, uint64_t ino, uint32_t page)
{
	uint64_t h = ino * 0x9E3779B97F4A7C15ULL ^ ((uint64_t)session << 32 | page) * 0xC2B2AE3D27D4EB4FULL;

	return (unsigned)((h ^ h >> 29) % PAGE_CACHE_BUCKETS);
}

/* the entry of a page, or NULL; counts nothing */
static inline struct page_cache_ent *
page_cache_find(struct page_cache *pc, uint32_t session, uint64_t ino, uint32_t page)
{
	for (unsigned i = pc->bucket[page_cache_hash_(session, ino, page)]; i; i = pc->e[i - 1].next) {
		struct page_cache_ent *e = &pc->e[i - 1];

		if (e->ino == ino && e->page == page && e->session == session)
			return e;
	}
	return NULL;
}

/* out of the table and onto the free list; the caller has already taken what it needs from it */
static inline void
page_cache_unlink_(struct page_cache *pc, struct page_cache_ent *e)
{
	uint16_t *link = &pc->bucket[page_cache_hash_(e->session, e->ino, e->page)], me = (uint16_t)(e - pc->e + 1);

	while (*link && *link != me)
		link = &pc->e[*link - 1].next;
	if (*link != me)
		return;
	*link = e->next;
	e->used = 0;
	e->next = pc->free;
	pc->free = me;
	pc->used--;
}

static inline int
page_cache_ref(struct page_cache_ent *e)
{
	if (!e || !e->used || e->refs == UINT32_MAX)
		return PAGE_CACHE_ERR;
	e->refs++;
	return PAGE_CACHE_KEPT;
}

static inline struct page_cache_ent *
page_cache_get(struct page_cache *pc, uint32_t session, uint64_t ino, uint32_t page, int *fresh)
{
	struct page_cache_ent *e = page_cache_find(pc, session, ino, page);
	unsigned b;

	if (fresh)
		*fresh = 0;
	if (e)
		return page_cache_ref(e) == PAGE_CACHE_KEPT ? e : NULL;
	if (!pc->free)
		return NULL;
	e = &pc->e[pc->free - 1];
	pc->free = e->next;
	b = page_cache_hash_(session, ino, page);
	e->ino = ino;
	e->session = session;
	e->page = page;
	e->frame = 0;
	e->refs = 1;
	e->dirty = 0;
	e->used = 1;
	e->next = pc->bucket[b];
	pc->bucket[b] = (uint16_t)(e - pc->e + 1);
	pc->used++;
	if (fresh)
		*fresh = 1;
	return e;
}

static inline void
page_cache_dirty(struct page_cache_ent *e)
{
	if (e && e->used)
		e->dirty = 1;
}

/* one mapping less.  PAGE_CACHE_FREED: the entry is gone and *frame is the caller's to free.  PAGE_CACHE_WRITEBACK: nobody maps it and
 * it is dirty; write it, then page_cache_written. */
static inline int
page_cache_put(struct page_cache *pc, struct page_cache_ent *e, uint64_t *frame)
{
	if (!e || !e->used || e->refs == 0)
		return PAGE_CACHE_ERR;
#ifndef MUT_PC_PUT_NO_DEC
	e->refs--;
#endif
	if (e->refs)
		return PAGE_CACHE_KEPT;
	if (e->dirty)
		return PAGE_CACHE_WRITEBACK;
	if (frame)
		*frame = e->frame;
	page_cache_unlink_(pc, e);
	return PAGE_CACHE_FREED;
}

/* the page reached the file (msync, or after a PAGE_CACHE_WRITEBACK): it is clean, and if nobody maps it, it goes */
static inline int
page_cache_written(struct page_cache *pc, struct page_cache_ent *e, uint64_t *frame)
{
	if (!e || !e->used)
		return PAGE_CACHE_ERR;
	e->dirty = 0;
	if (e->refs)
		return PAGE_CACHE_KEPT;
	if (frame)
		*frame = e->frame;
	page_cache_unlink_(pc, e);
	return PAGE_CACHE_FREED;
}

/* the dirty pages of an inode: up to max of them into out; returns how many there are in all */
static inline unsigned
page_cache_list_dirty(struct page_cache *pc, uint32_t session, uint64_t ino, struct page_cache_ent **out, unsigned max)
{
	unsigned n = 0;

	for (unsigned i = 0; i < PAGE_CACHE_N; i++) {
		struct page_cache_ent *e = &pc->e[i];

		if (!e->used || !e->dirty || e->ino != ino || e->session != session)
			continue;
		if (n < max && out)
			out[n] = e;
		n++;
	}
	return n;
}

/* the file now ends before page first_gone: up to max of the pages from there on leave the table, dirty or not, mapped or not, and are
 * described in out for the caller to unmap and free.  Returns how many left; call again while it returns max. */
static inline unsigned
page_cache_truncate(struct page_cache *pc, uint32_t session, uint64_t ino, uint32_t first_gone, struct page_cache_gone *out, unsigned max)
{
	unsigned n = 0;

	for (unsigned i = 0; i < PAGE_CACHE_N && n < max; i++) {
		struct page_cache_ent *e = &pc->e[i];

		if (!e->used || e->ino != ino || e->session != session || e->page < first_gone)
			continue;
		out[n].frame = e->frame;
		out[n].page = e->page;
		out[n].refs = e->refs;
		n++;
#ifndef MUT_PC_TRUNC_KEEPS
		page_cache_unlink_(pc, e);
#endif
	}
	return n;
}

#endif
