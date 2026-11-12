/* bootalloc.c -- see bootalloc.h.  Bounds are physical; the pointers it returns add BOOT_VIRT_OFFSET. */
#include <stdint.h>

#include "bootalloc.h"
#include "kassert.h"
#include "overflow.h"

static uint64_t ba_cur, ba_end;
static int ba_frozen;

void
bootalloc_init(uint64_t base, uint64_t end)
{
	KASSERT(!ba_frozen);
	KASSERT(base < end);
	ba_cur = base;
	ba_end = end;
}

void *
boot_alloc(uint64_t size, uint64_t align)
{
	uint64_t start, stop;
	uint8_t *p;

	KASSERT(!ba_frozen);
	KASSERT(size != 0);
	KASSERT(!ck_align_up(ba_cur, align, &start));
	KASSERT(!ck_add(start, size, &stop));
	KASSERT(stop <= ba_end);
	ba_cur = stop;
	p = (uint8_t *)(start + BOOT_VIRT_OFFSET);
	for (uint64_t i = 0; i < size; i++)
		p[i] = 0;
	return p;
}

void
boot_handoff(void)
{
	ba_frozen = 1;
}

int
boot_frozen(void)
{
	return ba_frozen;
}

uint64_t
bootalloc_mark(void)
{
	return ba_cur;
}
