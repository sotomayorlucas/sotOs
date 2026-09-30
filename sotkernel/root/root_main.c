/*
 * root_main.c -- the first user program.  It proves the boot path (ELF with W^X segments, boot info, ring 3) and then
 * exercises the kernel object calls with hostile intent: zero on reuse, stale capabilities, W^X, revocation that
 * must also tear down mappings, an orphaned derivation chain.  Any failed check ends the task with exit code 1.
 */
#include <sot.h>

#define VA(n)	(0x0000008040000000ULL + (uint64_t)(n) * 0x100000)
#define UT	SOT_ROOT_UNTYPED_SLOT

static unsigned checks;

static void
fail(const char *what, int64_t got)
{
	sot_puts("root: CHECK FAILED: ");
	sot_puts(what);
	sot_puts(" got ");
	sot_puthex((uint64_t)got);
	sot_puts("\n");
	sot_exit(1);
}

static void
eq(const char *what, int64_t got, int64_t want)
{
	checks++;
	if (got != want)
		fail(what, got);
}

static int64_t
arena(uint64_t dst, uint64_t pages)
{
	return sot_obj(SOT_OBJ_ARENA, UT, pages, dst, 0);
}

static int64_t
frame(uint64_t arena_slot, uint64_t pages, uint64_t dst)
{
	return sot_obj(SOT_OBJ_RETYPE, arena_slot, SOT_T_FRAME, pages, dst);
}

static int64_t
map(uint64_t slot, uint64_t va, uint64_t rights)
{
	return sot_obj(SOT_OBJ_MAP, slot, va, rights, 0);
}

static int64_t info(uint64_t slot) { return sot_obj(SOT_OBJ_INFO, slot, 0, 0, 0); }

static void
fill(volatile uint8_t *p, uint64_t n, uint8_t v)
{
	for (uint64_t i = 0; i < n; i++)
		p[i] = v;
}

static uint64_t
count_nonzero(const volatile uint8_t *p, uint64_t n)
{
	uint64_t c = 0;

	for (uint64_t i = 0; i < n; i++)
		c += p[i] != 0;
	return c;
}

static void
objects(void)
{
	volatile uint8_t *a = (volatile uint8_t *)VA(0), *b = (volatile uint8_t *)VA(1);

	/* the basics: an arena, a frame, a mapping that reads back what was written */
	eq("arena", arena(2, 4), 1);
	eq("retype frame", frame(2, 2, 3), 0);
	eq("frame info: type and rights", info(3), SOT_T_FRAME | 7 << 8);
	eq("map rw", map(3, VA(0), SOT_R | SOT_W), 0);
	eq("fresh frame is all zero (2 pages)", (int64_t)count_nonzero(a, 8192), 0);
	fill(a, 8192, 0xAA);

	/* W^X, rights, overlap, alignment, kernel addresses, bad slots */
	eq("W+X refused", map(3, VA(1), SOT_R | SOT_W | SOT_X), -SOT_EINVAL);
	eq("overlap refused", map(3, VA(0) + 4096, SOT_R), -SOT_EEXIST);
	eq("unaligned refused", map(3, VA(1) + 8, SOT_R), -SOT_EINVAL);
	eq("kernel address refused", map(3, 0x1000, SOT_R), -SOT_EINVAL);
	eq("no rights refused", map(3, VA(1), 0), -SOT_EINVAL);
	eq("bad slot", map(1000, VA(1), SOT_R), -SOT_EINVAL);
	eq("empty slot", map(40, VA(1), SOT_R), -SOT_EINVAL);
	eq("garbage operation", sot_obj(99, 0, 0, 0, 0), -SOT_EINVAL);
	eq("arena too big for the pool", arena(4, 100000), -SOT_ENOMEM);
	eq("retype into a used slot", frame(2, 1, 3), -SOT_EINVAL);
	eq("retype of an unbacked type", sot_obj(SOT_OBJ_RETYPE, 2, SOT_T_TCB, 1, 5), -SOT_EINVAL);

	/* a read-only copy cannot be mapped writable; it sees the same memory */
	eq("copy read-only", sot_obj(SOT_OBJ_COPY, 3, 5, SOT_R, 0), 0);
	eq("read-only copy refuses W", map(5, VA(1), SOT_R | SOT_W), -SOT_EINVAL);
	eq("read-only copy maps R", map(5, VA(1), SOT_R), 0);
	eq("the copy shares the memory", b[0] == 0xAA && b[8191] == 0xAA, 1);

	/* revoke: the copy dies AND its mapping disappears (mapping the same VA again is possible only then) */
	eq("revoke the parent", sot_obj(SOT_OBJ_REVOKE, 3, 0, 0, 0), 0);
	eq("the copy no longer resolves", info(5), -SOT_EINVAL);
	eq("the parent survives revoke", info(3), SOT_T_FRAME | 7 << 8);
	eq("the copy's mapping was torn down", sot_obj(SOT_OBJ_UNMAP, VA(1), 0, 0, 0), -SOT_ENOENT);
	eq("...so the VA is free again", map(3, VA(1), SOT_R), 0);
	eq("unmap it", sot_obj(SOT_OBJ_UNMAP, VA(1), 0, 0, 0), 0);

	/* delete in the middle of a derivation chain must not orphan the grandchild */
	eq("chain: B from A", sot_obj(SOT_OBJ_COPY, 3, 6, 7, 0), 0);
	eq("chain: C from B", sot_obj(SOT_OBJ_COPY, 6, 7, 7, 0), 0);
	eq("chain: delete B", sot_obj(SOT_OBJ_DELETE, 6, 0, 0, 0), 0);
	eq("chain: C still valid", info(7), SOT_T_FRAME | 7 << 8);
	eq("chain: revoking A still reaches C", sot_obj(SOT_OBJ_REVOKE, 3, 0, 0, 0), 0);
	eq("chain: C is gone", info(7), -SOT_EINVAL);

	/* the hostile one: kill the arena with dirty memory mapped, reuse it, and read what the new owner gets */
	eq("kill the arena", sot_obj(SOT_OBJ_KILL, 2, 0, 0, 0), 0);
	eq("its frame no longer resolves", info(3), -SOT_EINVAL);
	eq("a killed arena cannot retype", frame(2, 1, 8), -SOT_EINVAL);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 2, 0, 0, 0), 0);
	eq("a reaped slot is empty", sot_obj(SOT_OBJ_REAP, 2, 0, 0, 0), -SOT_EINVAL);
	eq("new arena, same size: the old memory is reused", arena(2, 4), 1);
	eq("retype over the old memory", frame(2, 2, 8), 0);
	eq("...and the old mapping is gone, so this VA is free", map(8, VA(0), SOT_R), 0);
	eq("zero on reuse: no byte of the previous owner survives", (int64_t)count_nonzero(a, 8192), 0);
	eq("a stale slot from the dead epoch stays dead", info(3), -SOT_EINVAL);

	/* untyped accounting: arenas are carved from a finite pool */
	eq("arena 2", arena(9, 500), 2);
	eq("arena 3", arena(10, 500), 3);
	eq("pool exhausted", arena(11, 500), -SOT_ENOMEM);
	eq("delete an arena slot", sot_obj(SOT_OBJ_DELETE, 9, 0, 0, 0), 0);
}

void
_start_c(const struct sot_bootinfo *bi)
{
	uint64_t ram = 0;

	if (bi->magic != SOT_BOOTINFO_MAGIC || bi->version != SOT_BOOTINFO_VERSION) {
		sot_puts("root: BAD BOOTINFO\n");
		sot_exit(1);
	}
	for (uint32_t i = 0; i < bi->nregions; i++)
		if (bi->regions[i].type == 1)
			ram += bi->regions[i].size;
	sot_puts("root: hello from the root task; ");
	sot_puthex(ram >> 20);
	sot_puts(" MiB of RAM handed over in ");
	sot_puthex(bi->nregions);
	sot_puts(" region(s), ");
	sot_puthex(bi->ncpu);
	sot_puts(" CPU(s)\n");
	objects();
	sot_puts("root: kernel objects ok, ");
	sot_puthex(checks);
	sot_puts(" checks\n");
	sot_exit(0);
}
