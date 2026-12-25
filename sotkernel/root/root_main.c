/*
 * root_main.c -- the first user program.  It proves the boot path (ELF with W^X segments, boot info, ring 3) and then
 * exercises the kernel object calls with hostile intent: zero on reuse, stale capabilities, W^X, revocation that
 * must also tear down mappings, an orphaned derivation chain.  Any failed check ends the task with exit code 1.
 */
#include <sot.h>

#define VA(n)	(0x0000008040000000ULL + (uint64_t)(n) * 0x100000)
#define UT	SOT_ROOT_UNTYPED_SLOT

void *memset(void *d, int c, size_t n)
{
	uint8_t *p = d;

	while (n--)
		*p++ = (uint8_t)c;
	return d;
}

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
	return sot_obj(SOT_OBJ_MAP, slot, va, rights, SOT_CNODE_SELF);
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
	eq("retype of a type with no payload yet (portal)", sot_obj(SOT_OBJ_RETYPE, 2, SOT_T_PORTAL, 1, 5), -SOT_EINVAL);

	/* a read-only copy cannot be mapped writable; it sees the same memory */
	eq("copy read-only", sot_obj(SOT_OBJ_COPY, 3, 5, SOT_R, 0), 0);
	eq("read-only copy refuses W", map(5, VA(1), SOT_R | SOT_W), -SOT_EINVAL);
	eq("read-only copy maps R", map(5, VA(1), SOT_R), 0);
	eq("the copy shares the memory", b[0] == 0xAA && b[8191] == 0xAA, 1);

	/* revoke: the copy dies AND its mapping disappears (mapping the same VA again is possible only then) */
	eq("revoke the parent", sot_obj(SOT_OBJ_REVOKE, 3, 0, 0, 0), 0);
	eq("the copy no longer resolves", info(5), -SOT_EINVAL);
	eq("the parent survives revoke", info(3), SOT_T_FRAME | 7 << 8);
	eq("the copy's mapping was torn down", sot_obj(SOT_OBJ_UNMAP, VA(1), SOT_CNODE_SELF, 0, 0), -SOT_ENOENT);
	eq("...so the VA is free again", map(3, VA(1), SOT_R), 0);
	eq("unmap it", sot_obj(SOT_OBJ_UNMAP, VA(1), SOT_CNODE_SELF, 0, 0), 0);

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
	eq("big arena 1", arena(9, 400) > 0, 1);
	eq("big arena 2", arena(10, 400) > 0, 1);
	eq("pool exhausted", arena(11, 400), -SOT_ENOMEM);
	for (unsigned sl = 9; sl <= 10; sl++) {		/* give it all back */
		eq("kill a big arena", sot_obj(SOT_OBJ_KILL, sl, 0, 0, 0), 0);
		eq("reap it", sot_obj(SOT_OBJ_REAP, sl, 0, 0, 0), 0);
	}
	eq("and the pool is usable again", arena(9, 400) > 0, 1);
	eq("kill it", sot_obj(SOT_OBJ_KILL, 9, 0, 0, 0), 0);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 9, 0, 0, 0), 0);
}

/* ---- threads and IPC on objects that live in arenas ---- */
static uint8_t stacks[4][4096] __attribute__((aligned(16)));
static volatile uint64_t flag_epipe, flag_busy, flag_a, served;
#define STACK(n)	((uint64_t)&stacks[n][4096 - 16])

static void
server(void)			/* receives on slot 23, answers w0 + 1 and reports the badge it saw */
{
	struct sot_msg m = { 0 };

	for (;;) {
		if (sot_recv(23, &m) != 0) {	/* a dead endpoint: keep living, so only the kernel can end this thread */
			sot_sleep(1);
			continue;
		}
		served++;
		m.w[0] = SOT_INFO(SOT_INFO_LABEL(m.w[0]) + 1, 0, 0);
		m.w[1] = m.badge;
		(void)sot_reply(&m);
	}
}

static void
waiter(void)			/* calls an endpoint that will die while it waits */
{
	struct sot_msg m = { .w = { SOT_INFO(5, 0, 0) } };

	flag_a = 1;
	flag_epipe = (uint64_t)sot_call(33, &m) == (uint64_t)-SOT_EPIPE ? 1 : 2;
	sot_exit(0);
}

static void
suicidal(void)			/* asks to kill the arena it runs in */
{
	flag_busy = (uint64_t)sot_obj(SOT_OBJ_KILL, 20, 0, 0, 0) == (uint64_t)-SOT_EBUSY ? 1 : 2;
	sot_exit(0);
}

static void
until_set(volatile int64_t *f, const char *what)	/* until a handler stores a result other than the initial 1 */
{
	for (unsigned i = 0; i < 3000 && *f == 1; i++)
		sot_sleep(1);
	eq(what, *f != 1, 1);
}

static void
until(volatile uint64_t *f, const char *what)
{
	for (unsigned i = 0; i < 3000 && *f == 0; i++)
		sot_sleep(1);
	eq(what, (int64_t)*f, 1);
}

static void
ipc_objects(void)
{
	struct sot_msg m = { .w = { SOT_INFO(41, 0, 0) } };
	uint64_t word = 0, base = (uint64_t)sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0);

	eq("arena A", arena(20, 8) > 0, 1);
	eq("endpoint", sot_obj(SOT_OBJ_RETYPE, 20, SOT_T_ENDPOINT, 1, 21), 0);
	eq("sender copy: W only, badge 77", sot_obj(SOT_OBJ_COPY, 21, 22, SOT_W, 77), 0);
	eq("receiver copy: R only", sot_obj(SOT_OBJ_COPY, 21, 23, SOT_R, 0), 0);
	eq("tcb object", sot_obj(SOT_OBJ_RETYPE, 20, SOT_T_TCB, 1, 24), 0);
	eq("start the server", sot_obj(SOT_OBJ_TCB_START, 24, (uint64_t)server, STACK(0), 10), 0);
	eq("a tcb object runs one thread", sot_obj(SOT_OBJ_TCB_START, 24, (uint64_t)server, STACK(1), 10), -SOT_EEXIST);
	eq("priority 0 refused", sot_obj(SOT_OBJ_TCB_START, 24, (uint64_t)server, STACK(1), 0), -SOT_EINVAL);
	eq("call through the sender capability", sot_call(22, &m), 0);
	eq("...answer is the label + 1", (int64_t)SOT_INFO_LABEL(m.w[0]), 42);
	eq("...and the server saw the badge the capability carries", (int64_t)m.w[1], 77);
	m.w[0] = SOT_INFO(1, 0, 0);
	eq("a receive-only capability cannot send", sot_call(23, &m), -SOT_EINVAL);
	eq("a send-only capability cannot receive", sot_recv(22, &m), -SOT_EINVAL);
	eq("server served exactly one", (int64_t)served, 1);

	eq("notification", sot_obj(SOT_OBJ_RETYPE, 20, SOT_T_NOTIFICATION, 1, 25), 0);
	eq("signal capability, badge 4", sot_obj(SOT_OBJ_COPY, 25, 26, SOT_W, 4), 0);
	eq("wait capability", sot_obj(SOT_OBJ_COPY, 25, 27, SOT_R, 0), 0);
	eq("signal", sot_signal(26), 0);
	eq("wait returns the badge", sot_wait(27, &word), 0);
	eq("...4", (int64_t)word, 4);
	eq("wait through a signal-only capability refused", sot_wait(26, &word), -SOT_EINVAL);

	/* a thread cannot kill the arena it runs in */
	eq("tcb in A for the suicide test", sot_obj(SOT_OBJ_RETYPE, 20, SOT_T_TCB, 1, 28), 0);
	eq("start it", sot_obj(SOT_OBJ_TCB_START, 28, (uint64_t)suicidal, STACK(2), 10), 0);
	until(&flag_busy, "killing your own arena is refused with EBUSY");

	/* killing an arena wakes whoever waits on its endpoints and ends its threads */
	eq("arena B", arena(30, 4) > 0, 1);
	eq("endpoint in B", sot_obj(SOT_OBJ_RETYPE, 30, SOT_T_ENDPOINT, 1, 31), 0);
	eq("send capability to B's endpoint", sot_obj(SOT_OBJ_COPY, 31, 33, SOT_W, 0), 0);
	eq("tcb in A", sot_obj(SOT_OBJ_RETYPE, 20, SOT_T_TCB, 1, 34), 0);
	eq("start the waiter", sot_obj(SOT_OBJ_TCB_START, 34, (uint64_t)waiter, STACK(3), 10), 0);
	until(&flag_a, "waiter started");
	sot_sleep(3);			/* let it block inside the call */
	eq("tcb in B", sot_obj(SOT_OBJ_RETYPE, 30, SOT_T_TCB, 1, 35), 0);
	eq("recv capability in B", sot_obj(SOT_OBJ_COPY, 31, 23 + 20, SOT_R, 0), 0);
	{
		int64_t alive = sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0);

		eq("kill B", sot_obj(SOT_OBJ_KILL, 30, 0, 0, 0), 0);
		until(&flag_epipe, "the caller blocked on B's endpoint got -EPIPE");
		sot_sleep(2);
		eq("B holds no threads to end", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0) <= alive, 1);
	}
	eq("B's endpoint capability is dead", sot_call(33, &m), -SOT_EINVAL);
	eq("A's endpoint still works", (sot_call(22, &m), (int64_t)SOT_INFO_LABEL(m.w[0])), 2);
	eq("kill A: the server ends with it", sot_obj(SOT_OBJ_KILL, 20, 0, 0, 0), 0);
	sot_sleep(2);
	eq("...no thread of A is left", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0), base);
	eq("A's endpoint is dead too", sot_call(22, &m), -SOT_EINVAL);
	eq("reap A", sot_obj(SOT_OBJ_REAP, 20, 0, 0, 0), 0);
}

/* ---- stale names in a wait queue must not stop the kernel ---- */
static void
rx_forever(void)		/* blocks in Recv on slot 61 (an endpoint nobody sends to) until its arena is killed */
{
	struct sot_msg m = { 0 };

	(void)sot_recv(61, &m);
	sot_exit(0);
}

static void
wq_stale(void)
{
	struct sot_msg m = { 0 };
	int64_t alive = sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0);

	eq("arena for the endpoint", arena(60, 2) > 0, 1);
	eq("an endpoint nobody will send to", sot_obj(SOT_OBJ_RETYPE, 60, SOT_T_ENDPOINT, 1, 62), 0);
	eq("its receive capability", sot_obj(SOT_OBJ_COPY, 62, 61, SOT_R, 0), 0);
	eq("its send capability", sot_obj(SOT_OBJ_COPY, 62, 63, SOT_W, 0), 0);
	/* 80 receivers queue on it and are killed while queued: their names stay in the queue (nothing pops a receiver queue here). With
	 * room for 64 names, the 65th push used to hit a KASSERT and stop the kernel. */
	for (unsigned i = 0; i < 80; i++) {
		eq("arena for a receiver", arena(64, 2) > 0, 1);
		eq("its tcb", sot_obj(SOT_OBJ_RETYPE, 64, SOT_T_TCB, 1, 65), 0);
		eq("start it", sot_obj(SOT_OBJ_TCB_START, 65, (uint64_t)rx_forever, STACK(3), 10), 0);
		sot_sleep(1);					/* let it block in Recv */
		eq("kill the arena: the receiver ends while queued", sot_obj(SOT_OBJ_KILL, 64, 0, 0, 0), 0);
		sot_sleep(1);
		eq("reap it", sot_obj(SOT_OBJ_REAP, 64, 0, 0, 0), 0);
		(void)sot_obj(SOT_OBJ_DELETE, 65, 0, 0, 0);	/* the dead tcb's slot */
	}
	eq("no receiver is left alive", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0) <= alive, 1);
	eq("a live receiver can still queue and be served", sot_obj(SOT_OBJ_RETYPE, 60, SOT_T_TCB, 1, 66), 0);
	eq("start it", sot_obj(SOT_OBJ_TCB_START, 66, (uint64_t)rx_forever, STACK(3), 10), 0);
	sot_sleep(2);
	m.w[0] = SOT_INFO(3, 0, 0);
	eq("a send reaches the live one (not a stale name)", sot_send(63, &m), 0);
	sot_sleep(2);
	eq("...and it ended", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0) <= alive, 1);
	eq("kill the endpoint's arena", sot_obj(SOT_OBJ_KILL, 60, 0, 0, 0), 0);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 60, 0, 0, 0), 0);
}

/* ---- resetting an untyped must not forget the arenas it could not end ---- */
static volatile int64_t reset_rc = 1;

static void
resetter(void)			/* runs inside an arena of the untyped it resets: that arena cannot be ended from here */
{
	reset_rc = sot_obj(SOT_OBJ_UT_RESET, 80, 0, 0, 0);
	sot_exit(0);
}

static void
ut_reset_busy(void)
{
	struct sot_retype rt = { .src = 80, .type = SOT_T_TCB, .pages = 1, .dst_cnode = SOT_CNODE_SELF, .dst_idx = 81 };

	eq("a budget of 16 pages", sot_obj(SOT_OBJ_UT_SPLIT, SOT_ROOT_UNTYPED_SLOT, 16, 80, 0), 0);
	eq("...all of it free", sot_obj(SOT_OBJ_UT_INFO, 80, 0, 0, 0), 16);
	eq("a tcb made from the budget", sot_obj(SOT_OBJ_RETYPE2, (uint64_t)&rt, 0, 0, 0), 0);
	eq("...the budget is used", sot_obj(SOT_OBJ_UT_INFO, 80, 0, 0, 0) < 16, 1);
	eq("start it", sot_obj(SOT_OBJ_TCB_START, 81, (uint64_t)resetter, STACK(3), 10), 0);
	until_set(&reset_rc, "the thread tried to reset its own budget");
	eq("...and was told the budget could not be emptied (its own arena is in it)", reset_rc, -SOT_EBUSY);
	sot_sleep(2);
	eq("the arena was NOT forgotten: the budget is still short", sot_obj(SOT_OBJ_UT_INFO, 80, 0, 0, 0) < 16, 1);
	eq("from outside it works", sot_obj(SOT_OBJ_UT_RESET, 80, 0, 0, 0), 0);
	eq("...and every page is back", sot_obj(SOT_OBJ_UT_INFO, 80, 0, 0, 0), 16);
}

/* ---- TCB_START runs the entry it is given, not registers an earlier REGS_WRITE left on the object ---- */
static volatile uint64_t entry_seen;

static void right_entry(void) { entry_seen = 1; sot_exit(0); }
static void wrong_entry(void) { entry_seen = 2; sot_exit(0); }

static void
start_regs(void)
{
	struct sot_regs rg = { 0 };

	eq("arena for the thread", arena(90, 2) > 0, 1);
	eq("its tcb", sot_obj(SOT_OBJ_RETYPE, 90, SOT_T_TCB, 1, 91), 0);
	rg.rip = (uint64_t)wrong_entry;
	rg.rsp = STACK(3);
	eq("write registers into the unstarted tcb", sot_obj(SOT_OBJ_REGS_WRITE, 91, (uint64_t)&rg, 0, 0), 0);
	eq("start it with an explicit entry", sot_obj(SOT_OBJ_TCB_START, 91, (uint64_t)right_entry, STACK(3), 10), 0);
	for (unsigned i = 0; i < 3000 && entry_seen == 0; i++)
		sot_sleep(1);
	eq("...at the entry TCB_START gave, not at the registers written before", (int64_t)entry_seen, 1);
	eq("kill its arena", sot_obj(SOT_OBJ_KILL, 90, 0, 0, 0), 0);
	sot_sleep(2);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 90, 0, 0, 0), 0);
}

/* ---- a server that takes a second Call without answering the first must not leave the first caller waiting for ever ---- */
static volatile uint64_t abandon_a, abandon_b, abandon_got;

static void
abandon_server(void)
{
	struct sot_msg m = { 0 };

	(void)sot_recv(102, &m);			/* caller A: never answered */
	abandon_got = 1;
	(void)sot_recv(102, &m);			/* caller B */
	abandon_got = 2;
	m.w[0] = SOT_INFO(9, 0, 0);
	(void)sot_reply(&m);
	for (;;)
		sot_sleep(1);
}

static void
abandon_caller_a(void)
{
	struct sot_msg m = { .w = { SOT_INFO(1, 0, 0) } };

	abandon_a = (uint64_t)sot_call(101, &m) == (uint64_t)-SOT_EPIPE ? 1 : 2;
	sot_exit(0);
}

static void
abandon_caller_b(void)
{
	struct sot_msg m = { .w = { SOT_INFO(2, 0, 0) } };
	int64_t rc = sot_call(101, &m);

	abandon_b = rc == 0 && SOT_INFO_LABEL(m.w[0]) == 9 ? 1 : 2;
	sot_exit(0);
}

static void
reply_abandoned(void)
{
	eq("arena for the server and two callers", arena(100, 8) > 0, 1);
	eq("endpoint", sot_obj(SOT_OBJ_RETYPE, 100, SOT_T_ENDPOINT, 1, 103), 0);
	eq("send capability", sot_obj(SOT_OBJ_COPY, 103, 101, SOT_W, 0), 0);
	eq("receive capability", sot_obj(SOT_OBJ_COPY, 103, 102, SOT_R, 0), 0);
	eq("tcb: server", sot_obj(SOT_OBJ_RETYPE, 100, SOT_T_TCB, 1, 104), 0);
	eq("tcb: caller A", sot_obj(SOT_OBJ_RETYPE, 100, SOT_T_TCB, 1, 105), 0);
	eq("tcb: caller B", sot_obj(SOT_OBJ_RETYPE, 100, SOT_T_TCB, 1, 106), 0);
	eq("start the server", sot_obj(SOT_OBJ_TCB_START, 104, (uint64_t)abandon_server, STACK(0), 10), 0);
	eq("start caller A", sot_obj(SOT_OBJ_TCB_START, 105, (uint64_t)abandon_caller_a, STACK(1), 10), 0);
	for (unsigned i = 0; i < 3000 && abandon_got < 1; i++)
		sot_sleep(1);
	eq("the server took A's call and did not answer it", (int64_t)abandon_got, 1);
	eq("start caller B", sot_obj(SOT_OBJ_TCB_START, 106, (uint64_t)abandon_caller_b, STACK(2), 10), 0);
	until(&abandon_b, "caller B was answered");
	until(&abandon_a, "caller A was told its call failed (-EPIPE), not left waiting for ever");
	eq("kill the arena", sot_obj(SOT_OBJ_KILL, 100, 0, 0, 0), 0);
	sot_sleep(2);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 100, 0, 0, 0), 0);
}

/* ---- a thread with a virtual TSC cannot time the emulation ---- */
static volatile uint64_t vt_pair, vt_cpuid, vt_done, vt_hv, raw_hv;
static volatile uint64_t raw_pair, raw_cpuid;

static inline uint64_t rd(void) { uint32_t lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); return (uint64_t)hi << 32 | lo; }
static inline void cpuid1(void) { uint32_t a = 1, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); }
static inline uint64_t hv_bit(void) { uint32_t a = 1, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return (c >> 31) & 1; }
static inline uint32_t sig_eax(void) { uint32_t a = 1, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return a; }

static int
str_eq(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }
	return *a == *b;
}

/* The brand string CPUID reports: 48 bytes across leaves 0x80000002..4, in register order, little endian.  A program reads it
 * exactly like this -- it is the "model name" line of /proc/cpuinfo. */
static void
brand_of(char out[49])
{
	for (unsigned l = 0; l < 3; l++) {
		uint32_t a = 0x80000002u + l, b, c = 0, d;

		__asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
		uint32_t r[4] = { a, b, c, d };
		for (unsigned i = 0; i < 4; i++)
			for (unsigned k = 0; k < 4; k++)
				out[l * 16 + i * 4 + k] = (char)(r[i] >> (k * 8));
	}
	out[48] = 0;
}

/* El PERFIL DE PRUEBA · un procesador que no es el de ninguna persona y que NO puede ser el del anfitrion: si el programa lee
 * esta marca, la leyo del perfil y no del hardware.  La firma es familia 6, modelo 85, stepping 7. */
static const struct sot_cpu_profile prof_test = {
	.sig = 0x00050657u,
	.hide_hv = 1,
	.brand = "sotKernel Test CPU @ 1.00GHz",
};
static volatile uint64_t vt_sig;
static volatile int64_t  vt_probes;
static char vt_brand[49], raw_brand[49];

static void
timing(volatile uint64_t *pair, volatile uint64_t *cpu)		/* the minimum over many tries: what an evasion check would use */
{
	uint64_t bp = ~0ULL, bc = ~0ULL;

	for (unsigned i = 0; i < 60; i++) {
		uint64_t a = rd(), b = rd(), c, d;

		if (b - a < bp)
			bp = b - a;
		c = rd();
		cpuid1();
		d = rd();
		if (d - c < bc)
			bc = d - c;
	}
	*pair = bp;
	*cpu = bc;
}

static void
vtsc_thread(void)
{
	timing(&vt_pair, &vt_cpuid);
	vt_hv = hv_bit();
	vt_sig = sig_eax();
	brand_of(vt_brand);
	/* SUS PROPIAS cuentas de sondeo, leidas MIENTRAS VIVE · un hilo que ya salio no tiene cuentas que dar (el op
	 * contesta error, no cero), asi que la lectura va aca y no en la tarea raiz despues del sot_exit. */
	vt_probes = sot_obj(SOT_OBJ_TCB_PROBES, 111, 0, 0, 0);
	vt_done = 1;
	sot_exit(0);
}

static void
vtsc_test(void)
{
	eq("arena for the timing thread", arena(110, 2) > 0, 1);
	eq("its tcb", sot_obj(SOT_OBJ_RETYPE, 110, SOT_T_TCB, 1, 111), 0);
	eq("give it a virtual TSC (flag 16)", sot_obj(SOT_OBJ_TCB_FLAGS, 111, 0, 16, 0) & 16, 16);
	eq("a flag the kernel does not know is refused", sot_obj(SOT_OBJ_TCB_FLAGS, 111, 0, 32, 0), -SOT_EINVAL);
	{	/* ...and a CPU profile: which processor its CPUID reports.  Without one CPUID would not fault for it at all. */
		struct sot_tcb_cfg cfg = { .mask = SOT_CFG_CPUPROF, .cpu_profile = (uint64_t)&prof_test };

		eq("give it a CPU profile", sot_obj(SOT_OBJ_TCB_CONFIGURE, 111, (uint64_t)&cfg, 0, 0), 0);
		cfg.cpu_profile = 0x10;		/* an address that is not mapped: the profile is READ, so this has to fail cleanly */
		eq("a profile at an unmapped address is refused", sot_obj(SOT_OBJ_TCB_CONFIGURE, 111, (uint64_t)&cfg, 0, 0), -SOT_EFAULT);
		cfg.cpu_profile = (uint64_t)&prof_test;
		eq("...and the good one still goes in", sot_obj(SOT_OBJ_TCB_CONFIGURE, 111, (uint64_t)&cfg, 0, 0), 0);
	}
	eq("start it", sot_obj(SOT_OBJ_TCB_START, 111, (uint64_t)vtsc_thread, STACK(3), 10), 0);
	timing(&raw_pair, &raw_cpuid);			/* this thread has the real TSC */
	raw_hv = hv_bit();
	brand_of(raw_brand);
	for (unsigned i = 0; i < 3000 && vt_done == 0; i++)
		sot_sleep(1);
	sot_puts("vtsc: real TSC: RDTSC pair ");
	sot_puthex(raw_pair);
	sot_puts(", RDTSC/CPUID/RDTSC ");
	sot_puthex(raw_cpuid);
	sot_puts("  |  virtual TSC: pair ");
	sot_puthex(vt_pair);
	sot_puts(", with CPUID ");
	sot_puthex(vt_cpuid);
	sot_puts("\n");
	sot_puts("vtsc: CPUID hypervisor bit: the machine as it is ");
	sot_puthex(raw_hv);
	sot_puts(", a thread with the virtual profile ");
	sot_puthex(vt_hv);
	sot_puts("\n");
	sot_puts("cpuid: this thread (no profile) sees \"");
	sot_puts(raw_brand);
	sot_puts("\"\ncpuid: the thread with the test profile sees \"");
	sot_puts(vt_brand);
	sot_puts("\"\n");
	eq("the thread with a virtual TSC finished", (int64_t)vt_done, 1);
	/* EL SONDEO SE CUENTA · el hilo de arriba hizo justo lo que hace una muestra evasiva: pares de RDTSC y
	 * RDTSC;CPUID;RDTSC en bucle, mas el bit de hipervisor y la marca.  Antes eso no dejaba rastro: el kernel lo
	 * emulaba en silencio.  Lo que se exige es que el contador CREZCA y que sea del hilo, no de la maquina -- esta
	 * tarea tambien ejecuta CPUID y sus cuentas tienen que ser distintas. */
	{
		int64_t pv = vt_probes;                                 /* lo leyo el hilo mismo, antes de salir */
		int64_t pr = sot_obj(SOT_OBJ_TCB_PROBES, 0, 0, 0, 0);   /* slot 0 no es un TCB: tiene que fallar, no mentir */
		int64_t pd = sot_obj(SOT_OBJ_TCB_PROBES, 111, 0, 0, 0); /* el hilo ya salio: tampoco tiene que contestar 0 */
		uint64_t vt_cpuid_n = (uint64_t)pv >> 32, vt_rdtsc_n = (uint32_t)pv;

		sot_puts("cpuid: el hilo de prueba pregunto por el hipervisor · cpuid=");
		sot_puthex(vt_cpuid_n);
		sot_puts(" rdtsc=");
		sot_puthex(vt_rdtsc_n);
		sot_puts("\n");
		/* Las CUENTAS las compara qemu_test.sh en su etapa de KVM: sin CPUID faulting el kernel no ve ninguna de
		 * las dos instrucciones y los contadores quedan en cero con razon, asi que exigirlas aca haria fallar el
		 * arranque bajo TCG.  Lo que si vale en cualquier hardware es que el op conteste bien. */
		eq("un slot que no es TCB no contesta un conteo", pr < 0, 1);
		eq("un hilo que YA SALIO tampoco: «no hay hilo» no es «no pregunto nada»", pd < 0, 1);
		eq("el conteo que el hilo leyo de si mismo es un valor, no un error", pv >= 0, 1);
		(void)vt_cpuid_n; (void)vt_rdtsc_n;
	}
	eq("the two brands are read, whatever the hardware can hide", raw_brand[0] != 0 && vt_brand[0] != 0, 1);
	eq("...and a thread with a profile does not report an EMPTY model (the 48 bytes are whole)", str_eq(vt_brand, ""), 0);
	eq("two RDTSC in a row show native cost, not the trap's", vt_pair < 400, 1);
	eq("RDTSC / CPUID / RDTSC does not show a VM exit or a trap", vt_cpuid < 1500, 1);
	eq("the clock did not run backwards", vt_pair < 0x8000000000000000ULL && vt_cpuid < 0x8000000000000000ULL, 1);
	eq("kill its arena", sot_obj(SOT_OBJ_KILL, 110, 0, 0, 0), 0);
	sot_sleep(2);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 110, 0, 0, 0), 0);
}

/* UN HILO RECICLADO EMPIEZA SIN CUENTAS · el pool de TCB reutiliza posiciones: el hilo de `vtsc_test` murio con cuentas de sondeo y su posicion es la primera libre, asi que
 * el proximo hilo que se cree la ocupa.  Si el kernel no las reinicia, ese hilo -- que no pregunto nada -- las hereda, y orch publica un sondeo que nadie hizo. */
static volatile int64_t rc_probes = -1;
static volatile int rc_done;

static void
recycled_thread(void)
{
	rc_probes = sot_obj(SOT_OBJ_TCB_PROBES, 113, 0, 0, 0);		/* sus PROPIAS cuentas, antes de hacer nada */
	rc_done = 1;
	sot_exit(0);
}

static void
recycled_probe_test(void)
{
	eq("arena for a thread that takes the freed slot", arena(112, 2) > 0, 1);
	eq("its tcb", sot_obj(SOT_OBJ_RETYPE, 112, SOT_T_TCB, 1, 113), 0);
	eq("start it", sot_obj(SOT_OBJ_TCB_START, 113, (uint64_t)recycled_thread, STACK(3), 10), 0);
	for (unsigned i = 0; i < 3000 && rc_done == 0; i++)
		sot_sleep(1);
	eq("the recycled thread finished", (int64_t)rc_done, 1);
	sot_puts("cpuid: un hilo RECICLADO empieza con la cuenta en cero · cpuid=");
	sot_puthex((uint64_t)rc_probes >> 32);
	sot_puts(" rdtsc=");
	sot_puthex((uint32_t)rc_probes);
	sot_puts("\n");
	eq("its own count is a value, not an error", rc_probes >= 0, 1);
	eq("kill its arena", sot_obj(SOT_OBJ_KILL, 112, 0, 0, 0), 0);
	sot_sleep(2);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 112, 0, 0, 0), 0);
}

/* ---- changing the priority of a queued thread must not leave a second entry behind ---- */
static void
spinner(void)			/* never blocks: it stays runnable, and below the root task it is never picked while the root runs */
{
	for (;;)
		;
}

static void
setprio(void)
{
	struct sot_tcb_cfg cfg = { .mask = SOT_CFG_PRIO };
	int64_t alive = sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0);

	eq("arena for the spinner", arena(70, 2) > 0, 1);
	eq("its tcb", sot_obj(SOT_OBJ_RETYPE, 70, SOT_T_TCB, 1, 71), 0);
	eq("start it at priority 5 (the root runs at 20)", sot_obj(SOT_OBJ_TCB_START, 71, (uint64_t)spinner, STACK(3), 5), 0);
	/* each call used to queue the thread again and leave the old entry valid: after 64 the run queue was full and the kernel stopped */
	for (unsigned i = 0; i < 200; i++) {
		cfg.prio = i % 2 ? 6 : 5;
		eq("change its priority while it is queued", sot_obj(SOT_OBJ_TCB_CONFIGURE, 71, (uint64_t)&cfg, 0, 0), 0);
	}
	eq("priority 0 is refused", (cfg.prio = 0, sot_obj(SOT_OBJ_TCB_CONFIGURE, 71, (uint64_t)&cfg, 0, 0)), -SOT_EINVAL);
	eq("priority 21 is refused", (cfg.prio = 21, sot_obj(SOT_OBJ_TCB_CONFIGURE, 71, (uint64_t)&cfg, 0, 0)), -SOT_EINVAL);
	sot_sleep(2);					/* let it run */
	eq("it is one thread: killing its arena ends it", sot_obj(SOT_OBJ_KILL, 70, 0, 0, 0), 0);
	sot_sleep(2);
	eq("...nothing of it is left", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0) <= alive, 1);
	eq("reap it", sot_obj(SOT_OBJ_REAP, 70, 0, 0, 0), 0);
}

/* ---- fault endpoints: a guest whose syscalls and page faults are served by a handler in user space ---- */
#define UNMAPPED	0x0000008070000000ULL
#define FFVA		0x0000008060000000ULL
static volatile uint64_t guest_ret, guest_ret2, guest_ret3, guest_ret4, guest_ret5, guest_keep, guest_recovered;

static void
recover(void)
{
	guest_recovered = 1;
	(void)sot_syscall3(60, 0, 0, 0);		/* "exit": intercepted too */
	for (;;)
		;
}

static void
guest(void)
{
	guest_ret = (uint64_t)sot_syscall3(39, 7, 8, 9);	/* a Linux getpid: the handler decides what it returns */
	{
		register uint64_t keep asm("r12") = 0x1234ABCD;	/* callee-saved: must survive a SOT_REPLY_SYSRET answer */

		guest_ret2 = (uint64_t)sot_syscall3(40, 1, 2, 3);
		__asm__ volatile("" : "+r"(keep));
		guest_keep = keep;
		guest_ret3 = (uint64_t)sot_syscall3(41, 1, 2, 3);
		guest_ret4 = (uint64_t)sot_syscall3(42, 1, 2, 3);
		guest_ret5 = (uint64_t)sot_syscall3(43, 1, 2, 3);
	}
	(void)*(volatile uint64_t *)UNMAPPED;			/* and a wild read the handler repairs */
	guest_ret = 0xBAD;					/* never reached: the handler moved rip to recover() */
	for (;;)
		;
}

static void
faults(void)
{
	struct sot_msg m = { 0 };
	struct sot_regs rg;
	int64_t base = sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0);

	eq("arena G", arena(50, 4) > 0, 1);
	eq("fault endpoint", sot_obj(SOT_OBJ_RETYPE, 50, SOT_T_ENDPOINT, 1, 51), 0);
	eq("its send capability, badge 9", sot_obj(SOT_OBJ_COPY, 51, 52, SOT_W, 9), 0);
	eq("its receive capability", sot_obj(SOT_OBJ_COPY, 51, 53, SOT_R, 0), 0);
	eq("guest tcb", sot_obj(SOT_OBJ_RETYPE, 50, SOT_T_TCB, 1, 54), 0);
	eq("intercept without a fault endpoint refused",
	    sot_obj(SOT_OBJ_TCB_START, 54, (uint64_t)guest, STACK(0), 10 | SOT_START_INTERCEPT), -SOT_EINVAL);
	eq("a receive-only capability is no fault endpoint",
	    sot_obj(SOT_OBJ_TCB_START, 54, (uint64_t)guest, STACK(0), 10 | 53 << SOT_START_FAULT_SHIFT), -SOT_EINVAL);
	eq("start the guest", sot_obj(SOT_OBJ_TCB_START, 54, (uint64_t)guest, STACK(0),
	    10 | 52 << SOT_START_FAULT_SHIFT | SOT_START_INTERCEPT), 0);

	eq("the guest's syscall reaches the handler", sot_recv(53, &m), 0);
	eq("...as a syscall fault", (int64_t)(SOT_INFO_LABEL(m.w[0]) & 0xFF), SOT_FAULT_SYSCALL);
	eq("...with the number it used", (int64_t)m.w[2], 39);
	eq("...and the badge of the fault capability", (int64_t)m.badge, 9);
	eq("read its registers", sot_obj(SOT_OBJ_REGS_READ, 54, (uint64_t)&rg, 0, 0), 0);
	eq("...rdi is the guest's first argument", (int64_t)rg.rdi, 7);
	eq("...rsi the second", (int64_t)rg.rsi, 8);
	eq("...and rip is the one in the message", rg.rip == m.w[1], 1);
	eq("a kernel rip is refused", (rg.rip = 0xFFFFFFFF80000000ULL, sot_obj(SOT_OBJ_REGS_WRITE, 54, (uint64_t)&rg, 0, 0)), -SOT_EINVAL);
	eq("a bad buffer is refused", sot_obj(SOT_OBJ_REGS_WRITE, 54, 0x1000, 0, 0), -SOT_EFAULT);
	(void)sot_obj(SOT_OBJ_REGS_READ, 54, (uint64_t)&rg, 0, 0);
	rg.rax = 1234;
	eq("write the answer", sot_obj(SOT_OBJ_REGS_WRITE, 54, (uint64_t)&rg, 0, 0), 0);
	eq("the thread now faults in the fault-frame layout (what LucAs uses)", sot_obj(SOT_OBJ_TCB_FLAGS, 54, 0, 10, 0) & 8, 8);
	eq("resume it", sot_reply(&m), 0);

	eq("its second syscall reaches the handler", sot_recv(53, &m), 0);
	eq("...as a syscall fault in that layout", (int64_t)SOT_INFO_LABEL(m.w[0]), 2);
	eq("...number 40 in rax", (int64_t)m.w[1], 40);
	m = (struct sot_msg){ .w = { SOT_INFO(SOT_REPLY_SYSRET, 1, 0), 5555 } };
	eq("answer and resume in one reply (SOT_REPLY_SYSRET)", sot_reply(&m), 0);

	eq("its third syscall reaches the handler", sot_recv(53, &m), 0);
	eq("...number 41 in rax", (int64_t)m.w[1], 41);
	(void)sot_obj(SOT_OBJ_REGS_READ, 54, (uint64_t)&rg, 0, 0);
	rg.rax = 777;
	rg.rip += 2;						/* in this layout rip is AT the syscall instruction */
	eq("answer it the long way (REGS_WRITE) ...", sot_obj(SOT_OBJ_REGS_WRITE, 54, (uint64_t)&rg, 0, 0), 0);
	m = (struct sot_msg){ .w = { SOT_INFO(0, 1, 0), 4242 } };	/* ... and a plain reply: its word must NOT become rax */
	eq("...then resume with a plain reply", sot_reply(&m), 0);

	/* the fault frame: the handler offers a page and the kernel writes the saved registers there */
	{
		volatile uint64_t *ff = (volatile uint64_t *)FFVA;

		eq("arena F for the fault frame", arena(55, 4) > 0, 1);
		eq("fault frame: a writable frame", frame(55, 1, 56), 0);
		eq("...mapped in the handler", map(56, FFVA, SOT_R | SOT_W), 0);
		eq("...and a read-only copy of it", sot_obj(SOT_OBJ_COPY, 56, 57, SOT_R, 0), 0);
		eq("a read-only frame is no fault frame", sot_obj(SOT_OBJ_SET_FAULTFRAME, 57, 0, 0, 0), -SOT_EINVAL);
		eq("an endpoint is no fault frame", sot_obj(SOT_OBJ_SET_FAULTFRAME, 51, 0, 0, 0), -SOT_EINVAL);
		eq("a writable frame is", sot_obj(SOT_OBJ_SET_FAULTFRAME, 56, 0, 0, 0), 0);

		eq("its fourth syscall reaches the handler", sot_recv(53, &m), 0);
		eq("...through the fault frame: label flag set", (int64_t)SOT_INFO_LABEL(m.w[0]), 2 | SOT_FAULT_FRAME);
		eq("...three words in registers, none in the IPC buffer", (int64_t)SOT_INFO_LEN(m.w[0]), 3);
		eq("...rax = the number, in the frame", (int64_t)ff[0], 42);
		eq("...rdx, rsi, rdi = the arguments, in the frame", (int64_t)(ff[3] * 100 + ff[4] * 10 + ff[5]), 3 * 100 + 2 * 10 + 1);
		eq("the frame's arena dies while the guest waits", sot_obj(SOT_OBJ_KILL, 55, 0, 0, 0), 0);
		m = (struct sot_msg){ .w = { SOT_INFO(SOT_REPLY_SYSRET, 1, 0), 6666 } };
		eq("answer it", sot_reply(&m), 0);

		eq("its fifth syscall reaches the handler", sot_recv(53, &m), 0);
		eq("...its frame is gone: the message comes the old way, no flag", (int64_t)SOT_INFO_LABEL(m.w[0]), 2);
		eq("...with all 19 words", (int64_t)SOT_INFO_LEN(m.w[0]), 19);
		eq("...rax = the number", (int64_t)m.w[1], 43);
		eq("back to the legacy layout for the rest", sot_obj(SOT_OBJ_TCB_FLAGS, 54, 8, 0, 0) & 8, 0);
		m = (struct sot_msg){ .w = { SOT_INFO(SOT_REPLY_SYSRET, 1, 0), 7777 } };
		eq("answer it", sot_reply(&m), 0);
	}

	eq("the guest's wild read reaches the handler", sot_recv(53, &m), 0);
	eq("the one-reply answer arrived in rax", (int64_t)guest_ret2, 5555);
	eq("...rip moved past the syscall and a callee-saved register survived", (int64_t)guest_keep, 0x1234ABCD);
	eq("the long-way answer arrived untouched by a plain reply", (int64_t)guest_ret3, 777);
	eq("the frame-delivered syscall was answered", (int64_t)guest_ret4, 6666);
	eq("...and so was the one after its frame died", (int64_t)guest_ret5, 7777);
	eq("...as an exception", (int64_t)(SOT_INFO_LABEL(m.w[0]) & 0xFF), SOT_FAULT_EXCEPTION);
	eq("...a page fault", (int64_t)(SOT_INFO_LABEL(m.w[0]) >> 8), 14);
	eq("...at the address it touched", (int64_t)m.w[3], (int64_t)UNMAPPED);
	eq("the syscall answer arrived in the guest", (int64_t)guest_ret, 1234);
	(void)sot_obj(SOT_OBJ_REGS_READ, 54, (uint64_t)&rg, 0, 0);
	rg.rip = (uint64_t)recover;
	eq("repair: continue in recover()", sot_obj(SOT_OBJ_REGS_WRITE, 54, (uint64_t)&rg, 0, 0), 0);
	eq("resume it again", sot_reply(&m), 0);

	eq("the guest's exit reaches the handler", sot_recv(53, &m), 0);
	eq("...it did run recover()", (int64_t)guest_recovered, 1);
	eq("...with the exit number", (int64_t)m.w[2], 60);
	eq("a thread that is not waiting has no registers to read", sot_obj(SOT_OBJ_REGS_READ, 28, (uint64_t)&rg, 0, 0), -SOT_EINVAL);
	eq("the handler ends the guest by killing its arena", sot_obj(SOT_OBJ_KILL, 50, 0, 0, 0), 0);
	sot_sleep(2);
	eq("...the guest is gone", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0), base);
	eq("reap G", sot_obj(SOT_OBJ_REAP, 50, 0, 0, 0), 0);
}

/* ---- processes: their own CNode, VSpace and TCB, configured from outside ---- */
__asm__(".text\n.global child_a_start\nchild_a_start:\n"
	"mov $7,%eax\n mov $1,%edi\n mov $409600,%esi\n xor %edx,%edx\n xor %r8d,%r8d\n xor %r9d,%r9d\n syscall\n"
	"mov $7,%eax\n mov $1,%edi\n syscall\n"		/* second call carries the first reply's word */
	"mov $2,%eax\n xor %edi,%edi\n syscall\n1: jmp 1b\n.global child_a_end\nchild_a_end:\n"
	".global child_b_start\nchild_b_start:\n"
	"movabs $0x8040000000,%rbx\n mov (%rbx),%rax\n2: jmp 2b\n.global child_b_end\nchild_b_end:\n");
extern const uint8_t child_a_start[], child_a_end[], child_b_start[], child_b_end[];

#define CHILD_CODE	0x0000000000400000ULL		/* where a Linux binary is linked: free now that the kernel is in the upper half */
#define CHILD_STACK	0x00007FFFFFFDE000ULL

/* slots base+0 cnode, +1 vspace, +2 tcb, +3 code frame, +4 stack frame; everything but the resume */
static int64_t
spawn(uint64_t base, uint64_t arena_slot, const uint8_t *cs, const uint8_t *ce, uint64_t fault_src_slot, uint64_t vs_pages)
{
	struct sot_tcb_cfg cfg = { .mask = SOT_CFG_ALL, .cnode = base, .vspace = base + 1, .fault = fault_src_slot ? 3 : 0, .prio = 10,
	    .entry = CHILD_CODE, .sp = CHILD_STACK + 4096 - 16 };
	volatile uint8_t *stage = (volatile uint8_t *)VA(20);
	int64_t r;

	if ((r = sot_obj(SOT_OBJ_RETYPE, arena_slot, SOT_T_CNODE, 1, base)) != 0 ||
	    (r = sot_obj(SOT_OBJ_RETYPE, arena_slot, SOT_T_VSPACE, vs_pages, base + 1)) != 0 ||
	    (r = sot_obj(SOT_OBJ_RETYPE, arena_slot, SOT_T_TCB, 1, base + 2)) != 0 ||
	    (r = frame(arena_slot, 1, base + 3)) != 0 || (r = frame(arena_slot, 1, base + 4)) != 0)
		return r;
	if (fault_src_slot) {			/* the fault endpoint is named in the child's own cspace, so it goes in first */
		struct sot_cnode_op fc = { base, 3, SOT_CNODE_SELF, fault_src_slot, SOT_W, SOT_KEEP_BADGE };

		if ((r = sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&fc, 0, 0, 0)) != 0)
			return r;
	}
	if ((r = map(base + 3, VA(20), SOT_R | SOT_W)) != 0)		/* stage the code through our own space, then take it away */
		return r;
	for (const uint8_t *p = cs; p < ce; p++)
		stage[p - cs] = *p;
	if ((r = sot_obj(SOT_OBJ_UNMAP, VA(20), SOT_CNODE_SELF, 0, 0)) != 0)
		return r;
	if ((r = sot_obj(SOT_OBJ_MAP, base + 3, CHILD_CODE, SOT_R | SOT_X, base + 1)) != 0)
		return r;
	if ((r = sot_obj(SOT_OBJ_MAP, base + 4, CHILD_STACK, SOT_R | SOT_W, base + 1)) != 0)
		return r;
	return sot_obj(SOT_OBJ_TCB_CONFIGURE, base + 2, (uint64_t)&cfg, 0, 0);
}

static void
processes(void)
{
	struct sot_cnode_op co = { 60, 1, SOT_CNODE_SELF, 22, SOT_W, 5 };
	struct sot_msg m = { 0 };
	struct sot_regs rg;
	int64_t nthreads = sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0);

	for (unsigned sl = 21; sl < 100; sl++)		/* stale slots from earlier scenarios (their arenas are gone) */
		if (sl != 22 || 1)
			(void)sot_obj(SOT_OBJ_DELETE, sl, 0, 0, 0);
	eq("arena P", arena(60, 40) > 0, 1);
	/* re-use the endpoint made by ipc_objects: it died with arena A, so make a new one here */
	eq("arena for the service", arena(9, 4) > 0, 1);
	eq("service endpoint", sot_obj(SOT_OBJ_RETYPE, 9, SOT_T_ENDPOINT, 1, 21), 0);
	eq("its send capability", sot_obj(SOT_OBJ_COPY, 21, 22, SOT_W, 77), 0);
	eq("its receive capability", sot_obj(SOT_OBJ_COPY, 21, 23, SOT_R, 0), 0);
	co.dst_cnode = 70;
	eq("spawn a child", spawn(70, 60, child_a_start, child_a_end, 0, 12), 0);
	eq("a page of the child's space cannot be mapped over", sot_obj(SOT_OBJ_MAP, 74, CHILD_STACK, SOT_R, 71), -SOT_EEXIST);
	eq("copy the service capability into the child's CNode, minting a badge",
	    sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&co, 0, 0, 0), 0);
	eq("the copy is really there (nothing in slot 1 before, a send capability now)",
	    sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&co, 0, 0, 0), -SOT_EINVAL);
	eq("start the child", sot_obj(SOT_OBJ_TCB_RESUME, 72, 0, 0, 0), 0);
	eq("...a second resume is refused", sot_obj(SOT_OBJ_TCB_RESUME, 72, 0, 0, 0), -SOT_EEXIST);
	eq("the child calls through the capability we put in ITS cspace", sot_recv(23, &m), 0);
	eq("...with the badge we minted for it", (int64_t)m.badge, 5);
	eq("...and its label", (int64_t)SOT_INFO_LABEL(m.w[0]), 100);
	m.w[0] = SOT_INFO(200, 0, 0);
	eq("answer", sot_reply(&m), 0);
	eq("the reply reached the child, which runs in its own space", sot_recv(23, &m), 0);
	eq("...it sent back what we answered", (int64_t)SOT_INFO_LABEL(m.w[0]), 200);
	eq("answer again", sot_reply(&m), 0);
	sot_sleep(3);

	/* isolation: the second child can read nothing of ours, and its page fault goes to ITS handler */
	eq("fault endpoint for the second child", sot_obj(SOT_OBJ_RETYPE, 9, SOT_T_ENDPOINT, 1, 30), 0);
	eq("...send", sot_obj(SOT_OBJ_COPY, 30, 31, SOT_W, 3), 0);
	eq("...receive", sot_obj(SOT_OBJ_COPY, 30, 32, SOT_R, 0), 0);
	eq("spawn the hostile child (its fault endpoint travels into its own cspace)", spawn(80, 60, child_b_start, child_b_end, 31, 12), 0);
	eq("start it", sot_obj(SOT_OBJ_TCB_RESUME, 82, 0, 0, 0), 0);
	eq("its wild read arrives at the handler", sot_recv(32, &m), 0);
	eq("...as a page fault", (int64_t)(SOT_INFO_LABEL(m.w[0]) >> 8), 14);
	eq("...on the address that is ours, not its", (int64_t)m.w[3], (int64_t)VA(0));
	eq("...with the badge of its fault capability", (int64_t)m.badge, 3);
	eq("a child of another space has no registers we can touch without a capability", sot_obj(SOT_OBJ_REGS_READ, 5, (uint64_t)&rg, 0, 0), -SOT_EINVAL);
	eq("its registers are readable now", sot_obj(SOT_OBJ_REGS_READ, 82, (uint64_t)&rg, 0, 0), 0);
	eq("...rip is inside its own code", rg.rip >= CHILD_CODE && rg.rip < CHILD_CODE + 4096, 1);
	eq("kill the process by killing its arena", sot_obj(SOT_OBJ_KILL, 60, 0, 0, 0), 0);
	sot_sleep(2);
	eq("...and no thread of the process is left", sot_obj(SOT_OBJ_STAT, 0, 0, 0, 0), nthreads);
	eq("its memory is reaped", sot_obj(SOT_OBJ_REAP, 60, 0, 0, 0), 0);

	/* a VSpace with a tiny table pool refuses a mapping and leaves nothing half-mapped */
	eq("arena T", arena(60, 12) > 0, 1);
	eq("small VSpace (header, PML4, two table pages)", sot_obj(SOT_OBJ_RETYPE, 60, SOT_T_VSPACE, 4, 61), 0);
	eq("a frame", frame(60, 1, 62), 0);
	eq("three table levels do not fit in two pages", sot_obj(SOT_OBJ_MAP, 62, CHILD_CODE, SOT_R, 61), -SOT_ENOMEM);
	eq("...and it stays refused, nothing is left mapped", sot_obj(SOT_OBJ_MAP, 62, CHILD_CODE, SOT_R, 61), -SOT_ENOMEM);
	eq("kill T", sot_obj(SOT_OBJ_KILL, 60, 0, 0, 0), 0);
	eq("reap T", sot_obj(SOT_OBJ_REAP, 60, 0, 0, 0), 0);

	/* a CNode's capabilities are given back with it: 3000 rounds would exhaust the table of 2048 otherwise */
	for (unsigned i = 0; i < 3000; i++) {
		struct sot_cnode_op c2 = { 61, 3, SOT_CNODE_SELF, 22, SOT_W, 1 };

		(void)sot_obj(SOT_OBJ_DELETE, 61, 0, 0, 0);		/* the previous round's stale capability */
		if (arena(60, 2) <= 0 || sot_obj(SOT_OBJ_RETYPE, 60, SOT_T_CNODE, 1, 61) != 0 ||
		    sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&c2, 0, 0, 0) != 0 || sot_obj(SOT_OBJ_KILL, 60, 0, 0, 0) != 0 ||
		    sot_obj(SOT_OBJ_REAP, 60, 0, 0, 0) != 0)
			fail("cnode create/copy/kill round", i);
	}
	checks++;
}

/* ---- long messages and capability transfer ---- */
static struct sot_ipcbuf cbuf __attribute__((aligned(1024))), srvbuf __attribute__((aligned(1024)));
static volatile uint64_t srv_info, srv_mr3, srv_mr9, srv_i100, srv_i101, srv_i102, srv_badge, srv_done;

static void
longsrv(void)
{
	struct sot_msg m = { 0 };

	if (sot_obj(SOT_OBJ_SET_IPCBUF, (uint64_t)&srvbuf, 0, 0, 0) != 0)
		sot_exit(4);
	srvbuf.recv_index = 100;
	for (;;) {
		if (sot_recv(94, &m) != 0) {
			sot_sleep(1);
			continue;
		}
		srv_info = m.w[0];
		srv_mr3 = srvbuf.mr[3];
		srv_mr9 = srvbuf.mr[9];
		srv_i100 = (uint64_t)sot_obj(SOT_OBJ_INFO, 100, 0, 0, 0);
		srv_i101 = (uint64_t)sot_obj(SOT_OBJ_INFO, 101, 0, 0, 0);
		srv_i102 = (uint64_t)sot_obj(SOT_OBJ_INFO, 102, 0, 0, 0);
		srv_badge = m.badge;
		if (SOT_INFO_LABEL(m.w[0]) == 0x77)		/* use the notification capability that was transferred to us */
			(void)sot_signal(100);
		srvbuf.mr[3] = 7;
		srvbuf.mr[4] = 8;
		srvbuf.mr[5] = 9;
		m.w[0] = SOT_INFO(0x99, 6, 0);
		m.w[1] = 1;
		m.w[2] = 2;
		m.w[3] = 3;
		srv_done++;
		(void)sot_reply(&m);
		(void)sot_obj(SOT_OBJ_DELETE, 100, 0, 0, 0);	/* tidy up for the next round */
		(void)sot_obj(SOT_OBJ_DELETE, 101, 0, 0, 0);
		(void)sot_obj(SOT_OBJ_DELETE, 102, 0, 0, 0);
	}
}

static void
long_ipc(void)
{
	struct sot_msg m = { 0 };
	uint64_t word = 0;

	for (unsigned sl = 90; sl < 120; sl++)
		(void)sot_obj(SOT_OBJ_DELETE, sl, 0, 0, 0);
	eq("arena L", arena(90, 12) > 0, 1);
	eq("endpoint", sot_obj(SOT_OBJ_RETYPE, 90, SOT_T_ENDPOINT, 1, 91), 0);
	eq("sender with grant", sot_obj(SOT_OBJ_COPY, 91, 92, SOT_W | SOT_GRANT, 0), 0);
	eq("sender without grant", sot_obj(SOT_OBJ_COPY, 91, 93, SOT_W, 0), 0);
	eq("receiver", sot_obj(SOT_OBJ_COPY, 91, 94, SOT_R, 0), 0);
	eq("notification", sot_obj(SOT_OBJ_RETYPE, 90, SOT_T_NOTIFICATION, 1, 95), 0);
	eq("wait side", sot_obj(SOT_OBJ_COPY, 95, 96, SOT_R, 0), 0);
	eq("signal side, badge 6, may be transferred", sot_obj(SOT_OBJ_COPY, 95, 97, SOT_W | SOT_GRANT, 6), 0);
	eq("tcb", sot_obj(SOT_OBJ_RETYPE, 90, SOT_T_TCB, 1, 98), 0);
	eq("buffer must be inside a page", sot_obj(SOT_OBJ_SET_IPCBUF, 0x0000008000000000ULL + 4096 - 8, 0, 0, 0), -SOT_EINVAL);
	eq("buffer must be a user address", sot_obj(SOT_OBJ_SET_IPCBUF, 0x1000, 0, 0, 0), -SOT_EINVAL);
	eq("start the server", sot_obj(SOT_OBJ_TCB_START, 98, (uint64_t)longsrv, STACK(0), 10), 0);
	eq("our own buffer", sot_obj(SOT_OBJ_SET_IPCBUF, (uint64_t)&cbuf, 0, 0, 0), 0);

	for (unsigned i = 3; i < 10; i++)
		cbuf.mr[i] = 1000 + i;
	cbuf.caps[0] = 97;			/* the signal capability with badge 6 */
	cbuf.caps[1] = 91;			/* the endpoint's own full capability */
	cbuf.recv_index = 110;
	m = (struct sot_msg){ .w = { SOT_INFO(0x77, 10, 2), 11, 12, 13 } };
	eq("call with 10 words and 2 capabilities", sot_call(92, &m), 0);
	eq("server saw label and length", (int64_t)srv_info, (int64_t)SOT_INFO(0x77, 10, 2));
	eq("...word 3 came through the buffers", (int64_t)srv_mr3, 1003);
	eq("...and word 9", (int64_t)srv_mr9, 1009);
	eq("...a notification capability arrived in slot 100", (int64_t)(srv_i100 & 0xFF), SOT_T_NOTIFICATION);
	eq("...an endpoint capability in slot 101", (int64_t)(srv_i101 & 0xFF), SOT_T_ENDPOINT);
	eq("...and nothing in slot 102", (int64_t)srv_i102, -SOT_EINVAL);
	eq("the reply came back long: label", (int64_t)SOT_INFO_LABEL(m.w[0]), 0x99);
	eq("...length", (int64_t)SOT_INFO_LEN(m.w[0]), 6);
	eq("...register words", (int64_t)(m.w[1] + m.w[2] * 10 + m.w[3] * 100), 1 + 20 + 300);
	eq("...and buffer words", (int64_t)(cbuf.mr[3] * 100 + cbuf.mr[4] * 10 + cbuf.mr[5]), 700 + 80 + 9);
	eq("the transferred signal capability kept its badge: server signalled, we wait", sot_wait(96, &word), 0);
	eq("...badge 6", (int64_t)word, 6);
	sot_sleep(2);

	/* without the grant right the capabilities are dropped, the words still arrive */
	srv_i102 = 0;
	for (unsigned i = 3; i < 10; i++)
		cbuf.mr[i] = 1000 + i;
	m = (struct sot_msg){ .w = { SOT_INFO(0x55, 10, 1), 0, 0, 0 } };
	cbuf.caps[0] = 91;
	eq("call through a capability without grant", sot_call(93, &m), 0);
	eq("...the words arrived", (int64_t)srv_mr3, 1003);
	eq("...the capability did not", (int64_t)srv_i100, -SOT_EINVAL);

	/* hostile: capabilities that are not ours, lengths past the end, a receiver slot already taken */
	for (unsigned i = 3; i < 10; i++)
		cbuf.mr[i] = 1000 + i;
	cbuf.caps[0] = 5;			/* empty slot */
	cbuf.caps[1] = UT;			/* the untyped: never transferable */
	m = (struct sot_msg){ .w = { SOT_INFO(0x56, 127, 2), 0, 0, 0 } };
	eq("call with junk capability slots and length 127", sot_call(92, &m), 0);
	eq("...length was clamped to 120 by the kernel", (int64_t)srv_info, (int64_t)SOT_INFO(0x56, 120, 0));
	eq("...and no junk capability arrived", (int64_t)srv_i100, -SOT_EINVAL);

	eq("kill L", sot_obj(SOT_OBJ_KILL, 90, 0, 0, 0), 0);
	sot_sleep(2);
	eq("reap L", sot_obj(SOT_OBJ_REAP, 90, 0, 0, 0), 0);
}

/* ---- I/O: ports, device memory, interrupts ---- */
#define IOP	SOT_ROOT_IOPORT_SLOT

static int64_t inb_(uint64_t slot, uint64_t port) { return sot_obj(SOT_OBJ_IOPORT_IN, slot, port, 1, 0); }
static int64_t outb_(uint64_t slot, uint64_t port, uint64_t v) { return sot_obj(SOT_OBJ_IOPORT_OUT, slot, port, 1, v); }

static void
io_tests(void)
{
	uint64_t word = 0;
	volatile uint64_t *hpet = (volatile uint64_t *)VA(30);

	for (unsigned sl = 120; sl < 140; sl++)
		(void)sot_obj(SOT_OBJ_DELETE, sl, 0, 0, 0);
	eq("read the serial line status through the root's IOPort capability", inb_(IOP, 0x3FD) & 0x60, 0x60);
	eq("a narrower capability: the serial ports only", sot_obj(SOT_OBJ_IOPORT_MINT, IOP, 120, 0x3F8, 0x3FF), 0);
	eq("...works inside its range", inb_(120, 0x3FD) & 0x60, 0x60);
	eq("...refuses the keyboard controller", inb_(120, 0x60), -SOT_EPERM);
	eq("...refuses a range that straddles its end", sot_obj(SOT_OBJ_IOPORT_IN, 120, 0x3FF, 2, 0), -SOT_EPERM);
	eq("...cannot be widened", sot_obj(SOT_OBJ_IOPORT_MINT, 120, 121, 0x3F0, 0x3FF), -SOT_EINVAL);
	eq("...can be narrowed again", sot_obj(SOT_OBJ_IOPORT_MINT, 120, 121, 0x3F8, 0x3F8), 0);
	eq("...an odd access size is refused", sot_obj(SOT_OBJ_IOPORT_IN, 120, 0x3F8, 3, 0), -SOT_EPERM);
	for (const char *p = "io: bytes written through an IOPort capability\n"; *p; p++)
		(void)outb_(121, 0x3F8, (uint8_t)*p);
	eq("a slot that is not an IOPort is refused", inb_(UT, 0x3FD), -SOT_EPERM);

	eq("device memory: the HPET", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0xFED00000ULL, 1, 122), 0);
	eq("...mapped uncached and read/write", map(122, VA(30), SOT_R | SOT_W), 0);
	eq("...its capability register carries Intel's vendor id", (int64_t)((*hpet >> 16) & 0xFFFF), 0x8086);
	eq("RAM is not device memory", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0x2000000ULL, 1, 123), -SOT_EPERM);
	eq("the local APIC is the kernel's", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0xFEE00000ULL, 1, 123), -SOT_EPERM);
	eq("the I/O APIC is the kernel's", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0xFEC00000ULL, 1, 123), -SOT_EPERM);
	eq("the legacy hole is not for sale", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0xB8000, 1, 123), -SOT_EPERM);
	eq("an unaligned address is refused", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0xFED00800ULL, 1, 123), -SOT_EINVAL);
	eq("unmap it", sot_obj(SOT_OBJ_UNMAP, VA(30), SOT_CNODE_SELF, 0, 0), 0);

	/* K1 · a device capability is revocable, and what it mapped goes with it (it used to outlive its capability) */
	eq("K1: map the HPET frame again", map(122, VA(30), SOT_R | SOT_W), 0);
	eq("K1: a copy of the frame capability", sot_obj(SOT_OBJ_COPY, 122, 130, 7, 0), 0);
	eq("K1: ...mapped at a second address", map(130, VA(31), SOT_R | SOT_W), 0);
	eq("K1: revoking the original", sot_obj(SOT_OBJ_REVOKE, 122, 0, 0, 0), 0);
	eq("K1: ...the copy can no longer map", map(130, VA(32), SOT_R), -SOT_EINVAL);
	eq("K1: ...and its mapping went with it: the address is free", map(122, VA(31), SOT_R | SOT_W), 0);
	eq("K1: ...the original keeps its own mapping", map(122, VA(30), SOT_R | SOT_W), -SOT_EEXIST);
	eq("K1: deleting the frame capability", sot_obj(SOT_OBJ_DELETE, 122, 0, 0, 0), 0);
	eq("K1: ...a fresh one for the same device", sot_obj(SOT_OBJ_DEVFRAME, SOT_ROOT_DEVMEM_SLOT, 0xFED00000ULL, 1, 122), 0);
	eq("K1: ...finds both addresses free: the deleted one unmapped what it mapped", map(122, VA(30), SOT_R) == 0 && map(122, VA(31), SOT_R) == 0, 1);
	eq("K1: ...clean up", sot_obj(SOT_OBJ_DELETE, 122, 0, 0, 0), 0);
	eq("K1: an IOPort for the serial line", sot_obj(SOT_OBJ_IOPORT_MINT, IOP, 131, 0x3F8, 0x3FF), 0);
	eq("K1: ...a copy of it", sot_obj(SOT_OBJ_COPY, 131, 132, 7, 0), 0);
	eq("K1: ...a narrower one minted from the copy", sot_obj(SOT_OBJ_IOPORT_MINT, 132, 133, 0x3FD, 0x3FD), 0);
	eq("K1: ...works", inb_(133, 0x3FD) & 0x60, 0x60);
	eq("K1: revoking the first", sot_obj(SOT_OBJ_REVOKE, 131, 0, 0, 0), 0);
	eq("K1: ...kills the copy", inb_(132, 0x3FD), -SOT_EPERM);
	eq("K1: ...and the one minted from it", inb_(133, 0x3FD), -SOT_EPERM);
	eq("K1: ...while the revoker keeps working", inb_(131, 0x3FD) & 0x60, 0x60);
	eq("K1: a middle capability", sot_obj(SOT_OBJ_IOPORT_MINT, 131, 134, 0x3F8, 0x3FF), 0);
	eq("K1: ...and its child", sot_obj(SOT_OBJ_IOPORT_MINT, 134, 135, 0x3FD, 0x3FD), 0);
	eq("K1: deleting the middle one", sot_obj(SOT_OBJ_DELETE, 134, 0, 0, 0), 0);
	eq("K1: ...leaves its child working", inb_(135, 0x3FD) & 0x60, 0x60);
	eq("K1: ...and hands it up: revoking the first still reaches it", sot_obj(SOT_OBJ_REVOKE, 131, 0, 0, 0) == 0 && inb_(135, 0x3FD) == -SOT_EPERM, 1);
	for (unsigned sl = 130; sl < 136; sl++)
		(void)sot_obj(SOT_OBJ_DELETE, sl, 0, 0, 0);

	eq("arena I", arena(124, 4) > 0, 1);
	eq("notification", sot_obj(SOT_OBJ_RETYPE, 124, SOT_T_NOTIFICATION, 1, 125), 0);
	eq("its signal side, badge 0x10", sot_obj(SOT_OBJ_COPY, 125, 126, SOT_W, 0x10), 0);
	eq("its wait side", sot_obj(SOT_OBJ_COPY, 125, 127, SOT_R, 0), 0);
	eq("a wait-only capability cannot be an interrupt's target", sot_obj(SOT_OBJ_IRQ_BIND, SOT_ROOT_IRQCTL_SLOT, 4, 127, 128), -SOT_EINVAL);
	eq("bind the serial line (GSI 4) to it", sot_obj(SOT_OBJ_IRQ_BIND, SOT_ROOT_IRQCTL_SLOT, 4, 126, 128), 0);
	eq("a line has one owner", sot_obj(SOT_OBJ_IRQ_BIND, SOT_ROOT_IRQCTL_SLOT, 4, 126, 129), -SOT_EEXIST);
	eq("a line past the table is refused", sot_obj(SOT_OBJ_IRQ_BIND, SOT_ROOT_IRQCTL_SLOT, 200, 126, 129), -SOT_EINVAL);
	eq("ask the UART for a transmit-empty interrupt", outb_(120, 0x3F9, 0x02), 0);
	eq("the device's interrupt arrives as a notification", sot_wait(127, &word), 0);
	eq("...carrying the badge of the bound capability", (int64_t)word, 0x10);
	eq("quiet the device", outb_(120, 0x3F9, 0x00), 0);
	eq("acknowledge (unmask)", sot_obj(SOT_OBJ_IRQ_ACK, 128, 0, 0, 0), 0);
	eq("clearing the handler releases the line", sot_obj(SOT_OBJ_IRQ_CLEAR, 128, 0, 0, 0), 0);
	eq("...so it can be bound again (a second handler, same line)", sot_obj(SOT_OBJ_IRQ_SET, 128, 126, 0, 0), 0);
	eq("...and released", sot_obj(SOT_OBJ_IRQ_CLEAR, 128, 0, 0, 0), 0);
	eq("delete the handler", sot_obj(SOT_OBJ_DELETE, 128, 0, 0, 0), 0);
	eq("kill I", sot_obj(SOT_OBJ_KILL, 124, 0, 0, 0), 0);
	eq("reap I", sot_obj(SOT_OBJ_REAP, 124, 0, 0, 0), 0);
}

/* ---- IPC: one recv/send for endpoints and notifications, non-blocking variants, saved callers ---- */
static volatile uint64_t sc_r1, sc_r2, sc_saved;

static void
sc_client1(void)
{
	struct sot_msg m = { .w = { SOT_INFO(1, 0, 0) } };

	(void)sot_call(172, &m);
	sc_r1 = SOT_INFO_LABEL(m.w[0]);
	sot_exit(0);
}

static void
sc_client2(void)
{
	struct sot_msg m = { .w = { SOT_INFO(2, 0, 0) } };

	(void)sot_call(172, &m);
	sc_r2 = SOT_INFO_LABEL(m.w[0]);
	sot_exit(0);
}

static void
sc_server(void)
{
	struct sot_msg m = { 0 };
	uint64_t got1, got2;

	(void)sot_recv(173, &m);
	got1 = SOT_INFO_LABEL(m.w[0]);
	if (sot_obj(SOT_OBJ_SAVE_CALLER, 160, 0, 0, 0) != 0)
		sot_exit(5);
	(void)sot_recv(173, &m);
	got2 = SOT_INFO_LABEL(m.w[0]);
	if (sot_obj(SOT_OBJ_SAVE_CALLER, 161, 0, 0, 0) != 0)
		sot_exit(6);
	sc_saved = 1;
	m.w[0] = SOT_INFO(got2 * 10 + 2, 0, 0);		/* answer the SECOND caller first, through its saved reply */
	(void)sot_send(161, &m);
	m.w[0] = SOT_INFO(got1 * 10 + 1, 0, 0);
	(void)sot_send(160, &m);
	sot_exit(0);
}

static void
sot_shaped(void)
{
	struct sot_msg m = { .w = { 99, 99, 99, 99 } };

	for (unsigned sl = 170; sl < 190; sl++)
		(void)sot_obj(SOT_OBJ_DELETE, sl, 0, 0, 0);
	(void)sot_obj(SOT_OBJ_DELETE, 160, 0, 0, 0);
	(void)sot_obj(SOT_OBJ_DELETE, 161, 0, 0, 0);
	eq("arena S", arena(170, 12) > 0, 1);
	eq("endpoint", sot_obj(SOT_OBJ_RETYPE, 170, SOT_T_ENDPOINT, 1, 171), 0);
	eq("send side", sot_obj(SOT_OBJ_COPY, 171, 172, SOT_W, 0), 0);
	eq("recv side", sot_obj(SOT_OBJ_COPY, 171, 173, SOT_R, 0), 0);
	eq("Poll on an empty endpoint returns at once", sot_ipc(SOT_SYS_RECV, 173 | SOT_IPC_NB, &m), 0);
	eq("...with an empty message and badge 0", (int64_t)(m.w[0] | m.badge), 0);
	eq("NBSend with nobody listening is dropped", sot_ipc(SOT_SYS_SEND, 172 | SOT_IPC_NB, &m), 0);
	eq("notification", sot_obj(SOT_OBJ_RETYPE, 170, SOT_T_NOTIFICATION, 1, 174), 0);
	eq("signal side, badge 5", sot_obj(SOT_OBJ_COPY, 174, 175, SOT_W, 5), 0);
	eq("wait side", sot_obj(SOT_OBJ_COPY, 174, 176, SOT_R, 0), 0);
	eq("Poll on a quiet notification", sot_ipc(SOT_SYS_RECV, 176 | SOT_IPC_NB, &m), 0);
	eq("...badge 0", (int64_t)m.badge, 0);
	eq("Send on a notification is a signal", sot_send(175, &m), 0);
	eq("Recv on a notification is a wait", sot_recv(176, &m), 0);
	eq("...the badge came back", (int64_t)m.badge, 5);
	eq("a wait-side capability cannot signal", sot_send(176, &m), -SOT_EINVAL);
	eq("tcb 1", sot_obj(SOT_OBJ_RETYPE, 170, SOT_T_TCB, 1, 177), 0);
	eq("tcb 2", sot_obj(SOT_OBJ_RETYPE, 170, SOT_T_TCB, 1, 178), 0);
	eq("tcb 3", sot_obj(SOT_OBJ_RETYPE, 170, SOT_T_TCB, 1, 179), 0);
	eq("server", sot_obj(SOT_OBJ_TCB_START, 179, (uint64_t)sc_server, STACK(0), 12), 0);
	eq("client 1", sot_obj(SOT_OBJ_TCB_START, 177, (uint64_t)sc_client1, STACK(1), 10), 0);
	sot_sleep(2);
	eq("client 2", sot_obj(SOT_OBJ_TCB_START, 178, (uint64_t)sc_client2, STACK(2), 10), 0);
	until(&sc_saved, "the server holds two callers at once");
	for (unsigned i = 0; i < 3000 && (sc_r1 == 0 || sc_r2 == 0); i++)
		sot_sleep(1);
	eq("client 1 got ITS answer though it was answered last", (int64_t)sc_r1, 11);
	eq("client 2 got its own", (int64_t)sc_r2, 22);
	eq("a saved reply is used once", sot_obj(SOT_OBJ_DELETE, 160, 0, 0, 0), -SOT_EINVAL);
	eq("kill S", sot_obj(SOT_OBJ_KILL, 170, 0, 0, 0), 0);
	eq("reap S", sot_obj(SOT_OBJ_REAP, 170, 0, 0, 0), 0);
}

/* ---- TCB control: registers before start, suspend/resume, cancelled IPC that is retried, priority ---- */
static volatile uint64_t tc_arg, tc_count, tc_got;

static void
tc_worker(uint64_t arg)
{
	tc_arg = arg;
	for (;;)
		tc_count++;
}

static void
tc_receiver(void)
{
	struct sot_msg m = { 0 };

	(void)sot_recv(193, &m);
	tc_got = SOT_INFO_LABEL(m.w[0]);
	sot_exit(0);
}

static void
tcb_control(void)
{
	struct sot_tcb_cfg cfg = { .mask = SOT_CFG_SPACE | SOT_CFG_PRIO, .cnode = SOT_CNODE_SELF, .vspace = SOT_CNODE_SELF, .prio = 8 };
	struct sot_regs rg = { 0 };
	struct sot_msg m = { .w = { SOT_INFO(31, 0, 0) } };
	uint64_t c1, c2;

	for (unsigned sl = 190; sl < 200; sl++)
		(void)sot_obj(SOT_OBJ_DELETE, sl, 0, 0, 0);
	eq("arena T", arena(190, 12) > 0, 1);
	eq("tcb", sot_obj(SOT_OBJ_RETYPE, 190, SOT_T_TCB, 1, 191), 0);
	eq("configure the spaces and the priority only", sot_obj(SOT_OBJ_TCB_CONFIGURE, 191, (uint64_t)&cfg, 0, 0), 0);
	eq("no context yet: resume is refused", sot_obj(SOT_OBJ_TCB_RESUME, 191, 0, 0, 0), -SOT_EINVAL);
	eq("registers of a thread that has not started", sot_obj(SOT_OBJ_REGS_READ, 191, (uint64_t)&rg, 0, 0), 0);
	rg.rip = (uint64_t)tc_worker;
	rg.rsp = STACK(3);
	rg.rdi = 77;
	eq("write its initial registers", sot_obj(SOT_OBJ_REGS_WRITE, 191, (uint64_t)&rg, 0, 0), 0);
	eq("a kernel rip is refused here too", (rg.rip = 0xFFFFFFFF80000000ULL, sot_obj(SOT_OBJ_REGS_WRITE, 191, (uint64_t)&rg, 0, 0)), -SOT_EINVAL);
	eq("start it", sot_obj(SOT_OBJ_TCB_RESUME, 191, 0, 0, 0), 0);
	sot_sleep(3);
	eq("it began with the registers we wrote (rdi = 77)", (int64_t)tc_arg, 77);
	eq("it is running", tc_count > 0, 1);
	eq("suspend it", sot_obj(SOT_OBJ_TCB_SUSPEND, 191, 0, 0, 0), 0);
	c1 = tc_count;
	sot_sleep(5);
	c2 = tc_count;
	eq("a suspended thread does not run", (int64_t)(c2 - c1), 0);
	eq("its registers can be read while suspended", sot_obj(SOT_OBJ_REGS_READ, 191, (uint64_t)&rg, 0, 0), 0);
	eq("...it is inside the worker", rg.rip >= (uint64_t)tc_worker && rg.rip < (uint64_t)tc_worker + 64, 1);
	eq("resume it", sot_obj(SOT_OBJ_TCB_RESUME, 191, 0, 0, 0), 0);
	eq("resuming a running thread is refused", sot_obj(SOT_OBJ_TCB_RESUME, 191, 0, 0, 0), -SOT_EEXIST);
	sot_sleep(5);
	eq("it runs again", tc_count > c2, 1);
	cfg = (struct sot_tcb_cfg){ .mask = SOT_CFG_PRIO, .prio = 1 };
	eq("change the priority of a running thread", sot_obj(SOT_OBJ_TCB_CONFIGURE, 191, (uint64_t)&cfg, 0, 0), 0);
	cfg = (struct sot_tcb_cfg){ .mask = SOT_CFG_SPACE, .cnode = SOT_CNODE_SELF, .vspace = SOT_CNODE_SELF };
	eq("the spaces of a started thread cannot change", sot_obj(SOT_OBJ_TCB_CONFIGURE, 191, (uint64_t)&cfg, 0, 0), -SOT_EEXIST);
	eq("kill the worker with its arena", sot_obj(SOT_OBJ_KILL, 190, 0, 0, 0), 0);
	eq("reap", sot_obj(SOT_OBJ_REAP, 190, 0, 0, 0), 0);
	(void)sot_obj(SOT_OBJ_DELETE, 191, 0, 0, 0);

	/* a thread blocked in Recv is suspended: its IPC is cancelled, and retried when it is resumed */
	eq("arena R", arena(190, 12) > 0, 1);
	eq("endpoint", sot_obj(SOT_OBJ_RETYPE, 190, SOT_T_ENDPOINT, 1, 192), 0);
	eq("recv side", sot_obj(SOT_OBJ_COPY, 192, 193, SOT_R, 0), 0);
	eq("send side", sot_obj(SOT_OBJ_COPY, 192, 194, SOT_W, 0), 0);
	eq("tcb", sot_obj(SOT_OBJ_RETYPE, 190, SOT_T_TCB, 1, 195), 0);
	eq("receiver", sot_obj(SOT_OBJ_TCB_START, 195, (uint64_t)tc_receiver, STACK(3), 10), 0);
	sot_sleep(3);
	eq("suspend it while it waits", sot_obj(SOT_OBJ_TCB_SUSPEND, 195, 0, 0, 0), 0);
	eq("resume it: it goes back to waiting", sot_obj(SOT_OBJ_TCB_RESUME, 195, 0, 0, 0), 0);
	sot_sleep(3);
	eq("a message now reaches it (the cancelled Recv was retried)", sot_send(194, &m), 0);
	sot_sleep(3);
	eq("...with the label we sent", (int64_t)tc_got, 31);
	eq("kill R", sot_obj(SOT_OBJ_KILL, 190, 0, 0, 0), 0);
	eq("reap R", sot_obj(SOT_OBJ_REAP, 190, 0, 0, 0), 0);
}

/* libsot's memory layer (sot/mem.h) against the real kernel: map, touch, unmap, recycle, and the all-or-nothing failure paths. */
#include <sot/mem.h>

static void
libsot_mem(void)
{
	uint64_t fl[32], sl[4], sl2[4];
	sot_va_range_t vr[8];
	sot_mem_t m;
	volatile uint64_t *p = (volatile uint64_t *)VA(30);

	sot_slots_init(&m.slots, 500, 503, fl, 32);	/* only THREE slots: a 4-page map must fail whole */
	sot_vareserve_init(&m.va, vr, 8);
	m.ut = UT;
	eq("libsot: 4 pages with 3 slots fails", sot_map_new(&m, VA(30), 4, SOT_R | SOT_W, sl), -1);
	eq("libsot: ...and leaks no slot", (int64_t)sot_slots_live(&m.slots), 0);
	eq("libsot: ...nor an address range", (int64_t)m.va.n, 0);
	eq("libsot: 3 pages fit", sot_map_new(&m, VA(30), 3, SOT_R | SOT_W, sl), 0);
	p[0] = 0x1122334455667788ULL;
	p[2 * 512] = 0xAABBCCDDEEFF0011ULL;		/* third page */
	eq("libsot: the first page holds what we wrote", (int64_t)p[0], 0x1122334455667788LL);
	eq("libsot: the third page holds what we wrote", (int64_t)p[2 * 512], (int64_t)0xAABBCCDDEEFF0011ULL);
	eq("libsot: the same range cannot be taken twice", sot_map_new(&m, VA(30), 1, SOT_R, sl2), -1);
	sot_unmap_free(&m, VA(30), 3, sl);
	eq("libsot: unmap_free returns every slot", (int64_t)sot_slots_live(&m.slots), 0);
	eq("libsot: ...and the range", (int64_t)m.va.n, 0);
	eq("libsot: the slots are recycled and the memory is zeroed again", sot_map_new(&m, VA(30), 3, SOT_R | SOT_W, sl2), 0);
	eq("libsot: a recycled page is zero", (int64_t)p[0], 0);
	sot_unmap_free(&m, VA(30), 3, sl2);
}

/* ---- libsot end to end on the real kernel: build an ELF around child A's code, parse it, create a process, load it, give it a
 * stack and a badged endpoint, start it, and talk to it ---- */
#include <sot/load.h>

static uint8_t elfimg[512];
static void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, (uint16_t)v); w16(p + 2, (uint16_t)(v >> 16)); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static void
libsot_proc(void)
{
	uint64_t fl[64], frames[4], fva[4], nfr, stack_slot[1], ep = 610, send = 611, recv = 612;
	sot_va_range_t mr[8], pr[8];
	struct sot_elf_plan plan;
	struct sot_msg msg = { 0 };
	sot_mem_t m;
	sot_proc_t p;
	uint64_t len = (uint64_t)(child_a_end - child_a_start);
	struct sot_retype rt = { UT, SOT_T_ENDPOINT, 1, SOT_CNODE_SELF, 610 };
	struct sot_cnode_op give;

	for (unsigned i = 0; i < sizeof elfimg; i++)
		elfimg[i] = 0;
	elfimg[0] = 0x7f; elfimg[1] = 'E'; elfimg[2] = 'L'; elfimg[3] = 'F';
	elfimg[4] = 2; elfimg[5] = 1; elfimg[6] = 1;
	w16(elfimg + 16, 2); w16(elfimg + 18, 62); w64(elfimg + 24, CHILD_CODE); w64(elfimg + 32, 64);
	w16(elfimg + 54, 56); w16(elfimg + 56, 1);
	w32(elfimg + 64, 1); w32(elfimg + 68, 5); w64(elfimg + 72, 0x80); w64(elfimg + 80, CHILD_CODE); w64(elfimg + 96, len); w64(elfimg + 104, len);
	for (uint64_t i = 0; i < len; i++)
		elfimg[0x80 + i] = child_a_start[i];

	sot_slots_init(&m.slots, 620, 700, fl, 64);
	sot_vareserve_init(&m.va, mr, 8);
	m.ut = UT;
	eq("libsot: the ELF built around child A is accepted", sot_elf_parse(elfimg, sizeof elfimg, &plan), 0);
	eq("libsot: one loadable segment, r-x", (int64_t)(plan.nseg * 100 + plan.seg[0].rights), 105);
	eq("libsot: create the process objects", sot_proc_create(&m, &p, 12, pr, 8), 0);
	eq("libsot: load the image into the child", sot_elf_load(&m, &p, elfimg, &plan, VA(22), frames, fva, 4, &nfr), 0);
	eq("libsot: ...one page", (int64_t)nfr, 1);
	eq("libsot: a stack for the child", sot_proc_map_new(&m, &p, CHILD_STACK, 1, SOT_R | SOT_W, stack_slot), 0);
	eq("libsot: the service endpoint", sot_obj(SOT_OBJ_RETYPE2, (uint64_t)&rt, 0, 0, 0), 0);
	eq("libsot: its send capability", sot_obj(SOT_OBJ_COPY, ep, send, SOT_W, 5), 0);
	eq("libsot: its receive capability", sot_obj(SOT_OBJ_COPY, ep, recv, SOT_R, 0), 0);
	give.dst_cnode = p.cnode; give.dst_idx = 1; give.src_cnode = SOT_CNODE_SELF; give.src_idx = send; give.rights = SOT_W; give.badge = SOT_KEEP_BADGE;
	eq("libsot: put the send capability in the child's CNode", sot_obj(SOT_OBJ_CNODE_COPY, (uint64_t)&give, 0, 0, 0), 0);
	eq("libsot: start the child", sot_proc_start(&p, CHILD_CODE, CHILD_STACK + 4096 - 16, 10, 0), 0);
	eq("libsot: the loaded child calls through its capability", sot_recv(recv, &msg), 0);
	eq("libsot: ...with the badge we minted", (int64_t)msg.badge, 5);
	eq("libsot: ...and the label its code sends", (int64_t)SOT_INFO_LABEL(msg.w[0]), 100);
	msg.w[0] = SOT_INFO(200, 0, 0);
	eq("libsot: answer", sot_reply(&msg), 0);
	eq("libsot: the child comes back with what we answered", sot_recv(recv, &msg), 0);
	eq("libsot: ...label 200", (int64_t)SOT_INFO_LABEL(msg.w[0]), 200);
	eq("libsot: answer again", sot_reply(&msg), 0);
	sot_sleep(3);
}

/* ---- sot/spawn.h on the real kernel: configure, give a capability (it must land in slot 8), launch with argv, and the child reads
 * its own initial stack the way a C runtime does and reports what it found through that capability ---- */
#include <sot/spawn.h>

__asm__(".text\n.global child_c_start\nchild_c_start:\n"
	"mov (%rsp),%r12\n mov 16(%rsp),%rbx\n movzbl (%rbx),%edx\n shl $12,%r12\n mov %r12,%rsi\n"
	"mov $7,%eax\n mov $8,%edi\n xor %r8d,%r8d\n xor %r9d,%r9d\n syscall\n"
	"mov $2,%eax\n xor %edi,%edi\n syscall\n1: jmp 1b\n.global child_c_end\nchild_c_end:\n");
extern const uint8_t child_c_start[], child_c_end[];

static void
libsot_spawn(void)
{
	uint64_t fl[64], frames[4], fva[4], ep = 640, send = 641, recv = 642, slot8;
	sot_va_range_t mr[8], pr[16];
	struct sot_msg msg = { 0 };
	struct sot_spawn_cfg cfg;
	struct sot_retype rt = { UT, SOT_T_ENDPOINT, 1, SOT_CNODE_SELF, 640 };
	const char *argv[3] = { "prog", "Z", "w" };
	uint64_t len = (uint64_t)(child_c_end - child_c_start);
	sot_mem_t m;
	sot_proc_t p;

	for (unsigned i = 0; i < sizeof elfimg; i++)
		elfimg[i] = 0;
	elfimg[0] = 0x7f; elfimg[1] = 'E'; elfimg[2] = 'L'; elfimg[3] = 'F';
	elfimg[4] = 2; elfimg[5] = 1; elfimg[6] = 1;
	w16(elfimg + 16, 2); w16(elfimg + 18, 62); w64(elfimg + 24, CHILD_CODE); w64(elfimg + 32, 64);
	w16(elfimg + 54, 56); w16(elfimg + 56, 1);
	w32(elfimg + 64, 1); w32(elfimg + 68, 5); w64(elfimg + 72, 0x80); w64(elfimg + 80, CHILD_CODE); w64(elfimg + 96, len); w64(elfimg + 104, len);
	for (uint64_t i = 0; i < len; i++)
		elfimg[0x80 + i] = child_c_start[i];

	sot_slots_init(&m.slots, 720, 800, fl, 64);
	sot_vareserve_init(&m.va, mr, 8);
	m.ut = UT;
	cfg.asid_src = 0; cfg.vs_pages = 24; cfg.cs_slots = 64; cfg.stack_pages = 4; cfg.prio = 10; cfg.fault_src = 0; cfg.elf_flags = 0;
	cfg.scratch_va = VA(23); cfg.frames = frames; cfg.fva = fva; cfg.frames_cap = 4; cfg.nframes = 0;
	eq("libsot spawn: configure (CNode 64 slots, VSpace, image, IPC buffer, stack)", sot_spawn_configure(&m, &p, pr, 16, elfimg, sizeof elfimg, &cfg), 0);
	eq("libsot spawn: the service endpoint", sot_obj(SOT_OBJ_RETYPE2, (uint64_t)&rt, 0, 0, 0), 0);
	eq("libsot spawn: its send capability", sot_obj(SOT_OBJ_COPY, ep, send, SOT_W, 9), 0);
	eq("libsot spawn: its receive capability", sot_obj(SOT_OBJ_COPY, ep, recv, SOT_R, 0), 0);
	slot8 = sot_cs_give(&p, send, SOT_W, SOT_KEEP_BADGE);
	eq("libsot spawn: the first capability given lands in slot 8", (int64_t)slot8, 8);
	eq("libsot spawn: launch with argv", sot_spawn_launch(&m, &p, VA(23), 10, 3, argv, 0, 0, 1), 0);
	eq("libsot spawn: the child reports through the capability", sot_recv(recv, &msg), 0);
	eq("libsot spawn: ...with the badge we gave it", (int64_t)msg.badge, 9);
	eq("libsot spawn: ...it saw argc = 3 on its stack", (int64_t)SOT_INFO_LABEL(msg.w[0]), 3);
	eq("libsot spawn: ...and argv[1][0] = 'Z'", (int64_t)msg.w[1], 'Z');
	msg.w[0] = SOT_INFO(1, 0, 0);
	eq("libsot spawn: answer, and the child exits", sot_reply(&msg), 0);
	sot_sleep(3);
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
#ifdef ROOT_WAIT_NMI			/* K-004 (tools/qemu_test.sh): where the processor is while QEMU's monitor sends the machine an NMI.  3: in ring 3 and nowhere else.  0: this thread asleep, so the kernel's own idle loop, in ring 0 */
	sot_puts(ROOT_WAIT_NMI == 3 ? "root: waiting for an NMI in ring 3\n" : "root: waiting for an NMI asleep, the processor idle in ring 0\n");
	if (ROOT_WAIT_NMI == 3)
		for (volatile uint64_t spin = 0; spin < (1ULL << 40); spin++)
			;
	else
		sot_sleep(100000);
	sot_puts("root: no NMI stopped the machine\n");
	sot_exit(0);
#endif
	objects();
	ipc_objects();
	wq_stale();
	ut_reset_busy();
	setprio();
	start_regs();
	reply_abandoned();
	vtsc_test();
	recycled_probe_test();
	faults();
	processes();
	long_ipc();
	io_tests();
	sot_shaped();
	tcb_control();
	libsot_mem();
	libsot_proc();
	libsot_spawn();
	sot_puts("root: kernel objects ok, ");
	sot_puthex(checks);
	sot_puts(" checks\n");
	sot_exit(0);
}
