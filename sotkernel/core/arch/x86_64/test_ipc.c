/*
 * test_ipc.c -- boot-time IPC scenarios (test code, not counted in the TCB).  Each scenario builds a few user
 * threads that share one address space and capability layout, runs them to completion under a deadline, and
 * checks the ORDER and content of what they printed.  A hang is a failure, not a silent pass.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "ipc.h"
#include "sched.h"
#include "syscall.h"
#include "uspace.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

extern const uint8_t prog_ipc_start[], prog_ipc_end[], i_server[], i_client[], i_server_die[], i_client_epipe[],
    i_hostile[], i_nwait[], i_nsignal[], i_victim[], i_controller[], i_recvone[], i_bench[];

static struct uas ias;
static struct cap_slot store[4][CS_SLOTS];
static struct cspace cs[4];
static char out[512];
static unsigned outn;

static uint64_t
va(const uint8_t *sym)
{
	return USER_BASE + (uint64_t)(sym - prog_ipc_start);
}

static struct tcb *
mk(const uint8_t *entry, unsigned stack, unsigned prio, struct cspace *c)
{
	struct tcb *t = thread_create_user(&ias, va(entry), USER_BASE + 0x101000 + stack * 0x1000ULL - 8, prio);

	t->cs = c;
	return t;
}

static void
cap(struct cspace *c, unsigned slot, uint8_t type, uint32_t obj, uint64_t badge)
{
	c->slot[slot].type = type;
	c->slot[slot].obj = obj;
	c->slot[slot].gen = 0;
	c->slot[slot].badge = badge;
}

static void
begin(void)
{
	for (unsigned i = 0; i < 4; i++) {
		cs[i].slot = store[i];
		cs[i].n = CS_SLOTS;
		for (unsigned s = 0; s < CS_SLOTS; s++)
			cs[i].slot[s] = (struct cap_slot){ 0 };
	}
	ipc_reset();
	console_capture_begin(out, sizeof(out));
}

static void
finish(const char *what)
{
	extern int sched_wait_all_user_until(uint64_t ticks);

	if (!sched_wait_all_user_until(3000))
		panic("ipc scenario '%s' HUNG: %u thread(s) still alive", what, sched_user_threads());
	outn = console_capture_end();
}

static int
has(const char *s)
{
	unsigned m = 0;

	while (s[m])
		m++;
	for (unsigned i = 0; i + m <= outn; i++) {
		unsigned k = 0;

		while (k < m && out[i + k] == s[k])
			k++;
		if (k == m)
			return 1;
	}
	return 0;
}

static int
before(const char *a, const char *b)
{
	unsigned ia = outn, ib = outn, ma = 0, mb = 0;

	while (a[ma]) ma++;
	while (b[mb]) mb++;
	for (unsigned i = 0; i + ma <= outn && ia == outn; i++) {
		unsigned k = 0;
		while (k < ma && out[i + k] == a[k]) k++;
		if (k == ma) ia = i;
	}
	for (unsigned i = 0; i + mb <= outn && ib == outn; i++) {
		unsigned k = 0;
		while (k < mb && out[i + k] == b[k]) k++;
		if (k == mb) ib = i;
	}
	return ia < outn && ib < outn && ia < ib;
}

static void
shell_sort(uint64_t *a, unsigned n)
{
	for (unsigned gap = n / 2; gap > 0; gap /= 2)
		for (unsigned i = gap; i < n; i++) {
			uint64_t v = a[i];
			unsigned j = i;

			for (; j >= gap && a[j - gap] > v; j -= gap)
				a[j] = a[j - gap];
			a[j] = v;
		}
}

void
ipc_selftest(void)
{
	uint8_t *code = boot_alloc(4096, 4096);
	uint8_t *bench = boot_alloc(8 * 4096, 4096);
	struct tcb *t;

	for (const uint8_t *p = prog_ipc_start; p < prog_ipc_end; p++)
		code[p - prog_ipc_start] = *p;
	uas_init(&ias);
	uas_map(&ias, USER_BASE, (uint64_t)code, UP_R | UP_X);
	for (unsigned i = 0; i < 8; i++)
		uas_map(&ias, USER_BASE + 0x101000 + i * 0x1000ULL - 0x1000 + 0x1000 - 0x1000, (uint64_t)boot_alloc(4096, 4096),
		    UP_R | UP_W);
	for (unsigned i = 0; i < 8; i++)
		uas_map(&ias, USER_BASE + 0x200000 + i * 0x1000ULL, (uint64_t)bench + i * 4096ULL, UP_R | UP_W);

	sched_init_once();
	sched_start_timer();

	/* 1. echo, server first: the server blocks in recv, the client's calls find it waiting */
	begin();
	cap(&cs[0], 0, CS_EP, 0, 0);			/* server: receive on ep0 */
	cap(&cs[1], 0, CS_EP, 0, 7);			/* client: ep0 with badge 7 */
	mk(i_server, 0, 5, &cs[0]);
	mk(i_client, 1, 5, &cs[1]);
	finish("echo, receiver waiting");
	KASSERT(has("OK\n") && !has("BAD"));
	/* 2. echo, client first (higher priority): the calls queue as senders, the server finds them queued */
	begin();
	cap(&cs[0], 0, CS_EP, 0, 0);
	cap(&cs[1], 0, CS_EP, 0, 7);
	mk(i_server, 0, 5, &cs[0]);
	mk(i_client, 1, 10, &cs[1]);
	finish("echo, sender waiting");
	KASSERT(has("OK\n") && !has("BAD"));
	/* 3. the server dies with a call unanswered: the caller gets -EPIPE instead of waiting for ever */
	begin();
	cap(&cs[0], 0, CS_EP, 0, 0);
	cap(&cs[1], 0, CS_EP, 0, 7);
	mk(i_server_die, 0, 5, &cs[0]);
	mk(i_client_epipe, 1, 5, &cs[1]);
	finish("server dies mid-call");
	KASSERT(has("EPIPE\n") && !has("BAD"));
	/* 4. misuse of every syscall returns an errno and nothing worse */
	begin();
	cap(&cs[0], 0, CS_EP, 0, 0);
	cap(&cs[0], 1, CS_NF, 0, 1);
	mk(i_hostile, 0, 5, &cs[0]);
	finish("hostile syscalls");
	KASSERT(has("H\n") && !has("HBAD"));
	/* 5. notifications: wait-then-signal, and signal-then-wait (the word must not be lost) */
	begin();
	cap(&cs[0], 0, CS_NF, 0, 0);
	cap(&cs[1], 0, CS_NF, 0, 5);
	mk(i_nwait, 0, 5, &cs[0]);
	mk(i_nsignal, 1, 4, &cs[1]);
	finish("notify: waiter first");
	KASSERT(has("N5\n"));
	begin();
	cap(&cs[0], 0, CS_NF, 0, 0);
	cap(&cs[1], 0, CS_NF, 0, 5);
	mk(i_nwait, 0, 4, &cs[0]);
	mk(i_nsignal, 1, 5, &cs[1]);
	finish("notify: signal first");
	KASSERT(has("N5\n"));
	/* 6. a receiver killed while queued must never get a message: it goes to the next receiver */
	begin();
	cap(&cs[0], 0, CS_EP, 1, 0);			/* victim: recv on ep1 */
	cap(&cs[1], 0, CS_EP, 1, 0);			/* controller: call ep1 */
	cap(&cs[2], 0, CS_EP, 1, 0);			/* the later receiver */
	t = mk(i_victim, 0, 6, &cs[0]);
	cap(&cs[1], 1, CS_THREAD, t->id, 0);
	cs[1].slot[1].gen = t->gen;
	mk(i_controller, 1, 5, &cs[1]);
	mk(i_recvone, 2, 3, &cs[2]);
	finish("kill a queued receiver");
	KASSERT(has("R\n") && has("C\n") && !has("VBAD") && !has("BAD") && before("R\n", "C\n"));
	kprintf("ipc: rendezvous both ways, -EPIPE on a dead server, misuse refused, notifications, dead receivers skipped\n");

	/* 7. baseline latency: 4096 call/reply round trips between two threads (same CPU, no mitigation crossing) */
	begin();
	cap(&cs[0], 0, CS_EP, 0, 0);
	cap(&cs[1], 0, CS_EP, 0, 1);
	mk(i_server, 0, 5, &cs[0]);
	mk(i_bench, 1, 5, &cs[1]);
	finish("bench");
	shell_sort((uint64_t *)bench, 4096);
	{
		uint64_t *s = (uint64_t *)bench;

		kprintf("ipc: call+reply round trip (2 context switches): min=%lu p50=%lu p99=%lu cycles (4096 samples)\n",
		    s[0], s[2048], s[4096 * 99 / 100]);
	}
	sched_active = 0;
	wrmsr(0x832, 1u << 16);
}
