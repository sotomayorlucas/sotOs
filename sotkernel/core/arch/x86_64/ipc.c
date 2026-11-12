/*
 * ipc.c -- endpoints, notifications and the reply path.  Called on the syscall path with interrupts masked, on
 * one CPU (the BKL wraps it once threads run on several).  The rendezvous copies the message straight into the
 * receiver's SAVED frame, so waking a thread costs no more than making it runnable.
 */
#ifndef SOTK_T0
#define SOTK_T0 25000
#endif
#include <stddef.h>
#include <stdint.h>

#include <sotk/abi.h>

#include "ipc.h"
#include "uspace.h"
#include "sched.h"
#include "sync.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define EINVAL_		(-22)
#define EPERM_		(-1)
#define EPIPE_		(-32)

struct waitq {
	struct tref q[MAX_THREADS];
	unsigned head, len;
};

struct endpoint {
	struct waitq w;		/* threads blocked here: all senders, or all receivers */
	uint8_t recv_side;	/* 1: the queue holds receivers, 0: senders (or empty) */
};

struct notification {
	uint64_t word;
	struct waitq w;
};

_Static_assert(sizeof(struct endpoint) <= 4096 && sizeof(struct notification) <= 4096, "an object is at least a page");

static struct endpoint eps[MAX_EP];
static struct notification nfs[MAX_NF];

void
ipc_reset(void)
{
	for (unsigned i = 0; i < MAX_EP; i++)
		eps[i] = (struct endpoint){ 0 };
	for (unsigned i = 0; i < MAX_NF; i++)
		nfs[i] = (struct notification){ 0 };
}

#ifdef SOTK_TRACE_DUMP
struct ipcev { uint64_t tick; uint32_t tid, peer; uint64_t obj; char op; uint32_t side, len; };
static struct ipcev evs[128];
static unsigned nev;

static void
ipc_ev(char op, const struct tcb *cur, uint64_t obj, const struct tcb *peer)
{
	const struct endpoint *e = (const struct endpoint *)obj;
	int isep = op != 'P';

	evs[nev++ % 128] = (struct ipcev){ sched_ticks, cur->id, peer != NULL ? peer->id : 0, obj, op, isep ? e->recv_side : 0, isep ? e->w.len : 0 };
}

void
ipc_dump(void)
{
	for (unsigned i = nev > 128 ? nev - 128 : 0; i < nev; i++) {
		const struct ipcev *e = &evs[i % 128];

		kprintf("ev @%lu t%u %c obj=%lx peer=t%u side=%u len=%u\n", (unsigned long)e->tick, e->tid, e->op, (unsigned long)e->obj, e->peer, e->side, e->len);
	}
}
#define IPC_EV(op, cur, obj, peer) ipc_ev(op, cur, (uint64_t)(obj), peer)
#else
#define IPC_EV(op, cur, obj, peer) ((void)0)
#endif

static void reply_abandon(struct tcb *srv);

#ifndef MUT_WQ_NO_COMPACT
/* A queued name still stands for a thread that is blocked on this very object. */
static int
wq_live(struct tref r, uint64_t obj)
{
	struct tcb *t = tref_get(r);

	return t != NULL && t->state == TS_BLOCKED && t->wait_obj == obj &&
	    (t->wait_kind == W_RECV || t->wait_kind == W_SEND || t->wait_kind == W_CALL_REPLY || t->wait_kind == W_NOTIFY);
}
#endif

/*
 * Queue `t`, which has just blocked on `obj`.  Names of threads that died, were reused or were woken elsewhere stay in the queue until
 * a pop reaches them, and a Suspend/Resume of a blocked thread re-executes its Recv and queues it again; with nobody popping (a
 * receiver queue on an endpoint nobody sends to) they would fill it and the KASSERT would stop the kernel.  So a thread is queued once, and
 * a full queue first drops every name that is no longer live.  At most MAX_THREADS threads exist, `t` is not in the queue yet, so
 * after that there is room.
 */
static void
wq_push(struct waitq *w, struct tcb *t, uint64_t obj)
{
#ifndef MUT_WQ_NO_COMPACT
	struct tref me = tref_of(t);

	for (unsigned i = 0; i < w->len; i++) {
		struct tref r = w->q[(w->head + i) % MAX_THREADS];

		if (r.id == me.id && r.gen == me.gen)
			return;				/* already queued (a resumed Recv): keep its place */
	}
	if (w->len >= MAX_THREADS) {
		struct tref keep[MAX_THREADS];
		unsigned n = 0;

		for (unsigned i = 0; i < w->len; i++) {
			struct tref r = w->q[(w->head + i) % MAX_THREADS];

			if (wq_live(r, obj))
				keep[n++] = r;
		}
		for (unsigned i = 0; i < n; i++)
			w->q[i] = keep[i];
		w->head = 0;
		w->len = n;
	}
#else
	(void)obj;
#endif
	KASSERT(w->len < MAX_THREADS);
	w->q[(w->head + w->len++) % MAX_THREADS] = tref_of(t);
}

/* Oldest waiter that is still the thread it was when it queued, and still waiting for exactly this. */
static struct tcb *
wq_pop(struct waitq *w, uint8_t kind, uint64_t obj)
{
	while (w->len > 0) {
		struct tref r = w->q[w->head];
		struct tcb *t;

		w->head = (w->head + 1) % MAX_THREADS;
		w->len--;
		t = tref_get(r);
		if (t != NULL && t->state == TS_BLOCKED && t->wait_kind == kind && t->wait_obj == obj)
			return t;			/* stale names (killed, reused, or woken elsewhere) are dropped */
	}
	return NULL;
}

/* The four words a thread is sending: a fault carries the kernel's, everything else its own registers. */
static void
words_of(const struct tcb *t, const struct trapframe *tf, uint64_t w[4])
{
	if (t->faulted) {
		for (unsigned i = 0; i < 4; i++)
			w[i] = t->fw[i];
	} else {
		w[0] = tf->rsi;
		w[1] = tf->rdx;
		w[2] = tf->r8;
		w[3] = tf->r9;
	}
}

#define IPCBUF_WORD(i)		(offsetof(struct sot_ipcbuf, mr) + (i) * 8)
#define IPCBUF_CAPS_OFF		offsetof(struct sot_ipcbuf, caps)
#define IPCBUF_BASE_OFF		offsetof(struct sot_ipcbuf, recv_index)

/*
 * Move a message from `from` to `to`, whose registers are `dst`.  rsi = info, rdx/r8/r9 = words 0..2 always travel in
 * registers; words 3.. and capabilities go through the two IPC buffers, each read/written in ITS OWN address space.
 * Anything that cannot be done (no buffer, unmapped buffer, no grant, occupied slot) truncates the message; the receiver's
 * info says what arrived.  The kernel never faults on a user buffer.
 */
static void
msg_deliver(struct tcb *from, const uint64_t w[4], unsigned grant, struct tcb *to, struct trapframe *dst)
{
	uint64_t info = w[0], len = SOT_INFO_LEN(info), nc = SOT_INFO_NCAPS(info), got = 0, tmp[32];

	dst->rdx = w[1];
	dst->r8 = w[2];
	dst->r9 = w[3];
	if (len <= 3 && nc == 0) {
		dst->rsi = info;
		return;
	}
	if (from->faulted && from->fsys && to->ffcid != 0 && len == SOT_FAULTFRAME_WORDS) {
		/* a handler with a fault frame: write the saved registers straight into it (no user-space copy, no IPC buffer) */
		uint64_t *ff = obj_payload(to->ffcid, 1 /* T_FRAME */, 2);		/* resolves the epoch: a frame whose arena died is NULL */
#ifdef MUT_FF_STALE_USE
		ff = (uint64_t *)to->ffva;
#endif

		if (ff != NULL) {
			for (unsigned k = 0; k < SOT_FAULTFRAME_WORDS; k++)
				ff[k] = from->fw[k + 1];
			dst->rsi = SOT_INFO(SOT_INFO_LABEL(info) | SOT_FAULT_FRAME, 3, 0);
			return;
		}
	}
	if (to->ipcbuf == 0 || to->as == NULL || (!from->faulted && (from->ipcbuf == 0 || from->as == NULL))) {
		dst->rsi = info;			/* a thread without an IPC buffer speaks in registers: the kernel does not read its word 0 */
		return;
	}
	if (len > SOT_MSG_MAX)
		len = SOT_MSG_MAX;
	if (nc > 3)
		nc = 3;
	for (uint64_t i = 3; i < len;) {			/* words 3.. through the buffers, 32 at a time */
		uint64_t n = len - i > 32 ? 32 : len - i;

		int bad;

		if (from->faulted) {			/* a fault's words are the kernel's, not the faulting thread's buffer */
			for (uint64_t k = 0; k < n; k++)
				tmp[k] = i + k + 1 < sizeof from->fw / 8 ? from->fw[i + k + 1] : 0;
			bad = 0;
		} else {
			bad = uas_copy(from->as, from->ipcbuf + IPCBUF_WORD(i), tmp, n * 8, 0) != 0;
		}
		if (bad || uas_copy(to->as, to->ipcbuf + IPCBUF_WORD(i), tmp, n * 8, 1) != 0) {
			len = i;			/* the buffer is not there: the message ends where it stopped */
			nc = 0;
			break;
		}
		i += n;
	}
#ifdef MUT_IPC_NO_GRANT_CHECK
	grant = 1;
#endif
#ifdef SOTK_TRACE_IPC
	if (len == 5) {
		uint64_t last[2];

		if (uas_copy(to->as, to->ipcbuf + IPCBUF_WORD(3), last, 16, 0) == 0)
			kprintf("ipc len5: label %lx regs %lx %lx %lx  mr3=%lx mr4=%lx\n", (uint64_t)SOT_INFO_LABEL(info), dst->rdx, dst->r8, dst->r9, last[0], last[1]);
	}
#endif
	if (nc > 0 && grant) {
		uint64_t idx[3], base;

		if (uas_copy(from->as, from->ipcbuf + IPCBUF_CAPS_OFF, idx, sizeof(idx), 0) == 0 &&
		    uas_copy(to->as, to->ipcbuf + IPCBUF_BASE_OFF, &base, 8, 0) == 0)
			for (uint64_t i = 0; i < nc; i++)
				if (base + i >= base && obj_xfer(from, idx[i], to, base + i) == 0)
					got++;
	}
	dst->rsi = SOT_INFO(SOT_INFO_LABEL(info), len, got);
}

static const struct cap_slot *
slot_of(struct tcb *cur, uint64_t idx, uint8_t type)
{
	if (cur->cs == NULL || idx >= cur->cs->n || cur->cs->slot[idx].type != type)
		return NULL;
	return &cur->cs->slot[idx];
}

/* The endpoint / notification a slot names: a legacy pool entry (cid == 0) or an object in an arena, which must still
 * resolve (I5) and carry `need` rights.  NULL = refuse. */
static struct endpoint *
ep_of(const struct cap_slot *c, unsigned need)
{
	if (c->cid == 0)
		return &eps[c->obj];
	return obj_payload(c->cid, 4 /* T_ENDPOINT */, need);
}

static struct notification *
nf_of(const struct cap_slot *c, unsigned need)
{
	if (c->cid == 0)
		return &nfs[c->obj];
	return obj_payload(c->cid, 6 /* T_NOTIFICATION */, need);
}

/* After waking `t`: a higher-priority thread than the caller must run now, not at the next tick. */
static struct trapframe *
resume_or_preempt(struct trapframe *tf, struct tcb *cur, const struct tcb *woken)
{
	if (woken != NULL && woken->prio > cur->prio)
		return sched_switch(tf);
	return tf;
}

/* Oldest queued SENDER that is still valid; *is_call says whether it is waiting for a reply. */
static struct tcb *
wq_pop_sender(struct waitq *w, uint64_t obj, int *is_call)
{
	while (w->len > 0) {
		struct tcb *t = tref_get(w->q[w->head]);

		w->head = (w->head + 1) % MAX_THREADS;
		w->len--;
		if (t == NULL || t->state != TS_BLOCKED || t->wait_obj != obj)
			continue;			/* stale name */
		if (t->wait_kind == W_SEND) {
			*is_call = 0;
			return t;
		}
		if (t->wait_kind == W_CALL_REPLY && t->reply_from.gen == 0) {	/* a call nobody has received yet */
			*is_call = 1;
			return t;
		}
	}
	return NULL;
}

static struct trapframe *
do_send(struct trapframe *tf, struct tcb *cur, uint64_t badge, unsigned grant, struct endpoint *e, int is_call, int nb)
{
	uint64_t eid = (uint64_t)e;
#ifdef SOTK_TRACE_DUMP
	if (e->recv_side && e->w.len > 0 && sched_ticks > 1000) {
		struct tref r0 = e->w.q[e->w.head];
		struct tcb *t0 = tref_get(r0);

		kprintf("dbg send: t%u ep=%lx side=%u len=%u head=%u first=(%u,%u) t=%p", cur->id, (unsigned long)eid, e->recv_side, e->w.len, e->w.head, r0.id, r0.gen, (void *)t0);
		if (t0 != NULL)
			kprintf(" st=%u wk=%u obj=%lx", t0->state, t0->wait_kind, (unsigned long)t0->wait_obj);
		kprintf("\n");
	}
#endif
	struct tcb *rcv = e->recv_side ? wq_pop(&e->w, W_RECV, eid) : NULL;

	if (!nb || rcv != NULL)
		IPC_EV(is_call ? 'C' : 'S', cur, eid, rcv);
	if (rcv != NULL) {				/* a receiver was waiting: deliver and make it runnable */
		struct trapframe *rf = rcv->saved;

		uint64_t w[4];

		words_of(cur, tf, w);
		msg_deliver(cur, w, grant, rcv, rf);
		rf->rax = 0;
		rf->rdi = badge;
		if (is_call) {
			reply_abandon(rcv);
			rcv->reply_to = tref_of(cur);
			sched_block(cur, 0);
			cur->wait_kind = W_CALL_REPLY;
			cur->reply_from = tref_of(rcv);
			sched_wake(rcv);
			return sched_switch(tf);	/* the caller sleeps until the reply */
		}
		tf->rax = 0;
		sched_wake(rcv);
		return resume_or_preempt(tf, cur, rcv);
	}
	if (nb) {
		tf->rax = 0;				/* a non-blocking send with nobody listening is dropped */
		return tf;
	}
	if (e->w.len == 0)
		e->recv_side = 0;			/* the queue is empty (or held only stale receivers): senders now */
	sched_block(cur, 0);
	cur->wait_kind = is_call ? W_CALL_REPLY : W_SEND;
	cur->wait_obj = eid;
	cur->send_badge = badge;
	cur->send_grant = (uint8_t)grant;
	cur->reply_from = (struct tref){ 0, 0 };	/* gen 0: queued, not yet received */
	wq_push(&e->w, cur, eid);
	return sched_switch(tf);
}

/*
 * A server takes a new Call while it still owes the answer to the previous one: that caller would wait for ever, because the reference
 * to it is about to be overwritten.  Tell it the call failed (-EPIPE, as for a dead server) and drop the reference.  A server that
 * wants to answer later keeps the reference first (SOT_OBJ_SAVE_CALLER clears reply_to).
 */
static void
reply_abandon(struct tcb *srv)
{
#ifndef MUT_RECV_KEEPS_REPLY
	struct tcb *old = tref_get(srv->reply_to);
	struct tref me = tref_of(srv);

	srv->reply_to = (struct tref){ 0, 0 };
	if (old != NULL && old->state == TS_BLOCKED && old->wait_kind == W_CALL_REPLY && old->reply_from.id == me.id && old->reply_from.gen == me.gen) {
		old->faulted = 0;
		old->saved->rax = (uint64_t)EPIPE_;
		old->reply_from = (struct tref){ 0, 0 };
		sched_wake(old);
	}
#else
	(void)srv;
#endif
}

static struct trapframe *
do_recv(struct trapframe *tf, struct tcb *cur, struct endpoint *e, int nb)
{
	uint64_t eid = (uint64_t)e;
	int is_call = 0;
	struct tcb *snd = !e->recv_side ? wq_pop_sender(&e->w, eid, &is_call) : NULL;

	if (!nb || snd != NULL)
		IPC_EV(is_call ? 'r' : 'R', cur, eid, snd);
	if (snd != NULL) {
		{
			uint64_t w[4];

			words_of(snd, snd->saved, w);
			msg_deliver(snd, w, snd->send_grant, cur, tf);
		}
		tf->rax = 0;
		tf->rdi = snd->send_badge;
		if (is_call) {
			reply_abandon(cur);
			cur->reply_to = tref_of(snd);
			snd->reply_from = tref_of(cur);	/* it now waits for OUR reply */
			return tf;
		}
		sched_wake(snd);
		return resume_or_preempt(tf, cur, snd);
	}
	if (nb) {
		tf->rax = 0;
		tf->rsi = 0;				/* an empty message, badge 0: what sot_Poll returns */
		tf->rdi = 0;
		return tf;
	}
	if (e->w.len == 0)
		e->recv_side = 1;			/* nobody to receive from: receivers queue from now on */
	sched_block(cur, 0);
	cur->wait_kind = W_RECV;
	cur->wait_obj = eid;
	wq_push(&e->w, cur, eid);
	return sched_switch(tf);
}

struct trapframe *
ipc_signal_irq(struct trapframe *tf, uint64_t nf_cid, uint64_t badge)
{
	struct notification *n = obj_payload(nf_cid, 6 /* T_NOTIFICATION */, 2);
	struct tcb *w;

	if (n == NULL)
		return tf;			/* the notification's arena is gone: the signal is dropped */
	n->word |= badge;
	w = wq_pop(&n->w, W_NOTIFY, (uint64_t)n);
	if (w != NULL) {
		w->saved->rax = 0;
		w->saved->rdi = n->word;
		n->word = 0;
		sched_wake(w);
		if (sched_active && sched_current != NULL && w->prio > sched_current->prio)
			return sched_switch(tf);
	}
	return tf;
}

struct trapframe *
ipc_fault(struct trapframe *tf, struct tcb *cur, uint64_t kind, uint64_t a, uint64_t b)
{
	struct endpoint *e;

	if (cur->fault_cid == 0 || (e = obj_payload(cur->fault_cid, 4 /* T_ENDPOINT */, 2)) == NULL)
		return NULL;
	cur->faulted = 1;
	cur->fsys = 0;
	if (cur->fmt) {
		uint64_t *w = &cur->fw[1];

#ifdef SOTK_TRACE_SYS
		if (kind == 1) {
			static unsigned nsys;

			if (sched_ticks > SOTK_T0 && (tf->rax == 7 ? nsys : nsys++) < 40000)
			{
				uint32_t pf[2] = { 0, 0 };

				if (tf->rax == 7)
					(void)uas_copy(cur->as, tf->rdi, pf, 8, 0);
				if (tf->rax == 20 && tf->rdi == 2) {		/* writev(2, iov, n): show the first iovec's text */
					uint64_t iov[2] = { 0, 0 };
					char txt[81] = { 0 };

					if (uas_copy(cur->as, tf->rsi, iov, 16, 0) == 0 && iov[1] > 0 && uas_copy(cur->as, iov[0], txt, iov[1] > 80 ? 80 : iov[1], 0) == 0)
						kprintf("writev(2): %s\n", txt);
				}
				kprintf("sys t%u nr=%lu a=%lx %lx %lx pf=%x %x\n", cur->id, (unsigned long)tf->rax, (unsigned long)tf->rdi, (unsigned long)tf->rsi, (unsigned long)tf->rdx, pf[0], pf[1]);
			}
		}
#endif
		if (kind == 1) {			/* sot_Fault_UnknownSyscall: the whole register frame, FaultIP at the syscall instruction */
			cur->fsys = 1;
			tf->rip -= 2;
			w[0] = tf->rax; w[1] = tf->rbx; w[2] = tf->rcx; w[3] = tf->rdx; w[4] = tf->rsi; w[5] = tf->rdi; w[6] = tf->rbp;
			w[7] = tf->r8; w[8] = tf->r9; w[9] = tf->r10; w[10] = tf->r11; w[11] = tf->r12; w[12] = tf->r13; w[13] = tf->r14;
			cur->dbg_s[0] = tf->rip; cur->dbg_s[1] = tf->rax; cur->dbg_s[2] = tf->rsp; cur->dbg_s[3] = tf->rdi;
			w[14] = tf->r15; w[15] = tf->rip; w[16] = tf->rsp; w[17] = tf->rflags; w[18] = tf->rdx;
			cur->fw[0] = SOT_INFO(2, 19, 0);
		} else if (tf->vec == 14) {		/* sot_Fault_VMFault: ip, address, instruction fetch?, error code */
#ifdef SOTK_TRACE_SYS
			if (sched_ticks > SOTK_T0)
			{
				static unsigned nv;

				if (nv++ < 3)
					kprintf("vmf t%u ip=%lx addr=%lx err=%lx | lastw rip=%lx rax=%lx rsp=%lx fl=%lx | lasts ip=%lx nr=%lu rsp=%lx rdi=%lx | rsp=%lx\n", cur->id, (unsigned long)tf->rip, (unsigned long)b, (unsigned long)a, (unsigned long)cur->dbg_w[0], (unsigned long)cur->dbg_w[1], (unsigned long)cur->dbg_w[2], (unsigned long)cur->dbg_w[3], (unsigned long)cur->dbg_s[0], (unsigned long)cur->dbg_s[1], (unsigned long)cur->dbg_s[2], (unsigned long)cur->dbg_s[3], (unsigned long)tf->rsp);
			}
#endif
			w[0] = tf->rip; w[1] = b; w[2] = (a >> 4) & 1; w[3] = a;
			cur->fw[0] = SOT_INFO(5, 4, 0);
		} else {				/* sot_Fault_UserException: ip, sp, flags, number, code */
#ifdef SOTK_TRACE_SYS
			kprintf("exc t%u vec=%lu err=%lx ip=%lx sp=%lx\n", cur->id, (unsigned long)tf->vec, (unsigned long)a, (unsigned long)tf->rip, (unsigned long)tf->rsp);
#endif
			w[0] = tf->rip; w[1] = tf->rsp; w[2] = tf->rflags; w[3] = tf->vec; w[4] = a;
			cur->fw[0] = SOT_INFO(3, 5, 0);
		}
	} else {
		cur->fw[0] = SOT_INFO(kind | (kind == 2 ? tf->vec << 8 : 0), 3, 0);
		cur->fw[1] = tf->rip;
		cur->fw[2] = a;
		cur->fw[3] = b;
	}
	return do_send(tf, cur, cur->fault_badge, 0, e, 1, 0);
}

static struct trapframe *
do_reply(struct trapframe *tf, struct tcb *cur, struct tref ref)
{
	struct tcb *caller = tref_get(ref);

	IPC_EV('P', cur, 0, caller);
	if (ref.gen == 0) {
		tf->rax = (uint64_t)EPERM_;		/* nothing to reply to */
		return tf;
	}
	if (caller == NULL || caller->state != TS_BLOCKED || caller->wait_kind != W_CALL_REPLY) {
		tf->rax = (uint64_t)EPIPE_;		/* the caller died or was reused meanwhile */
		return tf;
	}
#ifdef MUT_FAULT_REPLY_CLOBBER
	if (0) {
#else
	if (caller->faulted) {
#endif
		uint64_t rw[4];

		words_of(cur, tf, rw);
#ifndef MUT_SYSRET_ANY_LABEL
		if (caller->fsys && SOT_INFO_LABEL(rw[0]) == SOT_REPLY_SYSRET && SOT_INFO_LEN(rw[0]) >= 1) {
#else
		if (caller->fsys) {
#endif
			struct trapframe *f = caller->saved;

			f->rax = rw[1];			/* the syscall's result */
#ifndef MUT_SYSRET_NO_ADVANCE
			f->rip += 2;			/* past the syscall instruction (ipc_fault pointed it at it) */
#endif
			f->rcx = f->rip;		/* what SYSRET leaves behind */
			f->r11 = f->rflags;
			f->err = 1;			/* come back through iretq, as REGS_WRITE does, so rcx and r11 survive */
		}
		caller->faulted = 0;			/* a fault reply resumes the thread as the handler left its registers */
		caller->fsys = 0;
	} else {
		uint64_t w[4];

		words_of(cur, tf, w);
		msg_deliver(cur, w, 1, caller, caller->saved);
		caller->saved->rax = 0;
	}
	caller->reply_from = (struct tref){ 0, 0 };
	sched_wake(caller);
	tf->rax = 0;
	return resume_or_preempt(tf, cur, caller);
}

static struct trapframe *
do_signal(struct trapframe *tf, struct tcb *cur, const struct cap_slot *c)
{
	struct notification *n;
	struct tcb *w;

	if ((n = nf_of(c, 2)) == NULL) {
		tf->rax = (uint64_t)EINVAL_;
		return tf;
	}
	n->word |= c->badge;
	w = wq_pop(&n->w, W_NOTIFY, (uint64_t)n);
	if (w != NULL) {
		w->saved->rax = 0;
		w->saved->rdi = n->word;
		n->word = 0;
		sched_wake(w);
	}
	tf->rax = 0;
	return resume_or_preempt(tf, cur, w);
}

static struct trapframe *
do_wait(struct trapframe *tf, struct tcb *cur, const struct cap_slot *c, int nb)
{
	struct notification *n;

	if ((n = nf_of(c, 1)) == NULL) {
		tf->rax = (uint64_t)EINVAL_;
		return tf;
	}
	if (n->word != 0) {
		tf->rax = 0;
		tf->rsi = 0;
		tf->rdi = n->word;
		n->word = 0;
		return tf;
	}
	if (nb) {
		tf->rax = 0;
		tf->rsi = 0;
		tf->rdi = 0;
		return tf;
	}
	sched_block(cur, 0);
	cur->wait_kind = W_NOTIFY;
	cur->wait_obj = (uint64_t)n;
	wq_push(&n->w, cur, (uint64_t)n);
	return sched_switch(tf);
}

/*
 * rdi = slot | NB (bit 62: never block).  Endpoints and notifications answer the same calls: Send/Call on a
 * notification is a signal, Recv on one is a wait; Send on a reply capability answers the caller it names (once).
 */
struct trapframe *
ipc_syscall(struct trapframe *tf, struct tcb *cur)
{
	const struct cap_slot *c;
	struct endpoint *e;
	int nb = (tf->rdi & IPC_NB) != 0;
	uint64_t idx = tf->rdi & 0xFFFFFFFFULL;

	KASSERT(bkl_mine());			/* K2: IPC changes shared queues */

	tf->rdi = idx;
	switch (tf->rax) {
	case SYS_CALL:
	case SYS_SEND:
		if (cur->cs == NULL || idx >= cur->cs->n) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		c = &cur->cs->slot[idx];
		if (c->type == CS_NF)
			return do_signal(tf, cur, c);
		if (c->type == CS_REPLY && tf->rax == SYS_SEND) {
			struct tref ref = { c->obj, c->gen };

			cur->cs->slot[idx] = (struct cap_slot){ 0 };		/* a reply capability is used once */
			return do_reply(tf, cur, ref);
		}
		if (c->type != CS_EP && c->type != CS_NONE) {
			tf->rax = (uint64_t)-SOT_ENOTEP;	/* a kernel object: the caller's runtime decodes the invocation */
			return tf;
		}
		if (c->type != CS_EP || (e = ep_of(c, 2)) == NULL) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		return do_send(tf, cur, c->badge, c->gen & 1, e, tf->rax == SYS_CALL, nb && tf->rax == SYS_SEND);
	case SYS_RECV:
	case SYS_WAIT:
		if (cur->cs == NULL || idx >= cur->cs->n) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		c = &cur->cs->slot[idx];
		if (c->type == CS_NF)
			return do_wait(tf, cur, c, nb);
		if (c->type != CS_EP || (e = ep_of(c, 1)) == NULL) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		return do_recv(tf, cur, e, nb);
	case SYS_REPLY: {
		struct tref ref = cur->reply_to;

		cur->reply_to = (struct tref){ 0, 0 };
		return do_reply(tf, cur, ref);
	}
	case SYS_SIGNAL:
		if ((c = slot_of(cur, idx, CS_NF)) == NULL) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		return do_signal(tf, cur, c);
	case SYS_KILL: {
		struct tcb *t;

		if ((c = slot_of(cur, idx, CS_THREAD)) == NULL) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		t = tref_get((struct tref){ c->obj, c->gen });
		if (t == NULL || t == cur) {
			tf->rax = (uint64_t)EINVAL_;
			return tf;
		}
		thread_kill(t);
		tf->rax = 0;
		return tf;
	}
	}
	tf->rax = (uint64_t)-38;
	return tf;
}
