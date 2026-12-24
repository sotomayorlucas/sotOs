/*
 * syscall.c -- syscall dispatch for the F5 test programs, ring-3 fault handling, and user_run().
 * Every argument that comes from ring 3 is validated: buffers by user_range_ok() (wholly in the user half,
 * no overflow), the return address by canonicality, the returned rflags forced to a safe value.
 */
#include <stddef.h>
#include <stdint.h>

#include <sotk/abi.h>

#include "cpu.h"
#include "mem.h"
#include "idt.h"
#include "ipc.h"
#include "objs.h"
#include "portal.h"
#include "sched.h"
#include "smp.h"
#include "sync.h"
#include "syscall.h"
#include "uspace.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define USER_FLAGS	0x202			/* IF set, IOPL 0, no TF/AC/NT/RF: what a user thread may run with */
#define USER_STACK_PAGES 1
#define USER_STACK_VA	(USER_BASE + 0x100000)
#define ENOSYS_		(-38)

static int
canonical(uint64_t a)
{
	return ((int64_t)a >> 47) == 0 || ((int64_t)a >> 47) == -1;
}

static char *cap_buf;
static unsigned cap_cap, cap_len;

void
console_capture_begin(char *buf, unsigned cap)
{
	cap_buf = buf;
	cap_cap = cap;
	cap_len = 0;
}

unsigned
console_capture_end(void)
{
	unsigned n = cap_len;

	cap_buf = NULL;
	return n;
}

struct uas *
current_as(void)
{
	return (sched_active && sched_current->as != NULL) ? sched_current->as : cur_thread.as;
}

static struct trapframe *syscall_locked(struct trapframe *);

/*
 * K2 · every syscall but the portal's fast path runs under the BKL.  The scheduler is still one CPU's, so today this is
 * one uncontended atomic per entry; it is what makes object and IPC calls safe the day another CPU runs threads too
 * (obj_syscall and ipc_syscall assert it).  The portal path touches only the calling thread's own migration stack.
 */
struct trapframe *
syscall_dispatch(struct trapframe *tf)
{
	tf->err = 0;
	if (cur_thread.portal != NULL && tf->rax >= PORTAL_MIN_NR &&
	    (read_cr3() & 0x000FFFFFFFFFF000ULL) == v2p(cur_thread.as->pml4)) {
		portal_migrate(tf);			/* the fast path: no lookup, no queue */
		return tf;				/* rip is the dispatcher's entry: canonical by construction */
	}
#ifndef MUT_NO_BKL
	bkl_lock();
#endif
	tf = syscall_locked(tf);
#ifndef MUT_NO_BKL
	bkl_unlock();
#endif
	return tf;
}

static struct trapframe *
syscall_locked(struct trapframe *tf)
{
	if (sched_active && sched_current->intercept) {		/* a guest (checked FIRST: a Linux syscall 7..13 is not an IPC call): its kernel is somebody else's job */
		struct trapframe *r = ipc_fault(tf, sched_current, 1, tf->rax, tf->rsp);

		if (r != NULL)
			return r;
		tf->rax = (uint64_t)-32;			/* no handler any more: fail the call, never run it */
		return tf;
	}
	if (sched_active && tf->rax >= SYS_CALL && tf->rax <= SYS_KILL)
		return ipc_syscall(tf, sched_current);
	if (sched_active && tf->rax == SOT_SYS_OBJ)
		return obj_syscall(tf, sched_current);
	switch (tf->rax) {
	case SYS_WRITE: {
		char buf[128];
		uint64_t n = tf->rsi;

		if (n > sizeof(buf) || copy_from_user(buf, tf->rdi, n) != 0) {
			tf->rax = (uint64_t)-14;	/* -EFAULT */
			break;
		}
		for (uint64_t i = 0; i < n; i++) {
			console_putc_raw(buf[i]);
			if (cap_buf != NULL && cap_len < cap_cap)
				cap_buf[cap_len++] = buf[i];
		}
		/* the same bytes as one record naming the thread: 0xFFFE.0000 is a boot-time program, which is no thread yet */
		console_frame(sched_active ? (sched_current->id << 16) | (sched_current->gen & 0xFFFF) : 0xFFFE0000u, buf, (unsigned)n);
		tf->rax = n;
		break;
	}
	case SYS_EXIT:
		if (sched_active) {
			thread_exit();
			return sched_switch(tf);	/* this thread's frame is dropped */
		}
		bkl_drop_mine();
		user_leave(tf->rdi & 0xFFFF);	/* never returns */
	case SYS_YIELD:
		tf->rax = 0;
#ifndef MUT_NOSCHED_YIELD
		if (!sched_active)			/* the boot-time programs (user_run) have no scheduler: sched_current is not a thread yet */
			break;
#endif
		return sched_switch(tf);
	case SYS_SLEEP:
		if (!sched_active) {			/* nothing to sleep on: refuse instead of dereferencing a thread that does not exist */
			tf->rax = (uint64_t)ENOSYS_;
			break;
		}
		sched_block(sched_current, sched_deadline(sched_ticks, tf->rdi));
		tf->rax = 0;
		return sched_switch(tf);
	case SYS_NOP:
		tf->rax = 0;
		break;
	case SYS_MRET:
		portal_mret(tf);
		break;
	default:
		tf->rax = (uint64_t)ENOSYS_;
	}
	tf->rflags = (tf->rflags & 0x8D5) | USER_FLAGS;	/* keep only the arithmetic flags the user may set */
	if (!canonical(tf->rip))
		user_fault(tf);			/* SYSRET to a non-canonical address faults in ring 0: never do it */
	return tf;
}

void
user_fault(struct trapframe *tf)
{
	uint64_t cr2 = 0;

	if (tf->vec == 14)
		__asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
	kprintf("user fault: vec %lu err=%lx rip=%lx cr2=%lx -> program ended\n", tf->vec, tf->err, tf->rip, cr2);
	bkl_drop_mine();			/* K2: user_leave() does not come back through the entry that took it */
	user_leave(tf->vec == 0x80 ? USER_FAULT(13) : USER_FAULT(tf->vec));
}

static struct uas cur_as, disp_as;
static struct portal cur_portal;

uint64_t
user_run_cfg(const struct run_cfg *c)
{
	uint8_t *code = boot_alloc(4096, 4096), *stack = boot_alloc(USER_STACK_PAGES * 4096, 4096);
	struct trapframe tf;
	uint64_t rc;

	KASSERT(c->code_end - c->code_start <= 4096);
	for (const uint8_t *p = c->code_start; p < c->code_end; p++)
		code[p - c->code_start] = *p;
	uas_init(&cur_as);
	uas_map(&cur_as, c->code_va, (uint64_t)code, UP_R | UP_X);			/* R+X, never W */
	uas_map(&cur_as, USER_STACK_VA, (uint64_t)stack, UP_R | UP_W);		/* R+W+NX */
	if (c->bench_pages) {
		uint8_t *b = boot_alloc((uint64_t)c->bench_pages * 4096, 4096);

		for (unsigned p = 0; p < c->bench_pages; p++)
			uas_map(&cur_as, BENCH_VA + p * 4096ULL, (uint64_t)b + p * 4096ULL, UP_R | UP_W);
		*c->bench = (uint64_t)b;
	}

	cur_thread.as = &cur_as;
	cur_thread.portal = NULL;
	cur_thread.depth = 0;
	if (c->disp_start != NULL) {
		uint8_t *dcode = boot_alloc(4096, 4096), *dstack = boot_alloc(4096, 4096);
		uint8_t *regs = boot_alloc(4096, 4096);

		KASSERT(c->disp_end - c->disp_start <= 4096);
		for (const uint8_t *p = c->disp_start; p < c->disp_end; p++)
			dcode[p - c->disp_start] = *p;
		uas_init(&disp_as);
		disp_as.pml4[(c->code_va >> 39) & 511] = cur_as.pml4[(c->code_va >> 39) & 511];	/* the guest's memory */
		uas_map(&disp_as, DISP_BASE, (uint64_t)dcode, UP_R | UP_X);
		uas_map(&disp_as, DISP_STACK_VA, (uint64_t)dstack, UP_R | UP_W);
		uas_map(&disp_as, REGS_VA, (uint64_t)regs, UP_R | UP_W);
		cur_portal.p_entry = DISP_BASE;
		cur_portal.p_as = &disp_as;
		cur_thread.portal = &cur_portal;
		cur_thread.regs = (struct guest_regs *)regs;
	}

	for (unsigned i = 0; i < sizeof(tf) / 8; i++)
		((uint64_t *)&tf)[i] = 0;
	tf.rip = c->code_va + c->entry_off;
	tf.cs = 0x2B;
	tf.ss = 0x23;
	tf.rflags = USER_FLAGS;
	tf.rsp = USER_STACK_VA + USER_STACK_PAGES * 4096 - 8;
	uas_switch(&cur_as);
	rc = user_enter(&tf);
	write_cr3(kernel_cr3);
	cur_thread.portal = NULL;
	cur_thread.depth = 0;
	return rc;
}

uint64_t
user_run(const uint8_t *code_start, const uint8_t *code_end, uint64_t code_va, uint64_t entry_off)
{
	struct run_cfg c = { .code_start = code_start, .code_end = code_end, .code_va = code_va,
	    .entry_off = entry_off };

	return user_run_cfg(&c);
}
