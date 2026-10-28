/*
 * portal.c -- the fast path.  Everything here runs on the syscall path with interrupts masked and the BKL not
 * needed (a thread touches only its own migration stack).  Nothing is trusted from ring 3: the return frame is
 * kernel-owned, SYS_MRET checks who is calling and that the nonce the kernel left came back untouched.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "mem.h"
#include "portal.h"
#include "syscall.h"
#include "../../kassert.h"
#include "../../kprintf.h"

struct thread cur_thread;

unsigned mitigate_level = 1;
static int have_ibpb, have_verw;

void
mitigate_init(void)
{
	uint32_t r[4], r7[4] = { 0, 0, 0, 0 }, mx[4];

	cpuid(0, 0, mx);
	if (mx[0] >= 7)
		cpuid(7, 0, r7);
	cpuid(0x80000000u, 0, r);
	if (r[0] >= 0x80000008u) {
		cpuid(0x80000008u, 0, r);
		have_ibpb = (r[1] >> 12) & 1;				/* AMD: IBPB */
	}
	if (r7[3] & (1u << 26))
		have_ibpb = 1;						/* Intel: IBRS/IBPB enumeration */
	have_verw = (r7[3] >> 10) & 1;					/* MD_CLEAR: VERW clears buffers */
}

/* Overwrite the return-stack buffer with harmless entries so a return in the next domain cannot be steered. */
static inline void
rsb_stuff(void)
{
	uint64_t tmp;

	__asm__ volatile(
	    "mov $16, %%ecx\n"
	    "1: call 2f\n"
	    "3: pause\n\tlfence\n\tjmp 3b\n"
	    "2: call 4f\n"
	    "5: pause\n\tlfence\n\tjmp 5b\n"
	    "4: dec %%ecx\n\tjnz 1b\n"
	    "add $(16 * 2 * 8), %%rsp"
	    : "=&c"(tmp) :: "memory", "cc");
}

unsigned guest_exit_ibpb = 1;
uint64_t guest_exits_fenced;
int eibrs_on;

void
spec_cpu_init(void)
{
	uint32_t m[4], r7[4] = { 0, 0, 0, 0 };

	cpuid(0, 0, m);
	if (m[0] >= 7)
		cpuid(7, 0, r7);
	if ((r7[3] & (1u << 29)) && (rdmsr(0x10A) & 2u)) {	/* IA32_ARCH_CAPABILITIES.IBRS_ALL: enhanced IBRS */
		wrmsr(0x48, rdmsr(0x48) | 1u);			/* IA32_SPEC_CTRL.IBRS, once, stays on */
		eibrs_on = 1;
	}
}

void
mitigate_guest_exit(void)
{
#ifdef MUT_NO_GUEST_FENCE
	return;
#endif
	if (!guest_exit_ibpb)
		return;
	if (have_ibpb)
		wrmsr(0x49, 1);						/* IA32_PRED_CMD: IBPB */
	rsb_stuff();
	if (guest_exits_fenced++ == 0)				/* said once: a production root never exits to report the count */
		kprintf("spec: first switch away from a guest fenced (IBPB %s, RSB stuffed, eIBRS %s)\n",
		    have_ibpb ? "issued" : "not offered by this CPU", eibrs_on ? "on" : "not offered by this CPU");
}

void
mitigate_cross(void)
{
	static const uint16_t ds_sel = 0x10;

	if (mitigate_level >= 1)
		rsb_stuff();
	if (mitigate_level >= 2 && have_ibpb)
		wrmsr(0x49, 1);						/* IA32_PRED_CMD: IBPB */
	if (mitigate_level >= 3 && have_verw)
		__asm__ volatile("verw %0" :: "m"(ds_sel) : "cc");
}

static uint64_t nonce_ctr = 0x9E3779B97F4A7C15ULL;

static uint64_t
next_nonce(void)
{
	nonce_ctr ^= nonce_ctr << 13;
	nonce_ctr ^= nonce_ctr >> 7;
	nonce_ctr ^= nonce_ctr << 17;			/* xorshift: only has to differ between frames */
	return nonce_ctr ^ rdtsc();
}

void
portal_migrate(struct trapframe *tf)
{
	struct thread *t = &cur_thread;
	struct mframe *f;
	struct guest_regs *g = t->regs;

	if (t->depth >= MIG_MAX) {			/* a dispatcher that keeps calling portals: refuse, do not grow */
		tf->rax = (uint64_t)-11;		/* -EAGAIN */
		return;
	}
	f = &t->mstack[t->depth++];
	f->m_rip = tf->rip;
	f->m_rsp = tf->rsp;
	f->m_rflags = tf->rflags;
	f->m_as = t->as;
	f->m_nonce = next_nonce();

	g->rax = tf->rax; g->rbx = tf->rbx; g->rcx = tf->rcx; g->rdx = tf->rdx; g->rsi = tf->rsi; g->rdi = tf->rdi;
	g->rbp = tf->rbp; g->r8 = tf->r8; g->r9 = tf->r9; g->r10 = tf->r10; g->r11 = tf->r11; g->r12 = tf->r12;
	g->r13 = tf->r13; g->r14 = tf->r14; g->r15 = tf->r15;
	g->rip = tf->rip; g->rsp = tf->rsp; g->rflags = tf->rflags;
	g->nonce = f->m_nonce;

	/* sanitize: the dispatcher starts from nothing the guest chose except what is on the regs page */
	tf->rax = tf->rbx = tf->rcx = tf->rdx = tf->rsi = tf->rbp = 0;
	tf->r8 = tf->r9 = tf->r10 = tf->r11 = tf->r12 = tf->r13 = tf->r14 = tf->r15 = 0;
	tf->rdi = REGS_VA;
	tf->rip = t->portal->p_entry;
	tf->rsp = DISP_STACK_VA + 4096 - 8;
	tf->rflags = 0x202;
	mitigate_cross();				/* guest -> dispatcher */
	uas_switch(t->portal->p_as);
}

void
portal_mret(struct trapframe *tf)
{
	struct thread *t = &cur_thread;
	struct mframe *f;
	struct guest_regs *g = t->regs;

	/* only the dispatcher, from inside a migration, may return one */
	if (t->portal == NULL || t->depth == 0 ||
	    (read_cr3() & 0x000FFFFFFFFFF000ULL) != v2p(t->portal->p_as->pml4)) {
		tf->rax = (uint64_t)-1;			/* -EPERM */
		return;
	}
	f = &t->mstack[--t->depth];
	if (g->nonce != f->m_nonce) {			/* the dispatcher lost or forged the frame it was given */
		tf->vec = 0x80;
		user_fault(tf);
	}
	tf->rax = g->rax; tf->rbx = g->rbx; tf->rcx = g->rcx; tf->rdx = g->rdx; tf->rsi = g->rsi; tf->rdi = g->rdi;
	tf->rbp = g->rbp; tf->r8 = g->r8; tf->r9 = g->r9; tf->r10 = g->r10; tf->r11 = g->r11; tf->r12 = g->r12;
	tf->r13 = g->r13; tf->r14 = g->r14; tf->r15 = g->r15;
	tf->rip = f->m_rip;				/* from the kernel-owned frame, never from the regs page */
	tf->rsp = f->m_rsp;
	tf->rflags = f->m_rflags;
	mitigate_cross();				/* dispatcher -> guest */
	uas_switch(f->m_as);
}
