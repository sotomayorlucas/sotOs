/*
 * portal.h -- thread migration (roadmap F5).  A guest thread whose process is bound to a portal does not
 * get a kernel IPC on `syscall`: it MIGRATES.  The kernel saves the guest's return state in a migration
 * frame, puts the guest registers on a page only the dispatcher sees, zeroes every register, switches to the
 * dispatcher's address space (PCID, no flush) and returns to the dispatcher's entry in ring 3.  The dispatcher
 * finishes with SYS_MRET, which pops the frame and resumes the guest.  No lookup, no queue, no scheduler.
 */
#ifndef SOTK_PORTAL_H
#define SOTK_PORTAL_H

#include <stdint.h>

#include "idt.h"
#include "uspace.h"

#define MIG_MAX		4			/* migration depth */
#define PORTAL_MIN_NR	0x10			/* numbers below this are kernel calls, never migrated */

#define DISP_BASE	0x0000010000000000ULL	/* PML4 slot 2: dispatcher-only memory */
#define DISP_STACK_VA	(DISP_BASE + 0x100000)
#define REGS_VA		(DISP_BASE + 0x200000)

/* What the dispatcher sees of the guest.  Offsets are fixed: the dispatcher is assembly. */
struct guest_regs {
	uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15;	/* 0 .. 112 */
	uint64_t rip, rsp, rflags;								/* 120, 128, 136 */
	uint64_t nonce;										/* 144 */
};
_Static_assert(sizeof(struct guest_regs) == 152, "struct guest_regs layout (dispatcher asm)");

struct mframe {
	uint64_t m_rip, m_rsp, m_rflags;
	struct uas *m_as;			/* the guest's address space, to switch back to */
	uint64_t m_nonce;
};

struct portal {
	uint64_t	p_entry;		/* dispatcher entry: precomputed at bind time, no lookup on the fast path */
	struct uas	*p_as;			/* the dispatcher's address space */
};

struct thread {
	struct uas		*as;		/* the guest's address space */
	const struct portal	*portal;	/* NULL: this process talks to the kernel only */
	struct guest_regs	*regs;		/* kernel view of the regs page mapped at REGS_VA */
	struct mframe		mstack[MIG_MAX];
	unsigned		depth;
};

extern struct thread cur_thread;

/* Branch-predictor hygiene when control crosses between two mutually untrusted address spaces.
 *   0 none   1 RSB stuffing   2 + IBPB (indirect branch barrier)   3 + VERW (clears CPU buffers, Intel MDS)
 * The level is a policy, not a constant: it is set at boot and measured (see test_portal.c). */
extern unsigned mitigate_level;
void	mitigate_cross(void);

/* K5 · the policy on the path sotOs actually uses (a guest's syscall becomes an IPC to its handler, another address space):
 * leaving a guest for any other space costs an IBPB (if the CPU has it) and an RSB stuff, so what the guest trained cannot
 * steer the indirect branches or returns of whoever runs next.  The kernel itself is covered by eIBRS where the CPU has it
 * (IBRS stays on, set per CPU at boot).  `ibpb=0` on the command line turns the switch fence off, to measure it. */
extern unsigned guest_exit_ibpb;		/* 1 = fence on guest exit (default) */
extern uint64_t guest_exits_fenced;		/* how many switches away from a guest were fenced */
extern int eibrs_on;				/* IA32_SPEC_CTRL.IBRS is on (the CPU says IBRS_ALL) */
void	mitigate_guest_exit(void);		/* sched.c, on a switch away from a guest to another address space */
void	spec_cpu_init(void);			/* every CPU: IBRS on where it is enhanced */
void	mitigate_init(void);

void	portal_migrate(struct trapframe *);
void	portal_mret(struct trapframe *);

#endif /* SOTK_PORTAL_H */
