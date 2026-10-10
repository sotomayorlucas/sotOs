/* percpu.h -- per-CPU state.  gs:0 holds the pointer to the CPU's own struct (set by cpu_tables_init). */
#ifndef SOTK_PERCPU_H
#define SOTK_PERCPU_H

#include <stdint.h>

#define MAX_CPUS	8
#define IST_STACK	4096

struct tss {
	uint32_t	reserved0;
	uint64_t	rsp[3];
	uint64_t	reserved1;
	uint64_t	ist[7];
	uint64_t	reserved2;
	uint16_t	reserved3;
	uint16_t	iomap_base;
} __attribute__((packed));

#define KSTACK_SIZE	16384
#define PERCPU_KSTACK	8			/* gs:8  kernel stack top (syscall entry, TSS.rsp0) */
#define PERCPU_USERRSP	16			/* gs:16 user rsp saved by syscall entry */
#define PERCPU_KCONT	24			/* gs:24 kernel continuation saved by user_enter() */

struct percpu {
	struct percpu	*self;			/* gs:0 -- must stay first */
	uint64_t	kstack_top;		/* gs:8 */
	uint64_t	user_rsp;		/* gs:16 */
	uint64_t	kcont_rsp;		/* gs:24 */
	uint32_t	cpu_id;			/* dense index, BSP = 0 */
	uint32_t	apic_id;
	/* null, kcode 0x08, kdata 0x10, ucode32 0x18 (SYSRET layout), udata 0x20, ucode64 0x28, tss 0x30 (2 slots) */
	/* ...then fs 0x40 (a compat32 thread's TLS: base rewritten on every switch to it) and ds/ss 0x48 (flat 32-bit data) */
	uint64_t	gdt[10];
	struct tss	tss;
	volatile uint64_t pend;			/* shootdown mailbox: bit i = arena i must be invalidated (I6: atomic, no lock) */
	volatile uint32_t running;		/* arena this CPU currently runs "user" code of; 0 = none */
	volatile uint64_t iters;		/* progress counter for the deadlock watchdog */
	volatile uint64_t shootdowns;		/* IPIs served */
	uint8_t		tsd;			/* CR4.TSD is currently set on this CPU (the running thread has a virtual TSC) */
	uint8_t		cpuidf;			/* CPUID faulting is currently on on this CPU (the running thread hides the hypervisor) */
	uint64_t	switch_tsc;		/* TSC at the last context switch on this CPU: the running thread owns the cycles since (0 = never switched) */
	uint8_t		ist_stack[3][IST_STACK] __attribute__((aligned(16)));
	uint8_t		kstack[KSTACK_SIZE] __attribute__((aligned(16)));
};
_Static_assert(__builtin_offsetof(struct percpu, kstack_top) == PERCPU_KSTACK, "gs:8");
_Static_assert(__builtin_offsetof(struct percpu, user_rsp) == PERCPU_USERRSP, "gs:16");
_Static_assert(__builtin_offsetof(struct percpu, kcont_rsp) == PERCPU_KCONT, "gs:24");

extern struct percpu percpu[MAX_CPUS];

static inline struct percpu *
this_cpu(void)
{
	struct percpu *p;

	__asm__ volatile("mov %%gs:0, %0" : "=r"(p));
	return p;
}

void	cpu_tables_init(struct percpu *);	/* GDT+TSS+IDT and gs base for this CPU */
void	syscall_init(void);			/* EFER.SCE, STAR, LSTAR, SFMASK for this CPU */

#endif /* SOTK_PERCPU_H */
