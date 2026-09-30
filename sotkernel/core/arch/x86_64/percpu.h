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

struct percpu {
	struct percpu	*self;			/* gs:0 -- must stay first */
	uint32_t	cpu_id;			/* dense index, BSP = 0 */
	uint32_t	apic_id;
	uint64_t	gdt[5];			/* null, code, data, tss (2 slots): the TSS descriptor differs per CPU */
	struct tss	tss;
	volatile uint64_t pend;			/* shootdown mailbox: bit i = arena i must be invalidated (I6: atomic, no lock) */
	volatile uint32_t running;		/* arena this CPU currently runs "user" code of; 0 = none */
	volatile uint64_t iters;		/* progress counter for the deadlock watchdog */
	volatile uint64_t shootdowns;		/* IPIs served */
	uint8_t		ist_stack[3][IST_STACK] __attribute__((aligned(16)));
};

extern struct percpu percpu[MAX_CPUS];

static inline struct percpu *
this_cpu(void)
{
	struct percpu *p;

	__asm__ volatile("mov %%gs:0, %0" : "=r"(p));
	return p;
}

void	cpu_tables_init(struct percpu *);	/* GDT+TSS+IDT and gs base for this CPU */

#endif /* SOTK_PERCPU_H */
