/*
 * idt.c -- GDT with a TSS, the IDT, and the exception dispatcher.
 * NMI (2), #DF (8) and #MC (18) run on their own IST stacks so they work even when the kernel
 * stack is what went wrong.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "idt.h"
#include "ipc.h"
#include "irq.h"
#include "sched.h"
#include "syscall.h"
#include "percpu.h"
#include "sync.h"
#include "../../kassert.h"
#include "../../kprintf.h"

struct idt_gate {
	uint16_t	off_lo;
	uint16_t	sel;
	uint8_t		ist;
	uint8_t		attr;
	uint16_t	off_mid;
	uint32_t	off_hi;
	uint32_t	zero;
} __attribute__((packed));
_Static_assert(sizeof(struct idt_gate) == 16, "struct idt_gate layout");

#define KCODE		0x08
#define TSS_SEL		0x30

struct percpu percpu[MAX_CPUS];
static struct idt_gate idt[256];
static int idt_built;

extern const uint64_t isr_table[32], isr_irq_table[IRQ_GSI_MAX];
extern const uint64_t isr_shootdown, isr_yield, isr_timer;
struct trapframe *sched_trap(struct trapframe *);	/* sched.c */
void	shootdown_ipi(void);		/* shootdown.c: runs in IPI context, no BKL, no allocation */

static const char *const exc_name[32] = {
	"divide error", "debug", "NMI", "breakpoint", "overflow", "bound range", "invalid opcode",
	"device not available", "double fault", "coprocessor overrun", "invalid TSS", "segment not present",
	"stack fault", "general protection", "page fault", "reserved", "x87 fp", "alignment check",
	"machine check", "simd fp", "virtualization", "control protection", "reserved", "reserved",
	"reserved", "reserved", "reserved", "reserved", "hypervisor injection", "VMM communication",
	"security", "reserved"
};

/* A self-test can declare that it is about to fault on purpose: the handler skips the instruction. */
static volatile int expect_vec = -1;
static volatile unsigned expect_skip;
static volatile unsigned expect_hits;

void
trap_expect(int vec, unsigned skip_bytes)
{
	expect_vec = vec;
	expect_skip = skip_bytes;
}

unsigned
trap_expect_hits(void)
{
	return expect_hits;
}

static struct trapframe *trap_locked(struct trapframe *);

/* K-004 · A non-maskable interrupt is the machine's: a hardware error, a watchdog, or an operator asking a machine that no longer
 * answers where it is.  The thread that was running did not cause it, so it is not that thread's fault (it used to end the thread,
 * or go to the thread's fault handler as a message), and no handler in ring 3 may answer for it.  This kernel arms no source of NMIs
 * and has no way to go on that is known to be right: its entry reads gs by the ring it came from, which an NMI between a SYSCALL and
 * its swapgs makes wrong, and an exception taken in here would let a second NMI in on the same stack.  So it stops, the same from
 * either ring, and says where the machine was (docs/decisions/0010-nmi-policy.md). */
static void
nmi_stop(const struct trapframe *tf)
{
	panic("exception 2 (NMI) in ring %lu: rip=%lx cs=%lx rflags=%lx rsp=%lx; an NMI is the machine's, never a thread's: the kernel stops",
	    tf->cs & 3, tf->rip, tf->cs, tf->rflags, tf->rsp);
}

/* K2 · a trap from ring 3 runs under the BKL like a syscall (a fault becomes an IPC to the thread's handler, a timer can
 * switch threads).  A trap from ring 0 already runs inside an entry that holds it, or in boot code; the shootdown IPI takes
 * no lock by rule I6. */
struct trapframe *
trap_dispatch(struct trapframe *tf)
{
	int lock = (tf->cs & 3) && tf->vec != VEC_SHOOTDOWN;

#ifdef MUT_NMI_TO_THREAD			/* as it was: from ring 3 an NMI went the way of a fault of the thread that happened to be running */
	if (tf->vec == 2 && !(tf->cs & 3))
#else
	if (tf->vec == 2)			/* before the big lock is asked for: another CPU may hold it and never let go, and that is the machine an NMI is sent to */
#endif
		nmi_stop(tf);
#ifdef MUT_NO_BKL
	lock = 0;
#endif
	if (lock)
		bkl_lock();
	tf = trap_locked(tf);
	if (lock)
		bkl_unlock();
	return tf;
}

static struct trapframe *
trap_locked(struct trapframe *tf)
{
	if (tf->vec == VEC_SHOOTDOWN) {
		shootdown_ipi();
		return tf;
	}
	if (tf->vec >= IRQ_VEC_BASE && tf->vec < IRQ_VEC_BASE + IRQ_GSI_MAX)
		return irq_dispatch(tf);
	if (tf->vec == VEC_YIELD || tf->vec == VEC_TIMER)
		return sched_trap(tf);			/* may resume another thread */
	if ((int)tf->vec == expect_vec) {
		expect_hits++;
		tf->rip += expect_skip;
		return tf;
	}
	uint64_t cr2 = 0;

	if (tf->vec == 13 && (vtsc_emulate(tf) || cpuid_emulate(tf)))
		return tf;			/* a CPUID from ring 3: answered with the hypervisor hidden */

	if (tf->cs & 3) {
		struct trapframe *r = NULL;

		if (sched_active && sched_current->fault_cid != 0) {
			if (tf->vec == 14)
				__asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
			r = ipc_fault(tf, sched_current, 2, tf->err, tf->vec == 14 ? cr2 : tf->rsp);
		}
		if (r != NULL)
			return r;			/* the thread's own handler decides what a fault means */
		if (sched_active && !sched_current->kernel) {
			if (tf->vec == 14)
				__asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
			kprintf("user fault: vec %lu err=%lx rip=%lx cr2=%lx -> thread %u ended\n", tf->vec, tf->err, tf->rip, cr2,
			    sched_current->id);
			thread_exit();			/* only this thread dies; the kernel goes on */
			return sched_switch(tf);
		}
		user_fault(tf);			/* never returns: ring 3 cannot panic the kernel */
	}
	if (tf->vec == 14)
		__asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
	panic("exception %lu (%s) err=%lx rip=%lx cs=%lx rflags=%lx rsp=%lx cr2=%lx",
	    tf->vec, tf->vec < 32 ? exc_name[tf->vec] : "?", tf->err, tf->rip, tf->cs, tf->rflags,
	    tf->rsp, cr2);
	return tf;
}

static void
set_gate(unsigned v, uint64_t handler, unsigned ist)
{
	idt[v].off_lo = (uint16_t)handler;
	idt[v].sel = KCODE;
	idt[v].ist = (uint8_t)ist;
	idt[v].attr = v == 3 ? 0xEE : 0x8E;	/* present, interrupt gate; DPL 3 for #BP so `int3` from ring 3 is a breakpoint, not a #GP */
	idt[v].off_mid = (uint16_t)(handler >> 16);
	idt[v].off_hi = (uint32_t)(handler >> 32);
	idt[v].zero = 0;
}

void
cpu_tables_init(struct percpu *pc)
{
	uint64_t base = (uint64_t)&pc->tss;
	uint64_t limit = sizeof(pc->tss) - 1;
	struct { uint16_t limit; uint64_t base; } __attribute__((packed)) dt;

	pc->self = pc;
	for (unsigned i = 0; i < 3; i++)
		pc->tss.ist[i] = (uint64_t)&pc->ist_stack[i][IST_STACK];
	pc->tss.iomap_base = sizeof(pc->tss);	/* no I/O bitmap: ring 3 gets no ports */

	pc->kstack_top = (uint64_t)&pc->kstack[KSTACK_SIZE];
	pc->tss.rsp[0] = pc->kstack_top;	/* ring 3 -> 0 on an interrupt or exception */

	pc->gdt[0] = 0;
	pc->gdt[1] = 0x00209A0000000000ULL;	/* 0x08 64-bit code, DPL 0 */
	pc->gdt[2] = 0x0000920000000000ULL;	/* 0x10 data, DPL 0 */
	pc->gdt[3] = 0x00CFFA000000FFFFULL;	/* 0x18 32-bit user code: only there so STAR's SYSRET layout works */
	pc->gdt[4] = 0x0000F20000000000ULL;	/* 0x20 user data, DPL 3 (SYSRET SS = STAR.base + 8) */
	pc->gdt[5] = 0x0020FA0000000000ULL;	/* 0x28 64-bit user code, DPL 3 (SYSRET CS = STAR.base + 16) */
	pc->gdt[6] = (limit & 0xFFFF) | ((base & 0xFFFFFF) << 16) | (0x89ULL << 40) |
	    (((limit >> 16) & 0xF) << 48) | (((base >> 24) & 0xFF) << 56);
	pc->gdt[7] = base >> 32;
	pc->gdt[8] = 0x00CFF2000000FFFFULL;	/* 0x40 fs for a compat32 thread (base set per thread), DPL 3 */
	pc->gdt[9] = 0x00CFF2000000FFFFULL;	/* 0x48 flat 32-bit expand-up data, DPL 3: ds/es/ss of compat32 code */
	dt.limit = sizeof(pc->gdt) - 1;			/* 10 entries */
	dt.base = (uint64_t)pc->gdt;
	__asm__ volatile("lgdt %0" :: "m"(dt));
	__asm__ volatile(
	    "pushq $0x08\n\t"
	    "lea 1f(%%rip), %%rax\n\t"
	    "pushq %%rax\n\t"
	    "lretq\n"
	    "1:\n\t"
	    "mov $0x10, %%ax\n\t"
	    "mov %%ax, %%ds\n\tmov %%ax, %%es\n\tmov %%ax, %%ss\n\t"
	    "xor %%eax, %%eax\n\tmov %%ax, %%fs\n\tmov %%ax, %%gs"
	    ::: "rax", "memory");
	__asm__ volatile("ltr %0" :: "r"((uint16_t)TSS_SEL));
	wrmsr(MSR_GS_BASE, (uint64_t)pc);	/* after the selector reload, which zeroes the base */

	if (!idt_built) {			/* one IDT shared by every CPU, built once by the BSP */
		for (unsigned v = 0; v < 32; v++)
			set_gate(v, isr_table[v], v == 2 ? 1 : v == 8 ? 2 : v == 18 ? 3 : 0);
		for (unsigned v = 0; v < IRQ_GSI_MAX; v++)
			set_gate(IRQ_VEC_BASE + v, isr_irq_table[v], 0);
		set_gate(VEC_SHOOTDOWN, isr_shootdown, 0);
		set_gate(VEC_YIELD, isr_yield, 0);
		set_gate(VEC_TIMER, isr_timer, 0);
		idt_built = 1;
	}
	dt.limit = sizeof(idt) - 1;
	dt.base = (uint64_t)idt;
	__asm__ volatile("lidt %0" :: "m"(dt));
}

/*
 * SYSCALL/SYSRET: STAR[63:48] = 0x18 makes SYSRET load SS = 0x20|3 and CS = 0x28|3; STAR[47:32] = 0x08 makes
 * SYSCALL load CS = 0x08, SS = 0x10.  SFMASK clears IF (no interrupt until the kernel stack is in use), DF, TF
 * and AC on entry.
 */
extern void syscall_entry(void);

void
syscall_init(void)
{
	wrmsr(MSR_EFER, rdmsr(MSR_EFER) | 1);				/* SCE */
	/* STAR: SYSRET base 0x1B, with RPL 3 in the selector.  Intel ORs RPL 3 into the SS that SYSRET loads, AMD takes base + 8 as it
	 * is: with 0x18 an AMD CPU left SS = 0x20 (RPL 0) in ring 3, and the next IRETQ back to that thread was a #GP in ring 0. */
	wrmsr(0xC0000081, (0x1BULL << 48) | (0x08ULL << 32));
	wrmsr(0xC0000082, (uint64_t)syscall_entry);			/* LSTAR */
	wrmsr(0xC0000084, 0x200 | 0x400 | 0x100 | 0x40000);		/* SFMASK: IF, DF, TF, AC */
}
