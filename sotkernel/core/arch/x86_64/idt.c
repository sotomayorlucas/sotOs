/*
 * idt.c -- GDT with a TSS, the IDT, and the exception dispatcher.
 * NMI (2), #DF (8) and #MC (18) run on their own IST stacks so they work even when the kernel
 * stack is what went wrong.
 */
#include <stdint.h>

#include "cpu.h"
#include "idt.h"
#include "../../kassert.h"
#include "../../kprintf.h"

struct tss {
	uint32_t	reserved0;
	uint64_t	rsp[3];
	uint64_t	reserved1;
	uint64_t	ist[7];
	uint64_t	reserved2;
	uint16_t	reserved3;
	uint16_t	iomap_base;
} __attribute__((packed));
_Static_assert(sizeof(struct tss) == 104, "struct tss layout");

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

#define IST_STACK	4096
#define KCODE		0x08
#define TSS_SEL		0x18

static uint8_t ist_stack[3][IST_STACK] __attribute__((aligned(16)));
static struct tss tss;
static uint64_t gdt[5];			/* null, code, data, tss (2 slots) */
static struct idt_gate idt[256];

extern const uint64_t isr_table[32];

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

void
trap_dispatch(struct trapframe *tf)
{
	if ((int)tf->vec == expect_vec) {
		expect_hits++;
		tf->rip += expect_skip;
		return;
	}
	uint64_t cr2 = 0;

	if (tf->vec == 14)
		__asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
	panic("exception %lu (%s) err=%lx rip=%lx cs=%lx rflags=%lx rsp=%lx cr2=%lx",
	    tf->vec, tf->vec < 32 ? exc_name[tf->vec] : "?", tf->err, tf->rip, tf->cs, tf->rflags,
	    tf->rsp, cr2);
}

static void
set_gate(unsigned v, uint64_t handler, unsigned ist)
{
	idt[v].off_lo = (uint16_t)handler;
	idt[v].sel = KCODE;
	idt[v].ist = (uint8_t)ist;
	idt[v].attr = 0x8E;			/* present, DPL 0, interrupt gate */
	idt[v].off_mid = (uint16_t)(handler >> 16);
	idt[v].off_hi = (uint32_t)(handler >> 32);
	idt[v].zero = 0;
}

void
cpu_tables_init(void)
{
	uint64_t base = (uint64_t)&tss;
	uint64_t limit = sizeof(tss) - 1;
	struct { uint16_t limit; uint64_t base; } __attribute__((packed)) dt;

	for (unsigned i = 0; i < 3; i++)
		tss.ist[i] = (uint64_t)&ist_stack[i][IST_STACK];
	tss.iomap_base = sizeof(tss);		/* no I/O bitmap: ring 3 gets no ports */

	gdt[0] = 0;
	gdt[1] = 0x00209A0000000000ULL;		/* 64-bit code, DPL 0 */
	gdt[2] = 0x0000920000000000ULL;		/* data, DPL 0 */
	gdt[3] = (limit & 0xFFFF) | ((base & 0xFFFFFF) << 16) | (0x89ULL << 40) |
	    (((limit >> 16) & 0xF) << 48) | (((base >> 24) & 0xFF) << 56);
	gdt[4] = base >> 32;
	dt.limit = sizeof(gdt) - 1;
	dt.base = (uint64_t)gdt;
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

	for (unsigned v = 0; v < 32; v++)
		set_gate(v, isr_table[v], v == 2 ? 1 : v == 8 ? 2 : v == 18 ? 3 : 0);
	dt.limit = sizeof(idt) - 1;
	dt.base = (uint64_t)idt;
	__asm__ volatile("lidt %0" :: "m"(dt));
}
