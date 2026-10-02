/* cpu.h -- x86-64 primitives.  Nothing here is portable; everything else in core/ is. */
#ifndef SOTK_CPU_H
#define SOTK_CPU_H

#include <stdint.h>

struct trapframe;

static inline void outb(uint16_t p, uint8_t v) { __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(p)); }
static inline uint8_t inb(uint16_t p) { uint8_t v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(p)); return v; }

static inline uint64_t
rdmsr(uint32_t msr)
{
	uint32_t lo, hi;

	__asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
	return ((uint64_t)hi << 32) | lo;
}

static inline void
wrmsr(uint32_t msr, uint64_t v)
{
	__asm__ volatile("wrmsr" :: "c"(msr), "a"((uint32_t)v), "d"((uint32_t)(v >> 32)));
}

static inline uint64_t rdtsc(void)
{
	uint32_t lo, hi;

	__asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t read_cr0(void) { uint64_t v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v; }
static inline uint64_t read_cr3(void) { uint64_t v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v; }
static inline uint64_t read_cr4(void) { uint64_t v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v; }
static inline void write_cr3(uint64_t v) { __asm__ volatile("mov %0, %%cr3" :: "r"(v) : "memory"); }
static inline void write_cr4(uint64_t v) { __asm__ volatile("mov %0, %%cr4" :: "r"(v) : "memory"); }

static inline void
cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
	__asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}

#define MSR_EFER	0xC0000080
#define MSR_GS_BASE	0xC0000101
#define MSR_APIC_BASE	0x1B
extern int fsgsbase_enabled;		/* CR4.FSGSBASE is on: rdfsbase/wrfsbase work, in the kernel and in ring 3 */
#define CR4_TSD		(1ULL << 2)
#define CR4_PGE		(1ULL << 7)
#define CR4_PCIDE	(1ULL << 17)
#define CR4_UMIP	(1ULL << 11)
#define CR4_SMEP	(1ULL << 20)
#define CR4_SMAP	(1ULL << 21)

extern int pcid_enabled;
void	cpuid_hide_init(int enable);	/* boot CPU: probe CPUID faulting and, if wanted, hide the hypervisor from ring 3 */
void	cpuid_hide_cpu(void);		/* every CPU, once: switch CPUID faulting on there */
struct tcb;
void	cpuid_switch(const struct tcb *);	/* per thread: CPUID faulting on this CPU follows the thread's CPU profile (NULL or no profile = off) */
int	cpuid_emulate(struct trapframe *tf);	/* #GP from ring 3: was it a CPUID?  1 = answered */
extern int cpuid_hide_on;
extern int vtsc_enabled;
int	vtsc_emulate(struct trapframe *tf);	/* #GP from ring 3: was it RDTSC/RDTSCP of a thread with a virtual clock?  1 = answered */
void	vtsc_switch(int on);		/* the thread about to run (not) has a virtual TSC: set CR4.TSD accordingly, on this CPU */
uint64_t	vtsc_enter(uint64_t t1, unsigned kind);	/* the virtual TSC for an emulated instruction (0 RDTSC, 1 CPUID) whose handler began at real TSC t1 */
void	vtsc_leave(uint64_t v, uint64_t native, unsigned kind);
void	vtsc_cpuid(uint64_t t0);	/* CPUID emulation keeps the virtual clock too */
int	vtsc_active(void);		/* the running thread has a virtual clock */
void	cpu_enable_protections(void);	/* SMEP/SMAP/UMIP where the CPU has them; every CPU calls this */

#endif /* SOTK_CPU_H */
