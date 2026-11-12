/*
 * smp.c -- find the CPUs (ACPI MADT) and start them one at a time.  Serialising the start is what lets every
 * AP share one boot stack and one trampoline data block: the next AP is not started until the previous one
 * is on its own per-CPU stack and counted in cpus_online.
 */
#include <stdint.h>

#include "acpi.h"
#include "apic.h"
#include "cpu.h"
#include "memmap.h"
#include "percpu.h"
#include "smp.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define TRAMP_PHYS	0x8000
#define AP_STACK	16384

extern uint8_t ap_tramp_start[], ap_tramp_end[], tramp_cr3[], tramp_stack[], tramp_entry[];
extern char pml4[];
extern uint64_t tsc_hz;
void	call_on_stack(uint64_t stack_top, void (*fn)(uint64_t), uint64_t arg);
void	tsc_delay_us(uint64_t);

volatile unsigned cpus_online = 1;			/* the BSP counts itself */
unsigned cpus_expected = 1;
uint64_t kernel_cr3;

static uint32_t cpu_apic[MAX_CPUS];
static uint8_t ap_boot_stack[AP_STACK] __attribute__((aligned(16)));	/* shared, one AP at a time */
static uint8_t ap_stack[MAX_CPUS][AP_STACK] __attribute__((aligned(16)));

void
smp_prepare(void)
{
	uint32_t ids[MAX_CPUS];
	unsigned n = acpi_find_cpus(rsdp_hint, ids, MAX_CPUS);
	uint8_t *dst = (uint8_t *)TRAMP_PHYS;
	uint64_t len = (uint64_t)(ap_tramp_end - ap_tramp_start);

	extern unsigned boot_max_cpus;

	kprintf("smp: ACPI MADT lists %u CPU(s)\n", n);
	if (n > boot_max_cpus) {		/* cpus=N: keep the CPU we are running on (it must stay in the list) and N-1 others */
		uint32_t r[4], self;

		cpuid(0x0B, 0, r);
		self = r[3];			/* x2APIC id */
		for (unsigned i = 0; i < n; i++)
			if (ids[i] == self) {
				ids[i] = ids[0];
				ids[0] = self;
			}
		n = boot_max_cpus;
		kprintf("smp: cpus=%u on the command line: using %u\n", n, n);
	}
	cpus_expected = n ? n : 1;
	for (unsigned i = 0; i < n; i++)
		cpu_apic[i] = ids[i];
	KASSERT(len <= 4096);
	if (cpus_expected > 1) {			/* a single CPU never needs the real-mode trampoline: leave low memory alone */
		for (uint64_t i = 0; i < len; i++)	/* the low page is only writable now, under the boot map */
			dst[i] = ap_tramp_start[i];
		*(uint64_t *)(dst + (tramp_cr3 - ap_tramp_start)) = (uint64_t)pml4;
		*(uint64_t *)(dst + (tramp_stack - ap_tramp_start)) = (uint64_t)&ap_boot_stack[AP_STACK];
		{
			extern void ap_entry(void);
			*(uint64_t *)(dst + (tramp_entry - ap_tramp_start)) = (uint64_t)ap_entry;
		}
	}
}

static void
ap_main(uint64_t idx)
{
	struct percpu *pc = &percpu[idx];

	pc->cpu_id = (uint32_t)idx;
	pc->apic_id = cpu_apic[idx];
	cpu_tables_init(pc);
	cpu_enable_protections();
	cpuid_hide_cpu();
	syscall_init();
	KASSERT(x2apic_init() == 0);
	kprintf("cpu %lu: online (APIC ID %u)\n", idx, pc->apic_id);
	__atomic_add_fetch(&cpus_online, 1, __ATOMIC_SEQ_CST);
#ifdef SELFTEST_SMP
	smp_stress_ap(pc);
#endif
	for (;;)
		__asm__ volatile("hlt");
}

/* First C code an AP runs, on the shared boot stack, under the boot page tables. */
void
ap_entry(void)
{
	uint32_t id;
	unsigned idx = MAX_CPUS;

	write_cr3(kernel_cr3);
	id = apic_id();
	for (unsigned i = 0; i < cpus_expected; i++)
		if (cpu_apic[i] == id)
			idx = i;
	if (idx == MAX_CPUS)
		for (;;)
			__asm__ volatile("hlt");	/* an APIC ID the MADT did not list: refuse to run */
	call_on_stack((uint64_t)&ap_stack[idx][AP_STACK], ap_main, idx);
}

void
smp_start(void)
{
	uint32_t self;
	unsigned bsp = MAX_CPUS;

	KASSERT(x2apic_init() == 0);
	self = apic_id();
	for (unsigned i = 0; i < cpus_expected; i++)
		if (cpu_apic[i] == self)
			bsp = i;
	KASSERT(bsp != MAX_CPUS);
	if (bsp != 0) {				/* keep the BSP at index 0: percpu[0] is already its own */
		uint32_t t = cpu_apic[0];

		cpu_apic[0] = cpu_apic[bsp];
		cpu_apic[bsp] = t;
	}
	percpu[0].apic_id = self;

	for (unsigned i = 1; i < cpus_expected; i++) {
		unsigned want = cpus_online + 1;
		uint64_t deadline = rdtsc() + tsc_hz;		/* one second */

		apic_ipi(cpu_apic[i], IPI_INIT);
		tsc_delay_us(10000);
#ifdef SELFTEST_BAD_SIPI
#define SIPI_VECTOR	((TRAMP_PHYS >> 12) + 1)	/* deliberately wrong: the AP starts on a page of zeros */
#else
#define SIPI_VECTOR	(TRAMP_PHYS >> 12)
#endif
		apic_ipi(cpu_apic[i], IPI_STARTUP | SIPI_VECTOR);
		tsc_delay_us(200);
		apic_ipi(cpu_apic[i], IPI_STARTUP | SIPI_VECTOR);
		while (cpus_online < want && rdtsc() < deadline)
			__asm__ volatile("pause");
		KASSERT(cpus_online >= want);		/* a CPU that never came up is a failure, not a shrug */
	}
	kprintf("smp: %u of %u CPUs online\n", cpus_online, cpus_expected);
}
