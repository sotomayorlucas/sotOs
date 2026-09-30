/*
 * main.c -- kmain(): bring up the BSP.  Order matters and is checked as it goes:
 *   console -> memory map -> boot allocator -> GDT/IDT/TSS -> exception self-test -> W^X page tables
 *   (audited before AND after) -> CPU features -> TSC -> boot_handoff() freezes the allocator.
 */
#include <stdint.h>

#include "cpu.h"
#include "apic.h"
#include "idt.h"
#include "mem.h"
#include "percpu.h"
#include "smp.h"
#include "syscall.h"
#include "uspace.h"
#include "memmap.h"
#include "paging.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

extern char __kernel_end[];
void	serial_init(void);
void	tsc_init(void);

#define QEMU_EXIT_PORT	0xF4

static void
cpu_features(void)
{
	uint32_t r[4], r7[4], r80[4], r87[4], max, maxext;
	char vendor[13];
	cpuid(0, 0, r);
	max = r[0];
	*(uint32_t *)&vendor[0] = r[1];
	*(uint32_t *)&vendor[4] = r[3];
	*(uint32_t *)&vendor[8] = r[2];
	vendor[12] = '\0';
	cpuid(1, 0, r);
	r7[1] = r7[2] = 0;
	if (max >= 7)
		cpuid(7, 0, r7);
	cpuid(0x80000000u, 0, r80);
	maxext = r80[0];
	r80[3] = r87[3] = 0;
	if (maxext >= 0x80000001u)
		cpuid(0x80000001u, 0, r80);
	if (maxext >= 0x80000007u)
		cpuid(0x80000007u, 0, r87);

	cpu_enable_protections();

	kprintf("cpu: %s  SMEP=%d SMAP=%d UMIP=%d\n", vendor, (int)((read_cr4() >> 20) & 1),
	    (int)((read_cr4() >> 21) & 1), (int)((read_cr4() >> 11) & 1));
	kprintf("cpu: PCID=%d INVPCID=%d FSGSBASE=%d PKU=%d VMX=%d x2APIC=%d RDTSCP=%d TSC-invariant=%d\n",
	    (r[2] >> 17) & 1, (r7[1] >> 10) & 1, r7[1] & 1, (r7[2] >> 3) & 1, (r[2] >> 5) & 1,
	    (r[2] >> 21) & 1, (r80[3] >> 27) & 1, (r87[3] >> 8) & 1);
}

static void
exception_selftest(void)
{
	trap_expect(3, 0);			/* int3: a trap, RIP already past it */
	__asm__ volatile("int3");
	trap_expect(6, 2);			/* ud2: a fault, skip its two bytes */
	__asm__ volatile("ud2");
	trap_expect(-1, 0);
	KASSERT(trap_expect_hits() == 2);
	kprintf("idt: #BP and #UD delivered and returned\n");
}

static void
paging_selftest(void)
{
	struct wx_report boot, now;

	wx_audit(read_cr3(), &boot);
	kprintf("paging: boot tables have %lu leaves, %lu writable+executable (must be > 0: proves the audit can fail)\n",
	    boot.leaves, boot.writable_exec);
	KASSERT(boot.writable_exec > 0);
	paging_init();
	wx_audit(read_cr3(), &now);
	kprintf("paging: kernel tables have %lu leaves, %lu writable+executable\n", now.leaves, now.writable_exec);
	KASSERT(now.leaves > 0 && now.writable_exec == 0);
}

extern const uint8_t prog_hello_start[], prog_hello_end[], prog_peek_start[], prog_peek_end[], prog_cli_start[],
    prog_cli_end[], prog_wcode_start[], prog_wcode_end[], prog_xstack_start[], prog_xstack_end[],
    prog_ncrip_start[], prog_ncrip_end[], prog_badptr_start[], prog_badptr_end[];

/* Ring 3.  The first program must run and exit normally; every FAULT program must be ended by the kernel
 * with the right exception and leave the kernel standing (a program that is NOT stopped is the failure). */
void	portal_selftest(void);
void	mitigate_init(void);
void	sched_selftest(void);
void	root_run(uint64_t ram_top);
void	ipc_selftest(void);

static void
user_selftest(void)
{
	uint64_t rc;

	rc = user_run(prog_hello_start, prog_hello_end, USER_BASE, 0);
	kprintf("user: hello exited with %lu\n", rc);
	KASSERT(rc == 42);
	rc = user_run(prog_peek_start, prog_peek_end, USER_BASE, 0);
	KASSERT(rc == USER_FAULT(14));		/* ring 3 cannot read kernel memory */
	rc = user_run(prog_cli_start, prog_cli_end, USER_BASE, 0);
	KASSERT(rc == USER_FAULT(13));		/* ring 3 cannot execute cli */
	rc = user_run(prog_wcode_start, prog_wcode_end, USER_BASE, 0);
	KASSERT(rc == USER_FAULT(14));		/* its code page is not writable */
	rc = user_run(prog_xstack_start, prog_xstack_end, USER_BASE, 0);
	KASSERT(rc == USER_FAULT(14));		/* its stack is not executable */
	rc = user_run(prog_ncrip_start, prog_ncrip_end, 0x00007FFFFFFFF000ULL, 0);
	KASSERT(rc == USER_FAULT(13));		/* SYSRET to a non-canonical RIP is refused, not executed */
	rc = user_run(prog_badptr_start, prog_badptr_end, USER_BASE, 0);
	kprintf("user: three hostile syscall pointers -> exit code %lx\n", rc);
	KASSERT(rc == ((uint64_t)-42 & 0xFFFF));	/* all three answered -EFAULT: the kernel checked them */
	kprintf("user: 5 hostile programs ended by the kernel, 3 hostile pointers refused, none survived\n");
}

void
kmain(uint64_t start_info)
{
	uint64_t ka = (v2p(__kernel_end) + 4095) & ~4095ULL, top = 0;

	serial_init();
	kprintf("sotkernel F1 x86_64\n");
	if (memmap_parse(start_info))
		panic("no usable hvm_start_info memory map (magic/version/entries)");
	memmap_print();
	smp_prepare();
	for (unsigned i = 0; i < memmap_n; i++)
		if (memmap[i].type == MEM_RAM && memmap[i].base <= ka && ka < memmap[i].base + memmap[i].size)
			top = memmap[i].base + memmap[i].size;
	KASSERT(top != 0);
	for (unsigned i = 0; i < nmodules; i++)		/* never hand the module's memory to the allocator */
		if (modules[i].base > ka && modules[i].base < top)
			top = modules[i].base & ~4095ULL;
	bootalloc_init(ka, top);

	percpu[0].cpu_id = 0;
	cpu_tables_init(&percpu[0]);
	pic_disable();
	syscall_init();
	exception_selftest();
	paging_selftest();
	cpu_features();
	tsc_init();
	kernel_cr3 = read_cr3();
	smp_start();				/* before anything that reports or uses the CPU count */
	KASSERT(cpus_online == cpus_expected);
	mitigate_init();
	user_selftest();
	portal_selftest();
	sched_selftest();
	ipc_selftest();
	if (nmodules > 0)
		root_run(top);

#ifdef SELFTEST_SMP
	smp_stress_bsp();
#endif
	boot_handoff();
	kprintf("boot: allocator frozen at %lx; %lu KiB left for untypeds\n", bootalloc_mark(),
	    (top - bootalloc_mark()) / 1024);
#ifdef SELFTEST_PANIC
	(void)boot_alloc(16, 16);		/* after the handoff this must be a KASSERT */
#endif
	kprintf("sotkernel: F1 boot ok\n");
	outb(QEMU_EXIT_PORT, 0x10);		/* QEMU exits with status 33 */
	for (;;)
		__asm__ volatile("hlt");
}
