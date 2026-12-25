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
#include "portal.h"
#include "smp.h"
#include "syscall.h"
#include "uspace.h"
#include "memmap.h"
#include "paging.h"
#include "fbcon.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

extern char __kernel_end[];
void	serial_init(void);
void	tsc_init(void);

#define QEMU_EXIT_PORT	0xF4

static void	meltdown_check(const char *vendor, uint32_t leaf7_edx);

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
	r7[1] = r7[2] = r7[3] = 0;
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
	meltdown_check(vendor, r7[3]);

	kprintf("cpu: %s  SMEP=%d SMAP=%d UMIP=%d\n", vendor, (int)((read_cr4() >> 20) & 1),
	    (int)((read_cr4() >> 21) & 1), (int)((read_cr4() >> 11) & 1));
	kprintf("cpu: PCID=%d INVPCID=%d FSGSBASE=%d PKU=%d VMX=%d x2APIC=%d RDTSCP=%d TSC-invariant=%d\n",
	    (r[2] >> 17) & 1, (r7[1] >> 10) & 1, r7[1] & 1, (r7[2] >> 3) & 1, (r[2] >> 5) & 1,
	    (r[2] >> 21) & 1, (r80[3] >> 27) & 1, (r87[3] >> 8) & 1);
}

/* H8 · Meltdown.  The kernel image and the direct map of all physical memory live in every address space (no separate
 * user page tables), so on a CPU vulnerable to rogue data cache load any ring-3 thread reads every page of every cell.
 * Boot only where the CPU says it is not vulnerable (IA32_ARCH_CAPABILITIES.RDCL_NO); an Intel CPU that does not say
 * so is assumed vulnerable (the MSR postdates the bug), other vendors are not affected.  The verdict is printed on every
 * boot so whoever runs the sensor can read it. */
static void
meltdown_check(const char *vendor, uint32_t leaf7_edx)
{
	int intel = vendor[0] == 'G' && vendor[7] == 'I';	/* "GenuineIntel" */

	if (leaf7_edx & (1u << 29)) {				/* IA32_ARCH_CAPABILITIES exists */
		if (rdmsr(0x10A) & 1u) {
			kprintf("meltdown: no vulnerable (IA32_ARCH_CAPABILITIES.RDCL_NO)\n");
			return;
		}
		panic("meltdown: VULNERABLE (IA32_ARCH_CAPABILITIES sin RDCL_NO): el mapa directo es legible desde ring 3 · no arranca");
	}
	if (intel)
		panic("meltdown: Intel sin IA32_ARCH_CAPABILITIES, se asume vulnerable · no arranca");
	kprintf("meltdown: no vulnerable (fabricante %s)\n", vendor);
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
	fbcon_init();				/* the boot identity map is gone: the framebuffer console must move to its own mapping BEFORE the next print */
	wx_audit(read_cr3(), &now);
	kprintf("paging: kernel tables have %lu leaves, %lu writable+executable\n", now.leaves, now.writable_exec);
	KASSERT(now.leaves > 0 && now.writable_exec == 0);
}

void	mitigate_init(void);
#ifdef SOTK_VMX
void	vmx_selftest(void);
void	vmx_vm_boot(void);
void	svm_selftest(void);
void	svm_vm_boot(void);
#endif
void	root_run(uint64_t ram_top);

#ifndef SOTK_PRODUCTION
extern const uint8_t prog_hello_start[], prog_hello_end[], prog_peek_start[], prog_peek_end[], prog_cli_start[],
    prog_cli_end[], prog_wcode_start[], prog_wcode_end[], prog_xstack_start[], prog_xstack_end[],
    prog_ncrip_start[], prog_ncrip_end[], prog_badptr_start[], prog_badptr_end[], prog_nosched_start[], prog_nosched_end[], prog_cpuid_start[], prog_cpuid_end[];

/* Ring 3.  The first program must run and exit normally; every FAULT program must be ended by the kernel
 * with the right exception and leave the kernel standing (a program that is NOT stopped is the failure). */
void	portal_selftest(void);
void	sched_selftest(void);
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
	rc = user_run(prog_nosched_start, prog_nosched_end, USER_BASE, 0);
	KASSERT(rc == 77);			/* Yield with no scheduler is a no-op, Sleep is refused: neither takes the kernel down */
	kprintf("user: Yield and Sleep before the scheduler exists are answered, not fatal\n");
	rc = user_run(prog_cpuid_start, prog_cpuid_end, USER_BASE, 0);
	if (cpuid_hide_on) {
		KASSERT(rc == 77);			/* ring 3's CPUID shows no hypervisor */
		kprintf("user: CPUID from ring 3 shows no hypervisor\n");
	} else {
		kprintf("user: CPUID from ring 3 is the real one (%s)\n", rc == 77 ? "no hypervisor to hide" : "the hypervisor is visible: nothing could hide it here");
	}
	kprintf("user: 5 hostile programs ended by the kernel, 3 hostile pointers refused, none survived\n");
}
#endif /* SOTK_PRODUCTION */

void	console_replay_bench(void);
void	console_bench_freeze(void);
void	cpu_clock_report(const char *when);
extern volatile uint32_t boot_proto;	/* set by entry.S before paging is replaced: 1 = PVH, 2 = Multiboot2 */

/* "key=N" on the kernel command line, or `dflt` */
static unsigned
cmdline_uint(const char *key, unsigned dflt)
{
	for (const char *p = boot_cmdline; *p; p++) {
		const char *k = key, *q = p;

		if (p != boot_cmdline && p[-1] != ' ')	/* a key starts a word: "xcpus=3" is not "cpus=3" */
			continue;
		while (*k && *q == *k)
			k++, q++;
		if (*k == 0 && *q == '=') {
			unsigned v = 0;

			for (q++; *q >= '0' && *q <= '9' && v < 100000; q++)	/* bounded: a long digit string cannot wrap around */
				v = v * 10 + (unsigned)(*q - '0');
			return v;
		}
	}
	return dflt;
}

unsigned boot_max_cpus = MAX_CPUS;		/* cpus=N on the command line */

void
kmain(uint64_t start_info)
{
	uint64_t ka = (v2p(__kernel_end) + 4095) & ~4095ULL, top = 0;
	uint32_t proto = boot_proto;

	serial_init();
	frame_init();
	kprintf("sotkernel F1 x86_64\n");
	if (memmap_parse(start_info, proto))
		panic("no usable boot memory map (PVH hvm_start_info or Multiboot2)");
	boot_max_cpus = cmdline_uint("cpus", MAX_CPUS);
	if (boot_max_cpus == 0 || boot_max_cpus > MAX_CPUS)
		boot_max_cpus = MAX_CPUS;
	kprintf("boot: %s%s%s\n", proto == 2 ? "multiboot2" : "pvh", boot_cmdline[0] ? " cmdline: " : "", boot_cmdline);
	fbcon_early();				/* from here on a panic or a hang is visible on a machine with no serial port (if the framebuffer is reachable) */
	memmap_print();
	freemap_build(ka);
	for (unsigned i = 0; i < nmodules; i++)
		kprintf("boot: module %u at %lx..%lx\n", i, modules[i].base, modules[i].base + modules[i].size);
	for (unsigned i = 0; i < freemap_n; i++)
		kprintf("  free[%u] %lx..%lx%s\n", i, freemap[i].base, freemap[i].base + freemap[i].size, i == freemap_heap ? " (heap)" : "");
	KASSERT(freemap_heap < freemap_n);
	top = freemap[freemap_heap].base + freemap[freemap_heap].size;
	bootalloc_init(freemap[freemap_heap].base, top);
	for (unsigned i = 0; i < nmodules; i++)		/* GRUB may leave a module in conventional memory (below 1 MiB): the kernel never maps that range, and the */
		if (modules[i].base < 0x100000) {	/* AP trampoline lives there.  The boot identity map still covers it: copy the module into the heap now. */
			const uint8_t *src = (const uint8_t *)modules[i].base;
			uint8_t *dst = boot_alloc((modules[i].size + 4095) & ~4095ULL, 4096);

			for (uint64_t k = 0; k < modules[i].size; k++)
				dst[k] = src[k];
			kprintf("boot: module %u moved from %lx to %lx\n", i, modules[i].base, any2p((uint64_t)dst));
			modules[i].base = any2p((uint64_t)dst);
		}
	smp_prepare();				/* after the modules left low memory: it puts the AP trampoline at 0x8000 */

	percpu[0].cpu_id = 0;
	cpu_tables_init(&percpu[0]);
	pic_disable();
	syscall_init();
	exception_selftest();
	paging_selftest();
	cpu_features();
	tsc_init();
	vtsc_enabled = cmdline_uint("vtsc_raw", 0) == 0;
	guest_exit_ibpb = cmdline_uint("ibpb", 1) != 0;	/* K5: the fence on leaving a guest (ibpb=0 only to measure it) */
	cpuid_hide_init(cmdline_uint("cpuid_raw", 0) == 0);	/* before the other CPUs start: they follow this decision */
	kernel_cr3 = read_cr3();
	smp_start();				/* before anything that reports or uses the CPU count */
	KASSERT(cpus_online == cpus_expected);
	mitigate_init();
#ifdef SOTK_PRODUCTION
	kprintf("boot: production image (K3): the ring-3 self-tests are not in ring 0\n");
#else
	user_selftest();
	portal_selftest();
	sched_selftest();
	ipc_selftest();
#endif
#ifdef SOTK_VMX
	/* The module's boot self-tests turn VMX/SVM on and run a guest: not in a production image, where nothing of the module runs until
	 * a monitor asks for a VM (vm_up, on the first SOT_OBJ_VM_*).  What stays is the memory the module needs, which has to be taken
	 * before the allocator freezes; on a CPU with neither extension that is nothing, and SOT_OBJ_VM_* answer -SOT_ENOSYS. */
#if !defined(SOTK_PRODUCTION) || defined(MUT_PROD_VM_SELFTEST)	/* the mutant: a production image that turns VMX on at boot and runs a guest nobody asked for */
	vmx_selftest();				/* Intel; says it skipped on any other CPU */
#endif
	vmx_vm_boot();
#ifndef SOTK_PRODUCTION
	svm_selftest();				/* AMD; silent on any other CPU */
#endif
	svm_vm_boot();
#ifdef SOTK_PRODUCTION
	kprintf("boot: VM module present, off until a monitor asks for a VM\n");
#endif
#endif
	cpu_clock_report("before the root task");
	console_bench_freeze();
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
	console_replay_bench();			/* on a machine with no serial port the early measurements are long gone from the screen */
	cpu_clock_report("after the benchmark");	/* the clock the root task's run ended at: compare with the one before it */
	kprintf("sotkernel: F1 boot ok\n");
	if (proto != 2)
		outb(QEMU_EXIT_PORT, 0x10);	/* QEMU exits with status 33; real hardware (Multiboot2) halts with its screen as it is */
	for (;;)
		__asm__ volatile("hlt");
}
