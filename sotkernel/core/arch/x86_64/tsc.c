/* tsc.c -- TSC frequency: CPUID 0x15 when the CPU reports it, else count TSC ticks against PIT channel 2. */
#include <stdint.h>

#include "cpu.h"
#include "../../kprintf.h"

#define PIT_HZ		1193182ULL

uint64_t tsc_hz;

/* TSC ticks per second against PIT channel 2 (10 ms).  0 if the PIT never answers or the result is not a plausible CPU clock: modern
 * machines can lack the legacy timer, and a wait without a bound would hang the boot with nothing on the screen. */
static uint64_t
calibrate_pit(void)
{
	uint16_t reload = 11932;		/* 10 ms */
	uint64_t t0, t1, hz;

	outb(0x61, (uint8_t)((inb(0x61) & ~0x02) | 0x01));	/* gate channel 2 on, speaker off */
	outb(0x43, 0xB0);			/* channel 2, lobyte/hibyte, mode 0 */
	outb(0x42, (uint8_t)reload);
	outb(0x42, (uint8_t)(reload >> 8));
	t0 = rdtsc();
#ifdef SELFTEST_PIT_DEAD			/* the channel never signals: the bounded wait below must give up */
	while (1)
#else
	while (!(inb(0x61) & 0x20))
#endif
		if (rdtsc() - t0 > 4000000000ULL)	/* 10 ms is 10..50 million ticks on any real CPU: this is 1 to 4 s */
			return 0;
	t1 = rdtsc();
	hz = (t1 - t0) * PIT_HZ / reload;
	return hz >= 500000000ULL && hz <= 10000000000ULL ? hz : 0;
}

void
tsc_init(void)
{
	uint32_t r[4];
	uint32_t maxleaf;

	cpuid(0, 0, r);
	maxleaf = r[0];
	(void)maxleaf;				/* unused when both CPUID rate sources are compiled out for the self-tests */
#ifdef SELFTEST_PIT_DEAD			/* pretend this CPU does not report its TSC rate either, so the PIT (dead below) is the only source */
	if (0) {
#else
	if (maxleaf >= 0x15) {
#endif
		cpuid(0x15, 0, r);
		if (r[0] != 0 && r[1] != 0 && r[2] != 0) {
			tsc_hz = (uint64_t)r[2] * r[1] / r[0];
			kprintf("tsc: %lu Hz (CPUID 0x15)\n", tsc_hz);
			return;
		}
	}
	tsc_hz = calibrate_pit();
	if (tsc_hz != 0) {
		kprintf("tsc: %lu Hz (PIT channel 2, 10 ms)\n", tsc_hz);
		return;
	}
#ifdef SELFTEST_NO_LEAF16
	if (0) {
#else
	if (maxleaf >= 0x16) {			/* the processor base frequency in MHz: on Intel the TSC runs at (about) that rate */
#endif
		cpuid(0x16, 0, r);
		if ((r[0] & 0xFFFF) != 0) {
			tsc_hz = (uint64_t)(r[0] & 0xFFFF) * 1000000ULL;
			kprintf("tsc: %lu Hz ASSUMED from CPUID 0x16 (the PIT did not answer): timings are only as good as that guess\n", tsc_hz);
			return;
		}
	}
	tsc_hz = 2500000000ULL;
	kprintf("tsc: %lu Hz ASSUMED (no CPUID 0x15, no PIT, no CPUID 0x16): UNCALIBRATED, every time in this run is approximate\n", tsc_hz);
}

/* Busy-wait; only meaningful once tsc_hz is known.  Under QEMU/TCG the rate is not real, so delays are
 * approximate there. */
void
tsc_delay_us(uint64_t us)
{
	uint64_t end = rdtsc() + tsc_hz / 1000000 * us;

	while (rdtsc() < end)
		__asm__ volatile("pause");
}

/*
 * The clock the core actually runs at, not the TSC rate: IA32_APERF counts core cycles and IA32_MPERF counts at the TSC rate, both only
 * while the core is in C0, so over a busy window  core clock = tsc_hz * dAPERF / dMPERF.  Every "cycles" figure the benchmarks print is in
 * TSC ticks; this line says how many core cycles a tick is worth on THIS machine (turbo, power limits and firmware P-states move it).
 * Present only if CPUID.06H:ECX[0] says so (a hypervisor usually hides it: then nothing is printed, rather than faulting on the MSR).
 * Printed as a "bench:" line so the framebuffer replay shows it.
 */
#define MSR_MPERF	0xE7
#define MSR_APERF	0xE8
#define MSR_PLATFORM_INFO 0xCE

void
cpu_clock_report(const char *when)
{
	uint32_t r[4];
	uint64_t a0, m0, a1, m1, end;

	cpuid(0, 0, r);
	if (r[0] < 6)
		return;
	cpuid(6, 0, r);
	if (!(r[2] & 1)) {
		kprintf("bench: core clock (%s): this CPU does not report APERF/MPERF (or a hypervisor hides them)\n", when);
		return;
	}
	m0 = rdmsr(MSR_MPERF);
	a0 = rdmsr(MSR_APERF);
	end = rdtsc() + tsc_hz / 10;			/* a 100 ms busy window: the core is in C0 the whole time */
	while (rdtsc() < end)
		__asm__ volatile("pause");
	m1 = rdmsr(MSR_MPERF);
	a1 = rdmsr(MSR_APERF);
	if (m1 == m0) {
		kprintf("bench: core clock (%s): MPERF did not advance\n", when);
		return;
	}
	kprintf("bench: core clock (%s): %lu MHz effective (APERF/MPERF over 100 ms; TSC %lu MHz)\n", when,
	    (unsigned long)(tsc_hz / 1000000 * (a1 - a0) / (m1 - m0)), (unsigned long)(tsc_hz / 1000000));
	cpuid(1, 0, r);
	if (!(r[2] & (1u << 31))) {			/* not under a hypervisor: the platform info MSR is there on Intel */
		uint32_t v[4];

		cpuid(0, 0, v);
		if (v[1] == 0x756E6547 && v[3] == 0x49656E69 && v[2] == 0x6C65746E) {	/* "GenuineIntel" */
			uint64_t pi = rdmsr(MSR_PLATFORM_INFO);

			kprintf("bench: core clock (%s): firmware's highest non-turbo ratio %lu x 100 MHz\n", when, (unsigned long)((pi >> 8) & 0xFF));
		}
	}
}
