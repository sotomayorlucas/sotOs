/* tsc.c -- TSC frequency: CPUID 0x15 when the CPU reports it, else count TSC ticks against PIT channel 2. */
#include <stdint.h>

#include "cpu.h"
#include "../../kprintf.h"

#define PIT_HZ		1193182ULL

uint64_t tsc_hz;

static uint64_t
calibrate_pit(void)
{
	uint16_t reload = 11932;		/* 10 ms */
	uint64_t t0, t1;

	outb(0x61, (uint8_t)((inb(0x61) & ~0x02) | 0x01));	/* gate channel 2 on, speaker off */
	outb(0x43, 0xB0);			/* channel 2, lobyte/hibyte, mode 0 */
	outb(0x42, (uint8_t)reload);
	outb(0x42, (uint8_t)(reload >> 8));
	t0 = rdtsc();
	while (!(inb(0x61) & 0x20))
		;
	t1 = rdtsc();
	return (t1 - t0) * PIT_HZ / reload;
}

void
tsc_init(void)
{
	uint32_t r[4];

	cpuid(0, 0, r);
	if (r[0] >= 0x15) {
		cpuid(0x15, 0, r);
		if (r[0] != 0 && r[1] != 0 && r[2] != 0) {
			tsc_hz = (uint64_t)r[2] * r[1] / r[0];
			kprintf("tsc: %lu Hz (CPUID 0x15)\n", tsc_hz);
			return;
		}
	}
	tsc_hz = calibrate_pit();
	kprintf("tsc: %lu Hz (PIT channel 2, 10 ms)\n", tsc_hz);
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
