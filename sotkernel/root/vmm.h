/* vmm.h -- what the pieces of the VMM share. */
#ifndef VMM_H
#define VMM_H

#include <sot.h>

extern uint8_t *ram;
extern uint64_t tsc_hz;
#define RAM_BYTES_		((uint64_t)RAM_MIB_ << 20)
#define RAM_MIB_		128

static inline uint64_t
rdtsc(void)
{
	uint32_t lo, hi;

	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

void *memset(void *d, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);

/* vmm_apic.c: the local APIC and the I/O APIC (both memory-mapped; reached through vmm_mmio.c) */
#define LAPIC_BASE	0xFEE00000ULL
#define IOAPIC_BASE	0xFEC00000ULL
void		apic_init(void);
int		apic_active(void);			/* the guest enabled its local APIC */
void		apic_poll(void);			/* time-driven events: the LAPIC timer */
int		apic_pending(void);			/* a vector the guest can take now, or -1 */
void		apic_taken(int vec);			/* it was injected */
uint64_t	apic_deadline(void);			/* the LAPIC timer's next expiry, as a TSC value; 0 = none */
uint32_t	lapic_read(uint32_t off);
void		lapic_write(uint32_t off, uint32_t v);
uint32_t	ioapic_read(uint32_t off);
void		ioapic_write(uint32_t off, uint32_t v);
void		ioapic_irq(unsigned gsi, int level);	/* a device line changes */

/* vmm_mmio.c: an EPT exit on a device's memory */
int		mmio_exit(const struct sot_vm_run *run, struct sot_vm_run *next);	/* 0 = served (next says how to resume) */

/* vmm_acpi.c: the tables, in guest memory; returns the RSDP's guest-physical address */
uint64_t	acpi_build(void);

#endif /* VMM_H */
