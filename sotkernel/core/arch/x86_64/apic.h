/* apic.h -- x2APIC (MSR interface: no MMIO mapping needed).  xAPIC-only machines are not supported. */
#ifndef SOTK_APIC_H
#define SOTK_APIC_H

#include <stdint.h>

#define IPI_INIT	(5u << 8 | 1u << 14)		/* INIT, level assert */
#define IPI_STARTUP	(6u << 8 | 1u << 14)		/* SIPI, vector in bits 7:0 */

int		x2apic_init(void);			/* 0 = enabled, -1 = this CPU has no x2APIC */
uint32_t	apic_id(void);
void		apic_ipi(uint32_t dest_apic_id, uint32_t icr_low);
void		apic_eoi(void);
void		pic_disable(void);			/* remap and mask the legacy 8259s: call once, before any sti */

#endif /* SOTK_APIC_H */
