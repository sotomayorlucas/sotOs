/* acpi.h -- just enough ACPI to learn how many CPUs there are and their APIC IDs. */
#ifndef SOTK_ACPI_H
#define SOTK_ACPI_H

#include <stdint.h>

/* Fills apic_ids with the enabled processors from the MADT; returns how many (0 = no MADT found).
 * Must run while the boot identity map is still live: firmware tables are not in the kernel tables. */
/* Filled by acpi_find_cpus from the MADT: the first I/O APIC (0 = none). */
extern uint32_t acpi_ioapic_addr, acpi_ioapic_gsi_base;

unsigned	acpi_find_cpus(uint64_t rsdp_hint, uint32_t *apic_ids, unsigned max);

#endif /* SOTK_ACPI_H */
