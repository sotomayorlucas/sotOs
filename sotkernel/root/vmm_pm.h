/* vmm_pm.h -- the ACPI power-off of a guest: the one sleep state the tables declare, and when a write to PM1a_CNT asks for it.
 * In a header of its own so that a host test can run it (src/test/vmm_pm_unit).
 *
 * An OS that shuts down evaluates \_S5, takes the first value of the package as SLP_TYP for PM1a_CNT (bits 10-12) and writes it
 * with SLP_EN (bit 13).  Without \_S5 Windows has no way to cut the power: it stops at a black screen and the guest never ends.
 * The value is ours to choose; 5 is what QEMU's machines use, and what a guest's drivers have seen before. */
#ifndef VMM_PM_H
#define VMM_PM_H

#include <stdint.h>

#define PM_S5_TYP	5u
#define PM_SLP_EN	(1u << 13)

/* Name (\_S5, Package (4) { typ, typ, 0, 0 }) as AML, at the root of the DSDT; returns its length (14) */
static inline unsigned
pm_s5_aml(uint8_t *o)
{
	static const uint8_t aml[14] = { 0x08, '_', 'S', '5', '_', 0x12, 0x08, 0x04, 0x0A, PM_S5_TYP, 0x0A, PM_S5_TYP, 0x00, 0x00 };

	for (unsigned i = 0; i < sizeof(aml); i++)
		o[i] = aml[i];
	return sizeof(aml);
}

/* a write of v to PM1a_CNT: does it turn the machine off? */
static inline int
pm_powers_off(uint32_t v)
{
#ifdef MUT_PM_NO_SLP_EN
	return ((v >> 10) & 7) == PM_S5_TYP;
#elif defined(MUT_PM_ANY_TYP)
	return (v & PM_SLP_EN) != 0;
#else
	return (v & PM_SLP_EN) && ((v >> 10) & 7) == PM_S5_TYP;
#endif
}

#endif
