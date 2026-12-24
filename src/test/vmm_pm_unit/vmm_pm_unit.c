/* Host test of the guest's ACPI power-off (sotkernel/root/vmm_pm.h): the \_S5 package is well-formed AML that names the same sleep
 * type the PM1a_CNT rule waits for, and only a write with SLP_EN and that type turns the guest off.
 * -DMUT_PM_NO_SLP_EN (the type alone is enough) and -DMUT_PM_ANY_TYP (any sleep state) must make it die. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../../sotkernel/root/vmm_pm.h"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-pm-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

int
main(void)
{
	uint8_t a[32];
	unsigned n;

	memset(a, 0xEE, sizeof(a));
	n = pm_s5_aml(a);
	CHECK(n == 14 && a[14] == 0xEE);				/* nothing written past its length */
	CHECK(a[0] == 0x08 && memcmp(a + 1, "_S5_", 4) == 0);		/* NameOp, the name */
	CHECK(a[5] == 0x12);						/* PackageOp */
	CHECK(a[6] == n - 6 && (a[6] & 0xC0) == 0);			/* a one-byte PkgLength that covers itself and the rest, to the end */
	CHECK(a[7] == 4);						/* four elements */
	CHECK(a[8] == 0x0A && a[10] == 0x0A && a[9] == a[11]);		/* SLP_TYPa and SLP_TYPb, byte constants, equal */
	CHECK(a[12] == 0 && a[13] == 0);				/* two reserved zeros (ZeroOp) */
	CHECK(a[9] == PM_S5_TYP && PM_S5_TYP < 8);			/* the type the write rule waits for, and it fits the three bits */

	for (uint32_t v = 0; v <= 0xFFFF; v++) {			/* every value the 16-bit register can be written with */
		int want = ((v >> 13) & 1) && ((v >> 10) & 7) == a[9];

		CHECK(pm_powers_off(v) == want);
	}
	CHECK(pm_powers_off((uint32_t)a[9] << 10 | PM_SLP_EN | 1));	/* what an OS writes: the type from the package, SLP_EN, SCI_EN kept */
	CHECK(!pm_powers_off(1));					/* enabling ACPI is not a power-off */
	CHECK(!pm_powers_off((uint32_t)a[9] << 10));			/* the type staged without SLP_EN */
	CHECK(!pm_powers_off(PM_SLP_EN | 1u << 10));			/* another sleep state: not declared, not obeyed */
	printf("[vmm-pm-unit] %lu checks passed\n", checks);
	return 0;
}
