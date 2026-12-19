/* Host test of the VMM's CMOS clock arithmetic (sotkernel/root/vmm_rtc.h) against the C library's gmtime, over 1970..2099.
 * -DMUT_RTC_NO_LEAP removes the leap years, and the test must then die. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "../../../sotkernel/root/vmm_rtc.h"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-rtc-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static void
same(uint64_t t)
{
	time_t tt = (time_t)t;
	struct tm g;
	struct rtc_time r = rtc_from_epoch(t);

	gmtime_r(&tt, &g);
	CHECK(r.sec == rtc_bcd((unsigned)g.tm_sec) && r.min == rtc_bcd((unsigned)g.tm_min) && r.hour == rtc_bcd((unsigned)g.tm_hour));
	CHECK(r.mday == rtc_bcd((unsigned)g.tm_mday) && r.mon == rtc_bcd((unsigned)g.tm_mon + 1));
	CHECK(r.year == rtc_bcd((unsigned)(g.tm_year + 1900) % 100) && r.century == rtc_bcd((unsigned)(g.tm_year + 1900) / 100));
	CHECK(r.wday == g.tm_wday + 1);
}

int
main(void)
{
	struct rtc_time r;
	uint64_t x = 88172645463325252ULL;

	r = rtc_from_epoch(0);							/* 1970-01-01 00:00:00, a Thursday */
	CHECK(r.sec == 0 && r.min == 0 && r.hour == 0 && r.mday == 0x01 && r.mon == 0x01 && r.year == 0x70 && r.century == 0x19 && r.wday == 5);
	r = rtc_from_epoch(951782399);						/* 2000-02-28 23:59:59 */
	CHECK(r.mday == 0x28 && r.mon == 0x02 && r.year == 0x00 && r.century == 0x20 && r.hour == 0x23 && r.sec == 0x59);
	r = rtc_from_epoch(951782400);						/* 2000-02-29: divisible by 400, a leap year */
	CHECK(r.mday == 0x29 && r.mon == 0x02);
	r = rtc_from_epoch(1798761599);						/* 2026-12-31 23:59:59 */
	CHECK(r.mday == 0x31 && r.mon == 0x12 && r.year == 0x26);
	r = rtc_from_epoch(1798761600);						/* 2027-01-01 00:00:00 */
	CHECK(r.mday == 0x01 && r.mon == 0x01 && r.year == 0x27 && r.hour == 0);
	for (uint64_t d = 0; d < 47482; d++) {					/* every day to the end of 2099, at midnight and at the last second */
		same(d * 86400);
		same(d * 86400 + 86399);
	}
	for (unsigned i = 0; i < 200000; i++) {					/* and seconds drawn at random over the same span */
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		same(x % (47482ULL * 86400));
	}
	printf("[vmm-rtc-unit] ALL PASS · %lu checks\n", checks);
	return 0;
}
