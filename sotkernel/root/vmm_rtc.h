/* The CMOS clock's seven time registers from a count of seconds since 1970 (UTC), in the form the PC's RTC gives them with status B = 0x02:
 * BCD, 24 hours.  Pure, so a host test can go through the calendar (src/test/vmm_rtc_unit).  Valid for 1970..2099: the RTC's year has two
 * digits, and the century lives in a register of its own (0x32). */
#ifndef VMM_RTC_H
#define VMM_RTC_H
#include <stdint.h>

struct rtc_time { uint8_t sec, min, hour, wday, mday, mon, year, century; };	/* all BCD; wday 1 = Sunday */

static inline uint8_t rtc_bcd(unsigned v) { return (uint8_t)((v / 10) << 4 | (v % 10)); }

static inline struct rtc_time
rtc_from_epoch(uint64_t t)
{
	static const uint8_t mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
	struct rtc_time r;
	uint64_t days = t / 86400, rem = t % 86400;
	unsigned y = 1970, m = 0;

	r.sec = rtc_bcd((unsigned)(rem % 60));
	r.min = rtc_bcd((unsigned)(rem / 60 % 60));
	r.hour = rtc_bcd((unsigned)(rem / 3600));
	r.wday = (uint8_t)((days + 4) % 7 + 1);				/* 1970-01-01 was a Thursday */
	for (;;) {
#ifdef MUT_RTC_NO_LEAP
		unsigned leap = 0;
#else
		unsigned leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
#endif
		if (days < 365 + leap) {
			for (m = 0; m < 12; m++) {
				unsigned n = mdays[m] + (m == 1 ? leap : 0);

				if (days < n)
					break;
				days -= n;
			}
			break;
		}
		days -= 365 + leap;
		y++;
	}
	r.mday = rtc_bcd((unsigned)days + 1);
	r.mon = rtc_bcd(m + 1);
	r.year = rtc_bcd(y % 100);
	r.century = rtc_bcd(y / 100);
	return r;
}
#endif /* VMM_RTC_H */
