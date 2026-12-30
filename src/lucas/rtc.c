/* sotOs · el contrato esta en include/lucas/rtc.h */
#include <lucas/rtc.h>

static int bcd(uint8_t v)
{
    return (v & 0x0F) > 9 || (v >> 4) > 9 ? -1 : (v >> 4) * 10 + (v & 0x0F);
}

/* dias desde 1970-01-01 (Hinnant, days_from_civil) */
static int64_t days(int y, int m, int d)
{
    y -= m <= 2;
    int64_t era = y / 400, yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

uint64_t rtc_epoch(const struct rtc_regs *r)
{
    static const uint8_t len[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int v[6];
    const uint8_t raw[6] = { r->sec, r->min, r->hour & 0x7F, r->day, r->mon, r->year };
    for (int i = 0; i < 6; ++i) {
#ifndef MUT_RTC_NO_BCD
        v[i] = r->status_b & RTC_B_BINARY ? raw[i] : bcd(raw[i]);
#else
        v[i] = raw[i];
#endif
        if (v[i] < 0) return 0;
    }
    int hour = v[2];
    if (!(r->status_b & RTC_B_24H)) {               /* 12 horas: el bit 7 es PM, y las 12 son las 0 */
        if (hour < 1 || hour > 12) return 0;
#ifndef MUT_RTC_NO_PM
        hour = hour % 12 + (r->hour & 0x80 ? 12 : 0);
#endif
    } else if (r->hour & 0x80) return 0;
    const int year = 2000 + v[5], leap = year % 4 == 0;     /* 2000..2099: sin la excepcion de los siglos */
    if (v[0] > 59 || v[1] > 59 || hour > 23 || v[4] < 1 || v[4] > 12 || v[5] > 99) return 0;
    if (v[3] < 1 || v[3] > len[v[4] - 1] + (v[4] == 2 && leap)) return 0;
    return (uint64_t)(days(year, v[4], v[3]) * 86400 + hour * 3600 + v[1] * 60 + v[0]);
}
