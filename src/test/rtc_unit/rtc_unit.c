/* sotOs · prueba de anfitrion de src/lucas/rtc.c contra gmtime/timegm de la libc: cada dia de 2000 a 2099,
 * en los cuatro formatos del chip, y lo que no es una fecha. */
#define _DEFAULT_SOURCE
#include <lucas/rtc.h>
#include <stdio.h>
#include <time.h>

static int checks, bad;
static void is(uint64_t got, uint64_t want, const char *what)
{
    checks++;
    if (got != want && ++bad <= 8) printf("FAIL · %s: %llu en vez de %llu\n", what, (unsigned long long)got, (unsigned long long)want);
}
static uint8_t enc(int v, int binary) { return (uint8_t)(binary ? v : v / 10 * 16 + v % 10); }

int main(void)
{
    static const uint8_t modes[4] = { RTC_B_24H, 0, RTC_B_24H | RTC_B_BINARY, RTC_B_BINARY };
    /* 2000-01-01 .. 2099-12-31, a una hora distinta cada dia para pasar por las 24 */
    for (int64_t t = 946684800; t < 4102444800LL; t += 86400 + 3599) {
        time_t tt = (time_t)t; struct tm g; gmtime_r(&tt, &g);
        for (int m = 0; m < 4; ++m) {
            const int b = modes[m] & RTC_B_BINARY, h24 = modes[m] & RTC_B_24H;
            const int h = h24 ? g.tm_hour : g.tm_hour % 12 ? g.tm_hour % 12 : 12;
            struct rtc_regs r = { enc(g.tm_sec, b), enc(g.tm_min, b), (uint8_t)(enc(h, b) | (!h24 && g.tm_hour >= 12 ? 0x80 : 0)),
                                  enc(g.tm_mday, b), enc(g.tm_mon + 1, b), enc(g.tm_year - 100, b), modes[m] };
            is(rtc_epoch(&r), (uint64_t)t, "una fecha");
        }
    }
    /* lo que no es una fecha no se inventa: 0, y quien llama usa su piso */
    const struct { struct rtc_regs r; const char *what; } junk[] = {
        { { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, "un puerto sin chip" },
        { { 0, 0, 0, 0, 0, 0, RTC_B_24H }, "todo en cero" },
        { { 0x5A, 0, 0, 1, 1, 0x26, RTC_B_24H }, "un BCD imposible" },
        { { 0, 0, 0, 0x29, 0x02, 0x27, RTC_B_24H }, "29 de febrero de 2027" },
        { { 0, 0, 0, 0x31, 0x04, 0x26, RTC_B_24H }, "31 de abril" },
        { { 0, 0, 0x24, 0x01, 0x04, 0x26, RTC_B_24H }, "las 24" },
        { { 0, 0, 0x13, 0x01, 0x04, 0x26, 0 }, "las 13 en formato de 12" },
        { { 0, 0x60, 0, 0x01, 0x04, 0x26, RTC_B_24H }, "el minuto 60" },
    };
    for (unsigned i = 0; i < sizeof junk / sizeof junk[0]; ++i) is(rtc_epoch(&junk[i].r), 0, junk[i].what);
    printf("[rtc] %d comprobaciones, %d fallan\n", checks, bad);
    return bad != 0;
}
