/* sotOs · prueba de anfitrion de src/lucas/dns_meter.c: lo que pregunta la gente pasa, un tunel no. */
#include <lucas/dns_meter.h>
#include <stdio.h>

static int checks, bad;
static void is(long got, long want, const char *what) { checks++; if (got != want) { bad++; printf("FAIL · %s: %ld en vez de %ld\n", what, got, want); } }

int main(void)
{
    uint64_t t = 1000;                  /* el reloj no arranca en cero */
    uint32_t q = 0, b = 0;

    /* un `apt update` y una tarde de trabajo: rafagas de decenas, y una consulta por segundo durante dos horas no */
    int cut = 0;
    for (int i = 0; i < 40; ++i) cut += dns_meter_take(45, t, &q, &b) != DNS_PASS;
    is(cut, 0, "cuarenta consultas de una vez");
    for (int h = 0; h < 200; ++h) { t += 30; for (int i = 0; i < 12; ++i) cut += dns_meter_take(48, t, &q, &b) != DNS_PASS; }
    is(cut, 0, "doce consultas cada medio minuto, durante cien minutos");

    /* un tunel: 250 bytes por consulta, veinte por segundo */
    t += 3600;
    long out = 0; int first = 0, rest = 0;
    for (int s = 0; s < 600; ++s, ++t)
        for (int i = 0; i < 20; ++i) {
            const enum dns_meter r = dns_meter_take(250, t, &q, &b);
            if (r == DNS_PASS) out += 250; else if (r == DNS_CUT_NOW) { first++; is(q > 0 && b >= 40 * q, 1, "dice cuanto habia salido"); } else rest++;
        }
    is(out <= DNS_METER_BURST + 600L * DNS_METER_PER_SEC, 1, "en diez minutos sale lo que el tope dice y no mas");
    is(out > 0 && rest > 11000, 1, "casi todo se corta");
    is(first >= 1 && first <= 4, 1, "y el corte se avisa una vez por cierre, no una por consulta");

    /* cerrado, una consulta chica tampoco pasa; y se vuelve a abrir solo */
    is(dns_meter_take(40, t, &q, &b) != DNS_PASS, 1, "cerrado es cerrado, tambien para una chica");
    t += DNS_METER_REOPEN / DNS_METER_PER_SEC + 1;
    is(dns_meter_take(40, t, &q, &b), DNS_PASS, "a los minutos se vuelve a poder preguntar");
    /* el reloj hacia atras no regala nada, y uno muy adelante no desborda */
    for (int i = 0; i < 400; ++i) (void)dns_meter_take(200, t, &q, &b);
    is(dns_meter_take(200, t - 500, &q, &b) != DNS_PASS, 1, "un reloj que retrocede no repone");
    is(dns_meter_take(200, ~0ULL, &q, &b), DNS_PASS, "uno que salta repone hasta el tope");
    is(dns_meter_take(DNS_METER_BURST, ~0ULL, &q, &b) != DNS_PASS, 1, "y no mas que el tope");
    printf("[dns-meter] %d comprobaciones, %d fallan\n", checks, bad);
    return bad != 0;
}
