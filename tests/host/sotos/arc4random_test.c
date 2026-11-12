/* arc4random · H4 de docs/hardening.md, probado en el host.
 *
 * Incluye src/sotos/arc4random.c para mirar su estado interno.  Un caso por
 * propiedad; tests/host/sotos/run_tests.py los corre sobre el codigo real y
 * sobre cada mutante (-DMUT_*), que tiene que fallar el suyo.
 *
 *   guard   sacar numeros sin sembrar tiene que trampear (la clave seria cero)
 *   fke     cada recarga del buffer cambia la clave (borrado rapido)
 *   reseed  pasados 1,6 MB se pide entropia nueva, y entra en la clave
 *   repro   misma semilla y sin reseed: misma salida (el modo determinismo)
 *
 * Salida: 0 = la propiedad vale, 1 = no vale. */
#include <stdio.h>
#include <string.h>

#include "../../../src/sotos/arc4random.c"

static int g_reseeds;
static int reseed_ok(uint8_t *out, size_t len)
{
    g_reseeds++;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(0xA5 ^ (i * 31) ^ g_reseeds);
    return 0;
}

static void seed(void)
{
    uint8_t s[40];
    for (int i = 0; i < 40; i++)
        s[i] = (uint8_t)(i * 7 + 1);
    sotos_arc4random_init(s, sizeof(s));
}

static void key_of(uint32_t k[8])
{
    memcpy(k, &rs.input[4], 8 * sizeof(uint32_t));
}

int main(int argc, char **argv)
{
    const char *c = argc > 1 ? argv[1] : "";
    if (!strcmp(c, "guard")) {
        (void)sotos_arc4random();       /* sin sotos_arc4random_init */
        puts("salio un numero sin sembrar");
        return 1;
    }
    if (!strcmp(c, "fke")) {
        seed();
        uint32_t a[8], b[8];
        uint8_t buf[RSBUFSZ];
        sotos_arc4random_buf(buf, 1);
        key_of(a);
        sotos_arc4random_buf(buf, sizeof(buf));    /* fuerza una recarga */
        key_of(b);
        if (!memcmp(a, b, sizeof(a))) {
            puts("la clave no cambio en la recarga");
            return 1;
        }
        return 0;
    }
    if (!strcmp(c, "reseed")) {
        seed();
        sotos_arc4random_set_reseed(reseed_ok);
        static uint8_t big[4096];
        size_t total = 0;
        while (total < RSREKEYBYTES + 8192) {
            sotos_arc4random_buf(big, sizeof(big));
            total += sizeof(big);
        }
        if (g_reseeds < 1) {
            printf("%zu bytes y ningun reseed\n", total);
            return 1;
        }
        if (rs_count >= RSREKEYBYTES) {
            puts("el contador no volvio a cero tras el reseed");
            return 1;
        }
        return 0;
    }
    if (!strcmp(c, "repro")) {
        uint8_t a[4096], b[4096];
        seed();
        sotos_arc4random_buf(a, sizeof(a));
        seed();
        sotos_arc4random_buf(b, sizeof(b));
        if (memcmp(a, b, sizeof(a))) {
            puts("misma semilla, salida distinta");
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "uso: %s guard|fke|reseed|repro\n", argv[0]);
    return 2;
}
