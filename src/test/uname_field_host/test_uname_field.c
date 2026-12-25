/*
 * sotOs · prueba de host de lx_uts_set (include/lucas/uts_field.h).
 *
 * El campo esta entre dos vecinos con un patron: lo que se escriba fuera de sus 65 bytes se ve.
 * Un nombre que cabe llega entero; uno que no cabe se corta en 64 y termina en cero.
 */
#include <lucas/uts_field.h>
#include <lucas/linux_abi.h>
#include <stdio.h>
#include <string.h>

static int total, bad;
static void check(const char *what, int ok) { ++total; if (!ok) ++bad; printf("  %-62s %s\n", what, ok ? "ok" : "FALLA"); }

static struct { char antes[65]; char campo[LX_UTS_FIELD]; char despues[65]; } m;

static int vecinos_intactos(void)
{
    for (size_t i = 0; i < sizeof m.antes; ++i)   if ((unsigned char)m.antes[i]   != 0xA5) return 0;
    for (size_t i = 0; i < sizeof m.despues; ++i) if ((unsigned char)m.despues[i] != 0x5A) return 0;
    return 1;
}

static void probar(size_t largo)
{
    char src[128], what[96];
    memset(src, 'h', largo); src[largo] = 0;
    memset(m.antes, 0xA5, sizeof m.antes); memset(m.campo, 0x11, sizeof m.campo); memset(m.despues, 0x5A, sizeof m.despues);
    lx_uts_set(m.campo, src);
    size_t quiero = largo < LX_UTS_FIELD - 1 ? largo : LX_UTS_FIELD - 1;
    snprintf(what, sizeof what, "%zu bytes: no escribe fuera del campo", largo);
    check(what, vecinos_intactos());
    snprintf(what, sizeof what, "%zu bytes: quedan %zu y un cero", largo, quiero);
    check(what, vecinos_intactos() && memchr(m.campo, 0, sizeof m.campo) == m.campo + quiero && memcmp(m.campo, src, quiero) == 0);
}

int main(void)
{
    /* el campo de la prueba mide lo que mide el de verdad */
    check("un campo de utsname mide LX_UTS_FIELD", sizeof ((struct lx_utsname *)0)->nodename == LX_UTS_FIELD);
    probar(0); probar(10); probar(64); probar(65); probar(79); probar(95);
    printf("\n%d checks, %d passed, %d failed\n", total, total - bad, bad);
    return bad ? 1 : 0;
}
