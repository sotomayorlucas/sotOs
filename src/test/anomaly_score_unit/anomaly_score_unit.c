/* sotOs · prueba de anfitrion de src/anomaly/score.c: TODAS las cajas se puntuan, tambien la ultima.
 *
 * S-028: la caja de la ranura 15 lleva el pid 16 y las tablas llegaban a 15, asi que un atacante que
 * cayera ahi no sumaba puntos, no tenia tope de bytes y no subia de nivel. */
#include <anomaly/score.h>
#include <orch/proto.h>
#include <stdio.h>

#define IP(a, b, c, d) ((uint32_t)(a) | (uint32_t)(b) << 8 | (uint32_t)(c) << 16 | (uint32_t)(d) << 24)
#define AFUERA IP(192, 0, 2, 9)

static int checks, bad;
static void is(long got, long want, int pid, const char *what)
{
    checks++;
    if (got != want) { bad++; printf("FAIL · pid %d · %s: %ld en vez de %ld\n", pid, what, got, want); }
}
/* una caja nueva en esa ranura: la ranura de procd es unica por arranque */
static uint32_t g_tenant;
static void fresh(int pid) { (void)anomaly_sync(pid, ANOMALY_EV_WRITE, false, 0, ++g_tenant); }

int main(void)
{
    int up; const char *why;
    is(anomaly_tracked(0), 0, 0, "el operador no es una caja");
    is(anomaly_tracked(SOTBOX_MAX_SLOTS), 1, SOTBOX_MAX_SLOTS, "la ultima ranura es una caja");
    is(anomaly_tracked(SOTBOX_MAX_SLOTS + 1), 0, SOTBOX_MAX_SLOTS + 1, "y ninguna mas");
    is(anomaly_tracked(-1), 0, -1, "un pid negativo no indexa nada");

    for (int pid = 1; pid <= SOTBOX_MAX_SLOTS; ++pid) {
        /* escrituras corrientes: 1 punto cada una, Tier 1 a las 20 y Tier 2 a las 40, y ni una vez mas */
        fresh(pid);
        for (int i = 2; i < 20; ++i) is(anomaly_sync(pid, ANOMALY_EV_WRITE, false, 0, g_tenant), 0, pid, "todavia no");
        is(anomaly_sync(pid, ANOMALY_EV_WRITE, false, 0, g_tenant), 1, pid, "la escritura 20 sube a Tier 1");
        for (int i = 21; i < 40; ++i) is(anomaly_sync(pid, ANOMALY_EV_WRITE, false, 0, g_tenant), 0, pid, "en Tier 1");
        is(anomaly_sync(pid, ANOMALY_EV_WRITE, false, 0, g_tenant), 2, pid, "la escritura 40 sube a Tier 2");
        is(anomaly_sync(pid, ANOMALY_EV_WRITE, false, 0, g_tenant), 0, pid, "y no se repite");

        /* otra caja en la misma ranura arranca de cero */
        fresh(pid);
        is(anomaly_sync(pid, ANOMALY_EV_PRIVOP_ATTEMPT, false, 0, g_tenant), 2, pid, "cargar un modulo alcanza solo");

        /* una rafaga de borrados escala; seis bastan */
        fresh(pid);
        int top = 0;
        for (int i = 0; i < 6; ++i) { int t = anomaly_sync(pid, ANOMALY_EV_UNLINK, false, 0, g_tenant); if (t > top) top = t; }
        is(top, 2, pid, "seis borrados seguidos");

        /* una firma que alcanza sola, una sola vez por caja */
        fresh(pid);
        is(anomaly_escalate_once(pid, ANOMALY_EV_DNS_HIT), 1, pid, "un dominio señuelo");
        is(anomaly_escalate_once(pid, ANOMALY_EV_DNS_HIT), 0, pid, "el segundo ya no");

        /* la salida: tope por envio, tope acumulado, y pasar al engaño si insiste */
        fresh(pid);
        is(anomaly_net(pid, AFUERA, 200, true, &up, &why), ANOMALY_NET_COMMIT, pid, "un envio chico");
        is(anomaly_net(pid, AFUERA, 300, true, &up, &why), ANOMALY_NET_ABORT, pid, "uno de mas de 256");
        is(anomaly_net(pid, IP(10, 0, 2, 3), 1400, true, &up, &why), ANOMALY_NET_COMMIT, pid, "la red de QEMU no tiene tope");
        for (int i = 0; i < 20; ++i) (void)anomaly_net(pid, AFUERA, 200, true, &up, &why);
        is(anomaly_net(pid, AFUERA, 200, true, &up, &why), ANOMALY_NET_ABORT, pid, "pasados los 4 KiB, ni los chicos");
        int synth = 0;
        for (int i = 0; i < 80; ++i) if (anomaly_net(pid, AFUERA, 200, true, &up, &why) == ANOMALY_NET_SYNTH) { synth++; is(up, 2, pid, "y sube"); }
        is(synth, 1, pid, "pasados los 16 KiB, al engaño una vez");
        /* lo que mando la caja anterior no se le cobra a la nueva */
        fresh(pid);
        is(anomaly_net(pid, AFUERA, 200, true, &up, &why), ANOMALY_NET_COMMIT, pid, "la caja nueva no hereda los bytes");
    }

    /* sin a quien pedirle la subida, frena pero no da por subida la caja */
    fresh(3);
    for (int i = 0; i < 100; ++i) (void)anomaly_net(3, AFUERA, 200, false, &up, &why);
    is(up, 0, 3, "sin orch no promete subir");
    is(anomaly_escalate_once(3, ANOMALY_EV_MSYSCALL), 1, 3, "y la firma siguiente todavia puede");
    for (int i = 0; i < 40; ++i) (void)anomaly_net(0, AFUERA, 200, true, &up, &why);
    is(anomaly_net(0, AFUERA, 200, true, &up, &why), ANOMALY_NET_ABORT, 0, "lo que no es de una caja tambien tiene tope");
    is(up, 0, 0, "y no sube a nadie");
    is(anomaly_sync(SOTBOX_MAX_SLOTS + 1, ANOMALY_EV_PRIVOP_ATTEMPT, false, 0, 1), 0, SOTBOX_MAX_SLOTS + 1, "un pid que no existe no puntua");
    printf("[anomaly-score] %d comprobaciones, %d fallan\n", checks, bad);
    return bad != 0;
}
