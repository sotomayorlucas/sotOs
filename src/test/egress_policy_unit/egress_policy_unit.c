/* sotOs · prueba de anfitrion de src/lucas/egress_policy.c: cada modo contra cada puerta.
 *
 * La tabla esta escrita a mano desde el contrato, no desde el codigo: una fila por cada via que el
 * 2026-12-29 sacaba el puerto 53 con la salida apagada o llegaba al loopback del host, y sus vecinas
 * que tienen que seguir igual. */
#include <lucas/egress_policy.h>
#include <stdio.h>

#define IP(a, b, c, d) ((uint32_t)(a) | (uint32_t)(b) << 8 | (uint32_t)(c) << 16 | (uint32_t)(d) << 24)
#define PORT(p)        ((uint16_t)(((p) >> 8) | ((p) & 0xFF) << 8))

static int checks, bad;
static void is(int got, int want, const char *mode, const char *what)
{
    checks++;
    if (!!got != want) { bad++; printf("FAIL · %s · %s: %s\n", mode, what, got ? "sale" : "no sale"); }
}

static const struct {
    const char *what; uint8_t proto; uint32_t ip; uint16_t port; int off, guarded, open;
} T[] = {
    { "DNS al resolvedor de QEMU",       EGRESS_UDP,  IP(10,0,2,3),     PORT(53),   0, 1, 1 },
    { "DNS al resolvedor publico",       EGRESS_UDP,  IP(1,1,1,1),      PORT(53),   0, 1, 1 },
    { "DNS al de resolv.conf",           EGRESS_UDP,  IP(10,0,0,1),     PORT(53),   0, 0, 0 },
    { "DNS a una IP elegida",            EGRESS_UDP,  IP(192,0,2,53),   PORT(53),   0, 0, 1 },
    { "DNS a otro vecino",               EGRESS_UDP,  IP(10,0,2,2),     PORT(53),   0, 0, 1 },
    { "TCP/53 al resolvedor",            EGRESS_TCP,  IP(10,0,2,3),     PORT(53),   0, 0, 1 },
    { "TCP/53 a una IP elegida",         EGRESS_TCP,  IP(192,0,2,54),   PORT(53),   0, 0, 1 },
    { "UDP armado a mano al resolvedor", EGRESS_UDP,  IP(10,0,2,3),     0,          0, 0, 1 },
    { "TCP armado a mano a un vecino",   EGRESS_TCP,  IP(10,0,2,2),     0,          0, 0, 1 },
    { "otro protocolo a un vecino",      47,          IP(10,0,2,2),     0,          0, 0, 1 },
    { "ping a la puerta de enlace",      EGRESS_ICMP, IP(10,0,2,2),     0,          1, 1, 1 },
    { "ping afuera",                     EGRESS_ICMP, IP(1,1,1,1),      0,          0, 0, 1 },
    { "TCP al loopback del host",        EGRESS_TCP,  IP(10,0,2,2),     PORT(80),   0, 1, 1 },
    { "UDP al loopback del host",        EGRESS_UDP,  IP(10,0,2,2),     PORT(9999), 0, 1, 1 },
    { "TCP a otro vecino",               EGRESS_TCP,  IP(10,0,2,77),    PORT(80),   0, 1, 1 },
    { "web afuera",                      EGRESS_TCP,  IP(192,0,2,80),   PORT(80),   0, 0, 1 },
    { "UDP afuera",                      EGRESS_UDP,  IP(192,0,2,62),   PORT(4444), 0, 0, 1 },
    { "loopback, UDP/53",                EGRESS_UDP,  IP(127,0,0,1),    PORT(53),   0, 0, 0 },
    { "loopback, ping",                  EGRESS_ICMP, IP(127,0,0,1),    0,          0, 0, 0 },
    { "10.0.3.3 no es un vecino",        EGRESS_TCP,  IP(10,0,3,3),     PORT(80),   0, 0, 0 },
    /* la red de quien aloja el señuelo, y las que la rodean y son de otros */
    { "el router de la casa",            EGRESS_TCP,  IP(192,168,1,1),  PORT(80),   0, 0, 0 },
    { "el router de la casa, ping",      EGRESS_ICMP, IP(192,168,1,1),  0,          0, 0, 0 },
    { "192.167 es de otro",              EGRESS_TCP,  IP(192,167,1,1),  PORT(80),   0, 0, 1 },
    { "la red de una oficina",           EGRESS_TCP,  IP(172,16,0,9),   PORT(445),  0, 0, 0 },
    { "la ultima de esa red",            EGRESS_TCP,  IP(172,31,9,9),   PORT(445),  0, 0, 0 },
    { "172.15 es de otro",               EGRESS_TCP,  IP(172,15,0,9),   PORT(445),  0, 0, 1 },
    { "172.32 es de otro",               EGRESS_TCP,  IP(172,32,0,9),   PORT(445),  0, 0, 1 },
    { "las credenciales de la nube",     EGRESS_TCP,  IP(169,254,169,254), PORT(80), 0, 0, 0 },
    { "la red del proveedor",            EGRESS_UDP,  IP(100,64,0,1),   PORT(161),  0, 0, 0 },
    { "100.128 es de otro",              EGRESS_UDP,  IP(100,128,0,1),  PORT(161),  0, 0, 1 },
    { "a todos los del enlace",          EGRESS_UDP,  IP(224,0,0,251),  PORT(5353), 0, 0, 0 },
    { "difusion",                        EGRESS_UDP,  IP(255,255,255,255), PORT(67), 0, 0, 0 },
};
#define N ((int)(sizeof(T) / sizeof(T[0])))

int main(void)
{
    is(lucas_net_policy_get(), 0, "arranque", "la salida nace apagada");
    for (int i = 0; i < N; ++i) {
        const int mine = (T[i].ip & 0xFF) != 127;      /* el operador va a donde quiera */
        lucas_egress_guarded_set(0);
        is(lucas_egress_may_leave(EGRESS_NO_WIRE, T[i].proto, T[i].ip, T[i].port), T[i].off, "apagada", T[i].what);
        is(lucas_egress_may_leave(EGRESS_SESSION, T[i].proto, T[i].ip, T[i].port), T[i].open, "abierta", T[i].what);
        is(lucas_egress_may_leave(EGRESS_OPERATOR, T[i].proto, T[i].ip, T[i].port), mine, "operador", T[i].what);
        lucas_egress_guarded_set(1);
        is(lucas_egress_may_leave(EGRESS_SESSION, T[i].proto, T[i].ip, T[i].port), T[i].guarded, "guardada", T[i].what);
        /* la caja del operador sale igual con la salida guardada: es lo que `sotctl policy net` le promete */
        is(lucas_egress_may_leave(EGRESS_OPERATOR, T[i].proto, T[i].ip, T[i].port), mine, "guardada, operador", T[i].what);
        /* guardada, pero esta caja no tiene cable: manda lo mas estricto */
        is(lucas_egress_may_leave(EGRESS_NO_WIRE, T[i].proto, T[i].ip, T[i].port), T[i].off, "guardada sin cable", T[i].what);
    }

    /* la lista: red con mascara, puerto exacto, puerto 0 = cualquiera, y el tope */
    is(lucas_egress_allow_add(IP(192,0,2,0), IP(255,255,255,0), PORT(80)) == 0, 1, "lista", "entra la primera");
    is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_TCP, IP(192,0,2,80), PORT(80)), 1, "lista", "la web permitida");
    is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_TCP, IP(192,0,2,80), PORT(81)), 0, "lista", "otro puerto");
    is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_UDP, IP(192,0,2,53), PORT(53)), 0, "lista", "el 53 no entra por la web");
    is(lucas_egress_may_leave(EGRESS_NO_WIRE, EGRESS_TCP, IP(192,0,2,80), PORT(80)), 0, "lista", "sin cable no vale la lista");
    is(lucas_egress_allow_add(IP(192,0,2,53), IP(255,255,255,255), 0) == 1, 1, "lista", "entra la segunda");
    is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_UDP, IP(192,0,2,53), PORT(53)), 1, "lista", "un resolvedor permitido a mano");
    is(lucas_egress_allow_add(IP(192,168,7,0), IP(255,255,255,0), PORT(80)) == 2, 1, "lista", "entra una red interna");
    for (int g = 0; g < 2; ++g) {
        lucas_egress_guarded_set(g);
        is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_TCP, IP(192,168,7,4), PORT(80)), 1, "lista", "una red interna puesta a mano");
        is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_TCP, IP(192,168,8,4), PORT(80)), 0, "lista", "y su vecina no");
    }
    for (int i = 3; i < 16; ++i) (void)lucas_egress_allow_add(IP(203,0,113,i), 0xFFFFFFFFu, 0);
    is(lucas_egress_allow_add(IP(203,0,113,99), 0xFFFFFFFFu, 0) == -1, 1, "lista", "la decimoseptima no cabe");
    lucas_egress_allow_clear();
    is(lucas_egress_may_leave(EGRESS_SESSION, EGRESS_TCP, IP(192,0,2,80), PORT(80)), 0, "lista", "vaciada");

    lucas_net_policy_set(7);
    is(lucas_net_policy_get() == 1, 1, "interruptor", "cualquier valor enciende");
    lucas_net_policy_set(0);
    is(lucas_net_policy_get(), 0, "interruptor", "y se apaga");
    printf("[egress-policy] %d comprobaciones, %d fallan\n", checks, bad);
    return bad != 0;
}
