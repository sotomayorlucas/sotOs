/*
 * sotOs · QUE PUEDE SALIR A LA RED.
 *
 * La pregunta se contesta en un solo lugar, lucas_egress_may_leave, y la hacen connect, sendto y los
 * sockets crudos.  Antes cada uno tenia su propia version, y no coincidian: con la salida APAGADA el
 * puerto 53 salia igual.  Lo juzga tools/egress-wire-gate.sh, que mira el cable.
 *
 *   apagada   no sale nada (`lucas_net_policy_get() == 0`), tampoco hacia un vecino del cable: 10.0.2.2
 *             es el 127.0.0.1 del host.  Queda el ping, que lo contesta la red de QEMU;
 *   guardada  sale lo que este en la lista, y UDP/53 solo hacia los resolvedores de sotOs y hasta un tope
 *             (lucas/dns_meter.h);
 *   abierta   sale todo lo que va a Internet.
 *
 * A la red de quien aloja el señuelo (192.168.x, 172.16.x, 10.x, 169.254.x...) la sesion no llega en ningun modo,
 * salvo que el operador la ponga en la lista (S-045).
 *
 * El modo gobierna a la SESION del atacante.  La caja de confianza del operador (Tier-0e: su `shell --trusted`,
 * apk, pip) sale siempre, en los tres modos: es lo que `sotctl policy net` le dice, y hasta el 2026-12-30 no
 * era cierto en `guarded`, que es lo que deja el asistente de la consola (S-036).
 *
 * Direcciones y puertos van en orden de red.  Modulo puro: just test-egress-policy-unit.
 */
#ifndef LUCAS_EGRESS_POLICY_H
#define LUCAS_EGRESS_POLICY_H

#include <stdint.h>

#define EGRESS_ICMP 1
#define EGRESS_TCP  6
#define EGRESS_UDP  17

void lucas_net_policy_set(int on);
int  lucas_net_policy_get(void);
void lucas_egress_guarded_set(int on);
int  lucas_egress_guarded_get(void);
void lucas_egress_allow_clear(void);
/* Destino permitido con la salida guardada; puerto 0 = cualquiera.  -1 si no hay lugar. */
int  lucas_egress_allow_add(uint32_t net_be, uint32_t mask_be, uint16_t port_be);

/* ¿Es un vecino del cable (10.0.2.0/24, la red de QEMU), y no alguien de afuera?  El puerto 53 NO:
 * ahi vive un resolvedor que pregunta afuera.  Con `port_be` 0 (un socket crudo) solo ICMP.
 * Que sea un vecino no alcanza para que salga: eso lo contesta lucas_egress_may_leave. */
int lucas_egress_near(uint8_t proto, uint32_t addr_be, uint16_t port_be);

/* Quien pregunta. */
enum lucas_wire {
    EGRESS_NO_WIRE = 0,     /* una caja sin cable: cualquier otra, o la sesion con la salida apagada */
    EGRESS_SESSION,         /* la sesion del atacante con la salida encendida */
    EGRESS_OPERATOR,        /* la caja de confianza del operador */
};

int lucas_egress_may_leave(enum lucas_wire who, uint8_t proto, uint32_t addr_be, uint16_t port_be);

#endif
