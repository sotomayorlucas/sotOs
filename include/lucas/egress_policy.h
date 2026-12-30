/*
 * sotOs · QUE PUEDE SALIR A LA RED.
 *
 * La pregunta se contesta en un solo lugar, lucas_egress_may_leave, y la hacen connect, sendto y los
 * sockets crudos.  Antes cada uno tenia su propia version, y no coincidian: con la salida APAGADA el
 * puerto 53 salia igual.  Lo juzga tools/egress-wire-gate.sh, que mira el cable.
 *
 *   apagada   no sale nada (`lucas_net_policy_get() == 0`), tampoco hacia un vecino del cable: 10.0.2.2
 *             es el 127.0.0.1 del host.  Queda el ping, que lo contesta la red de QEMU;
 *   guardada  sale lo que este en la lista, y el puerto 53 solo hacia los resolvedores de sotOs;
 *   abierta   sale todo.
 *
 * `real_wire` es del que pregunta: si ESA caja tiene cable (la sesion SSH con la salida encendida,
 * o la caja de egress del operador).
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

int lucas_egress_may_leave(int real_wire, uint8_t proto, uint32_t addr_be, uint16_t port_be);

#endif
