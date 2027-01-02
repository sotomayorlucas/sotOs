/* SPDX-License-Identifier: MIT
 * web_lane · el puerto de administración de sotWeb dentro de net_stack (v1.5).
 *
 * net_stack atiende dos clases de conexiones que no comparten nada:
 *
 *   los puertos de los slots   ══ anillos ══► mercury_gate   (net_stack.c)
 *   el puerto de gestión       ══ anillos ══► sot_web        (este archivo)
 *
 * Cada clase tiene su tabla de conexiones, su cupo y su par de anillos. Una conexión del puerto de
 * gestión no ocupa lugar de ningún slot ni al revés, y nada de lo que llega por un puerto puede
 * salir por los anillos del otro: el puerto de escucha decide la tabla, y la tabla decide el anillo.
 *
 * Lo que hace distinto al de los slots:
 *  - Contrapresión. sot_web manda respuestas largas (la página, el paquete forense). Un registro se
 *    saca del anillo solo cuando TCP lo acepta; si no entra, espera ahí.
 *  - Cupo de memoria. lwIP copia lo que se le escribe. Una conexión de gestión no tiene más de
 *    WEB_UNSENT_MAX bytes escritos sin confirmar, y los fondos de lwIP (lwipopts.h) tienen esa parte
 *    sumada a la de los slots: una descarga larga del panel no le saca memoria a una respuesta de
 *    un slot.
 *  - Vencimiento. Una conexión que pasa WEB_QUIET_TICKS sin que se mueva un byte se aborta: un par
 *    que abre y no pide, o que no lee lo que pidió, no se queda con un lugar del cupo.
 */
#pragma once

void web_lane_init(void);       /* después de levantar lwIP */
void web_lane_from_peer(void);  /* sot_web avisó: hay registros para sacar */
void web_lane_tick(void);       /* una vez por tick de lwIP */
void web_lane_flush(void);      /* al final de cada vuelta: sigue sacando si TCP confirmó, y avisa a sot_web */
