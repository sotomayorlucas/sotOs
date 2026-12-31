/* SPDX-License-Identifier: MIT
 * shadow_tick · el paso del tiempo para el watchdog de Shadow Twin.
 *
 * Por qué existe. mercury_shadow necesita saber que pasó tiempo para decidir
 * que el gemelo se colgó. El único reloj del sistema es `timer_driver`, que
 * comparte net_stack: dárselo a Shadow Twin pondría un PD común entre el lado
 * no confiable y el lado de Mercury, que es justo lo que el SDF evita (I7).
 *
 * Qué hace. Nada más que esto: avisa a mercury_shadow y cede el procesador.
 * Su contexto de planificación tiene un presupuesto mínimo y un período de
 * SHADOW_TICK_MS (system/clementina.system). En seL4 MCS, ceder gasta el
 * presupuesto que quedaba y el hilo no vuelve a correr hasta que el kernel se
 * lo repone, un período después: cada vuelta del lazo es un tick. El tiempo lo
 * mide el kernel; este PD no tiene dispositivo, memoria compartida ni más
 * canal que el de mercury_shadow.
 *
 * Qué garantiza y qué no:
 *  - Entre dos ticks pasa por lo menos un período: el watchdog puede tardar
 *    de más, nunca de menos.
 *  - Puede atrasarse si PDs de mayor prioridad ocupan el procesador. No es un
 *    reloj de pared y no sirve para medir duraciones con precisión.
 *  - Depende de la reposición de presupuesto de MCS. En un kernel sin MCS este
 *    lazo giraría sin pausa: habría que reemplazarlo por un timer de verdad.
 *
 * init() no retorna, a propósito: este PD no atiende notificaciones.
 */
#include <microkit.h>

#define CH_SHADOW 1

void init(void)
{
    for (;;) {
        microkit_notify(CH_SHADOW);
        seL4_Yield();
    }
}

void notified(microkit_channel ch)
{
    (void)ch;
}
