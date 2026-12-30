/* SPDX-License-Identifier: MIT
 * sotbox_stub · imagen inicial del PD hijo de un slot.
 *
 * Microkit exige que todo PD tenga un programa. El de un sotBox no hace nada:
 * arranca, vuelve de init() y queda dormido en el lazo de eventos de
 * libmicrokit, sin canales por los que alguien pueda despertarlo. El servidor
 * de ABI (su padre) carga el programa invitado en la memoria compartida del
 * slot y redirige este hilo a su punto de entrada. A partir de ahí el hilo
 * ejecuta código del invitado y nunca vuelve acá.
 */
#include <microkit.h>

void init(void)
{
}

void notified(microkit_channel ch)
{
    (void)ch;
}
