/* SPDX-License-Identifier: MIT
 * Doble de <microkit.h> para compilar un PD en el host (tests/host/gate_test.c).
 *
 * Solo lo que usa mercury/gate/gate.c: el tipo de canal y microkit_notify,
 * que acá deja anotado a quién se notificó para que la prueba lo mire. No
 * emula nada más de Microkit.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef unsigned int microkit_channel;

#define STUB_MAX_CHANNELS 64
extern unsigned stub_notified[STUB_MAX_CHANNELS];

static inline void microkit_notify(microkit_channel ch)
{
    if (ch < STUB_MAX_CHANNELS) {
        stub_notified[ch]++;
    }
}
