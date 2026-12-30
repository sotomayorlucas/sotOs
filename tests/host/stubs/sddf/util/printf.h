/* SPDX-License-Identifier: MIT
 * Doble de <sddf/util/printf.h> para compilar un PD en el host: los mensajes
 * de depuración del PD se descartan.
 */
#pragma once
#define sddf_dprintf(...) do { } while (0)
