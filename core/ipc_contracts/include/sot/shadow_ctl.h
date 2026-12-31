/* SPDX-License-Identifier: MIT
 * sot/shadow_ctl.h · operación de control propia de mercury_shadow, sobre sot/ctl.h.
 *
 * SOT_CTL_SHADOW_INJECT es un GANCHO DE PRUEBA para el watchdog del gemelo. No
 * hay forma de pedirle al código legado que se cuelgue (es un binario sin
 * modificar), así que la prueba le provoca la condición desde afuera: con
 * SOT_SHADOW_INJECT_STALL, la próxima muestra se le entrega al gemelo SIN el
 * fin de flujo, y el gemelo queda de verdad bloqueado esperando más datos. Lo
 * que sigue (el tiempo que pasa, el vencimiento, la cuenta, el reinicio) es el
 * camino real del watchdog.
 *
 * Solo llega por el canal de control de sotsh_orch: no hay camino desde la red.
 * Cada inyección se cuenta y figura en `shadow status`, y el vencimiento que
 * provoca no genera un `.mrepro` (no es un hallazgo sobre el legado).
 */
#pragma once

#define SOT_CTL_SHADOW_INJECT 40        /* arg[0] = SOT_SHADOW_INJECT_* */

enum { SOT_SHADOW_INJECT_STALL = 1 };
