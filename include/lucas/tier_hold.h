/*
 * sotOs · LA CAJA QUE ESPERA EL ACUSE DE procd.
 *
 * Ley 4 y decision 4 del ADR 0013: un cambio de tier se registra en procd ANTES de hacerse, y
 * sin su acuse no se hace.  Seguir en el tier de antes seria una salida para quien ya se
 * delato, asi que mientras tanto la caja queda DETENIDA: ningun hilo suyo corre y ninguna
 * syscall suya se contesta.  orch vuelve a pedir el registro cada LUCAS_TIER_RETRY_MS; con el
 * acuse, la caja cambia de tier y sigue donde estaba.
 *
 * La syscall que la detuvo termina de una de dos maneras:
 *   · ya hizo su efecto (un write, un unlink): su resultado se guarda y se entrega al soltarla;
 *   · todavia no hizo nada y lo que hace depende del tier (connect, abrir una credencial): el
 *     handler devuelve LUCAS_TIER_RESTART y se reejecuta entera, ya con el tier nuevo.
 *
 * Solo se detiene a quien iba a quedar MAS contenido.  Si el operador baja un tier y procd no
 * acusa, la caja sigue como estaba, corriendo, y el operador se entera.
 */
#ifndef LUCAS_TIER_HOLD_H
#define LUCAS_TIER_HOLD_H

#include <stdbool.h>
#include <stdint.h>

struct lucas_state;

#define LUCAS_TIER_RETRY_MS 50u

/* Cuanto contiene un tier: 0 y 3 (egreso real) nada, 1 algo, 2 todo. */
static inline int lucas_tier_contains(int tier) { return (tier == 1 || tier == 2) ? tier : 0; }

/* `st` tenia que pasar a `tier` y procd no acuso. */
void lucas_tier_hold(struct lucas_state *st, int tier);
/* procd acuso y el tier ya es el nuevo: si estaba detenida, sigue. */
void lucas_tier_release(struct lucas_state *st);
/* Antes de servir una falta.  false = no se la sirve ni se la contesta.  Una caja que NACIO en Tier 1 o 2
 * pasa por aca antes de su primera respuesta: vale el anuncio a procd, y si no lo hubo se registra ahora. */
bool lucas_tier_admit(struct lucas_state *st);
/* Vuelve a pedir los registros que faltan.  En cada pasada del fault loop. */
void lucas_tier_hold_tick(void);

#endif /* LUCAS_TIER_HOLD_H */
