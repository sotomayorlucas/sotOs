/*
 * sotOs · pidrand · deterministic, reproducible-by-design display pid.
 *
 * The per-sotbox display_pid (the pid a sotbox sees via getpid · OBSD-ζ
 * anti-fingerprinting cosmetic) used to be drawn from the GLOBAL arc4random
 * stream, which (a) made it non-reproducible across boots and (b) coupled it
 * positionally to the ASLR draws on that same stream.  sotos_pid_display is a
 * SEPARATE, stateless generator keyed on synthetic_pid (= slot+1, deterministic):
 *   - keyed on (semilla-del-arranque, synthetic_pid) · ver abajo por que la
 *     reproducibilidad ENTRE ARRANQUES dejo de ser una virtud,
 *   - independent of call order (stateless · the lazy re-draws reproduce the
 *     spawn-time value),
 *   - never returns 0 (POSIX-friendly),
 *   - does NOT touch the entropy-seeded arc4random/ASLR stream.
 *
 * LO QUE CAMBIO, Y POR QUE (medido)
 * ---------------------------------
 * La semilla fija de compilacion se documentaba como virtud ("reproducible
 * by design"). Contra un atacante en la sesion eso significa que TODA
 * instalacion de sotOs muestra los mismos pids: quien vio una reconoce
 * cualquier otra sin tocar nada. Ahora orch la reemplaza en el arranque
 * (sotos_pid_seed_boot) con material del pool de entropia.
 *
 * LO QUE NO CAMBIO, Y POR QUE (tambien medido)
 * --------------------------------------------
 * Dentro de un mismo arranque siguen siendo 8 valores fijos, uno por ranura,
 * y dos procesos que pasan por la misma ranura reportan el MISMO pid:
 *
 *     sh -c 'echo $$'   -> 43465
 *     sh -c 'echo $$'   -> 43465
 *     sh -c 'echo $$'   -> 43465
 *
 * La causa es que synthetic_pid = slot + 1 (fork.c): el "pid" es el numero
 * de ranura, no una identidad de proceso. Cerrarlo NO es agregarle una
 * generacion al mapa · se probo y rompe el arranque (smoke 30/9/17 contra
 * 56/0/0), porque la pureza del mapa la usan al menos wait4 para devolver el
 * pid de un hijo muerto y la traduccion display->synthetic de un objetivo de
 * espera. Pide una identidad de proceso de verdad. Ver docs/known-gaps.md 9v.
 *
 * See pidrand-c2-10-design.
 */
#ifndef SOTOS_PIDRAND_H
#define SOTOS_PIDRAND_H

#include <stdint.h>

/* Semilla de compilacion · solo el punto de partida hasta que orch siembra. */
#define SOTOS_PIDRAND_SEED 0x9E3779B97F4A7C15ULL

/* Nucleo puro. Vive en sotos-string y no depende de nada: la semilla entra
 * por parametro para que la biblioteca la puedan linkear PDs sin tabla de
 * sotboxes. */
uint32_t sotos_pid_display_keyed(uint64_t seed, uint32_t synthetic_pid);

/* La que usan los 14 sitios de asignacion. La DEFINE orch (sotbox_table.c),
 * que es quien conoce la semilla del arranque. Sigue siendo PURA sobre
 * synthetic_pid, que es de lo que dependen los re-calculos perezosos, el mapa
 * inverso y el wait4 de un hijo ya muerto. */
uint32_t sotos_pid_display(uint32_t synthetic_pid);

/* Una vez, en el bootstrap. */
void sotos_pid_seed_boot(uint64_t seed);

#endif /* SOTOS_PIDRAND_H */
