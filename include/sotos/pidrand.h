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
 * Y LA IDENTIDAD DE PROCESO (9w)
 * ------------------------------
 * synthetic_pid = slot + 1 (fork.c): el pid interno es el numero de ranura, y
 * dos procesos que pasaban por la misma ranura eran el MISMO pid para todo:
 *
 *     sh -c 'echo $$'   -> 43465   (x3, identicos)
 *
 * El primer intento de cerrarlo (una generacion por ranura metida en el hash)
 * rompio el arranque, y la causa estaba en fork.c: al reusar una ranura se
 * borraba el zombie de su ocupante anterior (sotbox_clear_zombie), asi que el
 * padre que esperaba al hijo muerto quedaba esperando un numero que ya no
 * producia nadie. Con el mapa puro eso era invisible: el hijo viejo y el nuevo
 * eran el mismo pid, y el padre cobraba la salida del nuevo como si fuera la
 * del viejo.
 *
 * Ahora cada proceso tiene un proc_id monotonico (lo asigna sotbox_alloc_slot)
 * y el display sale de ahi: sotbox_pid_display_for(st). La tabla de zombies y
 * el matching de wait4 van por proc_id; synthetic_pid sigue siendo el handle
 * de ranura para todo lo demas. El display es SECUENCIAL desde una base por
 * arranque · lo que hace Linux (last_pid++) ·, no un salto aleatorio por
 * fork. Ver docs/known-gaps.md 9v y 9w.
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

/* Hash puro sobre la semilla del arranque. Ya NO es el display de un sotbox:
 * queda para los pids de procd que no tienen sotbox detras (truth_core), que
 * son justo los que el invitado nunca creo y no puede tener en la mano. */
uint32_t sotos_pid_display(uint32_t procd_pid);

/* El display de UN PROCESO, desde su identidad (st->proc_id), no desde su
 * ranura. La define orch (sotbox_table.c). Estable mientras el proceso vive,
 * que es de lo que dependen los re-calculos perezosos de los 14 sitios. */
struct lucas_state;
uint32_t sotbox_pid_display_for(struct lucas_state *st);

/* Una vez, en el bootstrap. */
void sotos_pid_seed_boot(uint64_t seed);

#endif /* SOTOS_PIDRAND_H */
