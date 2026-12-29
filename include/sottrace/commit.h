/*
 * sotOs · sottrace · EL COMPROMISO: lo que orch ya conto no lo puede contar distinto (decision 5 del ADR 0013).
 *
 * El detalle de cada mentira (el canario leido, la escritura contenida, el connect) lo guarda y lo
 * exporta orch, que es quien miente.  Un orch comprometido podria callar o cambiar lo anterior.  Por eso,
 * como mucho un rato despues de cada evento forense, su resumen sale de la maquina por el canal de procd:
 *
 *     sha[k] = SHA-256( sha[k-1] | linea | '\n' | linea | '\n' ... )      sha[-1] = 32 ceros
 *
 * con las lineas NDJSON de los eventos del lote en orden de id.  Son los mismos bytes que el volcado saca por COM2
 * (mismo formateador, mismo evento), asi que con ese archivo cualquiera rehace la cuenta desde afuera.
 *
 * Lee del mismo anillo que el volcado, y no del forense: al nacer una sesion hay mas de 256 eventos en una sola
 * pasada, el forense se pisaba antes de resumirlos y el lote no se podia rehacer.  No entran SYSCALL_ENTER /
 * SYSCALL_EXIT: tampoco salen por COM2, y son caudal, no material.
 */
#ifndef SOTTRACE_COMMIT_H
#define SOTTRACE_COMMIT_H

#include <stdint.h>

/* Cuanto puede esperar un evento a que su resumen salga: 2^31 ticks, menos de un segundo a 2,5 GHz. */
#ifndef SOTTRACE_COMMIT_TICKS
#define SOTTRACE_COMMIT_TICKS (1ull << 31)
#endif
#define SOTTRACE_COMMIT_NO_CHANNEL (-19)        /* -ENODEV */

typedef struct {
    uint64_t last_id;           /* el lote cubre los ids mayores que el last_id anterior, hasta este */
    uint64_t events;
    uint64_t lost;              /* pisados en su anillo antes de resumirlos, caudal incluido */
    uint8_t  sha[32];
} sottrace_commit_t;

/* 0 = salio.  SOTTRACE_COMMIT_NO_CHANNEL = no hay por donde, y no se resume mas.  Otra cosa = no salio: el
 * lote sigue abierto, crece, y se reintenta. */
typedef int (*sottrace_commit_sink_t)(const sottrace_commit_t *c);
void sottrace_set_commit_sink(sottrace_commit_sink_t sink);

/* En cada pasada de orch.  Sin eventos nuevos cuesta una comparacion. */
void sottrace_commit_tick(void);

#endif /* SOTTRACE_COMMIT_H */
