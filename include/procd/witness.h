/*
 * sotOs · procd · EL TESTIGO: lo que sale de la maquina (decision 5 del ADR 0013).
 *
 * El registro de procd vive en su memoria: 1 024 eventos, y se va con el apagado.  Esto saca cada
 * cambio de tier por una UART que es SOLO de procd (0x2F0-0x2F7): root le emite esa capability a el y a
 * nadie mas, asi que orch, que es quien miente, no puede escribir ahi ni callar lo que ya salio.
 *
 *   en el momento   `tier` y `nace` (una caja que nace en Tier 1, 2 o 3).  La linea sale ANTES de que
 *                   procd anote el cambio y lo acuse.  Si no sale, no hay acuse, y sin acuse la caja no
 *                   cambia de tier: queda detenida (decision 4).
 *   despues         `detalle`: el resumen SHA-256 encadenado de los eventos forenses de orch.  Lo que
 *                   orch ya comprometio no lo puede contar distinto mas tarde.
 *
 * Una linea por hecho, ASCII, y al final `*` y una suma de control de lo anterior:
 *
 *   sotos-testimonio v=1 n=0 tsc=123 *1a2b3c4d
 *   nace n=1 caja=5 pid=37 padre=0 a=2 tsc=456 prog=sshd *...
 *   tier n=2 caja=6 pid=40 padre=37 de=1 a=2 tsc=789 prog=sh *...
 *   detalle n=3 hasta=184 eventos=12 perdidos=0 tsc=1011 sha256=<64 hex> *...
 *
 * `n` cuenta lo que SALIO.  Un intento que se corto deja una linea rota y el siguiente usa el mismo `n`:
 * un hueco en `n` es una linea que alguien perdio o saco, y dos lineas con el mismo `n` son un reintento
 * (vale la ultima).  Lo comprueba tools/testimony-verify.py.
 *
 * Sin UART no hay canal: procd sigue como antes, con el registro en memoria, y lo dice al arrancar.
 */
#ifndef PROCD_WITNESS_H
#define PROCD_WITNESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <procd/proc.h>

#define PROCD_WITNESS_PORT_FIRST 0x02F0u
#define PROCD_WITNESS_PORT_LAST  0x02F7u

/* `cap` = IOPort 0x2F0-0x2F7 en el CSpace de procd (0 = root no la emitio).  true = hay canal. */
bool procd_witness_init(uint64_t cap);

/* 0 = la linea salio entera de la UART, o no hay canal.  -5 (EIO) = no salio: no se puede acusar. */
int procd_witness_tier(const proc_t *p, unsigned from, unsigned to);
int procd_witness_born(const proc_t *p);
/* Igual, pero sin canal contesta -19 (ENODEV): quien resume deja de resumir. */
int procd_witness_detail(uint64_t last_id, uint64_t events, uint64_t lost, const uint8_t sha[32]);

#endif /* PROCD_WITNESS_H */
