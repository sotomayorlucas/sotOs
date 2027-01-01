/* SPDX-License-Identifier: MIT
 * win_cpu · cómo llega una llamada de un programa Windows ARM64 a dAVE, en registros.
 *
 * La convención ARM64 de Windows: argumentos en x0..x7, resultado en x0. El
 * trampolín que arma el cargador (pe_image.h) deja en w16 el número de la función
 * de dave_api.h, pone x7 en un valor que no es ninguna llamada de seL4 y hace
 * `svc #0`; la falta UnknownSyscall la atiende el PD padre. Al volver, lo que
 * sigue en el trampolín es el `ret`. Windows en RISC-V no existe: solo hay un
 * archivo como este.
 */
#pragma once
#include <stdint.h>
#include <string.h>
#include <sel4/sel4.h>

#define WIN_SVC_INSN 0xd4000001u        /* `svc #0` */

static inline uint32_t win_call_number(const seL4_UserContext *r) { return (uint32_t)r->x16; }
static inline seL4_Word win_pc(const seL4_UserContext *r) { return r->pc; }

/* El argumento `n` (0 a 6). El octavo no existe: x7 lo usa el trampolín. */
static inline seL4_Word win_arg(const seL4_UserContext *r, unsigned n)
{
    const seL4_Word args[7] = { r->x0, r->x1, r->x2, r->x3, r->x4, r->x5, r->x6 };
    return args[n];
}

static inline void win_set_result(seL4_UserContext *r, uint64_t v) { r->x0 = v; }

static inline void win_set_entry(seL4_UserContext *r, seL4_Word entry, seL4_Word stack)
{
    memset(r, 0, sizeof *r);
    r->pc = entry;
    r->sp = stack;
}
