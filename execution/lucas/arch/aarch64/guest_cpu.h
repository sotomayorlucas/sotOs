/* SPDX-License-Identifier: MIT
 * guest_cpu.h (AArch64) · cómo llega una llamada al sistema de Linux a LucAs y cómo
 * se la contesta, en términos de los registros del hilo invitado.
 *
 * Es lo ÚNICO de LucAs que depende de la arquitectura. lucas.c no nombra ningún
 * registro: pide el número de la llamada, sus argumentos, y deja el resultado. Hay
 * un archivo con esta misma interfaz por arquitectura (arch/<arquitectura>/), y el
 * build elige uno con -I.
 *
 * La convención de Linux en AArch64: número en x8, argumentos en x0..x5, `svc #0`,
 * resultado en x0. seL4 busca su número de llamada en x7; como no reconoce el de
 * Linux, genera la falta UnknownSyscall que Microkit le entrega al PD padre. La
 * contracara es el problema abierto P-01: x7 es un registro cualquiera para el
 * código Linux, y si en el momento del `svc` contiene un número de llamada de seL4,
 * el kernel la ejecuta en vez de generar la falta.
 */
#pragma once
#include <stdint.h>
#include <string.h>
#include <sel4/sel4.h>

#define GUEST_SYSCALL_INSN 0xd4000001u   /* `svc #0` */

static inline long guest_syscall_number(const seL4_UserContext *regs)
{
    return (long)regs->x8;
}

/* El argumento `n` (0 a 5) de la llamada en curso. */
static inline seL4_Word guest_syscall_arg(const seL4_UserContext *regs, unsigned n)
{
    const seL4_Word args[6] = { regs->x0, regs->x1, regs->x2, regs->x3, regs->x4, regs->x5 };
    return args[n];
}

static inline void guest_set_result(seL4_UserContext *regs, long result)
{
    regs->x0 = (seL4_Word)result;
}

/* Deja el contexto de un hilo que todavía no corrió: todo en cero salvo dónde empieza. */
static inline void guest_set_entry(seL4_UserContext *regs, seL4_Word entry, seL4_Word stack)
{
    memset(regs, 0, sizeof *regs);
    regs->pc = entry;
    regs->sp = stack;
}

/* Dónde estaba el invitado cuando hizo la llamada (o cuando faltó). */
static inline seL4_Word guest_pc(const seL4_UserContext *regs)
{
    return regs->pc;
}

/* El PC que informa la falta puede ser el de la instrucción de llamada o el de la
 * siguiente. `insn` son los 4 bytes que hay en ese PC (o NULL si no se pueden leer):
 * si es la llamada, se la saltea, para que al reanudar el invitado no la repita. */
static inline void guest_skip_syscall_insn(seL4_UserContext *regs, const uint8_t *insn)
{
    uint32_t word;
    if (!insn) return;
    memcpy(&word, insn, sizeof word);
    if (word == GUEST_SYSCALL_INSN) {
        regs->pc += 4;
    }
}
