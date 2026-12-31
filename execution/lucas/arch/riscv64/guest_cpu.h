/* SPDX-License-Identifier: MIT
 * guest_cpu.h (RISC-V de 64 bits) · cómo llega una llamada al sistema de Linux a
 * LucAs y cómo se la contesta, en términos de los registros del hilo invitado.
 *
 * Es lo ÚNICO de LucAs que depende de la arquitectura; la misma interfaz está en
 * arch/aarch64/guest_cpu.h y el build elige una con -I.
 *
 * La convención de Linux en RISC-V: número en a7, argumentos en a0..a5, `ecall`,
 * resultado en a0. Los números son los mismos que en AArch64 (los dos usan la tabla
 * genérica, include/uapi/asm-generic/unistd.h). seL4 también lee su número de
 * llamada de a7, pero los suyos son todos negativos (sel4/syscall.h del SDK: de -1
 * para abajo) y los de Linux no lo son: una llamada de Linux nunca coincide con una
 * de seL4, y el `ecall` desde modo U termina siempre en la falta UnknownSyscall que
 * Microkit le entrega al PD padre. La colisión accidental de P-01 no existe en esta
 * arquitectura. Lo que sigue existiendo es lo deliberado: un invitado que pone un
 * número negativo en a7 hace una llamada de seL4, con las capacidades mínimas que
 * tiene (ninguna que lo saque de su sotBox).
 */
#pragma once
#include <stdint.h>
#include <string.h>
#include <sel4/sel4.h>

#define GUEST_SYSCALL_INSN 0x00000073u   /* `ecall` (no tiene forma comprimida) */

static inline long guest_syscall_number(const seL4_UserContext *regs)
{
    return (long)regs->a7;
}

/* El argumento `n` (0 a 5) de la llamada en curso. */
static inline seL4_Word guest_syscall_arg(const seL4_UserContext *regs, unsigned n)
{
    const seL4_Word args[6] = { regs->a0, regs->a1, regs->a2, regs->a3, regs->a4, regs->a5 };
    return args[n];
}

static inline void guest_set_result(seL4_UserContext *regs, long result)
{
    regs->a0 = (seL4_Word)result;
}

/* Deja el contexto de un hilo que todavía no corrió: todo en cero salvo dónde empieza.
 * gp y tp quedan en cero: el invitado es estático y su arranque no los usa. */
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
