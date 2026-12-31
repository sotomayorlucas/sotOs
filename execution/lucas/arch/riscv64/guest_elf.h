/* SPDX-License-Identifier: MIT
 * Qué ELF acepta el cargador de invitados en RISC-V de 64 bits. Sin seL4: lo usa
 * también la prueba de host del cargador. */
#pragma once

#define GUEST_ELF_MACHINE 243           /* EM_RISCV */
#define GUEST_ELF_MACHINE_NAME "riscv64"
