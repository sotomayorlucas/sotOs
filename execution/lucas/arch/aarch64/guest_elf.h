/* SPDX-License-Identifier: MIT
 * Qué ELF acepta el cargador de invitados en AArch64. Sin seL4: lo usa también la
 * prueba de host del cargador. */
#pragma once

#define GUEST_ELF_MACHINE 183           /* EM_AARCH64 */
#define GUEST_ELF_MACHINE_NAME "aarch64"
