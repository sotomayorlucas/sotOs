/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>
#include <sotapi/simple_types.h>
#include <sotapi/sot_arch/types.h>

typedef sot_cap_t sot_X86_ASIDControl;
typedef sot_cap_t sot_X86_ASIDPool;
typedef sot_cap_t sot_X86_IOSpace;
typedef sot_cap_t sot_X86_IOPort;
typedef sot_cap_t sot_X86_IOPortControl;
typedef sot_cap_t sot_X86_Page;
typedef sot_cap_t sot_X86_PDPT;
typedef sot_cap_t sot_X86_PageDirectory;
typedef sot_cap_t sot_X86_PageTable;
typedef sot_cap_t sot_X86_IOPageTable;
typedef sot_cap_t sot_X86_EPTPML4;
typedef sot_cap_t sot_X86_EPTPDPT;
typedef sot_cap_t sot_X86_EPTPD;
typedef sot_cap_t sot_X86_EPTPT;
typedef sot_cap_t sot_X86_VCPU;

typedef enum {
    sot_X86_Default_VMAttributes = 0,
    sot_X86_WriteBack = 0,
    sot_X86_WriteThrough = 1,
    sot_X86_CacheDisabled = 2,
    sot_X86_Uncacheable = 3,
    sot_X86_WriteCombining = 4,
    /* PARCHE sotOs · NO BORRAR AL ACTUALIZAR EL KERNEL.
     * ExecuteNever · el bit NX de la PTE.  Es ORTOGONAL a los atributos de
     * cache de arriba (que son un valor de 3 bits), asi que se combina con OR:
     *   sot_X86_Default_VMAttributes | sot_X86_ExecuteNever
     * El puerto ARM ya tenia sot_ARM_ExecuteNever; el de x86 no, y por eso
     * toda pagina de usuario era ejecutable.  Ver structures.bf y makeUserPTE. */
    sot_X86_ExecuteNever = 8,
    SOT_FORCE_LONG_ENUM(sot_X86_VMAttributes),
} sot_X86_VMAttributes;

typedef enum {
    sot_X86_EPT_Uncached_VMAttributes = 6,
    sot_X86_EPT_Uncacheable = 0,
    sot_X86_EPT_WriteCombining = 1,
    sot_X86_EPT_WriteThrough = 4,
    sot_X86_EPT_WriteProtected = 5,
    sot_X86_EPT_WriteBack = 6,
    sot_X86_EPT_Default_VMAttributes = 6,
    SOT_FORCE_LONG_ENUM(sot_X86_EPT_VMAttributes),
} sot_X86_EPT_VMAttributes;

typedef struct sot_VCPUContext_ {
    sot_word_t eax, ebx, ecx, edx, esi, edi, ebp;
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
    sot_word_t r8, r9, r10, r11, r12, r13, r14, r15;
#endif
} sot_VCPUContext;
