/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* Currently MSIs do not go through a vt-d translation by
 * the kernel, therefore when the user programs an MSI they
 * need to know how the 'vector' they allocated relates to
 * the actual vector table. In this case if they allocate
 * vector X they need to program their MSI to interrupt
 * vector X + IRQ_OFFSET */
#define IRQ_OFFSET (0x20 + 16)

/* When allocating vectors for IOAPIC or MSI interrupts,
 * this represent the valid range */
#define VECTOR_MIN (0)
#define VECTOR_MAX (109)

/* Legacy definitions */
#define MSI_MIN VECTOR_MIN
#define MSI_MAX VECTOR_MAX

#define sot_VCPUBits 14
#define sot_X86_VCPUBits    sot_VCPUBits

#define sot_X86_EPTPML4EntryBits 3
#define sot_X86_EPTPML4IndexBits 9
#define sot_X86_EPTPML4Bits (sot_X86_EPTPML4EntryBits + sot_X86_EPTPML4IndexBits)

#define sot_X86_EPTPDPTEntryBits 3
#define sot_X86_EPTPDPTIndexBits 9
#define sot_X86_EPTPDPTBits (sot_X86_EPTPDPTEntryBits + sot_X86_EPTPDPTIndexBits)

#define sot_X86_EPTPDEntryBits   3
#define sot_X86_EPTPDIndexBits   9
#define sot_X86_EPTPDBits   (sot_X86_EPTPDEntryBits + sot_X86_EPTPDIndexBits)

#define sot_X86_EPTPTEntryBits   3
#define sot_X86_EPTPTIndexBits   9
#define sot_X86_EPTPTBits   (sot_X86_EPTPTEntryBits + sot_X86_EPTPTIndexBits)