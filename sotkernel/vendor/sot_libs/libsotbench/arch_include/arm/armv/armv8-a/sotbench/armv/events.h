/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <autoconf.h>

/* generic events */
#define SOTBENCH_EVENT_CACHE_L1I_MISS              0x01
#define SOTBENCH_EVENT_CACHE_L1D_MISS              0x03
#define SOTBENCH_EVENT_TLB_L1I_MISS                0x02
#define SOTBENCH_EVENT_TLB_L1D_MISS                0x05
#define SOTBENCH_EVENT_EXECUTE_INSTRUCTION         0x08
#define SOTBENCH_EVENT_BRANCH_MISPREDICT           0x10

/* further events */
#define SOTBENCH_EVENT_SOFTWARE_INCREMENT          0x00
#define SOTBENCH_EVENT_CACHE_L1D_HIT               0x04
#define SOTBENCH_EVENT_MEMORY_READ                 0x06
#define SOTBENCH_EVENT_MEMORY_WRITE                0x07
#define SOTBENCH_EVENT_EXCEPTION                   0x09
#define SOTBENCH_EVENT_EXCEPTION_RETURN            0x0A
#define SOTBENCH_EVENT_CONTEXTIDR_WRITE            0x0B
#define SOTBENCH_EVENT_SOFTWARE_PC_CHANGE          0x0C
#define SOTBENCH_EVENT_EXECUTE_BRANCH_IMM          0x0D
#define SOTBENCH_EVENT_FUNCTION_RETURN             0x0E
#define SOTBENCH_EVENT_MEMORY_ACCESS_UNALIGNED     0x0F
#define SOTBENCH_EVENT_CCNT                        0x11
#define SOTBENCH_EVENT_EXECUTE_BRANCH_PREDICTABLE  0x12
/* Data memory access */
#define SOTBENCH_EVENT_MEMORY_ACCESS                  0x13
/* Level 1 instruction cache access */
#define SOTBENCH_EVENT_L1I_CACHE                   0x14
/* Level 1 data cache write-back */
#define SOTBENCH_EVENT_L1D_CACHE_WB                0x15
/* Level 2 data cache access */
#define SOTBENCH_EVENT_L2D_CACHE                   0x16
/* Level 2 data cache refill */
#define SOTBENCH_EVENT_L2D_CACHE_REFILL            0x17
/* Level 2 data cache write-back */
#define SOTBENCH_EVENT_L2D_CACHE_WB                0x18
/* Bus access */
#define SOTBENCH_EVENT_BUS_ACCESS                  0x19
/* Local memory error */
#define SOTBENCH_EVENT_MEMORY_ERROR                0x1A
/* Instruction speculatively executed */
#define SOTBENCH_EVENT_INST_SPEC                   0x1B
/* Instruction architecturally executed, condition code check pass, write to TTBR */
#define SOTBENCH_EVENT_TTBR_WRITE_RETIRED          0x1C
/* Bus cycle */
#define SOTBENCH_EVENT_BUS_CYCLES                  0x1D
#define SOTBENCH_EVENT_CHAIN                       0x1E
#define SOTBENCH_EVENT_L1D_CACHE_ALLOCATE          0x1F
#define SOTBENCH_EVENT_L2D_CACHE_ALLOCATE          0x20
#define SOTBENCH_EVENT_BR_RETIRED                  0x21
#define SOTBENCH_EVENT_BR_MIS_PRED_RETIRED         0x22
#define SOTBENCH_EVENT_STALL_FRONTEND              0x23
#define SOTBENCH_EVENT_STALL_BACKEND               0x24
#define SOTBENCH_EVENT_L1D_TLB                     0x25
#define SOTBENCH_EVENT_L1I_TLB                     0x26
#define SOTBENCH_EVENT_L2I_CACHE                   0x27
#define SOTBENCH_EVENT_L2I_CACHE_REFILL            0x28
#define SOTBENCH_EVENT_L3D_CACHE_ALLOCATE          0x29
#define SOTBENCH_EVENT_L3D_CACHE_REFILL            0x2A
#define SOTBENCH_EVENT_L3D_CACHE                   0x2B
#define SOTBENCH_EVENT_L3D_CACHE_WB                0x2C
#define SOTBENCH_EVENT_L2D_TLB_REFILL              0x2D
#define SOTBENCH_EVENT_L2I_TLB_REFILL              0x2E
#define SOTBENCH_EVENT_L2D_TLB                     0x2F
#define SOTBENCH_EVENT_L2I_TLB                     0x30

#include <sotbench/cpu/events.h>
