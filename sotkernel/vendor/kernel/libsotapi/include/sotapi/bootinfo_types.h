/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>
#include <sotapi/sot_arch/constants.h>

/* caps with fixed slot positions in the root CNode */
enum sot_RootCNodeCapSlots {
    sot_CapNull                =  0, /* null cap */
    sot_CapInitThreadTCB       =  1, /* initial thread's TCB cap */
    sot_CapInitThreadCNode     =  2, /* initial thread's root CNode cap */
    sot_CapInitThreadVSpace    =  3, /* initial thread's VSpace cap */
    sot_CapIRQControl          =  4, /* global IRQ controller cap */
    sot_CapASIDControl         =  5, /* global ASID controller cap */
    sot_CapInitThreadASIDPool  =  6, /* initial thread's ASID pool cap */
    sot_CapIOPortControl       =  7, /* global IO port control cap (null cap if not supported) */
    sot_CapIOSpace             =  8, /* global IO space cap (null cap if no IOMMU support) */
    sot_CapBootInfoFrame       =  9, /* bootinfo frame cap */
    sot_CapInitThreadIPCBuffer = 10, /* initial thread's IPC buffer frame cap */
    sot_CapDomain              = 11, /* global domain controller cap */
    sot_CapSMMUSIDControl      = 12, /* global SMMU SID controller cap, null cap if not supported */
    sot_CapSMMUCBControl       = 13, /* global SMMU CB controller cap, null cap if not supported */
    sot_CapInitThreadSC        = 14, /* initial thread's scheduling context cap, null cap if not supported */
    sot_CapSMC                 = 15, /* global SMC cap, null cap if not supported */
    sot_NumInitialCaps         = 16
};

/* Legacy code will have assumptions on the vspace root being a Page Directory
 * type, so for now we define one to the other */
#define sot_CapInitThreadPD sot_CapInitThreadVSpace

/* types */
typedef sot_word_t sot_SlotPos;

typedef struct sot_SlotRegion {
    sot_SlotPos start; /* first CNode slot position OF region */
    sot_SlotPos end;   /* first CNode slot position AFTER region */
} sot_SlotRegion;

typedef struct sot_UntypedDesc {
    sot_word_t  paddr;   /* physical address of untyped cap  */
    sot_Uint8 sizeBits;/* size (2^n) bytes of each untyped */
    sot_Uint8 isDevice;/* whether the untyped is a device  */
    sot_Uint8 padding[sizeof(sot_word_t) - 2 * sizeof(sot_Uint8)];
} sot_UntypedDesc;

SOT_COMPILE_ASSERT(
    invalid_sot_UntypedDesc,
    sizeof(sot_UntypedDesc) == 2 * sizeof(sot_word_t));

typedef struct sot_BootInfo {
    sot_word_t         extraLen;        /* length of any additional bootinfo information */
    sot_NodeId       nodeID;          /* ID [0..numNodes-1] of the seL4 node (0 if uniprocessor) */
    sot_word_t         numNodes;        /* number of seL4 nodes (1 if uniprocessor) */
    sot_word_t         numIOPTLevels;   /* number of IOMMU PT levels (0 if no IOMMU support) */
    sot_IPCBuffer   *ipcBuffer;       /* pointer to initial thread's IPC buffer */
    sot_SlotRegion   empty;           /* empty slots (null caps) */
    sot_SlotRegion   sharedFrames;    /* shared-frame caps (shared between seL4 nodes) */
    sot_SlotRegion   userImageFrames; /* userland-image frame caps */
    sot_SlotRegion   userImagePaging; /* userland-image paging structure caps */
    sot_SlotRegion   ioSpaceCaps;     /* IOSpace caps for ARM SMMU */
    sot_SlotRegion   extraBIPages;    /* caps for any pages used to back the additional bootinfo information */
    sot_word_t         initThreadCNodeSizeBits; /* initial thread's root CNode size (2^n slots) */
    sot_Domain       initThreadDomain; /* Initial thread's domain ID */
#ifdef CONFIG_KERNEL_MCS
    sot_SlotRegion   schedcontrol; /* Caps to sched_control for each node */
#endif
    sot_SlotRegion   untyped;         /* untyped-object caps (untyped caps) */
    sot_UntypedDesc  untypedList[CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS]; /* information about each untyped */
    /* the untypedList should be the last entry in this struct, in order
     * to make this struct easier to represent in other languages */
} sot_BootInfo;

/* The boot info frame must be large enough to hold the sot_BootInfo data
 * structure. Due to internal restrictions, the size must be of the form 2^n and
 * the minimum is one page.
 */
#define sot_BootInfoFrameBits  sot_PageBits
#define sot_BootInfoFrameSize  LIBSOT_BIT(sot_BootInfoFrameBits)

SOT_COMPILE_ASSERT(
    invalid_sot_BootInfoFrameSize,
    sizeof(sot_BootInfo) <= sot_BootInfoFrameSize)

/* If sot_BootInfo.extraLen > 0, this indicate the presence of additional boot
 * information chunks starting at the offset sot_BootInfoFrameSize. Userland
 * code often contains the hard-coded assumption that the offset is 4 KiByte,
 * because the boot info frame usually is one page, which is 4 KiByte on x86,
 * Arm and RISC-V.
 * The additional boot info chunks are arch/platform specific, they may or may
 * not exist in any given execution. Each chunk has a header that contains an ID
 * to describe the chunk. All IDs share a global namespace to ensure uniqueness.
 */

typedef enum {
    SOT_BOOTINFO_HEADER_PADDING            = 0,
    SOT_BOOTINFO_HEADER_X86_VBE            = 1,
    SOT_BOOTINFO_HEADER_X86_MBMMAP         = 2,
    SOT_BOOTINFO_HEADER_X86_ACPI_RSDP      = 3,
    SOT_BOOTINFO_HEADER_X86_FRAMEBUFFER    = 4,
    SOT_BOOTINFO_HEADER_X86_TSC_FREQ       = 5, /* frequency is in MHz */
    SOT_BOOTINFO_HEADER_FDT                = 6, /* device tree */
    /* Add more IDs here, the two elements below must always be at the end. */
    SOT_BOOTINFO_HEADER_NUM,
    SOT_FORCE_LONG_ENUM(sot_BootInfoID)
} sot_BootInfoID;

/* Common header for all additional bootinfo chunks to describe the chunk. */
typedef struct sot_BootInfoHeader {
    sot_word_t id;  /* identifier of the following blob */
    sot_word_t len; /* length of the chunk, including this header */
} sot_BootInfoHeader;

SOT_COMPILE_ASSERT(
    invalid_sot_BootInfoHeader,
    sizeof(sot_BootInfoHeader) == 2 * sizeof(sot_word_t));
