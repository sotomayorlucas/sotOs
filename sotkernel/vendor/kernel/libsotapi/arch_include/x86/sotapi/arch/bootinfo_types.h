/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#define SOT_MULTIBOOT_MAX_MMAP_ENTRIES 50
#define SOT_MULTIBOOT_RAM_REGION_TYPE 1

typedef struct sot_VBEInfoBlock {
    char        signature[4];
    sot_Uint16 version;
    sot_Uint32 oemStringPtr;
    sot_Uint32 capabilities;
    sot_Uint32 modeListPtr;
    sot_Uint16 totalMemory;
    sot_Uint16 oemSoftwareRev;
    sot_Uint32 oemVendorNamePtr;
    sot_Uint32 oemProductNamePtr;
    sot_Uint32 oemProductRevPtr;
    sot_Uint8  reserved[222];
    sot_Uint8  oemData[256];
} SOT_PACKED sot_VBEInfoBlock_t;

/* the sot_VBEModeInfoBlock struct is split into multiple parts to aid the C parser */
typedef struct sot_VBEModeInfoCommon {
    sot_Uint16 modeAttr;
    sot_Uint8  winAAttr;
    sot_Uint8  winBAttr;
    sot_Uint16 winGranularity;
    sot_Uint16 winSize;
    sot_Uint16 winASeg;
    sot_Uint16 winBSeg;
    sot_Uint32 winFuncPtr;
    sot_Uint16 bytesPerScanLine;
} SOT_PACKED sot_VBEModeInfoCommon_t;

typedef struct  sot_VBEInfo12Part1 {
    sot_Uint16 xRes;
    sot_Uint16 yRes;
    sot_Uint8  xCharSize;
    sot_Uint8  yCharSize;
    sot_Uint8  planes;
    sot_Uint8  bitsPerPixel;
    sot_Uint8  banks;
    sot_Uint8  memoryModel;
    sot_Uint8  bankSize;
    sot_Uint8  imagePages;
    sot_Uint8  reserved1;
} SOT_PACKED sot_VBEInfo12Part1_t;

typedef struct sot_VBEInfo12Part2 {
    sot_Uint8  redLen;
    sot_Uint8  redOff;
    sot_Uint8  greenLen;
    sot_Uint8  greenOff;
    sot_Uint8  blueLen;
    sot_Uint8  blueOff;
    sot_Uint8  rsvdLen;
    sot_Uint8  rsvdOff;
    sot_Uint8  directColorInfo;  /* direct color mode attributes */
} SOT_PACKED sot_VBEInfo12Part2_t;

typedef struct  sot_VBEInfo20 {
    sot_Uint32 physBasePtr;
    sot_Uint8  reserved2[6];
} SOT_PACKED sot_VBEInfo20_t;

typedef struct sot_VBEInfo30 {
    sot_Uint16 linBytesPerScanLine;
    sot_Uint8  bnkImagePages;
    sot_Uint8  linImagePages;
    sot_Uint8  linRedLen;
    sot_Uint8  linRedOff;
    sot_Uint8  linGreenLen;
    sot_Uint8  linGreenOff;
    sot_Uint8  linBlueLen;
    sot_Uint8  linBlueOff;
    sot_Uint8  linRsvdLen;
    sot_Uint8  linRsvdOff;
    sot_Uint32 maxPixelClock;
    sot_Uint16 modeId;
    sot_Uint8  depth;
} SOT_PACKED sot_VBEInfo30_t;

typedef struct sot_VBEModeInfoBlock {
    /* All VBE revisions */
    sot_VBEModeInfoCommon_t vbe_common;
    /* VBE 1.2+ */
    sot_VBEInfo12Part1_t vbe12_part1;
    sot_VBEInfo12Part2_t vbe12_part2;

    /* VBE 2.0+ */
    sot_VBEInfo20_t vbe20;

    /* VBE 3.0+ */
    sot_VBEInfo30_t vbe30;

    sot_Uint8 reserved3[187];
} SOT_PACKED sot_VBEModeInfoBlock_t;

typedef struct _sot_X86_BootInfo_VBE {
    sot_BootInfoHeader header;
    sot_VBEInfoBlock_t vbeInfoBlock;
    sot_VBEModeInfoBlock_t vbeModeInfoBlock;
    sot_Uint32 vbeMode;
    sot_Uint32 vbeInterfaceSeg;
    sot_Uint32 vbeInterfaceOff;
    sot_Uint32 vbeInterfaceLen;
} SOT_PACKED sot_X86_BootInfo_VBE;

/**
 * Copy of multiboot mmap fields.
 * https://www.gnu.org/software/grub/manual/multiboot/multiboot.html
 */
typedef struct sot_X86_mb_mmap {
    uint32_t size; // size of this struct in bytes
    uint64_t base_addr; // physical address of start of this region
    uint64_t length; // length of the region this struct represents in bytes
    uint32_t type; // memory type of region. Type 1 corresponds to RAM.
} SOT_PACKED sot_X86_mb_mmap_t;

typedef struct sot_X86_BootInfo_mmap {
    sot_BootInfoHeader header;
    sot_Uint32 mmap_length;
    sot_X86_mb_mmap_t mmap[SOT_MULTIBOOT_MAX_MMAP_ENTRIES];
} SOT_PACKED sot_X86_BootInfo_mmap_t;

typedef struct multiboot2_fb sot_X86_BootInfo_fb_t;

