/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#define sot_ARM_PageDirectory sot_ARM_PageTable;
#define sot_ARM_PageDirectory_Map sot_ARM_PageTable_Map
#define sot_ARM_PageDirectory_Unmap sot_ARM_PageTable_Unmap
#define ARMPageDirectoryMap ARMPageTableMap
#define ARMPageDirectoryUnmap ARMPageTableUnmap

#define sot_PageDirBits sot_PageTableBits
#define sot_PageDirEntryBits sot_PageTableEntryBits
#define sot_PageDirIndexBits sot_PageTableIndexBits
#define sot_ARM_PageDirectoryObject sot_ARM_PageTableObject

#define sot_PUDEntryBits 3

#if defined(CONFIG_ARM_HYPERVISOR_SUPPORT) && defined (CONFIG_ARM_PA_SIZE_BITS_40)

#define sot_PGDBits 0
#define sot_PGDEntryBits 0
#define sot_PGDIndexBits    0

#define sot_PUDBits 13
#define sot_PUDIndexBits 10
#define sot_ARM_PageUpperDirectoryObject sot_ARM_VSpaceObject
#define sot_ARM_PageUpperDirectory sot_ARM_VSpace

/* this was previously defined always, so keep that here for consistency */
#define sot_ARM_PageGlobalDirectory sot_cap_t

#else

#define sot_PGDBits 12
#define sot_PGDEntryBits 3
#define sot_PGDIndexBits    9

#define sot_PUDBits 12
#define sot_PUDIndexBits 9
#define sot_ARM_PageGlobalDirectoryObject sot_ARM_VSpaceObject
#define sot_ARM_PageGlobalDirectory sot_ARM_VSpace
#define sot_ARM_PageUpperDirectoryObject sot_ARM_PageTableObject
#define sot_ARM_PageUpperDirectory sot_ARM_PageTable;
#define sot_ARM_PageUpperDirectory_Map sot_ARM_PageTable_Map
#define sot_ARM_PageUpperDirectory_Unmap sot_ARM_PageTable_Unmap
#endif
