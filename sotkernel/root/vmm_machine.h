/* vmm_machine.h -- who the guest's machine SAYS it is: the strings of its SMBIOS table (vmm_smbios.c).  One place.
 *
 * These are a choice, and it is Lucas's (H-018): which machine a guest claims to be is part of the persona.  What stands here until
 * he makes it claims no maker and no model -- the placeholders a board carries when nobody filled its tables in -- under the firmware
 * the Windows guest really boots: OVMF is EDK II, and says so in the UEFI system table whatever this file says.
 *
 * What the machine IS is not here.  Processor, caches and memory are read from the virtual machine itself (vmm_smbios.c), so that
 * this table and the guest's own CPUID cannot tell two stories.
 */
#ifndef VMM_MACHINE_H
#define VMM_MACHINE_H

#define VMM_BIOS_VENDOR			"EDK II"
#define VMM_BIOS_VERSION		"1.00"
#define VMM_BIOS_DATE			"03/14/2025"		/* mm/dd/yyyy */

#define VMM_SYS_MANUFACTURER		"To Be Filled By O.E.M."
#define VMM_SYS_PRODUCT			"To Be Filled By O.E.M."
#define VMM_SYS_VERSION			"To Be Filled By O.E.M."
#define VMM_SYS_SERIAL			"To Be Filled By O.E.M."
#define VMM_SYS_UUID			"8c1f6a52-3e0b-4d7a-9b46-2f5d0c7e41a9"	/* one machine, one UUID: every guest built from this file has this one */

#define VMM_BOARD_MANUFACTURER		"To Be Filled By O.E.M."
#define VMM_BOARD_PRODUCT		"To Be Filled By O.E.M."
#define VMM_BOARD_VERSION		"To Be Filled By O.E.M."
#define VMM_BOARD_SERIAL		"To Be Filled By O.E.M."

#define VMM_CHASSIS_MANUFACTURER	"To Be Filled By O.E.M."
#define VMM_CHASSIS_TYPE		3			/* desktop */

/* The one memory module (the guest's RAM, whatever its size).  Type 0 is the builder's plain "RAM", speed 0 is "unknown", and a maker
 * or a part number of 0 is "not given": a DIMM's type, speed and maker belong to the machine chosen above. */
#define VMM_MEM_LOCATOR			"DIMM 0"
#define VMM_MEM_BANK			"BANK 0"
#define VMM_MEM_TYPE			0
#define VMM_MEM_SPEED			0
#define VMM_MEM_MANUFACTURER		0
#define VMM_MEM_PART			0

#endif
