/*
 * hw_persona.h -- the machine a daVE box believes it runs on: ONE place, so every Windows surface tells the same story.
 *
 * A sample asks the same question through several doors and compares the answers: the registry (HKLM\HARDWARE\DESCRIPTION\System:
 * SystemBiosVersion, Identifier), the SMBIOS/DMI table (GetSystemFirmwareTable('RSMB'), which is what WMI's Win32_BIOS and
 * Win32_ComputerSystem are built from), and CPUID.  An ordinary desktop with an AMI BIOS is the story here, and it is the same one the
 * CPU profile tells (an NT box runs with the hypervisor hidden: see lucas_state_t.hide_vm).
 *
 * This is NOT the Linux personas' identity (src/lucas/hw_identity.h): those claim a KVM VPS, which is coherent for a production Linux
 * server and matches what their own /proc and dmesg say.  Two personas, two stories, each one coherent with itself.
 */
#ifndef DAVE_HW_PERSONA_H
#define DAVE_HW_PERSONA_H

#define DHW_BIOS_VENDOR		"American Megatrends Inc."
#define DHW_BIOS_VERSION	"1704"
#define DHW_BIOS_DATE		"05/14/2019"
/* What HKLM\HARDWARE\DESCRIPTION\System\SystemBiosVersion holds on such a machine: the firmware's own id string, not the SMBIOS version. */
#define DHW_REG_BIOS_VERSION	"ALASKA - 1072009"
#define DHW_REG_IDENTIFIER	"AT/AT COMPATIBLE"

#define DHW_SYS_MANUFACTURER	"ASUS"
#define DHW_SYS_PRODUCT		"System Product Name"
#define DHW_SYS_VERSION		"System Version"
#define DHW_SYS_SERIAL		"System Serial Number"
#define DHW_SYS_UUID		"4c4c4544-0051-3610-8052-b7c04f564331"
#define DHW_BOARD_MANUFACTURER	"ASUSTeK COMPUTER INC."
#define DHW_BOARD_PRODUCT	"PRIME Z390-A"
#define DHW_BOARD_VERSION	"Rev 1.xx"
#define DHW_BOARD_SERIAL	"190812345600123"
#define DHW_CHASSIS_MANUFACTURER "Default string"
#define DHW_CHASSIS_TYPE	3		/* desktop */

#define DHW_CPU_VERSION		"Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz"
#define DHW_CPU_MHZ		3600
#define DHW_CPU_SIGNATURE	0x000906EDu	/* CPUID.1:EAX · family 6, model 158, stepping 13 (Coffee Lake) */
#define DHW_CPU_FEATURES	0xBFEBFBFFu	/* CPUID.1:EDX */

/* El disco · HKLM\HARDWARE\DEVICEMAP\Scsi\...\Identifier es de los primeros valores que lee una muestra: en una VM dice
 * «QEMU QEMU HARDDISK» o «VBOX HARDDISK», y en una maquina real el modelo del SSD. */
#define DHW_DISK_TRUTH		"QEMU     QEMU HARDDISK   2.5+"
#define DHW_DISK_PERSONA	"Samsung SSD 860 EVO 500GB"

#endif
