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
/* Familia, modelo y stepping DERIVADOS de la firma (la regla de CPUID: el modelo extendido cuenta en las familias 6 y 15), no
 * escritos aparte · el entorno (PROCESSOR_IDENTIFIER/REVISION) y SystemCpuInformation decian «Model 154 Stepping 3» mientras SMBIOS
 * decia i7-9700K (modelo 158, stepping 13): un analista cruza esas dos lineas. */
/* La familia SMBIOS del procesador (tipo 4) · 0xC6 = Intel Core i7.  La tabla decia Xeon (0xB3) al lado de «i7-9700K». */
#define DHW_CPU_SMBIOS_FAMILY	0xC6
/* La memoria de la placa (SMBIOS 16/17/19) · una PRIME Z390-A tiene cuatro ranuras DDR4 (A1 A2 B1 B2) y el par de dual channel va en
 * A2/B2.  El modulo es un DDR4-2666 de 8 GB (la velocidad oficial del i7-9700K): con los 16 GiB de la persona Windows son dos.  Si
 * la persona declara otra cantidad, el numero de parte deja de describir el tamaño · dicho. */
#define DHW_MEM_SLOTS		4
#define DHW_MEM_TYPE		0x1A		/* DDR4 */
#define DHW_MEM_SPEED		2666
#define DHW_MEM_MANUFACTURER	"Samsung"
#define DHW_MEM_PART		"M378A1K43CB2-CTD"
#define DHW_MEM_LOCATORS	{ "ChannelA-DIMM1", "ChannelA-DIMM2", "ChannelB-DIMM1", "ChannelB-DIMM2" }
#define DHW_MEM_BANKS		{ "BANK 0", "BANK 1", "BANK 2", "BANK 3" }
#define DHW_MEM_SERIALS		{ NULL, "41A8C2E7", NULL, "41A8C3F1" }
#define DHW_CPU_FAMILY		((DHW_CPU_SIGNATURE >> 8) & 0xFu)
#define DHW_CPU_MODEL		(((DHW_CPU_SIGNATURE >> 4) & 0xFu) | ((DHW_CPU_SIGNATURE >> 12) & 0xF0u))
#define DHW_CPU_STEPPING	(DHW_CPU_SIGNATURE & 0xFu)

/* El disco · HKLM\HARDWARE\DEVICEMAP\Scsi\...\Identifier es de los primeros valores que lee una muestra: en una VM dice
 * «QEMU QEMU HARDDISK» o «VBOX HARDDISK», y en una maquina real el modelo del SSD. */
#define DHW_DISK_TRUTH		"QEMU     QEMU HARDDISK   2.5+"
#define DHW_DISK_PERSONA	"Samsung SSD 860 EVO 500GB"

/* La placa de red · en Windows SIEMPRE hay un adaptador en el registro (`Control\Class\{4d36e972-…}` y `NetworkCards`), y su
 * descripcion es de lo primero que mira una muestra: «Red Hat VirtIO Ethernet Adapter» o «VMware Accelerated AMD PCNet» dicen VM
 * en una linea.  La persona es la placa integrada que trae la placa madre de arriba. */
#define DHW_NIC_TRUTH		"Red Hat VirtIO Ethernet Adapter"
#define DHW_NIC_PERSONA		"Intel(R) Ethernet Connection (2) I219-V"
#define DHW_NIC_PROVIDER_TRUTH	"Red Hat, Inc."
#define DHW_NIC_PROVIDER_PERSONA "Intel"
/* El `ComponentId` es el ID de dispositivo PCI, y dice lo mismo que la descripcion en otro idioma: 1af4:1000 es virtio-net.
 * 8086:15bc es la I219-V de la persona — el par VEN/DEV de la placa que dice `DHW_NIC_PERSONA`, no uno cualquiera. */
#define DHW_NIC_COMPONENT_TRUTH	"PCI\\VEN_1AF4&DEV_1000"
#define DHW_NIC_COMPONENT_PERSONA "PCI\\VEN_8086&DEV_15BC"
#define DHW_NIC_GUID		"{A8C1F3D2-5E47-4B09-9C6A-2F8D1E0B7A34}"
/* La MAC · `NetworkAddress` es el UNICO sitio del registro donde aparece: Windows lo lee como la direccion puesta a mano y la usa
 * en lugar de la que trae la placa.  Los tres primeros bytes nombran al fabricante, y 52:54:00 es el de QEMU — un veredicto, no
 * un indicio.  La persona es una direccion de administracion local (bit 1 del primer byte en 1, unicast), la misma decision que
 * la persona Linux (src/lucas/hw_identity.h): NO dice «Intel», dice «la puso alguien», que es comun en una maquina de empresa.
 *
 * DIVERGENCIA ANOTADA: quien traduzca el OUI a fabricante y lo compare con `DriverDesc` vera «administracion local» donde espera
 * Intel.  Para cerrar eso hace falta un OUI de Intel de verdad, y aqui no se inventa uno: se cambia esta linea sola. */
#define DHW_NIC_MAC_TRUTH	"525400123456"
#define DHW_NIC_MAC_PERSONA	"7A5C14E0399B"

/* El VOLUMEN `C:` · lo que preguntan `GetDiskFreeSpaceEx`, `GetVolumeInformation` y `GetDriveType` (todas caen en NtQueryVolumeInformationFile).  «¿Cuanto
 * disco tiene?» es de las preguntas mas viejas de una muestra evasiva: una caja de analisis tiene 20-60 GB y casi nunca mas de 100.  La persona es el
 * SSD de arriba (`Samsung SSD 860 EVO 500GB`, 500.107.862.016 bytes) con las particiones de arranque (EFI de 100 MiB, MSR de 16 MiB y recuperacion de
 * 1 GiB) y NTFS de 4 KiB por cluster (8 sectores de 512), que es la geometria que mide la suite de Wine.  La ocupacion es la de un equipo con un
 * Windows y los programas de un año de uso; lo que la muestra escribe se descuenta aparte.  NO hay valor «de la verdad» (el disco de la caja no se
 * consulta): es un solo numero, el de la persona. */
#define DHW_VOL_TOTAL_BYTES	498859409408ull		/* particion C: · multiplo de 4096 */
#define DHW_VOL_FREE_BYTES	312640020480ull		/* libre al arrancar · multiplo de 4096 */
#define DHW_VOL_SERIAL		0xA4C391E2u		/* el numero de serie del volumen (el de `vol`/`dir`) */
#define DHW_VOL_LABEL		""			/* sin etiqueta: Windows lo muestra como «Disco local» */
#define DHW_VOL_FS		"NTFS"
/* FileSystemAttributes de un NTFS actual: mayusculas conservadas, Unicode, ACL, compresion, cuotas, dispersos, reparse points, ids de objeto, cifrado,
 * flujos con nombre, transacciones, borrado POSIX y resultado de limpieza.  De memoria de lo que informa un Windows 10/11 (0x03CF00FF); la suite solo
 * exige que sea distinto de cero. */
#define DHW_VOL_FS_FLAGS	0x03CF00FFu
#define DHW_VOL_MAX_COMPONENT	255

#endif
