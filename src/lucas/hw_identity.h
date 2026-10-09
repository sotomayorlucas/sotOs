/*
 * hw_identity.h -- the hardware identity the Linux personas show: ONE place, so every surface tells the same story.
 *
 * What a program can read to learn "am I in a lab VM?": the DMI strings (/sys/class/dmi/id, dmesg), the NIC's MAC address (its first
 * three bytes name the maker: 52:54:00 is QEMU's), the CPU model, the boot log.  Showing "QEMU / OVMF / 52:54:00 / an all-zero UUID" is
 * the first thing sandbox-evasion code (and any admin) looks for, and it contradicted the CPU the persona claims (a Xeon Platinum 8259CL is
 * an Amazon-only part).  The persona is now an ordinary KVM-based VPS guest: a hypervisor IS present (cpuinfo says "hypervisor", dmesg
 * says "Hypervisor detected: KVM", the disk and NIC are virtio) -- production machines usually are virtual -- but nothing names QEMU,
 * OVMF or the lab.
 *
 * The values are a choice of story, not a fact of the machine: change them here and every surface follows (tools/fidelity-vm-gate.sh
 * checks the surfaces against each other, and against a list of strings that must never appear).  The MAC shown is what the guest
 * is TOLD; the one on the wire is the launcher's (-device virtio-net-pci,mac=...): set it to this value in a real deployment.
 */
#ifndef LUCAS_HW_IDENTITY_H
#define LUCAS_HW_IDENTITY_H

#define HWID_SYS_VENDOR		"DigitalOcean"
#define HWID_PRODUCT_NAME	"Droplet"
#define HWID_PRODUCT_VERSION	"20171212"
#define HWID_PRODUCT_SERIAL	"352816437"
#define HWID_PRODUCT_UUID	"7b3d5a1e-6c42-4f08-9c1a-2e8d4b0f6a93"
#define HWID_BIOS_VENDOR	"DigitalOcean"
#define HWID_BIOS_VERSION	"20171212"
#define HWID_BIOS_DATE		"12/12/2017"
#define HWID_BOARD_VENDOR	"DigitalOcean"
#define HWID_BOARD_NAME		"Droplet"
#define HWID_CHASSIS_VENDOR	"DigitalOcean"

/* the NIC: a locally administered unicast address (bit 1 of the first byte set), and the IPv6 link-local address derived from it
 * (EUI-64: the same bytes with ff:fe in the middle and bit 1 of the first byte flipped) */
#define HWID_MAC		"da:3f:8b:61:2c:94"
#define HWID_LINKLOCAL6		"fe80::d83f:8bff:fe61:2c94"

/* a Cascade Lake part sold to everyone (the 8259CL it replaces is Amazon's), same generation, base clock and flags */
#define HWID_CPU_MODEL		"Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz"
#define HWID_CPU_CACHE_KB	"28160 KB"
#define HWID_CPU_MHZ		2500
#define HWID_CPU_SIGNATURE	0x00050657u	/* CPUID.1:EAX: family 6, model 85, stepping 7 (Cascade Lake) */
#define HWID_CPU_FEATURES	0xBFEBFBFFu	/* CPUID.1:EDX */
#define HWID_CHASSIS_TYPE	1		/* SMBIOS chassis type: other (what a VPS reports) */
/* La memoria de un VPS (SMBIOS 16/17/19): UN modulo «DIMM 0», tipo RAM, sin fabricante ni velocidad — lo que presenta una VM de KVM.
 * Su tamaño es el MISMO MemTotal de /proc/meminfo (truth_get_machine). */
#define HWID_MEM_LOCATOR	"DIMM 0"

#endif
