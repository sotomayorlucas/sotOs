/*
 * cpu_profile.h -- the CPU profile each box's threads get: which processor a program sees when it executes CPUID.
 *
 * Until now the kernel only hid the hypervisor bit; the model, the brand string and the cache data were the HOST's.  That
 * contradicted the persona around it: /proc/cpuinfo said "Intel(R) Xeon(R) Gold 6248" and CPUID said whatever the demo machine
 * happens to be (a Core Ultra 7 155H on this laptop).  One comparison and the story falls apart -- the same kind of divergence
 * that "QEMU" in the DMI strings was.
 *
 * So the profile is BUILT FROM THE PERSONA HEADERS, not written again here: `HWID_CPU_*` (src/lucas/hw_identity.h) for the Linux
 * personas, `DHW_CPU_*` (dave/deception/hw_persona.h) for the NT boxes.  Those same macros feed /proc/cpuinfo and the SMBIOS
 * tables, so there is one fact in one place and changing it moves every surface at once.
 *
 * TWO AXES, not one.  `hide_hv` says whether the machine admits a hypervisor; the model says which processor it is.  An NT box
 * hides the hypervisor (a physical desktop) and a Linux box admits being a KVM guest -- which is what its own cpuinfo and dmesg
 * say -- but BOTH need the model their persona claims.  `lucas_state_t.hide_vm` picks the box; the kernel takes it from there.
 *
 * COST, said plainly: a thread with a profile faults on every ring-3 CPUID so the kernel can answer.  For an NT box that is
 * already paid for (it has the virtual clock, which hides it).  For a Linux box it is NOT hidden -- but a CPUID under KVM is a
 * VM exit anyway, measured at 10 616 ticks against the ~184 of the emulation, so the emulated one looks LESS like a VM, not more.
 */
#ifndef LUCAS_CPU_PROFILE_H
#define LUCAS_CPU_PROFILE_H

#include <sotk/abi.h>
#include <lucas/hw_identity.h>
#include "../../dave/deception/hw_persona.h"

/* The brand string CPUID reports is 48 bytes across three leaves, padded with NULs -- not a C string of whatever length: a short
 * one leaves the rest of the leaf as the host's data.  `brand` is zeroed by the initialiser, so a shorter name pads itself. */
static const struct sot_cpu_profile lucas_cpu_profile_nt = {
	.sig = DHW_CPU_SIGNATURE,
	.hide_hv = 1,			/* a physical desktop: no hypervisor anywhere a program can look */
	.brand = DHW_CPU_VERSION,
};
static const struct sot_cpu_profile lucas_cpu_profile_linux = {
	.sig = HWID_CPU_SIGNATURE,
	.hide_hv = 0,			/* a KVM VPS guest, as its cpuinfo and its dmesg say */
	.brand = HWID_CPU_MODEL,
};

/* Una marca que no quepa se cortaria EN SILENCIO y el programa leeria «Intel(R) Xeon(R) Gold 6248 CPU @ 2.5» · que es un
 * procesador que no existe, y peor que el del anfitrion.  Si alguien alarga el nombre en la persona, esto no compila. */
_Static_assert(sizeof(DHW_CPU_VERSION) <= 48, "the NT persona's brand string does not fit in CPUID's 48 bytes");
_Static_assert(sizeof(HWID_CPU_MODEL) <= 48, "the Linux persona's brand string does not fit in CPUID's 48 bytes");

/* The profile for a box, by the same flag that already chooses the rest of its story. */
static inline const struct sot_cpu_profile *lucas_cpu_profile(int hide_vm)
{
	return hide_vm ? &lucas_cpu_profile_nt : &lucas_cpu_profile_linux;
}

#endif /* LUCAS_CPU_PROFILE_H */
