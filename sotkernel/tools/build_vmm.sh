#!/usr/bin/env bash
# Build the VMM (the monitor, root/vmm_monitor.c, started by root/vmm_main.c) with a Linux guest: a bzImage and the initramfs built from guest/init.c.
#   build_vmm.sh <bzImage|-> [out.elf]        the VMM is the root task of a kernel built with SOTK_VMX=1
#   BIOS=<bios.bin> build_vmm.sh - [out.elf]   boot SeaBIOS (and whatever it finds on the CD) instead of a Linux kernel
#   EPOCH=<seconds> build_vmm.sh ...          the guest's clock starts at that second since 1970 and runs (default: a fixed date)
#   INITRD=<cpio> build_vmm.sh <bzImage>        the Linux guest gets this initramfs instead of guest/init.c's (tools/run_linux.sh), with the
#                                              VMM's one-hour leash for a guest driven by hand
set -euo pipefail
cd "$(dirname "$0")/.."
ARG="${1:?usage: build_vmm.sh <bzImage|-> [out.elf]}"
if [ "$ARG" = - ]; then LINUX=/dev/null; else LINUX="$(realpath "$ARG")"; fi
BIOS_PATH=/dev/null; MODE_DEF=()
if [ -n "${BIOS:-}" ]; then BIOS_PATH="$(realpath "$BIOS")"; MODE_DEF=(-DVMM_MODE_BIOS); fi
[ -n "${RAM_MIB:-}" ] && MODE_DEF+=(-DRAM_MIB_=$RAM_MIB)
[ -n "${AUTOKEY:-}" ] && MODE_DEF+=(-DVMM_AUTOKEY)
[ -n "${HOOKBIOS:-}" ] && MODE_DEF+=(-DVMM_HOOKBIOS)
[ -n "${AHCI:-}" ] && MODE_DEF+=(-DVMM_AHCI)
[ -n "${NET:-}" ] && MODE_DEF+=(-DVMM_NET)	# NET=1: an Intel 82574L network card at 00:03.0, cabled to the synthetic gateway (vmm_netsyn.c)
[ -n "${INITRD:-}" ] && MODE_DEF+=(-DVMM_INTERACTIVE)
[ -n "${EPOCH:-}" ] && MODE_DEF+=(-DVMM_EPOCH=${EPOCH}ULL)	# the guest's CMOS clock starts at this second (UTC) and runs; without it, a fixed date
# shellcheck disable=SC2206
[ -n "${VMM_DEFS:-}" ] && MODE_DEF+=($VMM_DEFS)			# extra -D for a mutant build (tools/guest_console_check.py)
[ "${AHCI:-}" = only ] && MODE_DEF+=(-DVMM_AHCI_ONLY)	# AHCI=1: an AHCI controller beside the IDE; AHCI=only: instead of it
OUT="${2:-/tmp/sotk-vmm.elf}"
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
CF=(-target x86_64-unknown-none-elf -ffreestanding -fPIE -mno-red-zone -mno-sse -mno-mmx -mno-avx
    -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -O2 -Iinclude -Ilibsot)
clang -target x86_64-unknown-none-elf -ffreestanding -fno-pic -fno-pie -nostdlib -static -fno-stack-protector -fno-builtin -O2 \
    -Wall -Wextra -Werror -mno-sse -mno-mmx -c guest/init.c -o "$OBJ/ginit.o"
ld -static -nostdlib --build-id=none -o "$OBJ/ginit.elf" "$OBJ/ginit.o"
if [ -n "${INITRD:-}" ]; then cp "$INITRD" "$OBJ/initrd.cpio"; else python3 tools/make_initramfs.py "$OBJ/ginit.elf" "$OBJ/initrd.cpio"; fi
clang "${CF[@]}" -c root/start.S -o "$OBJ/start.o"
clang "${CF[@]}" "${MODE_DEF[@]}" -c root/vmm_main.c -o "$OBJ/vmm_main.o"
clang "${CF[@]}" "${MODE_DEF[@]}" -c root/vmm_monitor.c -o "$OBJ/vmm_monitor.o"
# the SMBIOS table builder is daVE's (one builder for every table this tree serves): hosted C, given the three string functions it calls
clang "${CF[@]}" -Iroot/freestanding -c ../dave/deception/smbios.c -o "$OBJ/smbios.o"
for f in vmm_apic vmm_mmio vmm_mmio_decode vmm_acpi vmm_smbios vmm_blk vmm_pc vmm_ide vmm_ahci vmm_vmi vmm_winsym vmm_net vmm_netsyn; do clang "${CF[@]}" "${MODE_DEF[@]}" -c root/$f.c -o "$OBJ/$f.o"; done
clang "${CF[@]}" -DLINUX_IMG="\"$LINUX\"" -DINITRD_IMG="\"$OBJ/initrd.cpio\"" -DBIOS_IMG="\"$BIOS_PATH\"" -c root/vmm_blobs.S -o "$OBJ/vmm_blobs.o"
# The monitor is linked on its own first: no boot shim (start.S), no root task (vmm_main.c), no embedded images (vmm_blobs.S).  What
# it may leave for whoever links it are the three string functions, and nothing else: a monitor that names a symbol of the root task
# stops the build here.
ld -r -o "$OBJ/monitor.o" "$OBJ/vmm_monitor.o" "$OBJ/vmm_apic.o" "$OBJ/vmm_mmio.o" "$OBJ/vmm_mmio_decode.o" "$OBJ/vmm_acpi.o" "$OBJ/vmm_smbios.o" "$OBJ/smbios.o" "$OBJ/vmm_blk.o" "$OBJ/vmm_pc.o" "$OBJ/vmm_ide.o" "$OBJ/vmm_ahci.o" "$OBJ/vmm_vmi.o" "$OBJ/vmm_winsym.o" "$OBJ/vmm_net.o" "$OBJ/vmm_netsyn.o"
UNDEF=$(nm -u "$OBJ/monitor.o" | awk '{print $NF}' | grep -vxE 'memcpy|memset|strlen' || true)
if [ -n "$UNDEF" ]; then echo "build_vmm.sh: the monitor does not link alone, it names: $(echo $UNDEF)" >&2; exit 1; fi
ld -T root/root.ld -z max-page-size=4096 -nostdlib -static -o "$OUT" "$OBJ/start.o" "$OBJ/vmm_main.o" "$OBJ/monitor.o" "$OBJ/vmm_blobs.o"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
