#!/usr/bin/env bash
# Build the VMM (root/vmm_main.c) with a Linux guest: a bzImage and the initramfs built from guest/init.c.
#   build_vmm.sh <bzImage|-> [out.elf]        the VMM is the root task of a kernel built with SOTK_VMX=1
#   BIOS=<bios.bin> build_vmm.sh - [out.elf]   boot SeaBIOS (and whatever it finds on the CD) instead of a Linux kernel
#   INITRD=<cpio> build_vmm.sh <bzImage>        the Linux guest gets this initramfs instead of guest/init.c's (tools/run_linux.sh), with the
#                                              VMM's one-hour leash for a guest driven by hand
set -euo pipefail
cd "$(dirname "$0")/.."
ARG="${1:?usage: build_vmm.sh <bzImage|-> [out.elf]}"
if [ "$ARG" = - ]; then LINUX=/dev/null; else LINUX="$(realpath "$ARG")"; fi
BIOS_PATH=/dev/null; NETPOL_PATH=/dev/null; SYSPOL_PATH=/dev/null; MODE_DEF=()
[ -n "${SYS_POLICY:-}" ] && { SYSPOL_PATH="$(realpath "$SYS_POLICY")"; MODE_DEF+=(-DVMM_SYSPOL); }	# SYS_POLICY=<file>: what the monitor does with each system call of a Linux guest before its kernel hears of it (tools/sys_policy.example)
[ -n "${NET_POLICY:-}" ] && NETPOL_PATH="$(realpath "$NET_POLICY")"	# NET_POLICY=<file>: what the synthetic network does with each destination (tools/net_policy.example)
if [ -n "${BIOS:-}" ]; then BIOS_PATH="$(realpath "$BIOS")"; MODE_DEF=(-DVMM_MODE_BIOS); fi
[ -n "${RAM_MIB:-}" ] && MODE_DEF+=(-DRAM_MIB_=$RAM_MIB)
[ -n "${AUTOKEY:-}" ] && MODE_DEF+=(-DVMM_AUTOKEY)
[ -n "${HOOKBIOS:-}" ] && MODE_DEF+=(-DVMM_HOOKBIOS)
[ -n "${AHCI:-}" ] && MODE_DEF+=(-DVMM_AHCI)
[ -n "${INITRD:-}" ] && MODE_DEF+=(-DVMM_INTERACTIVE)
[ "${STEP_INT3:-1}" = 0 ] && MODE_DEF+=(-DVMM_NO_STEP_INT3)	# STEP_INT3=0: the guest's own INT3 is delivered to it (the default skips them: Windows without a debugger, see vmm_main.c)
[ "${TRACE:-}" = json ] && MODE_DEF+=(-DVMM_TRACE_JSON)	# TRACE=json: the same events as one OCSF NDJSON object per line, as sottrace writes them
[ -n "${TRACE:-}" ] && MODE_DEF+=(-DVMM_TRACE -DVMM_SYSPOL)	# TRACE=1: every system call of the guest on the console (vmm_trace.c, docs/vmi-design.md); -DVMM_SYSPOL: and the operator console can add system-call rules at run time
[ -n "${MUT_NO_HOLD:-}" ] && MODE_DEF+=(-DMUT_VMM_NO_HOLD)	# a broken monitor for the test: the pause is not taken off the guest's clocks
[ "${GUEST_OS:-}" = windows ] && MODE_DEF+=(-DVMM_GUEST_WINDOWS)	# GUEST_OS=windows: the trace of a Windows guest (Windows' calling convention and names: root/vmm_ntnames.h)
[ -n "${NET:-}" ] && MODE_DEF+=(-DVMM_NET)	# NET=1: a virtio-net card on a synthetic network (vmm_net.c, docs/vmi-design.md phase 5); NET=e1000: an Intel e1000 instead (vmm_e1000.c)
[ "${NET:-}" = e1000 ] && MODE_DEF+=(-DVMM_NET_E1000)
[ "${AHCI:-}" = only ] && MODE_DEF+=(-DVMM_AHCI_ONLY)	# AHCI=1: an AHCI controller beside the IDE; AHCI=only: instead of it
[ "${TRACE_START:-}" = off ] && MODE_DEF+=(-DVMM_TRACE_START_OFF)	# TRACE_START=off: the guest starts untraced (tracing costs nothing until it is armed: operator "trace on")
[ -n "${TAG:-}" ] && MODE_DEF+=(-DVMM_TAG)	# TAG=1: the monitor's own lines start with 0x1E (tools/guest_view.py separates them from the guest's console)
[ -n "${TRACE_QUIET:-}" ] && MODE_DEF+=("-DVMM_QUIET=\"$TRACE_QUIET\"")	# TRACE_QUIET="udevadm systemd-udevd": processes (by name) whose events the JSON trace does not write
OUT="${2:-/tmp/sotk-vmm.elf}"
OBJ=$(mktemp -d); trap 'rm -rf "$OBJ"' EXIT
CF=(-target x86_64-unknown-none-elf -ffreestanding -fPIE -mno-red-zone -mno-sse -mno-mmx -mno-avx
    -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -O2 -Iinclude -Ilibsot)
clang -target x86_64-unknown-none-elf -ffreestanding -fno-pic -fno-pie -nostdlib -static -fno-stack-protector -fno-builtin -O2 \
    -Wall -Wextra -Werror -mno-sse -mno-mmx ${TICKS:+-DINIT_TICKS} ${BENCH:+-DINIT_BENCH} -c guest/init.c -o "$OBJ/ginit.o"
ld -static -nostdlib --build-id=none -o "$OBJ/ginit.elf" "$OBJ/ginit.o"
if [ -n "${INITRD:-}" ]; then cp "$INITRD" "$OBJ/initrd.cpio"; else python3 tools/make_initramfs.py "$OBJ/ginit.elf" "$OBJ/initrd.cpio"; fi
clang "${CF[@]}" -c root/start.S -o "$OBJ/start.o"
clang "${CF[@]}" "${MODE_DEF[@]}" -c root/vmm_main.c -o "$OBJ/vmm_main.o"
for f in vmm_apic vmm_mmio vmm_acpi vmm_blk vmm_pc vmm_ide vmm_ahci vmm_trace vmm_net vmm_vnet vmm_e1000; do clang "${CF[@]}" "${MODE_DEF[@]}" -c root/$f.c -o "$OBJ/$f.o"; done
clang "${CF[@]}" -DLINUX_IMG="\"$LINUX\"" -DINITRD_IMG="\"$OBJ/initrd.cpio\"" -DBIOS_IMG="\"$BIOS_PATH\"" -DNETPOL_IMG="\"$NETPOL_PATH\"" -DSYSPOL_IMG="\"$SYSPOL_PATH\"" -c root/vmm_blobs.S -o "$OBJ/vmm_blobs.o"
ld -T root/root.ld -z max-page-size=4096 -nostdlib -static -o "$OUT" "$OBJ/start.o" "$OBJ/vmm_main.o" "$OBJ/vmm_apic.o" "$OBJ/vmm_mmio.o" "$OBJ/vmm_acpi.o" "$OBJ/vmm_blk.o" "$OBJ/vmm_pc.o" "$OBJ/vmm_ide.o" "$OBJ/vmm_ahci.o" "$OBJ/vmm_trace.o" "$OBJ/vmm_net.o" "$OBJ/vmm_vnet.o" "$OBJ/vmm_e1000.o" "$OBJ/vmm_blobs.o"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
