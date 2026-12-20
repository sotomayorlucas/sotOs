#!/usr/bin/env bash
# A bootable ISO (UEFI, via GRUB + Multiboot2) of sotKernel and one root image, for real hardware.
#   make_baremetal_iso.sh [out.iso] [root.elf] [cpus]
#   default: /tmp/sotk-bench.iso, the guest-syscall benchmark (tools/build_bench.sh), 1 CPU.
# Write it to a USB stick with `dd if=out.iso of=/dev/sdX bs=4M conv=fsync` (check the device with lsblk first!) and boot the machine from it
# in UEFI mode (Secure Boot OFF: the GRUB on the ISO is not signed).  The results appear on screen when the run ends; the machine then stays
# halted with them displayed.  There is no serial port requirement: the kernel draws text on the UEFI framebuffer.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-/tmp/sotk-bench.iso}; ROOT=${2:-}; CPUS=${3:-1}
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/boot/grub"
if [ -n "${GUEST_BZIMAGE:-}" ]; then		# GUEST_BZIMAGE=<bzImage>: not the benchmark, a Linux guest on the VM module; what its init measures stays on the screen
    export SOTK_VMX=1 SOTK_MEM_PAGES=${SOTK_MEM_PAGES:-65536}
    ROOT="$STAGE/vmm.elf"; VMM_DEFS="${VMM_DEFS:-} -DVMM_RESULTS_PAGE" bash tools/build_vmm.sh "$GUEST_BZIMAGE" "$ROOT" >/dev/null
fi
bash tools/build_kernel.sh "$STAGE/boot/sotk.elf" ${SOTK_KFLAGS:-} >/dev/null
if [ -z "$ROOT" ]; then bash tools/build_bench.sh "$STAGE/boot/root.elf" >/dev/null; else cp "$ROOT" "$STAGE/boot/root.elf"; fi
cat > "$STAGE/boot/grub/grub.cfg" <<EOF
set timeout=3
set default=0
insmod all_video
set gfxmode=auto
set gfxpayload=keep
menuentry "sotKernel (cpus=$CPUS)" {
    multiboot2 /boot/sotk.elf cpus=$CPUS
    module2 /boot/root.elf root
    boot
}
EOF
grub-mkrescue -o "$OUT" "$STAGE" 2>&1 | tail -2
echo "wrote $OUT ($(stat -c %s "$OUT") bytes)"
