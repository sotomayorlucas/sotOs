#!/bin/bash
# Boots the Windows ISO under the VMX module, interactively: what you type goes to the guest as keys (serial console, SeaBIOS sercon).
# Ctrl-A X quits QEMU.  Needs nested VT-x and ~1.5 GiB free.  ISO: media/win10-ltsc2021-eval.iso (local only).
set -e
cd "$(dirname "$0")"
ISO=${ISO:-/home/lucas/sotOs/media/win10-ltsc2021-eval.iso}
BIOS=${BIOS:-/usr/share/seabios/bios.bin} bash build_vmm.sh - /tmp/sotk-vmm-bios.elf
SOTK_VMX=1 SOTK_MEM_PAGES=${SOTK_MEM_PAGES:-65536} bash build_kernel.sh /tmp/vmk.elf -DROOT_WAIT_FOREVER >/dev/null
exec qemu-system-x86_64 -kernel /tmp/vmk.elf -initrd /tmp/sotk-vmm-bios.elf -enable-kvm -cpu host -smp 1 -m 1024 \
  -display none -serial mon:stdio -no-reboot \
  -drive file="$ISO",if=none,id=iso,format=raw,readonly=on -device virtio-blk-pci,drive=iso,disable-modern=on
