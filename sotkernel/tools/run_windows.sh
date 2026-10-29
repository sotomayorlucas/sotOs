#!/bin/bash
# Boots the Windows ISO under the VMX module, interactively, through UEFI (OVMF).  What you type on this terminal goes to the guest's
# serial console; "Press any key to boot from CD or DVD..." wants a key inside five seconds of showing.  Ctrl-A X quits QEMU.
# Needs nested VT-x and about 3 GiB free (the guest has RAM_MIB, 1280 by default; Windows setup wants more).  ISO: local only, see media/.
#   DEBUG=1 adds the firmware/loader tracing and framebuffer dumps (decode with tools/fbdecode.py); AUTOKEY=1 presses space every 2 s.
set -e
cd "$(dirname "$0")"
ISO=${ISO:-/home/lucas/sotOs/media/win10-ltsc2021-eval.iso}
RAM_MIB=${RAM_MIB:-1280}
PAGES=$(( (RAM_MIB + 70) * 256 ))
EXTRA=()
[ -n "${DEBUG:-}" ] && export HOOKBIOS=1
export BIOS=${BIOS:-/usr/share/ovmf/OVMF.fd} RAM_MIB
bash build_vmm.sh - /tmp/sotk-vmm-uefi.elf
SOTK_VMX=1 SOTK_MEM_PAGES=$PAGES bash build_kernel.sh /tmp/vmk-uefi.elf -DROOT_WAIT_FOREVER >/dev/null
exec qemu-system-x86_64 -kernel /tmp/vmk-uefi.elf -initrd /tmp/sotk-vmm-uefi.elf -enable-kvm -cpu host -smp 1 -m $(( RAM_MIB + 1280 )) \
  -display none -serial mon:stdio -no-reboot \
  -drive file="$ISO",if=none,id=iso,format=raw,readonly=on -device virtio-blk-pci,drive=iso,disable-modern=on
