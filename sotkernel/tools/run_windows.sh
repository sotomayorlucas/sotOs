#!/bin/bash
# Boots the Windows ISO under the VM module (VMX on Intel, SVM on AMD), interactively, through UEFI (OVMF).  What you type on this terminal goes to the guest's
# serial console; "Press any key to boot from CD or DVD..." wants a key inside five seconds of showing.  Ctrl-A X quits QEMU.
# Needs nested virtualisation (VT-x or SVM) and about 3 GiB free (the guest has RAM_MIB, 1280 by default; Windows setup wants more).  ISO: local only, see media/.
#   DEBUG=1 adds the firmware/loader tracing and framebuffer dumps (decode with tools/fbdecode.py); AUTOKEY=1 presses space every 2 s.
set -e
cd "$(dirname "$0")"
MEDIA=${MEDIA:-/home/lucas/sotOs/media}	# where the ISO and the scratch disk live (outside the repo)
ISO=${ISO:-$MEDIA/win10-ltsc2021-eval.iso}
RAM_MIB=${RAM_MIB:-1280}
DISK=${DISK:-}		# DISK_SNAPSHOT=1: QEMU keeps the guest's writes in a temporary file, the image stays as it was.  DISK=<raw image>: a second virtio-blk the VMM presents to the guest as an AHCI disk (port 1) to install to; DISK=new makes media/scratch.img (24 GiB, sparse)
[ "$DISK" = new ] && DISK=$MEDIA/scratch.img && { [ -e "$DISK" ] || truncate -s 24G "$DISK"; }
DISKARGS=()
[ -n "$DISK" ] && DISKARGS=(-drive file="$DISK",if=none,id=sd,format=raw${DISK_SNAPSHOT:+,snapshot=on} -device virtio-blk-pci,drive=sd,disable-modern=on)
PAGES=$(( (RAM_MIB + 70) * 256 ))
EXTRA=()
[ -n "${DEBUG:-}" ] && export HOOKBIOS=1
export BIOS=${BIOS:-/usr/share/ovmf/OVMF.fd} RAM_MIB
bash build_vmm.sh - /tmp/sotk-vmm-uefi.elf
SOTK_VMX=1 SOTK_MEM_PAGES=$PAGES bash build_kernel.sh /tmp/vmk-uefi.elf -DROOT_WAIT_FOREVER >/dev/null
exec qemu-system-x86_64 -kernel /tmp/vmk-uefi.elf -initrd /tmp/sotk-vmm-uefi.elf -enable-kvm -cpu host -smp 1 -m $(( RAM_MIB + 1280 )) \
  -display none -serial mon:stdio -no-reboot \
  -drive file="$ISO",if=none,id=iso,format=raw,readonly=on -device virtio-blk-pci,drive=iso,disable-modern=on "${DISKARGS[@]}"
