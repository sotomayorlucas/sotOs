#!/bin/bash
# Boots the Windows ISO under the VMX module, interactively, through UEFI (OVMF).  What you type on this terminal goes to the guest's
# serial console; "Press any key to boot from CD or DVD..." wants a key inside five seconds of showing.  Ctrl-A X quits QEMU.
# Needs nested VT-x and about 3 GiB free (the guest has RAM_MIB, 1280 by default; Windows setup wants more).  ISO: local only, in $MEDIA.
#   An INSTALLED image (install_windows_kvm.sh makes one): DISK=<image> RAM_MIB=2560, and do not press a key: the firmware falls through to the disk.
#   KDEFS='-DMUT_VMX_NO_HIDE' builds the kernel with a deliberate defect: the negative control of a detection test.
#   NET=1 adds a network card (an Intel 82574L, in-box driver) cabled to a synthetic gateway: DHCP gives the guest 10.77.0.15, nothing beyond it.
#   DEBUG=1 adds the firmware/loader tracing and framebuffer dumps (decode with tools/fbdecode.py); AUTOKEY=1 presses space every 2 s.
set -e
cd "$(dirname "$0")"
MEDIA=${MEDIA:-$HOME/.local/share/sotos-guest}		# where the images live: outside the repository, never committed
ISO=${ISO:-$MEDIA/win10-ltsc2021-eval.iso}		# Microsoft's 90-day evaluation of Windows 10 Enterprise LTSC 2021 (build 19044.1288, en-us, x64)
[ -r "$ISO" ] || { echo "run_windows.sh: no ISO at $ISO (set ISO=<path>)" >&2; exit 2; }
RAM_MIB=${RAM_MIB:-1280}
DISK=${DISK:-}		# DISK=<raw image>: a second virtio-blk the VMM presents to the guest as an AHCI disk (port 1) to install to; DISK=new makes $MEDIA/scratch.img (24 GiB, sparse)
[ "$DISK" = new ] && DISK=$MEDIA/scratch.img && { [ -e "$DISK" ] || truncate -s 24G "$DISK"; }
[ -n "$DISK" ] && export AHCI=${AHCI:-1}	# the disk is an AHCI disk: without the controller neither the firmware nor Windows sees it
DISKARGS=()
[ -n "$DISK" ] && DISKARGS=(-drive file="$DISK",if=none,id=sd,format=raw -device virtio-blk-pci,drive=sd,disable-modern=on)
PAGES=$(( (RAM_MIB + 70) * 256 ))
EXTRA=()
[ -n "${DEBUG:-}" ] && export HOOKBIOS=1
export BIOS=${BIOS:-/usr/share/ovmf/OVMF.fd} RAM_MIB
bash build_vmm.sh - /tmp/sotk-vmm-uefi.elf
SOTK_VMX=1 SOTK_MEM_PAGES=$PAGES bash build_kernel.sh /tmp/vmk-uefi.elf -DROOT_WAIT_FOREVER ${KDEFS:-} >/dev/null
exec qemu-system-x86_64 -kernel /tmp/vmk-uefi.elf -initrd /tmp/sotk-vmm-uefi.elf -enable-kvm -cpu host -smp 1 -m $(( RAM_MIB + 1280 )) \
  -display none -serial mon:stdio -no-reboot \
  -drive file="$ISO",if=none,id=iso,format=raw,readonly=on -device virtio-blk-pci,drive=iso,disable-modern=on "${DISKARGS[@]}"
