#!/bin/bash
# W1.1 of sotkernel/docs/hybrid-guest-plan.md: installs Windows 10 LTSC 2021 on a raw disk image under plain QEMU/KVM, unattended, with
# the devices sotHyper presents (OVMF, AHCI disk and CD, PS/2, no network card), so that run_windows.sh can then boot the result.
# This is NOT sotHyper: it is the shortcut around installing there.  Runs in the foreground until Setup has finished and the guest sits
# at its desktop (it reboots itself on the way); stop it with:  echo quit | socat - unix:$RUN/mon   (or kill the QEMU).
#   MEDIA   where the ISO is and the image goes (default ~/.local/share/sotos-guest)
#   IMG     the image to install to (default $MEDIA/win10-installed.img, 24 GiB sparse; refused if it already exists)
#   RUN     a directory for the monitor socket and screenshots (default a new temp dir, printed)
# Screenshots: python3 winkvm/mon.py $RUN/mon screendump <file.png>
set -e
cd "$(dirname "$0")"
MEDIA=${MEDIA:-$HOME/.local/share/sotos-guest}
ISO=${ISO:-$MEDIA/win10-ltsc2021-eval.iso}
IMG=${IMG:-$MEDIA/win10-installed.img}
RUN=${RUN:-$(mktemp -d)}
[ -r "$ISO" ] || { echo "no ISO at $ISO" >&2; exit 2; }
[ -e "$IMG" ] && { echo "$IMG exists: move it away or set IMG= (this script does not overwrite an image)" >&2; exit 2; }
mkdir -p "$RUN/cd"
cp winkvm/autounattend.xml "$RUN/cd/autounattend.xml"
xorriso -as mkisofs -quiet -J -r -V UNATTEND -o "$RUN/unattend.iso" "$RUN/cd"
truncate -s 24G "$IMG"
echo "install_windows_kvm.sh: RUN=$RUN IMG=$IMG"
# "Press any key to boot from CD or DVD": Enter for the first 25 s of the FIRST boot only; later boots must fall through to the disk
( python3 winkvm/mon.py "$RUN/mon" keys-for 25 ret >/dev/null 2>&1 & )
exec qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 4096 -bios "${BIOS:-/usr/share/ovmf/OVMF.fd}" \
  -display none -vga std -nic none -rtc base=utc -monitor "unix:$RUN/mon,server,nowait" -serial "file:$RUN/serial.log" \
  -drive file="$IMG",if=none,id=hd,format=raw -device ide-hd,drive=hd,bus=ide.0 \
  -drive file="$ISO",if=none,id=cd,format=raw,readonly=on,media=cdrom -device ide-cd,drive=cd,bus=ide.1 \
  -drive file="$RUN/unattend.iso",if=none,id=ua,format=raw,readonly=on,media=cdrom -device ide-cd,drive=ua,bus=ide.2
