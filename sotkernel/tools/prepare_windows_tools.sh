#!/bin/bash
# After install_windows_kvm.sh: builds the tools CD (pafish and al-khaser, which are NOT in the repository: see TOOLS below) and runs
# its setup.cmd once in the installed Windows, under plain QEMU/KVM, by typing into an elevated prompt through QEMU's monitor.  The
# image then runs sot-run.cmd from that CD at every logon:   ISO=$MEDIA/sot-tools.iso DISK=$IMG NET=1 RAM_MIB=2560 run_windows.sh
#   TOOLS   a directory with pafish64.exe and al-khaser_x64.exe (default $MEDIA/tools-cd), from the projects' own release pages
set -e
cd "$(dirname "$0")"
MEDIA=${MEDIA:-$HOME/.local/share/sotos-guest}
IMG=${IMG:-$MEDIA/win10-installed.img}
TOOLS=${TOOLS:-$MEDIA/tools-cd}
RUN=${RUN:-$(mktemp -d)}
for f in pafish64.exe al-khaser_x64.exe; do [ -r "$TOOLS/$f" ] || { echo "no $TOOLS/$f" >&2; exit 2; }; done
[ -w "$IMG" ] || { echo "no image at $IMG" >&2; exit 2; }
mkdir -p "$RUN/cd"
cp "$TOOLS/pafish64.exe" "$TOOLS/al-khaser_x64.exe" winkvm/tools-cd/*.cmd "$RUN/cd/"
[ -r "$TOOLS/vc_redist.x64.exe" ] && cp "$TOOLS/vc_redist.x64.exe" "$RUN/cd/"	# Microsoft's Visual C++ runtime installer: al-khaser needs it
sed -i 's/\r$//; s/$/\r/' "$RUN/cd/"*.cmd		# cmd.exe wants CRLF whatever git made of the line ends
xorriso -as mkisofs -quiet -J -r -V SOTTOOLS -o "$MEDIA/sot-tools.iso" "$RUN/cd"
echo "prepare_windows_tools.sh: RUN=$RUN, CD at $MEDIA/sot-tools.iso"
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 4096 -bios "${BIOS:-/usr/share/ovmf/OVMF.fd}" \
  -display none -vga std -nic none -rtc base=utc -monitor "unix:$RUN/mon,server,nowait" -serial "file:$RUN/serial.log" \
  -drive file="$IMG",if=none,id=hd,format=raw -device ide-hd,drive=hd,bus=ide.0 \
  -drive file="$MEDIA/sot-tools.iso",if=none,id=cd,format=raw,readonly=on,media=cdrom -device ide-cd,drive=cd,bus=ide.1 &
Q=$!
M="python3 winkvm/mon.py $RUN/mon"
sleep "${BOOT_WAIT:-100}"					# to the desktop (the account logs on by itself)
$M screendump "$RUN/1-desktop.png"
$M cmd sendkey meta_l-r >/dev/null; sleep 3
$M type cmd; sleep 1
$M cmd sendkey ctrl-shift-ret >/dev/null; sleep 6		# elevated: the consent prompt
$M screendump "$RUN/2-consent.png"
$M cmd sendkey alt-y >/dev/null; sleep 6
$M type 'd:\setup.cmd'; $M cmd sendkey ret >/dev/null; sleep 4
$M screendump "$RUN/3-setup.png"
wait $Q
echo "prepare_windows_tools.sh: Windows shut down; screenshots in $RUN"
