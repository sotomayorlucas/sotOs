#!/bin/bash
# ubuntu_console.sh -- Ubuntu (or any ISO that boots with GRUB through UEFI) in ONE terminal: it starts the VM, shows what the guest says (tools/guest_view.py: the monitor's own lines left out,
# a full-screen installer drawn as it should be) and sends your keys to the guest's serial console.  Ctrl-] then a command (status, ps, net list, pause ...) talks to the monitor; Ctrl-\ quits and stops the VM.
#
#   ISO=~/Downloads/ubuntu-26.04.1-live-server-amd64.iso [NET=e1000] [TRACE=json TRACE_QUIET="udevadm ..."] tools/ubuntu_console.sh [log]
#
# The keys are held back until the VM has typed GRUB's command line (about a minute).  The log (default /tmp/ubuntu.log) keeps everything, the monitor's lines and the OCSF events included.
set -e
cd "$(dirname "$0")"
: "${ISO:?set ISO=<path of the installer ISO>}"
LOG=${1:-/tmp/ubuntu.log}
if pgrep -f "qemu-system-x86_64 -kernel /tmp/vmk-uefi.elf" >/dev/null; then	# a VM left from an earlier run writes into the same files and the same log
	echo "another VM of these scripts is still running; stop it first:  pkill -f 'qemu-system-x86_64 -kernel /tmp/vmk-uefi.elf'" >&2
	exit 1
fi
D=$(mktemp -d)
mkfifo "$D/keys"; : > "$D/status"; : > "$LOG"
exec 7<>"$D/keys"
ISO="$ISO" NET=${NET:-e1000} INTERACTIVE=1 setsid ./run_ubuntu.sh "$LOG" <&7 2> "$D/status" &
VM=$!
cleanup() { kill -TERM -- -"$VM" 2>/dev/null; sleep 1; kill -KILL -- -"$VM" 2>/dev/null; rm -rf "$D"; }
trap cleanup EXIT
echo "starting the VM (log: $LOG); the guest appears below once it boots" >&2
sleep 1
python3 ./guest_view.py --keys "$D/keys" --ready "$D/status" "$LOG"
