#!/bin/bash
# run_ubuntu.sh -- boots an Ubuntu Server (or any distribution whose installer ISO boots with GRUB through UEFI) under the VMM, and types its GRUB command line over the
# serial port, because the framebuffer is all the VMM gives the firmware and the kernel has no console on it.
#
#   ISO=~/Downloads/ubuntu-26.04.1-live-server-amd64.iso [NET=1|e1000] [TRACE=json] [NET_POLICY=file] [RAM_MIB=2000] tools/run_ubuntu.sh [log]
#
# The console goes to <log> (default /tmp/run_ubuntu.log); follow it with tail -f.  Timeout 3000 s.  What the guest does on the network and on the system call
# interface comes out as OCSF NDJSON in the same log (decode with tools/sottrace_ocsf.py, summarise with tools/sottrace_tree.py).  Operator bytes on the console:
# 0x15 holds the guest stopped, 0x14 resumes it.  KERNEL_ARGS adds to the kernel's command line.
# INTERACTIVE=1 forwards your keyboard to the guest's serial console after GRUB (Ctrl-D ends it); the console output still goes to <log>: read it in another terminal with
#   tail -f <log> | grep --line-buffered -a -v '^{'
set -e
cd "$(dirname "$0")"
export TAG=${TAG:-1}		# the monitor's lines are marked, tools/guest_view.py shows only the guest's
: "${ISO:?set ISO=<path of the installer ISO>}"
LOG=${1:-/tmp/run_ubuntu.log}
exec 4<&0			# INTERACTIVE=1: what you type here goes to the guest's serial console once GRUB has been typed (the original stdin)
D=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$D"' EXIT
mkfifo "$D/in"
: > "$LOG"
(
	exec 3<>"$D/in"
	# GRUB's menu is up when the first framebuffer dump appears; stop its countdown and open the command line.  0x12: from here the host's text goes to the serial port
	# only (the firmware's console reads the PS/2 keyboard and the serial port both, and GRUB would see every key twice).  0.3 s a character: GRUB redraws slowly.
	while [ "$(grep -a -c 'FB:begin' "$LOG")" -lt 1 ]; do sleep 2; done
	sleep 2
	python3 - "$D/in" "${KERNEL_ARGS:-}" <<'P'
import sys, time
f = open(sys.argv[1], "wb", buffering=0)
extra = (" " + sys.argv[2]) if sys.argv[2] else ""
f.write(b"\x12"); time.sleep(0.5)
def typ(s, d=0.3):
    for ch in s:
        f.write(ch.encode()); time.sleep(d)
typ("c"); time.sleep(4)
typ("linux /casper/vmlinuz console=ttyS0,115200n8 earlycon=uart8250,io,0x3f8 loglevel=7" + extra + " ---\n"); time.sleep(5)
typ("initrd /casper/initrd\n"); time.sleep(5)
typ("boot\n")
P
	echo "run_ubuntu: GRUB typed; the guest is booting (log: $LOG)" >&2
	if [ -n "${INTERACTIVE:-}" ]; then cat <&4 >&3; else sleep 100000; fi
) &
DEBUG=1 AHCI=only RAM_MIB=${RAM_MIB:-2000} STEP_INT3=0 timeout 3000 bash ./run_windows.sh < "$D/in" > "$LOG" 2>&1
