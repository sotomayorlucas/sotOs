#!/usr/bin/env bash
# guest_nmi_test.sh <kernel.elf> <vmm.elf> [line]: boot a monitor whose guest is the ring-0 one built with -DWAIT_NMI (guest/ring0.S), send
# ONE non-maskable interrupt from QEMU's own monitor while that guest waits for it, and print what the machine wrote on its serial line.
# With a third argument the second is any root task, and the NMI goes when the serial line shows that text (K-004: a root that only
# says "root: waiting for an NMI" and then stays in ring 3, or sleeps and leaves the processor idle in ring 0).
#
# Who took the NMI is in the output: the kernel's "vm: an NMI arrived while the guest ran" and then its panic (the host took it: its
# handler for an NMI in ring 0 is a panic), or the guest's "ring0: an NMI reached the guest".  Neither: it arrived while the host itself
# ran, between two entries (seen once in seven); the caller tries again.
set -uo pipefail
K="${1:?usage: guest_nmi_test.sh <kernel.elf> <vmm.elf> [line]}"; V="${2:?usage: guest_nmi_test.sh <kernel.elf> <vmm.elf> [line]}"
W="${3:-ring0: waiting for an NMI}"
D=$(mktemp -d); Q=
trap '[ -n "$Q" ] && kill "$Q" 2>/dev/null; rm -rf "$D"' EXIT
timeout 60 qemu-system-x86_64 -kernel "$K" -initrd "$V" -display none -serial "file:$D/serial" -monitor "unix:$D/mon,server=on,wait=off" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -enable-kvm -cpu host -smp 1 -m 1024 2>/dev/null &
Q=$!
for _ in $(seq 1 300); do
    grep -qaF -- "$W" "$D/serial" 2>/dev/null && break
    kill -0 "$Q" 2>/dev/null || break
    sleep 0.1
done
sleep 0.3		# the line was just written: let the monitor get back into the guest before the NMI goes
python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"nmi\n"); time.sleep(0.3)' "$D/mon" 2>/dev/null || echo "guest_nmi_test: could not reach QEMU's monitor"
wait "$Q"; echo "guest_nmi_test: qemu exit $?"; Q=
cat "$D/serial" 2>/dev/null
