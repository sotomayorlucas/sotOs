#!/usr/bin/env bash
# The real-hardware boot path, rehearsed: GRUB (UEFI, OVMF) -> Multiboot2 -> sotKernel -> benchmark, with the result read OFF THE SCREEN
# (a framebuffer screenshot), not from the serial port.  What this does not cover is the machine: firmware quirks, the GPU's framebuffer,
# CPUs that do not behave like QEMU's.  Usage: baremetal_boot_test.sh [cpus]   (SKIP, exit 0, if OVMF / grub-mkrescue / PIL are missing)
set -uo pipefail
cd "$(dirname "$0")/.."
CPUS=${1:-2}
OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
for t in grub-mkrescue xorriso qemu-system-x86_64; do command -v $t >/dev/null || { echo "SKIP · $t missing"; exit 0; }; done
[ -f "$OVMF" ] && [ -f "$VARS" ] && python3 -c "import PIL" 2>/dev/null || { echo "SKIP · OVMF or python PIL missing"; exit 0; }
W=$(mktemp -d); trap 'rm -rf "$W"; kill $QP 2>/dev/null' EXIT
bash tools/build_bench.sh "$W/root.elf" >/dev/null && bash tools/make_baremetal_iso.sh "$W/t.iso" "$W/root.elf" "$CPUS" >/dev/null || { echo "FAIL · build the ISO"; exit 1; }
cp "$VARS" "$W/vars.fd"
qemu-system-x86_64 -enable-kvm -cpu host -smp "$CPUS" -m 1024 -machine q35 -drive if=pflash,format=raw,readonly=on,file="$OVMF" -drive if=pflash,format=raw,file="$W/vars.fd" \
    -cdrom "$W/t.iso" -vga std -display none -serial file:"$W/serial.log" -monitor unix:"$W/mon",server,nowait -no-reboot >/dev/null 2>&1 &
QP=$!
for i in $(seq 1 120); do grep -aqE "^C SYSRET" "$W/serial.log" 2>/dev/null && break; sleep 1; done
sleep 8                                           # the kernel prints a few more lines, then halts
python3 - "$W" <<'P'
import socket, sys, time
w = sys.argv[1]
s = socket.socket(socket.AF_UNIX); s.connect(w + '/mon'); time.sleep(0.5); s.recv(4096)
s.send(('screendump %s/shot.ppm\n' % w).encode()); time.sleep(1.5); s.recv(4096); s.send(b'quit\n')
P
python3 - "$W" "$CPUS" <<'P'
import sys
from PIL import Image
w, cpus = sys.argv[1], sys.argv[2]
im = Image.open(w + '/shot.ppm').convert('L'); W, H = im.size
px = im.load()
lit = sum(1 for y in range(0, H // 4) for x in range(0, W // 2) if px[x, y] > 100)      # white text pixels in the top-left quadrant
log = open(w + '/serial.log', errors='replace').read()
ok = True
def check(c, msg):
    global ok
    print(("OK   · " if c else "FAIL · ") + msg); ok = ok and c
check("boot: multiboot2" in log, "the kernel booted through Multiboot2")
check(("smp: %s of %s CPUs online" % (cpus, cpus)) in log, "%s CPU(s) online (ACPI MADT from the boot information)" % cpus)
check("bench: done" in log and "\nC SYSRET" in log, "the benchmark ran to the end")
check(lit > 1500, "the results are ON THE SCREEN (%d lit pixels in the top-left quadrant)" % lit)
sys.exit(0 if ok else 1)
P
