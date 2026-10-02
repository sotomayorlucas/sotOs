#!/usr/bin/env bash
# The real-hardware boot path, rehearsed: GRUB (UEFI, OVMF) -> Multiboot2 -> sotKernel -> benchmark, with the result read OFF THE SCREEN
# (a framebuffer screenshot), not from the serial port.  What this does not cover is the machine: firmware quirks, the GPU's framebuffer,
# CPUs that do not behave like QEMU's.  Usage: baremetal_boot_test.sh [cpus] [mode]   (SKIP, exit 0, if OVMF / grub-mkrescue / PIL are missing)
#   mode  normal    the benchmark runs to the end and the result is on the screen (default)
#         nox2apic  a CPU without x2APIC: the kernel must SAY so on the screen and stop (not a silent hang)
#         pitdead   no CPUID 0x15 and a legacy timer that never answers (SELFTEST_PIT_DEAD): the boot goes on with the rate from CPUID 0x16, and says so
#         notsc     the same and no CPUID 0x16 either (SELFTEST_NO_LEAF16): the boot goes on with a default rate and says it is UNCALIBRATED
set -uo pipefail
cd "$(dirname "$0")/.."
CPUS=${1:-2}; MODE=${2:-normal}
OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
for t in grub-mkrescue xorriso qemu-system-x86_64; do command -v $t >/dev/null || { echo "SKIP · $t missing"; exit 0; }; done
[ -f "$OVMF" ] && [ -f "$VARS" ] && python3 -c "import PIL" 2>/dev/null || { echo "SKIP · OVMF or python PIL missing"; exit 0; }
CPU="-cpu host"; KF="${SOTK_KFLAGS:-}"
case $MODE in
    normal) ;;
    nox2apic) CPU="-cpu host,-x2apic"; CPUS=1 ;;
    pitdead) KF="$KF -DSELFTEST_PIT_DEAD"; CPUS=1 ;;
    notsc) KF="$KF -DSELFTEST_PIT_DEAD -DSELFTEST_NO_LEAF16"; CPUS=1 ;;
    *) echo "unknown mode $MODE"; exit 2 ;;
esac
QP=0; W=$(mktemp -d); trap 'rm -rf "$W"; kill $QP 2>/dev/null' EXIT
bash tools/build_bench.sh "$W/root.elf" >/dev/null && SOTK_KFLAGS="$KF" bash tools/make_baremetal_iso.sh "$W/t.iso" "$W/root.elf" "$CPUS" >/dev/null || { echo "FAIL · build the ISO"; exit 1; }
cp "$VARS" "$W/vars.fd"
qemu-system-x86_64 -enable-kvm $CPU -smp "$CPUS" -m 1024 -machine q35 -drive if=pflash,format=raw,readonly=on,file="$OVMF" -drive if=pflash,format=raw,file="$W/vars.fd" \
    -cdrom "$W/t.iso" -vga std -display none -serial file:"$W/serial.log" -monitor unix:"$W/mon",server,nowait -no-reboot >"$W/qemu.log" 2>&1 &
QP=$!; sleep 2; kill -0 $QP 2>/dev/null || { echo "FAIL · QEMU did not start:"; cat "$W/qemu.log"; exit 1; }
for i in $(seq 1 150); do grep -aqE "^C SYSRET|PANIC" "$W/serial.log" 2>/dev/null && break; sleep 1; done
sleep 8                                           # the kernel prints a few more lines, then halts
python3 - "$W" <<'P'
import socket, sys, time
w = sys.argv[1]
s = socket.socket(socket.AF_UNIX); s.connect(w + '/mon'); time.sleep(0.5); s.recv(4096)
s.send(('screendump %s/shot.ppm\n' % w).encode()); time.sleep(1.5); s.recv(4096); s.send(b'quit\n')
P
python3 - "$W" "$CPUS" "$MODE" <<'P'
import sys
from PIL import Image
w, cpus, mode = sys.argv[1], sys.argv[2], sys.argv[3]
im = Image.open(w + '/shot.ppm').convert('L'); W, H = im.size
px = im.load()
lit = sum(1 for y in range(0, H // 2) for x in range(0, W // 2) if px[x, y] > 100)      # white text pixels in the top-left quadrant
log = open(w + '/serial.log', errors='replace').read()
ok = True
def check(c, msg):
    global ok
    print(("OK   · " if c else "FAIL · ") + msg); ok = ok and c
check("boot: multiboot2" in log, "the kernel booted through Multiboot2")
check(lit > 1500, "something is ON THE SCREEN (%d lit pixels in the top-left quadrant)" % lit)
if mode == "normal":
    check(("smp: %s of %s CPUs online" % (cpus, cpus)) in log, "%s CPU(s) online (ACPI MADT from the boot information)" % cpus)
    check("bench: done" in log and "\nC SYSRET" in log, "the benchmark ran to the end")
    check("the kernel's own measurements" in log and "portal round trip" in log.split("the kernel's own measurements")[-1], "the kernel early measurements are repeated at the end, under the result")
    check("core clock (before the root task)" in log and "core clock (after the benchmark)" in log, "the core clock is reported before and after the benchmark (or says it cannot be read)")
    check("fbcon:" in log and "early output worked" in log, "the framebuffer console came up EARLY (through the boot map), not only after paging")
elif mode == "nox2apic":
    check("this CPU has no x2APIC" in log and "PANIC" in log, "a CPU without x2APIC is reported (and the kernel stops), not a silent hang")
elif mode == "pitdead":
    check("ASSUMED" in log, "a dead PIT falls back to an ASSUMED rate (CPUID 0x16, or the default if the CPU does not report one) and says so")
    check("bench: done" in log, "...and the boot goes on to the end")
else:
    check("UNCALIBRATED" in log, "no timer and no CPUID rate: the default is announced as UNCALIBRATED")
    check("bench: done" in log, "...and the boot goes on to the end")
if not ok:
    print('--- tsc lines:', [l for l in log.splitlines() if l.startswith('tsc:')]); print('--- the last lines the kernel printed:'); print(''.join(log.splitlines(True)[-8:]))
sys.exit(0 if ok else 1)
P
