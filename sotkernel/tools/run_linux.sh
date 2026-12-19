#!/bin/bash
# Boots a Linux guest under the VM module (VMX on Intel, SVM on AMD), interactively: a busybox shell on the guest's serial console,
# which is this terminal.  `reboot -f` in the guest ends the run (there is no ACPI power-off); Ctrl-A X quits QEMU.  Needs nested virtualisation (kvm_intel nested=Y or kvm_amd nested=1).
#   LINUX=<bzImage>          e.g. Alpine's netboot vmlinuz-virt
#   BUSYBOX=<static busybox> e.g. busybox.static from Alpine's busybox-static package
# The initramfs is built here: /bin/busybox, its applets as links, and an /init that mounts /proc, /sys and /dev and starts a shell.
set -e
cd "$(dirname "$0")"
# Defaults: the kernel the automated stage uses (LINUX_BZIMAGE, as tools/night/night.env sets it) and the static busybox the repository
# already carries for its own tests.
[ -z "${LINUX:-}" ] && [ -z "${LINUX_BZIMAGE:-}" ] && [ -f ../../tools/night/night.env ] && . ../../tools/night/night.env
LINUX=${LINUX:-${LINUX_BZIMAGE:-}}
BUSYBOX=${BUSYBOX:-$(realpath ../../src/test/lucas_busybox/busybox-static.bin 2>/dev/null || true)}
: "${LINUX:?set LINUX=<bzImage> (or LINUX_BZIMAGE)}" "${BUSYBOX:?set BUSYBOX=<static busybox>}"
[ -r "$LINUX" ] || { echo "run_linux.sh: cannot read the kernel image $LINUX" >&2; exit 2; }
OUT=${OUT:-/tmp/sotk-run}
mkdir -p "$OUT"
python3 - "$BUSYBOX" "$OUT/initrd.cpio" <<'EOF'
import sys

ino = [1]
def entry(name, mode, data=b"", rdev=(0, 0)):
    ino[0] += 1
    nm = name.encode() + b"\0"
    hdr = "070701" + "".join("%08X" % v for v in (ino[0], mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(nm), 0))
    out = hdr.encode() + nm
    out += b"\0" * (-len(out) % 4)
    return out + data + b"\0" * (-len(data) % 4)

init = b"""#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
hostname sotvm
echo
echo "sotOs: a Linux guest on sotKernel's VM module -- $(uname -sr), $(grep -c ^processor /proc/cpuinfo) CPU"
echo "       try: grep -o -w 'hypervisor\\|svm\\|vmx' /proc/cpuinfo ; dmesg | grep -i -e tsc -e hpet ; reboot -f to end"
while :; do			# a session on the serial line, so ^C and job control work; init itself never exits
	setsid sh -c 'exec sh -i </dev/ttyS0 >/dev/ttyS0 2>&1'
done
"""
blob = entry(".", 0o040755)
for d in ("bin", "dev", "proc", "sys", "tmp"):
    blob += entry(d, 0o040755)
blob += entry("dev/console", 0o020600, rdev=(5, 1))
blob += entry("dev/kmsg", 0o020600, rdev=(1, 11))
blob += entry("bin/busybox", 0o100755, open(sys.argv[1], "rb").read())
blob += entry("init", 0o100755, init)
blob += entry("TRAILER!!!", 0)
blob += b"\0" * (-len(blob) % 512)
open(sys.argv[2], "wb").write(blob)
EOF
INITRD="$OUT/initrd.cpio" EPOCH="${EPOCH:-$(date +%s)}" bash build_vmm.sh "$LINUX" "$OUT/vmm.elf" >/dev/null	# the guest's clock starts now
SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh "$OUT/vmk.elf" -DROOT_WAIT_FOREVER >/dev/null
echo "booting: the kernel's own self-tests first, then the guest (Ctrl-A X quits)"
exec qemu-system-x86_64 -kernel "$OUT/vmk.elf" -initrd "$OUT/vmm.elf" -enable-kvm -cpu host -smp 1 -m 1024 \
  -display none -serial mon:stdio -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=4
