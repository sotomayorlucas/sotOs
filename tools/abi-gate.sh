#!/usr/bin/env bash
# sotOs · Linux-ABI regression gate.
#
# Boots the interactive (virtio-gpu + keyboard) config headless with a QMP
# socket, types a battery of Linux-ABI-exercising commands into the bbsh canary
# shell over the virtio-keyboard, and asserts the deception-ABI invariants:
#   Tier 1 · file mutations fire [abi] handlers (mkdir/chmod/symlink)
#   Tier 3 · dangerous syscalls are captured ([abi-capture] mount/chroot)
#   Tier 4 · /proc recon reads return the response_profile (cmdline)
#   ZERO ENOSYS for the implemented syscalls (the honeypot's biggest tell)
#
# Every functional check is HARD.  The gate previously degraded them all to
# WARN via a `${3:-soft}` default and greped for ENOSYS on syscalls that were
# already implemented, so it reported PASS on a zero-byte serial log.  There is
# now a boot-liveness precondition, the probe exit code is checked, and the
# ENOSYS test is inverted to fail on anything outside the documented set.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[abi-gate] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[abi-gate] missing $t · run 'just build'"; exit 2; }; done

SLOG=/tmp/sotos-abi-serial.log
SOCK=/tmp/sotos-abi-qmp.sock
rm -f "$SLOG" "$SOCK"

timeout 220 qemu-system-x86_64 -m 4096 -display none -vga none -serial "file:$SLOG" \
    -qmp "unix:$SOCK,server,nowait" -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci </dev/null >/dev/null 2>&1 &
QPID=$!

python3 tools/abi-shell-probe.py "$SOCK" "$SLOG" \
    "mkdir /tmp/.hax" "chmod 755 /etc/hostname" "ln -s /a /b" \
    "mount -t tmpfs t /mnt" "chroot /tmp" "cat /proc/cmdline" >/dev/null 2>&1
probe_rc=$?

kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }
fail=0; warn=0
echo "=== LINUX-ABI gate ==="

# ---------------------------------------------------------------------------
# PRECONDITION · the guest must have actually booted.
#
# Without this the whole gate passes on an EMPTY log, which is not a
# hypothetical: `-serial file:$SLOG` creates the file the moment QEMU launches,
# so a boot that dies instantly leaves a zero-byte log in which every pattern
# below is absent — and absence was what the checks rewarded.  Verified by
# running the old assertion block against /dev/null: two WARNs, two PASSes,
# exit 0.
#
# These two markers are printed by the guest well into boot and cannot appear
# unless orch is live, so they cannot be satisfied by silence.
# ---------------------------------------------------------------------------
if [ ! -s "$SLOG" ]; then
    echo "FAIL · serial log is empty · the guest never booted"
    echo "=== LINUX-ABI: FAIL ==="; exit 1
fi
for marker in 'orch\] alive' 'sotbox'; do
    if [ "$(sg "$marker")" -lt 1 ]; then
        echo "FAIL · boot liveness marker missing: $marker"
        echo "=== LINUX-ABI: FAIL ==="; exit 1
    fi
done
echo "PASS · boot liveness (serial log has $(wc -l < "$SLOG") lines)"

if [ "$probe_rc" -ne 0 ]; then
    echo "FAIL · abi-shell-probe.py exited $probe_rc"; fail=1
else
    echo "PASS · probe completed"
fi

chk(){ # chk <desc> <pattern> <hard|soft>
    if [ "$(sg "$2")" -ge 1 ]; then echo "PASS · $1";
    elif [ "${3:-hard}" = hard ]; then echo "FAIL · $1"; fail=1;
    else echo "WARN · $1 (keystroke may have dropped)"; warn=1; fi; }

# These are now HARD.  They used to be called with two arguments, which the
# `${3:-soft}` default turned into WARNs — so the six checks that actually
# exercise the ABI could not fail the gate.  The default is now `hard`, so a
# future two-argument call is strict rather than silently advisory.
chk "Tier 1 · mkdir handler fired"       "\[abi\] mkdir"              hard
chk "Tier 1 · chmod handler fired"       "\[abi\] chmod"              hard
chk "Tier 1 · symlink handler fired"     "\[abi\] symlink"            hard
chk "Tier 3 · mount captured (-EPERM)"   "\[abi-capture\] mount"      hard
chk "Tier 3 · chroot captured (-EPERM)"  "\[abi-capture\] chroot"     hard
# BOOT_IMAGE=vmlinuz-lts, not /boot/vmlinuz.  The persona is Alpine, and Alpine
# names its kernel vmlinuz-lts with no /boot prefix in the command line; the
# Debian-shaped /boot/vmlinuz this used to assert would be a tell on an Alpine
# box.  src/lucas/backends_proc.c and backends_static.c have said vmlinuz-lts
# since v1.5.0 and agree with each other; only this assertion lagged, and it
# failed the gate against a product that had got MORE accurate.
chk "Tier 4 · /proc/cmdline response_profile" "BOOT_IMAGE=vmlinuz-lts" hard

# ---------------------------------------------------------------------------
# ZERO ENOSYS · inverted so it can actually fire.
#
# This used to grep for `ENOSYS sysno=(58|76|82|...)` — a hardcoded alternation
# of 28 numbers that are all IMPLEMENTED.  An implemented syscall never reaches
# the ENOSYS stub, so the pattern could not match, and the check reported PASS
# unconditionally.  It was checking that the syscalls which cannot fail did not
# fail.
#
# The `[lucas] ENOSYS sysno=N` line is printed by exactly one place: sys_enosys,
# the dispatch-table default (lucas/dispatch.c).  In-handler `return -ENOSYS`
# cases (statx AT_EMPTY_PATH, file-backed mmap, unknown futex op) do not print
# it.  So the line appears if and only if N is NOT in the dispatch table.
#
# The gate therefore fails on ANY sysno that is not in the deliberately-unhandled
# set documented at src/lucas/handlers_abi.c:550-552 — "statx/waitid/recvmmsg/
# timerfd/signalfd/inotify deliberately stay ENOSYS: libc falls back and an
# inert timerfd/inotify fd would risk hanging a poll loop".  statx is absent
# from this list on purpose: it IS dispatched, so it never reaches the stub.
# ---------------------------------------------------------------------------
DELIBERATE_ENOSYS="127 128 130 247 254 255 283 286 287 289 294 299"
seen=$(LC_ALL=C grep -aoE "ENOSYS sysno=[0-9]+" "$SLOG" | sed 's/.*=//' | sort -un)
unexpected=""
for n in $seen; do
    case " $DELIBERATE_ENOSYS " in
        *" $n "*) ;;                      # documented, allowed
        *) unexpected="$unexpected $n" ;;
    esac
done
if [ -z "$unexpected" ]; then
    echo "PASS · no ENOSYS outside the documented set (saw:${seen:-none})"
else
    echo "FAIL · ENOSYS for syscalls that should be implemented:$unexpected"; fail=1
fi

[ "$(sg 'Invocation of invalid cap')" -eq 0 ] && [ "$(sg 'root server abort')" -eq 0 ] && [ "$(sg 'PANIC: \|-> thread [0-9]* ended')" -eq 0 ] \
    && echo "PASS · no cap fault / abort" || { echo "FAIL · fault/abort"; fail=1; }

echo "=== $( [ $fail -eq 0 ] && echo 'LINUX-ABI: PASS' || echo 'LINUX-ABI: FAIL' )$( [ $warn -ne 0 ] && echo ' (with WARNs)') ==="
echo "(serial: $SLOG)"
exit $fail
