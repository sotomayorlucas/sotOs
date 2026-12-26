#!/bin/bash
# Test of guest_kernel_id.sh and of the shape of guest-kernel.lock.  Host only, no kernel image needed, seconds.
# Mutants: an image with one byte more than the pinned one, an empty lock, a missing lock and a role nobody defined must
# each FAIL; a lock with two kernels for the stages, or with a sum that is not 64 hex digits, is refused.
set -u
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0
ok() { echo "OK   · $1"; }
bad() { echo "FAIL · $1"; fail=1; }
head -c 4096 /dev/urandom > "$T/a.img"; cp "$T/a.img" "$T/b.img"; printf 'x' >> "$T/b.img"; head -c 4096 /dev/urandom > "$T/r.img"
sa=$(sha256sum "$T/a.img" | cut -d' ' -f1); sr=$(sha256sum "$T/r.img" | cut -d' ' -f1)
printf '# a comment\nsha256 %s stages a-kernel\nsha256 %s reference r-kernel\n' "$sa" "$sr" > "$T/lock"

out=$(bash ./guest_kernel_id.sh "$T/a.img" "$T/lock"); rc=$?
if [ $rc = 0 ] && echo "$out" | grep -q "^OK   · Linux guest kernel: a-kernel (sha256 ${sa:0:16}…), the one guest-kernel.lock pins for the stages"; then ok "the pinned kernel is named, with its sum"; else bad "the pinned kernel: rc $rc, «$out»"; fi
out=$(bash ./guest_kernel_id.sh "$T/r.img" "$T/lock"); rc=$?
if [ $rc = 0 ] && echo "$out" | grep -q "r-kernel .* a REFERENCE kernel"; then ok "a reference kernel is accepted and the line says it is not the one of the stages"; else bad "a reference kernel: rc $rc, «$out»"; fi
out=$(bash ./guest_kernel_id.sh "$T/b.img" "$T/lock"); rc=$?
if [ $rc = 1 ] && echo "$out" | grep -q "^FAIL · .* is not in guest-kernel.lock"; then ok "mutant (the pinned image with one byte more): refused"; else bad "mutant (one byte more): rc $rc, «$out»"; fi
: > "$T/empty"
out=$(bash ./guest_kernel_id.sh "$T/a.img" "$T/empty"); rc=$?
if [ $rc = 1 ] && echo "$out" | grep -q "is not in guest-kernel.lock"; then ok "mutant (an empty lock): refused"; else bad "mutant (an empty lock): rc $rc, «$out»"; fi
out=$(bash ./guest_kernel_id.sh "$T/a.img" "$T/nolock"); rc=$?
if [ $rc = 1 ] && echo "$out" | grep -q "cannot read the lock file"; then ok "mutant (no lock file): refused"; else bad "mutant (no lock file): rc $rc, «$out»"; fi
printf 'sha256 %s spare a-kernel\n' "$sa" > "$T/role"
out=$(bash ./guest_kernel_id.sh "$T/a.img" "$T/role"); rc=$?
if [ $rc = 1 ] && echo "$out" | grep -q "neither stages nor reference"; then ok "mutant (a role nobody defined): refused"; else bad "mutant (unknown role): rc $rc, «$out»"; fi

# the shape of a lock: every line that is not a comment is `sha256 <64 hex> <stages|reference> <name>`, and exactly one is for the stages
shape() { awk '!/^#/ && NF { if ($1 != "sha256" || $2 !~ /^[0-9a-f]{64}$/ || ($3 != "stages" && $3 != "reference") || NF != 4) bad = 1; if ($3 == "stages") n++ } END { exit !(bad == 0 && n == 1) }' "$1"; }
if shape guest-kernel.lock; then ok "guest-kernel.lock: every line is well formed and exactly one kernel is pinned for the stages ($(awk '!/^#/ && $3 == "stages" { print $4 }' guest-kernel.lock))"; else bad "guest-kernel.lock is malformed, or does not pin exactly one kernel for the stages"; fi
printf 'sha256 %s stages a\nsha256 %s stages b\n' "$sa" "$sr" > "$T/two"
if shape "$T/two"; then bad "mutant (two kernels pinned for the stages): accepted"; else ok "mutant (two kernels pinned for the stages): refused"; fi
printf 'sha256 %s stages a\n' "${sa:0:63}" > "$T/short"
if shape "$T/short"; then bad "mutant (a sum with 63 digits): accepted"; else ok "mutant (a sum with 63 digits): refused"; fi

# qemu_test.sh has to ask, on both sides (VMX and SVM), before it boots a Linux
n=$(grep -c 'bash guest_kernel_id.sh "\$LINUX_BZIMAGE" || fail=1' qemu_test.sh)
if [ "$n" = 2 ]; then ok "qemu_test.sh asks guest_kernel_id.sh before the Linux stages, on VMX and on SVM"; else bad "qemu_test.sh calls guest_kernel_id.sh $n times, wanted 2 (VMX and SVM)"; fi
exit $fail
