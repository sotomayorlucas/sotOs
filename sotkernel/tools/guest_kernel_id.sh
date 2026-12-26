#!/bin/bash
# Says which Linux guest kernel a run is about to boot, and fails if nobody pinned it.
#   guest_kernel_id.sh <bzImage> [<lock file>]
# Prints one line.  OK: the sum of the image is in guest-kernel.lock, with the name and the role it has there.  FAIL: it is
# not, or the lock cannot be read.  Exit status 0 or 1.  qemu_test.sh calls it before the Linux stages, so a batch log names
# the kernel its Linux lines are about; test_guest_kernel_id.sh is its test.
cd "$(dirname "$0")"
img=${1:?usage: guest_kernel_id.sh <bzImage> [<lock file>]}
lock=${2:-guest-kernel.lock}
[ -r "$img" ] || { echo "FAIL · Linux guest kernel: cannot read $img"; exit 1; }
[ -r "$lock" ] || { echo "FAIL · Linux guest kernel: cannot read the lock file $lock"; exit 1; }
sum=$(sha256sum "$img" | cut -d' ' -f1)
hit=$(awk -v s="$sum" '$1 == "sha256" && $2 == s { print $3 " " $4; exit }' "$lock")
if [ -z "$hit" ]; then
    echo "FAIL · Linux guest kernel: sha256 $sum is not in guest-kernel.lock; the Linux lines of this run are about a kernel nobody pinned"
    exit 1
fi
role=${hit%% *}; name=${hit#* }
case "$role" in
    stages)    echo "OK   · Linux guest kernel: $name (sha256 ${sum:0:16}…), the one guest-kernel.lock pins for the stages" ;;
    reference) echo "OK   · Linux guest kernel: $name (sha256 ${sum:0:16}…), a REFERENCE kernel of guest-kernel.lock, not the one the stages are pinned to" ;;
    *)         echo "FAIL · Linux guest kernel: $name has the role «$role» in guest-kernel.lock, which is neither stages nor reference"; exit 1 ;;
esac
