#!/bin/bash
# make_target_disk.sh [IMG] -- a 24 GiB sparse GPT disk with the layout Windows Setup wants, formatted on the host: a 100 MiB FAT32 EFI
# system partition, a 16 MiB MSR and an NTFS partition for the rest.  Setup then only has to pick the NTFS partition and copy files:
# its own partitioning and formatting did not complete on the VMM's AHCI disk (see docs/tcb-budget.md).
# Run the VM with DISK=<IMG>; after each reboot Windows asks for, run it again (ISO=<empty file>) until it stops asking.
set -e
IMG=${1:-/home/lucas/sotOs/media/premade.img}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
rm -f "$IMG"; truncate -s 24G "$IMG"
sgdisk -o -n1:2048:+100M -t1:EF00 -c1:"EFI system partition" -n2:0:+16M -t2:0C01 -c2:"Microsoft reserved partition" -n3:0:0 -t3:0700 -c3:"Basic data partition" "$IMG" >/dev/null
read S1 Z1 S3 Z3 < <(sfdisk -d "$IMG" | awk '/img1 :/{gsub(",","");print $4,$6} /img3 :/{gsub(",","");print $4,$6}' | tr '\n' ' ')
truncate -s $((Z1*512)) "$T/esp"; mkfs.fat -F32 -n SYSTEM "$T/esp" >/dev/null
dd if="$T/esp" of="$IMG" bs=512 seek=$S1 conv=notrunc,sparse 2>/dev/null
truncate -s $((Z3*512)) "$T/ntfs"; mkntfs -F -Q -L Windows -s 512 -p $S3 "$T/ntfs" >/dev/null 2>&1
dd if="$T/ntfs" of="$IMG" bs=1M seek=$((S3*512/1048576)) conv=notrunc,sparse 2>/dev/null
echo "$IMG ready"
