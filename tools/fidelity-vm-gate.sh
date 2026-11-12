#!/usr/bin/env bash
# sotOs · what a guest reads to learn "am I in a lab VM?", and whether the surfaces AGREE.  One SSH session into the honeypot (KVM, egress off):
#
#   never      no "QEMU", "OVMF", "EDK II", "SeaBIOS", "Bochs", "VirtualBox", "VMware", "52:54:00" and no all-zero UUID anywhere the guest reads
#   present    the DMI fields a real host has (vendor, product, serial, uuid, bios date), the NIC's sysfs address, /proc/partitions
#   agree      MAC: `ip link` == /sys/class/net/eth0/address == the IPv6 link-local's EUI-64;  disk: partitions == diskstats == /dev == mounts;
#              the dmesg command line == /proc/cmdline;  the DMI line in dmesg == /sys/class/dmi/id;  cpuinfo says "hypervisor" and dmesg says KVM
#
# The identity itself is src/lucas/hw_identity.h: this gate reads the values from there, so changing the story is one edit.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[vm-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
test -f build/images/sotfs.img || { echo "[vm-gate] build first: just build"; exit 2; }
hw() { sed -n "s/^#define $1[[:space:]]*\"\(.*\)\"/\1/p" src/lucas/hw_identity.h; }
MAC=$(hw HWID_MAC); LL6=$(hw HWID_LINKLOCAL6); VENDOR=$(hw HWID_SYS_VENDOR); PRODUCT=$(hw HWID_PRODUCT_NAME); BIOSDATE=$(hw HWID_BIOS_DATE); SERIAL=$(hw HWID_PRODUCT_SERIAL)

PORT=18022; SER=/tmp/vmgate.serial; OUT=/tmp/vmgate.client; ASK=/tmp/vmgate-askpass.sh
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
rm -f "$SER" "$OUT"
( sleep 40
  { sleep 3
    for c in \
      'echo ==DMI; for f in sys_vendor product_name product_version product_serial product_uuid bios_vendor bios_version bios_date board_vendor chassis_vendor; do echo "$f=$(cat /sys/class/dmi/id/$f 2>&1)"; done' \
      'echo ==NET; echo "sysfs=$(cat /sys/class/net/eth0/address 2>&1)"; ip link 2>&1 | grep ether; ip addr 2>&1 | grep inet6' \
      'echo ==DISK; cat /proc/partitions 2>&1; cat /proc/diskstats 2>&1 | cut -c1-24; grep " / " /proc/mounts; ls /dev/vda* 2>&1' \
      'echo ==BOOT; cat /proc/cmdline; dmesg 2>&1 | grep -E "Command line|DMI:|Hypervisor|virtio_net"' \
      'echo ==CPU; grep -c hypervisor /proc/cpuinfo; grep -m1 "model name" /proc/cpuinfo' \
      'echo ==BUS; ls /sys/bus/pci/devices | tr "\n" " "; echo; cat /sys/bus/pci/devices/0000:00:03.0/vendor /sys/bus/pci/devices/0000:00:04.0/vendor 2>&1; ls /sys/bus/virtio/devices | tr "\n" " "; echo; grep -c "^virtio" /proc/modules' \
      'echo ==SMBIOS; echo "ENTRY=$(od -An -tx1 -v /sys/firmware/dmi/tables/smbios_entry_point 2>&1 | tr -d " \n")"; echo "TABLE=$(od -An -tx1 -v /sys/firmware/dmi/tables/DMI 2>&1 | tr -d " \n")"' \
      'echo ==ALL; cat /sys/class/dmi/id/* 2>/dev/null; dmesg 2>&1; cat /proc/cpuinfo /proc/mounts /proc/cmdline 2>&1; ip link; ip addr' \
      'echo ==END'
    do printf '%s\n' "$c"; sleep 5; done
    printf 'exit\n'; sleep 2
  } | timeout 120 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force ssh -tt -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > "$OUT" 2>&1
) &
drv=$!
timeout 150 qemu-system-x86_64 -m 4096 -display none -serial file:"$SER" -serial file:/tmp/vmgate.audit -fw_cfg name=opt/sotos/egress,string=off -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > /dev/null 2>&1
wait $drv 2>/dev/null
T=/tmp/vmgate.txt; LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$OUT" > "$T"
# the part of the transcript after the last ==ALL marker is the dump of everything; the checks below use whole-file or per-section greps
fail=0
ok() { echo "PASS · $1"; }
no() { echo "FAIL · $1"; fail=1; }
has() { grep -aqF -- "$1" "$T"; }
sec() { awk -v s="==$1" '$0==s{f=1;next} /^==/{f=0} f' "$T"; }

# --- never: the text of the ALL dump, minus the echoed command lines themselves
ALL=$(awk '/^==ALL$/{f=1;next} /^==END/{f=0} f' "$T")
for pat in 'QEMU' 'OVMF' 'EDK II' 'Development Kit' 'SeaBIOS' 'Bochs' 'VirtualBox' 'VMware' '52:54:00' '00000000-0000-0000-0000-000000000000' '8259CL'; do
    if echo "$ALL" | grep -aqiF -- "$pat"; then no "the guest can read '$pat'"; else ok "nothing the guest reads contains '$pat'"; fi
done
[ -n "$ALL" ] || no "the dump of everything came back empty (the session did not run)"

# --- present
D=$(sec DMI)
for kv in "sys_vendor=$VENDOR" "product_name=$PRODUCT" "bios_date=$BIOSDATE" "product_serial=$SERIAL"; do
    echo "$D" | grep -aqF -- "$kv" && ok "DMI has $kv" || no "DMI lacks $kv"
done
echo "$D" | grep -aqE 'product_uuid=[0-9a-f]{8}-[0-9a-f]{4}-' && ok "DMI has a UUID" || no "DMI has no UUID"
sec NET | grep -aqF "sysfs=$MAC" && ok "/sys/class/net/eth0/address exists and is $MAC" || no "/sys/class/net/eth0/address is not $MAC"
sec DISK | grep -aq "vda3" && sec DISK | grep -aq "major minor" && ok "/proc/partitions exists and lists vda3" || no "/proc/partitions missing or without vda3"

# --- the buses: /proc/modules says virtio drivers are loaded, so the buses they drive must exist and agree with dmesg
B=$(sec BUS)
echo "$B" | grep -aq '0000:00:04.0' && ok "/sys/bus/pci/devices lists the machine's devices" || no "/sys/bus/pci/devices is missing or empty"
[ "$(echo "$B" | grep -ac '^0x1af4')" -ge 2 ] && ok "...the disk and the NIC are virtio devices (vendor 0x1af4), as cpuinfo and dmesg say" || no "the virtio PCI devices are not there"
echo "$B" | grep -aq 'virtio0 virtio1' && ok "/sys/bus/virtio/devices lists the same devices dmesg named" || no "/sys/bus/virtio is missing or does not match dmesg"
echo "$B" | grep -aqE '^[1-9]' && ok "...and /proc/modules declares the virtio drivers that drive them" || no "/proc/modules has no virtio driver while the bus exists"
sec BOOT | grep -aq 'virtio_net virtio0' && ok "dmesg's virtio numbering matches /sys/bus/virtio" || no "dmesg and /sys/bus/virtio disagree on the device numbers"

# --- the SMBIOS the guest serves: run the HOST's real dmidecode over the guest's own bytes
if command -v dmidecode >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    SM=$(sec SMBIOS)
    python3 - "$SM" <<'P' > /tmp/vmgate.dump 2>/dev/null
import sys, re
t = sys.argv[1]
e = re.search(r'ENTRY=([0-9a-f]+)', t); d = re.search(r'TABLE=([0-9a-f]+)', t)
if not e or not d: sys.exit(1)
ep = bytearray(bytes.fromhex(e.group(1))); tb = bytes.fromhex(d.group(1))
ep[16:24] = (0x20).to_bytes(8, 'little'); ep[5] = 0; ep[5] = (-sum(ep)) & 0xFF   # the table sits at 0x20 in the dump file
sys.stdout.buffer.write(bytes(ep) + b'\0' * (0x20 - len(ep)) + tb)
P
    DM=$(dmidecode --from-dump /tmp/vmgate.dump 2>&1)
    echo "$DM" | grep -aqF "Product Name: $PRODUCT" && ok "a real dmidecode over the guest's table says Product Name: $PRODUCT" || no "dmidecode over the guest's table does not show the product"
    echo "$DM" | grep -aqF "Manufacturer: $VENDOR" && ok "...and Manufacturer: $VENDOR" || no "dmidecode does not show the manufacturer"
    echo "$DM" | grep -aqE "UUID: [0-9a-f]{8}-" && ok "...a UUID" || no "dmidecode shows no UUID"
    # «Unknown» en los campos de un MODULO de memoria (velocidad, voltajes) es lo que un huesped de KVM real informa: la VM no tiene
    # SPD.  Fuera de esos campos, un «unknown» sigue siendo una queja sobre la tabla.  Y «Error Correction Type» / «Error Information
    # Handle» son NOMBRES de campo de los tipos 16 y 17, no errores.
    echo "$DM" | grep -avE '^\s*(Speed|Configured Memory Speed|Minimum Voltage|Maximum Voltage|Configured Voltage): Unknown$' \
        | grep -avE '^\s*(Error Correction Type|Error Information Handle): ' \
        | grep -aqiE "qemu|ovmf|invalid|unknown|error" && no "dmidecode output names QEMU or reports a malformed table" || ok "...nothing that names QEMU, no complaints about the table"
    echo "$DM" | grep -aqE "^\s*Size: [0-9]+ [MG]B" && ok "...and the memory module the persona's RAM is made of (SMBIOS 17)" || no "dmidecode lists no memory module"
    echo "$DM" | grep -aqE "Signature: .*Family 6, Model 85" && ok "...a processor ID that matches the CPU the persona claims (family 6 model 85)" || no "the processor ID is not the persona's CPU"
else
    echo "SKIP · dmidecode or python3 not on the host: the SMBIOS bytes were not checked"
fi
rm -f /tmp/vmgate.dump

# --- agree
sec NET | grep -aqF "link/ether $MAC" && ok "ip link shows the same MAC as sysfs" || no "ip link and sysfs disagree on the MAC"
sec NET | grep -aqF "inet6 $LL6/" && ok "the IPv6 link-local is the EUI-64 of that MAC" || no "the IPv6 link-local does not match the MAC"
CMD=$(sec BOOT | grep -a '^BOOT_IMAGE' | head -1)
[ -n "$CMD" ] && sec BOOT | grep -aqF "Command line: $CMD" && ok "dmesg's command line is /proc/cmdline" || no "dmesg and /proc/cmdline disagree"
sec BOOT | grep -aqF "DMI: $VENDOR $PRODUCT, BIOS" && ok "dmesg's DMI line names the same machine as /sys/class/dmi/id" || no "dmesg's DMI line differs from /sys/class/dmi/id"
sec BOOT | grep -aqF "Hypervisor detected: KVM" && ok "dmesg says KVM" || no "dmesg does not mention the hypervisor"
sec CPU | grep -aq '^[1-9]' && ok "cpuinfo says hypervisor (a VM: coherent with dmesg)" || no "cpuinfo has no hypervisor flag"
# The MODEL, which this gate collected and never checked.  It has to be the one the identity declares (HWID_CPU_MODEL), because the
# SMBIOS table and the CPUID brand string now answer with that same name: three surfaces, one processor.
sec CPU | grep -aq 'Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz' && ok "...and the processor it names is the identity's, not the host's" || no "cpuinfo names another processor: $(sec CPU | grep -a 'model name' | head -1)"
sec DISK | grep -aq "vda3" && sec DISK | grep -aq " vda3 " && ok "diskstats and /proc/partitions both list vda3" || no "the disk layout differs between diskstats and partitions"
sec DISK | grep -aq "/dev/vda3 / " && ok "the root is vda3 in mounts too" || no "mounts do not say root is vda3"
sec DISK | grep -aq "^/dev/vda3" && ok "/dev/vda3 exists" || no "/dev/vda3 does not exist"
# the CPU the persona's processes see must tell the same story as the other surfaces: a VM persona is a KVM guest for CPUID too
LC_ALL=C grep -aq 'cpu profile .* slot [0-9]* .* the machine as it is' "$SER" && ok "the Linux box's processes see the machine as it is (CPUID shows the KVM hypervisor, like cpuinfo and dmesg say)" || no "the Linux box does not run with the 'machine as it is' CPU profile"
LC_ALL=C grep -aq 'cpu profile .* slot [0-9]* .* no hypervisor' "$SER" && no "a Linux box was given the 'no hypervisor' profile, against its own cpuinfo/dmesg" || ok "no Linux box hides the hypervisor from CPUID while its persona says KVM"
rm -f "$ASK" /tmp/vmgate.audit
exit $fail
