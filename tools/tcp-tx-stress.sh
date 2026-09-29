#!/usr/bin/env bash
# sotOs · TCP transmit stress: does every segment the guest sequences actually leave it?
#
# Types long lines into the honeypot shell. The guest echoes each character as its
# own 36-byte TCP segment, so a 900-character line is 900 short segments in a burst —
# far more transmit pressure than the ~550 segments of a normal session, in which the bug
# this hunts shows up about once (and only sometimes fatally).
#
# The bug: the guest's virtio-net driver reuses ONE transmit buffer and ONE descriptor for
# every frame and never checks that the device consumed the previous one. When the device
# runs its transmit queue late, two kicks read the same descriptor after the second frame
# overwrote the first: frame A never leaves, frame B leaves twice ~10 µs apart. TCP cannot
# recover (it retransmits only the last segment), so the client asks for A until the retransmit
# cap resets the connection: an SSH session "closed by remote host" in the middle of a line.
#
# Captures the guest NIC and reports holes / back-to-back duplicates in the sequence space
# (tools/pcap_tcp_gaps.py). A clean run is the evidence that the fix works; a run that
# reproduces the bug is the evidence that this test can see it.
#
# NOTE on line length: the honeypot's SSH server silently DROPS any channel-data packet
# larger than 1024 bytes (ssh_transport.c) while advertising a 32 KiB maximum, so a single
# long line typed at once never reaches the shell at all — this test's first version sent
# 1500-character lines and saw nothing, not even an echo. Each line is therefore kept under
# that limit; the limit itself is a separate finding, not something this test works around.
#
# Usage: [STRESS_HOST_LOAD=1] tools/tcp-tx-stress.sh [lines] [chars]   (default 12 × 900)
set -uo pipefail
cd "$(dirname "$0")/.."

LINES="${1:-12}"; CHARS="${2:-900}"
PORT=18022
PCAP=/tmp/tx-stress.pcap
CLI=/tmp/tx-stress.client
ASK=/tmp/tx-stress-askpass.sh
test -f build/images/sotfs.img || { echo "[stress] build first: just build"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[stress] BLOCKED · another qemu holds the image lock"; exit 2
fi
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
LOADPIDS=()
trap 'rm -f "$ASK"; [ ${#LOADPIDS[@]} -gt 0 ] && kill "${LOADPIDS[@]}" 2>/dev/null' EXIT
rm -f "$PCAP" "$CLI"

# STRESS_HOST_LOAD=1 starves the host CPU while the test runs. The bug is about the DEVICE
# (QEMU) being late to process the guest's transmit queue, and that depends on how busy the
# host is far more than on how much traffic the guest sends: on an idle host a steady stream
# of ~11000 segments produced no event at all. One busy loop per core, bounded by `timeout`
# so a forgotten test cannot leave the machine pinned.
if [ "${STRESS_HOST_LOAD:-0}" = 1 ]; then
    for _ in $(seq "$(nproc)"); do
        timeout 500 sh -c 'while :; do :; done' & LOADPIDS+=($!)
    done
    echo "[stress] host under load: $(nproc) busy loops"
fi

# a payload of distinct characters, so a lost or repeated segment cannot hide in a run of a's
PAYLOAD=$(python3 -c "import string;s=(string.ascii_letters+string.digits)*40;print(s[:$CHARS])")

prompt_count() {
    LC_ALL=C sed 's/\r//g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$CLI" 2>/dev/null \
        | grep -acE '^[A-Za-z0-9._-]+:[/~][^[:space:]]*# '
}
drive() {
    local sent=0 t
    for i in $(seq 1 "$LINES"); do
        sent=$((sent + 1)); t=0
        while [ "$(prompt_count)" -lt "$sent" ]; do            # wait for the shell, not the clock
            sleep 1; t=$((t + 1)); [ "$t" -ge 60 ] && exit 0   # a dropped session ends the driver
        done
        sleep 0.3
        printf 'echo %s\n' "$PAYLOAD"
    done
    t=0; while [ "$(prompt_count)" -le "$LINES" ]; do sleep 1; t=$((t + 1)); [ "$t" -ge 60 ] && break; done
    printf 'exit\n'; sleep 2
}

echo "[stress] $LINES lines × $CHARS chars · capturing the guest NIC → $PCAP"
( sleep 36
  drive | timeout 300 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
      ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > "$CLI" 2>&1
) &
DRV=$!
timeout 400 qemu-system-x86_64 -m 4096 -display none \
    -serial file:/tmp/tx-stress.serial -serial file:/tmp/tx-stress.audit \
    -object "filter-dump,id=f0,netdev=net0,file=$PCAP" \
    -fw_cfg name=opt/sotos/egress,string=off -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > /dev/null 2>&1 &
QPID=$!
wait "$DRV" 2>/dev/null
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null

echo ""
LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$CLI" > "$CLI.txt"
done_lines=$(grep -c "^${PAYLOAD:0:24}" "$CLI.txt")
echo "[stress] the client saw $done_lines/$LINES echoed results · session $(grep -q 'closed by remote host' "$CLI.txt" && echo 'DROPPED by the server' || echo 'stayed up')"
echo ""
python3 tools/pcap_tcp_gaps.py "$PCAP"
