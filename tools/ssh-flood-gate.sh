#!/usr/bin/env bash
# sotOs · SSH input flow control: what happens when a client pushes MORE than the shell can read.
#
# Sends N bytes down an exec channel into `wc -c` in the honeypot.  Properties checked:
#   1. the connection is not ABORTED by a large packet (the AEAD decrypt scratch was 2560 bytes
#      while the server advertises 32 KiB packets: one full-size packet killed the session);
#   2. the client is not STALLED by flow control: the guest received every byte the client sent
#      (the server used to never send WINDOW_ADJUST, so a client that filled the 1 MiB window
#      waited forever);
#   3. input the shell has not read is REFUSED and logged (`SHELL_IN full`), never silently
#      overwritten in the 64 KiB ring.
# NOT checked, and known gaps: lossless delivery of a flood (refusal, not blocking backpressure),
# and stdin EOF reaching the guest command -- `wc -c` therefore never finishes and the client ends
# by timeout; a real sshd would return the count.  See memory ssh-session-drops.
# Usage: tools/ssh-flood-gate.sh [bytes]   (default 3 MiB)
set -uo pipefail
cd "$(dirname "$0")/.."
BYTES="${1:-3145728}"; PORT=18022
OUT=/tmp/ssh-flood.client; SER=/tmp/ssh-flood.serial; ASK=/tmp/ssh-flood-askpass.sh
test -f build/images/sotfs.img || { echo "[flood] build first"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[flood] BLOCKED · another qemu"; exit 2; fi
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
trap 'rm -f "$ASK"' EXIT
rm -f "$OUT"
( sleep 36
  head -c "$BYTES" /dev/zero | tr '\0' 'a' | \
    timeout 120 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
      ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no -o LogLevel=ERROR \
        root@127.0.0.1 'wc -c; echo FLOOD_DONE' > "$OUT" 2>&1
  echo "client rc=$?" >> "$OUT"
) &
DRV=$!
timeout 170 qemu-system-x86_64 -m 4096 -display none \
    -serial file:"$SER" -serial file:/tmp/ssh-flood.audit \
    -fw_cfg name=opt/sotos/egress,string=off -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > /dev/null 2>&1 &
QPID=$!
wait "$DRV" 2>/dev/null; kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null
fail=0; say() { if [ "$2" = 1 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }
echo "--- client output:"; cat "$OUT"; echo "---"
say "the connection was not aborted by a large packet" \
    "$(grep -aq 'ABORT' "$SER" && echo 0 || echo 1)"
rx=$(grep -aoE 'tcp-close\] FIN recv.*rx=[0-9]+' "$SER" | grep -aoE 'rx=[0-9]+' | tail -1 | cut -d= -f2)
echo "[flood] sent $BYTES · guest TCP received ${rx:-?} · refused-log lines: $(grep -ac 'SHELL_IN full' "$SER")"
say "the client was not stalled by flow control (guest received everything sent)" \
    "$([ "${rx:-0}" -ge "$BYTES" ] && echo 1 || echo 0)"
say "input past the ring was refused and logged, not silently lost" \
    "$(grep -aq 'SHELL_IN full' "$SER" && echo 1 || echo 0)"
exit $fail
