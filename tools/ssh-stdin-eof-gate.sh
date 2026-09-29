#!/usr/bin/env bash
# sotOs · does the client's stdin EOF reach the command on the honeypot?
#
# On a real sshd `printf hi | ssh host wc -c` prints 2 and returns, because CHANNEL_EOF closes the
# remote command's stdin.  The honeypot used to ignore CHANNEL_EOF (and could not signal it: the
# SHELL_IN ring had no end-of-stream), so the command waited forever: a very common attacker idiom
# (`ssh host 'bash -s' < script`, `cat f | ssh host 'cat > x'`) hung, which is a tell.
#
# Checks, each on its own exec session in ONE boot:
#   1. `printf 'hello\n' | ssh host wc -c`   -> 6, and ssh returns
#   2. `printf 'a\nb\nc\n' | ssh host cat`    -> the three lines back, and ssh returns
#   3. the interactive shell still works after both (a pty session, `echo ALIVE`)
# Usage: tools/ssh-stdin-eof-gate.sh
set -uo pipefail
cd "$(dirname "$0")/.."
PORT=18022; ASK=/tmp/ssh-eof-askpass.sh; SER=/tmp/ssh-eof.serial
O1=/tmp/ssh-eof.1; O2=/tmp/ssh-eof.2; O3=/tmp/ssh-eof.3
test -f build/images/sotfs.img || { echo "[eof] build first"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[eof] BLOCKED · another qemu"; exit 2; fi
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"
trap 'rm -f "$ASK"' EXIT
rm -f "$O1" "$O2" "$O3"
SSHO=(-p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
      -o PreferredAuthentications=password -o PubkeyAuthentication=no -o LogLevel=ERROR)
run() { SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force timeout "$1" ssh "${SSHO[@]}" root@127.0.0.1 "$2"; }
( sleep 36
  printf 'a\nb\nc\n' | run 40 'cat'    > "$O2" 2>&1; echo "rc=$?" >> "$O2"
  printf 'hello\n'   | run 40 'wc -c'  > "$O1" 2>&1; echo "rc=$?" >> "$O1"
  ( sleep 4; printf 'echo ALIVE_$((6*7))\n'; sleep 4; printf 'exit\n'; sleep 2 ) | \
    SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force timeout 40 ssh -tt "${SSHO[@]}" root@127.0.0.1 > "$O3" 2>&1
) &
DRV=$!
timeout 200 qemu-system-x86_64 -m 4096 -display none \
    -serial file:"$SER" -serial file:/tmp/ssh-eof.audit \
    -fw_cfg name=opt/sotos/egress,string=off -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > /dev/null 2>&1 &
QPID=$!
wait "$DRV" 2>/dev/null; kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null
fail=0; say() { if [ "$2" = 1 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }
clean() { LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$1"; }
echo "--- wc -c:"; cat "$O1"; echo "--- cat:"; cat "$O2"
say "wc -c counted the piped bytes and ssh returned (rc=0)" \
    "$(clean "$O1" | grep -qx '6' && clean "$O1" | grep -qx 'rc=0' && echo 1 || echo 0)"
say "cat echoed the piped lines and ssh returned (rc=0)" \
    "$(clean "$O2" | grep -qx 'a' && clean "$O2" | grep -qx 'c' && clean "$O2" | grep -qx 'rc=0' && echo 1 || echo 0)"
say "the interactive shell still works afterwards" \
    "$(clean "$O3" | grep -q 'ALIVE_42' && echo 1 || echo 0)"
exit $fail
