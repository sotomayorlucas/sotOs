#!/usr/bin/env bash
# sotOs · when an SSH session is killed, does the log say why?
#
# WHY THIS EXISTS.  known-gaps §5n.  ssh_transport.c had 48 places that set
# c->aborted and not one of them printed. After that, consume() returns 0 for
# every frame, so the connection goes permanently mute — the session simply
# stops. An operator could not tell a client disconnect from a crypto mismatch
# from a malformed packet from a bug in sotOs.
#
# That is a hole in the record. A honeypot's product is the account of what an
# attacker did; "the session ended, cause unknown" is a missing page.
#
# WHAT IT ASSERTS, and the second half is the one that protects the product:
#
#   SPEAKS  · a deliberately malformed SSH connection produces an
#             `[ssh] conn=N ABORT · <reason> · ssh_transport.c:<line>` on the
#             console, naming BOTH what failed and where.
#   QUIET   · a NORMAL session that logs in, runs a command and exits produces
#             NO abort line at all. 48 new print sites on the hot path is a way
#             to make every healthy session noisy — and serial output here is a
#             real VM-exit, which this project already treats as a timing tell.
#             A gate that only checked the first half would happily bless a
#             build that logs an abort per connection.
#
# The malformed client is deliberately crude: connect, send a plausible ID line,
# then send bytes that cannot be a valid SSH packet. Which specific reason fires
# is not asserted — the point is that SOME reason is named, with a line number.
# Pinning the exact string would make this gate fail every time someone improves
# a message, which is the opposite of what it is for.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18142}
OUT=${OUT:-$HOME/sotOs-gate-logs/ssh-abort-log}
SLOG=$OUT/serial.log
PASSWD=${PASSWD:-hunter2}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[ssh-abort] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[ssh-abort] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
  . build/images/PROVENANCE 2>/dev/null
  echo "[ssh-abort] images built from ${short:-?} (dirty=${dirty:-?})"
fi

echo "[ssh-abort] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[ssh-abort] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

# ---- half 1 · a HEALTHY session first, so the quiet assertion is about a
#      session that demonstrably worked rather than one that never happened.
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"
( sleep 3; printf 'echo ABORTGATE-healthy\n'; sleep 10; printf 'exit\n'; sleep 2 ) | \
  timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 \
  2>/dev/null > "$OUT/healthy.log"

healthy_ok=0
grep -qa 'ABORTGATE-healthy' "$OUT/healthy.log" && healthy_ok=1
aborts_after_healthy=$(LC_ALL=C grep -ac 'ABORT ·' "$SLOG")

# ---- half 2 · now break one on purpose.
python3 - "$PORT" <<'PY' > "$OUT/malformed.log" 2>&1
import socket, sys, time
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=10)
try:
    s.settimeout(6)
    try: print('banner:', s.recv(256)[:64])
    except Exception as e: print('no banner:', e)
    # A plausible identification line, then bytes that cannot be a valid packet:
    # a packet_length of 0xFFFFFFFF is beyond anything the reassembler accepts.
    s.sendall(b'SSH-2.0-sotOsAbortProbe\r\n')
    time.sleep(0.5)
    s.sendall(b'\xff\xff\xff\xff' + b'\x00' * 64)
    time.sleep(2)
    try: print('after:', s.recv(256)[:64])
    except Exception as e: print('closed:', e)
finally:
    s.close()
PY
sleep 4

echo
echo "=== abort lines on the console ==="
LC_ALL=C grep -a 'ABORT ·' "$SLOG" | head -6
echo

if [ "$healthy_ok" -ne 1 ]; then
  echo "INCONCLUSIVE · the healthy session never echoed its marker, so 'quiet on a"
  echo "               good session' would be a claim about a session that did not"
  echo "               happen."
  exit 2
fi
echo "  healthy session ran (marker echoed)"

fail=0
if [ "$aborts_after_healthy" -ne 0 ]; then
  echo "FAIL · $aborts_after_healthy abort line(s) logged during a HEALTHY session."
  echo "       48 new prints on the hot path must stay silent when nothing is wrong."
  fail=1
else
  echo "  quiet   · no abort line during the healthy session"
fi

n=$(LC_ALL=C grep -ac 'ABORT ·' "$SLOG")
if [ "$n" -lt 1 ]; then
  echo "FAIL · the malformed connection produced NO abort line. Either it did not"
  echo "       reach an abort site, or the site it reached is still silent."
  fail=1
else
  line=$(LC_ALL=C grep -a 'ABORT ·' "$SLOG" | head -1)
  echo "  speaks  · $line"
  case "$line" in
    *ssh_transport.c:*) echo "            carries a source line" ;;
    *) echo "FAIL · abort line has no ssh_transport.c:<line> — the WHERE is missing"; fail=1 ;;
  esac
fi

[ "$fail" -eq 0 ] && { echo "PASS · aborts name a reason and a line, and healthy sessions stay quiet"; exit 0; }
exit 1
