#!/usr/bin/env bash
# sotOs · does the TCP retransmit path execute, and does it pace at 1 s?
#
# WHY THIS EXISTS.  The retransmit repair has been in the tree since 6c061d0 and
# had never been observed running.  A loopback QEMU link does not lose packets,
# so every passing run proved nothing about it -- the code was correct by
# inspection and unexercised in fact.  Two attempts to observe it failed, and
# both failures were in the observing, not the code:
#
#   · the first blamed orch being parked, and recorded that as the diagnosis.
#     It was wrong.  orch_fault_loop uses seL4_NBRecv and calls tcp_timer_tick()
#     on every pass, including while a session is idle.
#   · the second built its idle window on `sleep 10`, and nanosleep was a stub
#     that returned 0 immediately.  There was never an idle window to observe.
#
# WHAT IT MEASURES.  Two things a "did it run" grep cannot separate:
#
#   EXECUTION · the deaf window (SotOsTcpDropAckNth ticks) outlasts
#     TCP_RETX_TICKS, so silence has to reach the timer.  [tcp-timer] retx lines
#     are the path running.  Then the window ends and the connection must
#     recover -- a retransmit that wedges the session is not a working one.
#
#   PACING · the serial stream is timestamped by the HOST, so the interval
#     between consecutive retransmits is measured in real seconds from outside
#     the box.  This is the part that catches a tick which is not a millisecond:
#     the gate on the cycle count assumed a 2.4 GHz TSC, so on a 2.995 GHz host
#     the "1 s" retransmit interval was 0.80 s while every comment said one
#     second.  Counting log lines can never see that; timing them can.
#
# NEEDS AN INSTRUMENTED BUILD -- it refuses to guess:
#     cd build && cmake -DSotOsTcpDropAckNth=3000 .. && cd .. && just build
#     bash tools/tcp-retx-gate.sh
#     cd build && cmake -USotOsTcpDropAckNth .. && cd .. && just build   # restore
#
# Exit: 0 PASS · 1 FAIL · 2 needs an instrumented build · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18125}
SLOG=/tmp/tcp-retx-serial.log
CLOG=/tmp/tcp-retx-client.log
# The instrument's deaf window, in ticks; must match the build's define.
DEAF_MS=${DEAF_MS:-3000}
# TCP_RETX_TICKS in src/sotnet/tcp_timer.c, as real seconds.
EXPECT_S=${EXPECT_S:-1.0}
TOL=${TOL:-0.35}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[retx] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[retx] missing $t"; exit 2; }; done
if ! grep -q '^SotOsTcpDropAckNth:STRING=[0-9]' build/CMakeCache.txt 2>/dev/null; then
  echo "[retx] this gate needs an instrumented build:"
  echo "       cd build && cmake -DSotOsTcpDropAckNth=${DEAF_MS} .. && cd .. && just build"
  exit 2
fi
rm -f "$SLOG" "$CLOG"

echo "[retx] booting (ACK-drop instrument active)..."
# Timestamp the serial stream on the host.  The guest's own clock is the thing
# under test, so it cannot also be the reference.
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null 2>&1 | \
  python3 -u -c 'import sys,time
for l in sys.stdin.buffer:
    sys.stdout.write("%.3f %s" % (time.time(), l.decode("utf-8","replace")))' > "$SLOG" &
trap 'pkill -f "hostfwd=tcp::'"${PORT}"'-:22" 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[retx] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
# `seq` leaves unACKed bytes in the connection's tx cache; the sleep is the idle
# window the timer needs -- a real one, since nanosleep actually parks now.
( sleep 3
  printf 'seq 1 400\n';            sleep 6
  printf 'sleep 25; echo AWAKE\n'; sleep 40
  printf 'echo ALIVE\n';           sleep 5
  printf 'exit\n'; sleep 3 ) | \
  timeout 130 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 > "$CLOG" 2>/dev/null

echo
LC_ALL=C grep -a 'clock: TSC' "$SLOG" | head -1
echo "=== instrument ==="
LC_ALL=C grep -a '\[tcp-test\]' "$SLOG" | head -8
echo "=== retransmits ==="
LC_ALL=C grep -a '\[tcp-timer\]' "$SLOG" | head -12
echo

alive=$(LC_ALL=C grep -ac 'ALIVE' "$CLOG")
EXPECT_S="$EXPECT_S" TOL="$TOL" ALIVE="$alive" python3 - "$SLOG" <<'PY'
import os, re, sys
armed, retx = 0, []
for ln in open(sys.argv[1], errors='replace'):
    m = re.match(r'^(\d+\.\d+) ', ln)
    if not m: continue
    ts, body = float(m.group(1)), ln[m.end():]
    if 'tcp-test] conn deaf' in body: armed += 1
    if 'tcp-timer] retx conn=' in body: retx.append(ts)

exp = float(os.environ['EXPECT_S']); tol = float(os.environ['TOL'])
alive = int(os.environ['ALIVE'])
print('instrument armed     : %d' % armed)
print('retransmits executed : %d' % len(retx))

fail = 0
if armed < 1:
    print('FAIL · instrument never armed (no connection had unACKed data)'); fail = 1
if not retx:
    print('FAIL · the retransmit path did not execute'); fail = 1
else:
    print('PASS · the retransmit path executed')

gaps = [b - a for a, b in zip(retx, retx[1:])]
if gaps:
    print()
    print('intervals between consecutive retransmits, measured by the host:')
    for i, g in enumerate(gaps, 1):
        print('   %d -> %d : %.3f s' % (i, i + 1, g))
    avg = sum(gaps) / len(gaps)
    print('   mean %.3f s   expected %.2f +-%.2f s' % (avg, exp, tol))
    if abs(avg - exp) > tol:
        print('FAIL · retransmit pacing is off: a tick is not a millisecond'); fail = 1
    else:
        print('PASS · retransmit paced at the documented interval')
else:
    print('INCONCLUSIVE · fewer than two retransmits · no interval to measure')

print()
if alive >= 1:
    print('PASS · connection recovered once the deaf window ended')
else:
    print('FAIL · session did not survive the retransmit sequence'); fail = 1
sys.exit(fail)
PY
rc=$?
echo
echo "(serial: $SLOG · client: $CLOG)"
[ $rc -eq 0 ] && echo "=== TCP RETX: PASS ===" || echo "=== TCP RETX: FAIL ==="
exit $rc
