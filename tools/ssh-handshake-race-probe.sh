#!/usr/bin/env bash
# sotOs · reproduce the concurrent-handshake stall, cheaply and on purpose.
#
# WHAT IT IS CHASING.  About 2% of SSH sessions stall right after the key
# exchange: the guest sends its 632-byte KEX reply, the client sends nothing
# further, and the connection sits until its own timeout. See §3b of
# docs/known-gaps.md for the full trace. Two things are already established:
#
#   · it needs CONCURRENT handshakes -- 3 sessions/round stalled 3 in 150,
#     1 session/round stalled 0 in 89, with identical slot-eviction pressure
#   · the bytes reached the client ([tcp-timer] retx is zero run-wide), so it
#     is content or attribution, not delivery
#
# Three in a hundred and fifty is too thin to bisect against. This raises the
# rate instead of waiting for it:
#
#   · CONC connections opened as simultaneously as the host can manage, more
#     than the eight-slot pool, so every burst maximises contention
#   · a SHORT client timeout, so a stall costs seconds rather than ninety
#   · the serial log timestamped by the HOST, so a stalled connection can be
#     placed in the guest's own narrative
#
# On the first stall it stops and prints that connection's complete guest-side
# trace next to a healthy one from the same burst. The diff between those two is
# the bug.
#
# Exit: 0 no stall seen (raise BURSTS) · 1 stall reproduced and dumped · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18131}
CONC=${CONC:-10}
BURSTS=${BURSTS:-40}
CLIENT_TIMEOUT=${CLIENT_TIMEOUT:-25}
OUT=${OUT:-$HOME/sotOs-gate-logs/ssh-race}
PASSWD=${PASSWD:-hunter2}
SLOG=$OUT/serial.log

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[race] BLOCKED: a QEMU is already running"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[race] missing $t"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT/c"

echo "[race] booting · ${CONC} concurrent per burst · up to ${BURSTS} bursts"
qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null 2>&1 \
  | python3 -u -c 'import sys,time
for l in sys.stdin.buffer:
    sys.stdout.write("%.3f %s" % (time.time(), l.decode("utf-8","replace")))' > "$SLOG" &
trap 'pkill -f "hostfwd=tcp::'"${PORT}"'-:22" 2>/dev/null' EXIT
for i in $(seq 1 180); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[race] FAIL · :22 never LISTENed"; exit 1; }
sleep 3
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

stall_tag=""; ok_tag=""
for b in $(seq 1 "$BURSTS"); do
  pids=()
  for i in $(seq 1 "$CONC"); do
    tag="b${b}i${i}"
    ( timeout $((CLIENT_TIMEOUT + 5)) env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -v -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=2 -o ConnectTimeout=10 \
            -o ServerAliveInterval=0 \
            root@127.0.0.1 "echo RACE_${tag}" \
        > "$OUT/c/${tag}.out" 2> "$OUT/c/${tag}.err" ) &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p"; done

  for i in $(seq 1 "$CONC"); do
    tag="b${b}i${i}"
    if LC_ALL=C grep -qa "RACE_${tag}" "$OUT/c/${tag}.out" 2>/dev/null; then
      [ -z "$ok_tag" ] && ok_tag="$tag"
      continue
    fi
    # A stall is: the KEX finished (the client negotiated algorithms) and then
    # nothing. A clean refusal or an auth failure is NOT what we are hunting.
    if LC_ALL=C grep -qa 'expecting SSH2_MSG_KEX_ECDH_REPLY\|Connection timed out\|Connection corrupted' \
         "$OUT/c/${tag}.err" 2>/dev/null; then
      stall_tag="$tag"; break
    fi
  done
  [ -n "$stall_tag" ] && { echo "[race] stall reproduced in burst $b as $stall_tag"; break; }
  printf '.'
done
echo

if [ -z "$stall_tag" ]; then
  echo "[race] no stall in $((BURSTS * CONC)) connections · raise BURSTS or CONC"
  echo "(serial: $SLOG)"
  exit 0
fi

echo "=== the stalled client said ==="
tail -14 "$OUT/c/${stall_tag}.err"
echo
# Correlate by port: ssh -v prints the local port it connected FROM, and the
# guest logs the peer port on ACCEPT.  That is the only reliable join between
# the two sides -- conn ids are the guest's and the client never sees them.
lport=$(LC_ALL=C grep -ao 'Connection established.*port [0-9]*' "$OUT/c/${stall_tag}.err" \
        | grep -o '[0-9]*$' | tail -1)
echo "=== guest trace for the stalled connection (local port ${lport:-?}) ==="
conn=$(LC_ALL=C grep -a "ACCEPT from 10.0.2.2:${lport:-none}" "$SLOG" \
       | sed -n 's/.*conn=\([0-9]*\).*/\1/p' | head -1)
if [ -n "$conn" ]; then
  LC_ALL=C grep -a "conn=$conn\b" "$SLOG" | head -20
else
  echo "  (could not join by port · dumping the last SSH activity instead)"
  LC_ALL=C grep -a 'synth-srv\|ssh-shell' "$SLOG" | tail -20
fi
echo
echo "=== a HEALTHY connection from the same run, for the diff ==="
LC_ALL=C grep -a "RACE_" "$OUT/c/${ok_tag}.out" >/dev/null 2>&1
okport=$(LC_ALL=C grep -ao 'Connection established.*port [0-9]*' "$OUT/c/${ok_tag}.err" \
         | grep -o '[0-9]*$' | tail -1)
okconn=$(LC_ALL=C grep -a "ACCEPT from 10.0.2.2:${okport:-none}" "$SLOG" \
         | sed -n 's/.*conn=\([0-9]*\).*/\1/p' | head -1)
[ -n "$okconn" ] && LC_ALL=C grep -a "conn=$okconn\b" "$SLOG" | head -20
echo
echo "=== slot evictions in the window ==="
LC_ALL=C grep -ac 'slot pool' "$SLOG"
LC_ALL=C grep -a 'slot pool SATURATED' "$SLOG" | head -5
echo "(serial: $SLOG · clients: $OUT/c)"
exit 1
