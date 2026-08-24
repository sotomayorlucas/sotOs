#!/usr/bin/env bash
# sotOs · does a second inside the box last a second?
#
# WHY THIS EXISTS.  The TSC rate was a hardcoded 2500000000 with a comment
# arguing that "being a few % off real-time is not an anti-honeypot tell on its
# own".  It was 16% off, which is not a few, and nothing in the tree could have
# noticed: no boot line reported the rate, and no test measured a duration
# against the outside.  The number was unfalsifiable, so being wrong looked
# exactly like being right.  This gate is the falsifier.
#
# It also separates the two ways a sleep can be wrong, which need different
# fixes and have very different severity:
#
#   RATE ERROR (proportional).  Overshoot grows with the interval.  The clock
#     itself is miscalibrated, so EVERY duration in the box is wrong by the same
#     percentage -- `time`, benchmarks, retry backoff, TCP RTO.  A visitor needs
#     no outside reference: two operations whose real cost differs by 20% report
#     the same number.  This is the one that was there.
#
#   WAKE LATENCY (fixed).  Overshoot is the same absolute amount at 2 s and at
#     8 s.  nanosleep parks the box and the wake happens in the fault loop's
#     idle branch, so a sleep ends up to one loop pass late.  Bounded, and it
#     shrinks against the interval rather than scaling with it.
#
# The first command of a session carries shell and channel startup, so it is
# measured, reported, and excluded from the fit -- including it would attribute
# one-off startup cost to the clock.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE (session never produced markers) · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18124}
SLOG=/tmp/clock-rate-serial.log
CLOG=/tmp/clock-rate-client.log
MAX_RATE_ERR=${MAX_RATE_ERR:-0.02}   # 2%
MAX_FIXED=${MAX_FIXED:-1.0}          # 1 s of wake latency

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[clock] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[clock] missing $t"; exit 2; }; done
rm -f "$SLOG" "$CLOG"

echo "[clock] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" || { echo "[clock] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
( sleep 3
  printf 'echo W0; sleep 1; echo W1\n';  sleep 5    # warm-up · reported, not fitted
  printf 'echo A0; sleep 1; echo A1\n';  sleep 5
  printf 'echo B0; sleep 2; echo B1\n';  sleep 6
  printf 'echo C0; sleep 4; echo C1\n';  sleep 8
  printf 'echo D0; sleep 8; echo D1\n';  sleep 12
  printf 'exit\n'; sleep 3 ) | \
  timeout 110 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 2>/dev/null | \
  python3 -u -c 'import sys,time
for l in sys.stdin:
    sys.stdout.write("%.3f %s" % (time.time(), l))' > "$CLOG"

echo
LC_ALL=C grep -a 'TSC calibration\|clock: TSC' "$SLOG" | head -2

MAX_RATE_ERR="$MAX_RATE_ERR" MAX_FIXED="$MAX_FIXED" python3 - "$CLOG" <<'PY'
import os, re, sys
WANT = {'W': 1.0, 'A': 1.0, 'B': 2.0, 'C': 4.0, 'D': 8.0}
FIT  = ['A', 'B', 'C', 'D']
t = {}
for ln in open(sys.argv[1], errors='replace'):
    m = re.match(r'^(\d+\.\d+) ', ln)
    if not m: continue
    body = ln[m.end():].strip()
    # Only a line that is JUST the marker: the shell's output, never the echo
    # of the command line (which contains all of them).
    if re.fullmatch(r'[A-DW][01]', body) and body not in t:
        t[body] = float(m.group(1))

def interval(k):
    if k+'0' in t and k+'1' in t:
        return t[k+'1'] - t[k+'0']
    return None

warm = interval('W')
rows = [(WANT[k], interval(k)) for k in FIT if interval(k) is not None]
if len(rows) < 3:
    print('INCONCLUSIVE · only %d of 4 fitted intervals seen (markers: %s)'
          % (len(rows), ' '.join(sorted(t)) or 'none'))
    sys.exit(2)

print('  requested   measured   overshoot')
if warm is not None:
    print('   %5.1f s    %6.3f s   %+7.3f s   (warm-up, excluded)'
          % (WANT['W'], warm, warm - WANT['W']))
for want, got in rows:
    print('   %5.1f s    %6.3f s   %+7.3f s' % (want, got, got - want))

# Least squares: measured = a*requested + b.  `a` is the clock rate ratio,
# `b` the fixed per-sleep cost.  Separating them is the whole point: a rate
# error and a wake latency look alike at a single duration.
n  = len(rows)
mx = sum(r[0] for r in rows) / n
my = sum(r[1] for r in rows) / n
den = sum((r[0] - mx) ** 2 for r in rows)
a = sum((r[0] - mx) * (r[1] - my) for r in rows) / den if den else 1.0
b = my - a * mx
rate_err = a - 1.0

max_rate = float(os.environ.get('MAX_RATE_ERR', '0.02'))
max_fix  = float(os.environ.get('MAX_FIXED', '1.0'))
print()
print('  fit: measured = %.4f * requested %+.3f s' % (a, b))
print('  rate error (proportional) : %+.2f%%   limit +-%.2f%%'
      % (rate_err * 100, max_rate * 100))
print('  wake latency (fixed)      : %+.3f s   limit %.3f s' % (b, max_fix))
print()

fail = 0
if abs(rate_err) > max_rate:
    print('FAIL · a second in the box is not a second: the TSC rate is wrong by %.1f%%'
          % (rate_err * 100)); fail = 1
else:
    print('PASS · clock rate within %.2f%%' % (max_rate * 100))
if abs(b) > max_fix:
    print('FAIL · fixed overshoot %.3f s exceeds %.3f s (idle-branch wake too slow)'
          % (b, max_fix)); fail = 1
else:
    print('PASS · wake latency fixed and bounded (%.3f s)' % b)
sys.exit(fail)
PY
rc=$?
echo
echo "(serial: $SLOG · client: $CLOG)"
[ $rc -eq 0 ] && echo "=== CLOCK RATE: PASS ===" || echo "=== CLOCK RATE: FAIL ==="
exit $rc
