#!/usr/bin/env bash
# sotOs · does a futex wait with a timeout actually time out?
#
# WHY THIS EXISTS.  src/lucas/handlers_python.c began its futex handler with
# `(void)timeout;` and that was the entire implementation of the argument. Every
# timed FUTEX_WAIT parked permanently. pthread_cond_timedwait, sem_timedwait,
# threading.Event().wait(t), queue.get(timeout=) -- all of them wait forever.
# It is a worse failure than the nanosleep stub it resembles: that one returned
# too early, this one never returns at all.
#
# Nothing in the tree could have caught it. The futex fixture in
# src/test/sotOs-procd-cond-test uses FUTEX_WAIT_BITSET with NO timeout and is
# woken by a broadcast, so it passes either way, and every other gate drives
# busybox, which is single-threaded and never touches a condition variable.
#
# WHAT IT ASSERTS, and it asserts BOTH halves on purpose:
#
#   BEHAVIOUR   · Event().wait(2.0) returns False after roughly 2 seconds
#                 rather than hanging. Necessary, but not sufficient: a
#                 timed wait could also come back for reasons that have
#                 nothing to do with the code under test.
#   MECHANISM   · the guest log carries "[futex] ... TIMED OUT", which only
#                 lucas_futex_timeout_scan prints. Without this the gate would
#                 pass if CPython happened to satisfy the wait through some
#                 other path entirely.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18128}
OUT=${OUT:-$HOME/sotOs-gate-logs/futex-timeout}
SLOG=$OUT/serial.log
CLOG=$OUT/client.log
WAIT_S=${WAIT_S:-2.0}
PASSWD=${PASSWD:-hunter2}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[futex-tmo] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[futex-tmo] missing $t"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

echo "[futex-tmo] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[futex-tmo] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# A timed wait nothing will ever satisfy: the Event is never set, so the ONLY
# way wait() returns is the timeout firing. Timed from inside the guest AND
# from the host, because the guest clock is downstream of the same work.
PY="import threading,time
e=threading.Event()
t=time.monotonic()
r=e.wait(${WAIT_S})
print('FUTEXTMO', round(time.monotonic()-t,2), r)"

( sleep 3
  printf 'python3 -c "%s"\n' "$(printf '%s' "$PY" | tr '\n' ';')"
  sleep 75
  printf 'exit\n'; sleep 3 ) | \
  timeout 140 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 2>/dev/null | \
  python3 -u -c 'import sys,time
for l in sys.stdin:
    sys.stdout.write("%.3f %s" % (time.time(), l))' > "$CLOG"

echo
# CPython's stdout goes to the CONSOLE, not the SSH channel: the python pool is
# spawned as its own heavy box attached to the serial console, so its output
# arrives prefixed with the guest tag rather than down the session that asked
# for it. The first version of this gate read $CLOG and reported a failure for a
# run that had worked -- looking in the wrong place, which is the mistake this
# whole family of gates exists to stop making.
echo "=== what the guest reported (console, not the SSH channel) ==="
LC_ALL=C grep -a 'guest:.*FUTEXTMO' "$SLOG" | head -4
echo "=== futex timeout lines on the console ==="
LC_ALL=C grep -a 'futex.*TIMED OUT' "$SLOG" | head -5
echo "=== python spawned? ==="
LC_ALL=C grep -a 'python\] .*spawn argc' "$SLOG" | head -2
echo

fail=0
spawned=$(LC_ALL=C grep -ac 'python\] .*spawn argc' "$SLOG")
if [ "$spawned" -lt 1 ]; then
  echo "INCONCLUSIVE · CPython never spawned, so nothing exercised a timed futex wait."
  echo "               (the gate proves nothing about the timeout in this state)"
  exit 2
fi

WAIT_S="$WAIT_S" python3 - "$SLOG" <<'PY'
import os, re, sys
want = float(os.environ['WAIT_S'])
guest = None
for ln in open(sys.argv[1], errors='replace'):
    # The execve log line echoes the whole command, including the literal
    # "FUTEXTMO" inside print(...). Only the guest's own output carries the
    # guest tag, so key on that rather than trying to exclude the echo.
    m = re.search(r'FUTEXTMO\s+([0-9.]+)\s+(\w+)', ln)
    if m and 'guest:' in ln:
        guest = (float(m.group(1)), m.group(2))
        break
if guest is None:
    print('FAIL · the guest never printed FUTEXTMO -- Event().wait() did not return')
    sys.exit(1)
elapsed, ret = guest
print('  guest measured : %.2f s, wait() returned %s (asked for %.1f s)' % (elapsed, ret, want))
ok = True
if ret != 'False':
    print('FAIL · wait() returned %s; an Event nobody sets must time out, i.e. False' % ret); ok = False
if abs(elapsed - want) > 1.0:
    print('FAIL · %.2f s is not the %.1f s that was asked for' % (elapsed, want)); ok = False
if ok:
    print('PASS · the timed wait returned False at the requested interval')
sys.exit(0 if ok else 1)
PY
[ $? -eq 0 ] || fail=1

tmo=$(LC_ALL=C grep -ac 'futex.*TIMED OUT' "$SLOG")
if [ "$tmo" -ge 1 ]; then
  echo "PASS · the futex timeout path executed ($tmo expiry/expiries logged)"
else
  echo "FAIL · no [futex] TIMED OUT line: the wait returned by some OTHER path,"
  echo "       so this run says nothing about lucas_futex_timeout_scan"
  fail=1
fi

# Independent cross-check. sottrace stamps a TSC value on every state
# transition, so the parked interval can be measured from the trace ring
# without believing the guest's own clock -- which is downstream of the same
# code under test. Reported, not gated: it is a second opinion, and a second
# opinion that disagrees is worth seeing rather than worth failing on.
python3 - "$SLOG" <<'PY' || true
import re, sys
hz = None
enter = leave = None
for ln in open(sys.argv[1], errors='replace'):
    m = re.search(r'clock: TSC (\d+)\.(\d+) GHz', ln)
    if m and hz is None:
        hz = float(m.group(1)) + float(m.group(2)) / 1000.0
    m = re.search(r'\[sottrace\] tsc=(\d+) pid=\d+ STATE\s+(\d+)->(\d+)', ln)
    if m:
        t, a, b = int(m.group(1)), m.group(2), m.group(3)
        if b == '5' and enter is None: enter = t
        elif a == '5' and enter is not None and leave is None: leave = t
if hz and enter and leave:
    print('  cross-check    : %.2f s parked, from sottrace TSC deltas at %.3f GHz'
          % ((leave - enter) / (hz * 1e9), hz))
else:
    print('  cross-check    : not available (no TSC anchor or no STATE 5 transition)')
PY

faults=$(LC_ALL=C grep -aEc 'FAULT CapFault|root server abort|cspace exhausted|Fatal Python|PANIC: |-> thread [0-9]+ ended' "$SLOG")
[ "$faults" -eq 0 ] && echo "PASS · no abnormal faults" || { echo "FAIL · $faults abnormal fault(s)"; fail=1; }

echo
echo "(serial: $SLOG · client: $CLOG)"
[ $fail -eq 0 ] && echo "=== FUTEX TIMEOUT: PASS ===" || echo "=== FUTEX TIMEOUT: FAIL ==="
exit $fail
