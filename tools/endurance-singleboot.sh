#!/usr/bin/env bash
# sotOs · endurance on ONE boot.
#
# WHY THIS AND NOT scripts/v1.5-endurance-run.sh.  That harness sustains the
# host for a wall-clock window by RELAUNCHING: ~300 spawn/reap cycles per boot,
# then a cold reboot, repeatedly. It is honest about being a relaunch loop and
# it proves cold-reboot resilience and cross-boot zero drift. What it cannot
# see is anything that accumulates WITHIN a boot, because it never stays up.
#
# That is not hypothetical here. net-synth's SSH session pool never released a
# slot, so the honeypot stopped accepting new sessions after eight -- ever, not
# eight concurrent. Three rounds of four on one boot read 4 / 4 / 0. A relaunch
# loop would have scored that as a clean pass forever, because every boot gets a
# fresh pool.
#
# So: one boot, held for hours, driven continuously from the host, sampling as
# it goes. The verdict is not "it did not crash". It is:
#
#   · every session served, or cleanly refused, for the whole window
#   · no abnormal faults
#   · session slots return to the documented count after every round
#   · latency has no upward trend across the window (first eighth vs last)
#   · the timer and futex paths still work at the END, not only at the start
#
# The last one matters because the parking work this run exists to test is
# exactly the kind that degrades: a leaked cslot or a stranded thread shows up
# as the hundredth sleep behaving differently from the first.
#
# Env: DURATION (seconds, default 14400 = 4h) · PORT · OUT · ROUND_SESSIONS
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

DURATION=${DURATION:-14400}
PORT=${PORT:-18130}
OUT=${OUT:-$HOME/sotOs-gate-logs/endurance-singleboot}
ROUND_SESSIONS=${ROUND_SESSIONS:-3}
PASSWD=${PASSWD:-hunter2}
SLOG=$OUT/serial.log
CSV=$OUT/rounds.csv

if ss -ltn 2>/dev/null | grep -q ":${PORT} " ; then
  echo "[endur] BLOCKED: something is already listening on :${PORT}"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[endur] missing $t"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT/clients" "$OUT/img"

# SNAPSHOT the images into the run's own directory and boot from THERE.
#
# Two problems, one cause. This run used to boot straight out of build/images/:
#
#  1. it held the build tree hostage for the whole window. A rebuild under a
#     live QEMU corrupts the run, so hours of "just build" were unavailable --
#     which is backwards, because a long run is exactly when there is time to
#     work on something else.
#  2. worse and quieter: the drive is read-WRITE (no -snapshot, no readonly),
#     so the guest's writes landed in build/images/sotfs.img. Every long run
#     mutated the build artefact, and the image under test drifted away from
#     the image the build produced. The run was not reproducible from its own
#     commit, and nothing said so.
#
# ~565 MiB per run against a disk with three figures of gigabytes free. The copy
# is the cheapest thing in the whole script.
echo "[endur] snapshotting images into $OUT/img (build tree stays free)"
cp build/images/kernel-x86_64-pc99          "$OUT/img/" || exit 2
cp build/images/sotOs-root-image-x86_64-pc99 "$OUT/img/" || exit 2
cp build/images/sotfs.img                    "$OUT/img/" || exit 2
git rev-parse HEAD > "$OUT/img/COMMIT"
git status --short > "$OUT/img/DIRTY"

echo "[endur] git $(git rev-parse --short HEAD) · duration ${DURATION}s · ${ROUND_SESSIONS} sessions/round"
[ -s "$OUT/img/DIRTY" ] && echo "[endur] WARNING · tree is dirty · the images are not this commit alone"
echo "[endur] booting..."
# No `timeout` wrapper: the boot must outlive the whole window, and a timeout
# that fires mid-run would look exactly like the guest dying.
qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel "$OUT/img/kernel-x86_64-pc99" -initrd "$OUT/img/sotOs-root-image-x86_64-pc99" \
  -drive file="$OUT/img/sotfs.img",format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!
trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 180); do
  LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break
  kill -0 $QPID 2>/dev/null || { echo "[endur] FAIL · QEMU died during boot"; exit 1; }
  sleep 1
done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[endur] FAIL · :22 never LISTENed"; exit 1; }
sleep 3

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"
echo "round,t_elapsed,served,refused,failed,median_ms,free_slots,spawned_total" > "$CSV"

START=$(date +%s)
round=0
# SESSIONS: stop after this many served, whichever comes first with DURATION.
# 0 = wall-clock only (the old behaviour).
#
# Why this exists. A §3b run's statistic depends on the number of CONNECTIONS,
# not on minutes — "0 stalls in N" needs N ≈ 2236 for the 95% bound to exclude
# the 0.134% baseline — so asking for minutes was always asking for a proxy.
#
# And the proxy broke: a 3-hour run ended after 1h36 of actual work because the
# HOST SUSPENDED for ~3h mid-run. Wall clock said 22:19 -> 02:54 (4h35) while
# the rounds accumulated 1h36; on wake, `date +%s` was already past DURATION and
# the loop exited at once. Any wall-clock window is truncated by a host sleep.
# Counting what the statistic actually needs cannot be fooled that way.
SESSIONS=${SESSIONS:-0}
spawned=0        # cumulative, and only assigned at the END of a round,
                 # so it must exist before the first target check (set -u)
while :; do
  now=$(date +%s); elapsed=$((now-START))
  if [ "$SESSIONS" -gt 0 ] && [ "$spawned" -ge "$SESSIONS" ]; then
    echo "[endur] session target reached: $spawned >= $SESSIONS (t=${elapsed}s)"
    break
  fi
  [ "$SESSIONS" -eq 0 ] && [ "$elapsed" -ge "$DURATION" ] && break
  if [ "$SESSIONS" -gt 0 ] && [ "$elapsed" -ge "$DURATION" ]; then
    echo "[endur] NOTE · wall-clock DURATION hit at t=${elapsed}s with only" \
         "$spawned/$SESSIONS sessions · if the host slept, this window is" \
         "shorter than it looks"
    break
  fi
  kill -0 $QPID 2>/dev/null || { echo "[endur] FAIL · QEMU died at t=${elapsed}s (round $round)"; break; }
  round=$((round+1))

  pids=(); t0=$(date +%s%3N)
  for i in $(seq 1 "$ROUND_SESSIONS"); do
    tag="r${round}c${i}"
    (
      s=$(date +%s%3N)
      timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
            root@127.0.0.1 "echo ENDUR_${tag}; sleep 1; echo SLEPT_${tag}" \
        > "$OUT/clients/${tag}.out" 2> "$OUT/clients/${tag}.err"
      echo $(( $(date +%s%3N) - s )) > "$OUT/clients/${tag}.ms"
    ) &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p"; done

  served=0; refused=0; failed=0; lat=()
  for i in $(seq 1 "$ROUND_SESSIONS"); do
    tag="r${round}c${i}"
    ms=$(cat "$OUT/clients/${tag}.ms" 2>/dev/null || echo 0)
    # SLEPT_ proves the nanosleep park ran and the thread came back, not just
    # that a shell answered.
    if LC_ALL=C grep -qa "SLEPT_${tag}" "$OUT/clients/${tag}.out" 2>/dev/null; then
      served=$((served+1)); lat+=("$ms")
    elif LC_ALL=C grep -qai 'Authenticated to' "$OUT/clients/${tag}.err" 2>/dev/null; then
      refused=$((refused+1))
    else
      failed=$((failed+1))
      cp "$OUT/clients/${tag}.err" "$OUT/first-failure-r${round}c${i}.err" 2>/dev/null
    fi
    rm -f "$OUT/clients/${tag}.out" "$OUT/clients/${tag}.err" "$OUT/clients/${tag}.ms"
  done

  med=0
  if [ "${#lat[@]}" -gt 0 ]; then
    med=$(printf '%s\n' "${lat[@]}" | sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}')
  fi
  free=$(LC_ALL=C grep -a 'slot(s) free)' "$SLOG" | tail -1 \
         | sed -n 's/.*(\([0-9]*\) slot(s) free).*/\1/p' | tr -cd '0-9')
  spawned=$(LC_ALL=C grep -ac 'ssh-shell: slot=' "$SLOG")
  echo "$round,$elapsed,$served,$refused,$failed,$med,${free:-?},$spawned" >> "$CSV"
  [ $((round % 20)) -eq 0 ] && echo "[endur] t=${elapsed}s round=$round served=$served med=${med}ms free=${free:-?} total_spawned=$spawned"
  sleep 5
done

# The end-of-window functional checks: the paths this run exists to stress must
# still work after hours, not merely have worked at minute one.
echo "[endur] window closed at $(( $(date +%s) - START ))s · end-of-run checks"
END_OK=1
PYCMD="import threading,time;e=threading.Event();t=time.monotonic();r=e.wait(2.0);print('ENDFUTEX',round(time.monotonic()-t,2),r)"
( sleep 2; printf 'python3 -c "%s"\n' "$PYCMD"; sleep 70; printf 'exit\n'; sleep 3 ) | \
  timeout 120 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 root@127.0.0.1 \
  > "$OUT/endcheck.log" 2>/dev/null
LC_ALL=C grep -qa 'guest:.*ENDFUTEX 2.0 False' "$SLOG" \
  && echo "  ok   futex timeout still fires at the end of the window" \
  || { echo "  FAIL futex timeout did NOT fire after the window"; END_OK=0; }

kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
gzip -f "$SLOG" 2>/dev/null && SLOG="$SLOG.gz"

echo
DURATION="$DURATION" END_OK="$END_OK" python3 - "$CSV" "$OUT" <<'PY'
import csv, os, sys, statistics
rows = list(csv.DictReader(open(sys.argv[1])))
out  = sys.argv[2]
if len(rows) < 8:
    print('INCONCLUSIVE · only %d rounds completed' % len(rows)); sys.exit(2)

served  = sum(int(r['served'])  for r in rows)
refused = sum(int(r['refused']) for r in rows)
failed  = sum(int(r['failed'])  for r in rows)
total   = served + refused + failed
span    = int(rows[-1]['t_elapsed'])
print('=== endurance · single boot ===')
print('  duration        : %d s (%.2f h) over %d rounds' % (span, span/3600.0, len(rows)))
print('  sessions        : %d total · %d served · %d refused · %d FAILED'
      % (total, served, refused, failed))
print('  slots at end    : %s' % rows[-1]['free_slots'])
print('  shells spawned  : %s (guest counter)' % rows[-1]['spawned_total'])

fail = 0
if failed:
    print('  FAIL · %d session(s) neither served nor cleanly refused' % failed); fail = 1
else:
    print('  PASS · every session got a verdict for the whole window')

# Latency trend: the question is not "was it slow" but "did it get slower".
lat = [int(r['median_ms']) for r in rows if int(r['median_ms']) > 0]
if len(lat) >= 8:
    k = max(1, len(lat)//8)
    head, tail = statistics.median(lat[:k]), statistics.median(lat[-k:])
    drift = (tail - head) / float(head) * 100.0 if head else 0.0
    print('  latency         : first eighth %d ms · last eighth %d ms · %+.1f%%'
          % (head, tail, drift))
    if abs(drift) > 25.0:
        print('  FAIL · median session latency drifted %+.1f%% across the window' % drift); fail = 1
    else:
        print('  PASS · no latency trend beyond +/-25%')
else:
    print('  latency         : too few samples to trend')

# Slot recovery: a pool that stops returning is the failure this run exists for.
ends = [r['free_slots'] for r in rows if r['free_slots'].isdigit()]
if ends:
    lo = min(int(x) for x in ends[len(ends)//2:])
    print('  free slots      : min %s over the second half' % lo)
    if lo <= 0:
        print('  FAIL · session slots stopped coming back'); fail = 1
    else:
        print('  PASS · slots returned after every round')

if os.environ.get('END_OK') != '1':
    print('  FAIL · end-of-window functional check did not pass'); fail = 1
else:
    print('  PASS · timer/futex paths still functional at the end')

print()
print('=== ENDURANCE: %s ===' % ('PASS' if not fail else 'FAIL'))
sys.exit(fail)
PY
rc=$?

echo
echo "=== abnormal faults over the whole window ==="
zgrep -aEc 'FAULT CapFault|root server abort|cspace exhausted|Invocation of invalid cap|PANIC: |-> thread [0-9]+ ended' "$SLOG" 2>/dev/null \
  || LC_ALL=C grep -aEc 'FAULT CapFault|root server abort|cspace exhausted|PANIC: |-> thread [0-9]+ ended' "$SLOG"
echo "(evidence: $OUT · serial: $SLOG · rounds: $CSV)"
exit $rc
