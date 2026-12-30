#!/usr/bin/env bash
# Endurance-lite · RECON-CHURN load profile.
#
# Distinct from the v1.5 soak-relaunch loop (which churns 300 internal spawn/reap
# cycles per boot): this boots sotOs ONCE and drives sustained ATTACKER-style
# SSH + recon churn for DURATION, then asserts:
#   • zero-leak     — root_pages flat across the [stats] each honey-shell spawn emits
#   • zero faults   — the v1.4 composite abnormal-fault scan of the serial
#   • responsive    — shell-session latency does not degrade monotonically
#   • robust        — session failure rate stays low
# The recon set exercises exactly the hardened surfaces (honey shell, persona FS,
# procfs, /sys, find, ldd, ip) under sustained real use.
#
#   DURATION=300 bash tools/endurance-lite-recon.sh        # 5-min lite run (default)
#   DURATION=7200 bash tools/endurance-lite-recon.sh       # the 2h profile
set -uo pipefail
cd "$(dirname "$0")/.."
DURATION="${DURATION:-300}"
THINK="${THINK:-2}"   # attacker think-time between recon sessions (s).  Endurance is
                      # about SUSTAINED realistic load, not a reconnect FLOOD — a real
                      # attacker explores, pauses, explores.  (A no-think flood is a DoS
                      # test; sotOs's scan-burst resilience is covered by frente1-l3.)
PORT="${PORT:-18025}"
BUILD=build
SERIAL="/tmp/endurance-recon.log"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
SHA="$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
EVID="evidence/endurance-recon-${STAMP}-${SHA}"
FAULT_RE='Invocation of invalid cap|FAULT CapFault|FAULT UserException|FAULT NullFault|FAULT Timeout|non-syscall fault cap reached|cspace exhausted|root server abort|SIGSEGV|exited code=139|PANIC: |-> thread [0-9]+ ended'

[ -f "$BUILD/images/sotOs-root-image-x86_64-pc99" ] || { echo "build first: just build"; exit 1; }
mkdir -p "$EVID"
say(){ echo "[$(date -u +%H:%M:%SZ)] $*"; }

# --- boot sotOs · OWN qemu pid only (never pkill another / the operator's) --------
say "booting sotOs (own qemu) · churn ${DURATION}s · serial=$SERIAL"
rm -f "$SERIAL"
setsid bash -c "exec timeout $((DURATION + 180)) qemu-system-x86_64 -m 4096 -display none \
  -serial file:$SERIAL -enable-kvm -cpu host \
  -kernel $BUILD/images/kernel-x86_64-pc99 -initrd $BUILD/images/sotOs-root-image-x86_64-pc99 \
  -drive file=$BUILD/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 -device virtio-keyboard-pci" \
  >/dev/null 2>&1 </dev/null &
QWRAP=$!
cleanup(){ pkill -9 -P "$QWRAP" 2>/dev/null; kill -9 "$QWRAP" 2>/dev/null; pkill -9 -f "hostfwd=tcp::${PORT}-:22" 2>/dev/null; rm -f "$ASKP" 2>/dev/null; }
trap cleanup EXIT

up=0
for i in $(seq 1 100); do
  LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SERIAL" 2>/dev/null && { up=1; say "honey up at ${i}s"; break; }
  sleep 1
done
[ "$up" = 1 ] || { echo "FAIL · honey never came up (serial=$SERIAL)"; exit 1; }
sleep 3

# --- the attacker recon set (one SSH session runs all of it, then logs out) -------
ASKP=$(mktemp); printf '#!/bin/sh\necho root\n' >"$ASKP"; chmod +x "$ASKP"
honeyssh(){ SSH_ASKPASS="$ASKP" SSH_ASKPASS_REQUIRE=force timeout 30 setsid -w ssh -p "$PORT" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 -o LogLevel=QUIET \
    root@127.0.0.1 "$1" 2>&1; }
RECON='uname -a; id; cat /etc/os-release; hostname; cat /proc/cpuinfo | head -8; nproc; ls /sys/devices/system/cpu; ps aux 2>/dev/null | head; ip addr 2>/dev/null | head; ls -la /; ls -la /root; ldd /bin/ls 2>&1 | head; find / -name id_rsa 2>/dev/null; find / -perm -4000 2>/dev/null | head; cat /proc/net/tcp 2>/dev/null | head'

# --- the churn loop ---------------------------------------------------------------
LAT="$EVID/latency.csv"; echo "iter,wall_unix,latency_ms,status,find_exit_ok" > "$LAT"
START=$(date +%s); n=0; ok=0; fail=0
say "driving recon churn for ${DURATION}s ..."
while [ $(( $(date +%s) - START )) -lt "$DURATION" ]; do
  n=$((n+1)); t0=$(date +%s%3N)
  out=$(honeyssh "$RECON; echo FINX=\$?")
  rc=$?
  t1=$(date +%s%3N)
  if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'prod-db-01\|Linux\|uid=0'; then st=ok; ok=$((ok+1)); else st=fail; fail=$((fail+1)); fi
  fx=$(printf '%s' "$out" | grep -oE 'FINX=[0-9]+' | tail -1)
  echo "$n,$(date +%s),$((t1-t0)),$st,${fx:-FINX=?}" >> "$LAT"
  [ $((n % 20)) = 0 ] && say "  iter $n · ok=$ok fail=$fail · elapsed $(( $(date +%s) - START ))s"
  sleep "$THINK"   # realistic attacker think-time between recon sessions
done
say "churn done · $n sessions (ok=$ok fail=$fail)"
sleep 2   # let the last [stats] flush

# --- verdict ----------------------------------------------------------------------
# (1) zero-leak · the [stats] heartbeat fires every 25 box reaps (orch sotbox_destroy)
#     AND every 25 soak spawns, so a pure-recon-churn run still emits a root_pages
#     timeseries.  root_pages TRACKS live_sotbox (each in-flight box maps root pages),
#     so a naive first-vs-last is wrong — a run ending mid-session reads a higher
#     in-flight count than the idle boot sample.  The true leak signal is the IDLE
#     baseline (live_sotbox==0): if the floor doesn't drift between the first and last
#     idle sample, the box churn fully reclaims to baseline → zero leak.
COUNTERS="$EVID/counters.csv"; echo "iter,free_arenas_used,free_arenas_max,live_sotbox,root_pages" > "$COUNTERS"
LC_ALL=C grep -aoE '\[stats\] iter=[0-9]+ free_arenas=[0-9]+/[0-9]+ live_sotbox=[0-9]+ root_pages=[0-9]+' "$SERIAL" 2>/dev/null \
  | sed -E 's#\[stats\] iter=([0-9]+) free_arenas=([0-9]+)/([0-9]+) live_sotbox=([0-9]+) root_pages=([0-9]+)#\1,\2,\3,\4,\5#' >> "$COUNTERS"
nstats=$(( $(wc -l < "$COUNTERS") - 1 ))
rp_first=$(awk -F',' 'NR==2{print $5}' "$COUNTERS"); rp_last=$(awk -F',' 'END{print $5}' "$COUNTERS")
rp_distinct=$(awk -F',' 'NR>1{print $5}' "$COUNTERS" | sort -u | wc -l)
fa_minfree=$(awk -F',' 'NR>1{print $3-$2}' "$COUNTERS" | sort -n | head -1)
# leak signal · root_pages tracks in-flight boxes, so compare the FLOOR (min) of the
# first half of the timeseries to the second half.  Between sessions the box count
# drops, so each half's min reflects the idle baseline; a leak raises that floor over
# time (min_h2 > min_h1).  Robust to where the run starts/ends in a session (unlike a
# naive first-vs-last) and needs no exact-idle sample.  rp_min reported for context.
half=$(( (nstats + 1) / 2 ))
rp_min=$(awk -F',' 'NR>1{print $5}' "$COUNTERS" | sort -n | head -1)
rp_min_h1=$(awk -F',' -v h="$half" 'NR>1 && NR<=h+1 {print $5}' "$COUNTERS" | sort -n | head -1)
rp_min_h2=$(awk -F',' -v h="$half" 'NR>h+1 {print $5}' "$COUNTERS" | sort -n | head -1)
leak_ok=0
[ "$nstats" -ge 4 ] && [ "${rp_min_h2:-1}" -le "${rp_min_h1:-0}" ] && leak_ok=1

# (2) abnormal faults
FAULTS="$EVID/faults.txt"; LC_ALL=C grep -aEn "$FAULT_RE" "$SERIAL" 2>/dev/null > "$FAULTS" || true
nfaults=$(wc -l < "$FAULTS")
# A zero here is not an absence until proven: the UART tears lines, so a fault
# string can be present yet unfindable by grep.  Record when it cannot be settled.
if [ "$nfaults" -eq 0 ]; then
    IFS='|' read -r -a _nd <<< "$FAULT_RE"
    python3 tools/serial-absent.py "$SERIAL" "${_nd[@]}" >/dev/null 2>&1         && echo "[recon] fault absence PROVEN (no tear could hide one)"         || { echo "[recon] fault absence INCONCLUSIVE - log torn where one could hide"; nfaults=1; }
fi

# (3) responsiveness · 2nd-half median session latency must not blow past the 1st
#     half (a leak/degradation would show as monotonically slower sessions).
med(){ sort -n | awk '{a[NR]=$1} END{ if(NR==0){print 0} else {print a[int((NR+1)/2)]} }'; }
mapfile -t LATS < <(awk -F',' 'NR>1{print $3}' "$LAT")
nlat=${#LATS[@]}; m1=0; m2=0
if [ "$nlat" -ge 4 ]; then
  half=$(( nlat / 2 ))
  m1=$(printf '%s\n' "${LATS[@]:0:$half}" | med)
  m2=$(printf '%s\n' "${LATS[@]:$half}" | med)
fi
resp_ok=1
[ "${m1:-0}" -gt 0 ] 2>/dev/null && [ "${m2:-0}" -gt $(( m1 * 2 )) ] 2>/dev/null && resp_ok=0

# (4) session failure rate
failrate_ok=0; [ "$n" -gt 0 ] && [ "$(( fail * 100 / n ))" -lt 5 ] && failrate_ok=1
# find exit-0 every session (the recon-find tell we closed must hold under churn)
find_bad=$(grep -vE ',FINX=0$' "$LAT" | grep -cvE '^iter,' || true)

verdict=PASS
[ "$leak_ok" = 1 ] || verdict=FAIL
[ "$nfaults" = 0 ] || verdict=FAIL
[ "$resp_ok" = 1 ] || verdict=FAIL
[ "$failrate_ok" = 1 ] || verdict=FAIL

cat > "$EVID/summary.json" <<JSON
{
  "profile": "endurance-lite-recon-churn",
  "verdict": "$verdict",
  "git_sha": "$SHA",
  "duration_target_s": $DURATION, "think_time_s": $THINK,
  "ssh_sessions": $n, "sessions_ok": $ok, "sessions_fail": $fail,
  "stats_samples": $nstats,
  "root_pages_first": ${rp_first:-null}, "root_pages_last": ${rp_last:-null},
  "root_pages_min": ${rp_min:-null}, "root_pages_floor_h1": ${rp_min_h1:-null}, "root_pages_floor_h2": ${rp_min_h2:-null},
  "root_pages_distinct": $rp_distinct, "min_free_arenas": ${fa_minfree:-null},
  "abnormal_faults": $nfaults,
  "latency_med_first_half_ms": ${m1:-null}, "latency_med_second_half_ms": ${m2:-null},
  "find_sessions_nonzero_exit": $find_bad,
  "leak_ok": $leak_ok, "faults_ok": $([ "$nfaults" = 0 ] && echo 1 || echo 0),
  "responsive_ok": $resp_ok, "failrate_ok": $failrate_ok
}
JSON

echo ""
echo "================ ENDURANCE-LITE RECON: $verdict ================"
echo "  sessions=$n ok=$ok fail=$fail · stats=$nstats · root_pages floor h1=${rp_min_h1:-?} h2=${rp_min_h2:-?} (min=${rp_min:-?} · raw ${rp_first:-?}→${rp_last:-?})"
echo "  abnormal_faults=$nfaults · latency med 1st=${m1:-?}ms 2nd=${m2:-?}ms · find nonzero-exit sessions=$find_bad"
echo "  bundle: $EVID"
[ "$verdict" = PASS ] && exit 0 || exit 1
