#!/usr/bin/env bash
# sotOs · how many simultaneous sessions does it actually serve, and what does
# it do to the one that does not fit?
#
# WHY THIS EXISTS.  The previous attempt swept 2/3/4/5/6 sessions and read
#
#     2 -> 2 complete · 3 -> 0 · 4 -> 0 · 5 -> 0 · 6 -> 0
#
# as the shell path wedging after two sessions.  It was not.  Twenty ssh clients
# were launched and THREE TCP connections reached the guest; the other seventeen
# never left the host.  The harness counted markers in one merged stdout, so a
# client that died before connecting and a client the guest refused produced the
# same evidence: nothing.  A measurement that cannot tell "my launcher failed"
# from "the product refused" cannot support a claim about the product.
#
# So: every client gets its OWN stdout, stderr and exit status, and each one is
# classified into where it actually got to --
#
#   SERVED        · the marker came back · the guest ran the command
#   REFUSED       · authenticated, no shell · the boundary behaving correctly
#   NO_AUTH       · TCP connected, authentication did not complete
#   NO_CONNECT    · never reached the guest · HOST-SIDE, not a product result
#
# NO_CONNECT is printed first and loudest, because it is the failure that
# masqueraded as a product limit last time.  A round with any NO_CONNECT is
# reported as untrustworthy for capacity purposes rather than quietly averaged
# in.
#
# The guest's own counters are read back as a cross-check, never as the primary
# evidence -- the point is that the two sides must agree.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE (host-side losses) · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18126}
ROUNDS=${ROUNDS:-"2 4 6 8"}
SLOTS=${SLOTS:-4}            # BYTEPIPE_SHELL_SLOTS
# NOT /tmp: this WSL host clears it between shell invocations, which ate the
# per-client evidence on the first run of this gate -- the very thing it exists
# to preserve.
OUT=${OUT:-$HOME/sotOs-gate-logs/concurrency}
SLOG=$OUT/serial.log
DIR=$OUT/clients
PASSWD=${PASSWD:-hunter2}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[conc] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[conc] missing $t"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$DIR"

echo "[conc] booting..."
timeout 900 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[conc] FAIL · :22 never LISTENed"; exit 1; }
sleep 3

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# One client.  Everything it produces lands in files named after it, so no two
# clients can be confused for each other -- which is the bug this replaces.
client() {
  local tag="$1"
  timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -v -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
        root@127.0.0.1 "echo SOTOS_OK_${tag}" \
    > "$DIR/${tag}.out" 2> "$DIR/${tag}.err"
  echo $? > "$DIR/${tag}.rc"
}

classify() {   # -> SERVED | REFUSED | NO_AUTH | NO_CONNECT
  local tag="$1"
  if LC_ALL=C grep -qa "SOTOS_OK_${tag}" "$DIR/${tag}.out" 2>/dev/null; then
    echo SERVED; return; fi
  if LC_ALL=C grep -qai 'Authenticated to\|userauth_client: .*success\|Authentication succeeded' \
       "$DIR/${tag}.err" 2>/dev/null; then
    echo REFUSED; return; fi
  if LC_ALL=C grep -qai 'Connection established\|Connected to 127.0.0.1' \
       "$DIR/${tag}.err" 2>/dev/null; then
    echo NO_AUTH; return; fi
  echo NO_CONNECT
}

overall=0
untrustworthy=0
printf '\n%-7s %8s %8s %8s %11s  %s\n' round SERVED REFUSED NO_AUTH NO_CONNECT \
       'guest: spawned/refused  after'
for n in $ROUNDS; do
  s_before=$(LC_ALL=C grep -ac 'ssh-shell: slot=' "$SLOG")
  r_before=$(LC_ALL=C grep -ac 'SSH shell REFUSED' "$SLOG")
  pids=()
  for i in $(seq 1 "$n"); do client "r${n}c${i}" & pids+=($!); done
  for p in "${pids[@]}"; do wait "$p"; done

  served=0; refused=0; noauth=0; noconn=0
  for i in $(seq 1 "$n"); do
    case "$(classify "r${n}c${i}")" in
      SERVED)     served=$((served+1));;
      REFUSED)    refused=$((refused+1));;
      NO_AUTH)    noauth=$((noauth+1));;
      NO_CONNECT) noconn=$((noconn+1));;
    esac
  done
  # WAIT for the guest to say its slots came back, rather than sleeping a
  # guessed interval.  A fixed sleep makes "the next round found no capacity"
  # and "I did not wait long enough" the same observation -- the class of
  # mistake this whole gate replaces.  If they never come back, that IS the
  # result and it gets reported as one.
  # Wait on the number the guest PUBLISHES, not on a count of log lines.
  # Comparing "ssh-shell: slot=" against "busybox exited" needs both long
  # strings to survive intact, and another writer splits lines on this console:
  # one run logged "busybox ex|ited", the counts came out 8 and 7, and the gate
  # reported that slots never returned while the very next line read
  # "(4 slot(s) free)".  The short anchor cannot be miscounted the same way.
  freed=0
  for _ in $(seq 1 40); do
    f=$(LC_ALL=C grep -a 'slot(s) free)' "$SLOG" | tail -1 \
        | sed -n 's/.*(\([0-9]*\) slot(s) free).*/\1/p' | tr -cd '0-9')
    if [ -n "$f" ] && [ "$f" -ge "$SLOTS" ]; then freed=1; break; fi
    sleep 1
  done
  s_after=$(LC_ALL=C grep -ac 'ssh-shell: slot=' "$SLOG")
  r_after=$(LC_ALL=C grep -ac 'SSH shell REFUSED' "$SLOG")
  # tr -cd: another writer can split this line mid-write, and a torn byte landing
  # in the captured digits made a healthy run print `free=<garbage>4`.
  free_now=$(LC_ALL=C grep -a 'slot(s) free)' "$SLOG" | tail -1 | \
             sed -n 's/.*(\([0-9]*\) slot(s) free).*/\1/p' | tr -cd '0-9')
  printf '%-7s %8d %8d %8d %11d  %d/%d  %s\n' "$n" "$served" "$refused" "$noauth" "$noconn" \
         "$((s_after-s_before))" "$((r_after-r_before))" \
         "$([ "$freed" -eq 1 ] && echo "free=${free_now:-?}" || echo 'SLOTS NEVER RETURNED')"
  [ "$freed" -eq 1 ] || overall=1
  [ "$noconn" -gt 0 ] && untrustworthy=$((untrustworthy+1))
  eval "SERVED_$n=$served REFUSED_$n=$refused NOCONN_$n=$noconn GSPAWN_$n=$((s_after-s_before))"
done

echo
echo "=== guest counters (whole run) ==="
for m in 'ssh-shell: slot=' 'SSH auth ACCEPT' 'SSH shell REFUSED' \
         'SYN drop · conn table full' 'FAULT CapFault' 'root server abort'; do
  printf '  %-32s %s\n' "$m" "$(LC_ALL=C grep -ac "$m" "$SLOG")"
done

echo
if [ "$untrustworthy" -gt 0 ]; then
  echo "INCONCLUSIVE · $untrustworthy round(s) lost clients before they reached the guest."
  echo "               Those rounds say nothing about capacity.  First failing client's stderr tail:"
  for f in "$DIR"/*.err; do
    if ! LC_ALL=C grep -qai 'Connection established\|Connected to 127.0.0.1' "$f"; then
      echo "  --- $(basename "$f") ---"; tail -4 "$f" | sed 's/^/    /'; break; fi
  done
  overall=2
fi

# The claim under test: the documented slot count is actually served, and the
# overflow is refused rather than hung or crashed.
big=$(echo $ROUNDS | tr ' ' '\n' | tail -1)
eval "bs=\${SERVED_$big:-0} br=\${REFUSED_$big:-0} bn=\${NOCONN_$big:-0}"
if [ "$overall" -eq 0 ]; then
  if [ "$bs" -ge "$SLOTS" ]; then
    echo "PASS · $bs of $big simultaneous sessions served (documented slots: $SLOTS)"
  else
    echo "FAIL · only $bs of $big served, below the documented $SLOTS slots"; overall=1
  fi
  if [ "$((bs+br))" -eq "$big" ]; then
    echo "PASS · every client got a verdict: $bs served, $br refused, none left hanging"
  else
    echo "FAIL · $((big-bs-br)) client(s) neither served nor cleanly refused"; overall=1
  fi
fi
faults=$(LC_ALL=C grep -ac 'FAULT CapFault\|root server abort\|cspace exhausted\|PANIC: \|-> thread [0-9]* ended' "$SLOG")
[ "$faults" -eq 0 ] && echo "PASS · no abnormal faults under concurrency" \
                    || { echo "FAIL · $faults abnormal fault(s)"; overall=1; }

echo
echo "(serial: $SLOG · per-client evidence: $DIR/)"
case $overall in
  0) echo "=== CONCURRENCY: PASS ===";;
  2) echo "=== CONCURRENCY: INCONCLUSIVE ===";;
  *) echo "=== CONCURRENCY: FAIL ===";;
esac
exit $overall
