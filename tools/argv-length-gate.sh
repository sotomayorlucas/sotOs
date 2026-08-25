#!/usr/bin/env bash
# sotOs · does a long guest command actually run, or quietly become another one?
#
# WHY THIS EXISTS.  known-gaps §5k.  orch held the spawn argv in a 512-byte pool
# and `break`-ed on overflow, silently dropping the entries that did not fit,
# then spawned the binary with whatever survived.  For `python3 -u -c "<prog>"`
# that meant any prog over ~497 bytes was spawned as a bare `python3 -u -c`, and
# CPython answered "Argument expected for the -c option" -- on STDERR, which
# does not reach the console, so from outside the command simply vanished.
#
# Measured before the fix, and the arithmetic was exact: "python3" + "-u" + "-c"
# is 14 bytes of pool, so 497 bytes of program is the last that fits in 512.
#
#   490 bytes -> ran      (spawn log: argc=4)
#   500 bytes -> vanished (spawn log: argc=3)
#
# That is not a size limit, it is a WRONG COMMAND: the attacker asked for one
# thing and the honeypot ran another, with no error anywhere they could see.
# Linux's limit for a single argument is 128 KiB.
#
# WHAT IT ASSERTS.  A ladder of command lengths, each carrying a marker at BOTH
# ends with the padding in the middle, and stderr redirected into the console:
#
#   head+tail -> the whole command arrived and ran
#   head only -> it arrived truncated and still ran (the old silent-drop bug)
#   neither   -> it did not run at all
#
# Both markers matter. The first version of this probe put its only marker at
# the START, so truncation past the marker would still have printed -- it could
# not tell "truncated" from "never ran", which is exactly the distinction the
# bug turns on.
#
# `2>&1` is load-bearing, not tidiness. Being blind to stderr is what made three
# unrelated failures -- a missing module, an EINVAL, and this -- all look
# identical from the console. The ladder opens with a deliberate ZeroDivision so
# a run where stderr is NOT reaching us reports INCONCLUSIVE instead of lying.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18139}
OUT=${OUT:-$HOME/sotOs-gate-logs/argv-length}
SLOG=$OUT/serial.log
PASSWD=${PASSWD:-hunter2}
LENS=${LENS:-"440 490 600 1200 4096"}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[argv-len] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[argv-len] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
  . build/images/PROVENANCE 2>/dev/null
  echo "[argv-len] images built from ${short:-?} (dirty=${dirty:-?})"
fi

echo "[argv-len] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[argv-len] FAIL · :22 never LISTENed"; exit 1; }
sleep 2
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

mkcmd() {                       # $1 = exact total length of the -c argument
  local want=$1 head tail n pad
  head="print('ARGVLEN head $want');x='"
  tail="';print('ARGVLEN tail $want')"
  n=$(( want - ${#head} - ${#tail} ))
  [ "$n" -lt 1 ] && n=1
  pad=$(head -c "$n" < /dev/zero | tr '\0' 'p')
  printf '%s%s%s' "$head" "$pad" "$tail"
}

{
  sleep 3
  # WARM-UP. Whatever is sent first is at risk: the session is up but the shell
  # behind it may not be, and that command is simply swallowed. This has now
  # cost two runs — first the stderr control (sent first, always lost, ladder
  # called INCONCLUSIVE), then the 440 rung after I moved the control behind it
  # and handed it the same risk. So send something NOBODY ASSERTS ON first and
  # let it absorb the loss.
  printf 'echo ARGVLEN-warmup\n'; sleep 15
  first=1
  for L in $LENS; do
    printf 'python3 -u -c "%s" 2>&1\n' "$(mkcmd "$L")"
    sleep 12
    if [ "$first" = 1 ]; then
      printf 'python3 -u -c "print(1/0)" 2>&1\n'; sleep 12; first=0
    fi
  done
  # The LAST rung needs more than the inter-rung gap. Every earlier command has
  # the next one's 12 seconds behind it before anything closes; the last has
  # only its own, and CPython here is a heavy 128 MiB box that takes a while to
  # get to its first print. A 1000-byte rung that ran fine mid-ladder was
  # reported as "never ran" purely for being last -- the spawn log said
  # argc=4 (so the program was there) and .ash_history said 1022 (so busybox
  # accepted the whole line). Nothing was wrong except the clock.
  sleep 25
  printf 'exit\n'; sleep 3
} | timeout 360 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 2>/dev/null > "$OUT/client.log"

echo
# Anchor on the guest tag BEFORE extracting: the execve echo of the command
# contains every literal in the probe's own source, and it lands in the log
# EARLIER than the guest's output.
echo "=== argc each python was spawned with ==="
LC_ALL=C grep -ao 'python\] .*spawn argc=[0-9]*' "$SLOG" | head -10
echo

# Print the ladder BEFORE judging the stderr control. A run where the control
# did not fire still measured a threshold, and that threshold is the whole
# point — the first version exited on the control and threw away five clean
# head+tail pairs that had already located the wall to within 100 bytes.
echo "=== the ladder ==="
for L in $LENS; do
  h=no; t=no
  LC_ALL=C grep -qa "guest:.*ARGVLEN head $L" "$SLOG" && h=yes
  LC_ALL=C grep -qa "guest:.*ARGVLEN tail $L" "$SLOG" && t=yes
  if   [ "$h" = yes ] && [ "$t" = yes ]; then echo "  $L bytes : ran in full"
  elif [ "$h" = yes ];                   then echo "  $L bytes : TRUNCATED but ran"
  else                                        echo "  $L bytes : never ran"; fi
done
echo

# The control only matters for INTERPRETING A FAILURE. Its job is to tell
# "never ran" apart from "failed with an error we could not see" — so require
# it only when some rung actually failed. Demanding it on a clean ladder threw
# away a run where every length ran in full, which is the answer the gate
# exists to produce.
anyfail=0
for L in $LENS; do
  LC_ALL=C grep -qa "guest:.*ARGVLEN tail $L" "$SLOG" || anyfail=1
done
if [ "$anyfail" -eq 1 ] && ! LC_ALL=C grep -qai 'guest:.*ZeroDivision' "$SLOG"; then
  echo "INCONCLUSIVE · a rung did not run AND the deliberate ZeroDivisionError"
  echo "               never fired, so stderr visibility is unproven: 'never ran'"
  echo "               cannot be told from 'failed with an error we could not"
  echo "               see'. The ladder above still stands as a measurement."
  exit 2
fi
if LC_ALL=C grep -qai 'guest:.*ZeroDivision' "$SLOG"; then
  echo "  stderr reaches the console (ZeroDivisionError seen) · failures are readable"
else
  echo "  stderr control did not fire — moot here, every rung ran"
fi

fail=0
for L in $LENS; do
  h=no; t=no
  LC_ALL=C grep -qa "guest:.*ARGVLEN head $L" "$SLOG" && h=yes
  LC_ALL=C grep -qa "guest:.*ARGVLEN tail $L" "$SLOG" && t=yes
  if [ "$h" = yes ] && [ "$t" = yes ]; then
    echo "  $L bytes : ran in full"
  elif [ "$h" = yes ]; then
    echo "FAIL · $L bytes : arrived TRUNCATED and ran anyway — a different command"
    fail=1
  else
    echo "FAIL · $L bytes : never ran, and nothing said so"
    fail=1
  fi
done

echo
if LC_ALL=C grep -qa 'guest:.*Argument expected for the -c option' "$SLOG"; then
  echo "FAIL · CPython reported 'Argument expected for the -c option' — the program"
  echo "       argument was dropped from argv before the spawn"
  fail=1
fi
drops=$(LC_ALL=C grep -ac 'arg pool full' "$SLOG")
[ "$drops" -gt 0 ] && echo "  note · $drops explicit pool refusal(s) logged (loud is fine; silent was the bug)"

[ "$fail" -eq 0 ] && { echo "PASS · every length ran the command that was asked for"; exit 0; }
exit 1
