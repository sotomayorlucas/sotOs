#!/usr/bin/env bash
# sotOs · with two SSH sessions live, do the keystrokes reach the RIGHT shell?
#
# WHY THIS EXISTS.  Found by reading, not by a failure — which is the point,
# because nothing in the tree would have failed.  net-synth allocates a shell
# ring slot per connection (synth_shell_slot_alloc / synth_shell_slot_of in
# main.c) and initialises all four with BYTEPIPE_SHELL_IN_VADDR_N(si). But the
# CHANNEL_DATA handler pushes to the UNINDEXED macro:
#
#     bytepipe_push((bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR, data, dlen);
#
# and include/sotnet/bytepipe.h:64 defines that as _N(0). So every session's
# keystrokes may be landing in slot 0's ring regardless of which session typed
# them, while orch reads slot N per sotbox (st->ssh_ring_slot).
#
# If that is what happens, it is worse than a correctness bug:
#   - session B's commands execute in session A's shell;
#   - the forensic transcript attributes input to the wrong session;
#   - and an attacker sees their own typing vanish, or someone else's appear,
#     which is about as loud a tell as a honeypot can produce.
#
# The concurrency gate would not catch it: it measures that sessions are SERVED
# (shell spawned, banner delivered), not that typed input reaches the shell that
# typed it.
#
# WHAT IT ASSERTS.  Two sessions open AT THE SAME TIME, each writing a marker
# file named after itself and then listing what it can see:
#
#   correct routing -> A sees only A's marker, B sees only B's
#   slot-0 collapse -> one session sees both, the other sees neither (or hangs)
#
# The markers are echoed by the shell each session actually runs, so this reads
# the effect, not the plumbing.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18140}
OUT=${OUT:-$HOME/sotOs-gate-logs/ssh-input-routing}
SLOG=$OUT/serial.log
PASSWD=${PASSWD:-hunter2}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[ssh-route] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[ssh-route] missing $t"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
  . build/images/PROVENANCE 2>/dev/null
  echo "[ssh-route] images built from ${short:-?}"
fi

echo "[ssh-route] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[ssh-route] FAIL · :22 never LISTENed"; exit 1; }
sleep 2
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

sess() {                 # $1 = tag, $2 = stagger seconds
  local tag=$1 wait=$2
  ( sleep "$wait"
    printf 'echo ROUTE-%s-alive\n' "$tag";        sleep 10
    printf 'echo %s > /tmp/mark-%s\n' "$tag" "$tag"; sleep 10
    printf 'echo ROUTE-%s-sees $(cat /tmp/mark-* 2>/dev/null | tr "\\n" ",")\n' "$tag"; sleep 18
    printf 'exit\n'; sleep 2 ) | \
    timeout 160 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 \
    2>/dev/null > "$OUT/client-$tag.log"
}

sess A 0 &
PA=$!
sess B 3 &
PB=$!
wait $PA $PB 2>/dev/null

# READ THE SSH CHANNEL, NOT THE CONSOLE. busybox's stdout returns down the
# session that asked for it; only CPython writes to the serial console, because
# the python pool is its own box attached to it. The first version of this gate
# looked at $SLOG and reported "0/2 sessions reached a live shell" in the same
# breath as "shells spawned: 2" -- a contradiction that was entirely its own.
#
# The client log also carries the PROMPT ECHO of each command, so a bare grep
# for the marker matches the request as well as the answer. Drop any line
# carrying the prompt or the literal `echo `, and what is left is output.
said() {            # $1 = client tag, $2 = marker
  LC_ALL=C grep -a "$2" "$OUT/client-$1.log" 2>/dev/null \
    | tr -d '\r' | grep -v 'echo ' | grep -v '#' | head -1
}

echo
echo "=== both sessions alive at once? ==="
LC_ALL=C grep -ac 'ssh-shell.*spawned' "$SLOG" | sed 's/^/  shells spawned (console): /'
echo "=== what each SSH session received ==="
for t in A B; do
  echo "  --- client-$t ---"
  LC_ALL=C grep -a 'ROUTE-' "$OUT/client-$t.log" 2>/dev/null | tr -d '\r' | head -6 | sed 's/^/    /'
done
echo

# Liveness = the session produced ANY of its own output, not specifically the
# first marker. The first `echo` can be typed before that session's shell is
# live and is then simply lost, which says nothing about routing -- the first
# version of this check called a run INCONCLUSIVE on exactly that, while the
# assertion that matters (cross-session leakage) had already passed cleanly.
a_alive=$([ -n "$(said A ROUTE-A-alive)$(said A ROUTE-A-sees)" ] && echo 1 || echo 0)
b_alive=$([ -n "$(said B ROUTE-B-alive)$(said B ROUTE-B-sees)" ] && echo 1 || echo 0)

# Cross-session leakage is the headline and is checked FIRST, because a session
# that receives another's output can still look "alive" by every other measure.
cross=0
if [ -n "$(LC_ALL=C grep -a 'ROUTE-B' "$OUT/client-A.log" 2>/dev/null | head -1)" ]; then
  echo "FAIL · session A's channel carried session B's traffic"; cross=1; fi
if [ -n "$(LC_ALL=C grep -a 'ROUTE-A' "$OUT/client-B.log" 2>/dev/null | head -1)" ]; then
  echo "FAIL · session B's channel carried session A's traffic"; cross=1; fi
[ "$cross" -eq 1 ] && {
  echo "       Keystrokes are not routed per session: one attacker's commands run"
  echo "       in another's shell, and the transcript attributes them to the wrong"
  echo "       session."
  exit 1; }
if [ "$a_alive" -lt 1 ] || [ "$b_alive" -lt 1 ]; then
  echo "INCONCLUSIVE · only $((a_alive + b_alive))/2 sessions reached a live shell,"
  echo "               so there was never a moment with two of them to confuse."
  exit 2
fi
echo "  both sessions reached a live shell"

fail=0
a_sees=$(said A ROUTE-A-sees | sed 's/.*ROUTE-A-sees //')
b_sees=$(said B ROUTE-B-sees | sed 's/.*ROUTE-B-sees //')
echo "  A sees: ${a_sees:-<nothing>}"
echo "  B sees: ${b_sees:-<nothing>}"

case "${a_sees:-}" in *B*) echo "FAIL · session A can see session B's marker — input or filesystem crossed"; fail=1;; esac
case "${b_sees:-}" in *A*) echo "FAIL · session B can see session A's marker — input or filesystem crossed"; fail=1;; esac
case "${a_sees:-}" in *A*) : ;; *) echo "FAIL · session A never saw its OWN marker — its keystrokes did not reach its shell"; fail=1;; esac
case "${b_sees:-}" in *B*) : ;; *) echo "FAIL · session B never saw its OWN marker — its keystrokes did not reach its shell"; fail=1;; esac

[ "$fail" -eq 0 ] && { echo "PASS · each session's keystrokes reached its own shell"; exit 0; }
exit 1
