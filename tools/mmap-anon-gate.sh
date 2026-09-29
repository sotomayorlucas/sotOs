#!/usr/bin/env bash
# sotOs · does MAP_SHARED|MAP_ANONYMOUS work, and does flags==0 still fail?
#
# WHY THIS EXISTS.  known-gaps §5j.  The anonymous mmap path asked "is
# MAP_PRIVATE set?" when Linux's rule is "is EXACTLY ONE of MAP_PRIVATE /
# MAP_SHARED set?".  So every MAP_SHARED|MAP_ANONYMOUS mapping was rejected
# with EINVAL -- and that is the DEFAULT for CPython's mmap module:
# `mmap.mmap(-1, n)` issues `mmap(NULL, n, PROT_READ|PROT_WRITE, 0x21, -1, 0)`.
#
# Nothing had hit it because every mmap sotOs normally sees comes from malloc
# and is 0x22 (MAP_PRIVATE|MAP_ANONYMOUS). The one bit that differs is the one
# bit nothing else sets. A honeypot that fails `import mmap; mmap.mmap(-1,4096)`
# is distinguishable from Linux by a two-line script.
#
# THIS GATE IS DIFFERENTIAL, which is what makes it worth more than a token
# check. The guest's CPython binary also runs on the HOST:
#
#   cd ~/sotOs && PYTHONHOME=$PWD/external/python/install \
#     ./external/python/python3.12-static -c '...'
#
# So the same interpreter, the same one-liner, is run against real Linux first
# and against sotOs second, and the gate asserts they AGREE. The expected
# answers are not written down here by me -- they are measured from Linux on
# every run. If CPython changes its defaults, the gate follows.
#
# WHAT IT ASSERTS, both halves on purpose:
#
#   POSITIVE · mmap.mmap(-1, 4096) succeeds AND a write round-trips through the
#              buffer protocol. Buffer access issues zero syscalls, so a
#              successful round-trip proves real writable frames were mapped
#              rather than a plausible return value.
#   NEGATIVE · mmap.mmap(-1, 4096, flags=0) still fails with EINVAL. CPython ORs
#              in MAP_ANONYMOUS for fileno == -1, so flags=0 is exactly the
#              "neither PRIVATE nor SHARED" case. This is THE assertion the fix
#              could have broken: a careless version deletes the check instead
#              of widening it, and leniency is itself a deception tell.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18135}
OUT=${OUT:-$HOME/sotOs-gate-logs/mmap-anon}
SLOG=$OUT/serial.log
PASSWD=${PASSWD:-hunter2}
PYBIN=./external/python/python3.12-static
PYHOME=$PWD/external/python/install

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[mmap-anon] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[mmap-anon] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

# All simple statements at top level: the probe ships folded with `tr '\n' ';'`
# and that fold is invalid for compound statements, so the try/except lives
# inside exec(chr(10).join([...])). chr(10) rather than a backslash escape --
# backslashes do not survive the trip through the layers. See
# tools/test_vfork_gate.sh for the test that enforces this.
PY="import mmap
E1='MMAPANON pos='
E2='MMAPANON neg='
E3='MMAPANON negfail=accepted'
m=mmap.mmap(-1,4096)
m[0:5]=b'hello'
print(E1+bytes(m[0:5]).decode())
m.close()
B=['try:','    q=mmap.mmap(-1,4096,flags=0)','    print(E3)','except OSError as e:','    print(E2+str(e.errno))']
exec(chr(10).join(B))
print('MMAPANON done')"
FOLDED=$(printf '%s' "$PY" | tr '\n' ';')

echo "[mmap-anon] probe is ${#FOLDED} chars"
echo
echo "=== REFERENCE · the same interpreter on real Linux ==="
if [ ! -x "$PYBIN" ]; then
  echo "[mmap-anon] INCONCLUSIVE · $PYBIN absent · cannot establish the reference"
  exit 2
fi
REF=$(PYTHONHOME="$PYHOME" "$PYBIN" -u -c "$FOLDED" 2>&1)
echo "$REF"
ref_pos=$(printf '%s' "$REF" | sed -n 's/.*MMAPANON pos=\([a-z]*\).*/\1/p' | head -1)
ref_neg=$(printf '%s' "$REF" | sed -n 's/.*MMAPANON neg=\([0-9]*\).*/\1/p' | head -1)
if [ -z "$ref_pos" ] || [ -z "$ref_neg" ]; then
  echo "[mmap-anon] INCONCLUSIVE · the reference run did not produce both markers."
  echo "            Without a reference there is nothing to compare sotOs against."
  exit 2
fi
echo "[mmap-anon] Linux says: pos=$ref_pos  neg=$ref_neg"
echo

echo "[mmap-anon] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[mmap-anon] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# -u so that WHERE it stops is the diagnosis: block-buffered stdout loses every
# line already printed when a probe dies part-way.
( sleep 3
  printf 'python3 -u -c "%s"\n' "$FOLDED"
  sleep 60
  printf 'exit\n'; sleep 3 ) | \
  timeout 140 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 2>/dev/null > "$OUT/client.log"

echo
# CPython's stdout goes to the CONSOLE, not the SSH channel.
echo "=== what the guest reported ==="
LC_ALL=C grep -a 'guest:.*MMAPANON' "$SLOG" | head -6
echo "=== mmap rejections on the console (sysno=9 -> -22) ==="
LC_ALL=C grep -a 'syserr.*sysno=9 -> -22' "$SLOG" | head -4
echo

spawned=$(LC_ALL=C grep -ac 'python\] .*spawn argc' "$SLOG")
if [ "$spawned" -lt 1 ]; then
  echo "INCONCLUSIVE · CPython never spawned; nothing exercised mmap."; exit 2
fi
if ! LC_ALL=C grep -qa 'guest:.*MMAPANON' "$SLOG"; then
  echo "INCONCLUSIVE · the probe printed nothing at all. Either the command did"
  echo "               not arrive or CPython died before its first statement --"
  echo "               neither is a statement about mmap."
  exit 2
fi

# Anchor on the guest tag FIRST, then extract. Getting this backwards cost a
# false FAIL on a run that had worked: the execve echo of the command contains
# the literal `MMAPANON pos=` (it is in the probe's source), `grep -o` reduces
# that line to the match so a later `grep -v python3` has nothing left to see,
# and the echo appears EARLIER in the log than the guest's output -- so `head -1`
# took the echo's zero-letter match and reported <none>. Require at least one
# character too, so an empty match can never win.
got_pos=$(LC_ALL=C grep -a 'guest:.*MMAPANON pos=' "$SLOG" \
          | grep -ao 'pos=[a-z][a-z]*' | sed 's/.*=//' | head -1)
got_neg=$(LC_ALL=C grep -a 'guest:.*MMAPANON neg=' "$SLOG" \
          | grep -ao 'neg=[0-9][0-9]*' | sed 's/.*=//' | head -1)
einval=$(LC_ALL=C grep -ac 'syserr.*sysno=9 -> -22' "$SLOG")

fail=0
if [ "$got_pos" = "$ref_pos" ]; then
  echo "  POSITIVE · sotOs pos=$got_pos, Linux pos=$ref_pos · agree"
  echo "             a write round-tripped through the mapping, so real writable"
  echo "             frames were mapped -- buffer access issues no syscalls"
else
  echo "FAIL · POSITIVE · sotOs pos='${got_pos:-<none>}' but Linux pos='$ref_pos'"
  echo "       MAP_SHARED|MAP_ANONYMOUS still does not work"
  fail=1
fi

if LC_ALL=C grep -qa 'guest:.*MMAPANON negfail=accepted' "$SLOG"; then
  echo "FAIL · NEGATIVE · flags==0 was ACCEPTED. The fix got lenient instead of"
  echo "       correct: Linux requires exactly one of PRIVATE/SHARED, and"
  echo "       accepting neither is itself a deception tell."
  fail=1
elif [ "$got_neg" = "$ref_neg" ]; then
  echo "  NEGATIVE · sotOs neg=$got_neg, Linux neg=$ref_neg · agree (EINVAL kept)"
else
  echo "FAIL · NEGATIVE · sotOs neg='${got_neg:-<none>}' but Linux neg='$ref_neg'"
  fail=1
fi

echo "  context  · $einval mmap EINVAL line(s) on the console"
echo "             exactly one is expected here, from the negative case"

[ "$fail" -eq 0 ] && { echo "PASS · sotOs and Linux agree on both halves"; exit 0; }
exit 1
