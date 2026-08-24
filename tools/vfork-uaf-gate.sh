#!/usr/bin/env bash
# sotOs · does a vfork child, on _exit, free its PARENT's reservation list?
#
# WHY THIS EXISTS.  known-gaps §5d.  vfork() shallow-copies the parent state and
# deliberately keeps the address space shared, so the child's
# client_vspace_abs.data still points at the PARENT's client_vspace_data (the
# binding is made once, on the parent, at lucas_l1.c:64; only the regular fork
# path memsets it).  The child nonetheless acquires its own arena, so neither
# early-out in sotbox_destroy fires, and teardown called
# orch_free_client_reservations through the parent's pointer -- freeing every
# malloced reservation node and NULLing reservation_head on a parent that vfork
# has, by then, already resumed.
#
# The execve path was never affected: it memsets client_vspace_abs at
# execve.c:1248 before any teardown.  The exposed path is vfork + _exit with no
# execve -- which is exactly what posix_spawn(3) does when the exec fails.  Both
# musl and glibc implement posix_spawn as clone(CLONE_VM|CLONE_VFORK), and on
# exec failure the child reports errno through its pipe and _exit()s.  The
# fault-loop comment names the case in so many words: "exec failed -> glibc
# spawn helper _exit()s".
#
# Nothing in the tree could have caught it.  vfork does not appear once in a
# full endurance run: 0 occurrences across 886 SSH sessions of busybox traffic.
# It is reachable, not exercised -- so it needed a probe built to reach it.
#
# WHAT IT ASSERTS, and it asserts all three on purpose:
#
#   REACHED     · the guest log carries "VFORK-RESUME", printed only by
#                 sotbox_vfork_resume_parent.  Without this the gate proves
#                 nothing at all: a posix_spawn that never took the vfork path
#                 would sail through every other check below.  This is the
#                 INCONCLUSIVE gate, checked first.
#   BEHAVIOUR   · after the failed spawns the parent allocates ~48 MiB, which
#                 forces mmap -> vspace_reserve_range_at -> a walk of the very
#                 list the child may have freed, and then reports back.  A
#                 parent that never prints stage=alloc did not survive it.
#   MECHANISM   · the log carries "reservation list is borrowed", which only the
#                 ownership test in sotbox_destroy prints.  Behaviour alone is
#                 not enough: CPython could survive for reasons that have
#                 nothing to do with the code under test, and a silent
#                 corruption looks identical to a fix until something else
#                 walks the freed list.
#
# Run it on the UNPATCHED image first -- it is a before/after instrument, not
# only a regression gate, and the "before" is what makes the "after" mean
# something.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18131}
OUT=${OUT:-$HOME/sotOs-gate-logs/vfork-uaf}
SLOG=$OUT/serial.log
CLOG=$OUT/client.log
SPAWNS=${SPAWNS:-8}
MIB=${MIB:-48}
# The PRE-vfork anonymous region. Big enough that sotOs reserves it lazily
# rather than mapping it up front -- a lazy reservation is the thing whose loss
# is observable at all.
LAZY_MIB=${LAZY_MIB:-64}
PASSWD=${PASSWD:-hunter2}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[vfork-uaf] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[vfork-uaf] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

# Report what built the IMAGES, not what the tree happens to be at. Those two
# part company the moment anyone syncs or commits without rebuilding, and then
# a result gets filed under a commit that did not produce it. `just build`
# stamps build/images/PROVENANCE; if it is absent the images predate the stamp
# and the only honest thing to say is that we do not know.
if [ -f build/images/PROVENANCE ]; then
  . build/images/PROVENANCE 2>/dev/null
  echo "[vfork-uaf] images built from: ${short:-?} on ${branch:-?} (dirty=${dirty:-?}, built ${built:-?})"
  [ "${commit:-x}" = "$(git rev-parse HEAD)" ] \
    || echo "[vfork-uaf] NOTE · tree is at $(git rev-parse --short HEAD), images are NOT from it"
else
  echo "[vfork-uaf] images built from: UNKNOWN (no build/images/PROVENANCE)"
  echo "[vfork-uaf] tree is at $(git rev-parse --short HEAD) · do NOT assume the images match it"
fi
echo "[vfork-uaf] booting..."
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 150); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[vfork-uaf] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# posix_spawn to a path that cannot exist: the child clones with CLONE_VFORK,
# fails the execve, and _exit()s without ever getting its own vspace -- the one
# shape that leaves client_vspace_abs still aimed at the parent at teardown.
# Then make the parent do the thing that walks the list the child may have
# freed.
#
# WHICH THING, exactly -- the first version of this probe got it wrong and said
# PASS on an unpatched image. orch_free_client_reservations NULLs
# reservation_head; it leaves no dangling pointer for anyone to dereference. So
# nothing crashes on the spot. What breaks is that the parent's vspace now
# believes it holds NO reservations, and the reservations that matter are the
# ones RESERVED BUT NOT YET MAPPED -- touching those is what needs a live
# reservation to turn the fault into a mapping.
#
# The first probe allocated AFTER the spawns, so it built a fresh reservation
# against an empty list and worked perfectly, and it used bytearray(n), which
# zero-fills and therefore touches every page up front, leaving nothing lazy.
# It missed the bug twice over.
#
# So: mmap.mmap(-1, n) (anonymous, pages untouched), touch ONE page before the
# spawns, touch the LAST page after. That exercises a pre-existing lazy
# reservation. The post-spawn bytearray stays as a second, weaker check.
#
# The probe ships as `python3 -c "<one line>"`, folded with `tr '\n' ';'` below,
# and that fold is only valid for SIMPLE statements. The loop and the try/except
# therefore live inside exec(chr(10).join([...])): chr(10) rather than a
# backslash escape, because backslashes do not survive the trip through the
# layers. tools/test_vfork_gate.sh compiles the folded result and asserts every
# top-level statement is simple -- the first version of this probe was a plain
# syntax error, which no amount of booting would have diagnosed clearly.
PY="import os, mmap
print('VFORKUAF stage=start')
M=mmap.mmap(-1, ${LAZY_MIB}*1024*1024)
M[0:1]=b'x'
print('VFORKUAF stage=pre ok mib=${LAZY_MIB}')
P='/nonexistent-sotos-probe'
n=0
B=['for i in range(${SPAWNS}):','    try:','        os.posix_spawn(P, [P], {})','    except Exception:','        n=n+1']
exec(chr(10).join(B))
print('VFORKUAF stage=spawned failed=%d' % n)
M[-1:]=b'y'
print('VFORKUAF stage=retouch ok')
b=bytearray(${MIB}*1024*1024)
b[0]=1; b[-1]=2
print('VFORKUAF stage=alloc ok mib=%d' % (len(b)//(1024*1024)))
del b
c=bytearray(8*1024*1024)
print('VFORKUAF stage=done second=%d' % len(c))"

( sleep 3
  # -u is load-bearing, not tidiness. Without it CPython block-buffers stdout,
  # so a probe that dies part-way loses every line it had already "printed" --
  # including stage=start. The first refined run reported NOTHING and looked
  # like the command never arrived, when it may equally have been the probe
  # dying after printing. Unbuffered, where it stops IS the diagnosis.
  printf 'python3 -u -c "%s"\n' "$(printf '%s' "$PY" | tr '\n' ';')"
  sleep 90
  printf 'exit\n'; sleep 3 ) | \
  timeout 160 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 2>/dev/null > "$CLOG"

echo
# CPython's stdout goes to the CONSOLE, not the SSH channel -- the python pool is
# its own heavy box attached to the serial console. Reading the client log here
# is the mistake the futex gate already made once; key on the guest tag instead.
echo "=== what the guest reported (console, not the SSH channel) ==="
LC_ALL=C grep -a 'guest:.*VFORKUAF' "$SLOG" | head -6
echo "=== vfork path actually taken? ==="
LC_ALL=C grep -a 'VFORK-RESUME' "$SLOG" | head -4
echo "=== the ownership test in sotbox_destroy ==="
LC_ALL=C grep -a 'reservation list is borrowed' "$SLOG" | head -4
echo "=== anything that looks like the parent came apart ==="
LC_ALL=C grep -aE 'VM fault|cap fault|unhandled|reserve_range_at.*failed|PANIC|assertion' "$SLOG" | head -8
echo

resumes=$(LC_ALL=C grep -ac 'VFORK-RESUME' "$SLOG")
borrowed=$(LC_ALL=C grep -ac 'reservation list is borrowed' "$SLOG")
spawned=$(LC_ALL=C grep -ac 'python\] .*spawn argc' "$SLOG")

if [ "$spawned" -lt 1 ]; then
  echo "INCONCLUSIVE · CPython never spawned, so nothing called posix_spawn."
  exit 2
fi
# Order these from "did anything happen at all" outward. The first version
# checked VFORK-RESUME first and reported "posix_spawn did not take the vfork
# path" for a run where the probe had never printed its FIRST line -- pointing
# at the product when the probe was the thing that failed.
if ! LC_ALL=C grep -qa 'guest:.*VFORKUAF stage=start' "$SLOG"; then
  echo "INCONCLUSIVE · the probe never printed stage=start, its first statement."
  echo "               Nothing below is about sotOs: either the command did not"
  echo "               arrive intact, or CPython died before executing it."
  echo "               Command as echoed (log truncates at 256 chars):"
  LC_ALL=C grep -ao 'python3 -u -c .*' "$SLOG" | head -1
  exit 2
fi
if [ "$resumes" -lt 1 ]; then
  echo "INCONCLUSIVE · no VFORK-RESUME on the console: posix_spawn did not take"
  echo "               the vfork path on this build, so the probe never reached"
  echo "               the code under test. Everything below would be vacuous."
  exit 2
fi
echo "  vfork path taken : $resumes VFORK-RESUME line(s)"

fail=0
if ! LC_ALL=C grep -qa 'guest:.*VFORKUAF stage=pre' "$SLOG"; then
  echo "INCONCLUSIVE · the probe never reported stage=pre, so the pre-vfork lazy"
  echo "               region was never created (mmap module missing?). The"
  echo "               load-bearing check below would be vacuous."
  exit 2
fi

# THE load-bearing check. stage=retouch touches the last page of a region that
# was reserved BEFORE the vfork and never mapped -- the only thing whose loss is
# observable. A parent that dies here, or never prints it, is a parent whose
# reservations went away underneath it. The first version of this gate had no
# such stage and reported the parent "survived" on an image with the bug.
if LC_ALL=C grep -qa 'guest:.*VFORKUAF stage=retouch' "$SLOG"; then
  echo "  lazy region      : survived · touched an unmapped page of a ${LAZY_MIB} MiB"
  echo "                     region reserved BEFORE the vfork children were reaped"
else
  echo "FAIL · parent never printed stage=retouch · touching a page of its own"
  echo "       pre-vfork lazy region did not come back. That is the reservation"
  echo "       list going away underneath a running parent."
  fail=1
fi

if LC_ALL=C grep -qa 'guest:.*VFORKUAF stage=done' "$SLOG"; then
  echo "  fresh mmap       : reached stage=done after $((MIB)) MiB + 8 MiB more"
else
  if LC_ALL=C grep -qa 'guest:.*VFORKUAF stage=alloc' "$SLOG"; then
    echo "FAIL · parent reached stage=alloc but never stage=done"
  elif LC_ALL=C grep -qa 'guest:.*VFORKUAF stage=spawned' "$SLOG"; then
    echo "FAIL · parent survived the spawns but died on the fresh allocation"
  else
    echo "FAIL · parent never got past the posix_spawn loop"
  fi
  fail=1
fi

if [ "$borrowed" -ge 1 ]; then
  echo "  mechanism        : $borrowed teardown(s) declined to free a borrowed list"
else
  echo "  mechanism        : the ownership test never fired."
  echo "                     On a PATCHED build that is a FAIL -- a vfork child was"
  echo "                     reaped and the guard did not see it. On the unpatched"
  echo "                     build it is expected, and is the 'before' reading."
  fail=1
fi

[ "$fail" -eq 0 ] && { echo "PASS · vfork child reaped without touching the parent's reservation list"; exit 0; }
exit 1
