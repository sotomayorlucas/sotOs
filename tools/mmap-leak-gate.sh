#!/usr/bin/env bash
# gate-mmap-leak · REAL headless regression gate for the two mmap/munmap
# resource-accounting fixes (#3, #4).  Replaces the former DOCUMENTATION STUB —
# their triggers need raw syscalls the busybox/bbsh canary shell cannot issue, so
# this gate drives a raw-syscall -nostdlib guest fixture (tools/eval/leak-probe/
# leak_probe.bin, spawned via the committed operator command `leak-probe`).
#
# It boots headless, temporarily prepends `leak-probe` to the sotShell demo (so
# the fixture runs deterministically inside the boot window · reverted on exit),
# and asserts the post-fix invariants below.  Each assertion is chosen to TRIP on
# the UNFIXED tree (argued inline), so a PASS is meaningful.
#
#   #3 · file-backed mmap leaks reservation+frame CSLOT on a seed-read error.
#        Trigger: fd=open("/",O_RDONLY); 3000x mmap(NULL,4096,PROT_READ,
#        MAP_PRIVATE,fd,0) → each op_read of the directory fd fails (EISDIR) →
#        seed_fail.  PRE-fix seed_fail leaked the frame's CSLOT (+ reservation)
#        every call → the box's cslot high-watermark climbs ~1/call.  POST-fix
#        seed_fail unmaps the frame (vka reclaims the cslot to the arena cslot
#        free-list) + frees the reservation → the watermark stays at the box's
#        tiny steady state.  The watermark is reported on the box-TEARDOWN line:
#            [arena] revoke ut=… · reclaimed (+swept K cslots) · … retyped=U …
#        where K = the cslot high-watermark and U = frames retyped (≈ the 3000
#        seed_fail allocations · identifies the leak_probe box).  Asserts:
#          (#3a) the leak_probe box (max U) swept K < 1000 cslots
#                (post-fix K≈the setup footprint; PRE-fix K≈3000+footprint → FAIL)
#          (#3b) NO orch abort / sel4 assertion during the run (the box ran clean)
#          (#3c) `[leak-probe] DONE` reached        (the loop completed · box reaped)
#        NOTE the loop is bounded at 3000 (< the ~8147-frame arena untyped-
#        exhaustion point): the arena utspace_free is a no-op, so every seed_fail
#        consumes one untyped frame regardless of the CSLOT fix · looping to the
#        cslot ceiling would abort the orch on untyped exhaustion in BOTH trees.
#
#   #4 · munmap walked a guest-controlled length with no count cap.
#        mcap_probe.bin (its OWN sotbox · pristine vspace) maps one anon page at
#        0x40000000, then munmap(0x40000000, 0x1c0000000) (clamps to
#        [0x40000000,0x200000000) ≈ 1.8M pages).  POST-fix the per-munmap walk is
#        capped to start + LUCAS_MUNMAP_MAX_PAGES (65536), so the reclaim prints an
#        EFFECTIVE end of 0x50000000.  PRE-fix the walk runs the whole clamped span
#        (printed end 0x200000000) and the ~3.6M-lookup pass freezes the orch.
#        Asserts:
#          (#4a) the `[munmap] ... reclaimed N frame(s) [0x40000000..0xEND)` end
#                == 0x50000000 (the cap)            (pre-fix: 0x200000000 → FAIL)
#          (#4b) `[mcap-probe] DONE` + no fault/abort (box survived · responsive)
#
# Exit codes: 0=PASS, 1=FAIL, 2=build/image error, 3=BLOCKED (operator QEMU live / no KVM)
set -uo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)" || exit 2

SLOG=/tmp/sotos-mmap-leak-serial.log
SHELL_SRC=src/sotshell/main.c
QPID=""

# --- operator-QEMU guard (NO pkill · it holds the sotfs.img write lock) -------
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[mmap-leak-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
  echo "[mmap-leak-gate] Ask the operator to exit it, then re-run."
  exit 3
fi
if [ ! -w /dev/kvm ]; then
  echo "[mmap-leak-gate] BLOCKED: /dev/kvm unavailable; this gate requires native KVM for the PCID-enabled image."
  echo "[mmap-leak-gate] Re-run on the operator KVM host."
  exit 3
fi

cleanup() {
  [ -n "${QPID:-}" ] && kill "$QPID" 2>/dev/null
  [ -n "${QPID:-}" ] && wait "$QPID" 2>/dev/null
  # SURGICAL revert · delete ONLY our inserted GATE-TEMP line (never `git checkout`,
  # which would also wipe any other uncommitted edits in this file).
  perl -ni -e 'print unless /auto-reverted by tools\/mmap-leak-gate\.sh/' "$SHELL_SRC" 2>/dev/null
}
trap cleanup EXIT

# --- temporarily prepend `leak-probe` + `mcap-probe` to demo_commands[] (#3 and
#     #4 each run in their OWN sotbox · reverted on exit) ------------------------
if ! grep -q 'auto-reverted by tools/mmap-leak-gate.sh' "$SHELL_SRC"; then
  perl -0pi -e 's/(static const char \*demo_commands\[\] = \{\n)/$1        "leak-probe", "mcap-probe",   \/\* GATE-TEMP · auto-reverted by tools\/mmap-leak-gate.sh *\/\n/' "$SHELL_SRC"
fi
grep -q 'auto-reverted by tools/mmap-leak-gate.sh' "$SHELL_SRC" \
  || { echo "[mmap-leak-gate] FAILED to insert leak-probe/mcap-probe demo entries"; exit 2; }

echo "[mmap-leak-gate] rebuilding (fresh sotfs.img → defeat stale rwbinstore)…"
rm -f build/images/sotfs.img
just build </dev/null >/tmp/sotos-mmap-leak-build.log 2>&1 \
  || { echo "[mmap-leak-gate] BLOCKED: build failed"; tail -20 /tmp/sotos-mmap-leak-build.log; exit 2; }

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[mmap-leak-gate] missing $t after build"; exit 2; }
done

: > "$SLOG"
TIMEOUT="${TIMEOUT:-480}"

echo "[mmap-leak-gate] booting headless (serial → $SLOG, timeout=${TIMEOUT}s)…"
timeout "$TIMEOUT" qemu-system-x86_64 \
  -m 4096 -display none -vga none -serial "file:${SLOG}" -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  </dev/null &
QPID=$!

# Poll until BOTH fixtures signal DONE (mcap-probe runs second) or QEMU exits.
DEADLINE=$(( $(date +%s) + TIMEOUT - 10 ))
while true; do
  grep -qa '\[mcap-probe\] DONE' "$SLOG" 2>/dev/null && break
  kill -0 "$QPID" 2>/dev/null || { echo "[mmap-leak-gate] QEMU exited before DONE"; break; }
  [ "$(date +%s)" -ge "$DEADLINE" ] && { echo "[mmap-leak-gate] TIMEOUT waiting for [mcap-probe] DONE"; break; }
  sleep 2
done
sleep 1
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null || true
QPID=""

echo
echo "=== mmap/munmap resource-leak regression gate (#3, #4) ==="
fail=0
g(){ grep -ac "$1" "$SLOG"; }

done3line=$(grep -a '\[leak-probe\] #3 done' "$SLOG" | head -1)
donemark3=$(g '\[leak-probe\] DONE')
donemark4=$(g '\[mcap-probe\] DONE')
echo "INFO · leak-probe DONE=$donemark3  ·  mcap-probe DONE=$donemark4"
[ -n "$done3line" ] && echo "INFO · $done3line"
mcapline=$(grep -a '\[mcap-probe\] mmap=' "$SLOG" | head -1)
[ -n "$mcapline" ] && echo "INFO · $mcapline"

if [ "$donemark3" -lt 1 ]; then
  echo "FAIL · #3 fixture never reached [leak-probe] DONE — serial tail:"; tail -20 "$SLOG" | tr -d '\000'; fail=1
fi
if [ "$donemark4" -lt 1 ]; then
  echo "FAIL · #4 fixture never reached [mcap-probe] DONE — serial tail:"; tail -20 "$SLOG" | tr -d '\000'; fail=1
fi

# ── #3a · the leak_probe box swept FEW cslots at teardown ────────────────────
# Parse every "[arena] revoke … (+swept K cslots) … retyped=U …" line; the
# leak_probe box is the one with the highest U (it did ~3000 seed_fail allocs).
# POST-fix its K is small (cslots reclaimed in-life); PRE-fix K≈3000+ (leaked).
read -r LP_RETYPED LP_SWEPT < <(
  grep -a 'arena\] revoke' "$SLOG" | tr -d '\000' \
  | sed -nE 's/.*\(\+swept ([0-9]+) cslots\).*retyped=([0-9]+).*/\2 \1/p' \
  | sort -rn | head -1)
LP_RETYPED=${LP_RETYPED:-0}; LP_SWEPT=${LP_SWEPT:-0}
echo "INFO · leak_probe box revoke: retyped=$LP_RETYPED swept=$LP_SWEPT cslots"
if [ "$LP_RETYPED" -lt 1000 ]; then
  echo "FAIL #3a · no revoke line with retyped≥1000 — the leak_probe box's teardown was not observed"; fail=1
elif [ "$LP_SWEPT" -lt 1000 ]; then
  echo "PASS #3a · leak_probe box swept only $LP_SWEPT cslots despite retyped=$LP_RETYPED (seed_fail reclaimed the cslot every call)"
else
  echo "FAIL #3a · leak_probe box swept $LP_SWEPT cslots (≈retyped=$LP_RETYPED) — seed_fail leaked one cslot per call"; fail=1
fi

# ── #3b · no orch abort / sel4 assertion during the run ──────────────────────
abort=$(grep -acE 'root server abort|Assertion failed|Insufficient memory|EXHAUSTED' "$SLOG")
if [ "$abort" -eq 0 ]; then
  echo "PASS #3b · no orch abort / arena-exhaustion during the run"
else
  echo "FAIL #3b · orch abort / arena exhaustion x$abort during the run — serial tail:"; tail -12 "$SLOG" | tr -d '\000'; fail=1
fi
# sanity: every mmap failed as expected (neg==ITERS) · not a pre/post differentiator
if [ -n "$done3line" ]; then
  neg=$(echo "$done3line" | grep -oE 'neg=[0-9-]+' | grep -oE '[0-9-]+')
  echo "INFO · #3 loop: $done3line (neg=$neg should equal iters)"
fi

# ── #4a · munmap reclaim end == cap (0x50000000) ─────────────────────────────
# mcap_probe maps ONE anon page at 0x40000000 then munmaps the 7 GiB range; the
# reclaim line's END field reveals the effective walk bound.  (Only mcap_probe
# munmaps at 0x40000000 — leak_probe never munmaps — so this line is unambiguous.)
rline=$(grep -a 'reclaimed' "$SLOG" | grep -aoE '\[0x40000000\.\.0x[0-9a-f]+\)' | sort -u)
if [ -n "$rline" ]; then
  echo "INFO · munmap reclaim window(s) at 0x40000000: $rline"
  capped=$(echo "$rline" | grep -c '0x40000000\.\.0x50000000)')
  uncapped=$(echo "$rline" | grep -c '0x40000000\.\.0x200000000)')
  if [ "$uncapped" -gt 0 ]; then
    echo "FAIL #4a · munmap walked the full clamped span (end=0x200000000) — page-walk NOT capped"; fail=1
  elif [ "$capped" -gt 0 ]; then
    echo "PASS #4a · munmap reclaim end=0x50000000 (capped at start + 65536 pages · LUCAS_MUNMAP_MAX_PAGES)"
  else
    echo "WARN #4a · reclaim end is neither the cap nor the full span ($rline) — inspect manually"
  fi
else
  echo "WARN #4a · no '[munmap] ... reclaimed ... [0x40000000..)' line (the sentinel page was not reclaimed); relying on #4b only"
fi

# ── #4b · box survived the multi-GiB munmap (responsive · no fault/abort) ────
if [ "$donemark4" -ge 1 ]; then
  echo "PASS #4b · box returned from munmap(0x40000000,0x1c0000000) and stayed responsive ([mcap-probe] DONE)"
else
  echo "FAIL #4b · no '[mcap-probe] DONE' — box did not return from the multi-GiB munmap"; fail=1
fi
# a fault/abort during the fixtures would corrupt the run
flt=$(grep -acE 'non-syscall fault cap reached|VMFault|cap fault|root server abort' "$SLOG")
[ "$flt" -eq 0 ] || { echo "FAIL #4b · fault/abort signal x$flt during the fixture run"; fail=1; }

echo "=== $( [ $fail -eq 0 ] && echo 'MMAP-LEAK (#3,#4): PASS' || echo 'MMAP-LEAK (#3,#4): FAIL' ) ==="
echo "(serial: $SLOG · throwaway leak-probe/mcap-probe demo entries auto-reverted)"
exit $fail
