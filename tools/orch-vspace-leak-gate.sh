#!/usr/bin/env bash
# gate-orch-vspace-leak · REAL headless regression gate for the orch
# window-overflow fallback-frame reclaim fix (#6), plus an HONEST documented
# stub for the execve full-reload vspace reclaim (#8, see the tail of this file).
#
# #6 · orch_parent_new_pages window-overflow fallback leaks orch_vka frames.
#      When a sotbox's 2 MiB client-vspace bookkeeping window (one x86 PT · 512
#      leaf pages) fills, new_pages degrades to the global-bump + orch_vka()
#      fallback.  PRE-fix those fallback frames were neither arena-revoked nor
#      window-counted → a permanent per-overflow leak of orch ROOT pages.
#      POST-fix orch_vspace_window_release (box teardown) unmaps + frees every
#      recorded fallback frame back to orch_vka and decrements g_root_pages_total.
#
#      This gate drives a raw-syscall fixture (tools/eval/leak-probe/
#      vspace_probe.bin · >512 scattered MAP_FIXED regions) in a churn of
#      VSPACE_CHURN_N spawn→reap boxes via the committed operator command
#      `vspace-churn` (temporarily prepended to the demo · reverted on exit), and
#      asserts on the per-spawn `[stats] … root_pages=N` heartbeat:
#        (#6a) the overflow path actually fires headless:
#              `[orch] new_pages: … bookkeeping window full · orch_vka fallback`
#              (the trigger the old stub could not drive without a raw fixture)
#        (#6b) root_pages is FLAT across the churn — the [stats] samples between
#              the `[vspace-churn] start/end` markers vary by < THRESH.
#              POST-fix the fallback frames are reclaimed at each teardown so the
#              count returns to baseline every reap; PRE-fix it climbs by the
#              per-box fallback count (≈128) every overflow box → a large slope.
#        (#6c) no orch abort during the churn.
#
# Exit codes: 0=PASS, 1=FAIL, 2=build/image error, 3=BLOCKED (operator QEMU live / no KVM)
set -uo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)" || exit 2

SLOG=/tmp/sotos-orch-vspace-serial.log
SHELL_SRC=src/sotshell/main.c
QPID=""
THRESH="${THRESH:-256}"        # max tolerated root_pages spread across the churn

# --- operator-QEMU guard (NO pkill · it holds the sotfs.img write lock) -------
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[orch-vspace-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
  echo "[orch-vspace-gate] Ask the operator to exit it, then re-run."
  exit 3
fi
if [ ! -w /dev/kvm ]; then
  echo "[orch-vspace-gate] BLOCKED: /dev/kvm unavailable; this gate requires native KVM for the PCID-enabled image."
  echo "[orch-vspace-gate] Re-run on the operator KVM host."
  exit 3
fi

cleanup() {
  [ -n "${QPID:-}" ] && kill "$QPID" 2>/dev/null
  [ -n "${QPID:-}" ] && wait "$QPID" 2>/dev/null
  # SURGICAL revert · delete ONLY our inserted GATE-TEMP line.
  perl -ni -e 'print unless /auto-reverted by tools\/orch-vspace-leak-gate\.sh/' "$SHELL_SRC" 2>/dev/null
}
trap cleanup EXIT

# --- temporarily prepend `vspace-churn` to demo_commands[] (reverted on exit) --
if ! grep -q 'auto-reverted by tools/orch-vspace-leak-gate.sh' "$SHELL_SRC"; then
  perl -0pi -e 's/(static const char \*demo_commands\[\] = \{\n)/$1        "vspace-churn",   \/\* GATE-TEMP · auto-reverted by tools\/orch-vspace-leak-gate.sh *\/\n/' "$SHELL_SRC"
fi
grep -q 'auto-reverted by tools/orch-vspace-leak-gate.sh' "$SHELL_SRC" \
  || { echo "[orch-vspace-gate] FAILED to insert vspace-churn demo entry"; exit 2; }

echo "[orch-vspace-gate] rebuilding (fresh sotfs.img → defeat stale rwbinstore)…"
rm -f build/images/sotfs.img
just build </dev/null >/tmp/sotos-orch-vspace-build.log 2>&1 \
  || { echo "[orch-vspace-gate] BLOCKED: build failed"; tail -20 /tmp/sotos-orch-vspace-build.log; exit 2; }

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[orch-vspace-gate] missing $t after build"; exit 2; }
done

: > "$SLOG"
TIMEOUT="${TIMEOUT:-600}"

echo "[orch-vspace-gate] booting headless (serial → $SLOG, timeout=${TIMEOUT}s)…"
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

DEADLINE=$(( $(date +%s) + TIMEOUT - 10 ))
while true; do
  grep -qa '\[vspace-churn\] end' "$SLOG" 2>/dev/null && break
  kill -0 "$QPID" 2>/dev/null || { echo "[orch-vspace-gate] QEMU exited before churn end"; break; }
  [ "$(date +%s)" -ge "$DEADLINE" ] && { echo "[orch-vspace-gate] TIMEOUT waiting for [vspace-churn] end"; break; }
  sleep 2
done
sleep 1
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null || true
QPID=""

echo
echo "=== orch window-overflow fallback-frame reclaim gate (#6) ==="
fail=0

started=$(grep -ac '\[vspace-churn\] start' "$SLOG")
ended=$(grep -ac '\[vspace-churn\] end' "$SLOG")
echo "INFO · vspace-churn start=$started end=$ended"
if [ "$ended" -lt 1 ]; then
  echo "FAIL · vspace-churn never completed (box reaped / never ran) — serial tail:"
  tail -25 "$SLOG" | tr -d '\000'; fail=1
fi

# ── #6a · the window-overflow fallback path actually fired headless ──────────
ov=$(grep -ac 'bookkeeping window full' "$SLOG")
if [ "$ov" -ge 1 ]; then
  echo "PASS #6a · window-overflow fallback fired x$ov (the >512-region trigger is driven headless)"
else
  echo "FAIL #6a · no 'bookkeeping window full · orch_vka fallback' — the fixture did not overflow the window"; fail=1
fi

# ── precondition · the per-box overflow must FIT the shared 512-record pool ──
# If 'fallback record pool full' fired, the fix degraded to its by-design
# untracked leak (pool exhausted by the persistent boxes + this churn) — root_pages
# would then climb even POST-fix, so the flatness check below is not valid.  The
# fixture sizes REGIONS to stay inside the free pool; flag it if that broke.
poolfull=$(grep -ac 'fallback record pool full' "$SLOG")
if [ "$poolfull" -eq 0 ]; then
  echo "PASS #6(pool) · no 'fallback record pool full' (overflow fit the pool · reclaim can be exact)"
else
  echo "FAIL #6(pool) · 'fallback record pool full' x$poolfull — the churn exhausted the shared fallback pool;"
  echo "               lower REGIONS in tools/eval/leak-probe/vspace_probe.c (root_pages flatness is invalid here)"; fail=1
fi

# ── #6b · root_pages FLAT across the churn ───────────────────────────────────
# Collect the [stats] root_pages samples emitted BETWEEN the churn start/end
# markers and assert their spread (max-min) < THRESH.  POST-fix the per-box
# fallback frames are reclaimed at teardown → flat; PRE-fix root_pages climbs
# ~128/overflow-box → a large spread.
mapfile -t RP < <(tr -d '\000\r' < "$SLOG" | awk '
    /\[vspace-churn\] start/ {inwin=1}
    /\[vspace-churn\] end/   {inwin=0}
    inwin && /\[stats\] / {
        for (i=1;i<=NF;i++) if ($i ~ /^root_pages=[0-9]+$/) { sub(/root_pages=/,"",$i); print $i }
    }')
n=${#RP[@]}
if [ "$n" -lt 2 ]; then
  echo "FAIL #6b · only $n [stats] root_pages sample(s) inside the churn window (need ≥2) — cannot measure the slope"
  echo "          (raise VSPACE_CHURN_N so the churn spans ≥2 STATS_EVERY=25 heartbeats)"; fail=1
else
  mn=${RP[0]}; mx=${RP[0]}
  for v in "${RP[@]}"; do [ "$v" -lt "$mn" ] && mn=$v; [ "$v" -gt "$mx" ] && mx=$v; done
  spread=$(( mx - mn ))
  echo "INFO · root_pages samples in churn (n=$n): ${RP[*]} · min=$mn max=$mx spread=$spread (THRESH=$THRESH)"
  if [ "$spread" -lt "$THRESH" ]; then
    echo "PASS #6b · root_pages FLAT across the churn (spread=$spread < $THRESH · fallback frames reclaimed each teardown)"
  else
    echo "FAIL #6b · root_pages climbed (spread=$spread ≥ $THRESH) — window-overflow fallback frames leaked per box"; fail=1
  fi
fi

# ── #6c · no orch abort during the churn ─────────────────────────────────────
abort=$(grep -acE 'root server abort|Assertion failed' "$SLOG")
if [ "$abort" -eq 0 ]; then
  echo "PASS #6c · no orch abort during the churn"
else
  echo "FAIL #6c · orch abort x$abort during the churn — serial tail:"; tail -12 "$SLOG" | tr -d '\000'; fail=1
fi

echo "=== $( [ $fail -eq 0 ] && echo 'ORCH-VSPACE-LEAK (#6): PASS' || echo 'ORCH-VSPACE-LEAK (#6): FAIL' ) ==="

# ─────────────────────────────────────────────────────────────────────────────
# #8 · execve full-reload overwrote st->client_vspace without reclaiming it.
#      DOCUMENTATION STUB · NOT an automated assertion (intractable headless).
#
#      Trigger: a process that execs several DYNAMIC images in ONE box WITHOUT
#      forking (exec/re-exec chain) → PRE-fix the box's arena frame use grows
#      monotonically across the chain until a create_client_vspace / load deep in
#      the chain ENOMEMs.  POST-fix execve calls orch_reclaim_client_vspace()
#      FIRST, freeing the box's owned DATA/heap/stack frames back to the arena, so
#      the chain runs much deeper.  Expected per-exec signal:
#          [execve] pid=N reclaiming old vspace before full reload
#      UAF-safety (asserted by the fix, not here): the reclaim is SKIPPED for a
#      vfork child (borrowed parent PML4) and for a TEXT owner with a live forked
#      sharer (sotbox_has_live_text_sharer).
#
#      Why still a stub: a raw-syscall fixture cannot drive a multi-image DYNAMIC
#      exec chain (it would need the real ld-musl/ld-linux loader + several
#      distinct dynamic targets staged in the guest, with NO intervening fork) —
#      that is a real-userland scenario, not a -nostdlib probe.  Driving it would
#      need an in-guest shell `exec`-chain through several dynamic ELFs; the
#      busybox canary shell's `exec` is a single replace, not a deep chain.  The
#      reclaim PATH is, however, exercised on every fork-child-execs-dynamic in
#      tools/bbsh-gate.sh / the SSH-shell gates (the common full-reload path).
echo
echo "=== gate-orch-vspace-leak · #8 (execve vspace reclaim) ==="
echo "STUB · exec-chain of DYNAMIC images in one box is not expressible as a raw"
echo "       -nostdlib probe (needs the real loader + multiple dynamic targets,"
echo "       no intervening fork) · left an HONEST stub · see this file's tail."
echo "       Expected post-fix signal: '[execve] pid=N reclaiming old vspace …'."

echo "(serial: $SLOG · throwaway vspace-churn demo entry auto-reverted)"
exit $fail
