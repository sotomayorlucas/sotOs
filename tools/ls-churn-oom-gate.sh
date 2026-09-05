#!/usr/bin/env bash
# gate-ls-churn-oom · validate the in-life ARENA RECLAIM on the LIGHT path.
#
# Companion to tools/arena-churn-gate.sh — that gate exercises the HEAVY arena
# (python mmaps+frees 300 MiB).  This gate exercises the *regular* ("light")
# arena, where the bug actually bit: `ls` (busybox-static, ~1 MiB) runs in a
# light arena, and for any non-heavy arena `lucas_sys_munmap` was a NO-OP — it
# never unmapped or recycled frames, and the in-life frame free-list was
# disabled.  So musl's normal mmap->munmap->mmap allocator churn turned into
# monotonic, unreclaimed mmap growth: each `ls` retyped fresh frames that were
# never reused, climbing toward the arena's 8192-cslot ceiling
# (`cspace exhausted`), after which the box was reaped code=1.  The persistent
# canary shell is also a light arena. The MMAP diagnostic counts copied frames
# separately from the virtual window; this gate now checks both frame reclaim
# and bounded address allocation after mmap tail trimming.
#
# This gate boots to the interactive canary shell (bbsh), drives a tight `ls`
# loop over populated sysroot dirs, and asserts the regression signals from
# the diagnosis:
#   (a) ZERO `cspace exhausted` (the light arena never hit the cslot ceiling),
#   (b) every `ls` exited code=0 (no `exited code=1`, no `non-syscall fault cap
#       reached` — no ls child reaped on OOM),
#   (c) the per-fork `region MMAP ... N pages copied` count does NOT grow
#       monotonically across iterations (first ~= last, small jitter ok),
#   (d) the regular-arena revoke DIAG shows `reused>0` AND `[munmap] ... reclaimed
#       ... frame(s)` fired (the LIGHT arena recycled frames — was reused=0).
#   (e) each forked child is delivered to wait4 exactly once, by wake OR reap.
#   (f) the virtual address window remains bounded across the 50 iterations.
#
# BEFORE the fix this gate FAILS (reproduces cspace-exhausted / code=1 / reused=0
# / monotonic region-MMAP growth).  AFTER ungating the reclaim for regular arenas
# it PASSES.  NOT network-dependent.  Drives a real typed session over the serial
# console; NEVER pkills the operator's QEMU (reports BLOCKED on the write lock).
#
# Exit codes: 0=PASS, 1=FAIL, 2=build/image error, 3=BLOCKED (operator QEMU live)
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

# Keep the published command; the common runner owns evidence and processes.
if [ "${SOTOS_GATE_ACTIVE:-}" != "ls-churn" ]; then
  exec python3 tools/run/gate.py ls-churn "$@"
fi
source tools/run/gate-runtime.sh

SLOG="$GATE_DIR/serial.log"
IN="$GATE_RUNTIME/input.fifo"

# --- operator-QEMU guard (no pkill · it holds the sotfs.img write lock) ---
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[ls-churn-gate] BLOCKED: operator QEMU is live (holds the sotfs.img write lock)."
  echo "[ls-churn-gate] Ask the operator to exit it, then re-run."
  exit 3
fi
if [ ! -w /dev/kvm ]; then
  echo "[ls-churn-gate] BLOCKED: /dev/kvm unavailable; this gate requires native KVM for the PCID-enabled image."
  echo "[ls-churn-gate] Re-run on the operator KVM host."
  exit 3
fi



echo "[ls-churn-gate] rebuilding (previous disk retained; fresh binstore)…"
gate_archive_disk || { echo "[gate] cannot preserve the previous disk"; exit 2; }
SOTOS_DEMO_SCENARIO=bbsh just build </dev/null >"$BUILD_LOG" 2>&1 \
  || { echo "[ls-churn-gate] BLOCKED: build failed"; tail -8 "$BUILD_LOG"; exit 2; }

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[ls-churn-gate] missing $t after build"; exit 2; }
done

mkfifo "$IN" || exit 2
: > "$SLOG"
exec 3<>"$IN" || exit 2   # Keep the serial pipe open while the runner starts.

waitfor(){ for _ in $(seq 1 "${2:-60}"); do LC_ALL=C grep -qa "$1" "$SLOG" 2>/dev/null && return 0; sleep 1; done; return 1; }

echo "[ls-churn-gate] booting headless (serial console)…"
gate_start_qemu 480 \
  -m 4096 -display none -vga none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  <&3 > "$SLOG" 2>&1

echo "[ls-churn-gate] waiting for the interactive canary shell (bbsh)…"
waitfor 'bbsh: entering fault loop' 240 || { echo "[ls-churn-gate] FAIL · never reached the bbsh canary shell"; exit 1; }
sleep 3

# confirm the shell is consuming serial input (it echoes typed lines)
printf 'echo BBSH_READY_MARKER\n' >&3
waitfor 'BBSH_READY_MARKER' 30 || echo "[ls-churn-gate] WARN · bbsh prompt not confirmed (continuing)"

echo "[ls-churn-gate] driving the ls churn loop (50× ls -la of populated sysroot dirs)…"
# busybox-ash one-liner (no `seq` dependency); ls only EXISTING sysroot dirs so a
# clean run is code=0 (a missing dir would itself exit 1 and falsely trip (b)).
# Assemble the completion token only when the loop finishes. Sending the
# literal token in an `echo` let waitfor match the shell's INPUT echo and stop
# the VM after just a few iterations (the old retained run had 18, not 50).
printf '%s\n' 'n=0; while [ $n -lt 50 ]; do ls -la /usr/bin /usr/lib /usr/share /usr/include >/dev/null 2>&1; n=$((n+1)); done; printf "LS_CHURN_%s\n" DONE' >&3

waitfor 'LS_CHURN_DONE' 360 || echo "[ls-churn-gate] WARN · churn loop did not signal DONE (likely OOM-aborted on the unfixed tree) · analysing partial log"
sleep 2
exec 3>&- 2>/dev/null
gate_stop_qemu

echo
echo "=== ls-churn OOM regression gate ==="
fail=0
g(){ LC_ALL=C grep -ac "$1" "$SLOG"; }

bbsh_up=$(g 'bbsh: entering fault loop')
churn_done=$(g 'LS_CHURN_DONE')
[ "$bbsh_up" -ge 1 ]   && echo "INFO · reached the bbsh canary shell" \
                        || echo "INFO · bbsh shell marker absent"
[ "$churn_done" -ge 1 ] && echo "INFO · ls churn loop COMPLETED (LS_CHURN_DONE)" \
                        || echo "INFO · ls churn loop did NOT complete (consistent with OOM on the unfixed tree)"
if [ "$bbsh_up" -lt 1 ] || [ "$churn_done" -lt 1 ]; then
  echo "FAIL · the required shell/churn workload did not complete"; fail=1
fi

# (a) zero cspace exhausted ---------------------------------------------------
ce=$(g 'cspace exhausted')
[ "$ce" -eq 0 ] \
  && echo "PASS (a) · no 'cspace exhausted' (light arena never hit the 8192-cslot ceiling)" \
  || { echo "FAIL (a) · 'cspace exhausted' x$ce — the light arena exhausted its cslot budget"; fail=1; }

# (b) every ls exits code=0 ---------------------------------------------------
c1=$(LC_ALL=C grep -acE 'exited code=[1-9][0-9]*' "$SLOG")
nf=$(g 'non-syscall fault cap reached')
if [ "$c1" -eq 0 ] && [ "$nf" -eq 0 ]; then
  echo "PASS (b) · every ls exited code=0 (no nonzero exit, no fault-cap)"
else
  echo "FAIL (b) · nonzero exits x$c1, 'non-syscall fault cap reached' x$nf"; fail=1
fi

# (c) region MMAP must NOT grow monotonically ---------------------------------
mapfile -t MM < <(LC_ALL=C grep -a 'region MMAP' "$SLOG" | grep -oE '· [0-9]+ pages copied' | grep -oE '[0-9]+')
nmm=${#MM[@]}
if [ "$nmm" -ge 2 ]; then
  first=${MM[0]}; last=${MM[$((nmm-1))]}; delta=$((last - first))
  echo "INFO · region MMAP pages copied: first=$first last=$last delta=$delta (n=$nmm forks)"
  if [ "$delta" -gt 64 ]; then
    echo "FAIL (c) · region MMAP grew monotonically ($first→$last, +$delta pages) — unreclaimed mmap leak"; fail=1
  else
    echo "PASS (c) · region MMAP bounded ($first→$last, +$delta pages · jitter only)"
  fi
else
  echo "FAIL (c) · <2 region MMAP samples (n=$nmm) · workload not evidenced"; fail=1
fi

# (f) virtual address window must also remain bounded after tail trimming.
# This catches the former +12 pages/command drift even when copied frames stay flat.
mapfile -t WINDOWS < <(LC_ALL=C grep -a 'region MMAP' "$SLOG" | sed -nE 's/.*\(ventana ([0-9]+) pag\).*/\1/p')
if [ "${#WINDOWS[@]}" -ge 2 ]; then
  window_first=${WINDOWS[0]}; window_last=${WINDOWS[$((${#WINDOWS[@]}-1))]}
  window_max=$(printf '%s\n' "${WINDOWS[@]}" | sort -rn | head -1)
  echo "INFO · MMAP address window: first=$window_first last=$window_last max=$window_max pages"
  if [ "$window_max" -le "$((window_first + 64))" ]; then
    echo "PASS (f) · mmap address window bounded across the churn loop"
  else
    echo "FAIL (f) · mmap address window drifted beyond ASLR allowance"; fail=1
  fi
else
  echo "FAIL (f) · fewer than two intact address-window samples"; fail=1
fi

# (d) light-arena revoke reused>0 AND munmap reclaim fired — scoped to pid=1 (shell) + pid=2 (ls) ----
# El pid VIENE EN LA LINEA del revoke (`[arena] revoke pid=N ut=...`), asi que este
# check ya no depende de que otra linea caiga al lado.
#
# Antes lo hacia: tomaba la linea anterior (`grep -B1`) a un `[p2a] destroy ... pid=[12]`
# y esperaba encontrar ahi el revoke. Pero el destroy se imprime ~70 lineas despues del
# revoke, y lo que quedaba al lado dependia de que MAS estuviera logueando. Cuando el
# pie forense (§9r) sumo su linea, esta quedo en el medio, la ventana -B1 dejo de ver el
# revoke, y el check empezo a reportar `reused=0` sobre un log que decia `reused=13`
# (known-gaps §9y). Un rojo falso en un gate que protege una propiedad real.
#
# `[arena] revoke pid=` (regular) y `[arena] heavy revoke pid=` (heavy) son prefijos
# distintos, asi que filtrar por el primero ya excluye al heavy: un box pesado no puede
# tapar una regresion del camino liviano.
maxreused=$(LC_ALL=C grep -aoE '\[arena\] revoke pid=(1|2) [^%]{0,160}' "$SLOG" \
             | grep -oE 'reused=[0-9]+' | grep -oE '[0-9]+' | sort -rn | head -1)
maxreused=${maxreused:-0}
munmaprec=$(LC_ALL=C grep -acE '\[munmap\] pid=[12] · reclaimed [0-9]+ frame' "$SLOG")
echo "INFO · light-arena revoke max reused=$maxreused · [munmap] reclaim events=$munmaprec"
if [ "$maxreused" -ge 1 ] && [ "$munmaprec" -ge 1 ]; then
  echo "PASS (d) · the regular arena recycled frames (reused=$maxreused) + [munmap] reclaim fired (x$munmaprec)"
else
  echo "FAIL (d) · regular arena reclaimed nothing (max reused=$maxreused, [munmap] reclaim x$munmaprec) — the LIGHT-path leak"; fail=1
fi

# (e) identity, not slot: a blocked wait must consume the queued exit status.
# The first refresh exposed 50 WAKEUPs PLUS 50 immediate reaps for 50 children.
created=$(LC_ALL=C grep -a '\[fork\] parent pid=1 ' "$SLOG" \
          | sed -n 's/.*child_display_pid=\([0-9][0-9]*\).*/\1/p' | sort -n)
delivered=$({ LC_ALL=C grep -a '\[orch\] WAKEUP ' "$SLOG" \
              | sed -n 's/.*child_display=\([0-9][0-9]*\).*/\1/p'
              LC_ALL=C grep -a '\[lucas\] wait4.*(immediate)' "$SLOG" \
              | sed -n 's/.*reaped_display=\([0-9][0-9]*\).*/\1/p'; } | sort -n)
delivery_rows=$(LC_ALL=C grep -acE '\[orch\] WAKEUP |\[lucas\] wait4.*\(immediate\)' "$SLOG")
delivery_keys=$(printf '%s\n' "$delivered" | grep -cE '^[0-9]+$')
if [ -n "$created" ] && [ "$created" = "$delivered" ] && [ "$delivery_rows" -eq "$delivery_keys" ]; then
  echo "PASS (e) · every forked child delivered to wait4 exactly once"
else
  echo "FAIL (e) · fork identities differ from wait4 deliveries (missing or duplicate status)"; fail=1
fi

echo "=== $( [ $fail -eq 0 ] && echo 'LS-CHURN OOM: PASS' || echo 'LS-CHURN OOM: FAIL' ) ==="
echo "(serial: $SLOG · evidence: $GATE_DIR)"
exit $fail
