#!/bin/bash
# sotOs · procd smoke check (PR 3).
#
# Boots the kernel + root in QEMU, captures serial stdout, then greps
# for procd-banner + procd-unit PASS lines.  Designed to be runnable
# from CI once `just build` has produced fresh images.
#
# Usage:
#   bash scripts/smoke-procd.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$(mktemp -t sotos-smoke-procd-XXXXXX.log)"
trap 'rm -f "$LOG"' EXIT

KERNEL="$ROOT/build/images/kernel-x86_64-pc99"
INITRD="$ROOT/build/images/sotOs-root-image-x86_64-pc99"

if [[ ! -f "$KERNEL" || ! -f "$INITRD" ]]; then
  echo "FAIL · build artifacts missing.  Run 'just build' first." >&2
  exit 2
fi

timeout 60 qemu-system-x86_64 \
  -m 2048 -display none -serial stdio -enable-kvm -cpu host \
  -kernel "$KERNEL" -initrd "$INITRD" \
  -drive file="$ROOT/build/images/sotfs.img",format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  > "$LOG" 2>&1 || true

declare -a CHECKS=(
  "PROCD·alive:\\[procd\\] alive · ep="
  "PROCD·shm:\\[procd\\] shm ready · base="
  "PROCD·unit·alloc_free:\\[procd-unit\\] PASS test_table_alloc_free"
  "PROCD·unit·table_full:\\[procd-unit\\] PASS test_table_full"
  "PROCD·unit·seqlock:\\[procd-unit\\] PASS test_seqlock_round_trip"
  "PROCD·unit·all:\\[procd-unit\\] ALL PASS"
  "PROCD·ring·unit:\\[procd-unit\\] PASS test_event_ring_overflow"
  "PROCD·ring·marker:\\[procd\\] event channel marker published"
  "PROCD·ring·e2e:\\[orch\\] procd-ev kind=0x10 slot=0"
  # PR 5 · OP_SPAWN announce / handler smoke checks.  The handler line
  # only fires when PROCD_TAKEOVER_SPAWN=ON · the announce line is the
  # client-side gate.  Both should appear once OFF→ON flip is exercised
  # by the configure-time -DPROCD_TAKEOVER_SPAWN=ON build (run
  # bash scripts/smoke-procd.sh AFTER the ON build for the final 15/15).
  "PROCD·spawn·announce:\\[orch\\] procd announced slot="
  "PROCD·spawn·handler:\\[procd\\] spawn slot="
  # PR 6 · OP_FORK / OP_EXIT / OP_WAIT shadow-announce checks.  These
  # fire when procd_fork_test.bin runs under PROCD_TAKEOVER_SPAWN=ON.
  # The fork-test binary itself emits "[fork-test] child alive" and
  # "[fork-test] parent reaped child" markers that confirm the fixture
  # ran end to end even when the gate is OFF.
  "PROCD·fork·born:\\[procd\\] fork slot="
  "PROCD·fork·announce:\\[orch\\] procd fork announced child"
  "PROCD·exit·event:\\[procd\\] exit slot="
  "PROCD·wait·sigchld:\\[procd\\] EV_SIGCHLD"
)

fail=0
for chk in "${CHECKS[@]}"; do
    lab="${chk%%:*}"
    pat="${chk#*:}"
    if grep -qE "$pat" "$LOG"; then
        echo "PASS · $lab"
    else
        echo "FAIL · $lab (pattern: $pat)"
        fail=1
    fi
done

if (( fail != 0 )); then
    echo
    echo "Last 60 lines of serial output for diagnosis:"
    echo "──────────────────────────────────────────────"
    tail -60 "$LOG"
fi

exit $fail
