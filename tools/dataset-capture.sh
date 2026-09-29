#!/usr/bin/env bash
# sotOs · Hito 1 · capture a LABELLED attacker dataset end to end.
#
# Boots the honeypot, turns the structured export on from the operator console,
# runs tools/attacker-harness.py to drive labelled sessions against the honey-SSH,
# then joins the labels to the telemetry and scores the classifier.
#
# The VM keeps running while the harness works, so its stdin is a FIFO rather
# than a pipe from a subshell: the operator console has to stay open for the
# whole capture, not just long enough to type the setup commands.
#
# Usage:
#   tools/dataset-capture.sh [profiles] [repeat]
#   SOTOS_LLM_KEY=... tools/dataset-capture.sh agent-pipe,agent-expect,agent-llm,human-sim 2
set -uo pipefail
cd "$(dirname "$0")/.."

PROFILES="${1:-agent-pipe,agent-expect,human-sim}"
REPEAT="${2:-1}"
OP_PW="${SOTOS_OP_PW:-sotdeception}"
PORT=18022
RUN=/tmp/sotos-dataset
LOG=$RUN/serial.log
COM2=$RUN/audit.log
NDJSON=$RUN/capture.ndjson
LABELS=$RUN/labels.json
DATASET=$RUN/dataset.json
FIFO=$RUN/console.fifo

test -f build/images/sotfs.img || { echo "[capture] build first: just build"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[capture] BLOCKED · another qemu holds the image lock"; exit 2
fi

rm -rf "$RUN"; mkdir -p "$RUN"
mkfifo "$FIFO"

cleanup() {
    exec 3>&- 2>/dev/null || true
    [ -n "${QPID:-}" ] && kill "$QPID" 2>/dev/null
    wait "${QPID:-}" 2>/dev/null
    rm -f "$FIFO"
}
trap cleanup EXIT INT TERM

echo "[capture] booting · COM1=operator, COM2=audit"
qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$COM2" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18080-:80 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < "$FIFO" > "$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"        # hold the console open for the whole capture

# --- operator: log in, turn the structured export on ---
sleep 32
printf '%s\r' "$OP_PW" >&3;      sleep 3
for _ in 1 2 3 4 5 6; do printf '\r' >&3; sleep 2; done
printf 'sottrace json on\r' >&3; sleep 3
printf 'sottrace on\r' >&3;      sleep 4

if ! LC_ALL=C grep -aq '+json' "$LOG"; then
    echo "[capture] FAILED · the export never turned on (see $LOG)"; exit 1
fi
# A dead bait produces a convincing false negative (the agent complies, the read
# fails, nothing is logged), so refuse to run rather than measure nothing.
if LC_ALL=C grep -aq 'bait-selftest.*FAIL' "$LOG"; then
    echo "[capture] FAILED · the injection bait does not resolve in the guest"
    echo "          (see the [bait-selftest] line in $LOG)"; exit 1
fi
LC_ALL=C grep -a 'bait-selftest' "$LOG" | head -1
echo "[capture] export is live · running the harness"

# --- attacker sessions, labelled by construction ---
python3 tools/attacker-harness.py \
    --profiles "$PROFILES" --repeat "$REPEAT" --port "$PORT" --labels "$LABELS"
rc=$?
sleep 4
exec 3>&-
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null; QPID=

[ $rc -eq 0 ] || { echo "[capture] harness failed (rc=$rc)"; exit $rc; }

LC_ALL=C tr -d '\r' < "$COM2" | LC_ALL=C grep -a '^{"class_uid"' > "$NDJSON"
echo "[capture] $(wc -l < "$NDJSON") telemetry lines · $(grep -c '"cadence"' "$NDJSON") cadence events"
echo ""
python3 tools/dataset-build.py --labels "$LABELS" --ndjson "$NDJSON" --out "$DATASET"
rc=$?
echo ""
echo "[capture] artefacts in $RUN/ (serial.log audit.log capture.ndjson labels.json dataset.json)"
exit $rc
