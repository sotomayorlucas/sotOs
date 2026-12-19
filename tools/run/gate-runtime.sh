# Shared lifecycle for headless gates and campaigns. Source from the repository root
# after tools/run/gate.py has allocated the evidence directory and build lock.
: "${SOTOS_GATE_DIR:?run this gate through its public entry point}"
: "${SOTOS_GATE_RUNTIME:?the supervisor must allocate Linux runtime storage}"
GATE_DIR=$SOTOS_GATE_DIR
GATE_RUNTIME=$SOTOS_GATE_RUNTIME
BUILD_LOG="$GATE_DIR/build.log"
QPID=""

gate_archive_disk() {
  # Preserve the previous image before the gate requests a fresh binstore.
  # Both paths are fixed files; reject symlinks and never replace old evidence.
  local disk=build/images/sotfs.img
  [ ! -L "$disk" ] && [ ! -e "$GATE_DIR/previous-sotfs.img" ] && \
    [ ! -L "$GATE_DIR/previous-sotfs.img" ] || return 2
  if [ -e "$disk" ]; then
    [ -f "$disk" ] || return 2
    mv -T -- "$disk" "$GATE_DIR/previous-sotfs.img" || return 2
  fi
}

# Every boot also records the kernel's framed console channel next to the raw
# serial log: who wrote each line, and whether all of it arrived
# (tools/serial-frames.py).  The raw log stays what the assertions read.
gate_start_qemu() {
  local limit=$1
  local -a deadline=()
  shift
  [ "$limit" = caller ] || deadline=(--timeout "$limit")
  python3 tools/run/qemu.py "${deadline[@]}" --grace "${GATE_QEMU_GRACE:-5}" \
    --record "${GATE_QEMU_RECORD:-$GATE_DIR/qemu.json}" \
    --image build/images/kernel-x86_64-pc99 \
    --image build/images/sotOs-root-image-x86_64-pc99 \
    --image build/images/sotfs.img -- qemu-system-x86_64 \
    -debugcon "file:${GATE_FRAMES:-$GATE_DIR/frames.log}" "$@" <&0 &
  QPID=$!
}

gate_wait_qemu() {
  local status=0
  if [ -n "$QPID" ]; then
    wait "$QPID" || status=$?
    QPID=""
  fi
  return "$status"
}

gate_stop_qemu() {
  if [ -n "$QPID" ]; then
    kill "$QPID" 2>/dev/null || true
    gate_wait_qemu || true
  fi
}

gate_cleanup() {
  gate_stop_qemu
  exec 3>&-
  [ ! -p "$GATE_RUNTIME/input.fifo" ] || rm -- "$GATE_RUNTIME/input.fifo"
}

trap gate_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
