#!/usr/bin/env bash
# Run the sotOs gates against build-sotk/ in parallel, each in its own bubblewrap sandbox: private network (hostfwd ports do not
# clash), private PID space (the "another QEMU is live" checks see only their own), private /tmp, and a private copy of the images
# (sotfs.img is written by every gate).  Gates that rebuild (ninja/cmake/just) are NOT parallel-safe: they run afterwards, one by one,
# through run_gate_sotk.sh.
#   run_gates_parallel.sh [-j N] [-o outdir] [gate.sh ...]      (default: every tools/*-gate.sh, N=3, /tmp/sotk-par)
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
J=3; OUT=/tmp/sotk-par; BUILD=${BUILD:-build-sotk}   # BUILD=build runs the same gates on the seL4 images (baseline)
while getopts j:o: o; do case $o in j) J=$OPTARG;; o) OUT=$OPTARG;; esac; done; shift $((OPTIND-1))
gates=("$@"); [ ${#gates[@]} -gt 0 ] || gates=(tools/*-gate.sh)
mkdir -p "$OUT"; SLOTS="$HOME/.cache/sotk-slots"; mkdir -p "$SLOTS"
is_builder() { grep -q 'demo-full' "$1" && return 0; grep -Eq '^\s*(\(\s*cd [^)]*&&\s*)?(ninja|cmake|just)\s|(\||;|&&|\|\||\$\()\s*(ninja|cmake|just)\s|^\s*(timeout [0-9]+ )?(ninja|just)\s' "$1"; }
one() {   # slot gate
  local slot=$1 g=$2 n; n=$(basename "$g" .sh)
  local d="$SLOTS/$slot"; rm -rf "$d"; mkdir -p "$d/images" "$d/tmp"
  cp --reflink=auto --sparse=always $BUILD/images/* "$d/images/"
  local t="$root/tools/.par-$slot-$n.sh"
  if [ "$BUILD" = build ]; then cp "$g" "$t"; else
  sed -e 's#build/images#build-sotk/images#g' -e 's#^BUILD_DIR=build$#BUILD_DIR=build-sotk#' -e 's#\bbuild/#build-sotk/#g; s#build-sotk-sotk#build-sotk#g' "$g" > "$t"; fi
  timeout 1200 bwrap --dev-bind / / --proc /proc --unshare-net --unshare-pid --die-with-parent \
      --ro-bind "$SLOTS/empty.conf" /etc/ssh/ssh_config --tmpfs /etc/ssh/ssh_config.d --bind "$d/tmp" /tmp --bind "$d/images" "$root/$BUILD/images" \
      bash -c "cd '$root' && bash '$t'" > "$OUT/$n.log" 2>&1 < /dev/null
  local rc=$?; echo $rc > "$OUT/$n.rc"
  echo "$n rc=$rc :: $(tail -1 "$OUT/$n.log" | cut -c1-100)" >> "$OUT/summary.txt"
  rm -rf "$d/images" "$t"
}
export -f one is_builder; export root OUT SLOTS BUILD
par=(); ser=()
for g in "${gates[@]}"; do [ -f "$OUT/$(basename "$g" .sh).rc" ] && continue; if is_builder "$g"; then ser+=("$g"); else par+=("$g"); fi; done
printf '%s\n' "${ser[@]}" > "$OUT/serial-list.txt"
i=0; pids=()
for g in "${par[@]}"; do
  while [ "$(jobs -rp | wc -l)" -ge "$J" ]; do sleep 2; done
  i=$((i+1)); one $i "$g" &
  sleep 1
done
wait
echo PARALLEL-DONE >> "$OUT/summary.txt"
