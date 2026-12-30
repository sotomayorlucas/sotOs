#!/usr/bin/env bash
# Run the sotOs gates against build/ (sotKernel, the default tree) in parallel, each in its own bubblewrap sandbox: private network (hostfwd ports do not
# clash), private PID space (the "another QEMU is live" checks see only their own), private /tmp, and a private copy of the images
# (sotfs.img is written by every gate).  Gates that rebuild (ninja/cmake/just) are NOT parallel-safe: they run afterwards, one by one,
# through run_gate_sotk.sh.
#   run_gates_parallel.sh [-j N] [-o outdir] [gate.sh ...]      (default: every tools/*-gate.sh, N=3, /tmp/sotk-par)
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
J=3; OUT=/tmp/sotk-par; BUILD=${BUILD:-build}   # image tree to test; BUILD=build-sotapi-archive runs the same gates on the legacy images (baseline)
while getopts j:o: o; do case $o in j) J=$OPTARG;; o) OUT=$OPTARG;; esac; done; shift $((OPTIND-1))
gates=("$@"); [ ${#gates[@]} -gt 0 ] || gates=(tools/*-gate.sh)
mkdir -p "$OUT"; SLOTS="$HOME/.cache/sotk-slots"; mkdir -p "$SLOTS"
is_builder() { grep -q 'demo-full' "$1" && return 0; grep -q 'sotk-serial' "$1" && return 0; grep -Eq '^\s*(\(\s*cd [^)]*&&\s*)?(ninja|cmake|just)\s|(\||;|&&|\|\||\$\()\s*(ninja|cmake|just)\s|^\s*(timeout [0-9]+ )?(ninja|just)\s' "$1"; }
one() {   # slot gate
  local slot=$1 g=$2 n run=bash; n=$(basename "$g" .sh); n=${n%.py}; [ "${g##*.}" = py ] && run="python3 -u"
  local d="$SLOTS/$slot"; rm -rf "$d"; mkdir -p "$d/images" "$d/tmp"
  cp --reflink=auto --sparse=always $BUILD/images/* "$d/images/"
  local t="$root/tools/.par-$slot-$n.${g##*.}"
  cp "$g" "$t"    # the gates boot build/images: the sandbox puts the chosen tree there
  timeout 1200 bwrap --dev-bind / / --proc /proc --unshare-net --unshare-pid --die-with-parent \
      --ro-bind "$SLOTS/empty.conf" /etc/ssh/ssh_config --tmpfs /etc/ssh/ssh_config.d --bind "$d/tmp" /tmp --bind "$d/images" "$root/build/images" \
      bash -c "cd '$root' && $run '$t'" > "$OUT/$n.log" 2>&1 < /dev/null
  local rc=$?; echo $rc > "$OUT/$n.rc"
  echo "$n rc=$rc :: $(tail -1 "$OUT/$n.log" | cut -c1-100)" >> "$OUT/summary.txt"
  rm -rf "$d/images" "$t"
}
export -f one is_builder; export root OUT SLOTS BUILD
par=(); ser=()
for g in "${gates[@]}"; do n=$(basename "$g" .sh); [ -f "$OUT/${n%.py}.rc" ] && continue; if is_builder "$g"; then ser+=("$g"); else par+=("$g"); fi; done
printf '%s\n' "${ser[@]}" > "$OUT/serial-list.txt"
i=0; pids=()
for g in "${par[@]}"; do
  while [ "$(jobs -rp | wc -l)" -ge "$J" ]; do sleep 2; done
  i=$((i+1)); one $i "$g" &
  sleep 1
done
wait
echo PARALLEL-DONE >> "$OUT/summary.txt"

# ── LOS QUE RECONSTRUYEN · de a uno, en el arbol de verdad ────────────────────────────────────────────────────
#
# La cabecera prometia esta fase desde el principio y el script terminaba en PARALLEL-DONE sin correrla: los
# gates constructores salian del barrido SIN .rc, o sea que no fallaban, simplemente no se median.  Asi paso
# inadvertido que dos de ellos (heap-leak, wal-blob-truncate) ya no conseguian el apagado limpio que miden.
#
# NO van en la caja de arena: reconstruyen (ninja/cmake/just) y eso escribe el build/ del repo, que es justo lo
# que el sandbox le presta a los paralelos.  Por eso van DESPUES del `wait` de arriba, y de a uno entre ellos.
# Mas tiempo que los paralelos porque cada uno arranca por una compilacion.
#
# `env -u OUT` NO es decoracion: 15 gates hacen OUT="${OUT:-...}" para su propio directorio de evidencia, y este
# script exporta su OUT.  Sin quitarlo, el gate toma /tmp/sotk-par como SUYO, lo borra y lo rellena con su
# sotfs.img de 800 MB -- medido: dos gates seriales se borraron el .rc y el log uno al otro.  En la fase paralela
# esto queda TAPADO porque cada gate tiene su /tmp privado, asi que su evidencia se escribe en un tmpfs que se
# destruye al terminar; queda anotado, no lo cambio aca sin medirlo.
for g in ${ser[@]+"${ser[@]}"}; do
  n=$(basename "$g" .sh)
  timeout 2400 env -u OUT bash "$root/sotkernel/tools/run_gate_sotk.sh" "$g" > "$OUT/$n.log" 2>&1 < /dev/null
  rc=$?; echo $rc > "$OUT/$n.rc"
  echo "$n rc=$rc :: $(tail -1 "$OUT/$n.log" | cut -c1-100)" >> "$OUT/summary.txt"
done
echo SERIAL-DONE >> "$OUT/summary.txt"
