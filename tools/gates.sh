#!/usr/bin/env bash
# sotOs · todos los gates de arranque, desde cero, con una orden: `just gates`.
#
#     tools/gates.sh [-j N] [gate …]        (sin lista: sotkernel/tools/baseline-gates.txt)
#
# Usa el corredor que ya habia (sotkernel/tools/run_gates_parallel.sh), que saltea en silencio un gate si queda un
# resultado suyo de antes: por eso cada corrida va en un directorio nuevo.  Termina con la cuenta de los cuatro
# veredictos, y un SKIP se cuenta aparte: lo que no se probo no es un aprobado.
#
# Cada maquina virtual ocupa unos 2,2 GiB de verdad.  Sin -j se eligen las que entran en la memoria libre, hasta tres.
# Salida: 0 todos PASS · 1 alguno FAIL · 2 ninguno falla y alguno no se pudo juzgar
set -uo pipefail
cd "$(dirname "$0")/.."
J=
while getopts j: o; do case $o in j) J=$OPTARG;; *) exit 2;; esac; done; shift $((OPTIND-1))
if [ -z "$J" ]; then
    J=$(( $(awk '/^MemAvailable/{print $2}' /proc/meminfo) / 1024 / 2800 )); [ "$J" -gt 3 ] && J=3
    [ "$J" -lt 1 ] && { echo "[gates] BLOCKED · menos de 2,8 GiB libres"; exit 3; }
fi
[ -w /dev/kvm ] || { echo "[gates] BLOCKED · sin /dev/kvm"; exit 3; }
[ -f build/images/sotfs.img ] || { echo "[gates] BLOCKED · falta la imagen: just build"; exit 3; }
command -v bwrap >/dev/null || { echo "[gates] BLOCKED · falta bwrap (bubblewrap)"; exit 3; }
[ $# -gt 0 ] || mapfile -t G < sotkernel/tools/baseline-gates.txt
[ $# -gt 0 ] && G=("$@")
OUT=$(mktemp -d "${TMPDIR:-/tmp}/gates.XXXXXX")
echo "[gates] ${#G[@]} gates, $J a la vez · registros en $OUT"
bash sotkernel/tools/run_gates_parallel.sh -j "$J" -o "$OUT" "${G[@]}"
declare -A n=([PASS]=0 [FAIL]=0 [INCONCLUSIVE]=0 [BLOCKED]=0 [SKIP]=0)
for g in "${G[@]}"; do
    b=$(basename "$g" .sh); b=${b%.py}; rc=$(cat "$OUT/$b.rc" 2>/dev/null || echo ninguno)
    case $rc in
        0) v=PASS; tail -5 "$OUT/$b.log" | grep -qE '^(.*\] )?SKIP' && v=SKIP;;
        2) v=INCONCLUSIVE;; 3) v=BLOCKED;; ninguno) v=INCONCLUSIVE;; *) v=FAIL;;
    esac
    n[$v]=$(( ${n[$v]} + 1 ))
    [ $v = PASS ] || printf '  %-13s %-28s %s\n' "$v" "$b" "$(tail -1 "$OUT/$b.log" 2>/dev/null | cut -c1-110)"
done
echo "[gates] PASS ${n[PASS]} · FAIL ${n[FAIL]} · INCONCLUSIVE ${n[INCONCLUSIVE]} · BLOCKED ${n[BLOCKED]} · SKIP ${n[SKIP]} · de ${#G[@]}"
[ "${n[FAIL]}" -gt 0 ] && exit 1
[ "${n[PASS]}" -eq "${#G[@]}" ] || exit 2
