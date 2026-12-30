#!/usr/bin/env bash
# sotOs v2-real-vfs gate · asserts the five `real-vfs` markers in a boot log.
#
# LA CABECERA DECIA "boots, runs real-vfs" Y ESTE SCRIPT NO BOOTEA NADA.
# Solo grepea un log que espera que ya exista. Con el log ausente, grep
# escribia 'No such file or directory' a stderr -- que nadie mira -- y los
# cinco asserts imprimian FAIL. Cinco fallas con forma de defecto de producto
# (symlink-so, fstat, read+lseek, mmap, getdents) generadas por un archivo
# que no estaba. Ver tools/gate-preflight.sh.
set -euo pipefail
LOG="${1:-/tmp/real-vfs.log}"
. "$(dirname "$0")/gate-preflight.sh"
gate_need_log "$LOG" "pasa el log de un arranque que haya corrido 'real-vfs', o generalo primero."
need=( "\[real-vfs\] symlink-so OK"
       "\[real-vfs\] fstat OK"
       "\[real-vfs\] read\\+lseek OK"
       "\[real-vfs\] mmap OK"
       "\[real-vfs\] getdents OK" )
fail=0
for re in "${need[@]}"; do
    if LC_ALL=C grep -aqE "$re" "$LOG"; then echo "PASS · $re"
    else echo "FAIL · $re"; fail=1; fi
done
# no abnormal faults from the probe sotbox
if LC_ALL=C grep -aqE 'CapFault|VMFault.*vfsprobe|abnormal|PANIC: |-> thread [0-9]+ ended' "$LOG"; then
    echo "FAIL · abnormal fault present"; fail=1
fi
[ "$fail" -eq 0 ] && echo "[real-vfs-gate] PASS 5/5" || { echo "[real-vfs-gate] FAIL"; exit 1; }
