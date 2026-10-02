#!/usr/bin/env bash
# daVE · los valores de registro del firmware.  hwident.exe (mingw-w64, sin CRT) lee SystemBiosVersion e Identifier de
# HKLM\HARDWARE\DESCRIPTION\System bajo las tres politicas, en un solo arranque:
#
#   sin politica  -> la VERDAD ("QEMU": es lo que la caja tiene sembrado)
#   LIMPIA        -> lo que dice una maquina comun ("ALASKA - 1072009", "AT/AT COMPATIBLE"), sin tocar el largo del dato
#   HONEY         -> la verdad otra vez (un analista real tiene artefactos de VM)
#
# Sin /dev/kvm sale SKIP.  Usage: tools/dave-hwident-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[hwident-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[hwident-gate] falta $t · corre 'just build'"; exit 2; }; done
LOG=/tmp/sotos-hwident.log; FIFO=/tmp/sotos-hwident.in
rm -f "$LOG" "$FIFO"; mkfifo "$FIFO"; : > "$LOG"
timeout 500 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < "$FIFO" > "$LOG" 2>&1 &
Q=$!; exec 3> "$FIFO"
for i in $(seq 1 460); do [ "$(LC_ALL=C grep -ac 'daVE/hwident: RSMB' "$LOG")" -ge 3 ] && break; sleep 1; done
sleep 1
sleep 1; kill $Q 2>/dev/null; wait $Q 2>/dev/null || true; exec 3>&-; rm -f "$FIFO"
T=$(LC_ALL=C grep -a 'daVE/hwident:' "$LOG" | tr -d '\r')
echo "$T" | sed 's/^/    /'
fail=0; ok() { echo "PASS · $1"; }; no() { echo "FAIL · $1"; fail=1; }
# una linea por politica y por dato, en el orden en que corren: sin politica, LIMPIA, HONEY
nth() { echo "$T" | grep -a "$1" | sed -n "$2p"; }
for d in System.BiosVersion System.Identifier Disk.Identifier RSMB; do
    [ "$(echo "$T" | grep -ac "$d")" -ge 3 ] || no "$d no aparece en las tres corridas"
done
nth System.Identifier 1 | grep -aq 'QEMU'            && ok "sin politica: la maquina dice la VERDAD (QEMU)"                  || no "sin politica la maquina no dice QEMU"
nth System.Identifier 2 | grep -aq 'AT/AT COMPATIBLE' && ok "politica LIMPIA: la maquina es un PC comun"                      || no "la limpia no reescribio el identificador de la maquina"
nth System.BiosVersion 2 | grep -aq 'ALASKA - 1072009' && ok "politica LIMPIA: el BIOS es uno comun"                          || no "la limpia no reescribio la version del BIOS"
nth System.Identifier 3 | grep -aq 'QEMU'            && ok "politica HONEY: la verdad (un analista real la tiene)"            || no "la honey tambien lo oculta"
nth Disk.Identifier 1 | grep -aq 'QEMU'              && ok "sin politica: el disco dice la VERDAD (un disco de QEMU)"         || no "sin politica el disco no dice QEMU"
nth Disk.Identifier 2 | grep -aq 'Samsung SSD'       && ok "politica LIMPIA: el disco es un SSD comun"                        || no "la limpia no reescribio el identificador del disco"
nth Disk.Identifier 3 | grep -aq 'QEMU'              && ok "politica HONEY: el disco virtual se ve"                           || no "la honey oculta el disco virtual"
nth RSMB 1 | grep -aq 'ASUS System Product Name'     && ok "la tabla SMBIOS ('RSMB') describe una maquina comun, no una VM"   || no "la tabla SMBIOS no llego o no es la esperada"
[ "$(echo "$T" | grep -a RSMB | sort -u | wc -l)" -eq 1 ] && ok "...y es la MISMA bajo las tres politicas (es el firmware de la caja, no una mentira por politica)" || no "la tabla SMBIOS cambia segun la politica"
echo "$T" | grep -a RSMB | grep -aqi 'qemu\|bochs\|vmware\|virtualbox' && no "la tabla SMBIOS nombra un hipervisor" || ok "la tabla SMBIOS no nombra ningun hipervisor"
{ nth System.BiosVersion 2; nth System.Identifier 2; nth Disk.Identifier 2; } | grep -aqi 'qemu' && no "la politica LIMPIA deja ver QEMU en alguna parte" || ok "la limpia no deja ver QEMU en ningun valor"
rm -f "$LOG"; exit $fail
