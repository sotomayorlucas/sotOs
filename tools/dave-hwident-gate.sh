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
for i in $(seq 1 460); do [ "$(LC_ALL=C grep -ac 'daVE/hwident: Identifier' "$LOG")" -ge 3 ] && break; sleep 1; done
sleep 1; kill $Q 2>/dev/null; wait $Q 2>/dev/null || true; exec 3>&-; rm -f "$FIFO"
T=$(LC_ALL=C grep -a 'daVE/hwident:' "$LOG" | tr -d '\r')
echo "$T" | sed 's/^/    /'
fail=0; ok() { echo "PASS · $1"; }; no() { echo "FAIL · $1"; fail=1; }
I=$(echo "$T" | grep -a 'Identifier'); B=$(echo "$T" | grep -a 'SystemBiosVersion')
[ "$(echo "$I" | wc -l)" -ge 3 ] || no "hwident no corrio las tres veces"
echo "$I" | sed -n 1p | grep -aq 'QEMU' && ok "sin politica: Identifier dice la VERDAD (QEMU)" || no "sin politica no dice QEMU"
echo "$I" | sed -n 2p | grep -aq 'AT/AT COMPATIBLE' && ok "politica LIMPIA: Identifier = AT/AT COMPATIBLE" || no "la limpia no reescribio Identifier"
echo "$B" | sed -n 2p | grep -aq 'ALASKA - 1072009' && ok "politica LIMPIA: SystemBiosVersion = ALASKA - 1072009" || no "la limpia no reescribio SystemBiosVersion"
echo "$I" | sed -n 3p | grep -aq 'QEMU' && ok "politica HONEY: la verdad (un analista real la tiene)" || no "la honey tambien lo oculta"
echo "$T" | sed -n 3,4p | grep -aqi 'qemu' && no "la politica LIMPIA deja ver QEMU en alguna parte" || ok "la limpia no deja ver QEMU en ningun valor"
rm -f "$LOG"; exit $fail
