#!/usr/bin/env bash
# El SSH del honeypot se apaga y se prende de verdad (consola `deception` → sotctl policy ssh off|on).
#
# La consola lo ofrecia como servicio pero no tenia IPC: decia «toggle real: IPC pendiente» y el :22 seguia atendiendo.  Ahora,
# apagado, el despachador TCP trata el :22 como un puerto CERRADO (el RST de cualquier puerto sin servicio: un host sin sshd).
# Se mide desde el host por el puerto reenviado: con ON llega el banner SSH, con OFF no llega nada.
# Usage: tools/ssh-toggle-gate.sh [timeout_s]
set -u
cd "$(dirname "$0")/.."
TIMEOUT="${1:-200}"
OP_PW="${SOTOS_OP_PW:-sotdeception}"
LOG=/tmp/ssh-toggle.log; COM2LOG=/tmp/ssh-toggle.com2.log; P=/tmp/ssh-toggle.probe
test -f build/images/sotfs.img || { echo "[ssh-toggle] falta sotfs.img · just build"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[ssh-toggle] BLOCKED: otro QEMU vivo"; exit 3; fi
rm -f "$LOG" "$COM2LOG" "$P"
banner() { timeout 6 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18122 && head -c 24 <&3' 2>/dev/null | tr -d '\r\n' | head -c 24; }
# el host sondea en tres momentos: antes de apagar, apagado, prendido de nuevo
( sleep 62; echo "antes=$(banner)" >> "$P"; sleep 14; echo "apagado=$(banner)" >> "$P"; sleep 14; echo "prendido=$(banner)" >> "$P" ) &
PROBE=$!
( sleep 32
  printf '%s\r' "$OP_PW"; sleep 3
  for _ in 1 2 3 4 5 6; do printf '\r'; sleep 2; done
  sleep 16
  printf 'sotctl policy ssh off\r'; sleep 14
  printf 'sotctl policy ssh on\r';  sleep 14
  printf 'sotctl policy ssh status\r'; sleep 6
) | timeout "$TIMEOUT" qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$COM2LOG" -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::18122-:22 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 > "$LOG" 2>&1
wait $PROBE 2>/dev/null
fail=0; ok() { echo "PASS · $1"; }; no() { echo "FAIL · $1"; fail=1; }
sed 's/^/    /' "$P" 2>/dev/null; LC_ALL=C grep -a 'POLICY ssh' "$LOG" | tr -d '\r' | sed 's/^/    /'
grep -q '^antes=SSH-2.0'   "$P" && ok "de arranque el :22 atiende (banner SSH)"                     || no "de arranque no llego el banner"
grep -q '^apagado=$'       "$P" && ok "con policy ssh off el :22 no atiende (puerto cerrado)"     || no "apagado seguia atendiendo: $(grep apagado "$P")"
grep -q '^prendido=SSH-2.0' "$P" && ok "con policy ssh on vuelve a atender"                       || no "al prender no volvio el banner"
LC_ALL=C grep -aq 'POLICY ssh = ON .*(query)' "$LOG" && ok "la consulta dice ON" || no "la consulta no dijo ON"
rm -f "$LOG" "$COM2LOG" "$P"
[ $fail -eq 0 ] && echo "=== SSH TOGGLE: PASS ===" || echo "=== SSH TOGGLE: FAIL ==="
exit $fail
