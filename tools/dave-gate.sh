#!/usr/bin/env bash
# daVE · HITO 1a · un PE32+ x64 corre como caja de ABI NT y escribe por NtWriteFile.
#
# Lo que este gate prueba es el hito entero, incluida la capa que las pruebas de
# host NO pueden tocar: el mapeo real en el vspace de seL4, el TCB, el `syscall`
# ejecutado por el procesador de verdad y el fault que lo trae de vuelta.
#
# El .exe no importa nada: ejecuta `syscall` directo con el numero de
# NtWriteFile del build 26100, extraido de un ntdll real.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
SLOG=/tmp/sotos-dave-gate-serial.log
FIFO=/tmp/sotos-dave-gate.in
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[dave-gate] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img \
         build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[dave-gate] falta $t · corre 'just build'"; exit 2; }; done

rm -f "$SLOG" "$FIFO"; mkfifo "$FIFO"; : > "$SLOG"
echo "[dave-gate] arrancando headless…"
timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  < "$FIFO" > "$SLOG" 2>&1 &
QPID=$!
exec 3> "$FIFO"
trap 'exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; rm -f "$FIFO"' EXIT

# `dave` es el PRIMER comando del guion de arranque · no hay que tipear nada.
for i in $(seq 1 180); do
  LC_ALL=C grep -qa '\[dave\] handler DONE' "$SLOG" && break; sleep 1; done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true

echo "=== daVE · Hito 1a ==="; fail=0
g(){ LC_ALL=C grep -ac "$1" "$SLOG"; }

[ "$(g '\[orch\] sotbox_spawn_into: firma MZ · caja daVE')" -ge 1 ] \
  && echo "PASS · el spawn reconocio el PE y tomo el camino NT" \
  || { echo "FAIL · no se reconocio el PE"; fail=1; }

[ "$(g '\[dave\] PE32+ · base=0x140000000')" -ge 1 ] \
  && echo "PASS · el PE se analizo (base/entry/SizeOfImage)" \
  || { echo "FAIL · el PE no se analizo"; fail=1; }

[ "$(g '\[dave\] plan · ')" -ge 1 ] \
  && echo "PASS · el plan de mapeo se construyo" \
  || { echo "FAIL · sin plan de mapeo"; fail=1; }

[ "$(g '\[dave\] caja lista')" -ge 1 ] \
  && echo "PASS · la imagen se mapeo en el vspace y la caja arranco" \
  || { echo "FAIL · la caja no llego a arrancar"; fail=1; }

# EL HITO · el texto del .exe sale por la consola.
[ "$(g 'daVE: hola desde un PE32+ sobre sotOs')" -ge 1 ] \
  && echo "PASS · EL .exe IMPRIMIO · NtWriteFile por un \`syscall\` crudo" \
  || { echo "FAIL · el .exe no imprimio"; fail=1; }

[ "$(g '\[dave\] la caja termino · status=0x0')" -ge 1 ] \
  && echo "PASS · NtTerminateProcess cerro la caja limpia" \
  || { echo "FAIL · la caja no termino por NtTerminateProcess"; fail=1; }

# Ninguna syscall cruda debio quedar sin mapear · si el numero o el build
# estuvieran mal, esto aparece.
[ "$(g 'cruda · el numero no existe en ese build')" -eq 0 ] \
  && echo "PASS · ningun numero de syscall quedo sin resolver" \
  || { echo "FAIL · hubo syscalls crudas sin mapeo"; fail=1; }

echo "--- lineas de daVE ---"
LC_ALL=C grep -a '\[dave\]\|daVE:' "$SLOG" | head -20

[ $fail -eq 0 ] && echo "=== daVE Hito 1a · PASS ===" || echo "=== daVE Hito 1a · FAIL ==="
exit $fail
