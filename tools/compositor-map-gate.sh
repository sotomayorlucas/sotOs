#!/usr/bin/env bash
# sotOs · ¿el compositor sigue viendo lo que sus clientes dibujan?  (§5f)
#
# POR QUÉ EXISTE ANTES QUE EL ARREGLO. §5f se cierra invirtiendo quién mapea:
# hoy orch tiene el PML4 del compositor con AllRights --el poder de mapear en
# todo su espacio-- y seL4 x86 no ofrece forma más angosta, porque X86PageMap
# toma la raíz del vspace. El arreglo es que orch le mande un CAP DE FRAME y el
# compositor lo mapee él mismo.
#
# Ese cambio toca el camino con MENOS cobertura del árbol: medido, la suite de
# smoke no tiene un solo chequeo de wayland ni de la GPU, y no hay ningún gate
# dedicado. Hacer la inversión sin instrumento sería exactamente el error que
# esta sección viene evitando: no habría con qué notar que se rompió.
#
# LA ASERCIÓN, y por qué es de contenido y no de presencia. El compositor loguea
# un FNV-1a del buffer en cada commit. Contar líneas sólo probaría que el
# protocolo Wayland responde; contar HASHES DISTINTOS prueba que bytes reales y
# variados cruzaron el mapeo compartido. Si el mapeo se rompe --frames sin mapear
# o mapeados a ceros-- los commits pueden seguir apareciendo, pero todos los
# hashes colapsan a un único valor. Esa es la diferencia entre un gate que mira
# el mapeo y uno que mira el log.
#
# Medido en un arranque sano: 256 commits, 75 hashes distintos, 10 superficies.
#
# QUÉ AFIRMA
#   VIVE     · el compositor arrancó y atendió su bucle.
#   SUPERFICIES · los clientes crearon superficies · sin esto no hay nada que
#              mapear y el resto no significa nada.
#   CONTENIDO · LA ASERCIÓN · los commits traen contenido VARIADO. Un solo hash
#              repetido es un mapeo roto aunque el protocolo conteste.
#   SCANOUT  · si hay virtio-gpu, el framebuffer se exportó al compositor. Sin
#              GPU se reporta como no medido, no como aprobado.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/compositor-map}"
MIN_HASHES="${MIN_HASHES:-20}"   # 75 observados · el umbral distingue "variado"
MIN_COMMITS="${MIN_COMMITS:-50}" # 256 observados   de "un valor repetido"
MIN_SURFACES="${MIN_SURFACES:-5}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[comp-map] BLOCKED: operator QEMU live"; exit 3; fi
# LA BATERÍA COMPLETA, no la lean. Las superficies las crean los clientes
# gráficos, que sólo corren con SOTOS_DEMO_FULL=ON. Con la lean el compositor
# arranca, dice "alive", y nadie dibuja: medido, 0 superficies. El gate se niega
# a dar veredicto en ese caso -- correcto, pero inútil como instrumento.
echo "[comp-map] batería completa (los clientes gráficos son los que dibujan)…"
just build-full >/dev/null 2>&1 || {
    echo "[comp-map] INCONCLUSIVE · el build falló"; exit 2; }
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[comp-map] missing $t tras el build"; exit 2; }; done

rm -rf "$OUT"; mkdir -p "$OUT"
L="$OUT/boot.log"

# CON virtio-gpu, a propósito: sin ese dispositivo gpu_export_to_pd nunca corre
# y la mitad del scanout queda sin ejercitar -- el arranque dice
# "[gpu] no virtio-gpu · headless" y un gate desprevenido lo leería como éxito.
timeout 400 qemu-system-x86_64 -m 4096 -display none -vga none \
  -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -device virtio-gpu-pci \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  < /dev/null > "$L" 2>&1 &
Q=$!
for i in $(seq 1 380); do
    LC_ALL=C grep -qa 'scripted demo complete' "$L" 2>/dev/null && break
    kill -0 "$Q" 2>/dev/null || break
    sleep 1
done
sleep 4
kill "$Q" 2>/dev/null; wait "$Q" 2>/dev/null

g() { LC_ALL=C grep -ac "$1" "$L" 2>/dev/null; }

if [ "$(g 'wl-compositor. alive')" -eq 0 ]; then
    echo "INCONCLUSIVE · el compositor nunca arrancó · no hay nada que medir."
    LC_ALL=C grep -ao "wl-compositor[^|]\{0,55\}\|wayland[^|]\{0,45\}" "$L" | tail -3 | sed 's/^/               /'
    exit 2; fi
echo "  VIVE     · el compositor atendió su bucle"

SURF=$(g 'create_surface')
if [ "$SURF" -lt "$MIN_SURFACES" ]; then
    echo "INCONCLUSIVE · sólo $SURF superficies (esperaba >= $MIN_SURFACES)."
    echo "               Sin clientes dibujando no hay mapeo que ejercitar, así"
    echo "               que el resultado no diría nada del cambio bajo prueba."
    exit 2; fi
echo "  SUPERFICIES · $SURF"

COMMITS=$(g 'wl-compositor. commit')
HASHES=$(LC_ALL=C grep -ao "fnv1a=0x[0-9a-f]*" "$L" 2>/dev/null | sort -u | wc -l)

fail=0
if [ "$COMMITS" -lt "$MIN_COMMITS" ]; then
    echo "FAIL · CONTENIDO · sólo $COMMITS commits (esperaba >= $MIN_COMMITS)."
    fail=1
elif [ "$HASHES" -lt "$MIN_HASHES" ]; then
    echo "FAIL · CONTENIDO · $COMMITS commits pero sólo $HASHES hash(es) distinto(s)."
    echo "       El protocolo contesta y el contenido no varía: eso es un mapeo"
    echo "       roto, no un compositor sano. Un buffer que lee ceros da siempre"
    echo "       el mismo FNV."
    LC_ALL=C grep -ao "fnv1a=0x[0-9a-f]*" "$L" | sort | uniq -c | sort -rn | head -3 | sed 's/^/       /'
    fail=1
else
    echo "  CONTENIDO · $COMMITS commits · $HASHES hashes distintos"
fi

if [ "$(g 'no virtio-gpu')" -gt 0 ]; then
    echo "  SCANOUT  · NO MEDIDO · el arranque no vio la virtio-gpu"
    echo "             (el dispositivo se pasa, pero la sonda PCI no lo encontró)"
elif [ "$(g 'scanout exported to compositor')" -gt 0 ]; then
    echo "  SCANOUT  · $(LC_ALL=C grep -ao 'scanout exported to compositor[^|]\{0,40\}' "$L" | head -1)"
else
    echo "FAIL · SCANOUT · hay GPU pero el framebuffer no se exportó al compositor."
    fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · el compositor ve el contenido que sus clientes dibujan"; exit 0; }
exit 1
