#!/usr/bin/env bash
# sotOs · un corte EXACTAMENTE entre las dos escrituras de un frame del WAL.
#
# POR QUÉ HACE FALTA UN INYECTOR. tools/wal-torn-gate.sh mata QEMU con kill -9 a
# mitad de escritura y pasa en las DOS direcciones -- con el orden nuevo y con el
# viejo -- así que no demuestra nada. La ventana entre las dos escrituras de un
# frame es UN round-trip de virtio, microsegundos: tres cortes sobre ~180
# archivos cada uno la erraron las tres veces. El tiempo vulnerable es ~0.1% de
# la corrida.
#
# Es el mismo argumento que el árbol ya escribió para SotOsTcpDropAckNth: "un
# enlace QEMU de loopback nunca pierde un paquete, así que ese camino puede
# quedar roto mucho tiempo mientras todas las corridas pasan".
#
# Se compila con -DSotOsWalTearNth=N y el WAL frena entre las dos escrituras del
# frame N. Ahí se mata QEMU y se rearranca sobre la MISMA imagen.
#
# QUÉ AFIRMA
#   CORTÓ     · el marcador del inyector aparece. Sin esto el gate mata un boot
#               normal y no prueba nada. Si el seq nunca se alcanza lo dice.
#   MONTA     · tras el corte el sistema vuelve a arrancar.
#   SIN-TORN  · el replay no reporta un frame roto. Es la aserción:
#                 orden nuevo  · payload sin cabecera -> el frame no existe,
#                                el escaneo corta limpio
#                 orden viejo  · cabecera sin payload -> un registro que afirma
#                                algo que nunca pasó
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/wal-tear}"
IMG=build/images/sotfs.img

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[wal-tear] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 "$IMG"; do
    [ -f "$t" ] || { echo "[wal-tear] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

# La corrida MODIFICA la imagen (es el punto). Se trabaja sobre una copia para
# que la del build quede intacta para los demás gates.
cp "$IMG" "$OUT/sotfs.img" || { echo "[wal-tear] no pude copiar la imagen"; exit 2; }

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[wal-tear] images built from ${short:-?} (dirty=${dirty:-?})"
fi

boot() {   # boot <log> <matar-al-ver-el-marcador: 1|0>
    local slog="$1" cut="$2"
    timeout 200 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file="$OUT/sotfs.img",format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      < /dev/null > "$slog" 2>&1 &
    local qpid=$!
    if [ "$cut" = "1" ]; then
        for i in $(seq 1 180); do
            LC_ALL=C grep -qa 'TEST TEAR' "$slog" && break
            kill -0 $qpid 2>/dev/null || break
            sleep 1
        done
        # Un instante para que la escritura ya emitida termine de asentarse, y
        # cortar. El inyector ya freno: no hay mas escrituras despues de esto.
        sleep 1
        kill -9 $qpid 2>/dev/null
    fi
    wait $qpid 2>/dev/null
}

echo "[wal-tear] arrancando hasta el punto de corte..."
boot "$OUT/cut.log" 1

LC_ALL=C grep -qa 'TEST TEAR' "$OUT/cut.log" || {
  echo "INCONCLUSIVE · el inyector nunca disparó."
  echo "               O el build no lleva -DSotOsWalTearNth, o ese seq no se"
  echo "               alcanza en un arranque. Frames del WAL vistos:"
  LC_ALL=C grep -ac "wal" "$OUT/cut.log" | sed 's/^/                 lineas [wal]: /'
  LC_ALL=C grep -ao "\[wal\][^|]\{0,60\}" "$OUT/cut.log" | tail -4 | sed 's/^/                 /'
  exit 2; }
echo "  CORTÓ    · $(LC_ALL=C grep -ao 'TEST TEAR[^|]\{0,50\}' "$OUT/cut.log" | head -1)"

echo "[wal-tear] rearrancando sobre la misma imagen..."
boot "$OUT/reboot.log" 0

fail=0
if LC_ALL=C grep -qa 'N2 inbound LISTEN' "$OUT/reboot.log"; then
  echo "  MONTA    · arrancó y llegó a LISTEN"
else
  echo "FAIL · MONTA · tras el corte el sistema no volvió a levantar."
  LC_ALL=C grep -ao "\[wal\][^|]\{0,70\}" "$OUT/reboot.log" | tail -5 | sed 's/^/       /'
  fail=1
fi

TORNN=$(LC_ALL=C grep -ac "skip torn record" "$OUT/reboot.log")
if [ "$TORNN" -eq 0 ]; then
  echo "  SIN-TORN · el replay no reportó frames rotos"
else
  echo "FAIL · SIN-TORN · el replay reportó $TORNN frame(s) roto(s):"
  LC_ALL=C grep -ao "skip torn record[^|]\{0,60\}" "$OUT/reboot.log" | head -3 | sed 's/^/       /'
  echo "       Una cabecera con seq/kind/len plausibles sobre un payload que"
  echo "       nunca se escribió: el registro decía que algo pasó y no pasó."
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · corte entre las dos escrituras · ningún frame torcido"; exit 0; }
exit 1
