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
# NO ES UN GATE DE SUITE. Sobre un build normal el inyector está compilado
# afuera y la respuesta CORRECTA es INCONCLUSIVE (rc=2), no PASS: este gate mide
# un orden de escritura y necesita el flag para existir. Correrlo dentro de una
# no-regresión y leer el rc=2 como regresión es leer mal el instrumento.
#
# QUÉ AFIRMA
#   CORTÓ     · el marcador del inyector aparece. Sin esto el gate mata un boot
#               normal y no prueba nada. Si el seq nunca se alcanza lo dice.
#               Se ancla en 'halting between the two writes' y NO en "TEST TEAR":
#               el mensaje de armado empezaba con ese mismo prefijo y se emite AL
#               MONTAR, así que el bucle de espera cortaba ahí -- un kill en un
#               instante cualquiera, justo lo que el inyector viene a reemplazar.
#   UN-TIRO   · el inyector NO volvió a disparar en el rearranque. La primera
#               versión de este gate no lo comprobaba y por eso MONTA no medía
#               nada: el rearranque volvía a frenar en el mismo seq, y encima
#               sólo con el orden NUEVO -- ver el bloque de UN-TIRO más abajo.
#   MONTA     · tras el corte el sistema vuelve a arrancar. Requiere que el
#               boot() levante red: la primera versión no pasaba -netdev, así
#               que 'N2 inbound LISTEN' no podía aparecer NUNCA y esta línea
#               daba FAIL en las dos direcciones sin mirar nada.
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
PORT="${PORT:-18193}"
IMG=build/images/sotfs.img

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[wal-tear] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 "$IMG"; do
    [ -f "$t" ] || { echo "[wal-tear] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

# La corrida MODIFICA la imagen (es el punto). Se trabaja sobre una copia para
# que la del build quede intacta para los demás gates.
cp "$IMG" "$OUT/sotfs.img" || { echo "[wal-tear] no pude copiar la imagen"; exit 2; }

# WAL EN CERO · si no, el gate no mide nada y no se entera.
#
# `truncate -s 528M` sobre un archivo que ya mide 528M es un NO-OP, así que la
# región del WAL conserva su contenido entre builds. El WAL es append-only con
# cursor monótono y sin wrap ni compactación, así que en una máquina de
# desarrollo se llena y a partir de ahí TODO append se rechaza:
#
#     [wal] capacity exhausted · offset=285244864 len=72 cap=285212672
#
# Con el WAL lleno no hay frames que romper, así que un gate de corte pasa
# trivialmente -- que es exactamente lo que le pasó a la primera versión de
# tools/wal-torn-gate.sh: pasó en las dos direcciones sobre un WAL que no
# aceptaba escrituras.
#
# Ponerlo en cero deja la caja en el estado en que arranca un despliegue real.
# 268 MiB de offset, 4 MiB de región (include/sotfs/layout.h).
dd if=/dev/zero of="$OUT/sotfs.img" bs=1M seek=268 count=4 conv=notrunc \
   status=none 2>/dev/null || {
   echo "[wal-tear] INCONCLUSIVE · no pude poner el WAL en cero"; exit 2; }
echo "[wal-tear] región WAL en cero · el cursor arranca de 0"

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
      -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < /dev/null > "$slog" 2>&1 &
    local qpid=$!
    if [ "$cut" = "1" ]; then
        for i in $(seq 1 180); do
            LC_ALL=C grep -qa 'halting between the two writes' "$slog" && break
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

LC_ALL=C grep -qa 'halting between the two writes' "$OUT/cut.log" || {
  echo "INCONCLUSIVE · el inyector nunca disparó."
  # Las tres causas se distinguen, en vez de dar un mensaje que las mezcle.
  if LC_ALL=C grep -qa "capacity exhausted" "$OUT/cut.log"; then
    echo "               CAUSA: el WAL está LLENO · ningún append se aceptó, así"
    echo "               que no hay frame que romper. El cero de arriba debería"
    echo "               haberlo evitado; revisá el offset de la región."
    LC_ALL=C grep -ao "capacity exhausted[^|]\{0,50\}" "$OUT/cut.log" | head -2 | sed 's/^/                 /'
  elif [ "$(LC_ALL=C grep -ac '\[wal\]' "$OUT/cut.log")" -eq 0 ]; then
    echo "               CAUSA: no hubo NINGUNA actividad de WAL en el arranque."
  else
    echo "               CAUSA: el build no lleva -DSotOsWalTearNth, o ese seq no"
    echo "               se alcanza. Últimos frames vistos:"
    LC_ALL=C grep -ao "\[wal\][^|]\{0,60\}" "$OUT/cut.log" | tail -4 | sed 's/^/                 /'
  fi
  exit 2; }
echo "  CORTÓ    · $(LC_ALL=C grep -ao 'TEST TEAR[^|]\{0,50\}' "$OUT/cut.log" | head -1)"

echo "[wal-tear] rearrancando sobre la misma imagen..."
boot "$OUT/reboot.log" 0

fail=0

# UN SOLO DISPARO · sin esto MONTA no mide nada.
#
# El rearranque re-corre la misma carga, así que vuelve a alcanzar el seq del
# inyector y vuelve a frenar -- pero SÓLO con el orden nuevo, porque con el
# viejo la cabecera sobrevivió, el cursor pasó de largo y el seq ya iba en 7.
# Medido: esa asimetría es del INSTRUMENTO y apuntaba al revés (el orden
# defectuoso parecía el sano). El inyector se arma sólo si el WAL estaba vacío
# al montar, así que el rearranque tiene que reportarse DESARMADO.
if LC_ALL=C grep -qa 'TEAR-ARM disarmed' "$OUT/reboot.log"; then
  echo "  UN-TIRO  · el rearranque encontró el WAL no vacío y NO volvió a cortar"
elif LC_ALL=C grep -qa 'halting between the two writes' "$OUT/reboot.log"; then
  echo "INCONCLUSIVE · el inyector volvió a disparar en el rearranque."
  echo "               El build no lleva el armado por WAL-vacío, así que este"
  echo "               gate no puede distinguir 'no montó por el inyector' de"
  echo "               'no montó porque el WAL quedó inconsistente'."
  exit 2
else
  echo "INCONCLUSIVE · el rearranque no reportó el estado del inyector."
  exit 2
fi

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
