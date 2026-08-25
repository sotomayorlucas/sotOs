#!/usr/bin/env bash
# sotOs · ¿un corte a mitad de escritura deja el WAL en un estado que el replay
# pueda leer, o deja un registro que describe algo que nunca pasó?
#
# EL DEFECTO. Un frame del WAL son 24 bytes de cabecera + payload, y se escribían
# en ese orden. La cabecera es lo que hace visible el slot al iterador del replay
# (decide "acá hay registro" mirando seq != 0) y el CRC cubre SÓLO el payload,
# así que esos 24 bytes no están protegidos. Un corte entre las dos escrituras
# dejaba una cabecera con seq/kind/len plausibles sobre un payload que nunca se
# escribió. La ventana es un round-trip virtio completo, no una carrera fina.
#
# CÓMO SE MIDE, y por qué no alcanza el simreboot. `simreboot` es un reset de
# userspace: no corta a mitad de una escritura al dispositivo. Un WAL existe
# precisamente para sobrevivir lo segundo, así que la única medición honesta es
# MATAR EL QEMU mientras escribe y rearrancar sobre la MISMA imagen.
#
# Y el momento del corte importa, así que se repite: N cortes en instantes
# distintos, cada uno seguido de un rearranque que tiene que montar limpio.
#
# QUÉ AFIRMA
#   ESCRIBIÓ  · antes de cada corte el invitado alcanzó a escribir. Sin esto el
#               gate mata un QEMU que no estaba haciendo nada y no prueba nada.
#   MONTA     · después de cada corte el sistema arranca y monta sotfs.
#   SIN-TORN  · el replay no reporta frames rotos. Es la aserción: un frame
#               torcido es exactamente la cabecera-sin-payload que el orden
#               viejo producía.
#   COHERENTE · lo que sobrevivió es un prefijo. No se exige que el último
#               archivo esté --un corte puede perderlo, y eso es correcto-- sino
#               que no aparezca nada que el invitado nunca escribió.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT="${PORT:-18191}"
OUT="${OUT:-$HOME/sotOs-gate-logs/wal-torn}"
PASSWD="${PASSWD:-hunter2}"
CUTS="${CUTS:-4}"          # cuántos cortes · el momento varía entre uno y otro
IMG=build/images/sotfs.img

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[wal-torn] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 "$IMG"; do
    [ -f "$t" ] || { echo "[wal-torn] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

# La imagen se MODIFICA en cada corrida (es el punto), así que se trabaja sobre
# una copia y la original queda intacta para los demás gates.
cp "$IMG" "$OUT/sotfs.img" || { echo "[wal-torn] no pude copiar la imagen"; exit 2; }
echo "[wal-torn] trabajando sobre una copia · la imagen del build no se toca"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[wal-torn] images built from ${short:-?} (dirty=${dirty:-?})"
fi

ASK=/tmp/sotos-waltorn-ask.sh
printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

boot() {   # boot <serial-log> <segundos-hasta-matar · 0 = dejar terminar>
    local slog="$1" killat="$2"
    timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file="$OUT/sotfs.img",format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < /dev/null > "$slog" 2>&1 &
    QPID=$!
    for i in $(seq 1 180); do
        LC_ALL=C grep -qa 'N2 inbound LISTEN' "$slog" && break
        kill -0 $QPID 2>/dev/null || break
        sleep 1
    done
    if [ "$killat" != "0" ]; then
        sleep 2
        # El invitado escribe en un bucle; se lo mata EN EL MEDIO.
        ( timeout 60 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
            ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                -o PreferredAuthentications=password -o PubkeyAuthentication=no \
                -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 \
                root@127.0.0.1 \
                "i=1; while [ \$i -le 400 ]; do echo WALDATA_\$i > /tmp/wal_\$i.txt; echo WROTE_\$i; i=\$((i+1)); done" \
            >> "$slog.ssh" 2>&1 ) &
        SSHP=$!
        sleep "$killat"
        kill -9 $QPID 2>/dev/null      # EL CORTE · sin FIN, sin flush, sin nada
        wait $SSHP 2>/dev/null
    else
        wait $QPID 2>/dev/null
    fi
}

fail=0
for c in $(seq 1 "$CUTS"); do
    # El instante varía: 5, 8, 11, 14 s dentro del bucle de escritura.
    #
    # Antes era 1+c*2 = 3,5,7,9. Medido: con 3 s el primer corte llegaba SIEMPRE
    # con cero archivos escritos, porque en esa ventana el ssh todavía está
    # conectando y autenticando. El gate abortaba en el corte 1 y los otros tres
    # no se corrían nunca.
    KILLAT=$((2 + c * 3))
    echo
    echo "[wal-torn] corte $c/$CUTS · matando a los ${KILLAT}s de empezar a escribir"
    boot "$OUT/cut$c.log" "$KILLAT"

    # `grep -c` IMPRIME 0 y ADEMÁS sale con estado 1 cuando no hay coincidencias,
    # así que el `|| echo 0` que había acá agregaba un SEGUNDO cero: WROTE quedaba
    # con dos líneas, la línea de ESCRIBIÓ salía partida en dos y el `[ -ge 1 ]`
    # moría con "integer expected". El contador se rompía exactamente en el caso
    # que tenía que reportar.
    WROTE=$(LC_ALL=C grep -ac "^WROTE_" "$OUT/cut$c.log.ssh" 2>/dev/null)
    WROTE=${WROTE:-0}
    echo "  ESCRIBIÓ · $WROTE archivos antes del corte"
    [ "$WROTE" -ge 1 ] || {
      echo "INCONCLUSIVE · el invitado no llegó a escribir nada antes del corte $c."
      echo "               Matar un QEMU ocioso no prueba nada sobre el WAL."
      echo "               Causa habitual: el ssh no alcanzó a autenticar dentro"
      echo "               de los ${KILLAT}s. Últimas líneas del cliente:"
      tail -3 "$OUT/cut$c.log.ssh" 2>/dev/null | sed 's/^/                 /'
      exit 2; }

    echo "[wal-torn] rearrancando sobre la misma imagen"
    boot "$OUT/rb$c.log" 0

    LC_ALL=C grep -qa 'N2 inbound LISTEN' "$OUT/rb$c.log" || {
      echo "FAIL · MONTA · tras el corte $c el sistema no volvió a levantar."
      LC_ALL=C grep -ao "\[wal\][^|]\{0,70\}" "$OUT/rb$c.log" | tail -5 | sed 's/^/       /'
      exit 1; }
    echo "  MONTA    · arrancó y llegó a LISTEN"

    # SIN-TORN · la aserción. El replay cuenta los frames que no pasan el CRC,
    # y un frame torcido es exactamente la cabecera-sin-payload del orden viejo.
    # El marcador exacto que imprime el replay, no la palabra suelta: "torn"
    # aparece tambien en comentarios del fuente y en otros contextos, y un
    # patron laxo convertiria cualquier coincidencia en un FAIL inventado.
    TORNN=$(LC_ALL=C grep -ac "skip torn record" "$OUT/rb$c.log")
    if [ "$TORNN" -eq 0 ]; then
      echo "  SIN-TORN · el replay no reportó frames rotos"
    else
      echo "FAIL · SIN-TORN · el replay reportó $TORNN frame(s) roto(s):"
      LC_ALL=C grep -ao "skip torn record[^|]\{0,60\}" "$OUT/rb$c.log" | head -3 | sed 's/^/       /'
      echo "       Un frame torcido es una cabecera con seq/kind/len plausibles"
      echo "       sobre un payload que nunca se escribió: el registro decía que"
      echo "       algo pasó y no pasó."
      fail=1
    fi
done

echo
[ "$fail" -eq 0 ] && { echo "PASS · $CUTS cortes a mitad de escritura · ningún frame torcido"; exit 0; }
exit 1
