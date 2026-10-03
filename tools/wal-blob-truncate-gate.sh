#!/usr/bin/env bash
# sotOs · ¿un archivo de más de 512 bytes sobrevive un reboot?
#
# EL DEFECTO. El WAL guarda CONTENIDO, no mapeos: sotfs_wal_record_t lleva
# blob[SOTFS_WAL_MAX_BLOB] y SOTFS_WAL_MAX_BLOB es 512. Los tres emisores
# (log_write, log_write_path, log_install) truncan en silencio:
#
#     uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
#
# y después el printf reporta `len` --el original-- y no `n`. Un arranque
# normal ya loguea records con len=72410 y len=62214 habiendo guardado 512.
#
# El grafo es solo-RAM y se reconstruye ENTERO desde el WAL, así que lo que el
# WAL no guardó no existe después de rearrancar. Los bytes SÍ están en el data
# heap (sotfs_file_write hace sotfs_blk_write), pero el mapeo que dice qué
# bloque es de qué archivo vive sólo en RAM y no se journalea: el replay re-
# escribe los 512 bytes en bloques NUEVOS y los viejos quedan sin dueño.
#
# POR QUÉ NO SE NOTA EN LOS FIXTURES. lazy_init reinstala el set horneado
# entero en CADA arranque, después del replay (backends_sotfs.c). O sea que a
# los 22 archivos de bait los repara el re-install, no el journal. Para lo que
# escribe el invitado no hay nada que lo repare.
#
# QUÉ AFIRMA · las tres primeras son PRECONDICIONES, no el resultado: sin
# ellas el gate no midió nada y lo dice en vez de dar un verde vacío.
#   CONECTA   · la sesión SSH se estableció y el invitado corrió el comando.
#   ESCRIBIÓ  · el invitado ve el archivo con su tamaño completo ANTES del
#               reboot. Si acá ya falla, el problema no es el journal.
#   JOURNALÓ  · el serial muestra un record de WAL para esta escritura. Sin
#               esto la escritura se fue al overlay COW de sesión y nunca tocó
#               el grafo base, así que un reboot no prueba nada sobre el WAL.
#   APAGÓ     · apagado LIMPIO (checkpoint+flush), no un kill. Se está midiendo
#               el journal, no un corte.
#   SOBREVIVE · LA ASERCIÓN · tras el reboot el archivo tiene el MISMO tamaño y
#               termina con el mismo marcador.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT="${PORT:-18195}"
OUT="${OUT:-$HOME/sotOs-gate-logs/wal-blob-truncate}"
PASSWD="${PASSWD:-hunter2}"
FILE=/tmp/sotos-bigfile

# 2567 bytes (2560 + los 7 de ENDMARK) · 5x el cap de 512, así que la truncación es inconfundible, y
# chico como para no depender de cuántos bloques de 4 KiB haya libres.
WANT=2567

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[blob-trunc] BLOCKED: operator QEMU live"; exit 3; fi

# IMAGEN FRESCA. El WAL no da la vuelta ni se compacta, así que la imagen del
# build se llena y a partir de ahí NINGÚN append entra -- y un gate sobre un WAL
# lleno pasa o falla por la razón equivocada. Es el mismo `rm -f sotfs.img` que
# ya hacen ~15 gates del árbol (fs-gate.sh lo llama "clean data region + WAL").
echo "[blob-trunc] imagen fresca (rm sotfs.img → WAL vacío + heap limpio)…"
rm -f build/images/sotfs.img
just build >/dev/null 2>&1 || { echo "[blob-trunc] INCONCLUSIVE · el build falló"; exit 2; }
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 \
         build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[blob-trunc] missing $t tras el build"; exit 2; }; done

rm -rf "$OUT"; mkdir -p "$OUT"
cp build/images/sotfs.img "$OUT/sotfs.img" || {
    echo "[blob-trunc] no pude copiar la imagen"; exit 2; }

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[blob-trunc] images built from ${short:-?} (dirty=${dirty:-?})"
fi

ASK="$OUT/ask.sh"
printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

IN="$OUT/serial.in"

boot() {   # boot <serial-log>  · deja QPID y el fd 3 (stdin del serial) abiertos
    local slog="$1"
    rm -f "$IN"; mkfifo "$IN"; : > "$slog"
    timeout 300 qemu-system-x86_64 -m 4096 -display none -vga none \
      -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file="$OUT/sotfs.img",format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < "$IN" > "$slog" 2>&1 &
    QPID=$!
    exec 3>"$IN"          # mantener abierto el extremo de escritura del FIFO
}

waitfor() {  # waitfor <patron> <log> [segundos]
    local i
    for i in $(seq 1 "${3:-120}"); do
        LC_ALL=C grep -qa "$1" "$2" 2>/dev/null && return 0
        kill -0 "$QPID" 2>/dev/null || return 1
        sleep 1
    done
    return 1
}

# Los marcadores se ARMAN EN EL INVITADO concatenando dos mitades, así que la
# cadena que el host grepea NO aparece en el comando que la produce. Un gate que
# matchea el eco de su propio comando reporta éxito sin haber medido nada -- ya
# pasó en este árbol.
guest_write() {
  cat <<'GUEST'
s=0123456789
s=$s$s$s$s$s$s$s$s
s=$s$s$s$s$s$s$s$s
s=$s$s$s$s
s=${s}ENDMARK
printf '%s' "$s" > /tmp/sotos-bigfile
echo "SIZE_""BEFORE=$(wc -c < /tmp/sotos-bigfile)"
GUEST
}
guest_read() {
  cat <<'GUEST'
echo "SIZE_""AFTER=$(wc -c < /tmp/sotos-bigfile)"
echo "BIGB""EGIN"; cat /tmp/sotos-bigfile; echo; echo "BIGE""ND"
GUEST
}

ssh_run() {  # ssh_run <script-en-stdin> <archivo-de-salida>
    timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
      ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -o PreferredAuthentications=password -o PubkeyAuthentication=no \
          -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
          root@127.0.0.1 "$(cat)" > "$1" 2>&1
}

############################  ARRANQUE 1  ############################
echo "[blob-trunc] arranque 1 · escribiendo $WANT bytes…"
boot "$OUT/boot1.log"
waitfor 'N2 inbound LISTEN' "$OUT/boot1.log" 240 || {
    echo "INCONCLUSIVE · el arranque 1 nunca llegó a LISTEN."
    exec 3>&- 2>/dev/null; kill "$QPID" 2>/dev/null; exit 2; }
sleep 3

guest_write | ssh_run "$OUT/write.out"
SZB=$(LC_ALL=C grep -ao 'SIZE_BEFORE=[0-9]*' "$OUT/write.out" | head -1 | cut -d= -f2)

if [ -z "${SZB:-}" ]; then
    echo "INCONCLUSIVE · la sesión SSH no devolvió el tamaño."
    echo "               Últimas líneas del cliente:"
    tail -4 "$OUT/write.out" 2>/dev/null | sed 's/^/                 /'
    exec 3>&- 2>/dev/null; kill "$QPID" 2>/dev/null; exit 2; fi
echo "  CONECTA   · la sesión corrió el comando"

if [ "$SZB" -ne "$WANT" ]; then
    echo "INCONCLUSIVE · el invitado ve $SZB bytes y no $WANT ANTES de rearrancar."
    echo "               El problema no es el journal: la escritura ya no llegó"
    echo "               entera en caliente. Medir el reboot no diría nada."
    exec 3>&- 2>/dev/null; kill "$QPID" 2>/dev/null; exit 2; fi
echo "  ESCRIBIÓ  · $SZB bytes en caliente"

# JOURNALÓ · sin esto la escritura se fue al overlay COW de sesión (op_write
# tiene una rama por tier: una escritura Tier-2 a un inodo base NO muta el grafo
# base) y el grafo base nunca la vio. Un reboot entonces no prueba nada.
WREC=$(LC_ALL=C grep -ac "kind=write" "$OUT/boot1.log")
WBIG=$(LC_ALL=C grep -ao "kind=write[^|]*len=$WANT" "$OUT/boot1.log" | head -1)
if [ -z "$WBIG" ]; then
    echo "INCONCLUSIVE · ningún record de WAL con len=$WANT en el serial"
    echo "               ($WREC records kind=write en total). La escritura no"
    echo "               tocó el grafo base --overlay COW de sesión-- así que"
    echo "               este gate no puede hablar del WAL con este camino."
    exec 3>&- 2>/dev/null; kill "$QPID" 2>/dev/null; exit 2; fi
echo "  JOURNALÓ  · $WBIG"

echo "[blob-trunc] apagado limpio (checkpoint+flush)…"
# HAY QUE PASAR EL LOGIN DEL OPERADOR para llegar a la consola: contraseña y
# después el asistente de engaño, que se recorre con Enter. Sin eso 'poweroff'
# entra como intento de contraseña y no hay checkpoint+flush, o sea que este gate
# mediría un corte y no el journal. Misma receta que tools/dataset-capture.sh.
# El primer byte ya no se pierde (sotshell_console_ungetchar), así que la
# contraseña llega entera y sirve de despertador del bucle de idle.
printf '%s\r' "${SOTOS_OP_PW:-sotdeception}" >&3
sleep 3
for _ in 1 2 3 4 5 6; do printf '\r' >&3; sleep 2; done
waitfor 'operator console' "$OUT/boot1.log" 240 || true
printf 'poweroff\n' >&3
if waitfor 'POWEROFF · WAL checkpoint' "$OUT/boot1.log" 90; then
    echo "  APAGÓ     · $(LC_ALL=C grep -ao 'POWEROFF[^|]\{0,45\}' "$OUT/boot1.log" | tail -1)"
else
    echo "INCONCLUSIVE · no hubo apagado limpio · sin checkpoint+flush esto"
    echo "               mediría un corte y no el journal."
    exec 3>&- 2>/dev/null; kill "$QPID" 2>/dev/null; exit 2; fi
exec 3>&- 2>/dev/null
wait "$QPID" 2>/dev/null

############################  ARRANQUE 2  ############################
echo "[blob-trunc] arranque 2 · sobre la MISMA imagen…"
boot "$OUT/boot2.log"
waitfor 'N2 inbound LISTEN' "$OUT/boot2.log" 240 || {
    echo "INCONCLUSIVE · el arranque 2 nunca llegó a LISTEN."
    exec 3>&- 2>/dev/null; kill "$QPID" 2>/dev/null; exit 2; }
sleep 3

guest_read | ssh_run "$OUT/read.out"
exec 3>&- 2>/dev/null
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null

SZA=$(LC_ALL=C grep -ao 'SIZE_AFTER=[0-9]*' "$OUT/read.out" | head -1 | cut -d= -f2)
SZA=${SZA:-}
BODY=$(sed -n '/BIGBEGIN/,/BIGEND/p' "$OUT/read.out" | sed '1d;$d' | tr -d '\r\n')
TAIL=${BODY: -7}

echo
if [ -z "$SZA" ]; then
    echo "INCONCLUSIVE · el arranque 2 no devolvió el tamaño (¿el archivo no existe?)."
    tail -4 "$OUT/read.out" 2>/dev/null | sed 's/^/                 /'
    exit 2; fi

if [ "$SZA" -eq "$WANT" ] && [ "$TAIL" = "ENDMARK" ]; then
    echo "  SOBREVIVE · $SZA bytes y termina en ENDMARK"
    echo
    echo "PASS · el archivo cruzó el reboot entero"
    exit 0
fi

echo "FAIL · SOBREVIVE · el archivo NO cruzó el reboot entero."
echo "       antes:   $WANT bytes"
echo "       después: $SZA bytes · termina en '${TAIL:-<vacío>}'"
if [ "$SZA" -eq 512 ]; then
  echo
  echo "       512 es exactamente SOTFS_WAL_MAX_BLOB. El record del WAL guardó"
  echo "       los primeros 512 bytes y reportó len=$WANT, y el grafo se"
  echo "       reconstruye ENTERO desde el WAL: lo que no entró en el blob no"
  echo "       existe después de rearrancar. Los bytes siguen en el data heap"
  echo "       --sotfs_file_write los escribió con sotfs_blk_write-- pero el"
  echo "       mapeo que dice a qué archivo pertenecen vive sólo en RAM."
fi
exit 1
