#!/usr/bin/env bash
# sotOs · ¿la cara HTTP tiene un reloj, o una constante?
#
# EL DELATOR.  `Date` era una cadena fija: "Mon, 01 Jun 2026 00:00:00 GMT" en
# toda respuesta, de todo boot, para siempre. Dos peticiones separadas por un
# minuto la delatan, y ni siquiera hace falta un minuto: la fecha fija era
# CATORCE DÍAS ANTERIOR al epoch del propio box (15 Jun 2026), así que un
# atacante con shell ponía `date` al lado de la cabecera y leía dos relojes
# distintos de la misma máquina.
#
# Y un segundo, independiente: `Last-Modified: Tue, 11 Feb 2026 15:03:12 GMT`
# junto a `ETag: "698c9a30-267"`. El comentario del propio árbol dice que el
# ETag deriva del epoch del Last-Modified, y 0x698c9a30 = 1770822192 cae
# MIÉRCOLES. El servidor se contradecía a sí mismo en una sola respuesta.
#
# QUÉ AFIRMA
#   AVANZA   · el Date de dos peticiones separadas en el tiempo NO es el mismo.
#              Es la aserción, y una constante no la puede simular.
#   COHERENTE· el día de la semana del Date corresponde a su propia fecha,
#              calculado por date(1) del anfitrión y no por este script.
#   ETAG     · el día del Last-Modified corresponde al epoch de su ETag.
#   ÉPOCA    · el Date no es anterior al epoch del box (una cara HTTP que va
#              atrás del `date` del invitado es la incoherencia original).
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

HPORT="${HPORT:-18080}"
OUT="${OUT:-$HOME/sotOs-gate-logs/http-date}"
SLOG="$OUT/serial.log"
GAP="${GAP:-70}"          # > 60 s: el Date tiene resolución de segundos, pero
                          # un minuto largo hace la diferencia legible a ojo.
EPOCH=1781514000          # LUCAS_CLOCK_EPOCH_SEC · 2026-06-15 09:00:00 UTC

command -v curl >/dev/null 2>&1 || { echo "[http-date] INCONCLUSIVE · no hay curl"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[http-date] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[http-date] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[http-date] images built from ${short:-?} (dirty=${dirty:-?})"
fi
if test -w /dev/kvm 2>/dev/null; then QEMU_ACCEL=(-enable-kvm -cpu host)
else QEMU_ACCEL=(-accel tcg -cpu max); fi

echo "[http-date] booting..."
timeout 300 qemu-system-x86_64 -m 4096 -display none -serial stdio "${QEMU_ACCEL[@]}" \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${HPORT}-:80 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT

for i in $(seq 1 120); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[http-date] FAIL · :80 never LISTENed"; exit 1; }
sleep 3

fetch(){ curl -s -m 15 -D "$1" -o /dev/null "http://127.0.0.1:${HPORT}/" ; }
fetch "$OUT/h1.txt" || { echo "[http-date] INCONCLUSIVE · la primera petición falló"; exit 2; }
echo "[http-date] esperando ${GAP}s entre peticiones..."
sleep "$GAP"
fetch "$OUT/h2.txt" || { echo "[http-date] INCONCLUSIVE · la segunda petición falló"; exit 2; }

hdr(){ LC_ALL=C sed 's/\r//' "$1" | sed -n "s/^$2: //Ip" | head -1; }
D1=$(hdr "$OUT/h1.txt" Date)
D2=$(hdr "$OUT/h2.txt" Date)
LM=$(hdr "$OUT/h1.txt" Last-Modified)
ET=$(hdr "$OUT/h1.txt" ETag)
echo "  Date #1        · ${D1:-<none>}"
echo "  Date #2        · ${D2:-<none>}"
echo "  Last-Modified  · ${LM:-<none>}"
echo "  ETag           · ${ET:-<none>}"

[ -n "$D1" ] && [ -n "$D2" ] && [ -n "$LM" ] && [ -n "$ET" ] || {
  echo "INCONCLUSIVE · faltó alguna cabecera · no se puede afirmar nada"
  sed 's/^/    /' "$OUT/h1.txt"; exit 2; }

# El oráculo es date(1), no una tabla escrita acá. Si el anfitrión no puede
# parsear la cadena, eso YA es un hallazgo: no es una fecha HTTP válida.
E1=$(date -u -d "$D1" +%s 2>/dev/null) || E1=""
E2=$(date -u -d "$D2" +%s 2>/dev/null) || E2=""
ELM=$(date -u -d "$LM" +%s 2>/dev/null) || ELM=""
[ -n "$E1" ] && [ -n "$E2" ] && [ -n "$ELM" ] || {
  echo "FAIL · FORMATO · date(1) no pudo parsear alguna de las cabeceras."
  echo "       Una fecha que el parser estándar rechaza es un delator por sí sola."
  exit 1; }

fail=0

if [ "$D1" != "$D2" ]; then
  echo "  AVANZA  · el Date cambió entre las dos peticiones ($((E2 - E1))s)"
else
  echo "FAIL · AVANZA · las dos peticiones traen el MISMO Date ($D1)."
  echo "       Separadas por ${GAP}s. Es una constante, no un reloj, y dos"
  echo "       peticiones cualesquiera lo demuestran."
  fail=1
fi

# Coherencia día-de-semana: se reformatea el epoch parseado y se compara con lo
# que mandó el servidor. Si el nombre del día no corresponde a la fecha, date(1)
# igual parsea (ignora el weekday) — por eso hay que compararlo aparte.
for pair in "Date:$D1:$E1" "Last-Modified:$LM:$ELM"; do
  name=${pair%%:*}; rest=${pair#*:}; val=${rest%:*}; ep=${rest##*:}
  want=$(date -u -d "@$ep" +%a)
  got=${val%%,*}
  if [ "$want" = "$got" ]; then
    echo "  COHERENTE· $name dice $got y esa fecha ES $want"
  else
    echo "FAIL · COHERENTE · $name dice '$got' pero esa fecha cae $want."
    echo "       El nombre del día no corresponde a la fecha que lo acompaña."
    fail=1
  fi
done

# El ETag de nginx es <hex mtime>-<hex size>, y el árbol lo documenta así. Si el
# mtime del ETag no es el epoch del Last-Modified, la derivación que el propio
# comentario promete es falsa.
HEX=$(printf '%s' "$ET" | sed -n 's/.*"\([0-9a-f]*\)-[0-9a-f]*".*/\1/p')
if [ -n "$HEX" ]; then
  EEP=$((16#$HEX))
  if [ "$EEP" = "$ELM" ]; then
    echo "  ETAG    · el mtime del ETag (0x$HEX) es el epoch del Last-Modified"
  else
    echo "FAIL · ETAG · el ETag dice 0x$HEX = $EEP ($(date -u -d "@$EEP" +'%a, %d %b %Y %H:%M:%S')),"
    echo "       el Last-Modified dice $ELM. nginx los deriva uno del otro, así que"
    echo "       un fingerprinter compara los dos campos de UNA respuesta."
    fail=1
  fi
else
  echo "FAIL · ETAG · no pude extraer el mtime hex de '$ET'"; fail=1
fi

if [ "$E1" -ge "$EPOCH" ]; then
  echo "  ÉPOCA   · el Date no va por detrás del epoch del box"
else
  echo "FAIL · ÉPOCA · el Date ($(date -u -d "@$E1" +%F)) es ANTERIOR al epoch del"
  echo "       box ($(date -u -d "@$EPOCH" +%F)). Un atacante con shell pone \`date\`"
  echo "       al lado de la cabecera y lee dos relojes de la misma máquina."
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · la cara HTTP tiene un reloj, y es coherente consigo misma"; exit 0; }
exit 1
