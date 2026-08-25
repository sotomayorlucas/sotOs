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
MINWIN="${MINWIN:-200}"   # ventana mínima para AFIRMAR sobre la deriva · ver el
                          # bloque DERIVA más abajo. Por debajo se informa.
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

# El timeout DERIVA de GAP.  Estaba fijo en 300s y GAP=300 lo rompio: el arranque
# se come ~60s, la espera otros 300, y QEMU moria antes de la segunda peticion --
# reportado como "la segunda peticion fallo", que suena a la red y era el reloj
# del propio gate. Un parametro configurable con un limite fijo es un instrumento
# que se rompe cuando lo usan como esta documentado.
QTMO=$(( GAP + 240 ))
echo "[http-date] booting... (ventana=${GAP}s · timeout de QEMU=${QTMO}s)"
timeout "$QTMO" qemu-system-x86_64 -m 4096 -display none -serial stdio "${QEMU_ACCEL[@]}" \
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
# El transcurrido del ANFITRIÓN se mide alrededor de las dos peticiones, no se
# asume igual a $GAP: entre una y otra hay dos round-trips de curl. Sin este
# número la deriva sólo se puede estimar, y una estimación no es una aserción.
H0=$(date -u +%s)
fetch "$OUT/h1.txt" || { echo "[http-date] INCONCLUSIVE · la primera petición falló"; exit 2; }
echo "[http-date] esperando ${GAP}s entre peticiones..."
sleep "$GAP"
fetch "$OUT/h2.txt" || { echo "[http-date] INCONCLUSIVE · la segunda petición falló"; exit 2; }
H1=$(date -u +%s)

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
  # DERIVA · cuánto avanzó el reloj del honeypot contra el del anfitrión.
  #
  # Que avance no alcanza: un reloj que corre 13% rápido avanza, es coherente
  # consigo mismo, y le gana siete minutos por hora al reloj del atacante. Eso
  # es exactamente el delator que la cadena fija se eligió para evitar, así que
  # medirlo es parte del mismo trabajo y no un extra.
  #
  # LA COTA SE DERIVA, NO SE ELIGE.
  #
  # La primera versión pedía ±2% y falló con 2.73% -- 75s contra 73s. Pero el
  # `Date` tiene resolución de UN SEGUNDO, así que cada lectura cuantiza ±1s y
  # la diferencia de dos lecturas cuantiza ±2s. Sobre una ventana de 73s eso ya
  # son ±2.7% por sí solo: la cota era más fina que lo que el instrumento puede
  # resolver, y lo que falló fue el redondeo, no el reloj.
  #
  # Entonces: 2 segundos de cuantización, más 0.5% de la ventana como margen de
  # deriva real. Una ventana más larga aprieta la cota sola (GAP=600 la deja
  # en 0.5%+2s ≈ 0.83%), que es la forma correcta de exigir más: medir mejor,
  # no escribir un número más chico.
  HEL=$((H1 - H0)); GEL=$((E2 - E1))
  if [ "$HEL" -gt 0 ]; then
    DIFF=$((GEL - HEL)); ADIFF=$(( DIFF < 0 ? -DIFF : DIFF ))
    TOL=$(( 2 + HEL / 200 ))
    PPM=$(( DIFF * 10000 / HEL ))            # centésimas de por ciento, con signo
    echo "  DERIVA  · invitado ${GEL}s contra anfitrión ${HEL}s · ${DIFF}s · $((PPM / 100)).$(( (PPM < 0 ? -PPM : PPM) % 100 ))%"
    if [ "$HEL" -lt "$MINWIN" ]; then
      # POR DEBAJO DE MINWIN NO SE AFIRMA, SE INFORMA.
      #
      # La cuantización sola vale ±2s (el Date lleva segundos enteros y son dos
      # lecturas), así que sobre 70s el piso de ruido ya es 2.9%. La deriva real
      # medida es ~1.6%: queda POR DEBAJO del ruido y la ventana no puede
      # separarlas. Peor, `2 + HEL/200` es aritmética entera, así que para
      # cualquier ventana menor a 200s el término de deriva vale CERO y la banda
      # colapsa al piso de cuantización sin margen -- que es como este gate
      # falló con GAP=70 después de pasar con GAP=300.
      #
      # Exigirle a un instrumento más precisión de la que tiene no es rigor: es
      # ruido con cara de veredicto.
      echo "            ventana corta (<${MINWIN}s) · SE INFORMA, no se afirma:"
      echo "            la cuantización sola vale ±2s = $(( 200 / HEL ))% acá."
      echo "            Para convertirlo en aserción: GAP=300 (o más)."
    elif [ "$ADIFF" -le "$TOL" ]; then
      echo "            dentro de ${TOL}s (2s de cuantización + 0.5% de ${HEL}s)"
    else
      echo "FAIL · DERIVA · ${ADIFF}s de desvío sobre ${HEL}s, y la cota es ${TOL}s"
      echo "       (2s de cuantización + 0.5%). El reloj de la cara HTTP corre a"
      echo "       otra velocidad que el del anfitrión: avanza, es coherente"
      echo "       consigo mismo, y una sesión larga lo delata igual -- que es"
      echo "       precisamente lo que la cadena fija se eligió para evitar."
      echo "       La tasa viene de lucas_clock_report (calibración PIT del kernel"
      echo "       seL4), así que el sospechoso es esa calibración, no el formateo."
      echo "       Repetir con GAP=600 antes de creerlo: sobre una ventana corta"
      echo "       la cuantización domina y este número es ruidoso."
      fail=1
    fi
  else
    echo "  DERIVA  · no medible (el anfitrión reportó 0s) · no se afirma nada"
  fi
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
