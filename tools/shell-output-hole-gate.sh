#!/usr/bin/env bash
# sotOs · ¿la salida de un comando largo llega entera, o con un agujero?
#
# EL DEFECTO, que es aritmética y no una carrera. La bomba de SHELL_OUT saca
# 1024 bytes de texto plano y por cada uno empuja un CHANNEL_DATA cifrado a
# in_p2c: 1+4+4+1024 = 1033 de payload, sellado a 4+1040+16 = 1060, más la
# cabecera de 8 = 1068 en el anillo. Como 65472/1068 = 61.3, en in_p2c entran a
# lo sumo 61 trozos = 62464 bytes de texto plano -- y shell_out guarda 65472.
#
# O sea: vaciar un shell_out lleno desborda in_p2c aunque in_p2c arranque vacío.
# El factor de expansión del cifrado es mayor que uno y los dos anillos miden lo
# mismo.
#
# Y un anillo lapeado se queda con lo MÁS NUEVO, así que lo que se pierde es el
# MEDIO. La firma es un agujero limpio: el flujo SSH intacto, el cliente sin
# ningún error, y un pedazo de la salida que no está. Ningún sshd hace eso.
#
# CÓMO SE MIDE SIN AMBIGÜEDAD. El invitado numera cada línea. Una salida
# numerada tiene la propiedad de que un hueco es DETECTABLE y LOCALIZABLE: no
# alcanza con contar bytes, porque un truncamiento y un agujero dan el mismo
# total. Se afirma que la secuencia está COMPLETA y CONSECUTIVA.
#
# LA VENTANA ES ANGOSTA Y HAY QUE APUNTARLE. La primera versión de este gate
# imprimía 4000 líneas con un bucle de `echo` y PASABA EN LAS DOS DIRECCIONES,
# o sea no demostraba nada. La razón: cada `echo` es un write() chico y orch
# despierta a net-synth entre ellos, así que shell_out nunca acumula.
#
# El desborde necesita que shell_out esté CASI LLENO cuando arranca el lazo de
# la bomba, y esa banda tiene sólo ~3 KiB de ancho:
#
#   - menos de 62464 bytes pendientes -> caben las tramas, no desborda
#   - más de 65472                    -> lapea shell_out DIRECTAMENTE, que es
#                                        otro defecto (sin contrapresión hacia
#                                        el invitado · queda diferido)
#
# Así que la sonda hace UNA escritura de 64000 bytes: entra en shell_out y
# necesita 63 tramas en un in_p2c que sostiene 61. write_serial copia el write()
# entero dentro de un solo manejo de fallo, sin volver al dispatcher, así que la
# escritura llega completa al anillo antes de que la bomba corra.
#
# QUÉ AFIRMA
#   VOLUMEN   · la salida supera holgadamente los 65472 bytes del anillo. Sin
#               esto el gate pasa sin haber ejercido nada.
#   COMPLETA  · están las N líneas, de la 1 a la N, sin faltantes.
#   SIN-HUECO · ningún salto en la numeración. Es la aserción: un truncamiento
#               al final es un fallo distinto (y menos delator) que un agujero
#               en el medio, y se reportan por separado.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT="${PORT:-18181}"
OUT="${OUT:-$HOME/sotOs-gate-logs/shell-output-hole}"
SLOG="$OUT/serial.log"
ALOG="$OUT/session.log"
PASSWD="${PASSWD:-hunter2}"
# 1600 líneas de 40 bytes = 64000 exactos · dentro de shell_out (65472) y por
# encima de lo que in_p2c sostiene (61 tramas = 62464). Ver la explicación de la
# ventana arriba: subirlo lapea shell_out y mide otra cosa.
LINES="${LINES:-1600}"
LINEW="${LINEW:-40}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[hole] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[hole] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[hole] images built from ${short:-?} (dirty=${dirty:-?})"
fi

echo "[hole] booting..."
timeout 300 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 180); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[hole] FAIL · :22 never LISTENed"; exit 1; }
sleep 3

ASK=/tmp/sotos-hole-ask.sh
printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# Ejecución NO interactiva (`ssh host cmd`): sin pty de por medio, la salida sale
# por el mismo camino SHELL_OUT -> CHANNEL_DATA que el defecto ataca, y no hay
# eco de terminal que ensucie la numeración.
#
# DOS PASOS, y el primero NO produce salida de terminal: el bucle escribe a un
# ARCHIVO, así que sus 1600 write() chicos van a sotfs y no a shell_out. Recién
# el `dd` de un solo bloque mete los 64000 bytes en el anillo de una vez, que es
# la única forma de llenarlo antes de que la bomba corra.
PROBE="i=1; while [ \$i -le $LINES ]; do printf 'HOLE_LINE_%04d:aaaaaaaaaaaaaaaaaaaaaaaa\\n' \$i; i=\$((i+1)); done > /tmp/hole.txt; \
echo \"HOLE_SIZE=\$(wc -c < /tmp/hole.txt)\"; \
dd if=/tmp/hole.txt bs=$((LINES * LINEW)) count=1 2>/dev/null; \
echo HOLE_DONE"
timeout 180 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
      root@127.0.0.1 "$PROBE" \
      > "$ALOG" 2>&1
SSHRC=$?

clean(){ LC_ALL=C sed 's/\r//g' "$ALOG"; }
GOT=$(clean | sed -n 's/^HOLE_LINE_\([0-9]*\):.*$/\1/p')
NGOT=$(printf '%s\n' "$GOT" | grep -c '^[0-9]' || true)
BYTES=$(wc -c < "$ALOG")
echo "  observado · rc=$SSHRC · $NGOT de $LINES líneas · $BYTES bytes"

# UNA CONEXIÓN MUERTA POR MAC ES EL DEFECTO, NO UNA MEDICIÓN FALLIDA.
#
# Es el desenlace REAL del desborde y hay que nombrarlo antes que a nada: cuando
# in_p2c lapea se pierden TRAMAS enteras, y cada trama es un paquete binario SSH
# completo. Perder una desincroniza el contador de secuencia contra el del
# cliente, así que el cliente falla el MAC en el paquete siguiente y corta.
#
# Es PEOR que el agujero de salida que este gate perseguía: un servidor que
# corrompe su propio flujo cifrado es un delator mayor que uno que se come un
# pedazo de un `ls`.
#
# La primera versión reportaba esto como INCONCLUSIVE ("la sonda no corrió"), lo
# cual era falso -- HOLE_SIZE demuestra que corrió -- y dejaba pasar el defecto
# como "no se pudo medir". La distinción es la que decide si el gate sirve.
if grep -qaiE "message authentication code incorrect|Corrupted MAC|padding error|Bad packet length" "$ALOG"; then
  echo "FAIL · FLUJO CORROMPIDO · el cliente cortó la conexión:"
  grep -aiE "message authentication code|Corrupted MAC|padding error|Bad packet length" "$ALOG" \
    | head -2 | sed 's/^/       /'
  echo "       in_p2c lapeó y se perdieron TRAMAS enteras. Cada una es un paquete"
  echo "       SSH completo, así que el contador de secuencia se desincronizó y"
  echo "       el cliente falló el MAC del siguiente. El servidor corrompió su"
  echo "       propio flujo cifrado."
  [ -n "$(clean | sed -n 's/^HOLE_SIZE=\([0-9]*\)$/\1/p')" ] && \
    echo "       (la sonda SÍ corrió: escribió $(clean | sed -n 's/^HOLE_SIZE=\([0-9]*\)$/\1/p') bytes antes de morir)"
  exit 1
fi

[ "$NGOT" -ge 1 ] || {
  echo "INCONCLUSIVE · no llegó ninguna línea numerada y tampoco hay un corte de"
  echo "               flujo · la sonda no llegó a correr"
  clean | tail -12 | sed 's/^/    /'; exit 2; }

fail=0

# VOLUMEN · el archivo tiene que medir lo que la sonda cree, y ese número tiene
# que caer DENTRO de la ventana. Fuera de ella el gate mide otra cosa: por
# debajo no desborda, por encima lapea shell_out (otro defecto).
WANT=$((LINES * LINEW))
FSIZE=$(clean | sed -n 's/^HOLE_SIZE=\([0-9]*\)$/\1/p' | head -1)
echo "  VOLUMEN · el invitado escribió ${FSIZE:-<none>} bytes de una vez (esperado $WANT)"
[ "${FSIZE:-0}" = "$WANT" ] || {
  echo "INCONCLUSIVE · el archivo no mide lo esperado · la sonda no construyó lo"
  echo "               que dice construir, así que no se puede atribuir nada."
  exit 2; }
# La cota baja se DERIVA de la trama, no se escribe a mano: cuando la cabecera
# de frame crecio de 8 a 16 bytes (magic + CRC16) la trama paso de 1068 a 1076 y
# la capacidad de in_p2c bajo de 61 a 60 trozos, o sea de 62464 a 61440 bytes de
# texto plano. Un numero escrito a mano habria quedado viejo en silencio y el
# gate seguiria diciendo "dentro de la ventana" sobre una ventana distinta.
#   trama = HDR(16) + sello(4 + [1+1033+6] + 16) = 1076
FRAME=$(( 16 + 4 + 1 + 1033 + 6 + 16 ))
LOW=$(( 65472 / FRAME * 1024 ))
if [ "$WANT" -gt "$LOW" ] && [ "$WANT" -le 65472 ]; then
  echo "            dentro de la ventana ($LOW < $WANT <= 65472 · trama=$FRAME B)"
else
  echo "INCONCLUSIVE · $WANT está FUERA de la ventana del desborde:"
  echo "               <=$LOW no desborda in_p2c · >65472 lapea shell_out."
  echo "               Ajustá LINES/LINEW (hoy $LINES x $LINEW)."
  exit 2
fi

# SIN-HUECO · la aserción. Un salto en la numeración es el defecto; un
# truncamiento al final es otro fallo, menos delator, y se reporta aparte.
LAST=$(printf '%s\n' "$GOT" | tail -1)
GAPS=$(printf '%s\n' "$GOT" | awk 'NR>1 && $1 != prev+1 { print prev "->" $1 } { prev=$1 }')
NGAPS=$(printf '%s\n' "$GAPS" | grep -c '\->' || true)
if [ "$NGAPS" -eq 0 ]; then
  echo "  SIN-HUECO· la numeración es consecutiva de 1 a $LAST"
else
  echo "FAIL · SIN-HUECO · $NGAPS salto(s) en la numeración:"
  printf '%s\n' "$GAPS" | head -5 | sed 's/^/       /'
  echo "       Un anillo lapeado se queda con lo MÁS NUEVO, así que la pérdida"
  echo "       cae en el medio. El cliente no vio ningún error: para él la"
  echo "       salida simplemente no tenía esas líneas."
  fail=1
fi

# COMPLETA · el truncamiento, reportado por separado del agujero.
if [ "$NGOT" -eq "$LINES" ] && clean | grep -qa '^HOLE_DONE$'; then
  echo "  COMPLETA · llegaron las $LINES líneas y el marcador de fin"
else
  echo "FAIL · COMPLETA · llegaron $NGOT de $LINES (última: ${LAST:-<none>})"
  clean | grep -qa '^HOLE_DONE$' || echo "       y falta el marcador de fin: la salida se cortó."
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · la salida larga llega entera y sin huecos"; exit 0; }
exit 1
