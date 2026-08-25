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
# 4000 líneas de ~40 bytes ≈ 160 KB · dos veces y media el anillo, así que el
# lazo de la bomba tiene que dar varias vueltas contra un in_p2c que se llena.
LINES="${LINES:-4000}"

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
timeout 180 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
      root@127.0.0.1 \
      "i=1; while [ \$i -le $LINES ]; do echo \"HOLE_LINE_\$i:aaaaaaaaaaaaaaaaaaaaaaaa\"; i=\$((i+1)); done; echo HOLE_DONE" \
      > "$ALOG" 2>&1
SSHRC=$?

clean(){ LC_ALL=C sed 's/\r//g' "$ALOG"; }
GOT=$(clean | sed -n 's/^HOLE_LINE_\([0-9]*\):.*$/\1/p')
NGOT=$(printf '%s\n' "$GOT" | grep -c '^[0-9]' || true)
BYTES=$(wc -c < "$ALOG")
echo "  observado · rc=$SSHRC · $NGOT de $LINES líneas · $BYTES bytes"

[ "$NGOT" -ge 1 ] || {
  echo "INCONCLUSIVE · no llegó ninguna línea numerada · la sonda no corrió"
  clean | tail -12 | sed 's/^/    /'; exit 2; }

fail=0

# VOLUMEN · sin esto el gate puede pasar sin haber llenado el anillo ni una vez.
if [ "$BYTES" -gt 100000 ]; then
  echo "  VOLUMEN · $BYTES bytes · más de una vez el anillo (65472)"
else
  echo "INCONCLUSIVE · sólo $BYTES bytes · no se ejerció el desborde."
  echo "               Subí LINES (hoy $LINES)."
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
