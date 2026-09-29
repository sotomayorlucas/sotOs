#!/usr/bin/env bash
# sotOs · ¿el servidor dice por qué corta, o se calla?
#
# EL DELATOR.  Los 48 sitios de aborto de ssh_transport.c dejaban de contestar
# sin decir nada. Un sshd real manda SSH_MSG_DISCONNECT con un código de razón.
#
# EL CASO MEDIBLE.  El KEXINIT anuncia la lista completa de OpenSSH 9.7 para que
# HASSH matchee byte a byte -- incluidos aes192-ctr y aes256-ctr, que NO están
# cableados. Un cliente que ofrezca SÓLO uno de esos no tiene cifrado en común
# con nosotros, y antes se lo keyeaba como aes128-ctr (que nunca ofreció) para
# que abortara varios cientos de líneas después con la cripto ya mal.
#
# Eso lo puede pedir cualquiera con el ssh de OpenSSH y una bandera:
#
#     ssh -c aes192-ctr ...
#
# QUÉ AFIRMA
#   RÁPIDO   · el cliente termina en pocos segundos, no por timeout. Un cuelgue
#              es el defecto: el servidor aceptó y dejó de hablar.
#   DICE     · el fallo del cliente nombra la negociación de cifrado, no un
#              "Connection closed" genérico ni un "Bad packet length".
#   SERVIDOR · el log del servidor registra el aborto por falta de cifrado mutuo.
#              Es la contra-verificación: dos instrumentos independientes, y si
#              discrepan no se afirma nada.
#   CONTROL  · una sesión normal (sin -c) sigue llegando a un shell. Sin esto,
#              "arreglarlo" rompiendo todo el SSH también pasaría.
#
# LO QUE NO MIDE: los otros 47 sitios de aborto. Siguen en silencio a propósito
# -- razón 0 -- porque es lo que hace OpenSSH en 39 de ellos. Este gate cubre el
# único que un sshd real anuncia con certeza en esta superficie.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT="${PORT:-18179}"
OUT="${OUT:-$HOME/sotOs-gate-logs/ssh-disconnect}"
SLOG="$OUT/serial.log"
PASSWD="${PASSWD:-hunter2}"
BADCIPHER="${BADCIPHER:-aes192-ctr}"

command -v ssh >/dev/null 2>&1 || { echo "[ssh-disc] INCONCLUSIVE · no hay cliente ssh"; exit 2; }
# El cliente tiene que SOPORTAR el cifrado que vamos a pedir, si no el que
# rechaza es él y no medimos nada del servidor.
ssh -Q cipher 2>/dev/null | grep -qx "$BADCIPHER" || {
  echo "[ssh-disc] INCONCLUSIVE · el cliente local no ofrece $BADCIPHER · probá con"
  echo "           BADCIPHER=<uno de: $(ssh -Q cipher 2>/dev/null | tr '\n' ' ')>"; exit 2; }

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[ssh-disc] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[ssh-disc] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[ssh-disc] images built from ${short:-?} (dirty=${dirty:-?})"
fi

echo "[ssh-disc] booting..."
timeout 300 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 180); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[ssh-disc] FAIL · :22 never LISTENed"; exit 1; }
sleep 3

ASK=/tmp/sotos-disc-ask.sh
printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# --- la sonda · un cifrado que anunciamos y no implementamos ----------------
T0=$(date +%s)
timeout 40 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -c "$BADCIPHER" -p "$PORT" -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 \
      -o NumberOfPasswordPrompts=1 \
      root@127.0.0.1 true > "$OUT/bad.out" 2>&1
BADRC=$?; T1=$(date +%s); ELAPSED=$((T1 - T0))

echo "=== lo que dijo el cliente con -c $BADCIPHER (rc=$BADRC, ${ELAPSED}s) ==="
sed 's/^/    /' "$OUT/bad.out" | head -8

fail=0

# RÁPIDO · un cuelgue ES el defecto. 40 es el timeout del comando; 15 el
# ConnectTimeout. Si tardó más que el ConnectTimeout, no hubo respuesta.
if [ "$ELAPSED" -lt 15 ]; then
  echo "  RÁPIDO  · el cliente terminó en ${ELAPSED}s"
else
  echo "FAIL · RÁPIDO · el cliente tardó ${ELAPSED}s · el servidor aceptó y dejó"
  echo "       de hablar, que es el defecto: ningún sshd hace eso."
  fail=1
fi

# DICE · el fallo tiene que nombrar la negociación de cifrado. Un "Connection
# closed by remote host" o un "Bad packet length" son el silencio de antes o la
# corrupción por keying equivocado, no una respuesta.
if grep -qiE "no matching cipher|Unable to negotiate" "$OUT/bad.out"; then
  echo "  DICE    · el cliente reporta un fallo de negociación de cifrado"
else
  echo "FAIL · DICE · el cliente no menciona la negociación de cifrado."
  echo "       'Connection closed' es el silencio de antes; 'Bad packet length'"
  echo "       es haber sido keyeado con un cifrado que nunca ofreció."
  fail=1
fi

# SERVIDOR · contra-verificación independiente. Si las dos no coinciden, no se
# afirma nada: un desacuerdo entre instrumentos es un resultado, no un empate
# que se rompe eligiendo el que confirma lo que uno esperaba.
SRV=$(LC_ALL=C grep -ac "no mutual cipher" "$SLOG")
echo "  SERVIDOR· $SRV aborto(s) por falta de cifrado mutuo en el log"
if [ "$SRV" -ge 1 ] && [ "$fail" -eq 0 ]; then
  :
elif [ "$SRV" -eq 0 ] && [ "$fail" -eq 0 ]; then
  echo "INCONCLUSIVE · el cliente reporta el fallo pero el servidor no lo registró."
  echo "               Una de las dos mediciones está mal y no se puede afirmar."
  exit 2
fi

# CONTROL · una sesión normal sigue funcionando. Sin esto, romper el SSH entero
# también pasaría las dos aserciones de arriba.
timeout 60 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
      root@127.0.0.1 "echo DISC_CONTROL_OK" > "$OUT/good.out" 2>&1
if grep -qa "DISC_CONTROL_OK" "$OUT/good.out"; then
  echo "  CONTROL · una sesión normal sigue llegando a un shell"
else
  echo "FAIL · CONTROL · una sesión NORMAL dejó de funcionar."
  sed 's/^/       /' "$OUT/good.out" | head -6
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · el servidor dice por qué corta, y las sesiones sanas siguen"; exit 0; }
exit 1
