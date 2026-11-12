#!/usr/bin/env bash
# sotOs · SSH channel Phase-A gate (v0.83.0-ssh-channel)
#
# A real OpenSSH client connects to the honeypot's :22 (hostfwd :18022),
# authenticates with a WEAK CREDENTIAL, opens a session channel + pty + shell,
# and gets its typed bytes ECHOED back over the encrypted SSH transport.
# Proves the RFC 4254 connection layer end-to-end.
#
# LA POLITICA DE AUTH CAMBIO Y ESTE GATE NO SE ENTERO.
#
#   Este encabezado decia "rejected twice, then ACCEPTED on the 3rd password
#   attempt", y el chequeo de abajo exigia >=2 capturas de credencial. El
#   producto ya no hace eso, a proposito. src/net-synth/ssh_transport.c lo
#   explica en el lugar mismo donde decide:
#
#       The CREDENTIAL decides, not the attempt count.  Accepting the third
#       password whatever it was answered "is this a honeypot?" for the
#       attacker -- three wrong guesses then welcome, always on the third.
#
#   O sea que la conducta que este gate exigia era ella misma un tell, y se
#   removio. root/hunter2 esta en SOTOS_SSH_WEAK_CREDS, asi que entra al PRIMER
#   intento y creds==1 siempre. El gate no podia tomar nunca esa rama: caia en
#   un WARN que tampoco podia resolverse, porque la alternativa busca la linea
#   "Authenticated" y el cliente no corre con -v.
#
#   Un gate que asserta una politica que el producto elimino a proposito no
#   esta midiendo el producto: esta pidiendo que se vuelva atras.
#
# Boots the honeypot itself (background), waits for the inbound LISTEN marker,
# runs ONE ssh (the responder is one-shot per boot). NEVER pkills operator QEMU.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
PORT=18022
SLOG=/tmp/sotos-ssh-shell-serial.log
CLOG=/tmp/sotos-ssh-shell-client.log

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[ssh-shell-gate] BLOCKED: operator QEMU live (sotfs.img write lock)."; exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[ssh-shell-gate] missing $t — run 'just build'"; exit 2; }
done

rm -f "$SLOG" "$CLOG"
echo "[ssh-shell-gate] booting honeypot (background)..."
timeout 150 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18443-:443 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QEMU_PID=$!
cleanup() { kill "$QEMU_PID" 2>/dev/null; }
trap cleanup EXIT

# wait for the inbound stack to LISTEN on :22
for i in $(seq 1 60); do
    LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" && break
    sleep 1
done
LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" || { echo "[ssh-shell-gate] FAIL · :22 never LISTENed"; tail -5 "$SLOG"; exit 1; }
sleep 2
echo "[ssh-shell-gate] :22 LISTEN · connecting ssh -tt (3 password prompts)..."

# sshpass corta despues del primer prompt (asume password equivocada), asi que la
# password va por SSH_ASKPASS, que ssh invoca en CADA prompt.
#
# EL HERE-STRING PIERDE EL COMANDO, Y NO ES CULPA DEL PRODUCTO.
#
#   Antes esto alimentaba stdin con `<<< $'echo SOTMARKER-ALIVE'` bajo setsid -w.
#   Medido con la unica variable siendo COMO se alimenta stdin, 10 arranques de
#   cada uno:
#
#       here-string   2 de 10 devolvieron el echo
#       drip (esto)   9 de 10 devolvieron el echo
#
#   El here-string deja stdin en EOF de entrada. La busybox del otro lado levanta
#   su editor de linea y emite el ESC[6n del prompt (consulta de posicion de
#   cursor) esperando que el terminal conteste; con stdin ya cerrado no hay quien
#   escriba, lee EOF y hace exit_group(0) limpio. El log del cliente queda en
#   `db-prod-07:/# ESC[6n` y corta -- que es exactamente lo que el gate reportaba
#   como "no channel echo (CHANNEL framing?)", una acusacion al framing de canal,
#   que esta sano.
#
#   Mantener stdin abierto unos segundos y gotear las lineas es lo que hace
#   tools/captures/grab-recon.sh, cuya captura archivada corre whoami, id,
#   uname -a y cat /etc/passwd de punta a punta. Se copia ese patron.
#
#   NO ES EL ESTADO DE LA IMAGEN.  Primero se creyo que una sotfs.img ya usada
#   rompia el shell, porque el drip fallo con imagen usada y paso con fresca --
#   una corrida por celda.  Corrido tres veces seguidas sobre la MISMA imagen
#   usada, paso las tres.  La hipotesis era falsa.
#
#   9 de 10 NO ES 10 DE 10.  Queda flakiness real en esta ruta que este cambio no
#   arregla: solo mueve las probabilidades de 1 en 5 a 9 en 10.  Si este gate
#   falla suelto, correlo de nuevo antes de culpar a un commit.
ASKPASS=/tmp/sotos-askpass.sh
printf '#!/bin/sh\necho hunter2\n' > "$ASKPASS"; chmod +x "$ASKPASS"
( sleep 3; printf 'echo SOTMARKER-ALIVE\n'; sleep 4; printf 'exit\n'; sleep 3 ) | \
    timeout 60 env SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 \
    root@127.0.0.1 > "$CLOG" 2>&1 || true

echo "=== SSH channel Phase-A gate ==="
fail=0
sg() { LC_ALL=C grep -ac "$1" "$SLOG"; }
cg() { LC_ALL=C grep -aic "$1" "$CLOG"; }
# Sin el prefijo `[synth-srv]`: synth-srv escribe en el serial a la vez que orch, y la traza NT de la vitrina de
# daVE del arranque llego a partir esa linea («[synth[dave] nt · …» y en la siguiente «-srv] SSH cred conn=1 …»):
# la captura estaba y el gate decia que no.  `SSH cred conn=N user=` solo lo escribe synth-srv.
creds=$(sg 'SSH cred conn=[0-9]* user=')
[ "$creds" -ge 1 ] && echo "PASS · credential capture fired ($creds attempt(s) logged)" || { echo "FAIL · no SSH cred capture in serial"; fail=1; }
# Auth: se assertea lo que el producto promete HOY -- la credencial decide.  La
# prueba de que la auth entro es el prompt del shell viajando por el transporte
# cifrado, no un conteo de intentos fallidos.
# El prompt es `<hostname>:/# `; el hostname es de la persona (prod-db-01 con la
# identidad comprometida, otro con scripts/gen-persona-identity.sh), asi que no
# se fija: la aserción vieja ('db-prod-07') fallaba con el shell YA adentro.
if [ "$(sg 'SSH auth ACCEPT conn=')" -ge 1 ] && [ "$(cg ':/# ')" -ge 1 ]; then
    echo "PASS · weak-credential accepted, shell prompt reached over SSH"
else
    echo "FAIL · no auth ACCEPT in serial, or no prompt in client (check $CLOG)"; fail=1
fi
# channel echo round-trip
[ "$(cg 'SOTMARKER-ALIVE')" -ge 1 ] && echo "PASS · CHANNEL_DATA echo round-tripped (SOTMARKER-ALIVE)" || { echo "FAIL · no channel echo (ver la nota de flakiness arriba)"; fail=1; }
# Codec/crypto.  OJO CON LA FORMA DE ESTE CHEQUEO: "no hubo corrupcion de MAC"
# se cumple trivialmente cuando el cliente no llego a hablar, porque sin salida
# no hay linea de MAC corrupto.  Tal como estaba, era la unica linea PASS que
# imprimia el gate cuando la conexion no ocurria -- un PASS por vacuidad, que en
# una tabla de resultados se lee igual que uno ganado.  Ahora exige que el
# cliente haya llegado al prompt antes de opinar.
if [ "$(cg 'db-prod-07')" -eq 0 ]; then
    echo "SKIP · MAC corruption no evaluable (el cliente nunca llego al prompt)"
elif [ "$(cg 'Corrupted MAC')" -eq 0 ] && [ "$(cg 'message authentication')" -eq 0 ]; then
    echo "PASS · no MAC corruption"
else
    echo "FAIL · MAC corruption"; fail=1
fi

echo "=== $( [ $fail -eq 0 ] && echo 'SSH CHANNEL PHASE-A: PASS' || echo 'SSH CHANNEL PHASE-A: FAIL' ) ==="
echo "(serial: $SLOG · client: $CLOG)"
exit $fail
