#!/usr/bin/env bash
# ── sotOs v0.1 · LA DEMO ───────────────────────────────────────────────────
#
# Arranca la caja, y con CADA persona corre el mismo reconocimiento y vuelca lo
# que el centinela vio.  Lo que se demuestra no es que la caja conteste: es que
# sus respuestas cierran entre si, y que cambiar la persona cambia TODAS las
# respuestas a la vez — porque salen de los mismos hechos.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

SLOG=/tmp/sotos-demo-serial.log
IN=/tmp/sotos-demo-in
ASK=/tmp/sotos-demo-ask.sh
PORT=18222

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[demo] falta $t · corre 'just build-full'"; exit 2; }
done
ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 && {
    echo "[demo] BLOQUEADO: ya hay un QEMU vivo"; exit 3; }

printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
rm -f "$IN" "$SLOG" /tmp/sotos-demo-trace.sock; mkfifo "$IN"; : > "$SLOG"

# UN SOLO NIC · con el segundo, el guion de arranque se cuelga en su prueba de
# UDP y la consola del operador no llega a aparecer.  El reconocimiento no
# necesita salida a Internet: pregunta por la caja, no por el mundo.
#
# (Y el comentario va ACA y no entre los argumentos: un `#` en medio de una
#  continuacion de linea se come el resto del comando, y QEMU arranca con los
#  argumentos cortados y el serial vacio.)
echo "[demo] arrancando sotOs…"
timeout 1800 qemu-system-x86_64 -m 4096 -display none -vga none -enable-kvm -cpu host \
    -serial mon:stdio \
    -serial unix:/tmp/sotos-demo-trace.sock,server,nowait \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < "$IN" > "$SLOG" 2>&1 &
QPID=$!
exec 3>"$IN"
trap 'exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null' EXIT

for _ in $(seq 1 300); do grep -qa "operator console · type" "$SLOG" && break; sleep 2; done   # el arranque con la demo completa tarda · 600 s de margen
grep -qa "operator console · type" "$SLOG" || { echo "[demo] la consola nunca aparecio"; exit 1; }
for _ in $(seq 1 90); do (exec 4<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 4>&-; break; }; sleep 2; done

corrida() {   # $1 = persona de operador, $2 = etiqueta
    echo
    echo "──────── $2 · persona '$1' ────────"
    printf 'persona %s\n' "$1" >&3
    sleep 8
    {
      sleep 3
      printf 'uname -n\n';         sleep 3
      printf 'cat /etc/hostname\n'; sleep 3
      printf 'id -un\n';           sleep 3
      printf 'nproc\n';            sleep 3
      printf 'recon-linux\n';      sleep 12
      printf 'exit\n';             sleep 3
    } | timeout 240 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=3 root@127.0.0.1 > "/tmp/sotos-demo-$1.log" 2>&1
    LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g;s/\r//g' "/tmp/sotos-demo-$1.log" \
        | grep -aE '^observables=|^[a-z0-9-]+$|^[0-9]+$' | head -8 | sed 's/^/    /'
}

corrida debian   "PERSONA A"
corrida fedora   "PERSONA B"

exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true
echo
echo "(serial: $SLOG · sesiones: /tmp/sotos-demo-<persona>.log)"
