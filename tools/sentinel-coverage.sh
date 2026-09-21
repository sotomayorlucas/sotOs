#!/usr/bin/env bash
# ── ¿CADA CONSULTA DEL PROBE DEJA UN EVENTO? ───────────────────────────────
#
# El punto 5 no pide «>= 30 eventos»: pide que CADA consulta del probe genere
# uno.  Son cosas distintas, y la diferencia se notaba: el probe declaraba 33
# observables y el centinela anotaba 13, porque miraba /proc, `uname` y el
# señuelo, y las otras veinte consultas entraban por otras puertas.
#
# Esta medicion corre el probe SOLO —sin `ps aux` ni nada que infle la cuenta—
# y compara los observables que el probe declara contra los eventos que el
# centinela vio en esa sesion.  Un centinela que mira una puerta informa de lo
# que paso por esa puerta; esto es lo que dice cuantas puertas hay.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

SLOG=/tmp/sotos-sentcov-serial.log
IN=/tmp/sotos-sentcov-in
ASK=/tmp/sotos-sentcov-ask.sh
PORT=18232
PERSONA="${1:-debian}"
DECOY="${2:-/home/deploy/Documents/credentials.txt}"

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[sentcov] falta $t · corre 'just build-lean'"; exit 2; }
done
ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 && {
    echo "[sentcov] BLOQUEADO: ya hay un QEMU vivo"; exit 3; }

printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
rm -f "$IN" "$SLOG" /tmp/sotos-sentcov-trace.sock; mkfifo "$IN"; : > "$SLOG"

echo "[sentcov] arrancando sotOs…"
timeout 900 qemu-system-x86_64 -m 4096 -display none -vga none -enable-kvm -cpu host \
    -serial mon:stdio \
    -serial unix:/tmp/sotos-sentcov-trace.sock,server,nowait \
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

for _ in $(seq 1 300); do grep -qa "operator console · type" "$SLOG" && break; sleep 2; done
grep -qa "operator console · type" "$SLOG" || { echo "[sentcov] la consola nunca aparecio"; exit 1; }
for _ in $(seq 1 90); do (exec 4<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 4>&-; break; }; sleep 2; done

printf 'persona %s\n' "$PERSONA" >&3
sleep 8

# El centinela arranca de cero JUSTO antes del probe, para que lo que se cuente
# sea del probe y no del arranque de la sesion.
printf 'sentinel reset\n' >&3
sleep 4

{
  sleep 3
  printf 'recon-linux -v %s\n' "$DECOY"; sleep 25
  printf 'exit\n';                    sleep 3
} | timeout 200 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 root@127.0.0.1 > /tmp/sotos-sentcov-sess.log 2>&1

printf 'sentinel dump --last\n' >&3
sleep 8
exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true

limpio() { LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g;s/\r//g' "$1"; }
obs_line=$(limpio /tmp/sotos-sentcov-sess.log | grep -aoE '^observables=[0-9]+ crosschecks=[0-9]+ inconsistencies=[0-9]+' | tail -1)
n=$(printf '%s' "$obs_line" | grep -oE 'observables=[0-9]+' | cut -d= -f2)
m=$(printf '%s' "$obs_line" | grep -oE 'crosschecks=[0-9]+' | cut -d= -f2)
ev=$(LC_ALL=C grep -aoE '^\[sentinel\] vistos=[0-9]+' "$SLOG" | tail -1 | grep -oE '[0-9]+')
n=${n:-0}; m=${m:-0}; ev=${ev:-0}

echo
echo "=== COBERTURA DEL CENTINELA · persona '$PERSONA' ==="
echo "  el probe declaro : $n observables · $m verificaciones cruzadas"
echo "  el centinela vio : $ev evento(s)"
echo

# ── SE COMPARA DOMINIO POR DOMINIO ────────────────────────────────────────
#
# La primera version de esto comparaba los TOTALES, y pasaba: 39 >= 35.  Pero
# los 39 salian de `identidad` y `procesos` sumando de mas, y habia dominios
# enteros que podrian haber quedado en cero sin que el numero lo dijera.  Un
# total no distingue «todo cubierto» de «una parte cubierta dos veces».
#
# El probe imprime el dominio de cada observable con -v, asi que se comparan
# las dos listas por dominio: cada dominio que el probe consulto tiene que
# tener al menos un evento.
limpio /tmp/sotos-sentcov-sess.log | grep -aoE '^  obs   [a-z]+' \
    | awk '{print $2}' | sort | uniq -c | awk '{print $2, $1}' > /tmp/sentcov-probe.txt

# La cuenta por dominio la publica el propio volcado («dominio <n> <k>») y sale
# de contadores que NO viven en el anillo.  Contarla aca, sobre los renglones
# impresos, seria medir la capacidad del anillo: con 64 entradas llenas la suma
# da 64 siempre, repartida segun que llego ultimo.  Paso: una medicion informo
# «archivos 47 · tiempo 1» sobre una sesion donde el tiempo se consulto tres
# veces.
LC_ALL=C grep -a '^\[sentinel\] dominio ' "$SLOG" | tr -d '\r' \
    | awk '{print $3, $4}' | sort -u > /tmp/sentcov-sent.txt

printf "  %-12s %8s %10s\n" dominio probe centinela
printf "  %-12s %8s %10s\n" ------------ -------- ----------
faltan=0
while read -r d c; do
    e=$(awk -v k="$d" '$1==k{print $2}' /tmp/sentcov-sent.txt)
    e=${e:-0}
    if [ "$e" -ge 1 ]; then mark=""; else mark="  <-- SIN RASTRO"; faltan=1; fi
    printf "  %-12s %8s %10s%s\n" "$d" "$c" "$e" "$mark"
done < /tmp/sentcov-probe.txt

echo
if [ "$faltan" -eq 0 ] && [ "$n" -gt 0 ]; then
    echo "COBERTURA OK · todo dominio que el probe consulto dejo eventos en el centinela"
    rc=0
else
    echo "COBERTURA INSUFICIENTE · arriba estan los dominios sin rastro"
    rc=1
fi
echo "(serial: $SLOG · sesion: /tmp/sotos-sentcov-sess.log)"
exit $rc
