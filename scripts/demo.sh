#!/usr/bin/env bash
# ── sotOs v0.1 · LA DEMO ───────────────────────────────────────────────────
#
# Arranca la caja y, con CADA persona, corre el mismo reconocimiento y vuelca
# lo que el centinela vio.  Lo que se demuestra no es que la caja conteste: es
# que sus respuestas CIERRAN ENTRE SI, y que cambiar la persona cambia todas a
# la vez — porque salen de los mismos hechos.
#
# El veredicto se COMPRUEBA, no se anuncia.  Un guion que imprime «listo» al
# llegar al final no demuestra nada; este verifica los umbrales y, si algo
# falta, dice QUE falta.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

SLOG=/tmp/sotos-demo-serial.log
IN=/tmp/sotos-demo-in
ASK=/tmp/sotos-demo-ask.sh
PORT=18222

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[demo] falta $t · corre 'just build-lean'"; exit 2; }
done
ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 && {
    echo "[demo] BLOQUEADO: ya hay un QEMU vivo"; exit 3; }

printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
rm -f "$IN" "$SLOG" /tmp/sotos-demo-trace.sock; mkfifo "$IN"; : > "$SLOG"

# UN SOLO NIC · el reconocimiento pregunta por la caja, no por el mundo.
# El SEGUNDO UART si hace falta: es lo que pone al sotshell en modo operador.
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

for _ in $(seq 1 300); do grep -qa "operator console · type" "$SLOG" && break; sleep 2; done
grep -qa "operator console · type" "$SLOG" || { echo "[demo] la consola nunca aparecio"; exit 1; }
for _ in $(seq 1 90); do (exec 4<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 4>&-; break; }; sleep 2; done

limpio() { LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g;s/\r//g' "$1"; }

corrida() {   # $1 = persona · $2 = etiqueta · $3 = ruta del señuelo
    echo
    echo "──────── $2 · persona '$1' ────────"
    printf 'persona %s\n' "$1" >&3
    sleep 8
    {
      sleep 3
      printf 'uname -n\n';            sleep 3
      printf 'cat /etc/hostname\n';   sleep 3
      printf 'ps aux\n';              sleep 5
      printf 'recon-linux %s\n' "$3"; sleep 18
      printf 'exit\n';                sleep 3
    } | timeout 300 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=3 root@127.0.0.1 > "/tmp/sotos-demo-$1.log" 2>&1
    limpio "/tmp/sotos-demo-$1.log" | grep -aE '^[a-z0-9-]+-[a-z0-9-]+$|^observables=' | head -4 | sed 's/^/    /'

    # El volcado es del OPERADOR · por la otra consola, no por la sesion.
    printf 'sentinel dump --last\n' >&3
    sleep 8
    echo "    ── centinela (ultimas lineas) ──"
    LC_ALL=C grep -a '^\[sentinel\]' "$SLOG" | tail -5 | cut -c1-132 | sed 's/^/    /'
}

corrida debian "PERSONA A" "/home/deploy/Documents/credentials.txt"
host_a=$(limpio /tmp/sotos-demo-debian.log | grep -aoE '^[a-z0-9-]+-[a-z0-9-]+$' | head -1)
obs_a=$(limpio /tmp/sotos-demo-debian.log | grep -aoE '^observables=[0-9]+ crosschecks=[0-9]+ inconsistencies=[0-9]+' | tail -1)

corrida fedora "PERSONA B" "/home/builder/.ssh/id_rsa"
host_b=$(limpio /tmp/sotos-demo-fedora.log | grep -aoE '^[a-z0-9-]+-[a-z0-9-]+$' | head -1)
obs_b=$(limpio /tmp/sotos-demo-fedora.log | grep -aoE '^observables=[0-9]+ crosschecks=[0-9]+ inconsistencies=[0-9]+' | tail -1)

exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true
echo
echo "(serial: $SLOG · sesiones: /tmp/sotos-demo-<persona>.log)"
echo

num() { printf '%s' "$1" | grep -oE "$2=[0-9]+" | cut -d= -f2; }
fail=0
chk() { if [ "$2" = "1" ]; then echo "  PASS · $1"; else echo "  FAIL · $1"; fail=1; fi; }

# Los totales salen del ENCABEZADO del volcado, no de contar renglones: los
# renglones son los que el anillo todavia tiene, y contar eso seria medir la
# capacidad del anillo en vez de lo que paso.
ev=$(LC_ALL=C grep -aoE '^\[sentinel\] vistos=[0-9]+' "$SLOG" | tail -1 | grep -oE '[0-9]+')
dif=$(LC_ALL=C grep -aoE 'divergencias=[0-9]+' "$SLOG" | tail -1 | grep -oE '[0-9]+')
ev=${ev:-0}; dif=${dif:-0}
dec=$(LC_ALL=C grep -ac 'decoy_touched' "$SLOG")

umbral() {  # $1 = la linea observables=... · 1 si cumple n>=30 m>=10 k==0
    local n m k
    n=$(num "$1" observables); m=$(num "$1" crosschecks); k=$(num "$1" inconsistencies)
    [ -n "$n" ] && [ -n "$m" ] && [ -n "$k" ] && [ "$n" -ge 30 ] && [ "$m" -ge 10 ] && [ "$k" -eq 0 ] \
        && echo 1 || echo 0
}

echo "=== VEREDICTO ==="
chk "persona A · ${obs_a:-(el probe no imprimio)}"   "$(umbral "$obs_a")"
chk "persona B · ${obs_b:-(el probe no imprimio)}"   "$(umbral "$obs_b")"
chk "hostnames distintos · '${host_a:-?}' vs '${host_b:-?}'" \
    "$([ -n "$host_a" ] && [ -n "$host_b" ] && [ "$host_a" != "$host_b" ] && echo 1 || echo 0)"
chk "centinela · $ev evento(s) (hacen falta 30)"     "$([ "$ev" -ge 30 ] && echo 1 || echo 0)"
chk "centinela · $dif con la verdad != lo mostrado"  "$([ "$dif" -ge 1 ] && echo 1 || echo 0)"
chk "señuelo · $dec evento(s) decoy_touched"         "$([ "$dec" -ge 1 ] && echo 1 || echo 0)"

echo
[ "$fail" -eq 0 ] && { echo "DEMO OK"; exit 0; }
echo "DEMO INCOMPLETA · arriba esta que falto"; exit 1
