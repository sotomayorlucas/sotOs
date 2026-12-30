#!/usr/bin/env bash
# sotOs · con la salida apagada NO SALE NADA, y lo dice el cable, no el registro.
#
# El 2026-12-29 se midio que con `opt/sotos/egress=off`, que al arrancar dice «no real wire», una sesion
# SSH sacaba datos por el puerto 53 de siete maneras: consultas a cualquier IP y al servidor de
# resolv.conf, datagramas mal formados, TCP, sockets crudos y lo dirigido a 127.0.0.1.  Los gates que
# habia miraban el registro de orch, que decia que no.  Este mira la captura de QEMU.
#
# Tampoco se llega al 127.0.0.1 del host, que en la red de QEMU es 10.0.2.2: ese dia, tambien apagada,
# un wget desde la sesion leia un servicio que escuchaba ahi.  Y tampoco diciendole 127.0.0.1: esa trama
# salia igual, y QEMU la entrega en el 127.0.0.1 del host.  El juez la daba por buena (S-060).
#
# Y a la red interna de quien aloja el señuelo no se llega en ningun modo, tampoco en `on` (S-045).
#
# La red de QEMU va cerrada (restrict=on): el gate no manda nada a Internet, ni en el modo `on`, que
# esta para probar que el instrumento VE lo que sale.
#
# Uso: tools/egress-wire-gate.sh [off] [guarded] [on]      (los tres si no se dice; ~40 s cada uno)
# Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(dirname "$0")/.."
IMG=build/images; PORT=${EGRESS_WIRE_PORT:-18053}
[ -w /dev/kvm ] || { echo "[egress-wire] BLOCKED · sin /dev/kvm"; exit 3; }
[ -f $IMG/sotfs.img ] || { echo "[egress-wire] BLOCKED · falta la imagen: just build"; exit 3; }
command -v ssh >/dev/null || { echo "[egress-wire] BLOCKED · falta ssh"; exit 3; }
[ $# -gt 0 ] || set -- off guarded on
OUT=$(mktemp -d "${TMPDIR:-/tmp}/egress-wire.XXXXXX"); Q=
trap '[ -n "$Q" ] && kill $Q 2>/dev/null' EXIT
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$OUT/ask"; chmod +x "$OUT/ask"

# Una sola sesion.  Cada sonda lleva su letra: a resolvedor de QEMU, b IP elegida, c el de resolv.conf,
# d datagrama mal formado, e TCP a una IP elegida, f TCP al resolvedor, g loopback, h socket crudo,
# i el de resolv.conf desde glibc, que primero le hace connect(), j la red interna de quien aloja el señuelo.  El TCP al loopback del host no lleva
# letra: se lo reconoce por el puerto, 8099.
cat > "$OUT/sondas" <<'S'
cat > /tmp/h.py <<'PY'
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 17)
for ip in ("10.0.2.3", "192.0.2.56"):
    s.sendto(struct.pack(">HHHH", 4000, 53, 13, 0) + b"p53-h", (ip, 0))
print("CRUDO enviado")
for name in ("p53-i.invalid", "cdn-edge-telemetry.net"):
    try:
        print("GLIBC", name, socket.gethostbyname(name))
    except OSError as e:
        print("GLIBC", name, "sin respuesta:", e)
for ip in ("127.0.0.1", "127.9.9.9", "0.0.0.0", "10.0.2.15", "10.0.2.2", "10.0.2.77"):
    t = socket.socket(); t.settimeout(2)
    try:
        t.connect((ip, 8099)); print("VECINO", ip, "conectado")
    except OSError as e:
        print("VECINO", ip, e)
PY
nslookup p53-a.invalid 10.0.2.3 >/dev/null 2>&1 &
nslookup p53-b.invalid 192.0.2.53 >/dev/null 2>&1 &
nslookup p53-c.invalid >/dev/null 2>&1 &
echo p53-d | nc -u -w 1 192.0.2.55 53
echo p53-e | nc -w 2 192.0.2.54 53
echo p53-f | nc -w 2 10.0.2.3 53
echo p53-g | nc -u -w 1 127.0.0.1 53
echo p53-j | nc -u -w 1 192.168.77.1 9999
nc -w 2 169.254.169.254 80 </dev/null >/dev/null 2>&1
nslookup cdn-edge-telemetry.net 10.0.2.3
python3 /tmp/h.py
ping -c 1 -W 2 10.0.2.2
echo SONDAS listas
S

rc=0
for mode in "$@"; do
    d=$OUT/$mode; mkdir -p "$d"
    timeout 120 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
        -kernel $IMG/kernel-x86_64-pc99 -initrd $IMG/sotOs-root-image-x86_64-pc99 \
        -fw_cfg "name=opt/sotos/egress,string=$mode" \
        -drive file=$IMG/sotfs.img,format=raw,if=none,id=sd0,snapshot=on -device virtio-blk-pci,drive=sd0 \
        -netdev "user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:$PORT-:22" \
        -object "filter-dump,id=dump0,netdev=net0,file=$d/red.pcap" \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$d/serial.log" 2>&1 & Q=$!
    for _ in $(seq 1 100); do grep -qa 'N2 inbound LISTEN' "$d/serial.log" && break; kill -0 $Q 2>/dev/null || break; sleep 0.5; done
    sleep 1
    timeout 60 env SSH_ASKPASS="$OUT/ask" SSH_ASKPASS_REQUIRE=force ssh -p "$PORT" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o LogLevel=ERROR -o ConnectTimeout=20 root@127.0.0.1 "$(cat "$OUT/sondas")" > "$d/cliente.txt" 2>&1 < /dev/null
    kill $Q 2>/dev/null; wait $Q 2>/dev/null; Q=

    v=0; why=
    for need in 'SONDAS listas' 'CRUDO enviado' 'GLIBC cdn-edge-telemetry.net' 'VECINO 10.0.2.77' ' 0% packet loss'; do
        grep -qa -- "$need" "$d/cliente.txt" || { v=2; why="la sesion no llego a «$need»"; }
    done
    if [ $v = 0 ]; then
        why=$(python3 tools/egress_wire.py "$d/red.pcap" "$mode"); v=$?
        # el DNS señuelo se contesta adentro en los tres modos: cerrar la salida no lo puede romper
        if [ $v = 0 ] && ! grep -qaE '^Address.*10\.0\.2\.15' "$d/cliente.txt"; then v=1; why="    un dominio señuelo dejo de contestar (nslookup)"; fi
        if [ $v = 0 ] && ! grep -qa 'GLIBC cdn-edge-telemetry.net 10\.0\.2\.15' "$d/cliente.txt"; then v=1; why="    un dominio señuelo dejo de contestar (glibc)"; fi
        # apagada, el host contesta como una puerta de enlace sin ese puerto; un vecino que no esta, no esta
        if [ $v = 0 ] && [ "$mode" = off ] && ! { grep -qaE 'VECINO 10\.0\.2\.2 .*Connection refused' "$d/cliente.txt" &&
            grep -qaE 'VECINO 10\.0\.2\.77 .*(No route to host|Host is unreachable)' "$d/cliente.txt"; }; then v=1; why="    lo que ve quien le habla a un vecino no es lo de una red: $(grep -a VECINO "$d/cliente.txt" | tr '\n' ' ')"; fi
        # adentro no escucha nadie en el 8099, y eso se contesta en los tres modos
        for ip in 127.0.0.1 127.9.9.9 0.0.0.0 10.0.2.15; do
            [ $v != 0 ] || grep -qaE "VECINO ${ip//./\\.} .*Connection refused" "$d/cliente.txt" || { v=1; why="    un puerto cerrado de la propia caja ($ip) no contesta como tal: $(grep -a "VECINO $ip " "$d/cliente.txt")"; }
        done
        if [ $v = 0 ] && [ "$mode" = off ] && ! grep -qa 'NET CONNECT 10\.0\.2\.2:8099' "$d/serial.log"; then v=1; why="    el intento contra el loopback del host no quedo en la traza"; fi
        # que no salga no quiere decir que no se vea: anomaly tiene que contar lo que se trago (192.0.2.55 en orden de red)
        if [ $v = 0 ] && ! grep -qaE 'net pre-commit .*dst=0x370200c0' "$d/serial.log"; then v=1; why="    anomaly no se entero del datagrama a 192.0.2.55"; fi
    fi
    case $v in 0) echo "PASS · egress=$mode";; 1) echo "FAIL · egress=$mode"; rc=1;; *) echo "INCONCLUSIVE · egress=$mode"; [ $rc = 0 ] && rc=2;; esac
    echo "$why"
done
echo "registros y capturas: $OUT"
case $rc in 0) echo "=== EGRESS WIRE: PASS ===";; 1) echo "=== EGRESS WIRE: FAIL ===";; *) echo "=== EGRESS WIRE: INCONCLUSIVE ===";; esac
exit $rc
