#!/usr/bin/env bash
# sotOs · testimony-gate · DECISION 5 del ADR 0013 en la imagen real: lo que sale de la maquina alcanza para
# comprobar, desde afuera, lo que orch cuenta despues.
#
# Arranca con las dos salidas: COM2 (el detalle, que escribe orch) y la UART de procd (el testimonio, que orch no
# puede tocar).  Una sesion SSH pisa los señuelos.  Despues:
#   · la sesion, que nace en Tier 2, salio por el canal antes de su primera respuesta;
#   · tools/testimony-verify.py rehace cada resumen con el detalle de orch, y todo da;
#   · con el mismo detalle, una linea cambiada o callada, deja de dar;
#   · ninguna capability de orch llega a la UART de procd.
#   testimony-gate.sh atascado     la sesion llega con el canal lleno: nacer en Tier 2 no puede salir de la
#                                  maquina, asi que no se la contesta.  Al vaciarlo contesta todo.
#
# Una caja que CAE con el canal atascado la mira `coherence-gate.sh atascado`; los mutantes, `just test-witness-unit`.
#
# Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
MODE="${1:-detalle}"; [[ "$MODE" == detalle || "$MODE" == atascado ]] || { echo "uso: testimony-gate.sh [atascado]"; exit 2; }
PORT="${TESTIMONY_PORT:-18022}"; OUT=$(mktemp -d /tmp/sotos-testimony-XXXXXX) || exit 2
SLOG="$OUT/serial.log"; WIT="$OUT/testimonio.log"; DET="$OUT/detalle.ndjson"; CLOG="$OUT/client.log"
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[testimony] BLOCKED: hay un QEMU vivo"; exit 3; fi
IMG=build/images
for f in kernel-x86_64-pc99 sotOs-root-image-x86_64-pc99 sotfs.img; do
    [[ -f "$IMG/$f" ]] || { echo "[testimony] falta $IMG/$f · just build"; exit 2; }; done

WITDEV="file,id=tst0,path=$WIT"
if [[ "$MODE" == atascado ]]; then
    mkfifo "$OUT/tubo.in" "$OUT/tubo.out"; WITDEV="pipe,id=tst0,path=$OUT/tubo"
    python3 tools/stuck-reader.py "$OUT/tubo.out" "$WIT" "$OUT/vaciar" & RPID=$!
    for _ in $(seq 1 50); do [[ -e "$OUT/vaciar.listo" ]] && break; sleep 0.1; done
fi
timeout 150 qemu-system-x86_64 -m 4096 -display none -enable-kvm -cpu host \
    -serial file:"$SLOG" -serial file:"$DET" \
    -chardev "$WITDEV" -device isa-serial,chardev=tst0,iobase=0x2f0,irq=3 \
    -kernel $IMG/kernel-x86_64-pc99 -initrd $IMG/sotOs-root-image-x86_64-pc99 \
    -drive file=$IMG/sotfs.img,format=raw,if=none,id=sd0,snapshot=on -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$OUT/qemu.log" 2>&1 &
QPID=$!; trap 'kill $QPID ${RPID:-} 2>/dev/null; wait $QPID ${RPID:-} 2>/dev/null' EXIT
wait_for() { for _ in $(seq 1 "$3"); do LC_ALL=C grep -qaE "$1" "$2" 2>/dev/null && return 0; kill -0 $QPID 2>/dev/null || return 1; sleep 1; done; return 1; }
fail=0
ck() { if [[ "$2" == "$3" ]]; then echo "PASS · $1"; else echo "FAIL · $1 · esperado [$3], contesto [$2]"; fail=1; fi; }
stop() { echo "[testimony] INCONCLUSIVE · $1 · $OUT"; exit 2; }

wait_for 'N2 inbound LISTEN' "$SLOG" 90 || stop ":22 no escucha"
LC_ALL=C grep -qa 'testigo · canal propio' "$SLOG" || stop "procd no encontro su canal"
sleep 2
printf '#!/bin/sh\necho hunter2\n' > "$OUT/ask"; chmod +x "$OUT/ask"
timeout 70 env SSH_ASKPASS="$OUT/ask" SSH_ASKPASS_REQUIRE=force ssh -p "$PORT" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no -o LogLevel=ERROR \
    -o ConnectTimeout=15 root@127.0.0.1 'cat /etc/shadow > /dev/null; cat /root/.aws/credentials > /dev/null; echo x > /tmp/a
echo "* * * * * root /tmp/a" >> /etc/crontab; ls /tmp > /tmp/b; rm /tmp/a; echo "@fin ok"' < /dev/null > "$CLOG" 2>&1 & CPID=$!
if [[ "$MODE" == atascado ]]; then
    wait_for '\[tier\] pid=[0-9]+ DETENIDA' "$SLOG" 40 || stop "la sesion no llego a detenerse"
    sleep 4
    ck "con el canal lleno la sesion no recibe nada" "$(wc -c < "$CLOG") $(LC_ALL=C grep -acE '\[tier\] pid=[0-9]+ SUELTA' "$SLOG")" "0 0"
    touch "$OUT/vaciar"
fi
wait $CPID
grep -q '^@fin ok' "$CLOG" || stop "la sesion no termino"
# el resumen de lo ultimo sale dentro del segundo; COM2 se vacia en cada pasada
n0=$(grep -ac '^detalle' "$WIT"); for _ in $(seq 1 8); do sleep 1; [[ $(grep -ac '^detalle' "$WIT") -gt $n0 ]] && break; done
sleep 2; kill $QPID; wait $QPID 2>/dev/null

ck "ninguna capability de orch llega a los puertos ajenos, tampoco a la UART de procd" \
   "$(LC_ALL=C grep -aoE 'forbidden ports denied=[0-9]+ allowed=[0-9]+' "$SLOG" | sed 's/.*allowed=//')" 0
# con el canal atascado el anuncio falla y se la registra despues, como un cambio de 0 a 2 (src/orch/tier_record.c)
ck "la sesion salio de la maquina en Tier 2" "$(( $(LC_ALL=C grep -acE '^(nace|tier) n=[0-9]+ .* a=2 ' "$WIT") > 0 ))" 1
[[ "$MODE" == detalle ]] || ck "… y se la solto sin haberle servido nada" "$(LC_ALL=C grep -acE '\[tier\] pid=[0-9]+ SUELTA .*faltas servidas detenida=0' "$SLOG")" 1
kinds=$(LC_ALL=C grep -aoE '"sot_kind":(18|23),' "$DET" | sort -u | wc -l)
(( kinds == 2 )) || stop "el detalle no trae una escritura contenida y una persistencia ($kinds de 2)"
python3 tools/testimony-verify.py "$WIT" "$DET" | tee "$OUT/verify.log" | sed 's/^/          /'
ck "el detalle de orch es el que ya habia comprometido" "$(tail -n 1 "$OUT/verify.log")" PASS
ck "y son $(grep -oE '[0-9]+ comprobadas' "$OUT/verify.log") (al menos 20)" "$(( $(grep -oE '[0-9]+ comprobadas' "$OUT/verify.log" | cut -d' ' -f1) >= 20 ))" 1
line=$(LC_ALL=C grep -anm1 '"sot_kind":23,' "$DET" | cut -d: -f1)
sed "${line}s/\"contained\":true/\"contained\":false/" "$DET" > "$OUT/cambiado"; sed "${line}d" "$DET" > "$OUT/callado"
ck "… con la persistencia cambiada deja de dar" "$(python3 tools/testimony-verify.py "$WIT" "$OUT/cambiado" | tail -n 1)" FAIL
ck "… con la persistencia callada tambien" "$(python3 tools/testimony-verify.py "$WIT" "$OUT/callado" | tail -n 1)" FAIL
ck "sin fallos del nucleo" "$(LC_ALL=C grep -acE 'Invocation of invalid cap|CapFault|PANIC|-> thread [0-9]+ ended' "$SLOG")" 0
echo "registros: $OUT"
(( fail )) && { echo "[testimony] FAIL"; exit 1; }; echo "[testimony] PASS"
