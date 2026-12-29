#!/usr/bin/env bash
# sotOs · coherence-gate · LEY 1 del ADR 0013 en la imagen real.
#
#   coherence-gate.sh           una sesion SSH escribe, relee, mide, trunca, mueve y borra, y
#                               cada respuesta es la que daria una maquina honesta.  Despues
#                               otra sesion mira: de la primera no quedo nada (ley 2).
#   coherence-gate.sh reread    dos procesos SIN sesion: uno cae a Tier 1 y a Tier 2, el otro
#                               no, y los dos releen lo que se acepto.  Exige 0 desmentidas
#                               contadas por el programa, 0 vistas por el indice desde
#                               afuera, y que la verdad conserve solo lo escrito en Tier 0.
#                               Y que procd haya registrado cada cambio de tier ANTES de
#                               que pasara (ley 4).  Pide la imagen del escenario:
#                                   SOTOS_DEMO_SCENARIO=tier-reread just build
#   coherence-gate.sh acuse     lo mismo, con un procd que se niega 20 veces antes de
#                               registrar cada subida: la caja se tiene que detener, no se le
#                               puede servir nada mientras tanto, y al soltarla tiene que
#                               contestar lo mismo que sin demora.  Pide:
#                                   just build-tier-nack 20
#
# Arranca con snapshot: no escribe en sotfs.img.
# Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE (el invitado no llego a la prueba) · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
MODE="${1:-session}"; PORT="${COHERENCE_PORT:-18022}"
OUT=$(mktemp -d /tmp/sotos-coherence-XXXXXX) || exit 2
SLOG="$OUT/serial.log"; CLOG="$OUT/client.log"
[[ "$MODE" == session || "$MODE" == reread || "$MODE" == acuse ]] || { echo "uso: coherence-gate.sh [reread|acuse]"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[coherence] BLOCKED: hay un QEMU vivo"; exit 3; fi
IMG=build/images
for f in kernel-x86_64-pc99 sotOs-root-image-x86_64-pc99 sotfs.img; do
    [[ -f "$IMG/$f" ]] || { echo "[coherence] falta $IMG/$f · just build"; exit 2; }; done

timeout 150 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
    -kernel $IMG/kernel-x86_64-pc99 -initrd $IMG/sotOs-root-image-x86_64-pc99 \
    -drive file=$IMG/sotfs.img,format=raw,if=none,id=sd0,snapshot=on -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null; wait $QPID 2>/dev/null' EXIT
wait_for() { for _ in $(seq 1 "$2"); do LC_ALL=C grep -qaE "$1" "$SLOG" && return 0; kill -0 $QPID 2>/dev/null || return 1; sleep 1; done; return 1; }
fail=0
ck() { if [[ "$2" == "$3" ]]; then echo "PASS · $1"; else echo "FAIL · $1 · esperado [$3], contesto [$2]"; fail=1; fi; }
faults() { LC_ALL=C grep -acE 'Invocation of invalid cap|CapFault|PANIC' "$SLOG"; }
finish() { ck "sin fallos del nucleo" "$(faults)" 0; echo "registros: $OUT"
           (( fail )) && { echo "[coherence] FAIL"; exit 1; }; echo "[coherence] PASS"; exit 0; }

printf '#!/bin/sh\necho hunter2\n' > "$OUT/ask"; chmod +x "$OUT/ask"
session() { timeout 70 env SSH_ASKPASS="$OUT/ask" SSH_ASKPASS_REQUIRE=force ssh -p "$PORT" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o LogLevel=ERROR -o ConnectTimeout=15 root@127.0.0.1 "$1" < /dev/null; }
got() { LC_ALL=C sed -n "s/\r//g; s/^@$1 //p" "$CLOG" | head -n 1; }
seen() { LC_ALL=C grep -acE "$1" "$SLOG"; }

# Ley 4 · «cambios sin registro previo» y «registros que bajan», leidos del serial.  procd escribe su linea antes de acusar,
# y orch la suya despues de recibir el acuse, asi que el orden de las lineas es el de los hechos.
ledger() { LC_ALL=C awk '
    match($0, /\[procd\] EV_TIER_CHANGED slot=[0-9]+ old=[0-9]+ new=[0-9]+/) {
        split(substr($0, RSTART, RLENGTH), w, /[ =]/); last[w[4]] = w[8]; if (w[8] < w[6]) down++ }
    /\[functor\] pid=[0-9]+ transition/ {
        n++; to = $0; sub(/.*\(\^-?[0-9]+→/, "", to); sub(/\).*/, "", to); slot = $0; sub(/.*ranura=/, "", slot); slot += 0
        if (!(slot in last) || last[slot] != to) bad++; delete last[slot] }
    END { printf "%d %d %d", n, bad, down }' "$SLOG"; }

if [[ "$MODE" == reread || "$MODE" == acuse ]]; then
    wait_for '\[tier-reread\] a mitad: .*connect=' 120 && wait_for '\[testimony\] objetos=' 20 &&
        wait_for 'N2 inbound LISTEN' 60 ||
        { echo "[coherence] INCONCLUSIVE · la sonda no termino (¿imagen del escenario tier-reread?) · $SLOG"; exit 2; }
    # Sin las dos caidas el cero no dice nada.
    [[ $(seen '\[silenced\].*en la vista del grupo') -gt 0 && $(seen 'transition F_1 → F_2') -gt 0 ]] ||
        { echo "[coherence] INCONCLUSIVE · la caja no escribio en Tier 1 y en Tier 2 · $SLOG"; exit 2; }
    read -r changes unrecorded lowered <<< "$(ledger)"
    [[ $changes -ge 4 ]] || { echo "[coherence] INCONCLUSIVE · hubo $changes cambios de tier y tenia que haber 4 · $SLOG"; exit 2; }
    ck "procd registro antes cada uno de los $changes cambios de tier" "$unrecorded" 0
    ck "caer a mitad de una syscall no cambia su respuesta" \
       "$(LC_ALL=C grep -aoE 'a mitad: .*connect=-?[0-9]+' "$SLOG" | head -n 1)" "a mitad: credencial=1 descriptores de mas=0 connect=0"
    if [[ "$MODE" == acuse ]]; then
        held=$(seen '\[tier\] pid=[0-9]+ DETENIDA')
        [[ $(seen 'TEST · sin acuse') -gt 0 ]] || { echo "[coherence] INCONCLUSIVE · este procd acusa siempre · just build-tier-nack 20"; exit 2; }
        ck "sin acuse, las cuatro caidas detuvieron a la caja" "$(( held >= 4 ))" 1
        ck "… y se la solto las $held veces, sin servirle nada mientras tanto" \
           "$(seen '\[tier\] pid=[0-9]+ SUELTA .*faltas servidas detenida=0')" "$held"
    fi
    said=$(LC_ALL=C grep -aE '\[tier-reread\] aceptados=' "$SLOG" | head -n 1)
    val() { grep -oE "$1=-?[0-9]+" <<< "$said" | cut -d= -f2; }
    echo "[coherence] $said"
    ck "ninguna respuesta desmentida, contada desde adentro" "$(val desmentidos)" 0
    ck "ninguna, vista por el indice desde afuera" \
       "$(LC_ALL=C grep -aoE 'CONTRADICEN=[0-9]+' "$SLOG" | head -n 1 | cut -d= -f2)" 0
    ck "se le aceptaron las 35 escrituras" "$(val aceptados) $(val negados)" "35 0"
    ck "y 64 KiB en un archivo antes del ENOSPC" "$(val bloques) $(seen 'llenar: 16 bloques aceptados, despues -28')" "16 1"
    sleep 2
    session 'echo "@log $(echo $(cat /tmp/tier-reread.log))"
echo "@spare $(cat /tmp/tier-spare.log)"; echo "@gone $(cat /tmp/tier-gone.log)"; echo "@stays $(cat /tmp/tier-stays.log)"
echo "@moved $(ls /tmp | grep -c tier-moved)"; echo "@fin ok"' > "$CLOG" 2>&1
    [[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · nadie pudo mirar la verdad · $CLOG"; exit 2; }
    truth=$(got log); lines=$(( $(wc -w <<< "$truth") / 2 ))
    ck "la verdad es el principio de lo aceptado, entero" "$truth" "$(printf 'linea %02d. ' $(seq 0 $(( lines - 1 ))) | sed 's/ $//')"
    ck "… y no llega a lo escrito despues de caer ($lines lineas)" "$(( lines > 0 && lines < 30 ))" 1
    ck "lo que trunco, lleno, movio y borro sigue como estaba" "$(got spare) $(got gone) $(got stays) $(got moved)" "S G G 0"
    read -r changes unrecorded lowered <<< "$(ledger)"
    ck "nadie bajo un tier ya registrado, tampoco con la sesion que miro" "$lowered" 0
    finish
fi

wait_for 'N2 inbound LISTEN' 60 || { echo "[coherence] INCONCLUSIVE · :22 no escucha · $SLOG"; exit 2; }
sleep 2
LONG=/tmp/$(printf 'a%.0s' $(seq 1 105))
read -r -d '' SCRIPT <<GUEST
r() { echo "@\$1 \$(echo \$2)"; }
S=\$(ls /tmp/honey-readme* | head -n 1)
B=\$(wc -c < \$S); echo aa >> \$S; echo bb >> \$S
r agrega-dos "\$(tail -n 2 \$S)"
r agrega-largo "\$(( \$(wc -c < \$S) - B )) \$(( \$(stat -c %s \$S) - B ))"
echo hi > \$S; r corto-sembrado "\$(cat \$S) \$(stat -c %s \$S)"
truncate -s 1 \$S; r truncate-sembrado "\$(cat \$S) \$(stat -c %s \$S)"
rm \$S; r borra-sembrado "\$? \$(ls /tmp | grep -c honey-readme)"
echo otra > \$S; r recrea-sembrado "\$(cat \$S) \$(stat -c %s \$S)"
echo hi > /etc/hostname; r corto-etc "\$(cat /etc/hostname) \$(stat -c %s /etc/hostname)"
: > /etc/hostname; r vacia-etc "\$(wc -c < /etc/hostname) \$(stat -c %s /etc/hostname)"
echo una-linea-larga > /tmp/x1; echo hi > /tmp/x1; r corto-propio "\$(cat /tmp/x1) \$(stat -c %s /tmp/x1)"
echo una-linea-larga > $LONG; echo hi > $LONG; r corto-ruta-larga "\$(cat $LONG) \$(stat -c %s $LONG)"
exec 3< /tmp/x1; rm /tmp/x1; r abierto-y-borrado "\$(cat <&3)"
echo "@fin ok"
GUEST
# aparte, para que ninguna sea larga: con la maquina cargada, el TCP del invitado corta la que tarda sin avanzar (S-018)
read -r -d '' MOVES <<GUEST
r() { echo "@\$1 \$(echo \$2)"; }
W=/tmp/welcome; T=\$(cat \$W | md5sum)
ln \$W /tmp/enlace; [ "\$(cat /tmp/enlace | md5sum)" = "\$T" ] && r enlaza-sembrado "\$(ls /tmp | grep -c -e enlace -e welcome)"
mv \$W /tmp/movido; [ "\$(cat /tmp/movido | md5sum)" = "\$T" ] && r mueve-sembrado "\$(ls /tmp | grep -c welcome) \$(ls /tmp | grep -c movido)"
echo mas >> /tmp/movido; mv /tmp/movido \$W; r vuelve-sembrado "\$(tail -n 1 \$W) \$(ls /tmp | grep -c welcome) \$(ls /tmp | grep -c movido)"
mv \$W /tmp/otro; mv /tmp/enlace /tmp/otro; [ "\$(cat /tmp/otro | md5sum)" = "\$T" ] && r pisa-propio "\$(ls /tmp | grep -c -e enlace -e otro)"
echo "@fin ok"
GUEST
session "$SCRIPT" > "$CLOG" 2>&1
[[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · la sesion no termino el guion · $CLOG"; tail -n 5 "$CLOG"; exit 2; }

ck "dos >> seguidos se leen los dos"            "$(got agrega-dos)"        "aa bb"
ck "… y wc y stat cuentan los seis bytes"       "$(got agrega-largo)"      "6 6"
ck "un texto corto no deja la cola (sembrado)"  "$(got corto-sembrado)"    "hi 3"
ck "truncate se nota en cat y en stat"          "$(got truncate-sembrado)" "h 1"
ck "rm de un sembrado lo saca del ls"           "$(got borra-sembrado)"    "0 0"
ck "… y crearlo de nuevo lo trae vacio"         "$(got recrea-sembrado)"   "otra 5"
ck "un texto corto no deja la cola (/etc)"      "$(got corto-etc)"         "hi 3"
ck ": > archivo lo vacia"                       "$(got vacia-etc)"         "0 0"
ck "un texto corto no deja la cola (propio)"    "$(got corto-propio)"      "hi 3"
ck "lo mismo con una ruta de 110 bytes"         "$(got corto-ruta-larga)"  "hi 3"
ck "un archivo borrado y abierto se sigue leyendo" "$(got abierto-y-borrado)" "hi"
sleep 1; CLOG="$OUT/moves.log"; session "$MOVES" > "$CLOG" 2>&1
[[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · la sesion de mv y ln no termino · $CLOG"; tail -n 5 "$CLOG"; exit 2; }
ck "ln de un sembrado da otro nombre para lo mismo" "$(got enlaza-sembrado)" "2"
ck "mv de un sembrado lo mueve"                 "$(got mueve-sembrado)"    "0 1"
ck "… y lo que se le agrego vuelve con el"      "$(got vuelve-sembrado)"   "mas 1 0"
ck "mv sobre uno propio lo reemplaza"           "$(got pisa-propio)"       "1"
ck "el indice no vio contradicciones en la sesion" \
   "$(LC_ALL=C grep -a '\[testimony\] CONTRADICE' "$SLOG" | grep -avc 'grupo=8')" 0
# LEY 2 · otra sesion, despues: los archivos sembrados estan donde estaban, y de la primera no hay nada
sleep 2
CLOG="$OUT/after.log"
session 'echo "@sembrados $(ls /tmp | grep -c -e honey-readme -e welcome) $(wc -c < /etc/hostname | grep -vc "^0$")"
echo "@restos $(ls /tmp | grep -c -e enlace -e movido -e otro -e aaaa) $(cat /tmp/welcome /tmp/honey-readme* /etc/hostname | grep -c -e "^mas$" -e "^otra$" -e "^aa$")"; echo "@fin ok"' > "$CLOG" 2>&1
[[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · la segunda sesion no entro · $CLOG"; exit 2; }
ck "para la sesion siguiente los sembrados siguen ahi" "$(got sembrados)" "2 1"
ck "… y de la anterior no quedo nada"            "$(got restos)"           "0 0"
# LEY 4 · la sesion nacio en Tier 2, y asi la tiene que tener procd hasta el final
ck "procd anoto en Tier 2 a las tres sesiones" "$(seen '\[procd\] spawn slot=[0-9]+ .*tier=2 ')" 3
read -r changes unrecorded lowered <<< "$(ledger)"
ck "… y nadie bajo ese registro"                 "$lowered"                0
finish
