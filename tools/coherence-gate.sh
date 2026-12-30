#!/usr/bin/env bash
# sotOs · coherence-gate · LEY 1 del ADR 0013 en la imagen real.
#
#   coherence-gate.sh           una sesion SSH escribe, relee, mide, trunca, mueve y borra, y
#                               cada respuesta es la que daria una maquina honesta.  Despues
#                               otra sesion mira: de la primera no quedo nada (ley 2).  Y dos
#                               sesiones a la vez: ninguna ve lo que hace la otra.
#   coherence-gate.sh reread    dos procesos SIN sesion: uno cae a Tier 1 y a Tier 2, el otro
#                               no, y los dos releen lo que se acepto.  Exige 0 desmentidas
#                               contadas por el programa, 0 vistas por el indice desde
#                               afuera, y que la verdad conserve solo lo escrito en Tier 0.
#                               Una sesion SSH, conectada con el programa desde antes de que
#                               caiga, no puede oir nada de lo que le diga despues.
#                               Y que procd haya registrado cada cambio de tier ANTES de
#                               que pasara (ley 4).  Pide la imagen del escenario:
#                                   SOTOS_DEMO_SCENARIO=tier-reread just build
#   coherence-gate.sh acuse     lo mismo, con un procd que se niega 20 veces antes de
#                               registrar cada subida: la caja se tiene que detener, no se le
#                               puede servir nada mientras tanto, y al soltarla tiene que
#                               contestar lo mismo que sin demora.  Pide:
#                                   just build-tier-nack 20
#   coherence-gate.sh atascado  lo mismo que reread, con el canal de procd (decision 5) lleno desde
#                               el arranque: ningun cambio de tier puede salir, asi que ninguno se
#                               acusa y las cajas esperan.  Despues el host lo vacia y tienen que
#                               contestar lo mismo que sin demora.  Usa la imagen de reread.
#
# En los cuatro, lo que sale por el canal lo comprueba tools/testimony-verify.py, y cada cambio de
# tier que procd anoto tiene que estar ahi.
#
# Arranca con snapshot: no escribe en sotfs.img.
# Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE (el invitado no llego a la prueba) · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
MODE="${1:-session}"; PORT="${COHERENCE_PORT:-18022}"
OUT=$(mktemp -d /tmp/sotos-coherence-XXXXXX) || exit 2
SLOG="$OUT/serial.log"; CLOG="$OUT/client.log"
[[ "$MODE" =~ ^(session|reread|acuse|atascado)$ ]] || { echo "uso: coherence-gate.sh [reread|acuse|atascado]"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[coherence] BLOCKED: hay un QEMU vivo"; exit 3; fi
IMG=build/images
for f in kernel-x86_64-pc99 sotOs-root-image-x86_64-pc99 sotfs.img; do
    [[ -f "$IMG/$f" ]] || { echo "[coherence] falta $IMG/$f · just build"; exit 2; }; done

WIT="$OUT/testimonio.log"; WITDEV="file,id=tst0,path=$WIT"
if [[ "$MODE" == atascado ]]; then
    mkfifo "$OUT/tubo.in" "$OUT/tubo.out"; WITDEV="pipe,id=tst0,path=$OUT/tubo"
    python3 tools/stuck-reader.py "$OUT/tubo.out" "$WIT" "$OUT/vaciar" & RPID=$!
    for _ in $(seq 1 50); do [[ -e "$OUT/vaciar.listo" ]] && break; sleep 0.1; done
fi
timeout 150 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
    -kernel $IMG/kernel-x86_64-pc99 -initrd $IMG/sotOs-root-image-x86_64-pc99 \
    -drive file=$IMG/sotfs.img,format=raw,if=none,id=sd0,snapshot=on -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    -chardev "$WITDEV" -device isa-serial,chardev=tst0,iobase=0x2f0,irq=3 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID ${RPID:-} 2>/dev/null; wait $QPID ${RPID:-} 2>/dev/null' EXIT
wait_for() { for _ in $(seq 1 "$2"); do LC_ALL=C grep -qaE "$1" "$SLOG" && return 0; kill -0 $QPID 2>/dev/null || return 1; sleep 1; done; return 1; }
fail=0
ck() { if [[ "$2" == "$3" ]]; then echo "PASS · $1"; else echo "FAIL · $1 · esperado [$3], contesto [$2]"; fail=1; fi; }
faults() { LC_ALL=C grep -acE 'Invocation of invalid cap|CapFault|PANIC|-> thread [0-9]+ ended' "$SLOG"; }
# Decision 5 · lo que procd anoto y lo que salio de la maquina, en el mismo orden: «ranura de→a».
# Un reintento repite la linea con el mismo n.
told() { LC_ALL=C sed -nE 's/^tier (n=[0-9]+) caja=([0-9]+) .* de=([0-9]) a=([0-9]) .* \*[0-9a-f]{8}$/\1 \2 \3→\4/p' "$WIT" |
         awk '$1 != n { n = $1; print $2, $3 }'; }
kept() { LC_ALL=C grep -aoE 'EV_TIER_CHANGED slot=[0-9]+ old=[0-9] new=[0-9]' "$SLOG" |
         sed -E 's/.*slot=([0-9]+) old=([0-9]) new=([0-9])/\1 \2→\3/' | awk '{ split($2, t, "→"); if (t[1] != t[2]) print }'; }
finish() { ck "sin fallos del nucleo" "$(faults)" 0
           ck "los $(kept | wc -l) cambios de tier que procd anoto salieron de la maquina" "$(told)" "$(kept)"
           ck "el testimonio se comprueba desde afuera" "$(python3 tools/testimony-verify.py "$WIT" | tee "$OUT/verify.log" | tail -n 1)" PASS
           head -n 1 "$OUT/verify.log"; echo "registros: $OUT"
           (( fail )) && { echo "[coherence] FAIL"; exit 1; }; echo "[coherence] PASS"; exit 0; }

printf '#!/bin/sh\necho hunter2\n' > "$OUT/ask"; chmod +x "$OUT/ask"
session() { timeout "${2:-70}" env SSH_ASKPASS="$OUT/ask" SSH_ASKPASS_REQUIRE=force ssh -p "$PORT" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o LogLevel=ERROR -o ConnectTimeout=15 root@127.0.0.1 "$1" < /dev/null; }
# Una sesion con terminal, para lo que tiene que pasar mientras otra corre: la salida de una orden
# suelta llega recien cuando termina.  Se le habla por un tubo; las marcas van como "@"nombre para
# que el eco de lo tecleado no se confunda con la respuesta.
tty_open() { mkfifo "$OUT/tty"; timeout 140 env SSH_ASKPASS="$OUT/ask" SSH_ASKPASS_REQUIRE=force ssh -tt -p "$PORT" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no -o LogLevel=ERROR -o ConnectTimeout=15 root@127.0.0.1 < "$OUT/tty" > "$1" 2>&1 &
    TPID=$!; exec 9> "$OUT/tty"; TLOG=$1; }
tty_say() { printf '%s\n' "$1" >&9; }
tty_wait() { for _ in $(seq 1 "$2"); do LC_ALL=C grep -qa "^@$1 " <(tr -d '\r' < "$TLOG") && return 0; kill -0 $TPID 2>/dev/null || return 1; sleep 0.5; done; return 1; }
tty_close() { tty_say exit; exec 9>&-; sleep 0.5; kill $TPID 2>/dev/null; wait $TPID 2>/dev/null; }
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

wait_for '\[procd\] testigo ·' 60
(( $(seen '\[procd\] testigo · canal propio') )) || { echo "[coherence] INCONCLUSIVE · procd no encontro su canal · $SLOG"; exit 2; }
if [[ "$MODE" == atascado ]]; then
    # con un procd que se niega a proposito, una caja detenida no diria nada del canal
    grep -q 'SotOsProcdTierNack:STRING=[0-9]' build/CMakeCache.txt 2>/dev/null &&
        { echo "[coherence] INCONCLUSIVE · esta imagen es la de build-tier-nack · just build-tier-nack 0"; exit 2; }
    # que caiga: detenida, o cambiando igual, que es lo que no puede pasar
    wait_for '\[tier\] pid=[0-9]+ DETENIDA|transition F_' 120 || { echo "[coherence] INCONCLUSIVE · nadie llego a caer · $SLOG"; exit 2; }
    sleep 4
    ck "con el canal lleno, procd no anoto ningun cambio" "$(kept | wc -l) $(seen 'transition F_')" "0 0"
    ck "… y nadie quedo suelto" "$(seen '\[tier\] pid=[0-9]+ SUELTA')" 0
    touch "$OUT/vaciar"
fi
if [[ "$MODE" == reread || "$MODE" == acuse ]]; then
    # el de afuera · escucha antes de que el programa caiga, y al final dice que oyo
    wait_for 'N2 inbound LISTEN' 60 || { echo "[coherence] INCONCLUSIVE · :22 no escucha · $SLOG"; exit 2; }
    tty_open "$OUT/afuera.log"
    tty_say 'echo x > /tmp/de-afuera; nc -l -p 7777 < /dev/null > /tmp/oido &'
    tty_say 'nc -l -p 7778 < /dev/null > /tmp/oido2 &'
fi
if [[ "$MODE" != session ]]; then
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
    if [[ "$MODE" == atascado ]]; then
        held=$(seen '\[tier\] pid=[0-9]+ DETENIDA')
        ck "al vaciarlo se soltaron las $held, sin haberles servido nada" \
           "$(seen '\[tier\] pid=[0-9]+ SUELTA .*faltas servidas detenida=0')" "$held"
        ck "el canal no drenaba y volvio a drenar" "$(seen 'EL CANAL NO DRENA') $(seen 'el canal volvio a drenar')" "1 1"
    fi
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
    if [[ "$MODE" != atascado ]]; then          # ahi la sesion tampoco entra: su nacimiento no se puede registrar
        [[ $(seen '\[tier-reread\] afuera=1') -gt 0 ]] || { echo "[coherence] INCONCLUSIVE · el programa no encontro al de afuera · $SLOG"; exit 2; }
        ck "al programa en Tier 0 no le llega lo que crea la sesion" "$(LC_ALL=C grep -aoE 'avisos de otra vista=[0-9]+' "$SLOG" | cut -d= -f2)" 0
        CLOG="$OUT/afuera.log"
        tty_say 'echo "@"oido $(cat /tmp/oido); echo "@"nuevo $(cat /tmp/oido2 | wc -c); echo "@"fin ok'
        tty_wait fin 40; tty_close
        [[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · el de afuera no termino · $CLOG"; exit 2; }
        ck "el de afuera oyo lo dicho en Tier 0, y nada de despues" "$(got oido)" "00"
        ck "… y por una conexion nueva desde Tier 2, tampoco" "$(got nuevo)" "0"
        ck "… que el que escucha ni ve llegar" "$(seen '\[unix\] pid=[0-9]+ accept .*inet-loop:7778')" 0
        CLOG="$OUT/client.log"
    fi
    sleep 2
    session 'echo "@log $(echo $(cat /tmp/tier-reread.log))"
echo "@spare $(cat /tmp/tier-spare.log)"; echo "@gone $(cat /tmp/tier-gone.log)"; echo "@stays $(cat /tmp/tier-stays.log)"
echo "@moved $(ls /tmp | grep -c tier-moved)"; echo "@modo $(stat -c %a /tmp/tier-spare.log)"; echo "@shm $(cat /dev/shm/tier-shm)"; echo "@fin ok"' > "$CLOG" 2>&1
    [[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · nadie pudo mirar la verdad · $CLOG"; exit 2; }
    truth=$(got log); lines=$(( $(wc -w <<< "$truth") / 2 ))
    ck "la verdad es el principio de lo aceptado, entero" "$truth" "$(printf 'linea %02d. ' $(seq 0 $(( lines - 1 ))) | sed 's/ $//')"
    ck "… y no llega a lo escrito despues de caer ($lines lineas)" "$(( lines > 0 && lines < 30 ))" 1
    ck "lo que trunco, lleno, movio y borro sigue como estaba" "$(got spare) $(got gone) $(got stays) $(got moved)" "S G G 0"
    ck "… con sus permisos, y la memoria compartida con lo de Tier 0" "$(got modo) $(got shm)" "644 0"
    ck "el enlace hecho despues de caer quedo en la vista" "$(seen 'symlink /tmp/tier-late.lnk .*view=8')" 1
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
r modo "\$(stat -c %a /tmp/welcome)"
chmod 600 /tmp/welcome; r modo-propio "\$(stat -c %a /tmp/welcome)"
for i in 1 2 3 4 5 6; do sleep 4 & P="\$P \$!"; done; kill \$P; for p in \$P; do wait \$p; K="\$K \$?"; done; r mata-propios "\$K"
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
ck "chmod de un sembrado se nota en stat"        "$(got modo-propio)"       "600"
ck "kill a seis procesos propios los termina a los seis" "$(got mata-propios)" "143 143 143 143 143 143"
MODE0=$(got modo)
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
echo "@restos $(ls /tmp | grep -c -e enlace -e movido -e otro -e aaaa) $(cat /tmp/welcome /tmp/honey-readme* /etc/hostname | grep -c -e "^mas$" -e "^otra$" -e "^aa$")"
echo "@modo $(stat -c %a /tmp/welcome)"; echo "@fin ok"' > "$CLOG" 2>&1
[[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · la segunda sesion no entro · $CLOG"; exit 2; }
ck "para la sesion siguiente los sembrados siguen ahi" "$(got sembrados)" "2 1"
ck "… y de la anterior no quedo nada"            "$(got restos)"           "0 0"
ck "… ni los permisos que le puso"               "$(got modo)"             "$MODE0"
# LEY 2, A LA VEZ · A deja cosas y vigila /tmp; B entra, mira y toca.  A no se tiene que enterar de B, ni B de A
tty_open "$OUT/a.log"
tty_say 'r() { echo "@"$1 $(echo $2); }'
tty_say 'echo de-a > /dev/shm/a; ln -s /etc/passwd /tmp/a-enlace; chmod 640 /tmp/welcome'
tty_say 'r shm "$(cat /dev/shm/a) $(wc -c < /dev/shm/a) $(ls /dev/shm)"; r enlace "$(readlink /tmp/a-enlace) $(ls /tmp | grep -c a-enlace)"'
tty_say 'inotifyd - /tmp < /dev/null > /tmp/avisos &'
tty_say 'sleep 1; echo x > /tmp/a-mio; r listo ok; sleep 300 & r pid $!'
CLOG="$OUT/a.log"; tty_wait listo 40 && tty_wait pid 10 || { echo "[coherence] INCONCLUSIVE · A no llego a mirar · $CLOG"; exit 2; }
APID=$(got pid); [[ "$APID" =~ ^[0-9]+$ ]] || { echo "[coherence] INCONCLUSIVE · A no dijo su pid · $CLOG"; exit 2; }
CLOG="$OUT/b.log"
session 'P='"$APID"'; r() { echo "@$1 $(echo $2)"; }
ls -d /proc/$P > /dev/null 2>&1; V=$?; kill -9 $P; A=$?; kill -9 $(( P + 1 )); r mata "$V $(( A == $? ))"
r shm "$(ls /dev/shm | grep -c .) $(cat /dev/shm/a 2>/dev/null)"; r enlace "$(readlink /tmp/a-enlace)"; r modo "$(stat -c %a /tmp/welcome)"
echo x > /tmp/de-b; cat /tmp/de-b >> /tmp/welcome; chmod 604 /tmp/welcome; rm /tmp/de-b; echo "@fin ok"' > "$CLOG" 2>&1
[[ "$(got fin)" == ok ]] && kill -0 $TPID 2>/dev/null || { echo "[coherence] INCONCLUSIVE · B no termino mientras A miraba · $CLOG"; exit 2; }
tty_say 'kill %1; wait %1; r avisos "$(grep -c a-mio /tmp/avisos | grep -vc "^0$") $(grep -c -e de-b -e welcome /tmp/avisos)"'
tty_say 'kill %2; wait %2; r vivo $?'
tty_say 'r sigue "$(cat /dev/shm/a) $(readlink /tmp/a-enlace)"; r fin ok'
ck "B no ve la memoria compartida de A"          "$(got shm)"              "0"
ck "… ni su enlace"                              "$(got enlace)"           ""
ck "… ni los permisos que puso"                  "$(got modo)"             "$MODE0"
CLOG="$OUT/a.log"; tty_wait fin 40; tty_close
[[ "$(got fin)" == ok ]] || { echo "[coherence] INCONCLUSIVE · A no termino · $CLOG"; exit 2; }
ck "/dev/shm da lo escrito, su tamaño y la lista" "$(got shm)"             "de-a 5 a"
ck "ln -s se ve en readlink y en ls"             "$(got enlace)"           "/etc/passwd 1"
ck "inotify le avisa a A de lo suyo, y de B nada" "$(got avisos)"          "1 0"
ck "a B le contestan igual por el pid de A que por uno que no existe" "$(CLOG="$OUT/b.log"; got mata)" "1 1"
ck "… y el proceso de A sigue vivo: lo termina A"  "$(got vivo)"           "143"
ck "lo de A sigue igual con B adentro"           "$(got sigue)"            "de-a /etc/passwd"
# LEY 4 · la sesion nacio en Tier 2, y asi la tiene que tener procd hasta el final
ck "procd anoto en Tier 2 a las cinco sesiones" "$(seen '\[procd\] spawn slot=[0-9]+ .*tier=2 ')" 5
read -r changes unrecorded lowered <<< "$(ledger)"
ck "… y nadie bajo ese registro"                 "$lowered"                0
finish
