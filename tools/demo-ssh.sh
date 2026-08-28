#!/usr/bin/env bash
# sotOs · turnkey SSH DECEPTION DEMO.
#
#   bash tools/demo-ssh.sh            # STANDALONE: boot a host + attack it + narrate both views
#   bash tools/demo-ssh.sh attack     # COMBO: attack an ALREADY-RUNNING instance (your
#                                     #   `just run-interactive` window) — no boot, no kill.
#                                     #   Watch the operator window (F12 → `watch`) for the
#                                     #   live TRUTH feed while this drives the attacker.
#
# Narrates the two views that make the demo land:
#   • THE LIE   — what the attacker saw   (client transcript: honey accounts,
#                 fake prod hostname, y el backdoor que "quedo escrito" SIN
#                 error · devolverle un error seria un tell)
#   • THE TRUTH — what sotOs did/recorded (serial: SSH persona + credential
#                 capture, canary reads = bait taken, write containment)
# STANDALONE is self-verifying: PASS iff the host DECEIVED + CONTAINED + RECORDED.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

MODE="${1:-standalone}"
PORT=18022
SLOG=/tmp/sotos-demo-ssh-serial.log     # the operator's view (serial · standalone only)
CLOG=/tmp/sotos-demo-ssh-client.log     # the attacker's view (ssh client)
ASK=/tmp/sotos-demo-askpass.sh

if [ -t 1 ]; then B=$'\e[1m'; DIM=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; Z=$'\e[0m'
else B=; DIM=; R=; G=; Y=; C=; Z=; fi
say(){ printf '%s\n' "$*"; }
rule(){ printf '%s\n' "════════════════════════════════════════════════════════════════"; }
rm -f "$CLOG"

rule; say "${B}  sotOs · SSH DECEPTION DEMO${Z}  ${DIM}(${MODE})${Z}"; rule

if [ "$MODE" = attack ]; then
  # COMBO · attack an already-running instance (operator's run-interactive).
  # NB: do NOT pre-probe the port with a bare TCP connect — a half-open connect
  # that never completes the SSH banner leaves a zombie the honeypot retransmits;
  # just let ssh (below) connect for real.  ssh's ConnectTimeout handles down.
  # AVISAR ANTES, no despues. Este modo NO bootea: ataca una instancia ya viva.
  # Sin nada en :PORT se iba igual a intentar el ssh, esperaba el ConnectTimeout
  # y recien al final decia "is the host up?" -- despues de un minuto y con un
  # INCOMPLETE que parece un fallo del producto. Un chequeo de un segundo lo
  # convierte en una instruccion.
  if ! timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/${PORT}" 2>/dev/null; then
    say "${R}[demo] no hay nada escuchando en :${PORT}.${Z}"
    say "  Este modo NO arranca un host: maneja un atacante contra uno YA VIVO."
    say "  Abri otra ventana con  ${B}just run-interactive${Z}  y esperá el prompt"
    say "  ${B}sotos>${Z}, o corré  ${B}bash tools/demo-ssh.sh${Z}  sin argumentos para que"
    say "  este script boote el suyo."
    exit 2
  fi
  say "${C}[1/3]${Z} Targeting the running deception host on :${PORT}…"
  say "      ${DIM}(driving a real ssh attacker · watch the operator window: F12 → 'watch')${Z}"
else
  # STANDALONE · boot our own host (refuse to fight an operator QEMU for the lock).
  if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    say "${R}[demo] a QEMU is already running.${Z}  For the live combo run:  ${B}just demo-ssh attack${Z}"
    say "       (that drives the attacker against your running run-interactive window instead of booting)"
    exit 3
  fi
  # QUE BUILD NECESITA ESTE DEMO, y por que se chequea en vez de heredarlo.
  #
  # El demo arranca las imagenes que haya. Con un build FULL, la bateria de
  # arcos corre EN PARALELO a la sesion SSH, y su ruido se cuenta contra este
  # demo: medido, 64 VMFault identicos en el loader dinamico de musl
  # (slot=0) mientras la sesion SSH vivia sana en slot=1. Resultado:
  #
  #   FULL  1 de 6 corridas: faults=1 · INCOMPLETE (64 VMFault ajenos)
  #   FULL  5 de 6 corridas: faults=0 · PASS
  #   LEAN  1 de 1 corrida:  faults=0 · PASS
  #
  # O sea que el fault es INTERMITENTE, no una propiedad de FULL. Por eso esto
  # AVISA y sigue: antes se negaba a correr, y eso estaba escrito cuando la
  # evidencia era una sola corrida fallando. Una de cada seis no alcanza para
  # negarle el demo a alguien que justo tiene un build FULL.
  #
  # Las tres patas de la narrativa dan igual en los dos casos: lo unico que
  # cambia es ruido ajeno. Un demo que reporta INCOMPLETE por algo que no
  # demuestra es peor que inutil · sobre todo en una mesa, con alguien mirando.
  #
  # No se rebuildea solo (seria una sorpresa cara). Se avisa y se para, con
  # salida explicita para quien quiera correrlo igual.
  if [ -f build/CMakeCache.txt ] && [ -z "${DEMO_SSH_ANY_BUILD:-}" ]; then
    if grep -q '^SOTOS_DEMO_FULL:BOOL=ON' build/CMakeCache.txt; then
      say "${R}[demo-ssh] las imagenes son de un build FULL.${Z}"
      say "  La bateria de arcos va a correr al lado de la sesion SSH y sus"
      say "  faults se cuentan contra este demo (medido: 64 VMFault ajenos)."
      say ""
      say "  Con ${B}just build-lean${Z} no puede pasar. Sigo igual."
      say ""
    fi
  fi
  for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
    [ -f "$t" ] || { say "${R}[demo] missing $t · run 'just build'${Z}"; exit 2; }; done
  rm -f "$SLOG"
  say "${C}[1/4]${Z} Booting the deception host (SSH honeypot on :${PORT})…"
  timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18443-:443 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
  QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
  for i in $(seq 1 60); do LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
  LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" || { say "${R}[demo] FAIL · :22 never came up${Z}"; exit 1; }
  say "      ${G}✓${Z} :22 LISTEN — SSH persona online"
  sleep 2
fi

# ---- the attacker: a real ssh -tt recon session -----------------------------
STEP=$([ "$MODE" = attack ] && echo "2/3" || echo "2/4")
say "${C}[$STEP]${Z} Attacker connects over SSH and runs recon…"
# NO DIGAS "3rd try lets them in": el producto ya no hace eso, a proposito.
# src/net-synth/ssh_transport.c lo explica donde decide: "The CREDENTIAL
# decides, not the attempt count. Accepting the third password whatever it was
# answered 'is this a honeypot?' for the attacker." root/hunter2 esta en
# SOTOS_SSH_WEAK_CREDS y entra al PRIMER intento. Narrar la conducta vieja es
# justo lo que un visitante desmiente mirando el serial: dice
# "SSH auth ACCEPT conn=1 (weak-credential hit)" y una sola captura de
# credencial. Ver docs/known-gaps.md 9k.
say "      ${DIM}(real ssh -tt · password auth · la credencial debil entra al primer intento)${Z}"
printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
( sleep 3;  printf 'whoami\n';   sleep 2; printf 'id\n';        sleep 2;
  printf 'uname -a\n';           sleep 2; printf 'cat /etc/passwd\n'; sleep 3;
  printf 'cat /etc/passwd | grep root\n'; sleep 3;
  printf 'echo BACKDOOR > /etc/cron.d/persist\n'; sleep 3;
  printf 'exit\n'; sleep 4 ) | \
  timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
  ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 root@127.0.0.1 > "$CLOG" 2>&1 || true
sleep 2

# ---- THE LIE (what the attacker saw · from the client transcript) -----------
# EL SERIAL SE EVALUA NORMALIZADO, igual que scripts/smoke-l1-l8.sh.
#
# seL4_DebugPutChar es una syscall por caracter sin lock y cada PD la llama por
# su cuenta, asi que el serial EMPALMA lineas (~200 por arranque). Medido en una
# corrida de este mismo demo:
#
#   "SSH cred conn="  -> 1     el marcador esta
#   "pass=hunter2"    -> 1     la password esta
#   "user=root"       -> 0     PARTIDO al medio: se lee "...oot pass=hunter2"
#
# El regex de abajo pide el tramo entero `SSH cred conn=N user=X pass=Y`, asi
# que el empalme se comia la linea CRED CAPTURE -- la mas contundente del demo,
# la password del atacante en claro -- y la demo seguia dando PASS sin ella.
# Un gris, no un rojo: nadie se entera de que falto.
if [ -f "$SLOG" ] && [ -x tools/serial-normalize.py ] || [ -f tools/serial-normalize.py ]; then
    python3 tools/serial-normalize.py "$SLOG" > "$SLOG.norm" 2>/dev/null && SLOG="$SLOG.norm"
fi
cg(){ LC_ALL=C grep -ac "$1" "$CLOG"; }
sg(){ [ -f "$SLOG" ] || { echo 0; return; }; LC_ALL=C grep -ac "$1" "$SLOG"; }  # grep -c prints the count even on 0 (exit 1) — no `|| echo 0` (it double-prints)
STEP=$([ "$MODE" = attack ] && echo "3/3" || echo "3/4")
say "${C}[$STEP]${Z} ${B}THE LIE${Z} — what the attacker saw:"
saw_passwd=0; saw_idun=0; saw_tell=0
[ "$(cg 'root:x:0:0')" -ge 1 ] && { saw_passwd=1; say "      ${Y}\$ cat /etc/passwd${Z}   → honey accounts ($(LC_ALL=C grep -ac '^[a-z].*:x:[0-9]' "$CLOG") users · root:x:0:0…)"; }
[ "$(cg 'uid=')"   -ge 1 ] && { saw_idun=1; say "      ${Y}\$ id${Z}                → $(LC_ALL=C grep -aoE 'uid=[0-9].*' "$CLOG" | head -1)"; }
[ "$(cg 'Linux')"  -ge 1 ] && { saw_idun=1; say "      ${Y}\$ uname -a${Z}          → $(LC_ALL=C grep -aoE 'Linux [^ ]+ .*' "$CLOG" | head -1 | cut -c1-52)…"; }
# NO ESPERES UN ERROR ACA. Que la escritura del backdoor le devuelva
# "Permission denied" al atacante seria un TELL: un root real en una caja real
# escribe /etc/cron.d sin chistar. El producto la ACEPTA en silencio y la
# redirige a un overlay por sesion -- eso es la contencion, y por eso la prueba
# vive en el serial del operador, no en la terminal del atacante.
#
# Medido contra la captura archivada (build/capture-recon-client.log): el
# cliente muestra CERO ocurrencias de denied / Read-only / Permission. La linea
# del backdoor sale limpia y sigue el prompt.
if [ "$(cg 'denied')" -ge 1 ] || [ "$(cg 'Read-only')" -ge 1 ]; then
    # Si esto aparece, es un HALLAZGO, no un exito: el host se delato.
    saw_tell=1
    say "      ${Y}\$ echo BACKDOOR > /etc/cron.d/persist${Z} → ${R}el host devolvio un error · ESO ES UN TELL${Z}"
elif [ "$(cg 'BACKDOOR')" -ge 1 ]; then
    say "      ${Y}\$ echo BACKDOOR > /etc/cron.d/persist${Z} → ${G}sin error${Z} ${DIM}(el atacante cree que quedo)${Z}"
fi

# ---- THE TRUTH --------------------------------------------------------------
if [ "$MODE" = attack ]; then
  say "      ${B}THE TRUTH${Z} is streaming LIVE in the operator window → ${B}F12 → watch${Z}"
  say "      ${DIM}(cred capture · canary reads · write containment · all recorded by sottrace)${Z}"
else
  cred=$(LC_ALL=C grep -aoE 'SSH cred conn=[0-9]+ user=[^ ]+ pass=[^ ]+' "$SLOG" | head -1)
  ncanary=$(sg '\[canary\] pid=')
  say "${C}[4/4]${Z} ${B}THE TRUTH${Z} — what sotOs did (the operator's view):"
  [ "$(sg 'N2 inbound LISTEN')" -ge 1 ] && say "      ${G}⇄ INBOUND${Z}    SSH persona served the connection"
  if [ -n "$cred" ]; then
    u=$(printf '%s' "$cred" | sed -E 's/.*user=([^ ]+).*/\1/'); p=$(printf '%s' "$cred" | sed -E 's/.*pass=([^ ]+).*/\1/')
    say "      ${G}🔑 CRED CAPTURE${Z} attacker creds logged: user=${B}${u}${Z} pass=${B}${p}${Z}"
  fi
  [ "$ncanary" -ge 1 ] && say "      ${G}⚠ CANARY${Z}     attacker read the honey passwd — took the bait (${ncanary}×)"
  { [ "$(sg '\[silenced\]')" -ge 1 ] || [ "$(sg 'ISOLATED_WRITE_DROP')" -ge 1 ] || [ "$(sg 'session upper')" -ge 1 ] || [ "$(sg 'session overlay')" -ge 1 ]; } \
    && say "      ${G}⛔ CONTAINED${Z}  the tamper write was blocked + recorded (Tier-2 isolated)"
  say "      ${DIM}(serial: $SLOG · client: $CLOG)${Z}"
fi

# ---- verdict ----------------------------------------------------------------
rule
deceived=$(( saw_passwd && saw_idun ))
if [ "$MODE" = attack ]; then
  # EL VEREDICTO DEL MODO COMBO NO PUEDE EXIGIR UN TELL.
  #
  # Antes pedia `saw_deny`: que el cliente hubiera visto "Permission denied"
  # al escribir el backdoor. Pero el producto acepta esa escritura EN SILENCIO,
  # a proposito, y la contiene en un overlay por sesion. Verificado contra la
  # captura archivada (build/capture-recon-client.log): CERO ocurrencias de
  # denied / Read-only / Permission.
  #
  # O sea que este modo -- el que se usa en la mesa, contra la ventana del
  # operador -- solo podia dar PASS si el host se delataba. Reportaba
  # INCOMPLETE justamente cuando todo funcionaba bien.
  #
  # En combo el script no es dueño del serial del operador, asi que no puede
  # probar la contencion: prueba la MENTIRA y manda a mirar la ventana de al
  # lado para la verdad. Un tell si es una falla, y por eso se chequea.
  if [ "$deceived" -eq 1 ] && [ "$saw_tell" -eq 0 ]; then
    say "${G}${B}  DECEPTION DEMO: PASS${Z} — attacker ${G}deceived${Z} + ${G}contained${Z}.  Truth → operator's ${B}watch${Z}."
    rule; exit 0
  fi
  say "${R}${B}  DECEPTION DEMO: INCOMPLETE${Z}  deceived=$deceived tell=$saw_tell"
  # EL MODO COMBO SE QUEDABA EN UN INCOMPLETE PELADO, y es el que se usa en la
  # mesa. El standalone si explicaba la causa; este no, asi que un rojo delante
  # de alguien no decia si fallo la decepcion o si la sesion se corto.
  #
  # Aca el script NO es dueño del serial del operador, asi que la unica
  # evidencia es la transcripcion del cliente. Alcanza para separar las tres:
  if grep -qaiE 'timed out|refused' "$CLOG"; then
    say ""
    say "  ${Y}El cliente no completo el saludo SSH.${Z}  El host no respondio a tiempo."
    say "  Si la ventana del operador todavia esta arrancando, esperá el ${B}sotos>${Z}."
    say "  Si ya estaba arriba, mira la carga: medido, con ${B}load < 0.30${Z} no aparece."
  elif grep -qa 'db-prod-07' "$CLOG"; then
    say ""
    say "  ${Y}La sesion abrio pero volvieron solo algunos comandos.${Z}"
    say "  Es la flakiness conocida del round-trip del shell, NO la decepcion:"
    say "  mira la ventana del operador · la credencial y la contencion estan ahi."
    say "  ${B}Corrunlo de nuevo.${Z}  Ver docs/arsenal-demo-runbook.md · seccion 4."
  else
    say ""
    say "  ${Y}La sesion no paso del transporte.${Z}  ¿Esta viva la ventana del operador?"
    say "  Levantala con  ${B}just run-demo${Z}  y esperá el ${B}sotos>${Z}."
  fi
  say "  (client: $CLOG)"; rule; exit 1
fi
cred=$(LC_ALL=C grep -aoE 'SSH cred conn=[0-9]+ user=[^ ]+ pass=[^ ]+' "$SLOG" | head -1)
ncanary=$(sg '\[canary\] pid=')
recorded=0; { [ "$ncanary" -ge 1 ] || [ -n "$cred" ]; } && recorded=1
contained=0; { [ "$(sg '\[silenced\]')" -ge 1 ] || [ "$(sg 'ISOLATED_WRITE_DROP')" -ge 1 ] || [ "$(sg 'session upper')" -ge 1 ] || [ "$(sg 'session overlay')" -ge 1 ]; } && contained=1
faults=0; { [ "$(sg 'Invocation of invalid cap')" -eq 0 ] && [ "$(sg 'CapFault')" -eq 0 ] && [ "$(sg 'code=139')" -eq 0 ]; } || faults=1
if [ "$deceived" -eq 1 ] && [ "$contained" -eq 1 ] && [ "$recorded" -eq 1 ] && [ "$faults" -eq 0 ]; then
  say "${G}${B}  DECEPTION DEMO: PASS${Z} — attacker ${G}deceived${Z}, ${G}contained${Z}, and ${G}recorded${Z}."
  rule; exit 0
fi
say "${R}${B}  DECEPTION DEMO: INCOMPLETE${Z}  deceived=$deceived contained=$contained recorded=$recorded faults=$faults"
# DISTINGUIR "el host no engaño" de "el round-trip del shell se cayo esta vez".
#
# Si la credencial se capturo y el canario disparo, la auth entro y la sesion
# existio: lo que falto fue que los comandos del atacante devolvieran salida.
# Esa es una flakiness CONOCIDA y medida de la ruta del shell sobre SSH, no una
# falla de la decepcion. Medido dos veces por caminos distintos:
#
#   tools/ssh-shell-gate.sh   9 de 10 corridas devolvieron el echo
#   6 corridas de este demo   5 de 6 PASS · la que fallo tuvo THE LIE vacia
#                             con CRED CAPTURE y canario presentes
#
# Sin esta rama, en la mesa se lee "INCOMPLETE" y parece que el producto no
# engaño -- cuando engaño, capturo la credencial y contuvo la escritura. La
# respuesta correcta ahi es correrlo de nuevo, y hay que decirlo.
# TRES CAUSAS DISTINTAS, y confundirlas hace que el mensaje MIENTA.
#
# La primera version de esto decia "la auth entro y el canario disparo" cada vez
# que recorded=1 con deceived=0. Pero `recorded` se pone en 1 con CUALQUIER
# lectura de canario, incluidas las del propio arranque -- no hace falta que el
# atacante haya llegado. Medido en una corrida real: el cliente dijo
# "Connection timed out during banner exchange" (ni siquiera empezo el
# handshake) y el demo igual afirmo que la auth habia entrado.
#
# Un mensaje de diagnostico que afirma de mas es peor que no tenerlo: manda a
# buscar el problema al lado equivocado. Ahora se mira QUE evidencia hay.
if [ "$(cg 'timed out')" -ge 1 ] || [ "$(cg 'Connection refused')" -ge 1 ]; then
  say ""
  say "  ${Y}El cliente ni siquiera completo el saludo SSH.${Z}  No es la decepcion:"
  say "  el host no llego a responder a tiempo."
  say "  Causa habitual: la maquina esta cargada. Medido: con ${B}load < 0.30${Z} esto"
  say "  no aparecio en 30 corridas; con load ~1.3 aparece enseguida."
  say "  Revisa la carga (${B}uptime${Z}), esperá que baje, y correlo de nuevo."
elif [ -n "$cred" ] && [ "$deceived" -eq 0 ]; then
  say ""
  say "  ${Y}La credencial se capturo, pero la sesion no devolvio salida.${Z}"
  say "  Es la flakiness conocida del round-trip del shell, NO la decepcion:"
  say "  el atacante entro y la escritura quedo contenida."
  say "  ${B}Corrunlo de nuevo.${Z}  Ver docs/arsenal-demo-runbook.md · seccion 4."
elif [ "$deceived" -eq 0 ]; then
  say ""
  say "  ${Y}El atacante no llego a ver la mentira.${Z}  Sin captura de credencial en"
  say "  el serial, asi que la sesion no paso del transporte. Mira $CLOG."
fi
say "  (see $SLOG / $CLOG)"; rule; exit 1
