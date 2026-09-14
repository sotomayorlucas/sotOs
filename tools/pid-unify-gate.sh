#!/usr/bin/env bash
# sotOs · ¿el pid que fork() le da al invitado es un pid, o es un índice?
#
# EL DELATOR.  fork() devolvía child->synthetic_pid, que es slot+1 ∈ {1..8}. Ese
# rango colisiona de frente con la tabla de personas sintéticas que el mismo
# árbol sirve en /proc (src/lucas/backends_proc.c: 1 init, 2 kthreadd, 3 rcu_gp,
# 9 ksoftirqd/0, 10 rcu_sched, 11 migration/0). O sea:
#
#     $ sleep 300 & echo $!
#     3
#     $ cat /proc/3/comm
#     rcu_gp
#
# El invitado ve que su propio hijo "es" un kernel thread. Dos líneas, sin
# privilegio, sin medir tiempos, sin comparar relojes. Es el tipo de delator más
# caro que hay: barato de mirar y imposible de explicar.
#
# QUÉ AFIRMA
#
#   COMM  · el hijo recién creado se identifica como lo que es (`sleep`).
#           Es la aserción principal y la más literal: no depende de ningún
#           rango ni de ninguna constante, sólo de que dos cosas que el sistema
#           ya expone coincidan. Hoy responde `rcu_gp`.
#   RANGO · $! cae en el espacio visible [1000,60000).  Hoy vale 1..8.
#   KILL  · `kill -0 $!` tiene éxito.  Guarda contra el propio arreglo: kill hace
#           aritmética de slot sobre el número que devolvió fork (`pid > 8 →
#           -ESRCH`), así que cambiar fork sin traducir en kill canjea un
#           delator cosmético por un kill roto, que es peor.
#   SELF  · $$ cae en el mismo espacio que $!.  Que getpid y fork hablen dos
#           idiomas distintos es la forma general del defecto; el rango es la
#           forma en que se nota.
#
# QUÉ **NO** AFIRMA TODAVÍA: que $! aparezca en `ps`. `ps` renderiza el pid de
# procd, que es un tercer contador, y unificarlo es el paso siguiente. Afirmarlo
# acá haría fallar al gate por algo que este commit no promete.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT="${PORT:-18077}"
OUT="${OUT:-$HOME/sotOs-gate-logs/pid-unify}"
SLOG="$OUT/serial.log"
ALOG="$OUT/session.log"
PASSWD="${PASSWD:-hunter2}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[pid-unify] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[pid-unify] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[pid-unify] images built from ${short:-?} (dirty=${dirty:-?})"
fi

if test -w /dev/kvm 2>/dev/null; then QEMU_ACCEL=(-enable-kvm -cpu host)
else QEMU_ACCEL=(-accel tcg -cpu max); fi

echo "[pid-unify] booting..."
timeout 300 qemu-system-x86_64 -m 4096 -display none -serial stdio "${QEMU_ACCEL[@]}" \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT

for i in $(seq 1 120); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[pid-unify] FAIL · :22 never LISTENed"; exit 1; }
sleep 3

ASK=/tmp/sotos-pidunify-ask.sh
printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"
send(){ printf '%s\n' "$1"; sleep "${2:-2}"; }

session(){
    sleep 3
    # Sacrificial warm-up: the first command of a session is regularly lost to
    # the pty coming up, and a lost FIRST probe reads as a failed probe. Give it
    # something that costs nothing.
    send 'true' 2
    send 'echo PIDUNI_START' 1
    send 'sleep 300 & BG=$!' 2
    send 'echo BG_BEGIN; echo "BGPID=$BG"; echo "SELFPID=$$"; echo BG_END' 2
    send 'echo COMM_BEGIN; echo "BGCOMM=$(cat /proc/$BG/comm 2>&1)"; echo COMM_END' 2
    send 'echo KILL_BEGIN; kill -0 $BG 2>&1; echo "KILL0RC=$?"; echo KILL_END' 2
    send 'echo PIDUNI_END' 1
    send 'exit' 3
}
echo "[pid-unify] sesión..."
session | timeout 180 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
    root@127.0.0.1 >"$ALOG" 2>&1 || true

clean(){ LC_ALL=C sed 's/\r//g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$ALOG"; }

# El marcador de FIN, no el de inicio. Una sonda que arrancó y se cortó a la
# mitad produce lecturas vacías que se leen igual que "sin defecto".
[ "$(clean | grep -ac 'PIDUNI_END')" -ge 1 ] || {
  echo "INCONCLUSIVE · la sonda no llegó al final · no se puede afirmar nada"
  echo "--- lo que hubo:"; clean | tail -20 | sed 's/^/    /'; exit 2; }

# Los `echo` de la propia sonda aparecen en el transcripto (el pty los repite),
# así que anclar el valor a principio de línea NO alcanza: `echo "BGPID=$BG"` es
# una línea que contiene BGPID= y un literal $BG. Se filtra a dígitos puros.
val(){ clean | sed -n "s/^$1=\([0-9][0-9]*\)$/\1/p" | head -1; }
BG=$(val BGPID); SELF=$(val SELFPID)
# `.*`, no una clase de caracteres. La primera versión sólo capturaba algo que
# YA pareciera un comm, así que la respuesta equivocada más interesante --
# "cat: can't open '/proc/43465/comm'" -- no matcheaba nada y el gate salía
# INCONCLUSIVE en vez de FAIL. Un extractor que sólo reconoce las respuestas
# aceptables no puede reportar una inaceptable.
COMM=$(clean | sed -n 's/^BGCOMM=\(.*\)$/\1/p' | head -1)
K0=$(clean | sed -n 's/^KILL0RC=\([0-9]*\)$/\1/p' | head -1)

echo "  observado · BGPID=${BG:-<none>} SELFPID=${SELF:-<none>} BGCOMM=${COMM:-<none>} KILL0RC=${K0:-<none>}"
[ -n "$BG" ] && [ -n "$COMM" ] || {
  echo "INCONCLUSIVE · no se pudo extraer BGPID/BGCOMM del transcripto"
  clean | sed -n '/PIDUNI_START/,/PIDUNI_END/p' | sed 's/^/    /'; exit 2; }

fail=0
# COMM · la aserción. No depende de rangos: pide que el hijo que el invitado
# acaba de crear se identifique como lo que es.
if [ "$COMM" = "sleep" ]; then
  echo "  COMM  · /proc/\$!/comm = sleep · el hijo es el hijo"
else
  echo "FAIL · COMM · /proc/\$!/comm = '$COMM', no 'sleep'."
  echo "       \$! cayó en la persona sintética de /proc: el invitado pregunta"
  echo "       por su propio hijo y el sistema le contesta con un kernel thread."
  fail=1
fi

if [ "$BG" -ge 1000 ] && [ "$BG" -lt 60000 ]; then
  echo "  RANGO · \$!=$BG está en el espacio visible [1000,60000)"
else
  echo "FAIL · RANGO · \$!=$BG está fuera de [1000,60000): es un índice de slot,"
  echo "       no un pid. Linux no reparte pids de un dígito a los hijos de una"
  echo "       shell interactiva."
  fail=1
fi

if [ "${K0:-1}" = "0" ]; then
  echo "  KILL  · kill -0 \$! tiene éxito · la traducción de entrada funciona"
else
  echo "FAIL · KILL · kill -0 \$! devolvió $K0."
  echo "       kill hace aritmética de slot sobre el número que devolvió fork"
  echo "       (pid > 8 → -ESRCH). Si esto falla, el arreglo canjeó un delator"
  echo "       cosmético por un kill roto — un intercambio peor que el defecto."
  fail=1
fi

if [ -n "$SELF" ] && [ "$SELF" -ge 1000 ] && [ "$SELF" -lt 60000 ]; then
  echo "  SELF  · \$\$=$SELF está en el mismo espacio que \$!"
else
  echo "FAIL · SELF · \$\$=${SELF:-<none>} y \$!=$BG no están en el mismo espacio."
  echo "       getpid y fork contestando en dos idiomas distintos es la forma"
  echo "       general del defecto; el rango es sólo cómo se nota."
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · fork le da al invitado un pid, no un índice"; exit 0; }
exit 1
