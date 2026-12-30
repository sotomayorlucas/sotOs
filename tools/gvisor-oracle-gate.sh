#!/usr/bin/env bash
# sotOs · ADR 0008 · run gVisor's syscall suite ON sotOs and diff it against the
# SAME binary on this Linux host.
#
# The verdict is deliberately NOT "everything passed".  gVisor's suite is an
# adversarial oracle: it is dense in the edge cases a hand-written battery never
# reaches, so on a young ABI it is SUPPOSED to go red, and each red case is the
# finding.  What this gate asserts is that the measurement is trustworthy:
#   · the oracle actually ran (a binary that never spawned proves nothing),
#   · sotOs did not fault while running it,
#   · and the host/sotOs divergence is reported case by case.
#
# That is the same discipline tools/fidelity/fidelity-diff.sh already applies
# against a real Alpine box: measure against something external, do not assert.
#
# The suite is a keyboard-driven operator command (`syscalltest`), so this drives
# it the way tools/gtk3-demo-window-gate.sh does: boot with a virtio keyboard so
# sotShell takes the interactive path, F12 to the operator console, type.
#
# Usage:  bash tools/gvisor-oracle-gate.sh ['<gtest_filter>']
#         SOTOS_ORACLE_BUDGET=600 bash tools/gvisor-oracle-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

# Default: the WHOLE suite.  It used to name four test suites, from when the
# oracle held one; with 44 suites in the binary a narrow default silently
# measures a corner and reports it as if it were the score.
FILTER="${1:-*}"

# Default exclusions, published by the build from src/test/gvisor-syscalls/SKIP.
# Only tests that HANG belong there — a hang yields no verdict on either side
# and takes every later case with it, so it destroys the measurement rather than
# failing it.  Appended as a gtest negative filter; set SOTOS_ORACLE_NOSKIP=1 to
# run them anyway.
SKIPFILE=build/gvisor-syscalls.skip
if [ -s "$SKIPFILE" ]; then
    echo "[oracle] default exclusions are COMPILED INTO the binary (src/test/gvisor-syscalls/SKIP):"
    tr ':' '\n' < "$SKIPFILE" | sed 's/^/           /'
fi
# ── EL PRESUPUESTO DE RELOJ ──────────────────────────────────────────────
#
# Eran 420 s, y se dimensionaron cuando 73 casos de la suite NO LLEGABAN A
# CORRER: seis casos de MMapFileTest se llevaban 4.3 de los 7 minutos porque
# cada write(2) de un byte costaba ~15 ms (el 89% era recalcular la curvatura
# del grafo — ver src/sotfs/graph_curvature.c).  Con eso arreglado el write
# bajo 7x, los 73 se volvieron 4, y la suite entera pasa a durar ~7.2 min.
#
# O sea: el tope se calibro contra una suite mutilada.  Dejarlo en 420 s ahora
# cortaria por reloj justo lo que se acaba de recuperar.  900 s deja margen sin
# volverse una espera: es un TOPE, no una pausa — sobre una corrida sana no se
# nota, y un atasco lo sigue cortando el detector de estancamiento a los 90 s.
BUDGET="${SOTOS_ORACLE_BUDGET:-900}"
SLOG=/tmp/sotos-oracle-serial.log
HOSTLOG=/tmp/sotos-oracle-host.log
MON=/tmp/sotos-oracle-mon.sock
ORACLE=build/gvisor-syscalls.bin

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[oracle] BLOCKED: another QEMU holds the sotfs.img lock"; exit 3; fi
[ -f "$ORACLE" ] || { echo "[oracle] $ORACLE missing · run: bash src/test/gvisor-syscalls/build.sh"; exit 2; }
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[oracle] missing $t · run 'just build'"; exit 2; }; done
rm -f "$SLOG" "$MON"; : > "$SLOG"

mon(){ python3 - "$MON" "$1" <<'PY' 2>/dev/null || true
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall((sys.argv[2]+"\n").encode()); time.sleep(0.2); s.close()
PY
}
waitfor(){ for i in $(seq 1 "${2:-60}"); do LC_ALL=C grep -qa "$1" "$SLOG" 2>/dev/null && return 0; sleep 1; done; return 1; }

# Esperar a que el serial deje de crecer · $1 = segundos de silencio, $2 = tope.
#
# Hace falta porque el console del operador y el log de sotcron comparten la
# consola: si se teclea mientras sotcron escupe su rafaga de arranque, el
# tipeo se pierde a medias.  Medido: 'syscalltest FcntlSignalTest.*' llegaba
# como 'syscalltest Fc', DOS veces seguidas, con el mismo build con el que la
# misma linea habia funcionado antes.  No es el truncado por longitud que
# describe build.sh — es una carrera.
quiesce(){
  # `i` VA declarado local · sin eso el bucle de abajo pisa el del llamador, y
  # typeline_verified reportaba "tipeo OK en el intento 26" con tries=3.  El
  # tipeo habia salido en el primer intento; lo que estaba roto era el log —
  # que es peor que un bug de logica, porque un instrumento que miente sobre
  # su propio resultado invalida lo que sea que se mida con el.
  local want="${1:-3}" cap="${2:-30}" last=-1 same=0 i now
  for i in $(seq 1 "$cap"); do
    now=$(wc -c < "$SLOG" 2>/dev/null || echo 0)
    if [ "$now" = "$last" ]; then same=$((same+1)); else same=0; fi
    [ "$same" -ge "$want" ] && return 0
    last="$now"; sleep 1
  done
  return 0   # nunca se calla · seguir igual, con la verificacion de abajo
}

# Teclear y CONFIRMAR que el guest recibio la linea completa.  Sin esto, un
# tipeo perdido se ve exactamente igual que un guest que ignora el filtro, que
# es el modo de falla mas caro: la corrida entera mide otra cosa y el gate
# reporta el filtro que creia haber mandado.
typeline_verified(){
  local line="$1" tries="${2:-3}" i
  for i in $(seq 1 "$tries"); do
    quiesce 3 30
    typeline "$line"
    sleep 2
    # El eco tiene que contener la linea COMPLETA.  Se busca literal.
    if LC_ALL=C grep -qaF "$line" "$SLOG" 2>/dev/null; then
      [ "$i" -gt 1 ] && echo "[oracle] tipeo OK en el intento $i"
      return 0
    fi
    echo "[oracle] WARN · el tipeo se corto (intento $i/$tries) · reintentando"
    # Limpiar la linea a medias antes de reintentar.
    mon "sendkey ctrl-c" >/dev/null 2>&1 || true
    sleep 1
  done
  echo "[oracle] WARN · no se pudo confirmar el tipeo del filtro tras $tries intentos"
  return 1
}
# HMP `sendkey` takes key NAMES, not characters.
typeline(){ python3 - "$MON" "$1" <<'PY' 2>/dev/null || true
import socket,sys,time
NAME={' ':'spc','.':'dot','*':'shift-8','-':'minus','_':'shift-minus',':':'shift-semicolon',
      '/':'slash','=':'equal',',':'comma'}
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.2)
def k(n):
    s.sendall(("sendkey %s\n"%n).encode()); time.sleep(0.06)
for ch in sys.argv[2]:
    if ch.isdigit() or (ch.isalpha() and ch.islower()): k(ch)
    elif ch.isalpha(): k('shift-'+ch.lower())
    elif ch in NAME: k(NAME[ch])
k('ret'); time.sleep(0.3); s.close()
PY
}

# ---- reference leg · the identical ELF on this Linux host ----------------
#
# The host leg is deterministic for a given binary and filter, so re-running it
# on every invocation buys nothing and costs a second full gtest process
# resident alongside the 4 GiB guest.  On a memory-tight host that peak is what
# gets the run OOM-killed — twice here, once before QEMU had even started.
#
# SOTOS_ORACLE_REUSE_HOST=1 reuses an existing reference log, but only when it
# passes THREE checks: newer than the oracle binary, same filter, and COMPLETE.
#
# The completeness check is the one that matters and the one I left out first.
# A stale reference silently turns "sotOs regressed" into "sotOs is fine" — and
# the first version of this guard tested staleness and the filter but not
# whether the log had actually finished being written.  The very OOM kill that
# motivated the reuse had left a half-written log behind: 2222 lines, ending
# mid-test with no verdict.  It was newer than the binary and carried the right
# filter, so it was accepted, and the run that used it compared against 571 host
# results instead of ~700 and reported a score nobody could trust.
#
# gtest's final "[==========] N tests from M test suites ran." line is the only
# thing that distinguishes a finished run from a killed one, so that is what the
# guard requires.  A log that fails any check is regenerated, not patched up.
# The reference log path is FILTER-SPECIFIC.  It used to be one fixed path, so
# two gates running at once — a full-suite measurement and a narrow probe, say —
# shared it: the probe regenerated the reference for ITS filter, and the full run
# then diffed against it and reported a number computed from 42 host cases
# instead of 786.  The completeness guard below does not catch that, because the
# clobbered log is perfectly complete; it is just complete for a different
# question.  Giving each filter its own file removes the collision entirely.
HOSTLOG="${HOSTLOG%.log}.$(printf '%s' "$FILTER" | cksum | cut -d' ' -f1).log"
HOSTSTAMP="$HOSTLOG.filter"
host_log_complete(){ LC_ALL=C grep -qE '^\[=+\] [0-9]+ tests? from [0-9]+ test (suite|case)s? ran\.' "$1"; }
if [ "${SOTOS_ORACLE_REUSE_HOST:-0}" = "1" ] && [ -s "$HOSTLOG" ] \
   && [ "$HOSTLOG" -nt "$ORACLE" ] \
   && [ -f "$HOSTSTAMP" ] && [ "$(cat "$HOSTSTAMP")" = "$FILTER" ] \
   && host_log_complete "$HOSTLOG"; then
  echo "[oracle] host reference · REUSED $HOSTLOG (complete, newer than the binary, same filter)"
else
  if [ "${SOTOS_ORACLE_REUSE_HOST:-0}" = "1" ] && [ -s "$HOSTLOG" ] && ! host_log_complete "$HOSTLOG"; then
    echo "[oracle] host reference · existing log is INCOMPLETE (killed mid-run) · regenerating"
  fi
  echo "[oracle] host reference · $ORACLE --gtest_filter=$FILTER"
  rm -f "$HOSTSTAMP"
  timeout 300 "./$ORACLE" --gtest_filter="$FILTER" > "$HOSTLOG" 2>&1
  if host_log_complete "$HOSTLOG"; then
    printf '%s' "$FILTER" > "$HOSTSTAMP"
  else
    echo "[oracle] FAIL · the host reference run did not complete · refusing to compare against a partial reference"
    exit 1
  fi
fi
echo "[oracle] host: $(LC_ALL=C grep -ac '^\[       OK \]' "$HOSTLOG") ok · $(LC_ALL=C grep -acE '^\[  FAILED  \] [A-Za-z]' "$HOSTLOG") failed"

# ---- sotOs leg ----------------------------------------------------------
# KILOMETRAJE DE LA IMAGEN.
#
# sotfs.img es PERSISTENTE y cada boot la muta.  Una medicion sobre una imagen
# usada no mide el codigo: mide el codigo mas la historia de la imagen.
#
# Esto no es teorico.  fr32 y fr34 dieron 231/396 donde fr30 daba 531/94, con
# el guest atascado en el mismo caso las dos veces, y yo lo reporte como una
# regresion de codigo.  No lo era: la imagen llevaba 364 directorios
# gvisor_test_temp_* acumulados de las corridas anteriores, y hasta AccessTest
# — de los primeros 50 casos — habia empezado a fallar.  Regenerar la imagen
# sin tocar una linea de codigo dio fr35: 625 comparable, CERO sin ejecutar.
#
# Casi bisecciono tres commits inocentes a ~50 minutos por paso.  Por eso el
# contador esta aca y grita, en vez de estar en la cabeza de alguien.
# EL CONTADOR SE GUIABA POR LA FECHA, Y LA FECHA MIENTE.
#
# `just build-full` REESCRIBE partes de sotfs.img (binstore, sysroot) sin tocar
# la region del sistema de archivos, asi que la mtime se actualiza en cada
# compilacion mientras la basura de las corridas anteriores sigue adentro.  Con
# la comparacion `-nt` el contador se reseteaba a cero en cada build y el aviso
# no se disparaba NUNCA: el gate decia "imagen recien regenerada" sobre una
# imagen con cientos de gvisor_test_temp_* encima.
#
# Medido: seis compilaciones y cuarenta minutos buscando una regresion de
# codigo que era exactamente esto — el tipeo de la consola se cortaba porque el
# arranque del shell se habia vuelto lento con la imagen sucia.  El instrumento
# que existe para avisar de esto era el que lo tapaba.
#
# El INODO si dice la verdad: no cambia cuando build-full reescribe en el lugar
# y solo cambia cuando la imagen se borra y se crea de nuevo (oracle-fresh).
MILEAGE="$(dirname "${IMG:-build/images/sotfs.img}")/.oracle-boots"
IMG_INO="$(stat -c %i "${IMG:-build/images/sotfs.img}" 2>/dev/null || echo 0)"
prev_ino="$(cut -d' ' -f1 "$MILEAGE" 2>/dev/null || echo 0)"
boots="$(cut -d' ' -f2 "$MILEAGE" 2>/dev/null || echo 0)"
case "$boots" in ''|*[!0-9]*) boots=0 ;; esac
[ "$IMG_INO" = "$prev_ino" ] || boots=0      # imagen recreada · a cero
boots=$((boots + 1)); echo "$IMG_INO $boots" > "$MILEAGE" 2>/dev/null || true
# ── UNA IMAGEN SUCIA NO DA VEREDICTO ──────────────────────────────────────
#
# Esto avisaba a partir del boot 7 y por debajo imprimia una linea suelta que
# se lee al pasar.  No alcanzo: en el boot 6 —sin aviso fuerte— TODO lo que
# toca el sistema de archivos ya corria al DOBLE de tiempo, medido contra la
# corrida anterior sobre la misma imagen:
#
#     AccessTest.RelativeFile      52 ms  ->  141 ms
#     OpenTest.OTrunc              75 ms  ->  154 ms
#     GetdentsTest/0.LargeDir    6387 ms -> 14564 ms
#     MMapTest.NoReserve          164 ms ->  158 ms   (no toca FS · igual)
#
# y con eso la suite se corta antes por tiempo, que es justo lo que este gate
# mide.  El veredicto salia igual, con numeros, sin decir que no valian.
#
# El aviso era correcto y llegaba tarde.  Ahora es una puerta: la imagen sucia
# no se mide.  ORACLE_ALLOW_DIRTY=1 para forzar, y queda dicho en el log que el
# resultado no es comparable con nada.
if [ "$boots" -le 1 ]; then
    echo "[oracle] imagen · recien regenerada"
elif [ "${ORACLE_ALLOW_DIRTY:-0}" = "1" ]; then
    echo "[oracle] imagen · $boots boots · ORACLE_ALLOW_DIRTY=1 · NO COMPARABLE"
else
    echo "[oracle] ================================================================"
    echo "[oracle] IMAGEN SUCIA · $boots boots desde la ultima regeneracion."
    echo "[oracle] sotfs.img es persistente: lo que se mida incluye la basura de"
    echo "[oracle] las corridas anteriores, y esa basura hace mas lento TODO lo"
    echo "[oracle] que toca el sistema de archivos (medido: 2x en el boot 6)."
    echo "[oracle] Un veredicto sacado de aqui no vale · no se corre."
    echo "[oracle]"
    echo "[oracle]   rm -f build/images/sotfs.img && just build-full"
    echo "[oracle]"
    echo "[oracle] (ORACLE_ALLOW_DIRTY=1 para forzar, sabiendo que no compara.)"
    echo "[oracle] ================================================================"
    echo "=== GVISOR-ORACLE: FAIL ==="
    exit 1
fi

echo "[oracle] booting sotOs headless · virtio-gpu+keyboard (interactive path)…"
# MEMORIA DE LA VM · configurable porque el techo real lo pone la maquina que
# corre el gate, no la suite.  Dos corridas completas murieron por OOM del
# HOST (el escritorio tenia ~2 GB tomados) sin llegar al caso 25, y eso no es
# una medicion: es la maquina.  4096 MiB sigue siendo el default.
SOTOS_ORACLE_MEM="${SOTOS_ORACLE_MEM:-4096}"
echo "[oracle] VM · ${SOTOS_ORACLE_MEM} MiB"
timeout "$BUDGET" qemu-system-x86_64 -m "$SOTOS_ORACLE_MEM" -display none -vga none \
  -serial "file:$SLOG" -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci \
  -monitor "unix:$MON,server,nowait" &
QPID=$!; trap 'kill $QPID 2>/dev/null; rm -f "$MON"' EXIT

. tools/lib/operator-console.sh
operator_console 140 || { echo "[oracle] FAIL · never reached interactive boot"; tail -5 "$SLOG"; exit 1; }
sleep 3
echo "[oracle] operator console up"
sleep 1
echo "[oracle] typing 'syscalltest $FILTER'…"
typeline_verified "syscalltest $FILTER" 3

# Salir cuando la suite termina O cuando el guest se atasca · lo segundo es
# tiempo puramente perdido.
#
# La espera por 'handler DONE' ya salia temprano en una corrida sana.  El caso
# que costaba caro era el otro: cuando el guest se traba a mitad de suite ese
# marcador no llega nunca y el gate dormia el presupuesto entero.  Medido en
# fr19-fr22, fr28 y fr30: ~40 minutos de reloj por corrida, esperando a algo
# que ya no iba a pasar.
#
# Un atasco se reconoce sin ambiguedad: el serial deja de crecer.  El umbral
# es generoso a proposito (90 s) porque hay casos legitimamente lentos —
# GetdentsTest sobre directorios grandes tarda minutos sin imprimir— y cortar
# una corrida sana por impaciencia seria peor que esperar.
# Ruido de fondo que NO es progreso del guest: el host manda anuncios IPv6 y
# cada uno imprime estas dos lineas para siempre, tambien con el guest clavado.
# Una sola definicion, compartida con tools/serial-progress.sh, que es lo que
# ejerce el test · si se duplica, el test prueba la copia.
PROGRESS_SH="$(dirname "$0")/serial-progress.sh"

# Salir cuando la suite termina O cuando el guest deja de progresar.
#
# QUE CUENTA COMO PROGRESO · dos versiones anteriores de esto se equivocaron,
# en direcciones opuestas, y las dos se veian bien hasta que se midieron:
#
#   v1 · bytes del serial.  NUNCA disparaba: el serial crece igual con el guest
#        clavado, por el ruido IPv6 de arriba.  fr32 se trabo en
#        UnlinkTest.UnlinkAtEmptyPath, el gate durmio el presupuesto entero.
#
#   v2 · lineas de veredicto de gtest.  Disparaba DE MAS: GetdentsTest/0.LargeDir
#        crea cientos de archivos antes de emitir un veredicto, a ~1,7 s cada uno
#        (una transaccion STO + un registro WAL + una pasada de curvatura por
#        archivo), asi que pasa minutos sin veredicto y PROGRESANDO.  fr33 lo
#        corto en el caso 175 y reporto un atasco que no existia.
#
#   v3 · TODA linea del serial que no sea ruido conocido.  Una transaccion STO
#        es progreso; un anuncio IPv6 no.  Un guest realmente trabado no emite
#        ninguna de las primeras.
#
# La leccion, escrita donde se va a leer: un detector necesita las dos pruebas,
# la de que dispara cuando tiene que disparar y la de que NO dispara cuando no.
# `just test-stall-detector` corre las dos contra seriales de verdad.
stall_or_done(){
  local marker="$1" cap="$2" stall="${3:-90}" last=-1 same=0 i now
  for i in $(seq 1 "$cap"); do
    LC_ALL=C grep -qa "$marker" "$SLOG" 2>/dev/null && { echo "[oracle] suite terminada"; return 0; }
    # PROGRESO, no bytes.
    #
    # La primera version contaba `wc -c` del serial, y nunca disparo: el
    # serial NO deja de crecer aunque el guest este trabado, porque el host
    # manda anuncios IPv6 de fondo y cada uno imprime dos lineas
    # ([virtio-net] rx … ethertype=0x86dd + [ipv6] unknown from fe80::2).
    # Medido en fr32: el guest llevaba 10 minutos clavado en
    # UnlinkTest.UnlinkAtEmptyPath, el serial crecia igual, y el gate durmio
    # el presupuesto entero — exactamente lo que este detector existe para
    # evitar.
    #
    # Lo que importa es si la SUITE avanza, asi que se cuentan las lineas de
    # veredicto de gtest.  Son inmunes al ruido de red por construccion.
    now=$(bash "$PROGRESS_SH" "$SLOG" 2>/dev/null || echo 0)
    if [ "$now" = "$last" ]; then same=$((same+1)); else same=0; fi
    # EL INSTRUMENTO REPORTA SU PROPIO ESTADO.
    #
    # Tres versiones de este detector me engañaron: una no disparaba nunca,
    # otra disparaba de mas, y la tercera tampoco disparo sobre un atasco que
    # yo habia medido a mano con el MISMO helper.  Razonar sobre por que no
    # funciono fallo las tres veces; que imprima lo que ve cuesta una linea
    # cada 60 iteraciones y contesta sin inferencia.
    if [ $((i % 60)) = 0 ]; then
      echo "[stall] i=$i progreso=$now sin_avanzar=$same/$stall"
    fi
    if [ "$same" -ge "$stall" ]; then
      echo "[oracle] guest ATASCADO · $stall s sin avanzar un caso · comparando lo que hay"
      return 2
    fi
    last="$now"; sleep 1
  done
  echo "[oracle] WARN · handler DONE not seen inside the budget"
  return 1
}
stall_or_done 'syscalltest\] handler DONE' $((BUDGET - 60)) 90
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

# ---- verdict ------------------------------------------------------------
echo; echo "=== gVisor syscall oracle · sotOs vs Linux host ==="; fail=0
sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }

[ "$(sg '\[syscalltest\] gvisor-syscalls.bin found')" -ge 1 ] \
  && echo "PASS · oracle binary loaded from the binstore" \
  || { echo "FAIL · oracle never loaded (baked in? run build.sh + just build)"; fail=1; }
[ "$(sg '\[==========\]')" -ge 1 ] \
  && echo "PASS · the suite actually ran inside sotOs" \
  || { echo "FAIL · no gtest banner on the serial · the suite never started"; fail=1; }

# A GUEST fault is not a broken gate.  sotOs contains a client that burns its
# fault cap and suspends it — the same convention tools/demo/auto.py states in
# its verdict ("eso es la contencion funcionando, no un fallo").  What would be
# broken is sotOs ITSELF dying.  So count them separately: a contained guest is
# a FINDING (the oracle located a fault loop, which is exactly its job) that
# also truncates the run, and only a host-level failure fails the gate.
gf=$(LC_ALL=C grep -acE 'FAULT UserException|CapFault|VMFault|PANIC: |-> thread [0-9]+ ended' "$SLOG")
contained=$(LC_ALL=C grep -ac 'non-syscall fault cap reached' "$SLOG")
if [ "${gf:-0}" -eq 0 ]; then
    echo "PASS · no faults while running it"
elif [ "${contained:-0}" -ge 1 ]; then
    echo "FINDING · ${gf} guest fault(s) · the client was CONTAINED and suspended."
    echo "          A repeated fault at one IP is a real divergence: the guest"
    echo "          spins on an unhandled exception instead of getting a syscall"
    echo "          result.  It also CUTS THE RUN SHORT — every case after it"
    echo "          shows up as ABSENT below, not as a pass."
    LC_ALL=C grep -aE 'FAULT UserException|CapFault|VMFault|PANIC: |-> thread [0-9]+ ended' "$SLOG" | tail -1 | sed 's/^/          last: /'
    LC_ALL=C grep -aE '\[ RUN      \]' "$SLOG" | tail -1 | sed 's/^.*\] /          while running: /'
else
    echo "FAIL · ${gf} fault(s) and no containment — sotOs itself broke"; fail=1
fi

# La salida de la comparacion se GUARDA · el veredicto de mas abajo necesita sus
# numeros, y volver a parsear el serial seria un segundo registro del mismo
# hecho.
RESULTLOG="${SLOG%.log}.compare.txt"
python3 - "$SLOG" "$HOSTLOG" <<'PY' | tee "$RESULTLOG"
import re, sys
def cases(path, strip_guest=False):
    out = {}
    for line in open(path, 'rb').read().decode('utf-8', 'replace').splitlines():
        if strip_guest:
            # sotOs tags guest stdout with a BOX-DRAWING bar, not an ASCII pipe:
            # "\u2502guest:1\u2502 [  FAILED  ] ...".  Matching '|' finds nothing and
            # every case silently reads as "sotOs never reported it".
            line = re.sub(r'^.*?[|\u2502]guest:\d+[|\u2502]\s?', '', line)
        # SKIPPED is a THIRD outcome, not a missing one.  A case that calls
        # GTEST_SKIP (say, because uname reports a kernel older than the feature
        # it tests) was answered, just not compared — reporting it as "sotOs
        # never reported it" reads like a failure and hides the real reason.
        m = re.match(r'\[\s+(OK|FAILED|SKIPPED)\s+\]\s+(\S+)', line)
        if m and '.' in m.group(2):
            # A FAILED parametrized case prints
            #   [  FAILED  ] Suite/Param.Case/0, where GetParam() = "..."
            # so the name carries a trailing comma the passing form does not.
            # Left in, the two sides never match and the case reads as one
            # sotOs never reported — which is how two real FAILUREs were filed
            # under "absent".
            out.setdefault(m.group(2).rstrip(','), m.group(1))
    return out
sot  = cases(sys.argv[1], strip_guest=True)
host = cases(sys.argv[2])
if not sot:
    print("INFO · no per-case results parsed from the sotOs serial"); sys.exit(0)
skipped = sorted(c for c in sot if sot[c] == 'SKIPPED')
# A case either side skipped is not comparable.
both = sorted(c for c in (set(host) & set(sot))
              if sot[c] != 'SKIPPED' and host[c] != 'SKIPPED')
div  = [c for c in both if host[c] != sot[c]]
miss = sorted(c for c in (set(host) - set(sot)) if host[c] != 'SKIPPED')
# "Agree" is not one thing.  Both-pass is evidence sotOs got it right;
# both-FAIL only means the host could not serve as a reference either (this
# machine is not root, not Bazel, not the filesystem gVisor assumes), and
# counting those as wins would inflate the score with cases nobody checked.
agree_ok   = [c for c in both if host[c] == sot[c] == 'OK']
agree_fail = [c for c in both if host[c] == sot[c] == 'FAILED']
print("INFO · %d comparable · %d BOTH PASS · %d diverge · %d both fail "
      "(host is no reference there) · %d skipped in sotOs · %d never reported by sotOs"
      % (len(both), len(agree_ok), len(div), len(agree_fail), len(skipped), len(miss)))
for c in skipped[:8]:
    print("SKIPPED · %-52s host=%s sotOs=skipped by the test itself" % (c, host.get(c, '-')))
if len(skipped) > 8:
    print("SKIPPED · … and %d more" % (len(skipped) - 8))
for c in div:
    print("DIVERGE · %-52s host=%-6s sotOs=%s" % (c, host[c], sot[c]))
for c in miss[:15]:
    print("ABSENT  · %-52s host=%s sotOs=(no result)" % (c, host[c]))
if len(miss) > 15:
    print("ABSENT  · … and %d more" % (len(miss) - 15))
PY

# ── EL VEREDICTO TIENE QUE DEPENDER DE CUANTO SE MIDIO ──────────────────────
#
# Hasta aca el portin fallaba por TRES cosas: que el binario no cargara, que la
# suite no arrancara, y que sotOs se rompiera.  Los DIVERGE y los ABSENT se
# imprimian como INFO y no tocaban el veredicto.  O sea que «MEASURED»
# significaba «arranco», no «midio».
#
# Y eso tapaba algo concreto.  La corrida de hoy:
#
#     [==========] Running 715 tests from 43 test suites.   ← arranca
#     (no hay linea de cierre)                              ← NUNCA TERMINA
#     [ OK ] MMapFileTest.ReadSharedConsistentWithOverwrite (28293 ms)
#
# La suite se CORTA POR TIEMPO —esos casos de mmap tardan ~28 s cada uno donde
# el host tarda milisegundos— y los 66 «never reported» son la cola que no
# llego a correr.  El portin decia MEASURED igual.
#
# Es el mismo defecto que aparecio tres veces en tools/syscall-coverage.sh este
# mismo dia: un instrumento que no dice CUANTO midio puede decir que todo esta
# bien sobre la nada.  Aca estaba en el portin mas importante del arbol.
#
# Los topes son los numeros MEDIDOS hoy.  Bajarlos es el trabajo; subirlos tiene
# que ser un acto deliberado y visible en el diff.
# ── LOS PISOS, RECALIBRADOS CONTRA UNA SUITE QUE TERMINA ─────────────────
#
# Eran 550 y 70, y estaban medidos contra una suite MUTILADA: se cortaba por
# reloj en MMapFileTest y 73 casos no llegaban a correr nunca.  Un piso sacado
# de ahi no protege nada — con 550 una regresion que perdiera 60 casos seguiria
# dando PASS.
#
# Arreglado el coste del write (la curvatura se recalculaba en cada uno · ver
# src/sotfs/graph_curvature.c), la suite llega al final y da 623 coincidencias
# y 0 ausentes.  Los pisos siguen a eso.
#
# El tope de ausentes pasa a 0: ahora que la suite TERMINA, un caso que no
# reporta ya no es «la cola que el reloj dejo afuera», es un caso que se
# perdio.  El margen de 70 existia para tolerar el corte, y el corte ya no esta.
#
# 2026-12-30 · OTRA SUITE, OTRO PISO.  Las cifras de arriba eran contra la `master` de gVisor de septiembre.  La revision queda
# fija (build.sh) en una de diciembre que trae mas casos: 712 en total, 658 pasan en Linux, y sotOs coincide en 609.  El
# codigo de antes de ese dia coincidia en 421 y se colgaba en MMap.  Las que faltan estan en el backlog (S-056).
ORACLE_MIN_BOTH_PASS=605     # hoy: 609
ORACLE_MAX_DIVERGE=65        # hoy: 62
ORACLE_MAX_ABSENT=0          # hoy: 0 · la suite termina · ninguno se pierde

# 1 · ¿TERMINO la suite?  gtest cierra con «[==========] N tests … ran».  Sin esa
#     linea, todo lo que sigue es una medicion parcial y no se puede comparar.
suite_complete=1
if LC_ALL=C grep -aqE '\[=+\] [0-9]+ tests? from [0-9]+ test suites? ran' "$SLOG"; then
    echo "PASS · la suite LLEGO AL FINAL dentro de sotOs"
else
    suite_complete=0
    started=$(LC_ALL=C grep -aoE 'Running [0-9]+ tests' "$SLOG" | tail -1)
    lastcase=$(LC_ALL=C grep -aoE '\[ +(OK|FAILED) +\] [A-Za-z][^ ]*' "$SLOG" | tail -1)
    echo "FAIL · la suite NO TERMINO · $started · se corto en: $lastcase"
    echo "       todo lo que falta se cuenta como «never reported» y NO es un fallo"
    echo "       de implementacion: es una medicion truncada."
    fail=1
fi

# 2 · los tres numeros contra sus topes
n_both=$(LC_ALL=C sed -n 's/.*· \([0-9]*\) BOTH PASS .*/\1/p' "$RESULTLOG" 2>/dev/null | head -1)
n_div=$( LC_ALL=C sed -n 's/.*· \([0-9]*\) diverge .*/\1/p'   "$RESULTLOG" 2>/dev/null | head -1)
n_abs=$( LC_ALL=C sed -n 's/.*· \([0-9]*\) never reported.*/\1/p' "$RESULTLOG" 2>/dev/null | head -1)
if [ -n "${n_both:-}" ]; then
    # El piso SI vale truncada: son casos que corrieron y coincidieron.  Si baja,
    # o hay una regresion real o el corte llego antes — las dos cosas hay que
    # mirarlas.
    [ "$n_both" -ge "$ORACLE_MIN_BOTH_PASS" ] \
        && echo "PASS · $n_both casos coinciden (piso $ORACLE_MIN_BOTH_PASS)" \
        || { echo "FAIL · solo $n_both coinciden · el piso es $ORACLE_MIN_BOTH_PASS · REGRESION"; fail=1; }
    [ "${n_div:-0}" -le "$ORACLE_MAX_DIVERGE" ] \
        && echo "PASS · $n_div divergencia(s) (tope $ORACLE_MAX_DIVERGE)" \
        || { echo "FAIL · $n_div divergencias · el tope es $ORACLE_MAX_DIVERGE"; fail=1; }
    # EL TOPE DE AUSENTES SOLO VALE SI LA SUITE TERMINO.
    #
    # Con la corrida truncada, «cuantos no reportaron» mide donde cayo el corte
    # —o sea la velocidad de la maquina de hoy— y no a sotOs.  Dos corridas
    # seguidas dieron 66 y 72: el punto de corte se mueve solo.  Hacer fallar el
    # portin por eso es contar DOS VECES la misma causa, que ya fallo arriba, y
    # ademas mete un numero que cambia sin que nadie toque el codigo.
    if [ "$suite_complete" -eq 1 ]; then
        [ "${n_abs:-0}" -le "$ORACLE_MAX_ABSENT" ] \
            && echo "PASS · $n_abs sin reportar (tope $ORACLE_MAX_ABSENT)" \
            || { echo "FAIL · $n_abs casos sin reportar · el tope es $ORACLE_MAX_ABSENT"; fail=1; }
    else
        echo "INFO · $n_abs sin reportar · SINTOMA del corte, no se cuenta aparte"
    fi
fi

echo "=== $( [ $fail -eq 0 ] && echo 'GVISOR-ORACLE: PASS' || echo 'GVISOR-ORACLE: FAIL' ) ==="
# Preservar el serial de ESTA corrida.
#
# $SLOG es una ruta fija, asi que la siguiente sonda angosta lo pisa.  Eso
# costo el diagnostico de fr37: una regresion neta de 4 casos quedo sin
# explicar porque para cuando fui a mirar el serial, ya era el de otra
# corrida.  Una copia con marca de tiempo cuesta nada y sobrevive.
SLOG_KEEP="${SLOG%.log}.$(date +%Y%m%d-%H%M%S).log"
cp -f "$SLOG" "$SLOG_KEEP" 2>/dev/null && echo "[oracle] serial preservado: $SLOG_KEEP"
echo "(sotOs serial: $SLOG · host reference: $HOSTLOG)"
exit $fail
