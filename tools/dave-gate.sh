#!/usr/bin/env bash
# daVE · HITOS 1a y 5 · un PE32+ corre sobre seL4, y la MISMA muestra evasiva
# toma ramas distintas segun lo que daVE le contesta.
#
# Lo que este gate prueba es el hito entero, incluida la capa que las pruebas de
# host NO pueden tocar: el mapeo real en el vspace de seL4, el TCB, el `syscall`
# ejecutado por el procesador de verdad y el fault que lo trae de vuelta.
#
# El .exe no importa nada: ejecuta `syscall` directo con el numero de
# NtWriteFile del build 26100, extraido de un ntdll real.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
SLOG=/tmp/sotos-dave-gate-serial.log
FIFO=/tmp/sotos-dave-gate.in
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[dave-gate] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img \
         build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[dave-gate] falta $t · corre 'just build'"; exit 2; }; done

rm -f "$SLOG" "$FIFO"; mkfifo "$FIFO"; : > "$SLOG"
echo "[dave-gate] arrancando headless…"
timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  < "$FIFO" > "$SLOG" 2>&1 &
QPID=$!
exec 3> "$FIFO"
trap 'exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; rm -f "$FIFO"' EXIT

# `dave` es el PRIMER comando del guion de arranque · no hay que tipear nada.
for i in $(seq 1 180); do
  LC_ALL=C grep -qa '\[dave\] handler DONE' "$SLOG" && break; sleep 1; done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true

echo "=== daVE · Hitos 1a, 5 y el CRITERIO GLOBAL ==="; fail=0
g(){ LC_ALL=C grep -ac "$1" "$SLOG"; }

[ "$(g '\[orch\] sotbox_spawn_into: firma MZ · caja daVE')" -ge 1 ] \
  && echo "PASS · el spawn reconocio el PE y tomo el camino NT" \
  || { echo "FAIL · no se reconocio el PE"; fail=1; }

[ "$(g '\[dave\] PE32+ · base=0x140000000')" -ge 1 ] \
  && echo "PASS · el PE se analizo (base/entry/SizeOfImage)" \
  || { echo "FAIL · el PE no se analizo"; fail=1; }

[ "$(g '\[dave\] plan · ')" -ge 1 ] \
  && echo "PASS · el plan de mapeo se construyo" \
  || { echo "FAIL · sin plan de mapeo"; fail=1; }

[ "$(g '\[dave\] caja lista')" -ge 1 ] \
  && echo "PASS · la imagen se mapeo en el vspace y la caja arranco" \
  || { echo "FAIL · la caja no llego a arrancar"; fail=1; }

# EL HITO · el texto del .exe sale por la consola.
[ "$(g 'daVE: hola desde un PE32+ sobre sotOs')" -ge 1 ] \
  && echo "PASS · EL .exe IMPRIMIO · NtWriteFile por un \`syscall\` crudo" \
  || { echo "FAIL · el .exe no imprimio"; fail=1; }

[ "$(g '\[dave\] la caja termino · status=0x0')" -ge 1 ] \
  && echo "PASS · NtTerminateProcess cerro la caja limpia" \
  || { echo "FAIL · la caja no termino por NtTerminateProcess"; fail=1; }

# Ninguna syscall cruda debio quedar sin mapear · si el numero o el build
# estuvieran mal, esto aparece.
[ "$(g 'cruda · el numero no existe en ese build')" -eq 0 ] \
  && echo "PASS · ningun numero de syscall quedo sin resolver" \
  || { echo "FAIL · hubo syscalls crudas sin mapeo"; fail=1; }

# ── HITO 5 · la misma muestra bajo tres realidades ───────────────────────────
# Lo que cambia entre las tres corridas NO es el binario: es lo que daVE le
# contesta.  Que sin politica el binario ACIERTE (y evada) es el punto — es lo
# que hace que la politica limpia signifique algo.
nth_antivm() { LC_ALL=C grep -a 'daVE/antivm:' "$SLOG" | sed -n "$1p"; }

[ "$(g 'Hito 5 · sin politica')" -ge 1 ] \
  && echo "PASS · la muestra evasiva corrio bajo las tres realidades" \
  || { echo "FAIL · no corrio el Hito 5"; fail=1; }

r1=$(nth_antivm 1); r2=$(nth_antivm 2); r3=$(nth_antivm 3)
case "$r1" in *EVASION*) echo "PASS · sin politica, la caja dice la VERDAD (1 nucleo) y la muestra EVADE";;
  *) echo "FAIL · sin politica se esperaba EVASION, salio: $r1"; fail=1;; esac
case "$r2" in *PAYLOAD*) echo "PASS · bajo politica LIMPIA la muestra ejecuta el PAYLOAD";;
  *) echo "FAIL · bajo politica limpia se esperaba PAYLOAD, salio: $r2"; fail=1;; esac
case "$r3" in *EVASION*) echo "PASS · bajo HONEY vuelve a EVADIR · la rama de evasion es observable";;
  *) echo "FAIL · bajo honey se esperaba EVASION, salio: $r3"; fail=1;; esac

[ "$(g 'deception · sandbox-limpio · aplicada .* mintio [1-9]')" -ge 1 ] \
  && echo "PASS · lo que la politica mintio quedo REGISTRADO" \
  || { echo "FAIL · la mentira no se audito"; fail=1; }

[ "$(g 'hide-dbg=1')" -ge 3 ] \
  && echo "PASS · ThreadHideFromDebugger contado en las tres corridas" \
  || { echo "FAIL · no se conto el anti-debug"; fail=1; }

# ── EL CRITERIO GLOBAL · ransomware + grafo + deception ──────────────────────
#
# Las dos mitades en una corrida, y la primera es la que le da sentido a la
# segunda: sin politica la caja dice la verdad (un nucleo), la muestra huele el
# sandbox y se va SIN TOCAR NADA — o sea que un sandbox honesto no ve el
# payload.  Eso es lo que la deception resuelve.
[ "$(g 'CRITERIO GLOBAL (1/2)')" -ge 1 ] \
  && echo "PASS · la muestra corrio sin politica" \
  || { echo "FAIL · no corrio la primera mitad"; fail=1; }

[ "$(g 'daVE/ransom: entorno sospechoso')" -ge 1 ] \
  && echo "PASS · SIN politica la muestra detecta el sandbox y NO cifra" \
  || { echo "FAIL · sin politica la muestra no se fue"; fail=1; }

[ "$(g 'daVE/ransom: 4 documentos cifrados')" -ge 1 ] \
  && echo "PASS · bajo politica LIMPIA el payload SI corre · el reconocimiento se desvio" \
  || { echo "FAIL · el payload no corrio bajo politica limpia"; fail=1; }

[ "$(g 'grafo · CIFRADO MASIVO · pid=1 · 4 objetos')" -ge 1 ] \
  && echo "PASS · EL GRAFO DETECTA EL PATRON SOLO · 4 objetos leidos-y-sobreescritos" \
  || { echo "FAIL · el grafo no detecto el cifrado masivo"; fail=1; }

[ "$(g 'doc0.txt.lock')" -ge 1 ] \
  && echo "PASS · los documentos quedaron cifrados y renombrados a .lock" \
  || { echo "FAIL · los documentos no se renombraron"; fail=1; }

# Y el grafo NO tiene que marcar la corrida en la que no paso nada.
[ "$(g 'grafo · sin patron')" -ge 1 ] \
  && echo "PASS · y en la corrida sin payload el grafo dice que NO hubo patron" \
  || { echo "FAIL · el grafo marco una corrida sin cifrado"; fail=1; }

[ "$(g 'deception · sandbox-limpio · aplicada 2 veces · mintio 2')" -ge 1 ] \
  && echo "PASS · y lo que la politica mintio para lograrlo quedo auditado" \
  || { echo "FAIL · la mentira no se audito en la corrida del ransomware"; fail=1; }

# ── EL ORACULO SOBRE seL4 ────────────────────────────────────────────────────
#
# sync.c de la suite ntdll de Wine, corriendo sobre daVE.  Aqui el rojo es el
# PUNTO, no un gate roto: cada asercion que falla es un hallazgo, igual que
# fr44 con gVisor.  Lo que se asegura es que la MEDICION sea confiable —que el
# binario corrio de verdad y que el numero no empeore sin que nadie lo note.
[ "$(g 'ORACULO · sync.c de la suite ntdll de Wine')" -ge 1 ] \
  && echo "PASS · el oraculo corrio sobre daVE" \
  || { echo "FAIL · el oraculo no corrio"; fail=1; }

# Toda importacion se ata a algo · o a su funcion, o al stub que devuelve
# NOT_IMPLEMENTED.  Lo que NO puede quedar es un cero en la IAT: el binario
# saltaria a la direccion 0 y el fallo no diria nada.
[ "$(g 'IAT · [0-9]* resueltas')" -ge 2 ] \
  && echo "PASS · la IAT se resolvio en los dos binarios del oraculo" \
  || { echo "FAIL · la IAT no se resolvio"; fail=1; }

# ── LA PERSISTENCIA · la otra mitad del acto ─────────────────────────────────
#
# Cifrar es el ruido; volver despues del reinicio es el negocio.  Una muestra
# que cifra y NO persiste es media muestra, y un sandbox que solo mira el disco
# ve la mitad.  Esto comprueba que la escritura en la clave de arranque llego
# al modelo y quedo contada APARTE de las escrituras normales.
[ "$(g 'registro · 14 claves · 1 escrituras de PERSISTENCIA')" -ge 1 ] \
  && echo "PASS · LA MUESTRA INSTALO PERSISTENCIA y quedo contada · \\Run" \
  || { echo "FAIL · la persistencia no se registro"; fail=1; }

# Y sin politica NO deberia haber ninguna · la muestra se va antes de llegar.
[ "$(g 'registro · 14 claves · 0 escrituras de PERSISTENCIA')" -eq 0 ] \
  && echo "PASS · el contador de persistencia distingue las dos corridas" \
  || { echo "FAIL · el contador no distingue"; fail=1; }

# El tope va POR ARCHIVO · un solo numero global dejaria que una mejora en uno
# tape un retroceso en el otro, que es como se pierde una regresion sin que
# nadie la vea.
ntcheck() {
    local f="$1" max="$2"
    local n; n="$(LC_ALL=C grep -acE "$f\\.c:[0-9]+: Test failed" "$SLOG")"
    if [ "$n" -le "$max" ]; then
        echo "PASS · $f.c · $n aserciones fallan (tope $max) · cada una es un hallazgo"
    else
        echo "FAIL · $f.c · $n fallos, mas que el tope $max · algo retrocedio"; fail=1
    fi
}
# …Y HASTA DONDE LLEGO.
#
# El tope de fallos solo NO alcanza, porque el numero tiene dos significados:
# bajo de 318 a 51 arreglando cosas, y volvio a subir a 187 arreglando MAS —
# lo que habia pasado es que antes la corrida se moria a un quinto de camino y
# lo que no se ejecuta no falla.  Un numero con dos significados es el defecto
# que este arbol viene persiguiendo, asi que se mide tambien la linea mas alta
# del archivo que la corrida llego a ejecutar.  Con las dos juntas, «mejoro»
# quiere decir algo.
# El primer intento medio «la linea mas alta del archivo que se reporto», y era
# malo: el orden en que main() llama a las funciones de prueba NO es el de las
# lineas, asi que una corrida que llega mas lejos puede dar la misma linea
# maxima.  Lo que si crece con lo EJECUTADO —y no con lo que falla— son las
# syscalls que la caja llego a despachar, y las cuenta daVE al reapearla.
ntreach() {
    local f="$1" min="$2"
    local n; n="$(LC_ALL=C grep -a "ntdll_$f.exe-syscalls=" "$SLOG" | tail -1 | sed 's/.*=//')"
    n="${n:-0}"
    if [ "$n" -ge "$min" ]; then
        echo "PASS · $f.c · la caja despacho $n syscalls (piso $min)"
    else
        echo "FAIL · $f.c · solo $n syscalls, menos que el piso $min · la corrida se murio antes que la vez pasada"
        fail=1
    fi
}

ntcheck sync    "${DAVE_NTDLL_MAX_SYNC:-25}"
ntcheck virtual "${DAVE_NTDLL_MAX_VIRTUAL:-21}"
ntcheck info    "${DAVE_NTDLL_MAX_INFO:-499}"
ntreach info    "${DAVE_NTDLL_MIN_REACH_INFO:-3577}"

[ "$(g 'ORACULO · virtual.c')" -ge 1 ] && [ "$(g 'ORACULO · info.c')" -ge 1 ] \
  && echo "PASS · virtual.c e info.c tambien corrieron · 4550 aserciones mas" \
  || { echo "FAIL · falto alguno de los binarios del oraculo"; fail=1; }

echo "--- lineas de daVE ---"
LC_ALL=C grep -a '══\|daVE/\|daVE:\|deception ·\|grafo ·' "$SLOG" | head -26

[ $fail -eq 0 ] && echo "=== daVE · PASS ===" || echo "=== daVE · FAIL ==="
exit $fail
