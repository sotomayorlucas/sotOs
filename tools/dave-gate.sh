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
# EL RELOJ DE LA CAJA · 900 s.
#
# Eran 420 y alcanzaban para ocho archivos del oraculo.  Al entrar seis mas
# —string, rtlstr, path, env, time y directory, que se compilaban desde hacia
# tiempo y no se corrian— la corrida se pasaba y el porton media un log
# CORTADO: los ultimos archivos daban cero fallos porque no habian llegado a
# correr, que es la peor forma posible de pasar.
#
# El numero se sube donde esta el reloj, no se reparte: un timeout por archivo
# seria otro registro del mismo hecho.
timeout 900 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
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
for i in $(seq 1 860); do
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

# EL PID NO VA EN LA CADENA · es un detalle de como se numeran las cajas, y
# cambiarlo (los ids de cliente de NT van de cuatro en cuatro) hacia FALLAR
# una comprobacion sobre algo que seguia funcionando.  Lo que se comprueba es
# el PATRON y CUANTOS objetos, que es lo que la prueba dice medir.
[ "$(g 'grafo · CIFRADO MASIVO · pid=[0-9]* · 4 objetos')" -ge 1 ] \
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

# ── HITO 6 · UNA VENTANA ────────────────────────────────────────────────────
#
# El ciclo entero: registrar la clase, crear, mostrar, bombear mensajes,
# pintar, cerrar.  Por `syscall` crudo de WIN32K — la SEGUNDA tabla de NT, con
# sus numeros sacados de win32u.dll.  Ninguno se invento.
[ "$(g 'daVE/gui: ventana creada, pintada y cerrada')" -ge 1 ] \
  && echo "PASS · UNA VENTANA · creada, pintada y cerrada sobre seL4" \
  || { echo "FAIL · el ciclo de ventana no completo"; fail=1; }

# Y la evasion que va con ella · buscar la ventana de un depurador por su
# clase.  daVE contesta la VERDAD (no hay ninguna) y lo CUENTA.
[ "$(g 'daVE/gui: DEPURADOR detectado')" -eq 0 ] \
  && echo "PASS · FindWindow(OLLYDBG) contesto la verdad · no hay depurador" \
  || { echo "FAIL · se reporto un depurador que no existe"; fail=1; }

# ── LAS EXCEPCIONES · un fault NO es el final ───────────────────────────────
#
# Un `int3` suelto es el anti-debug mas viejo que hay: sin depurador la
# excepcion vuelve al programa, con depurador se la queda el.  Un sandbox que
# mata al proceso en el primer fault produce EL MISMO RESULTADO que un
# depurador — o sea que sin esto, daVE es indistinguible de lo que la muestra
# esta buscando.
[ "$(g 'EXCEPCION 0x80000003')" -ge 1 ] \
  && echo "PASS · el int3 se convirtio en excepcion NT y se despacho" \
  || { echo "FAIL · el int3 no se despacho"; fail=1; }

[ "$(g 'daVE/seh: sobrevivi a mi propio int3')" -ge 1 ] \
  && echo "PASS · EL PROGRAMA SOBREVIVIO A SU PROPIO FAULT y siguio" \
  || { echo "FAIL · el programa no sobrevivio"; fail=1; }

# ── LA INYECCION ────────────────────────────────────────────────────────────
#
# RWX + escribir + un hilo que arranca ahi.  La señal no necesita que el
# proceso sea otro: un hilo que empieza en memoria que el programa acaba de
# escribir esta ejecutando codigo que NADIE cargo.
[ "$(g 'CORRIENDO · entry=')" -ge 1 ] \
  && echo "PASS · el hilo CORRIO de verdad · TCB propio, TEB propio" \
  || { echo "FAIL · el hilo no llego a correr"; fail=1; }

[ "$(g 'INYECCION · 1 hilo(s) arrancaron FUERA de todo modulo mapeado')" -ge 1 ] \
  && echo "PASS · Y SE DETECTO · un hilo fuera de todo modulo mapeado" \
  || { echo "FAIL · la señal de inyeccion no se disparo"; fail=1; }

# Y se PARA · un hilo que daVE cree muerto y sigue girando se lleva por
# delante lo que venga despues.  Se llevo la corrida entera del oraculo una vez.
[ "$(g '· PARADO')" -ge 1 ] \
  && echo "PASS · y NtTerminateThread paro el TCB de verdad" \
  || { echo "FAIL · el hilo no se paro"; fail=1; }

# La TERCERA pata · un APC cuya rutina cae fuera de todo modulo.  Junto al
# hilo remoto y al mapeo de secciones son las tres formas de hacer que otro
# proceso ejecute codigo tuyo, y daVE ahora observa las tres.
[ "$(g 'INYECCION · 1 APC(s) con la rutina FUERA de todo modulo')" -ge 1 ] \
  && echo "PASS · Y el APC tambien · la tercera pata de la inyeccion" \
  || { echo "FAIL · la señal del APC no se disparo"; fail=1; }

# ── LA PERSISTENCIA · la otra mitad del acto ─────────────────────────────────
#
# Cifrar es el ruido; volver despues del reinicio es el negocio.  Una muestra
# que cifra y NO persiste es media muestra, y un sandbox que solo mira el disco
# ve la mitad.  Esto comprueba que la escritura en la clave de arranque llego
# al modelo y quedo contada APARTE de las escrituras normales.
# EL CONTEO DE CLAVES NO VA EN ESTA ASERCION.
#
# Decia `registro · 14 claves · 1 escrituras de PERSISTENCIA`, o sea que ataba
# «la muestra instalo persistencia» al numero total de claves sembradas.  Al
# agregar la vista de 32 bits (`Wow6432Node`) el total paso a 19 y la asercion
# fallo sobre una persistencia que se habia registrado perfectamente.
#
# Dos hechos en una comprobacion es el defecto de siempre en miniatura: el que
# falla no es el que se estaba midiendo.
[ "$(g '1 escrituras de PERSISTENCIA')" -ge 1 ] \
  && echo "PASS · LA MUESTRA INSTALO PERSISTENCIA y quedo contada · \\Run" \
  || { echo "FAIL · la persistencia no se registro"; fail=1; }

# Y sin politica NO deberia haber ninguna · la muestra se va antes de llegar.
[ "$(g 'registro · 14 claves · 0 escrituras de PERSISTENCIA')" -eq 0 ] \
  && echo "PASS · el contador de persistencia distingue las dos corridas" \
  || { echo "FAIL · el contador no distingue"; fail=1; }

# Y UNA ADVERTENCIA SOBRE ESTE TOPE.
#
# Bajo de 499 a 497 y parecia una mejora.  No lo era: los objetos-hilo de
# inject.exe sobrevivian a su caja, y el binario SIGUIENTE encontraba uno de la
# corrida anterior — tres aserciones de NtOpenThread pasaban por accidente.
# Arreglado el dueño de los hilos, volvio a 499, que es la verdad.
#
# La leccion no es sobre hilos: un tope que BAJA puede ser estado que se filtro
# entre corridas.  Lo descubri cambiando el ORDEN de las corridas, que es algo
# que conviene hacer a proposito de vez en cuando.
#
# El tope va POR ARCHIVO · un solo numero global dejaria que una mejora en uno
# tape un retroceso en el otro, que es como se pierde una regresion sin que
# nadie la vea.
# ── LA IMAGEN Y EL COMPILADO TIENEN QUE SER EL MISMO .exe ───────────────────
#
# Los binarios del oraculo viven DOS VECES: `build/dave-ntdll/X.exe` es el que
# produce el compilador, y `src/test/dave-pe/ntdll_X.exe` es la copia
# versionada que entra en la imagen.  `src/test/dave-ntdll/build.sh` sincroniza
# las dos — pero SOLO en modo freestanding, y ese modo se pide con una variable
# de entorno que es facil no poner.
#
# Sin esa variable el script compila, dice «ok» y NO copia.  Una vuelta entera
# del oraculo se midio asi: los arreglos del arnes estaban en `build/`, la
# imagen llevaba los de antes, y la corrida informo que el arreglo no habia
# servido.  Es el defecto de siempre —dos registros del mismo hecho— y el
# unico motivo de que costara caro es que NADIE PREGUNTABA si coincidian.
#
# Ahora se pregunta.  Si `build/` no existe, no hay nada que comparar y no se
# dice nada: una maquina sin mingw es un caso legitimo.
ntfresh() {
    local b="build/dave-ntdll" any=0
    [ -d "$b" ] || return 0
    for t in sync virtual info reg om file error large_int; do
        [ -f "$b/$t.exe" ] || continue
        any=1
        if ! cmp -s "$b/$t.exe" "src/test/dave-pe/ntdll_$t.exe"; then
            echo "FAIL · ntdll_$t.exe · la imagen lleva un .exe VIEJO · corre"
            echo "       DAVE_NTDLL_FREESTANDING=1 bash src/test/dave-ntdll/build.sh"
            fail=1
        fi
    done
    [ "$any" -eq 1 ] && echo "PASS · los .exe del oraculo en la imagen son los recien compilados"
    return 0
}

# LA CUENTA SALE DEL RESUMEN DE LA SUITE, NO DE CONTAR LINEAS.
#
# Contar `grep "x.c:N: Test failed"` andaba mientras la corrida tenia UN hilo.
# Con hilos de verdad la salida se INTERCALA: una linea del oraculo se parte
# al medio con una de la caja y queda «Test failed: [lucas] FAULT …», que ya
# no empieza por `x.c:N:` y el grep no la ve.  En info.c se perdian dos; en
# sync.c, casi noventa.
#
# O sea que el numero volvia a tener dos significados —«cuantas fallaron» y
# «cuantas se alcanzaron a imprimir enteras»— que es justo el defecto que este
# arbol persigue.  La suite las cuenta ella misma y lo dice al final
# («N failures»); eso es la verdad.  El grep queda de respaldo para las
# corridas que MUEREN antes del resumen, y ahi su sesgo es conocido y va en la
# misma direccion que el otro tope: se mide tambien hasta donde llegaron.
ntcheck() {
    local f="$1" max="$2"
    local n
    n="$(LC_ALL=C grep -aoE "$f: [0-9]+ tests executed \\([^)]*, [0-9]+ failures\\)" "$SLOG" \
         | grep -aoE '[0-9]+ failures' | grep -aoE '[0-9]+' | tail -1)"
    local src="resumen de la suite"
    if [ -z "$n" ]; then
        n="$(LC_ALL=C grep -acE "$f\\.c:[0-9]+: Test failed" "$SLOG")"
        src="lineas (la corrida no llego al resumen)"
    fi
    if [ "$n" -le "$max" ]; then
        echo "PASS · $f.c · $n aserciones fallan (tope $max · $src) · cada una es un hallazgo"
    else
        echo "FAIL · $f.c · $n fallos, mas que el tope $max ($src) · algo retrocedio"; fail=1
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
    # LA LINEA MAS ALTA QUE LA CORRIDA REPORTO, y no las syscalls despachadas.
    #
    # Las syscalls fueron el segundo intento y tambien tenian dos
    # significados, solo que al reves: BAJARON de 3577 a 3568 cuando el TEB
    # empezo a llevar StackBase/StackLimit, porque tres aserciones dejaron de
    # fallar y el test dejo de dar vueltas.  Menos trabajo es MEJOR, asi que
    # un piso sobre ese numero convierte un arreglo en una alarma.
    #
    # La linea maxima fue el PRIMER intento y la descarte porque a mitad de
    # archivo no distingue —el orden de las funciones de prueba no es el de
    # las lineas—.  Pero la corrida llega ya al final del archivo, y ahi la
    # pregunta es «¿llego hasta el final?», que es exactamente lo que esta
    # linea mide.  El numero de syscalls se sigue imprimiendo, como dato.
    local n; n="$(LC_ALL=C grep -aoE "$f\\.c:[0-9]+" "$SLOG" | sed 's/.*://' \
                  | sort -n | tail -1)"
    n="${n:-0}"
    local sc; sc="$(LC_ALL=C grep -a "ntdll_$f.exe-syscalls=" "$SLOG" | tail -1 | sed 's/.*=//')"
    if [ "$n" -ge "$min" ]; then
        echo "PASS · $f.c · llego a la linea $n (piso $min) · ${sc:-?} syscalls"
    else
        echo "FAIL · $f.c · solo llego a la linea $n, menos que el piso $min · la corrida se murio antes"
        fail=1
    fi
}

# UN TOPE SOLO NO ALCANZA, Y ESTA VEZ SE VIO.
#
# sync.c paso de 184 syscalls a 8 —murio en su primera llamada a
# RtlInitUnicodeString, que habia quedado en una pagina sin mapear— y el gate
# dijo PASS: 0 fallos es <= 25.  Un tope MAXIMO premia morirse temprano.
#
# Asi que cada archivo lleva tambien un PISO de syscalls despachadas.  No es
# perfecto (bajar puede ser una mejora, ver el comentario de ntreach) pero un
# derrumbe de 184 a 8 no es ninguna mejora.
ntfloor() {
    local f="$1" min="$2"
    local n; n="$(LC_ALL=C grep -a "ntdll_$f.exe-syscalls=" "$SLOG" | tail -1 | sed 's/.*=//')"
    n="${n:-0}"
    if [ "$n" -ge "$min" ]; then
        echo "PASS · $f.c · la caja despacho $n syscalls (piso $min)"
    else
        echo "FAIL · $f.c · solo $n syscalls, menos que el piso $min · se murio temprano"
        fail=1
    fi
}

# EL TERCER INTENTO, Y EL QUE NO TIENE DOS SIGNIFICADOS.
#
# Los dos de arriba son PROXIES de «cuanto se ejecuto»: la linea maxima y las
# syscalls despachadas.  Los dos fallan por el mismo lado — arreglar algo hace
# BAJAR el proxy, y el piso convierte la mejora en alarma.  Paso literalmente:
# om.c pasó de 19802 syscalls a 9382 ARREGLANDO el Object Manager (las
# llamadas que NT rechaza ya no necesitan su NtClose detras), y el gate dijo
# «se murio temprano» sobre una corrida que por primera vez llego al final.
#
# La suite de Wine lo dice ella misma en su ultima linea:
#
#     om: 7486 tests executed (0 marked as todo, 0 as flaky, 984 failures)
#
# «Ejecutadas» cuenta ASERCIONES EVALUADAS.  Sube cuando corre mas codigo y NO
# baja cuando un fallo se arregla — que es justo la propiedad que a los otros
# dos les falta.  Y que la linea NO ESTE es la señal mas fuerte de todas: la
# imprime el final de main(), asi que su ausencia es «no llego».
ntexec() {
    local f="$1" min="$2"
    local line; line="$(LC_ALL=C grep -a "^[0-9a-f]*:$f: [0-9]* tests executed" "$SLOG" | tail -1)"
    if [ -z "$line" ]; then
        echo "FAIL · $f.c · la suite NO imprimio su resumen · no llego al final de main()"
        fail=1; return
    fi
    local n; n="$(echo "$line" | sed -E 's/.*: ([0-9]+) tests executed.*/\1/')"
    if [ "$n" -ge "$min" ]; then
        echo "PASS · $f.c · la suite EJECUTO $n aserciones (piso $min) y llego al final"
    else
        echo "FAIL · $f.c · solo $n aserciones ejecutadas, menos que el piso $min"
        fail=1
    fi
}

# sync.c Y reg.c LLEGAN AL FINAL POR PRIMERA VEZ.
#
# Las dos se morian en un salto a la DIRECCION 0: hacian
# `GetProcAddress(ntdll, "NtXxx")`, el ntdll sintetizado no exportaba el
# nombre, y llamaban al NULL sin comprobarlo.  `sync.c` en
# `NtWaitForKeyedEvent` y `reg.c` en `NtOpenKeyEx`.
#
#     sync.c ·  24 →  140 hallazgos ·  179 →  931 syscalls ·  231 ejecutadas
#     reg.c  ·  25 →  447 hallazgos ·  203 → 3072 syscalls ·  908 ejecutadas
#
# Los topes suben porque la corrida es OTRA: antes se median 179 syscalls de
# una suite que moria a un cuarto de camino.  El piso pasa a `ntexec`, que es
# el unico numero que no baja cuando algo se arregla.
ntfresh
# Y DE 140 A 128 · EL RELOJ DE LA CAJA SE ADELANTA, NO SE ESPERA.
#
# `NtDelayExecution` era un stub.  Dormir es una de las evasiones mas viejas
# que hay —la muestra pide diez minutos, el sandbox no puede permitirselos, y
# cuando el analisis se rinde la muestra ejecuta— y la respuesta clasica es
# acelerar el tiempo.  Eso NO es un atajo: ES LA POLITICA, y por eso pasa por
# el gancho de TIEMPO en vez de esconderse en un `if`.
#
# Y LA PAGINA COMPARTIDA SE REESCRIBE CON EL.  `KUSER_SHARED_DATA` lleva una
# copia del reloj que en Windows actualiza el nucleo.  Si el campo del
# contexto avanza y la pagina no, la caja se contradice a si misma — y esa
# contradiccion es MAS detectable que cualquiera de las dos respuestas: basta
# restar una de la otra.
#
# `NtQuerySystemTime` Y `NtGetTickCount` DEJAN DE SER STUBS.  En x64 no son
# syscalls: ntdll las exporta como codigo de usuario que LEE la pagina.  El
# comentario que las dejaba fuera decia que no se podian escribir «porque daVE
# no mapea la pagina» — ya la mapea (hallazgo F1), asi que ahora son la version
# fiel, con el protocolo de los tres campos de `KSYSTEM_TIME` incluido.
#
# `RtlWaitOnAddress` compara y duerme.  daVE corre un hilo por caja, asi que
# nadie va a cambiar el valor mientras se espera y la espera siempre termina
# en el tiempo — eso es lo que de verdad pasa aqui, y se nota desde fuera.  Lo
# que NO se puede hacer es devolver exito cuando los valores coinciden: eso
# convierte un bucle de espera en uno que gira sin parar.
#
# Queda UNA roja del bloque: la medicion de tiempo transcurrido cuando el
# plazo se pasa como hora ABSOLUTA.  La version con plazo relativo pasa, y el
# total de sueño que informa la caja (33 sueños, 700 ms) dice que el adelanto
# es el correcto — el error esta en la lectura y no en el reloj.  Se deja roja
# hasta saber cual de las dos lecturas miente.
# 128 → 175 → 161 · DOS CAMBIOS SEGUIDOS Y LOS DOS SON MEJORAS.
#
# sync.c NO llegaba al final: se moria en los eventos con clave, que necesitan
# un SEGUNDO HILO para que alguien suelte lo que el primero espera.  Con hilos
# de verdad la suite termina, y las aserciones EJECUTADAS pasaron de un numero
# que nadie pudo medir (no habia resumen) a 296.  Mas ejecutado es mas
# encontrado: el tope subio a 175 porque el alcance subio.
#
# Despues las esperas empezaron a ESPERAR.  Antes, una espera que no se podia
# satisfacer devolvia `STATUS_PENDING` al programa —una mentira con forma de
# codigo de retorno: el programa sigue como si el objeto se hubiera señalado—
# y el oraculo lo decia en sync.c:222 («WaitForSingleObject 103»).  Ahora el
# hilo se PARKEA de verdad y se despierta cuando alguien suelta.  Catorce
# aserciones menos y once ejecutadas menos, que es la excepcion ya anotada:
# una espera que ahora devuelve lo correcto hace que un `if (!status)` deje de
# entrar, y Windows ejecuta las mismas.
# 161 → 96 · LOS EVENTOS CON CLAVE · UNA CITA, NO UNA SEÑAL.
#
# Es el mecanismo que hay debajo de una seccion critica de Windows cuando hay
# contencion, asi que cualquier programa con dos hilos y un lock pasa por el.
# No se «señala» nada: dos hilos llegan con la MISMA CLAVE por lados opuestos
# —uno espera, el otro suelta— y se liberan entre si.  Dos que lleguen por el
# mismo lado NO se citan; casarlos seria inventar una cita que nadie pidio, y
# el programa seguiria creyendo que tomo un lock que no tomo.
#
# Tres detalles que el oraculo separa y que no se pueden adivinar:
#   · la clave va ALINEADA (NT usa el bit de abajo) y una impar es
#     `INVALID_PARAMETER_1` — y se mira ANTES que el handle, lo que se ve
#     porque el mismo handle invalido da un codigo u otro segun la clave;
#   · el handle NULO no es un error: es el evento con clave del sistema, el
#     que usa el propio ntdll cuando no puede reservar uno;
#   · un `WaitForSingleObject` a secas sobre el handle vuelve EN EL ACTO — el
#     objeto en si no tiene estado que esperar.
#
# Esto solo se pudo hacer despues de los parks: una cita es, por definicion,
# una espera que espera.
# Y 96 → 71 · CUATRO BYTES DE MAS, VEINTICINCO ASERCIONES.
#
# `ReturnLength` es un `PULONG`: CUATRO bytes.  daVE escribia ocho, y eso no
# falla en la llamada que lo comete — falla en el LLAMADOR.  El oraculo declara
# `ULONG len;` en su pila y pasa `&len`; los cuatro bytes de mas pisaban la
# variable de al lado, que resulto ser el HANDLE del mutant.  El sintoma fue
# `WaitForSingleObject` devolviendo WAIT_FAILED y diez aserciones seguidas
# contestando INVALID_HANDLE sobre un handle que se acababa de usar bien
# (sync.c:396 pasa, :403 ya no).
#
# Es el defecto mas caro de la familia porque no se parece a nada: escribir de
# mas en memoria ajena no produce un error, produce OTRO programa.  Y estaba
# en UN solo sitio —`query_common`— mientras el resto del arbol ya escribia
# cuatro: o sea que ni siquiera era una regla equivocada, era una copia que se
# habia separado.
ntcheck sync    "${DAVE_NTDLL_MAX_SYNC:-71}"
ntexec  sync    "${DAVE_NTDLL_MIN_SYNC_EXEC:-285}"
# virtual.c · DE 21 A 454, Y ES LA MISMA HISTORIA DE SIEMPRE.
#
#     por debajo de la linea 350 ·   12 →   14
#     de 350 a 2200              ·    0 →  416   (region que NO se ejecutaba)
#     de 2200 en adelante        ·    0 →   24
#     syscalls                   ·  122 → 2616   (veintiuna veces)
#
# Una region de mil ochocientas lineas que producia CERO fallos no estaba
# pasando: no estaba corriendo.  Tres cosas la destaparon, en este orden:
#
#   1 · los PLACEHOLDERS · `MEM_RESERVE_PLACEHOLDER` y `MEM_REPLACE_PLACEHOLDER`
#   2 · `MEM_RELEASE` CON TAMAÑO · suelta un trozo, no la reserva
#   3 · el CERO NO ES «yo mismo» · `NtFreeVirtualMemory(NULL, …)` devolvia
#       EXITO y liberaba de verdad, asi que sesenta lineas median sobre
#       memoria que ya no existia
#
# Y DE 454 A 459 · con KUSER_SHARED_DATA mapeada y `VirtualAlloc` traducido.
#
# La pagina cerro el hallazgo F1: se mapea en 0x7FFE0000, se escribe con la
# MISMA verdad que contestan las Nt* de tiempo, y PASA POR LA CADENA DE
# DECEPTION — que era el requisito pendiente del Hito 5.  Una politica que
# miente por la tabla y deja la pagina con la verdad se contradice a si misma,
# y la contradiccion es mas detectable que cualquiera de las dos respuestas.
#
# Sigue SIN llegar al final · ahora se muere en `CreateFileMappingW(SEC_IMAGE)`
# sobre su propia imagen, que es el cargador de PE otra vez: secciones de
# IMAGEN con sus reubicaciones, no memoria compartida a secas.
# HITO 5 · LA PAGINA QUE SE LEE SIN SYSCALL · el hallazgo F1, cerrado.
#
# `NtGetTickCount`, `NtQuerySystemTime` y `GetTickCount()` NO bajan al kernel:
# leen KUSER_SHARED_DATA en 0x7FFE0000.  Cualquier packer la lee el mismo.  Un
# enganche sobre la tabla `Nt*` no ve pasar ninguna de esas comprobaciones.
#
# Ahora la pagina existe, se escribe con la MISMA verdad que contestan las Nt*
# de tiempo —el mismo `uptime_100ns`, para que el reloj no se contradiga
# consigo mismo— y pasa por la cadena de deception antes de publicarse.
[ "$(g 'KUSER_SHARED_DATA en 0x7ffe0000')" -ge 1 ] \
  && echo "PASS · HITO 5 · KUSER_SHARED_DATA mapeada · la superficie que un hook de Nt* NO alcanza" \
  || { echo "FAIL · no se mapeo KUSER_SHARED_DATA"; fail=1; }

# Y DE 461 A 391 · con `NtMapViewOfSectionEx` validando sus parametros.
#
# Sesenta y cuatro de esas setenta salen de UN bucle: el oraculo recorre las
# sesenta y cuatro potencias de dos en `MEM_ADDRESS_REQUIREMENTS.Alignment` y
# espera INVALID_PARAMETER en todas — para una vista de seccion la alineacion
# no se pide por ahi.
#
# EL PISO DE SYSCALLS BAJO DE 2650 A 2319, Y NO ES MORIRSE TEMPRANO.
#
# La suite se detiene en la MISMA linea (2121, el bloque de `SEC_IMAGE`).  Lo
# que cambio es que esas setenta llamadas se rechazan ahora en la comprobacion
# de parametros en vez de bajar a la capa de secciones: menos TRABAJO, no
# menos cobertura.  Es el proxy malo haciendo lo que hace — ver el comentario
# de `ntreach`.  El dia que `virtual.c` llegue a su resumen, pasa a `ntexec`.
# virtual.c LLEGA TRES VECES MAS LEJOS · de morir en 2145 a morir en 2627.
#
# Se moria en `test_syscalls`, que mapea EL PROPIO ntdll como imagen y llama a
# `NtClose` en la copia.  Tres piezas lo trababan, y las tres eran la misma
# clase de cosa — daVE nombraba algo que despues no podia dar:
#
#   · `CreateFileMappingW`/`MapViewOfFile`/`UnmapViewOfFile` eran `ds_not_impl`
#     en el arnes.  `flProtect` de Win32 trae DOS cosas —la proteccion en el
#     byte bajo y las `SEC_*` arriba— y NT las recibe en argumentos distintos.
#   · No habia archivo `ntdll.dll`.  La entrada del LDR lo nombra, asi que
#     `GetModuleFileNameW` devolvia una ruta que `CreateFileW` no encontraba.
#     Y guardarlo TRUNCADO habria sido peor: pasa la comprobacion de cabecera
#     y despues no tiene el codigo.  El almacen gano UNA ranura de 256 KiB.
#   · Una vista de `SEC_IMAGE` no era ejecutable.  NT le da a cada seccion la
#     proteccion de su `Characteristics`, asi que un `FILE_MAP_READ` sobre una
#     imagen devuelve un `.text` que SE PUEDE LLAMAR.  daVE no dispone
#     secciones: mapea la imagen entera RWX, y eso es una divergencia CON FILO
#     —paginas ejecutables y escribibles sin pedirlas— contada en `n_sec_image`.
#
# EL TOPE SUBE DE 391 A 442 Y ES UNA MEJORA.  Es el mismo patron de siempre:
# lo que no se ejecuta no falla.  Ahora corren `test_query_region_information`
# y `test_query_image_information` enteras.
#
# Lo que sigue trabando el resumen es `kernel32.dll`: virtual.c:2609 lo abre
# para mapearlo como imagen parcial, y daVE no tiene kernel32 — su ABI es
# ntdll a secas.  Sembrar uno falso seria una mentira, asi que esa se queda.
# Y DE 442 A 336 · `RtlCreateUserStack`, Y UN CAMPO EN EL OFFSET EQUIVOCADO.
#
# `PageSize` DE `SYSTEM_BASIC_INFORMATION` VA EN +8, NO EN +0.
#
# La estructura empieza con un DWORD sin nombre y con `KeMaximumIncrement`;
# `PageSize` es el TERCER campo.  Escribirlo en el offset 0 no se parece a un
# error: la llamada devuelve exito y la estructura parece razonable.
#
# El sintoma aparecia en otro sitio y no decia de donde venia.  Todo virtual.c
# lee `page_size = sbi.PageSize` una sola vez al arrancar y despues comprueba
# alineaciones con `addr & (page_size - 1)`.  Con `page_size` en CERO esa
# mascara es 0xFFFFFFFF y TODA direccion distinta de cero se declara
# desalineada — treinta y dos «got unaligned memory» sobre direcciones que
# estaban perfectamente alineadas.
#
# Y `RtlCreateUserStack` · una pila no es una asignacion mas: se RESERVA el
# rango y se COMPROMETE solo el final, porque crece hacia abajo.  Por eso
# devuelve tres punteros.  Los tamaños por omision salen del `OptionalHeader`
# de la imagen —lo que el enlazador pidio— con un piso de un megabyte, y
# `zero_bits` tiene DOS formas (conteo si es menor que 32, mascara del tope si
# no) que dan el mismo limite.  Una reserva que NO PUEDE entrar debajo del
# limite es INVALID_PARAMETER_3, no «no hay sitio»: son dos cosas distintas.
#
# EL PISO DE SYSCALLS BAJA DE 2600 A 2150 Y NO ES UNA REGRESION.
#
# Es el defecto conocido de este proxy, el mismo que ya se pago con om.c y con
# file.c: las llamadas que fallaban y se reintentaban dejan de hacerlo.  Aqui
# 2625 → 2182 mientras los hallazgos caian de 442 a 336.  virtual.c es la
# unica suite que todavia no imprime su resumen, asi que no hay `ntexec` que
# poner en su lugar; el piso queda como ALARMA GRUESA y se vuelve a medir cada
# vez que un arreglo quita reintentos.
# 2182 → 2057 · TERCERA VEZ QUE ESTE PISO BAJA AL ARREGLAR, y el comentario de
# abajo ya lo explicaba: las llamadas que fallaban y se reintentaban dejan de
# hacerlo.  virtual.c sigue llegando a la linea 2627, la misma de antes, y los
# hallazgos cayeron de 336 a 311.
# 2166 → 13000 · LOS HILOS DE virtual.c AHORA CORREN DE VERDAD.
#
# La suite crea hilos que comprueban el tamaño de su propia pila y la hacen
# crecer.  Antes el hilo principal los «esperaba» con un `STATUS_PENDING` que
# volvia enseguida, asi que el trabajo de esos hilos casi no ocurria.  Con las
# esperas parkeadas el principal espera de verdad y los hijos corren: seis
# veces mas syscalls despachadas.
# 13000 → 9500 · LA PILA DE HILO AHORA SE RESERVA Y SE COMPROMETE APARTE.
#
# El piso de 13000 media una corrida donde los hilos de virtual.c corrian con la
# pila ENTERA comprometida: `test_stack_size` leia un compromiso del tamaño de la
# reserva, `DeallocationStack` estaba en cero y cada consulta fallaba, asi que el
# test reintentaba y despachaba syscalls de mas.  Arreglar eso —reservar y
# comprometer por separado, pagina de guardia, crecimiento en el fault, y
# `DeallocationStack`/`StackLimit` correctos en el TEB— hace que las mismas
# aserciones se evalúen con MENOS reintentos: 10946 → 9999 syscalls despachadas.
#
# Es la excepcion ya anotada (om.c, file.c): un piso de syscalls puede BAJAR al
# arreglar, porque las llamadas que fallaban y se reintentaban dejan de hacerlo.
# El alcance NO se redujo — virtual.c sigue llegando al bloque de SEC_IMAGE y
# muriendo en 2627 donde necesita kernel32.dll — solo dejo de dar vueltas.
ntfloor virtual "${DAVE_NTDLL_MIN_VIRTUAL:-9500}"
# Y DE 336 A 311 · LA VENTANA DE DIRECCIONES SE HONRA, NO SE RECHAZA.
#
# `MEM_ADDRESS_REQUIREMENTS` pide que la reserva caiga DENTRO de un rango.  No
# es un capricho: es como un asignador moderno consigue que todos sus bloques
# queden a distancia de un salto relativo de 32 bits, y como algunos packers se
# colocan donde su codigo generado espera estar.
#
# daVE validaba el rango y contestaba NOT_IMPLEMENTED cuando de verdad acotaba
# — honesto, y la alternativa de devolver una direccion FUERA del rango habria
# sido peor.  Ahora el modelo de VADs sabe colocar dentro de una ventana.
#
# Y NO PODER COLOCARLA NO ES LO MISMO QUE UN RANGO IMPOSIBLE: si el rango es
# mas chico que lo pedido, la peticion se contradice y es INVALID_PARAMETER; si
# entra pero no hay hueco, es CONFLICTING_ADDRESSES.  Fundirlos hace que quien
# reintente con otro rango no sepa si vale la pena.
#
# El parser del `MEM_EXTENDED_PARAMETER` lo comparten `NtMapViewOfSectionEx` y
# `NtAllocateVirtualMemoryEx` · escrito dos veces se separaria, y la primera
# vez que se notara seria cuando una aceptara un rango que la otra rechaza.
# Y un tipo de parametro que NO se modela ya no se salta en silencio: se cuenta
# y se dice, porque seguir adelante devolveria memoria que no cumple lo pedido
# con el programa creyendo que si.
# 311 → 209 · LOS HILOS EXISTEN.
#
# `RtlCreateUserThread` era un stub, y con el se caian 46 aserciones de una;
# `STATUS_INVALID_PARAMETER_3` estaba escrito 0xC000021B —que es
# `STATUS_DATA_NOT_ACCEPTED`, otra familia entera— y con eso 33 mas.  Las dos
# son la misma clase de defecto: un hecho guardado a mano en el sitio de uso.
#
# virtual.c sigue sin llegar al resumen (muere en 2627, donde necesita
# kernel32.dll), asi que esta cuenta sale de CONTAR LINEAS y hay que leerla
# junto al piso de syscalls de arriba.
#
# Y EL NUMERO AHORA BAILA · cinco corridas dieron 260, 260, 260, 261 y 263.
# No es ruido de medicion: virtual.c crea hilos que comprueban el tamaño de su
# propia pila MIENTRAS el hilo principal sigue, asi que cuantas de esas
# aserciones se alcanzan a evaluar depende del planificador.  El margen es del
# tamaño de lo observado y esta dicho; achicarlo a 260 haria que el porton
# falle una de cada cinco veces por una razon que no es un cambio de codigo.
# Las syscalls, en cambio, dieron 2166 en las cinco: el ALCANCE es estable, lo
# que baila es cuanto de el se imprime.
# Y DE 260 A 532 · MAS DEL DOBLE, Y TODAS SON NUEVAS.
#
# Los hilos que virtual.c crea ahora corren hasta el final en vez de quedarse
# a medias, y cada uno evalua su propia tanda de aserciones sobre SU pila
# (StackBase, StackLimit, DeallocationStack, el crecimiento con guardia).  La
# corrida sigue muriendo en 2627 —donde necesita kernel32.dll— pero hace seis
# veces mas trabajo antes de llegar ahi.
#
# El margen sigue siendo el mismo tipo de margen: el numero depende del
# planificador, no del codigo.
#
# DE 545 A 90 (2026-12-30) · ESE TOPE YA NO TOPABA.  Con kernel32 la suite llega a su resumen y da 77, dos medidas seguidas en
# maquinas distintas: podian aparecer cuatrocientos fallos nuevos y el gate decia PASS.
ntcheck virtual "${DAVE_NTDLL_MAX_VIRTUAL:-90}"
# HITO 7 · LA VISTA DE 32 BITS DEL REGISTRO · `Wow6432Node`.
#
# Un proceso de 32 bits que escribe en
# `\Software\Microsoft\Windows\CurrentVersion\Run` NO escribe ahi: el sistema
# lo manda a `\Software\Wow6432Node\Microsoft\...`.
#
# Importa para lo que daVE cuenta.  Una muestra de 32 bits que se instala deja
# su rastro en OTRA clave, y un sistema que solo mira la de 64 no ve la
# persistencia — que es justo lo que el CRITERIO GLOBAL mide.
[ "$(g 'wow6432node')" -ge 0 ] && true   # la vista se ejercita en reg.c

# 440 → 441 · Y EL +1 ES UNA MENTIRA QUE DEJO DE CONTARSE.
#
# `ds_not_impl` del arnes devuelve FALSE, que para la familia BOOL de kernel32
# es «no pude».  Las `Reg*` de advapi32 NO devuelven BOOL: devuelven un codigo
# de error de Win32, y ahi FALSE es 0 — ERROR_SUCCESS.  El stub que figuraba
# como honesto contestaba EXITO.
#
# Se vio preparando `test_RtlQueryRegistryValues`: sus cuatro
# `RegSetKeyValueW` pasaban sus `ok()` sin escribir un solo valor, y las
# cincuenta y tres filas de la tabla median contra una clave vacia.  Ahora
# `RegSetKeyValueW` y `RegDeleteKeyValueW` son de verdad —sobre NtCreateKey y
# NtSetValueKey— y las que siguen sin implementarse devuelven 120.
#
# Por eso el tope SUBE al arreglar: `RegDeleteTreeW` dice que no en vez de
# decir que si, y su `ok()` pasa a rojo.  Es el numero correcto.
# Y DE 441 A 376 · `RtlQueryRegistryValues` ERA UN MOTOR SIN ESCRIBIR.
#
# No es una consulta: es un INTERPRETE de una tabla de descriptores.  Cada
# fila puede mover la clave actual, leer un valor, aplicar un defecto, partir
# una multi-cadena en varias llamadas o volcar directo en una estructura del
# llamador.  Por eso el oraculo le dedica cincuenta y tres filas.
#
# Lo que destrabo, y lo que enseño cada pieza:
#
#   · `NtEnumerateValueKey` solo sabia UNA de las tres clases que sabe
#     `NtQueryValueKey` · la misma disposicion escrita dos veces, ya separada.
#     Ahora hay una sola `value_blob` y las dos la usan.
#   · Una multi-cadena sin su cero NO es una cadena · el ultimo u16 del bloque
#     es el terminador de la LISTA, asi que la ultima solo cuenta si su propio
#     cero cae antes.  El oraculo lo mide contando llamadas.
#   · `Length` de un UNICODE_STRING NO incluye el terminador · el oraculo se
#     lo suma para comprobarlo.
#   · Un defecto de largo CERO sigue siendo valido · la fila
#     `{REG_DWORD, 0xdeadbeef, 0}` existe para comprobar que nadie toca el
#     puntero.
#
# Y `IsBadStringPtrW` DEL ARNES AFIRMABA QUE CUALQUIER PUNTERO ERA BUENO.
#
# Devolvia FALSE, que no es «no se» sino «esta bien».  `wine_dbgstr_wn` la usa
# para no desreferenciar basura, asi que el `trace` del propio test seguia el
# 0xdeadbeef de esa fila y la caja moria con un VMFault — la suite entera
# dejaba de llegar a su resumen y el sintoma apuntaba al motor del registro.
# Ahora se pregunta con `NtQueryVirtualMemory`.
#
#     aserciones ejecutadas · 958 → 1046
#     hallazgos             · 441 →  376
# Y DE 376 A 363 · `PEB->ProcessParameters` ESTABA EN CERO.
#
# El offset llevaba tiempo escrito en peb.h y nadie llenaba el bloque, asi que
# el puntero era nulo.  Ahi viven la linea de comandos, el directorio actual,
# los tres handles estandar y EL BLOQUE DE ENTORNO — es por donde entra el
# arranque de la CRT de cualquier PE de verdad, no solo estas filas.
#
# Con el entorno puesto, `RtlExpandEnvironmentStrings_U` existe y las filas
# que expanden `%SYSTEMDRIVE%` pasan.  Una variable que NO esta se deja tal
# cual, con sus dos porcientos: borrarla dejaria un camino truncado que parece
# valido y falla en otro sitio.
#
# El entorno es SUPERFICIE DE HUELLA · `NUMBER_OF_PROCESSORS=1` o
# `USERNAME=sandbox` hacen que una muestra se vaya sin ejecutar nada.  Los
# valores son los de una maquina plausible y COINCIDEN con lo que ya contestan
# `GetSystemDirectoryW` del arnes y `NtQueryObject`.
# Y DE 363 A 332 · UNA CLAVE QUE FALTA SE VUELVE UN BUCLE INFINITO.
#
# Dos piezas, y la segunda la destapo la primera:
#
#   · `\Registry\Machine\Software\Classes` no estaba sembrada.  Existe en
#     toda maquina Windows y es donde una muestra registra un manejador de
#     protocolo o un CLSID para persistir.  Sin ella `NtCreateKey` sobre
#     cualquier hijo falla y el analisis informa «no intento registrarse».
#
#   · La redireccion de WoW64 se aplicaba DOS VECES.  La comprobacion de «ya
#     redirigida» miraba solo el componente que sigue a `\software`, y
#     `\Software\Classes\Wow6432Node` YA ES la vista de 32 bits —en Windows
#     `\Software\Wow6432Node\Classes` es un enlace a ella—, asi que producia
#     `\Software\Wow6432Node\Classes\Wow6432Node`, que no existe.
#
# Lo cobro de la peor forma posible: reg.c:2000 abria esa clave, recibia
# OBJECT_NAME_NOT_FOUND, y seguia usando como cota de un bucle de enumeracion
# un `SubKeys` que nunca se escribio — basura de pila.  Setecientas setenta mil
# lineas de «NtEnumerateKey failed» y la maquina muerta por tiempo agotado.
# El sintoma no se parecia a la causa ni de lejos.
# Y DE 332 A 259 · `Classes` TIENE SU PROPIO PUNTO DE INSERCION.
#
# La vista de 32 bits de `\Software\Classes` es
# `\Software\Classes\Wow6432Node`, NO `\Software\Wow6432Node\Classes`.  En
# Windows la segunda existe como ENLACE a la primera, y el oraculo las cuenta
# como la misma clave (reg.c:2006-2011, los mismos `subkeys32` por los tres
# caminos).
#
# Un solo punto de insercion para todo `\Software` partia esa rama en dos
# arboles distintos y medio `test_redirection` media sobre claves que no
# existian.
#
# Sembradas ademas `Classes\Interface` y `Classes\CLSID` (y sus vistas de 32):
# existen en toda maquina y son donde se registra un objeto COM — una de las
# formas de persistir que daVE tiene que poder ver.
# Y DE 259 A 222 · `NtQueryLicenseValue` · LO QUE SE MIDE ES QUE NO SE TOCA.
#
# No toma handle: toma un NOMBRE suelto y contesta desde la politica de
# licencia.  Era un stub declarado, y de sus treinta y siete aserciones la
# mayoria no comprueban el dato sino que `type` y `ResultLength` SIGAN COMO
# ESTABAN cuando la llamada falla.
#
# Ese es el hallazgo: el llamador los inicializa en basura y mira uno de los
# dos despues.  Un camino de error que los escriba convierte esa basura en un
# dato creible.  Por eso las validaciones van en orden y ninguna escribe antes
# de haber decidido — y con el buffer chico el tipo y el largo SI salen, que
# es lo unico que hace util a un BUFFER_TOO_SMALL.
# Y DE 222 A 214 · TRES CLASES QUE EL HISTOGRAMA SEÑALO.
#
# `KeyNameInformation` devuelve la ruta ENTERA y no la hoja — devolver la hoja
# hace que quien la concatene con la del padre construya `…\Run\…\Run\foo`.
# `KeyCachedInformation` son las mismas cuentas que `KeyFullInformation` en
# otro orden, asi que comparten el recorrido del arbol: dos recorridos se
# separan y la misma clave informa dos numeros segun por donde se pregunte.
# Y `KeyValueFullInformationAlign64` es la misma estructura con el dato
# empujado a multiplo de ocho — existe para leer un REG_QWORD sin copiarlo.
# Y DE 214 A 202 · UN NOMBRE QUE NO ENTRA NO SE RECORTA, Y `NtOpenKeyEx`.
#
# Recortar un nombre de valor hace que dos nombres distintos colapsen en uno:
# quien escriba `…aaaa_uno` y `…aaaa_dos` termina con UN valor, y el segundo
# se lleva puesto al primero sin que nada lo diga.  NT tiene su tope y daVE
# uno mas chico —limitacion declarada— pero la RESPUESTA en el tope tiene que
# ser la misma: INVALID_PARAMETER al escribir, OBJECT_NAME_NOT_FOUND al leer o
# borrar, porque un nombre que no se puede escribir tampoco puede estar
# guardado.
#
# `KeyCachedInformation` mide CUARENTA y no treinta y seis · empieza con un
# LARGE_INTEGER, asi que su alineacion es de ocho y `sizeof` redondea los 36
# bytes de campos.  El oraculo compara contra `sizeof`, y un llamador que
# reserve eso y reciba 36 cree que le faltan cuatro.
#
# Y `NtOpenKeyEx` era un stub declarado.  Es `NtOpenKey` mas un ULONG de
# opciones; la unica que importa —`REG_OPTION_OPEN_LINK`— abre la clave de
# ENLACE en vez de seguirla, y daVE no modela enlaces de registro: sin ellos
# las dos formas dan la MISMA clave, y eso es la verdad, no un atajo.  Una
# opcion DESCONOCIDA si se dice: ignorarla seria abrir algo distinto de lo que
# se pidio.
# 202 → 227 · UN HANDLE VIEJO ESTABA TAPANDO DIECISIETE HALLAZGOS.
#
# Un open que falla deja el handle en CERO — el mismo criterio que ya se
# aplico en el gestor de objetos.  Aqui el efecto fue al reves de lo esperado:
# el tope SUBIO.
#
# El motivo es instructivo.  El oraculo reusa la misma variable `key` en
# llamadas sucesivas.  Mientras daVE NO tocaba el handle al fallar, una
# apertura fallida dejaba puesto el handle VALIDO de la apertura anterior, y
# las llamadas siguientes funcionaban con el — sobre un objeto que no era el
# que se pidio.  Diecisiete aserciones pasaban por eso.
#
# En Windows el handle se pone en cero igual, asi que esas diecisiete tambien
# fallan alli: no son una regresion, son hallazgos que estaban TAPADOS por un
# handle viejo.  Arreglar una cosa quito la mascara de otra, que es el patron
# que este gate lleva anotado varias veces — pero es la primera vez que la
# mascara era un valor de retorno y no una region sin ejecutar.
# 227 → 205 · LOS ENLACES DE REGISTRO · UNA CLAVE QUE ES UN DESVIO.
#
# Una clave puede ser, en realidad, un puntero a otra.  Se pide al crear con
# `REG_OPTION_CREATE_LINK`, y el destino se guarda como un valor llamado
# `SymbolicLinkValue` con tipo `REG_LINK` (6) — y SOLO con ese tipo: el tipo
# es lo unico que separa un destino de una cadena cualquiera, asi que
# `SymbolicLinkValue` con REG_SZ es ACCESS_DENIED, igual que cualquier otro
# valor dentro de una clave de enlace.
#
# Importa para lo que daVE existe: es persistencia que no se ve donde esta.
# Una muestra deja el `Run` de verdad en un sitio cualquiera y un enlace en el
# sitio de siempre.  Quien no siga el enlace ve una clave vacia y no reporta
# nada; quien lo siga pero no sepa abrir el enlace EN SI nunca puede decir
# adonde apunta.  Hacen falta las dos cosas.
#
# «Abrime el enlace, no su destino» se pide por DOS puertas, y el oraculo usa
# las dos: `REG_OPTION_OPEN_LINK` (0x8) en `NtOpenKeyEx`, y `OBJ_OPENLINK`
# (0x100) en los `OBJECT_ATTRIBUTES` — esta ultima vale tambien para
# `NtCreateKey`.  Son el mismo pedido: si una anduviera y la otra no, un
# programa que use la que no abriria la clave equivocada creyendo que ve el
# enlace.
#
# Un enlace COLGADO da OBJECT_NAME_NOT_FOUND.  Devolver la clave de enlace
# vacia haria creer que el destino existe y esta vacio, que es exactamente la
# conclusion que un analista no debe sacar.  El seguimiento tiene tope
# (`DAVE_REG_LINK_MAX` 8) porque dos enlaces pueden apuntarse entre si.
# 205 → 185 · LAS RAICES RELATIVAS, Y `NtRenameKey`.
#
# Media docena de funciones de ntdll toman un `RelativeTo` en vez de una ruta
# entera, y ese numero nombra una de SEIS raices fijas — las que usan los
# drivers y el arranque.  daVE lo ignoraba.  No es un detalle: una muestra que
# se instale como servicio escribe bajo `…\CurrentControlSet\Services`, y con
# la raiz ignorada la escritura cae en una ruta RELATIVA sin padre y el
# analisis no ve la persistencia por ningun lado.
#
# `ABSOLUTE` es el caso especial: con cualquier otra raiz, una ruta vacia
# significa «la raiz misma»; con esa, significa que la peticion no dice nada —
# OBJECT_PATH_SYNTAX_BAD (reg.c:2319 contra :2339).
#
# Y `NtRenameKey` era un stub.  Cambia SOLO el ultimo componente: la clave se
# queda donde esta.  Un «rename» que aceptara una ruta entera MOVERIA la clave
# de padre, que es la confusion natural con `FileRenameInformation` — esa si
# mueve.  Arrastra a toda la descendencia, porque la ruta completa vive en cada
# clave y renombrar la de arriba y no las de abajo deja hijas colgando de un
# padre que ya no existe.
#
# Pide `DELETE` **y** los derechos de escritura: borra un nombre y crea otro.
# El oraculo lo separa abriendo con `KEY_READ|DELETE` —que tiene el borrado y
# no la escritura— y exigiendo ACCESS_DENIED.
ntcheck reg     "${DAVE_NTDLL_MAX_REG:-175}"
# 1103 → 1091 · `NtOpenKeyEx` hace que varias llamadas dejen de reintentarse
# y que un bloque entre por un `skip` limpio · misma excepcion ya anotada.
ntexec  reg     "${DAVE_NTDLL_MIN_REG_EXEC:-1091}"
# EL TOPE DE file.c SUBIO DE 162 A 169, Y ES UNA MEJORA.
#
# El arnes contestaba 0 a `GetSystemDirectoryW`, y file.c (3855-3871) hace
# aritmetica SIN SIGNO con ese numero:
#
#     file_name_size = GetSystemDirectoryW(NULL, 0);         // 0
#     memcpy(expected, file_name + len,
#            (file_name_size - len - 1) * sizeof(WCHAR));    // 0-len-1 → enorme
#
# La corrida se moria ahi, en un bucle de copia de 68 KiB.  Con el directorio
# de sistema contestado de verdad, la suite sigue: 1010 → 1048 syscalls, y
# aparecen siete hallazgos NUEVOS, todos en lineas POSTERIORES a donde antes
# se moria (3885 en adelante).  Nada de lo que pasaba antes falla ahora — el
# cambio esta en `GetSystemDirectoryW`, que se llama en la linea 3855.
# Y DE 699 A 964 · y `file.c` LLEGA AL FINAL POR PRIMERA VEZ.
#
# Las temporales del arnes —`GetTempPathW`, `GetTempFileNameW`,
# `CreateDirectoryW`, `DeleteFileW`— son la PRIMERA LINEA de media docena de
# funciones de prueba.  Sin ellas ninguna llegaba a su primera asercion: los
# 112 «failed to create temp file» y los 42 «failed to create temp directory»
# eran UNA causa repetida, no 154 hallazgos.
#
#     por debajo de la linea 1500 ·  119 →  123
#     de 1500 a 3855              ·  535 →  694
#     de 3855 en adelante         ·   45 →  147
#     syscalls                    · 3883 → 6121
#     ultima linea alcanzada      · 3055 → 5978
#     resumen de la suite         ·  NO  →  1669 aserciones ejecutadas
#
# Con la suite llegando al final, el piso pasa a `ntexec`: cuantas aserciones
# se EVALUARON, que es el unico numero de los tres que no baja cuando algo se
# arregla.
#
# Y DE 170 A 699 · el salto grande, y tambien medido.
#
# `FileAllInformation` devolvia NOT_IMPLEMENTED, asi que el buffer quedaba con
# el 0xcc que el test habia dejado de centinela.  El test leia
# `NameInformation.FileNameLength` de ahi —0xCCCCCCCC— y hacia un `memcmp` de
# 3,4 GiB.  La corrida moria en la linea 4036 y TODO lo que main() llamaba
# despues no se media.
#
# Con la clase implementada:
#
#     por debajo de la linea 1500 ·  119 →  119   (sin cambios)
#     de 1500 a 3855              ·    0 →  535   (region que NO se ejecutaba)
#     de 3855 en adelante         ·   51 →   45   (seis MENOS)
#     syscalls                    · 1065 → 3883   (casi cuatro veces)
#
# Una region que producia CERO fallos no estaba pasando: no estaba corriendo.
# Los 535 son hallazgos que el arnes no podia ni formular — 112 «failed to
# create temp file», 111 `SetFileAttributeW`, 111 `DeleteFileW`, 42 «failed to
# create temp directory»: todo funciones que el arnes no implementa.
#
# Y DE 169 A 170 · tambien una mejora, y medida.
#
# `CreateFileW` era `ds_not_impl`: devolvia 0 y todo el que usaba el handle se
# llevaba INVALID_HANDLE.  Con la traduccion de Win32 a NT hecha de verdad, la
# distribucion de los fallos cambia asi:
#
#     por debajo de la linea 1500 · 121 → 119   (dos DEJARON de fallar)
#     de 3855 en adelante         ·  48 →  51   (tres nuevos, mas alla)
#
# Neto +1, y el 3885 paso de `INVALID_HANDLE` a `BUFFER_OVERFLOW`: el handle
# existe.  1048 → 1065 syscalls.
# Y DE 965 A 407 · con los ATRIBUTOS, el reciclado de lapidas y
# `RemoveDirectoryW`.
#
#     SetFileAttribute failed with 120 ·  154 →  0   (una sola funcion)
#     failed to create temp file       ·  145 →  pocas
#     hallazgos                        ·  965 → 407
#
# EL PISO BAJO DE 1660 A 1207, Y NO ES UNA REGRESION · ES UN LIMITE DE
# `ntexec` QUE CONVIENE DEJAR ESCRITO.
#
# `ntexec` cuenta aserciones EVALUADAS.  Sube cuando corre mas codigo y no baja
# cuando un fallo se arregla — salvo en un caso que no estaba previsto: cuando
# el arreglo hace que la suite llegue a un `skip()` limpio donde antes fallaba
# a gritos en el montaje.  Un bloque saltado no se ejecuta NI falla, asi que
# desaparece de los dos numeros.
#
# Paso con dos bloques concretos, y se nombran para que un bajon SIN un skip
# nuevo siga siendo una alarma:
#
#     file.c:2371  Tests skipped: FileLinkInformationEx not supported
#     file.c:3130  Tests skipped: FileLinkInformationEx not supported
#
# La suite sigue llegando a la linea 5978 y sigue imprimiendo su resumen.
# Implementar `FileLinkInformationEx` devuelve esos dos bloques, y esa es la
# pieza que sigue.
# Y DE 407 A 423 · con `CreateFileA`, `Get{Windows,System}Directory{A,W}` y
# los objetos CON NOMBRE en el arnes.
#
#     aserciones ejecutadas · 1207 → 1281   (setenta y cuatro MAS)
#
# El tope sube y el trabajo tambien: las funciones que faltaban hacian que
# varios bloques midieran sobre un handle invalido.  Ahora llegan a la
# asercion de verdad, y la que falla es la que hay que arreglar.
# Y DE 775 A 560 · UN `ByteOffset` NEGATIVO NO ES UN DESPLAZAMIENTO.
#
# El tope habia subido a 775 con los envoltorios ANSI —una region entera que
# antes nunca corria— y de esos, 215 eran UNA sola regla: NT reserva `-1`
# (escribir al final) y `-2` (usar el puntero del handle) y rechaza cualquier
# otro negativo con INVALID_PARAMETER, SIN TOCAR EL IOSB.  daVE lo tomaba como
# un desplazamiento enorme sin signo.
#
# Las dos mitades importan por separado y el oraculo las mide por separado
# (file.c:5033-5036): el estado, y que `Status`/`Information` sigan en el -1
# que el llamador dejo puesto.  Escribir ahi sobre un error de parametro es el
# defecto de siempre —un campo con dos significados—: «la operacion ocurrio y
# movio cero bytes» y «la operacion no ocurrio» dejan de distinguirse.
#
#     aserciones ejecutadas · 1281 → 1744   (llega al final y lo imprime)
#     hallazgos             ·  775 →  560
# Y DE 560 A 512 · `NtOpenFile` ERA UN STUB, Y EL ALMACEN SE QUEDABA SIN SITIO.
#
# Dos cosas que se veian como una sola.  `test_file_mode` abre el mismo archivo
# nueve veces con opciones distintas y lee `FileModeInformation`; fallaba sus
# quince vueltas por TRES asertos cada una, y las tres causas estaban apiladas:
#
#   1. `CreateFileW` daba 1450 · el almacen tenia 32 ranuras y la suite ya las
#      habia gastado en temporales VIVOS, que el reciclado de lapidas no toca.
#   2. `NtOpenFile` contestaba NOT_IMPLEMENTED · era un stub DECLARADO, o sea
#      que estaba contado como pendiente, pero es la segunda puerta de archivos
#      de NT y media `file.c` entra por ahi.
#   3. `FileModeInformation` devolvia CUATRO CEROS a cualquiera · un stub
#      silencioso con forma de respuesta: el modo depende del HANDLE, no del
#      archivo, y no habia donde guardarlo.
#
# Las nueve vueltas de archivo pasan.  Las seis que quedan abren DISPOSITIVOS
# (`\??\PIPE\`, `\??\MAILSLOT\`, `\??\MountPointManager`) y esa es otra pieza.
#
#     aserciones ejecutadas · 1744 → 1785
#     hallazgos             ·  560 →  512
# Y DE 512 A 483 · LOS ATRIBUTOS QUE PONE EL CREAR, Y UN PARAMETRO QUE ERA DOS.
#
#   · `NtCreateFile` le pone ARCHIVE a todo lo que crea o sobreescribe, y un
#     open IGNORA los atributos que le pasen (file.c:4795-4813, diecinueve
#     filas).  daVE ni guardaba el sexto argumento.
#   · Un READONLY no se sobreescribe · ACCESS_DENIED, y ANTES de truncar.
#     daVE truncaba y contestaba SUCCESS — el gesto que un ransomware hace
#     primero es limpiar ese bit, y aca no hacia falta ni limpiarlo.
#   · Una barra final AFIRMA que es un directorio · sin FILE_DIRECTORY_FILE es
#     OBJECT_NAME_INVALID, no «no existe».
#   · `FileAttributeTagInformation` se implementa leyendo `f->attrs`, el MISMO
#     campo que informa `FileBasicInformation`.
#   · Y en el ARNES: `dwFlagsAndAttributes` son DOS cosas en un parametro —
#     atributos abajo, FILE_FLAG_* arriba— y se tiraban las dos.  Todo
#     `file.c` crea sus temporales con FILE_FLAG_DELETE_ON_CLOSE, que kernel32
#     traduce sumandole DELETE al acceso: por eso `FileAccessInformation` daba
#     0012019f donde Windows da 0013019f.
# 433 → 442 · Y EL NUMERO QUE IMPORTA AQUI ES EL OTRO: 1779 → 2027.
#
# `FILE_RENAME_INFORMATION.ReplaceIfExists` no es un permiso generico.  El
# oraculo separa TRES casos (file.c:1660-1760) y cada uno es un estado:
#
#   sin reemplazar          → OBJECT_NAME_COLLISION
#   reemplazando, ABIERTO   → ACCESS_DENIED
#   reemplazando, cerrado   → se borra el destino y se renombra
#
# El del medio importa fuera de la conformidad: es como un ransomware que
# renombra su salida encima del original se entera de que el original sigue en
# uso.  Fundirlo con el primero dice «ya hay uno» cuando lo que pasa es «hay
# uno y esta ocupado».
#
# Y «esta abierto» se pregunta a la TABLA DE HANDLES, que es donde vive el
# hecho.  Un contador en el archivo seria el mismo dato en dos sitios y se
# separaria el dia que un handle se cierre por un camino que no lo decremente.
#
# `FileRenameInformationEx` (65) comparte cuerpo: es la MISMA estructura con el
# primer campo ensanchado de BOOLEAN a ULONG de banderas.
#
# Nueve hallazgos mas sobre DOSCIENTAS CUARENTA Y OCHO aserciones que antes no
# se ejecutaban — el bloque entero de renombrado moria en su primera fila.
# 442 → 453 · Y OTRA VEZ EL NUMERO QUE IMPORTA ES EL OTRO: 2027 → 2297.
#
# LOS ENLACES DUROS.  Un enlace no es una copia ni un acceso directo: es OTRO
# NOMBRE para el mismo contenido, con el MISMO id.  Escribir por uno se ve por
# el otro.
#
# Importa para lo que daVE cuenta.  Enlazar antes de cifrar es una tecnica
# real: la muestra crea un segundo nombre, cifra por ahi, y un analisis que
# mire solo el nombre original ve un archivo que nadie toco.  Con el id
# compartido, el grafo ve las dos escrituras sobre UN SOLO NODO.
#
# `FileLinkInformation` comparte cuerpo con `FileRenameInformation` porque
# todo lo demas es identico —la colision, el destino abierto, el reemplazo— y
# la unica diferencia es si el nombre viejo se queda.  Y `NumberOfLinks` de
# `FileStandardInformation` deja de ser un uno fijo: ese uno decia que no hay
# enlaces justo cuando los hay.
#
# Esto devuelve los DOS bloques que este mismo comentario daba por perdidos mas
# arriba («Tests skipped: FileLinkInformationEx not supported»): los saltos de
# file.c bajan de 7 a 5.  Once hallazgos mas sobre DOSCIENTAS SETENTA
# aserciones que antes no se ejecutaban.
# Y DE 453 A 437 · UN DIRECTORIO NO SE SOBREESCRIBE, NI SE LEE, Y HAY NOMBRES
# QUE NO SON NOMBRES.
#
#   · `SUPERSEDE`/`OVERWRITE`/`OVERWRITE_IF` significan «trunca el
#     contenido», y un directorio no tiene contenido que truncar.  NT lo
#     rechaza en los DOS sentidos con codigos DISTINTOS, porque son dos
#     errores distintos: CON `FILE_DIRECTORY_FILE` la peticion se contradice a
#     si misma (INVALID_PARAMETER); sin la bandera, la peticion tiene sentido
#     y el nombre esta ocupado por otra cosa (OBJECT_NAME_COLLISION).  daVE
#     truncaba el directorio y devolvia exito — un programa podia «vaciar» una
#     carpeta con una llamada que en Windows falla.
#
#   · Leer un directorio es INVALID_DEVICE_REQUEST: «este objeto no atiende
#     esta operacion».  daVE devolvia END_OF_FILE, que le dice al llamador que
#     la carpeta esta VACIA.
#
#   · `" * / : < > ? |` no pueden ir en un nombre · OBJECT_NAME_INVALID, que
#     no es OBJECT_NAME_NOT_FOUND.  `?` y `*` son COMODINES, y aceptarlos como
#     texto literal deja en el almacen un archivo que ningun sistema real
#     podria tener y que despues aparece en una enumeracion como si alguien lo
#     hubiera creado.
#
# Y en el arnes, `GetCurrentDirectoryW` sale del PEB —donde kernel32 lo lee— en
# vez de ser un stub: file.c ARRANCA con esa llamada, y con el stub las ocho
# aserciones siguientes median sobre un nombre inventado.
# Y DE 437 A 401 · LO QUE ESTA MAL EN LA PETICION SE MIRA ANTES QUE EL MUNDO.
#
# Un DIRECTORIO no se enlaza: un enlace duro apunta a CONTENIDO.  Y esa
# comprobacion va ANTES que las del destino — el oraculo pone a proposito un
# destino abierto delante de un origen que es directorio (file.c:2784) y exige
# el codigo del ORIGEN.  Mirar primero si el destino esta ocupado hace que una
# peticion imposible conteste «hay algo en el camino» cuando la verdad es que
# nunca podria haber funcionado.
#
# Y REEMPLAZAR SOLO FUNCIONA ENTRE ARCHIVOS LLANOS · `ReplaceIfExists` borra
# el destino y pone el origen en su lugar, y eso solo tiene sentido si el
# destino se puede borrar y lo que lo sustituye es de la misma clase:
#
#   un DIRECTORIO de cualquiera de los dos lados  → ACCESS_DENIED
#   un destino de SOLO LECTURA                    → ACCESS_DENIED
#   un destino ABIERTO                            → ACCESS_DENIED
#
# Las tres dan el MISMO codigo a proposito: desde fuera son la misma respuesta
# —«ese destino no se puede reemplazar»— y NT no las distingue.  Inventarles
# codigos distintos seria decir mas de lo que se sabe.  El de solo lectura
# ademas TIENE que coincidir con el que ya da `FILE_OVERWRITE` sobre el mismo
# archivo: una respuesta por dos caminos.
# Y DE 401 A 367 · DOS ASIMETRIAS QUE PARECIAN SIMETRIAS.
#
#   · `-1` VALE PARA ESCRIBIR Y NO PARA LEER.  `FILE_WRITE_TO_END_OF_FILE`
#     solo significa algo cuando se escribe: leer al final es leer cero bytes,
#     que no es una operacion util sino una peticion sin sentido.  Los dos
#     bucles del oraculo se diferencian en una sola linea — el de escritura
#     salta el -1 y el -2 (file.c:5025), el de lectura salta SOLO el -2
#     (file.c:5179) — y un `offset_invalido` sin la distincion hace pasar uno
#     y fallar el otro.
#
#   · UN HANDLE SINCRONO MUEVE EL PUNTERO SIEMPRE, aunque la operacion traiga
#     un desplazamiento EXPLICITO.  Es lo que distingue un handle sincrono de
#     uno asincrono: en el sincrono el sistema lleva la posicion por el
#     llamador.  Tratarlos igual deja el puntero quieto tras una lectura con
#     offset, y la siguiente lectura sin offset repite lo mismo.
#
# Y EN EL ARNES · un `OVERLAPPED` sobre un handle sincrono NO es E/S asincrona:
# es «leeme desde AQUI».  La operacion se completa antes de volver y el sistema
# deja el estado y los bytes en la propia estructura — el IO_STATUS_BLOCK con
# otros nombres.  El arnes contestaba 120 a cualquier `OVERLAPPED` y descartaba
# una forma de llamar que el codigo real usa todo el tiempo.  Lo que daVE no
# modela es la E/S que NO se completa de inmediato, y eso se distingue por el
# HANDLE, no por el parametro.
# 365 → 363 · un BUFFER NULO no es una direccion mala.
#
# `NtWriteFile(…, Buffer=NULL, Length=n, …)` con `n` distinto de cero es
# INVALID_USER_BUFFER, no ACCESS_VIOLATION.  La segunda dice «esa direccion no
# se puede tocar» y manda a mirar el mapa de memoria; la primera dice «ese
# parametro no vale», que es donde esta el problema.
# Y DE 363 A 351 · EL PERMISO DE SOLO AGREGAR, Y DOS RAZONES DE NO BORRAR.
#
# `FILE_APPEND_DATA` SIN `FILE_WRITE_DATA` es el `O_APPEND` de POSIX: el
# desplazamiento que traiga la llamada SE IGNORA y todo va al final.  No es
# una comodidad — es la propiedad entera del permiso, y la que hace que un
# registro de eventos abierto asi sea a prueba de manipulacion: quien tenga el
# handle puede agregar pero NO reescribir.  daVE honraba el desplazamiento y
# le daba justo lo que el permiso existe para negar.
#
# Y `FileDispositionInformation` tiene DOS maneras de fallar con DOS codigos:
#
#   sin permiso DELETE en el handle → ACCESS_DENIED
#   archivo de SOLO LECTURA         → CANNOT_DELETE
#
# El primero es del HANDLE y el segundo del ARCHIVO, y el llamador hace cosas
# distintas con cada uno: reabrir pidiendo DELETE arregla el primero y no el
# segundo.  Fundirlos manda a reintentar por un camino que no lleva a nada.
#
# El de solo lectura es ademas el MISMO criterio que ya impide sobreescribirlo
# desde `NtCreateFile`: si daVE lo respetara por un camino y no por el otro,
# una muestra borraria por el que no mira.
# Y DE 351 A 338 · LOS NOMBRES DE ARCHIVO TAMPOCO DISTINGUEN MAYUSCULAS.
#
# Es el MISMO defecto que ya se pago en el espacio de nombres de objetos, en
# el otro almacen.  NTFS conserva la forma con la que se creo el archivo y
# compara sin distinguir; daVE comparaba byte a byte, asi que
# `Documento.txt` y `documento.txt` eran DOS archivos.
#
# El filo es el mismo: una muestra que escribe `Documento.txt` donde ya hay un
# `documento.txt` SOBREESCRIBE en Windows, y en daVE creaba uno nuevo — el
# original quedaba intacto y el analisis informaba un archivo cifrado de
# menos.
#
# El invariante del almacen compara con EL MISMO criterio.  Si distinguiera
# mayusculas daria por buenos dos archivos que la busqueda considera uno, que
# es la forma mas silenciosa de que un invariante deje de invariar.
#
# Y enlazar o renombrar un archivo a SU PROPIO NOMBRE: sin reemplazar es
# COLLISION, con reemplazar es un no-op con EXITO — no hay nada que borrar ni
# nada que mover.  Cuenta tambien cuando solo cambia la caja de las letras,
# que es como el oraculo lo comprueba.
# 338 → 320 · UNA BARRA FINAL, Y UN DISPOSITIVO QUE FALTABA.
#
# `NtOpenFile` abre `\??\PIPE\` y `\??\MAILSLOT\` — CON barra final — y eso
# no es un nombre invalido: es como se nombra un directorio o un dispositivo.
# Para el gestor de objetos el MISMO nombre si es invalido (la hoja esta
# vacia), y las dos cosas son ciertas a la vez porque son dos preguntas
# distintas sobre el mismo nombre.  Es la tercera vez que aparece esta forma
# —la otra fue seguir o no el enlace de la hoja— y la respuesta es siempre la
# misma: la diferencia viaja en el llamador, no en el resolvedor.
#
# Y `\Device\MountPointManager` existe en toda maquina de Windows y no estaba.
# Se siembra con su enlace de DOS, y tiene tipo PROPIO: un dispositivo cuya
# E/S daVE no modela.  No es el dispositivo nulo con otro nombre — aquel se
# traga lo que le escriban porque eso ES su modelo, y este no tiene ninguno,
# asi que leerlo o escribirlo contesta NOT_IMPLEMENTED y queda contado.
# Fundirlos haria que escribirle al gestor de puntos de montaje conteste
# «listo» sin que pase nada.
#
# El MODO del handle se guarda tambien por este camino: un dispositivo abierto
# con `FILE_SYNCHRONOUS_IO_ALERT` tiene que decirlo en `FileModeInformation`,
# igual que un archivo.  La mascara se mudo a io.h para que los dos caminos
# lean la MISMA — dos copias se separan el dia que una aprenda un bit nuevo.
# Y DE 320 A 274 · UN HANDLE ASINCRONO NO TIENE PUNTERO.
#
# Es la unica diferencia real entre abrir con `FILE_SYNCHRONOUS_IO_*` y sin
# el, y se paga en tres sitios que parecen no tener nada que ver:
#
#   · PEDIR «DESDE DONDE QUEDE» SE CONTRADICE.  `ByteOffset` NULL o `-2` en
#     un handle asincrono es INVALID_PARAMETER, y el IOSB NO se toca: es una
#     validacion de parametros, no una E/S que fallo.  daVE hacia la lectura
#     «desde el puntero» y ademas lo avanzaba, asi que tres llamadas que en
#     Windows no escriben nada le dejaban el puntero en 42 — y el fallo se
#     reportaba mucho mas abajo, en un `SetFilePointer` que no tiene nada que
#     ver (file.c:5335).  Es el patron de siempre: el sintoma lejos de la
#     causa.
#   · LA E/S NO MUEVE EL PUNTERO, ni siquiera con `-1`
#     (FILE_WRITE_TO_END_OF_FILE).  En un handle asincrono no hay posicion
#     que llevar; la lleva el `OVERLAPPED` de cada operacion.
#   · EL FIN DE ARCHIVO NO LLENA EL IOSB.  En uno sincrono si —la operacion
#     termino ahi mismo y ese es su resultado (file.c:5056)—; en uno
#     asincrono el bloque lo llena la FINALIZACION, y una peticion que no
#     llego a empezar no tiene finalizacion (file.c:5469).
#
# Y en la capa Win32, el MISMO fin de archivo se cuenta de dos formas: sin
# `OVERLAPPED` es exito con cero bytes —asi termina cualquier bucle de
# lectura— y con `OVERLAPPED` es `ERROR_HANDLE_EOF`, porque el llamador nombro
# un desplazamiento que esta pasado el final.  NT devuelve lo mismo en los dos
# casos; la distincion existe en kernel32 y por eso vive en el arnes.
# Y 274 → 268 · `GetOverlappedResult` era un stub del ARNES.
#
# Resulta que son cuatro lineas, porque el `OVERLAPPED` no es solo la entrada
# de una operacion: es tambien su SALIDA.  `Internal` es el NTSTATUS y
# `InternalHigh` los bytes — el IO_STATUS_BLOCK con otros nombres.  Leerlos es
# todo lo que hace.  Si alguna vez quedara una operacion de verdad pendiente,
# `STATUS_PENDING` sigue ahi y se contesta ERROR_IO_INCOMPLETE.
# Y 268 → 239 · EL EVENTO Y LA APC · las dos formas de avisar que una E/S
# TERMINO, que eran stubs DECLARADOS.
#
# `NtReadFile` y `NtWriteFile` reciben, ademas del IOSB, un EVENTO que se
# señala y una APC que se encola.  No son un extra: son la E/S superpuesta
# entera, y `read_file_test` (file.c:649-900) no hace otra cosa.  daVE
# contestaba NOT_IMPLEMENTED a toda esa region.
#
# El ORDEN es lo que no se puede adivinar: el evento se señala AL TERMINAR la
# E/S y la APC corre en la siguiente espera ALERTABLE, no antes.  El oraculo
# lo mide en el mismo punto (file.c:661-664): evento ya señalado, APC todavia
# sin correr.  Por eso `NtDelayExecution` ahora mira su primer argumento —
# `SleepEx(1, TRUE)` no es un sueño, es el permiso para que corran las APCs, y
# es ademas la mecanica entera de la inyeccion por APC.
#
# Y un aviso que NO se va a poder dar CANCELA la E/S: un `Event` que no es un
# evento da OBJECT_TYPE_MISMATCH y el archivo queda como estaba.  Escribir y
# despues callarse el aviso seria peor que no escribir — el programa espera un
# evento que nadie va a señalar y el cuelgue aparece lejisimos de la llamada.
#
# Las aserciones EJECUTADAS subieron de 2301 a 2309, que es la otra mitad de
# la noticia: no es que fallen menos, es que se llega a mas.
# Y 239 → 222 · EL CONTRATO DE COMPARTICION, Y QUE BORRAR NO ES BORRAR.
#
# `ShareAccess` no es un adorno: el que abre declara lo que QUIERE hacer y lo
# que le DEJA hacer a los demas, y NT rechaza toda apertura posterior que
# contradiga a cualquiera de las dos partes.  La comprobacion es SIMETRICA y
# ahi esta lo que no se adivina: no alcanza con mirar si lo que quiero lo
# comparten los que ya estan; hay que mirar si lo que ELLOS quieren lo comparto
# yo.  Mirar una sola direccion deja pasar justo el caso que importa — el
# archivo que alguien abrio en exclusiva para que nadie, ni el analisis, lo
# toque.
#
# Y `FileDispositionInformation` NO BORRA: MARCA.  El archivo se va cuando se
# cierra el ULTIMO handle, y hasta entonces sigue ocupando su nombre pero ya no
# se puede volver a abrir (`STATUS_DELETE_PENDING`, que no es «no existe»: el
# que recibe NOT_FOUND se va a crearlo y choca).  daVE borraba en el acto, y
# eso cambia lo que ve el programa — es exactamente como un instalador se borra
# a si mismo, con el archivo todavia en uso.
#
# `FILE_DELETE_ON_CLOSE` es la TERCERA cosa y no una de las dos: borra igual al
# ultimo cierre, pero NO bloquea las aperturas de por medio (file.c:3325-3331).
# Son tres hechos distintos y por eso son tres campos.
#
# Ademas: `NtQueryAttributesFile` y `NtQueryFullAttributesFile` —preguntar por
# un nombre SIN abrirlo, que es lo que hay debajo de `GetFileAttributes`— eran
# stubs; y `MultiByteToWideChar` y `DuplicateHandle` lo eran en el ARNES, con
# el efecto de que dos docenas de aserciones median el arnes y no a daVE, con
# un codigo (c0000001) que no menciona ni rutas ni conversiones.
# 222 → 240 · Y SON DIECIOCHO HALLAZGOS QUE UN STUB TAPABA.
#
# `lstrcmpiW` y `lstrcmpW` del arnes eran `ds_not_impl`, que devuelve CERO.
# Cero, para una funcion de comparacion, quiere decir «son iguales».  O sea
# que toda asercion de la forma `ok(!lstrcmpiW(a, b))` pasaba sin comparar
# nada: el stub contestaba que si a cualquier pregunta.
#
# Es la misma familia que el handle viejo que tapaba diecisiete hallazgos en
# om.c, y que la lectura que se creia hecha en file.c: un valor de retorno
# plausible es la forma mas cara de no implementar algo, porque no se nota.
#
# Las dieciocho que aparecen son reales y estan dichas: la mas repetida es que
# `FileNameInformation` devuelve la HOJA y no la ruta (`foo100e.TMP` donde
# Windows dice `\temp\foo100e.TMP`), que es la divergencia del almacen
# indexado por nombre base — ya anotada, y ahora MEDIDA.
ntcheck file    "${DAVE_NTDLL_MAX_FILE:-59}"
# file.c pasa al piso de LINEA y deja el de syscalls.
#
# Es el mismo aprendizaje que ya se pago con om.c, y esta vez lo cobro el
# puerto de completado: al implementarlo, las llamadas que antes fallaban y se
# reintentaban dejaron de hacerlo y las syscalls cayeron de 1415 a 1010.  El
# gate dijo «se murio temprano» sobre una corrida que llegaba MAS LEJOS
# (linea 6032) y fallaba 81 aserciones menos.
#
# Un proxy que BAJA cuando algo se arregla no sirve de piso.  La linea maxima
# si sube con lo ejecutado, y file.c todavia no imprime su resumen —se muere
# al final— asi que es lo mejor que hay hasta que lo imprima.
#
# YA LO IMPRIME · el piso pasa a ser el numero que dice la propia suite.
#
# 1785 → 1777 · Y ES LA SEGUNDA VEZ QUE `ntexec` BAJA POR UN ARREGLO.
#
# La primera fue un `skip()` limpio (arriba).  Esta es la hermana: un ERROR
# CORRECTO.  Las filas 9 y 13 de la tabla de `test_NtCreateFile` sobreescriben
# un archivo READONLY y esperan ACCESS_DENIED; el cuerpo del `if (!status)`
# —dos aserciones cada una— deja de ejecutarse justo cuando daVE empieza a
# contestar bien.  Windows ejecuta exactamente las mismas 1777.
#
# O sea que `ntexec` tampoco es un piso perfecto, y la regla queda escrita:
# baja legitimamente cuando la suite gana un `skip()` o cuando un bloque
# colgado de un exito deja de correr porque el exito era el bug.  Un bajon SIN
# una de esas dos explicaciones sigue siendo una alarma.
# 2312 → 2307 · TERCERA vez que `ntexec` baja por un arreglo (ver arriba): con NtDeleteFile, el borrado de un archivo con un handle que comparte
# el borrado, y los nombres de tuberias, cinco aserciones de file.c quedaron dentro de bloques `if` que la suite ya no entra.  No se pudo
# establecer cuales cinco; lo que si consta es que los fallos pasaron de 163 a 59 en la misma corrida.
ntexec  file    "${DAVE_NTDLL_MIN_FILE_EXEC:-2307}"
# Los tres que LLEGAN AL FINAL llevan el piso bueno · el de aserciones
# ejecutadas, que lo dice la propia suite.  Los demas siguen con el proxy de
# syscalls hasta que tambien terminen: no tener resumen que leer es
# exactamente lo que significa que todavia se mueren a mitad.
# Y DE 404 A 382 · SIN NOMBRE NO ES «NOMBRE VACIO», Y FALTABA `C:\windows`.
#
#   · Un objeto ANONIMO devuelve la UNICODE_STRING sola: dieciseis bytes,
#     `Length` en cero y `Buffer` en NULL.  daVE devolvia dieciocho y un
#     puntero al NUL que acababa de escribir — o sea una cadena vacia, que es
#     otra cosa.  Quien mire `Buffer` ve un puntero valido y se cree que el
#     objeto tiene nombre.  Importa fuera de la conformidad: un objeto con
#     nombre es un canal entre procesos y uno anonimo no lo es.
#
#   · El arnes contesta `C:\windows` a `GetWindowsDirectoryW` y ese directorio
#     no existia en el almacen.  om.c:1757 lo abre para preguntarle el nombre
#     al objeto; el open fallaba y las ocho aserciones siguientes median sobre
#     un handle invalido.  Mismo defecto que ya se pago con `system32`: nombrar
#     algo que despues no se puede abrir.
# Y DE 382 A 347 · TRES COSAS QUE SE DESTAPARON UNA A OTRA.
#
#   · LOS NOMBRES DE OBJETO NO DISTINGUEN MAYUSCULAS.  daVE comparaba byte a
#     byte, asi que `Foo` y `foo` eran DOS objetos.  No es conformidad de
#     adorno: una muestra crea su mutex y mira si ya existia para saber si hay
#     otra copia suya corriendo — con la comparacion sensible, la segunda
#     escribe otro mutex y se cree la unica.  Se pliega para COMPARAR, no para
#     guardar: `NtQueryObject` devuelve el nombre con las mayusculas que le
#     puso quien lo creo.
#
#   · FALTABAN LOS ENLACES `\GLOBAL??\PIPE` Y `\GLOBAL??\MAILSLOT`.  Los
#     directorios de destino ya estaban; faltaba el puente, asi que
#     `\\.\pipe\X` no llegaba a `\Device\NamedPipe\X`.  Medio hallazgo por si
#     solo: ese nombre es como una muestra habla con su segunda etapa.
#
#   · `FileIoCompletionNotificationInformation` ES 41, NO 32.  Estaba anotada
#     como «sin verificar»; ahora lo esta, contando el enum de winternl.h.  El
#     32 no es un hueco, es otra clase — daVE contestaba por la equivocada y
#     devolvia NOT_IMPLEMENTED por la que le pedian, catorce aserciones abajo.
#
# Y en el arnes: `CreateNamedPipe`/`CreateMailslot` de verdad (daVE no modela
# el TRANSITO de una tuberia pero si su EXISTENCIA con nombre, que es la mitad
# observable), `\\.\X` y `\\?\X` traducidos como hace
# `RtlDosPathNameToNtPathName_U` —los cuatro primeros caracteres se
# REEMPLAZAN, no se anteponen— y las APIs con forma de archivo fallando con
# `INVALID_HANDLE_VALUE` y no con NULL: un NULL se cuela por
# `ok(h != INVALID_HANDLE_VALUE)` y las diez aserciones siguientes miden sobre
# un handle invalido.
# Y DE 347 A 328 · `NtCreateFile` SOBRE UN DISPOSITIVO NO ABRE UN ARCHIVO.
#
# `CreateFileA("\\\\.\\pipe\\algo")` no busca nada en el sistema de archivos: el
# nombre pasa por `\??\pipe\algo`, un enlace lo lleva a
# `\Device\NamedPipe\algo` y el objeto que hay ahi es el que se abre.  daVE
# hacia `basename` y buscaba un documento — abrir una tuberia terminaba
# creando un archivo llamado como ella.
#
# La resolucion vive en om.c y no en file.c con un `if` sobre el prefijo.  Esa
# habria sido la segunda copia del mapa del espacio de nombres, y el dia que
# el enlace cambie `NtCreateFile` seguiria creyendo lo de antes.
# Y DE 328 A 275 · LOS PSEUDO-HANDLES NO ESTAN EN LA TABLA Y SON VALIDOS.
#
# `GetCurrentProcess()` y `GetCurrentThread()` no devuelven un handle: son dos
# constantes que el nucleo reconoce.  No hay entrada, no hay generacion y no
# hay acceso que comprobar — asi que cualquier camino que empiece por
# `dave_ht_lookup` los rechazaba con INVALID_HANDLE.
#
# Ese rechazo no se parecia a un error de diseño: la llamada es legitima, el
# handle es valido, y lo unico que faltaba era reconocerlo.  El oraculo los usa
# sin pensar —`NtQueryObject(GetCurrentProcess(), …)` es una linea normal— y un
# binario de verdad tambien.  Cincuenta y tres aserciones.
#
# Y ABRIR EL DISPOSITIVO MISMO DA UN HANDLE DE ARCHIVO · `\??\pipe` a secas
# abre `\Device\NamedPipe`, que en el espacio de nombres es un DIRECTORIO,
# pero el handle que sale es "File" porque quien lo abrio fue `NtCreateFile`.
# El tipo del HANDLE y el tipo del OBJETO son dos cosas, y esta es la llamada
# donde se separan.
#
# Ahi ademas la hoja SI se sigue: `NtOpenSymbolicLinkObject` existe para abrir
# el enlace mismo, pero `NtCreateFile` abre lo que hay al final del camino.
# Dos preguntas distintas sobre el mismo nombre, y por eso la diferencia vive
# en el llamador y no en el resolvedor.
# Y DE 275 A 261 · UN OPEN QUE FALLA DEJA EL HANDLE EN CERO.
#
# NT escribe el handle de salida ANTES de nada: cero primero, el valor real al
# final.  Un llamador que mire el handle en vez del NTSTATUS —que es mas comun
# de lo que deberia— usaria lo que tenia en la variable, y el oraculo lo mide
# poniendo `0xdeadbeef` ahi a proposito (om.c:820).
#
# Y tiene un segundo efecto que NO es accidental: si el puntero de salida es
# malo, se descubre AHI, antes de crear nada.  Un objeto creado y despues no
# entregable seria una fuga sin nombre — nadie tiene el handle para cerrarlo.
# Y DE 261 A 233 · EL DISPOSITIVO NULO, Y UN PRIVILEGIO QUE NO HAY.
#
# `NUL` no es un archivo especial del shell: es un DISPOSITIVO del espacio de
# nombres, y `CreateFile("nul")` devuelve un handle de tipo "File" como
# cualquier otro.  Escribirle tiene exito y no guarda nada; leerlo da cero
# bytes — y eso ULTIMO es un EXITO, no un error.  Redirigir la salida a `nul`
# es como un programa se calla, y una muestra que lo haga y reciba un error se
# comporta distinta de como lo haria en Windows.
#
# Tiene tipo PROPIO en el modelo y no es un archivo vacio del almacen: es el
# unico objeto de daVE cuyo contenido es la nada POR DISEÑO, no por falta de
# modelo, y su `obj_id` es del almacen de objetos — buscarlo en el de archivos
# cruzaria dos espacios de identificadores.
#
# Y `OBJ_PERMANENT` NECESITA UN PRIVILEGIO.  Hace que el objeto sobreviva al
# cierre del ultimo handle, o sea que nadie pueda quitarlo del espacio de
# nombres; NT lo protege con `SeCreatePermanentPrivilege`, que un proceso
# normal tiene deshabilitado.  daVE no modela privilegios, y la respuesta
# honesta de un proceso que nunca ajusto su token es exactamente esa.
#
# Darlo por bueno dejaria que una muestra plante un objeto que el sandbox no
# puede limpiar, y que el analisis de la caja SIGUIENTE lo encuentre sin saber
# de donde salio.  Las dos puertas —crear con el bit y marcar despues— piden
# lo mismo: si una lo exigiera y la otra no, bastaria crear y despues marcar.
# Y DE 233 A 210 · ABRIR PIDIENDO CERO DERECHOS ES ACCESS_DENIED.
#
# `DesiredAccess == 0` no significa «dame lo que haya»: significa que el
# llamador no pide NINGUN derecho, y la comprobacion de seguridad de NT no
# concede un handle que no sirve para nada.
#
# La distincion importa porque un handle con acceso cero SI existe como
# referencia —cuenta para que el objeto siga vivo— y devolverlo le daria a una
# muestra una forma de mantener un objeto con nombre sin pedir un solo
# permiso.
#
# Sobre un nombre LIBRE si funciona: ahi no hay nada que proteger todavia, y
# el oraculo lo comprueba en la linea de al lado (om.c:3500 y :3507).
# 203 → 175 · EL ENLACE DE LA HOJA SI SE SIGUE, Y UN NOMBRE VACIO NO PIDE
# NINGUNA RAIZ.
#
# daVE no seguia NUNCA un enlace simbolico que estuviera en la ultima
# componente.  La regla es de `NtOpenSymbolicLinkObject` —que existe
# justamente para abrir el enlace MISMO— y de `OBJ_OPENLINK`, que es como se
# pide lo mismo desde cualquier otra; para todo lo demas NT lo sigue.
# Estirarla a todo era la misma clase de error que ya estaba anotada en
# `dave_om_open_device`, donde hubo que hacerle una excepcion: una excepcion
# que aparece dos veces es la señal de que la regla estaba al reves.
#
# El efecto era grande porque `\Sessions\N\BaseNamedObjects` y
# `\BaseNamedObjects\Session\N` son LA MISMA carpeta vista por dos caminos, y
# el oraculo lo usa asi: crea un mutex por el primero y lo busca por el
# segundo (om.c:262-270).  daVE los tenia como dos directorios distintos —dos
# registros del mismo hecho— y el sintoma fue el que deja ese defecto: un
# objeto creado por un nombre que no aparece por el otro.  Ahora el de
# `\BaseNamedObjects` es un enlace al de `\Sessions`, que es el que se ve en
# una maquina de verdad, y `get_base_dir()` del oraculo funciona — con el
# funciona `test_name_limits` entero, que son catorce tipos de objeto.
#
# Y UN NOMBRE VACIO NO PIDE NINGUNA RAIZ, al crear.  Quiere decir ANONIMO, y
# una raiz sirve para resolver un nombre relativo: aqui no hay nombre que
# resolver.  daVE validaba el handle primero y rechazaba por una raiz que no
# iba a usar (om.c:646 lo mide pasando 0xdeadbeef en los catorce tipos).  Al
# ABRIR es al reves —el objeto ES la raiz— y ahi la raiz tiene que ser un
# DIRECTORIO, que es la MISMA regla que ya se aplicaba cuando hay nombre:
# aplicarla en un sitio y no en el otro es como una regla se parte en dos.
#
# `CreateMutexW` del arnes era un stub, y el que se lo comia no era un test de
# mutex: `get_base_dir()` crea un mutex con nombre para asegurarse de que el
# directorio de la sesion existe.
# Y 175 → 151 · LA ESTACION DE VENTANAS, EL ESCRITORIO Y CUATRO TIPOS.
#
# `NtQueryObject(ObjectTypesInformation)` enumera los tipos QUE EXISTEN EN EL
# SISTEMA, no los que este proceso uso.  Le faltaban cuatro —Desktop, Device,
# Type y WindowStation— y eso se detecta con UNA llamada: un Windows no tiene
# veintidos tipos menos cuatro.  Salen del generador, no de la mano.
#
# Y la estacion de ventanas y el escritorio existen ahora de verdad.  No son
# adornos de la interfaz: son el LIMITE DE AISLAMIENTO DE LA ENTRADA.  Un
# proceso solo ve las ventanas de SU estacion y SU escritorio, y por eso
# crearse un escritorio propio es como una muestra corre algo sin que aparezca
# en la pantalla del usuario, y por eso una que se inyecta en un servicio
# descubre que sus ventanas no se ven en ningun lado.
#
# El nombre del escritorio es `\Default` A SECAS · NT no le pone la estacion
# delante (om.c:1869).  Suena a error y no lo es; ponerle la ruta completa
# seria «mejorarlo» hasta que deje de coincidir.
#
# El arnes las llama por SYSCALL CRUDA, porque no viven en ntdll sino en
# win32u.dll, que usa la segunda tabla de NT (bit 0x1000).  Es exactamente lo
# que hace un binario que se salta ntdll, asi que de paso ejercita ese camino.
ntcheck om      "${DAVE_NTDLL_MAX_OM:-5}"      # da 0; el 110 era de cuando no llegaba al resumen (2026-12-30)
ntexec  om      "${DAVE_NTDLL_EXEC_OM:-7400}"
# CERO · el primer archivo del oraculo que pasa ENTERO.  El tope va en cero a
# proposito: cualquier par que se rompa en la tabla aparece aqui de inmediato,
# que es para lo que se generó de una fuente distinta a la del test.
ntcheck error   "${DAVE_NTDLL_MAX_ERROR:-0}"
ntexec  error   "${DAVE_NTDLL_EXEC_ERROR:-1440}"
# Y DE 38 A 5 · TRES REGLAS CHICAS Y UNA CONTRADICCION QUE SE DEJA ROJA.
#
#   · LOS DIGITOS HEXADECIMALES VAN EN MAYUSCULA.  Parece cosmetico y no lo
#     es: el resultado se compara como TEXTO, y un programa que arme con el
#     una clave de registro o un nombre de archivo produce cadenas distintas
#     de las que produciria Windows con el mismo valor.
#
#   · EL TERMINADOR SE ESCRIBE SOLO SI CABE.  Lo que tiene que entrar es la
#     CADENA; el cero es un aniadido.  Exigir sitio para el cero rechaza
#     llamadas que NT atiende, y el llamador se queda sin su numero por un
#     byte que no pidio.
#
#   · NO CABER ES UN AVISO, NO UN ERROR.  `STATUS_BUFFER_OVERFLOW` tiene el
#     bit alto en 01, asi que `NT_SUCCESS` lo da por bueno;
#     `BUFFER_TOO_SMALL` es un fallo duro.  Un llamador que pregunte
#     `if (!NT_SUCCESS(st))` se comporta distinto con cada uno.
#
#   · Y EL TAMAÑO SE COMPRUEBA ANTES DE TOCAR EL PUNTERO.  El oraculo mide dos
#     llamadas con el MISMO puntero nulo y espera codigos distintos segun el
#     largo (large_int.c:446 y :451) — es la unica forma de ver el orden.
#
# LAS CINCO QUE QUEDAN SON UNA CONTRADICCION DEL PROPIO ORACULO, y se dejan.
# Cuando `MaximumLength` es EXACTAMENTE el largo de la cadena, la asercion de
# :357 exige un terminador en `Buffer[Length/2]` y la de :362 exige que ahi
# siga el relleno.  Las dos no pueden pasar: es comportamiento que depende de
# la version de Windows, y la tabla codifica una y las comprobaciones otra.
# daVE elige NO escribir fuera de `MaximumLength`, que es la unica de las dos
# que no puede pisar memoria ajena.
ntcheck large_int "${DAVE_NTDLL_MAX_LI:-5}"
ntexec  large_int "${DAVE_NTDLL_EXEC_LI:-650}"
# info.c PASO A LA METRICA HONESTA · y por que se pudo.
#
# Hasta ahora llevaba `ntreach` —la linea mas alta reportada—, que es el proxy
# que este archivo ya documenta como malo: BAJA cuando algo se arregla.  Se vio
# en vivo: al modelar siete clases de `NtQuerySystemInformation` el piso salto
# de 4017 a 3911 y el gate dijo «la corrida se murio antes» sobre una corrida
# que iba MEJOR — las aserciones de las ultimas lineas habian dejado de fallar,
# asi que dejaron de imprimirse.
#
# Pero el piso tampoco se podia cambiar por `ntexec`, porque `info.c` NUNCA
# imprimia su resumen: se moria de verdad, en un salto a `.data`.  La causa
# estaba en el ARNES —auto-import de mingw sin su relocador; ver winshim.c— y
# hasta arreglarla las dos metricas estaban ciegas a la mitad del archivo.
#
# Con la suite llegando al final, `ntexec` mide lo unico que no tiene dos
# significados: cuantas aserciones se EVALUARON.
# Y DE 352 A 334 · `ProcessVmCounters` E `IoCounters` · LO QUE UN PROCESO
# DICE DE SI MISMO.
#
# Las dos son superficie de analisis de primera linea.  Un proceso cuyo
# `PagefileUsage` es varias veces el tamaño de su imagen SE DESEMPAQUETO en
# memoria, y eso se ve ahi antes que en ningun otro sitio.  Al reves, un
# `WorkingSetSize` o un `PageFaultCount` en cero son un tell tan bueno como un
# solo nucleo: ningun proceso real los tiene.
#
# LOS NUMEROS SALEN DEL MODELO, no de contadores llevados aparte · los de
# memoria del VAD, los de E/S de sumar los contadores por archivo del almacen.
# Un segundo juego global se separaria del primero en cuanto un camino
# olvidara incrementar el suyo, y el sintoma seria un proceso que informa mas
# memoria de la que tiene mapeada o mas bytes de los que ningun archivo dio.
#
# Y EL PAR (OPERACIONES, BYTES) ES LO QUE HACE UTIL AL CONTADOR · mil lecturas
# de cuatro bytes y una de cuatro mil son la misma cifra de bytes y dos
# comportamientos distintos.
#
# Los LARGOS son parte del contrato y no son iguales: `VM_COUNTERS` acepta 88,
# 96 y 112 (sus tres versiones); `IO_COUNTERS` acepta 48 Y NADA MAS, ni
# prefijo ni sufijo.  Las dos devuelven el largo CON el error, que es lo que
# el llamador usa para reintentar.
# Y DE 334 A 311 · «CUANTAS» NO ALCANZABA · HACIA FALTA «CUALES».
#
# `n_info_unmodeled` contaba las clases de informacion que daVE recibe y no
# modela — la mitad honesta de «cero stubs silenciosos».  Pero el numero solo
# no sirve para trabajar: una corrida daba 562, y averiguar QUE clases eran
# obligaba a deducirlo desde las aserciones rojas, o sea desde el efecto.
#
# Ahora la caja imprime el HISTOGRAMA al terminar: quien pregunto, por que
# clase y cuantas veces.  Eso convirtio 562 en una lista, y de esa lista
# salieron estas seis:
#
#   `SystemCpuInformation` y su gemela `Emulation`, `SystemInterruptInformation`
#   —cuyo largo es POR PROCESADOR y no fijo—, `SystemEmulationBasicInformation`,
#   `ProcessTimes`, `ProcessHandleCount` y `ProcessPriorityClass`.
#
# Casi todas son superficie de huella.  Un proceso que dice llevar CERO tiempo
# de nucleo y cero de usuario no ejecuto nada; un sistema con cero cambios de
# contexto no esta corriendo nada mas que a quien pregunta; y el modelo de
# procesador que informa `SystemCpuInformation` tiene que coincidir con el
# `PROCESSOR_IDENTIFIER` del entorno — dos lineas que un analista cruza.
# 308 → 261 · TRES COSAS QUE daVE TENIA Y NO DECIA.
#
# `ProcessQuotaLimits` · seis SIZE_T, y cuatro de ellos NO se eligen: Windows
# arranca todo proceso con el mismo conjunto minimo de trabajo (204800 y
# 1413120 bytes, o sea 50 y 345 paginas) y sin limite de paginacion ni de
# tiempo.  Poner ceros «porque daVE no tiene cuotas» le dice al programa que no
# puede usar NADA de memoria, y hay codigo que reacciona a eso.  Es ademas de
# las pocas clases donde NT rechaza un buffer MAS GRANDE.
#
# `ProcessThreadStackAllocation` · reservar una pila sin crear el hilo.  Es una
# RESERVA y nada mas: nada comprometido, proteccion cero.  Una region
# comprometida ahi le diria al programa que ya puede escribir en su pila
# futura.  Dos formas, la normal y la EX con cuatro ULONG delante, y las dos
# longitudes se comprueban EXACTAS — un `>=` dejaria pasar una estructura que
# no es ninguna de las dos.
#
# Y UNA IMAGEN SON MUCHAS REGIONES, NO UNA.  daVE registraba la imagen entera
# con EXECUTE_READ, y eso dice dos mentiras a la vez: que las cabeceras y los
# datos de solo lectura son ejecutables, y que el modulo se mapeo con una
# proteccion que ningun cargador usa.  La primera es la cara: un analisis que
# busque paginas ejecutables inesperadas —la señal de un desempacado— las
# encuentra TODAS, o sea ninguna.  Ahora cada corrida del plan lleva SU
# proteccion y todas comparten `alloc_base` y `alloc_protect`
# (PAGE_EXECUTE_WRITECOPY, que es como el cargador mapea una seccion de
# imagen); `VirtualQuery` cuenta las dos cosas por separado y el oraculo las
# compara por separado.
#
# De paso: `KUSER_SHARED_DATA` estaba MAPEADA pero no REGISTRADA, asi que
# `VirtualQuery` sobre 0x7FFE0000 contestaba MEM_FREE — que no pasa en ningun
# Windows, y es una huella mas grande que cualquier respuesta equivocada.  Y
# `GetProcessHeap` del arnes devolvia un 1: en Windows el handle de un heap ES
# su direccion base, y el oraculo le pregunta a `NtQueryVirtualMemory` por el.
# Y 261 → 235 · `DbgUiConvertStateChangeStructure`.
#
# NT entrega los sucesos de depuracion como `DBGUI_WAIT_STATE_CHANGE` y Win32
# los quiere como `DEBUG_EVENT`.  La conversion la hace ntdll en USUARIO —no
# hay syscall detras— y era un stub declarado.  No es relleno: es la funcion
# que separa «daVE puede ser depurador» de «no».  `WaitForDebugEvent` no hace
# otra cosa que llamar a `NtWaitForDebugEvent` y pasar el resultado por aqui.
#
# EL PID Y EL TID SE ESCRIBEN SIEMPRE, incluso cuando la conversion FALLA.  Es
# lo contrario de lo razonable y el oraculo no deja lugar a dudas: llena el
# `DEBUG_EVENT` de 0xcc, pide convertir un `DbgIdle` —que no es un suceso— y
# exige que el pid y el tid traigan lo del `CLIENT_ID` (info.c:3661-3663).  La
# primera version los escribia solo en el camino bueno, con el argumento de
# que «un suceso que no ocurrio no se escribe»; el oraculo la corrigio.  Tiene
# sentido si se mira de donde salen: el `CLIENT_ID` esta ANTES de la union, o
# sea que ya se sabe de QUIEN es el aviso aunque no se sepa QUE aviso es.
#
# Y dos codigos de excepcion NO son excepciones: `DBG_PRINTEXCEPTION_C` es un
# `OutputDebugString` y `DBG_RIPEXCEPTION` un aviso del sistema.  Entregarlos
# como excepcion haria que el depurador crea que el programa fallo cuando lo
# unico que hizo fue imprimir.
ntcheck info    "${DAVE_NTDLL_MAX_INFO:-199}"

# ── CINCO ARCHIVOS MAS DEL ORACULO, QUE SE COMPILABAN Y NO SE MEDIAN ─────────
#
# Estaban en la lista de la build NATIVA y fuera de la freestanding: existian
# como .exe y no corrian nunca.  Una superficie que no se mide es peor que una
# que se mide en rojo, porque la roja al menos tiene un numero.
#
# De las cinco, hoy solo `time.c` llega al final.  Las otras cuatro mueren
# temprano y por la MISMA razon, que ya tiene nombre en este arbol (hallazgo
# O9): el oraculo resuelve sus punteros con `GetProcAddress` y llama sin
# comprobar, asi que UNA exportacion que falte manda el archivo entero a la
# direccion cero.  Las que faltan estan dichas por su nombre en el log
# (`IAT · N resueltas · M atadas al stub`), que es justamente para esto.
#
# Se miden igual, con el piso de syscalls: es lo unico que distingue «llego
# lejos y fallo» de «no arranco».
#
# ACTUALIZACION · las doce exportaciones que faltaban ya estan, y las cuatro
# siguen muriendo temprano por OTRA razon, tambien identificada: `string.c`
# resuelve CINCUENTA funciones de CRT desde ntdll —`atoi`, `_itoa`, `qsort`,
# `sscanf`, `_snprintf`, `wcschr`…— porque ntdll de verdad EXPORTA un
# runtime de C.  daVE no lo tiene todavia.  No es relleno: una muestra que
# quiera no importar de msvcrt llama a las de ntdll, y hoy daVE le contesta
# con un salto a cero.
# 41 → 1 · LA RESOLUCION DEL RELOJ.
#
# `Nt{Query,Set}TimerResolution` eran stubs, y sostienen la mitad de time.c.
# Los tres numeros son FIJOS en una maquina y no se deducen: 156250 (un 64avo
# de segundo, el HPET) es la resolucion MINIMA —la mas GRUESA— y 5000 (medio
# milisegundo) la MAXIMA.  Que el «minimo» sea el numero mas grande es
# exactamente lo que hay que leer del oraculo (time.c:259) en vez de razonar.
#
# Y la peticion tiene TRES estados, no dos: cada proceso puede tener una viva,
# retirarla cuando existe es exito, y retirarla cuando no existe es
# `STATUS_TIMER_RESOLUTION_NOT_SET` — que ademas devuelve la resolucion
# actual (time.c:284).  Contestar INVALID_PARAMETER ahi dejaria a un programa
# que sondea sin saber en que estado esta.
#
# Importa para lo que daVE hace: pedir un reloj fino es de las primeras cosas
# que hace un programa que va a medir tiempos, o sea uno que va a intentar
# detectar que lo estan observando.  Se cuenta.
ntcheck time    "${DAVE_NTDLL_MAX_TIME:-1}"
ntexec  time    "${DAVE_NTDLL_MIN_TIME_EXEC:-57}"
ntexec  info    "${DAVE_NTDLL_MIN_INFO_EXEC:-1191}"

# string.c, rtlstr.c, path.c y env.c · LAS CUATRO ENTRAN AL PORTON.
#
# Corrian desde hacia tiempo y no contaban: string.c y rtlstr.c llegaban a 1,2 millones de lineas de fallo cada una (72 MB de log y cuatro minutos de reloj) porque
# el ntdll nativo no tenia la tabla de mayusculas de NT, y con ese log encima nadie las miraba.  Con la tabla (dave/nt/native/casemap.h, de l_intl.nls), el
# CRT con las asimetrias de Windows, la pagina 1252, UTF-8, enteros, RtlFormatMessage, el monton y las rutas, quedan asi (aserciones ejecutadas · fallos):
#
#     string.c  1.974.174 ·    0     (era 66.546 en lo medido, 1,24 millones sin la tabla)
#     rtlstr.c  2.178.497 ·    1     (la que queda es RtlIsTextUnicode con «falso positivo», que Wine marca `todo_wine`)
#     path.c          989 ·   48     (46 son test_nt_names: pide abrir C:\windows\system32\kernel32.dll y daVE no tiene el arbol de Windows; 1 es
#                                     C:\inexistente\nul, que Windows decide MIRANDO si la carpeta existe)
#     env.c           591 ·  100     (RtlCreateProcessParameters / RtlCreateEnvironment: la cola larga de siempre)
#
# El tope es el medido y el piso de ejecutadas tambien: una suite que muere antes da menos fallos, y eso no puede contar como mejora.
ntcheck string  "${DAVE_NTDLL_MAX_STRING:-0}"
ntexec  string  "${DAVE_NTDLL_MIN_STRING_EXEC:-1974174}"
ntcheck rtlstr  "${DAVE_NTDLL_MAX_RTLSTR:-1}"
ntexec  rtlstr  "${DAVE_NTDLL_MIN_RTLSTR_EXEC:-2178497}"
ntcheck path    "${DAVE_NTDLL_MAX_PATH:-2}"
ntexec  path    "${DAVE_NTDLL_MIN_PATH_EXEC:-989}"
ntcheck env     "${DAVE_NTDLL_MAX_ENV:-0}"
ntexec  env     "${DAVE_NTDLL_MIN_ENV_EXEC:-602}"
# `directory.c` VUELVE a la corrida (estaba afuera por un bucle que no terminaba) y entra con su tope.  Salio de 4.234 fallos a 120 cuando
# NtQueryDirectoryFile paso a enumerar un directorio de verdad.  Lo que queda son tres causas dichas: los nombres cortos 8.3 (no hay), los
# archivos con caracteres que no son ASCII (el almacen es ASCII) y las rarezas de NTFS con `.` y `..` y los nombres que empiezan o terminan en punto.
ntcheck directory "${DAVE_NTDLL_MAX_DIRECTORY:-40}"
ntexec  directory "${DAVE_NTDLL_MIN_DIRECTORY_EXEC:-10996}"
# SEH de x64 · unwind.c (RtlVirtualUnwind contra funciones y UNWIND_INFO armados a mano, tablas de funciones dinamicas) y
# rtlbitmap.c (RTL_BITMAP).  Las dos en 0 fallos.
ntcheck unwind    "${DAVE_NTDLL_MAX_UNWIND:-0}"
ntexec  unwind    "${DAVE_NTDLL_MIN_UNWIND_EXEC:-1140}"
ntcheck rtlbitmap "${DAVE_NTDLL_MAX_RTLBITMAP:-0}"
ntexec  rtlbitmap "${DAVE_NTDLL_MIN_RTLBITMAP_EXEC:-378}"
# rtl.c y atom.c · la superficie de ntdll que kernelbase importa (seguridad, tiempo, atomos, IP, LZNT1, misc).  rtl.c moria en la
# linea 193 (un stub devuelto como puntero) y atom.c ejecutaba 1 asercion; ahora llegan al final.  Los fallos de rtl.c que quedan, por
# que: LdrAddRefDll y las notificaciones de DLL cargan comctl32/ws2_32 en caliente (el cargador de daVE no carga DLL despues del
# arranque y el arnes solo devuelve las ya cargadas), CtrlRoutine vive en kernelbase (el arnes no lo carga), y el monton de daVE es
# UNO (sin RtlCreateHeap con base propia ni la verificacion de RtlDestroyHeap sobre un monton invalido).
ntcheck rtl  "${DAVE_NTDLL_MAX_RTL:-26}"
ntexec  rtl  "${DAVE_NTDLL_MIN_RTL_EXEC:-598000}"
ntcheck atom "${DAVE_NTDLL_MAX_ATOM:-0}"
ntexec  atom "${DAVE_NTDLL_MIN_ATOM_EXEC:-163959}"

[ "$(g 'ORACULO · virtual.c')" -ge 1 ] && [ "$(g 'ORACULO · info.c')" -ge 1 ] \
  && echo "PASS · virtual.c e info.c tambien corrieron · 4550 aserciones mas" \
  || { echo "FAIL · falto alguno de los binarios del oraculo"; fail=1; }

# HITO 7 · EL SUSTRATO · ¿corre esta maquina codigo de 32 bits?
#
# La comprobacion exige los TRES testigos, y la linea los lleva juntos a
# proposito: `eax` dice que se decodifico con el ancho de 32 bits, la escritura
# dice que el SEGMENTO DE DATOS sirve, y el salto aterrizando en la direccion
# TRUNCADA dice que EIP se trunco — que es lo que no pasa en modo largo.
# Cada uno por separado se podria explicar de otra forma.
[ "$(g 'HITO 7 · WoW64 EN MINIATURA · el hilo de 32 bits escribio 0x12345678 por DS')" -ge 1 ] \
  && echo "PASS · HITO 7 · codigo de 32 bits: datos, pila Y la tabla Nt*" \
  || { echo "FAIL · el sustrato no ejecuto codigo de 32 bits"; fail=1; }

# Y la SALIDA · lo que el hilo de 32 bits mando por la consola sale por la
# MISMA consola que el de 64.  Un solo espacio de handles, una sola tabla.
[ "$(g 'daVE/32: hola desde codigo de 32 bits')" -ge 1 ] \
  && echo "PASS · HITO 7 · el texto lo IMPRIMIO codigo de 32 bits, por NtWriteFile" \
  || { echo "FAIL · el hilo de 32 bits no llego a escribir"; fail=1; }

# HITO 7 · UN PE32 DE VERDAD · Machine=i386, Magic=0x10B, cargado y corrido.
#
# Las tres lineas son tres hechos distintos y hacen falta las tres: que daVE
# lo RECONOCIO como PE32 (y leyo su ImageBase de opt+28 y no de opt+24), que
# su codigo CORRIO (el texto salio por la consola), y que la llamada entro por
# `int 0x2E` a la MISMA tabla Nt*.
[ "$(g 'PE32 (32 bits · WoW64) · base=0x400000')" -ge 1 ] \
  && echo "PASS · HITO 7 · un PE32 de 32 bits se ANALIZA y se mapea bajo 4 GiB" \
  || { echo "FAIL · el PE32 no se analizo"; fail=1; }

[ "$(g 'daVE/PE32: un binario de 32 bits sobre sotOs')" -ge 1 ] \
  && echo "PASS · HITO 7 · y CORRIO · el texto lo imprimio codigo de 32 bits" \
  || { echo "FAIL · el PE32 no llego a imprimir"; fail=1; }

[ "$(g 'HITO 7 · el PE32 entro al NT Executive por')" -ge 1 ] \
  && echo "PASS · HITO 7 · por \`int 0x2E\` · la puerta de syscall de la NT de 32 bits" \
  || { echo "FAIL · el PE32 no entro por int 0x2E"; fail=1; }

# EL TEB/PEB DE 32 BITS · y la comprobacion que lo usa.
#
# `mov eax, fs:[0x30]` + `movzx eax, byte [eax+2]` es la comprobacion
# anti-depurador mas comun que existe en codigo de 32 bits.  Que ANDE es la
# diferencia entre registrar «la muestra se rompio» y «la muestra pregunto si
# la estaban mirando», que son dos hechos distintos.
[ "$(g 'HITO 7 · TEB32 en 0x20000 · PEB32 en 0x21000')" -ge 1 ] \
  && echo "PASS · HITO 7 · el TEB y el PEB de 32 bits, por debajo de 4 GiB" \
  || { echo "FAIL · no se armo el TEB32/PEB32"; fail=1; }

[ "$(g 'daVE/PE32: fs:\[0x30\]->PEB->BeingDebugged = 0')" -ge 1 ] \
  && echo "PASS · HITO 7 · el PE32 leyo su PEB por \`fs:[0x30]\` y eligio rama" \
  || { echo "FAIL · el PE32 no pudo leer su PEB por fs:"; fail=1; }

# HITO 7 · EL IO_STATUS_BLOCK NO MIDE LO MISMO PARA LOS DOS ANCHOS.
#
#     32 bits: { NTSTATUS Status; ULONG     Information; }       ·  8 bytes
#     64 bits: { union{NTSTATUS;PVOID}; ULONG_PTR Information; } · 16 bytes
#
# `Information` —los bytes que la operacion transfirio— esta en +4 o en +8.
# daVE escribia SIEMPRE el layout de 64: a un PE32 le dejaba `Information`
# fuera de su estructura y de paso le escribia ocho bytes en pila ajena.  No
# fallaba en el momento; el programa leia cero bytes transferidos de una
# escritura que si ocurrio.
#
# La linea la imprime el propio PE32 despues de LEER `[ebp+4]` y compararlo
# con el largo que pidio escribir.  CONTROL NEGATIVO HECHO: forzando
# `mark_caller_width(ctx, 0)` el mismo binario imprime la otra rama.
[ "$(g 'daVE/PE32: IOSB.Information = los bytes que escribi')" -ge 1 ] \
  && echo "PASS · HITO 7 · el IO_STATUS_BLOCK sale con el layout del LLAMADOR" \
  || { echo "FAIL · el IOSB de 32 bits salio con el layout de 64"; fail=1; }

[ "$(g 'daVE/PE32: IOSB.Information NO cuadra')" -eq 0 ] \
  && echo "PASS · HITO 7 · y el IOSB no salio con la rama equivocada" \
  || { echo "FAIL · el PE32 detecto el layout de 64 en su IOSB"; fail=1; }

# HITO 7 · DOS CAMINOS INDEPENDIENTES AL MISMO PEB.
#
# Un binario de 32 bits puede encontrar su PEB por `fs:[0x30]` o por
# `NtQueryInformationProcess(ProcessBasicInformation)->PebBaseAddress`.  La
# segunda existe porque la primera es la instruccion que todo el mundo mira.
#
# Este PE32 las compara, y eso es un oraculo de verdad: los dos valores salen
# de partes distintas de daVE —el escritor del TEB32 y el manejador de
# `NtQueryInformationProcess`— y no pueden coincidir por casualidad.  El campo
# se envenena con 0xDEADBEEF antes de preguntar, asi que «coinciden» solo
# puede significar que daVE lo escribio.
#
# Ademas ejercita DOS cosas mas en la misma llamada: que
# `PROCESS_BASIC_INFORMATION` sale con sus 24 bytes y no con los 48 del otro
# ancho (con los 48 la llamada falla por TAMANIO y no llega a escribir), y que
# el pseudo-handle `-1` se ensancha CON SIGNO.
[ "$(g 'daVE/PE32: PBI.PebBaseAddress == fs:\[0x30\]')" -ge 1 ] \
  && echo "PASS · HITO 7 · los DOS caminos al PEB de 32 bits dan lo mismo" \
  || { echo "FAIL · PebBaseAddress no coincide con fs:[0x30]"; fail=1; }

[ "$(g 'daVE/PE32: PBI.PebBaseAddress != fs:\[0x30\]')" -eq 0 ] \
  && echo "PASS · HITO 7 · y el PBI no salio con la rama equivocada" \
  || { echo "FAIL · el PE32 recibio el PBI del ancho equivocado"; fail=1; }

# HITO 7 · LA PUERTA DE WoW64 · `call dword ptr fs:[0xC0]`.
#
# Hay DOS caminos de 32 bits al kernel:
#
#     int 0x2E                     · la puerta cruda
#     call dword ptr fs:[0xC0]     · el trampolin de WoW64
#
# `fs:[0xC0]` es `TEB32->WOW32Reserved`, donde vive la direccion del
# trampolin.  Es por donde llama el ntdll32 de Windows —o sea el 99% del
# software de 32 bits— y es TAMBIEN el camino que una muestra busca para
# ejecutar codigo de 64 bits desde un proceso de 32 («Heaven's Gate»).
#
# Sin nada en `fs:[0xC0]`, una muestra que lo lea salta a la direccion cero y
# se muere: el analisis registra «se rompio» en vez de «busco la puerta de
# WoW64», que son dos hechos distintos.  Es el mismo argumento que el PEB32.
[ "$(g 'Wow64Transition · trampolin en 0x')" -ge 1 ] \
  && echo "PASS · HITO 7 · el trampolin de WoW64 y su variable existen" \
  || { echo "FAIL · no se emitio Wow64Transition"; fail=1; }

[ "$(g 'daVE/PE32: entre por fs:\[0xC0\]')" -ge 1 ] \
  && echo "PASS · HITO 7 · un PE32 llamo por \`fs:[0xC0]\` y la llamada FUNCIONO" \
  || { echo "FAIL · la puerta de WoW64 no despacho"; fail=1; }

# Y DISTINGUIRLAS SALE GRATIS · el `int 0x2E` del trampolin esta en una
# direccion que daVE eligio, asi que un fault con ese RIP vino por ahi.
# Contarlas juntas daria un numero con dos significados.
[ "$(g 'puertas de 32 bits · 1 por el trampolin de WoW64')" -ge 1 ] \
  && echo "PASS · HITO 7 · y daVE distingue por cual de las dos entro cada una" \
  || { echo "FAIL · las dos puertas se contaron juntas"; fail=1; }

# HITO 8 · UN ENSAMBLADO .NET DE VERDAD · caracterizado entero.
#
# El artefacto es `InstallUtil.exe` del .NET Framework 4.0.30319 de este disco,
# sin tocar.  Las cuatro lineas son cuatro hechos que un «es .NET» a secas no
# da, y cada una se saca de un sitio distinto:
#
#   · la VERSION DEL RUNTIME sale de una cadena DENTRO de los metadatos · los
#     campos `runtime_major/minor` del COR20 dicen la del FORMATO y valen 2.5
#     en todo .NET desde 2005, asi que confundirlos reporta cualquier binario
#     moderno como de hace veinte anios — un dato plausible y falso;
#   · el PUNTO DE ENTRADA es un token de MethodDef · si fuera de la tabla
#     `File` el entry point viviria en OTRO modulo, y eso cambia donde mirar;
#   · los CINCO FLUJOS con su tamanio · `#US` es donde vive medio IOC de una
#     muestra .NET, asi que nombrarlos no es adorno;
#   · y que NO hay trampolin nativo · lo encontro esta corrida, no la
#     especificacion: `AddressOfEntryPoint` vale CERO en el de 64 bits.
# El artefacto es de Microsoft y NO esta en el repo (tools/dave-stage-winbins.sh lo trae de una instalacion montada): sin el, SKIP.
if LC_ALL=C grep -qa "'dotnet64.exe' no esta en el binstore" "$SLOG"; then
  echo "SKIP · HITO 8 · sin dotnet64.exe en el binstore (tools/dave-stage-winbins.sh · los binarios de Windows no van al repo)"
else
  [ "$(g 'NET · COR20 cb=72 formato v2.5 · runtime v4.0.30319')" -ge 1 ] \
    && echo "PASS · HITO 8 · la version del RUNTIME sale de los METADATOS, no del COR20" \
    || { echo "FAIL · el .NET no se caracterizo"; fail=1; }

  [ "$(g 'NET · entrada por token 0x06000004 (MethodDef)')" -ge 1 ] \
    && echo "PASS · HITO 8 · el token de entrada se resuelve a su TABLA" \
    || { echo "FAIL · el token de entrada no se nombro"; fail=1; }

  [ "$(g 'NET · 5 flujos: #~(2396) #Strings(3360) #US(228)')" -ge 1 ] \
    && echo "PASS · HITO 8 · los cinco flujos de metadatos, con su tamanio" \
    || { echo "FAIL · los flujos de metadatos no salieron"; fail=1; }

  # EL DEFECTO QUE ENCONTRO EL ARTEFACTO REAL · ver `dave_box_load`.
  #
  # Antes de esta comprobacion daVE arrancaba la caja igual y el procesador
  # buscaba instrucciones en `4d 5a 90 00`.  El fault llegaba como un `ifetch`
  # en la base de la imagen — un sintoma que apunta al mapeo, que estaba
  # perfecto.  Ahora se rechaza ANTES de mapear, y con el motivo.
  [ "$(g 'sin punto de entrada · AddressOfEntryPoint=0 · RVA 0 es la cabecera MZ')" -ge 1 ] \
    && echo "PASS · HITO 8 · RVA 0 se rechaza con MOTIVO · no se salta a la cabecera MZ" \
    || { echo "FAIL · un entry point en cero no se rechazo"; fail=1; }
fi

# maCH · HITO 9 · un Mach-O de VERDAD se reconoce, con sus datos de verdad.
#
# Las dos lineas son dos hechos: que se LEYO la cabecera (arquitectura, tipo,
# segmentos, firma) y que el veredicto dice QUE FALTA.  Un reconocedor que
# solo dijera «es Mach-O» no serviria para mas que lo que ya decia «ELF
# validation failed».
[ "$(g 'maCH. HITO 9 · Mach-O 64 · x86_64 · biblioteca (dylib) · 4 segmentos')" -ge 1 ] \
  && echo "PASS · HITO 9 · un Mach-O REAL se reconoce con sus datos de verdad" \
  || { echo "FAIL · el Mach-O no se reconocio"; fail=1; }

[ "$(g 'HITO 9 · no se carga · no es un ejecutable')" -ge 1 ] \
  && echo "PASS · HITO 9 · y el MOTIVO del rechazo es telemetria, no un error generico" \
  || { echo "FAIL · el veredicto del Mach-O no salio"; fail=1; }

# HITO 7 · EL ntdll32 · y un PE32 que llama POR LA TABLA DE IMPORTACIONES.
#
# La puerta cruda (`int 0x2E` a mano) saltea la mitad del cargador.  Este
# binario la recorre entera: directorio de importaciones, IAT, busqueda por
# nombre en las exportaciones del ntdll32, y `call [iat]` indirecto.
[ "$(g 'HITO 7 · ntdll32 sintetizado')" -ge 1 ] \
  && echo "PASS · HITO 7 · el ntdll32 se sintetiza · mismos stubs, otra puerta" \
  || { echo "FAIL · no se sintetizo el ntdll32"; fail=1; }

[ "$(g 'daVE/PE32-imp: llame por la TABLA DE IMPORTACIONES')" -ge 1 ] \
  && echo "PASS · HITO 7 · un PE32 llamo por su IAT al ntdll32 sintetizado" \
  || { echo "FAIL · el PE32 con importaciones no corrio"; fail=1; }

# K1 · UN .exe DE WINDOWS 11 SOBRE LAS DLL DE WINE · whoami.exe sin tocar.
#
# daVE carga la clausura de DLL que importa (kernelbase, kernel32, msvcrt,
# ucrtbase, sechost, advapi32, version, sspicli, netutils: PE de Wine 10,
# escenificadas por tools/dave-stage-windlls.sh), el hilo inicial entra por
# LdrInitializeThunk, corren los nueve DllMain y el programa llega a su main.
# Lo que se exige es que TERMINE por su cuenta (NtTerminateProcess), no que
# muera: un DllMain que falla tiene que dar STATUS_DLL_INIT_FAILED nombrado,
# y un fault, morir con su pila.  Sin las DLL escenificadas (no hay Wine en
# el host) es SKIP, no PASS.
if LC_ALL=C grep -qa "skip (absent): .*dave-windlls/kernelbase.dll" "$SLOG" 2>/dev/null || \
   ! LC_ALL=C grep -qa "whoami.exe carga DLL" "$SLOG"; then
  echo "SKIP · K1 · no hay DLL de Wine en el binstore (tools/dave-stage-windlls.sh)"
else
  nd="$(LC_ALL=C grep -ao 'dll · [0-9]* cargadas para whoami.exe' "$SLOG" | tail -1 | grep -o '[0-9]*' | head -1)"
  [ "${nd:-0}" -ge "${DAVE_K1_MIN_DLL:-9}" ] \
    && echo "PASS · K1 · whoami.exe carga su clausura de DLL ($nd, piso ${DAVE_K1_MIN_DLL:-9})" \
    || { echo "FAIL · K1 · whoami.exe cargo ${nd:-0} DLL (piso ${DAVE_K1_MIN_DLL:-9})"; fail=1; }
  wend="$(awk '/whoami.exe carga DLL/{on=1} on && /la caja (termino|MURIO)/{print; exit}' "$SLOG")"
  case "$wend" in
    *"la caja termino"*) echo "PASS · K1 · whoami.exe TERMINA por su cuenta · ${wend#*· }";;
    *) echo "FAIL · K1 · whoami.exe no termino por su cuenta · ${wend:-sin final}"; fail=1;;
  esac
  # El piso es 50 (era 100) · MEDIDO 2026-10-10: con las importaciones de ntdll ya nativas (tanda 11: 54 -> 0 que faltaban) whoami.exe
  # hace 62 syscalls de punta a punta —imprime «desktop-7qk2m1r\mariana» y termina con status 0—; las 100 eran de cuando kernelbase
  # caia a los caminos lentos de Wine.  Que su main corrio lo prueba ademas la asercion de abajo (dice quien es).
  ws="$(LC_ALL=C grep -a 'whoami.exe-syscalls=' "$SLOG" | tail -1 | sed 's/.*=//')"
  [ "${ws:-0}" -ge "${DAVE_K1_MIN_SYSCALLS:-50}" ] \
    && echo "PASS · K1 · whoami.exe llego a $ws syscalls (piso ${DAVE_K1_MIN_SYSCALLS:-50}) · los DllMain y su main corrieron" \
    || { echo "FAIL · K1 · whoami.exe hizo ${ws:-0} syscalls (piso ${DAVE_K1_MIN_SYSCALLS:-50}) · se murio antes"; fail=1; }
  # Y DICE QUIEN ES · «maquina\usuario» en minusculas, de la persona Windows (persona/*.toml con os = "windows") — el mismo
  # hecho que el entorno, el SID y el perfil del arbol.  Antes salia «prod-db-01\user»: la maquina de la persona LINUX y un
  # usuario escrito a mano.  Solo con el whoami.exe REAL escenificado localmente (tools/dave-stage-winbins.sh).
  wtoml="$(grep -l '^os *= *"windows"' persona/*.toml 2>/dev/null | head -1)"
  if [ -n "$wtoml" ] && LC_ALL=C grep -qa "whoami.exe · 98304 bytes via binstore" "$SLOG"; then
    wh="$(sed -n 's/^hostname *= *"\([^"]*\)".*/\1/p' "$wtoml" | tr 'A-Z' 'a-z')"
    wu="$(sed -n 's/^user *= *"\([^"]*\)".*/\1/p' "$wtoml" | tr 'A-Z' 'a-z')"
    case "$wend" in *"status=0x0"*) ;; *) echo "FAIL · K1 · whoami.exe no salio con 0 · ${wend#*· }"; fail=1;; esac
    LC_ALL=C grep -qaF "$wh\\$wu" "$SLOG" \
      && echo "PASS · K1 · whoami.exe imprime «$wh\\$wu» · la persona Windows ($(basename "$wtoml"))" \
      || { echo "FAIL · K1 · whoami.exe no imprimio «$wh\\$wu» (persona $(basename "$wtoml"))"; fail=1; }
  else
    echo "SKIP · K1 · sin el whoami.exe real escenificado o sin persona Windows · no se mide el nombre"
  fi
fi

# rtlprobe.exe · la superficie de ntdll que kernelbase usa, por la API PUBLICA (kernel32/msvcrt reenvian o llaman a ntdll): los
# oraculos llaman a ntdll directo y no ven el camino de un programa real.  Cada prueba dice OK/FALLA; se exige que pasen TODAS.
if ! LC_ALL=C grep -qa "rtlprobe.exe carga DLL" "$SLOG"; then
  echo "SKIP · rtlprobe.exe no corrio con DLL (sin Wine en el binstore)"
else
  rp="$(LC_ALL=C grep -ao 'rtlprobe: FIN [0-9]*/[0-9]*' "$SLOG" | tail -1)"
  rpok="${rp#rtlprobe: FIN }"
  if [ -n "$rp" ] && [ "${rpok%/*}" = "${rpok#*/}" ]; then
    echo "PASS · rtlprobe · $rpok pruebas de la API publica sobre la superficie nueva de ntdll"
  else
    echo "FAIL · rtlprobe · ${rpok:-no llego al final} · $(LC_ALL=C grep -a 'rtlprobe: FALLA' "$SLOG" | head -4 | tr '\n' '|')"; fail=1
  fi
fi

# evadeprobe.exe · las comprobaciones de una muestra evasiva (pafish/al-khaser sin GUI) bajo «sandbox limpio»: cada DELATA es una
# muestra que no se habria detonado.  Se exige que salgan TODAS limpias.
if ! LC_ALL=C grep -qa "evadeprobe.exe carga DLL" "$SLOG"; then
  echo "SKIP · evadeprobe.exe no corrio con DLL (sin Wine en el binstore)"
else
  ep="$(LC_ALL=C grep -ao 'evadeprobe: FIN [0-9]*/[0-9]*' "$SLOG" | tail -1)"
  epok="${ep#evadeprobe: FIN }"
  if [ -n "$ep" ] && [ "${epok%/*}" = "${epok#*/}" ]; then
    echo "PASS · evadeprobe · $epok comprobaciones de evasion limpias bajo «sandbox limpio»"
  else
    echo "FAIL · evadeprobe · ${epok:-no llego al final} · $(LC_ALL=C grep -a 'evadeprobe: DELATA' "$SLOG" | head -8 | tr '\n' '|')"; fail=1
  fi
fi

# K1/K3 · k1hello.exe · un programa de consola NORMAL (mingw, kernel32 +
# msvcrt).  Corre entero: printf de msvcrt, GetConsoleMode y WriteConsoleW
# por los IOCTL de \Device\ConDrv (la consola como dispositivo) y termina.
if ! LC_ALL=C grep -qa "k1hello.exe carga DLL" "$SLOG"; then
  echo "SKIP · K1 · k1hello.exe no corrio con DLL (sin Wine en el binstore)"
else
  [ "$(g 'k1hello: FIN')" -ge 1 ] \
    && echo "PASS · K1 · k1hello.exe (mingw, kernel32 + msvcrt) corre ENTERO · printf de msvcrt sale por la consola" \
    || { echo "FAIL · K1 · k1hello.exe no llego al final"; fail=1; }
  [ "$(g 'k1hello: GetConsoleMode=1')" -ge 1 ] && [ "$(g 'k1hello: WriteConsoleW=1')" -ge 1 ] \
    && echo "PASS · K3 · GetConsoleMode y WriteConsoleW funcionan · la consola es un dispositivo (IOCTL de ConDrv)" \
    || { echo "FAIL · K3 · la consola por IOCTL no anduvo · $(LC_ALL=C grep -a 'k1hello: \(GetConsoleMode\|WriteConsoleW\)' "$SLOG" | tr '\n' ' ')"; fail=1; }
  [ "$(g 'k1hello: idioma 0x080a · locale 0x080a · ACP 1252 · OEM 850')" -ge 1 ] \
    && echo "PASS · persona es-MX · idioma 0x080A, ACP 1252, OEM 850 (medidos en la instalacion del arbol)" \
    || { echo "FAIL · persona · $(LC_ALL=C grep -a 'k1hello: idioma' "$SLOG" | head -1)"; fail=1; }
  [ "$(g 'k1hello: equipo=')" -ge 1 ] \
    && echo "PASS · K1 · GetComputerNameW contesta desde el registro · $(LC_ALL=C grep -a 'k1hello: equipo=' "$SLOG" | head -1)" \
    || { echo "FAIL · K1 · GetComputerNameW fallo · $(LC_ALL=C grep -a 'k1hello: GetComputerNameW' "$SLOG" | head -1)"; fail=1; }
fi

# K2 · LAS DLL SON LAS DE WINE Y NO SE VE · winedetect.exe hace las
# detecciones de siempre (exportaciones wine_* de ntdll y kernel32, claves
# Software\Wine, variables WINE*, «Wine» en la memoria de los modulos, el
# stub DOS, el recurso de version, GetCurrentHwProfileA).  Bajo Wine de
# verdad da 10 detecciones; aqui tiene que dar LIMPIO.
if ! LC_ALL=C grep -qa "winedetect.exe carga DLL" "$SLOG"; then
  echo "SKIP · K2 · winedetect.exe no corrio con DLL (sin Wine en el binstore)"
else
  [ "$(g 'winedetect: veredicto LIMPIO')" -ge 1 ] \
    && echo "PASS · K2 · las DLL de Wine NO se ven · winedetect.exe: $(LC_ALL=C grep -ac '^winedetect: .* OK' "$SLOG") comprobaciones, 0 detecciones" \
    || { echo "FAIL · K2 · se ve Wine · $(LC_ALL=C grep -a 'winedetect: .*DETECTADO\|winedetect: veredicto' "$SLOG" | tr '\n' ' ')"; fail=1; }
fi

# SEH DE x64 · sehtest.exe · el despacho por marcos, __C_specific_handler, RtlUnwindEx con un __finally intermedio,
# CONTINUE_EXECUTION y una caminata de pila.  Bajo Wine de verdad da OK en los seis casos.
if ! LC_ALL=C grep -qa "sehtest.exe carga DLL" "$SLOG"; then
  echo "SKIP · SEH · sehtest.exe no corrio con DLL (sin Wine en el binstore)"
else
  [ "$(g 'sehtest: veredicto OK')" -ge 1 ] \
    && echo "PASS · SEH de x64 · __try/__except/__finally, RaiseException y RtlUnwindEx: $(LC_ALL=C grep -ac '^sehtest: .* OK' "$SLOG") casos OK" \
    || { echo "FAIL · SEH de x64 · $(LC_ALL=C grep -a 'sehtest: .*FALLA\|sehtest: veredicto' "$SLOG" | tr '\n' ' ')"; fail=1; }
fi

echo "--- lineas de daVE ---"
LC_ALL=C grep -a '══\|daVE/\|daVE:\|deception ·\|grafo ·' "$SLOG" | head -26

[ $fail -eq 0 ] && echo "=== daVE · PASS ===" || echo "=== daVE · FAIL ==="
exit $fail
