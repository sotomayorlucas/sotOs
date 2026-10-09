#!/usr/bin/env bash
# daVE · compila la suite de conformidad ntdll de Wine como binarios PE32+ x64.
#
# EL ORACULO, NO UNA BATERIA PROPIA
#
# Es la misma decision que ADR 0008 tomo para lucAs con la suite de gVisor: el
# primer 80% de un ABI es facil, el coste son los casos raros, y esta suite es
# donde alguien ya los pago.  Wine lleva 25 años haciendo ingenieria inversa de
# NT y sus tests estan escritos para correr SOBRE WINDOWS REAL y registrar que
# contesta Microsoft ante cada entrada valida, truncada o maliciosa.
#
# No entra nada del RUNTIME de Wine.  Solo los tests, compilados como .exe de
# consola corrientes.
#
# LA CADENA DE COMPILACION, Y POR QUE ES ESTA
#
# Hace falta un mingw-w64 x86_64.  En esta maquina no hay uno nativo, pero SI
# hay uno completo en la particion de Windows (WinLibs, GCC 16.1) y hay wine
# instalado — asi que se ejecuta el gcc.exe de Windows bajo wine para producir
# PEs.  Suena raro y es exactamente lo que hace falta: el compilador correcto,
# sin pedir permisos de administrador ni descargar nada.
#
# Si hay un mingw nativo (x86_64-w64-mingw32-gcc), se usa ese y listo.
#
# EL SHIM
#
# Los tests se compilan normalmente con `winegcc` contra el arbol de Wine, que
# aporta libwinecrt0.a.  Compilandolos con mingw faltan cuatro simbolos de
# plomeria (__wine_dbg_*), un intrin.h que no choque, y un typedef adelantado.
# shim.c y shim-include/ aportan eso y NADA MAS: ni una asercion se toca.  En
# cuanto el shim decida un resultado deja de ser un shim y pasa a ser parte del
# sistema bajo prueba, que es lo que invalida un oraculo.
#
# Uso:  bash src/test/dave-ntdll/build.sh [dir-de-salida]
#       WINE_REF=wine-10.0 bash src/test/dave-ntdll/build.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

OUT="${1:-build/dave-ntdll}"
HERE="src/test/dave-ntdll"
WINE="external/wine-tests"
WINE_REF="${WINE_REF:-wine-10.0}"

# Los archivos de la suite, y en que estado esta cada uno.  KNOWN registra los
# que todavia NO compilan con su motivo exacto · un archivo que falta sin
# motivo escrito se lee despues como «no lo probamos» y nadie sabe si importa.
# En modo freestanding solo entran los que enlazan hoy · los demas piden mas
# superficie Win32 en el arnes, y esta escrito cual falta en cada caso.
TESTS="sync virtual info file directory om error env time atom path string \
       rtlstr large_int reg pipe threadpool thread"
[ -n "${DAVE_NTDLL_FREESTANDING:-}" ] && TESTS="sync virtual info reg om file error large_int string rtlstr path env time directory unwind rtlbitmap rtl atom"
KNOWN_SKIP="exception"   # ver KNOWN

log() { echo "[dave-ntdll] $*"; }

# ── el compilador ────────────────────────────────────────────────────────────
MINGW_NATIVE="$(command -v x86_64-w64-mingw32-gcc 2>/dev/null || true)"
WINLIBS="/mnt/windows/Users/Lucas/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64"
MODE=""
if [ -n "$MINGW_NATIVE" ]; then
    MODE=native
    log "mingw nativo · $MINGW_NATIVE"
elif command -v wine >/dev/null 2>&1 && [ -x "$WINLIBS/bin/gcc.exe" ]; then
    MODE=wine
    log "mingw de Windows bajo wine · $($WINLIBS/bin/gcc.exe --version 2>/dev/null | head -1 || echo 'WinLibs GCC')"
else
    log "SIN CADENA DE COMPILACION."
    log "  falta un mingw-w64 x86_64.  Dos formas:"
    log "    sudo apt install gcc-mingw-w64-x86-64"
    log "    o montar la particion de Windows con WinLibs y tener wine instalado"
    exit 2
fi

# ── las fuentes ──────────────────────────────────────────────────────────────
if [ ! -d "$WINE/.git" ]; then
    log "clonando los tests de Wine (sparse · solo dlls/ntdll/tests e include)…"
    mkdir -p external
    git clone --filter=blob:none --no-checkout --depth 1 \
        https://gitlab.winehq.org/wine/wine.git "$WINE" || exit 2
    (cd "$WINE" && git sparse-checkout init --cone &&
     git sparse-checkout set dlls/ntdll/tests include) || exit 2
fi
(cd "$WINE" && git fetch --depth 1 origin "refs/tags/$WINE_REF:refs/tags/$WINE_REF" 2>/dev/null
 git checkout -q "$WINE_REF" 2>/dev/null || git checkout -q master) || exit 2
log "fuentes en $(cd "$WINE" && git describe --tags --always 2>/dev/null)"

mkdir -p "$OUT"

winpath() { printf 'Z:%s' "$(readlink -f "$1" | tr '/' '\\')"; }

# ── el modo FREESTANDING ─────────────────────────────────────────────────────
#
# El mismo .c, pero sin la CRT ni kernel32 del sistema: winshim.c los aporta
# DENTRO del binario, apoyados en las mismas Nt* que se estan midiendo.  El
# .exe resultante importa SOLO ntdll.dll — que es exactamente la superficie que
# daVE presenta, asi que es el que puede correr SOBRE daVE.
#
# El otro modo (con la CRT del sistema) sigue existiendo porque es el que corre
# en el ORACULO: en Windows real hay que usar su kernel32, no el nuestro.
FREE="${DAVE_NTDLL_FREESTANDING:-}"

cc_one() {
    # Tres `local` y no uno: bash expande TODAS las palabras de un `local`
    # antes de asignar ninguna, asi que `out="$OUT/$name.exe"` en la misma
    # linea lee un $name que todavia no existe — y con `set -u` eso aborta.
    # El sintoma era "0 compilan" con el error apuntando a otra linea.
    local name="$1"
    local out="$OUT/$name.exe"
    local src="$WINE/dlls/ntdll/tests/$name.c"
    [ -f "$src" ] || { echo "sin fuente"; return 1; }
    local extra="-luser32 -ladvapi32"
    local free=""
    # SIN MARCA DE TIEMPO · el PE lleva un TimeDateStamp en la cabecera, asi
    # que sin esto CADA compilada produce un binario distinto aunque no haya
    # cambiado una linea.  Importa porque mas abajo se copia el .exe al arbol
    # «solo si cambio»: con la marca puesta cambia siempre, la comparacion no
    # compara nada, y cada build ensucia tres binarios versionados.
    local norepro="-Wl,--no-insert-timestamp"
    if [ -n "$FREE" ]; then
        free="-nostdlib -nodefaultlibs -e mainCRTStartup"
        extra=""
    fi
    # `-include io.h` · algunas versiones de mingw-w64 (la de Debian/Ubuntu, al
    # menos) definen `_findfirst64i32`/`_findnext64i32` en su PROPIO io.h
    # llamando a `strncpy` — y wine/winbase.h envenena ese nombre
    # (`#define strncpy(...) error do_not_use...`) para que ningun TEST lo
    # use por accidente.  Si algo mas adelante en la cadena de includes
    # arrastra io.h DESPUES de winbase.h, el veneno le cae encima a mingw y
    # la compilada entera falla con «unknown type name 'error'» — no es un
    # bug de wine ni de mingw por separado, es el orden.  Precargar io.h ACA,
    # antes que cualquier cosa de wine, lo saca del alcance del veneno sin
    # tocar ni un archivo de ninguno de los dos.
    if [ "$MODE" = native ]; then
        "$MINGW_NATIVE" -O1 -DSTANDALONE -D__WINESRC__ $free $norepro \
            -include "$HERE/prologue.h" -include io.h \
            -I "$HERE/shim-include" -I "$WINE/include" -I "$WINE/include/ddk" \
            -o "$out" "$src" "$HERE/shim.c" \
            ${FREE:+"$HERE/winshim.c"} -lntdll $extra 2>&1
    else
        wine "$WINLIBS/bin/gcc.exe" -O1 -DSTANDALONE -D__WINESRC__ $free $norepro \
            -include "$(winpath "$HERE/prologue.h")" -include io.h \
            -I "$(winpath "$HERE/shim-include")" \
            -I "$(winpath "$WINE/include")" \
            -I "$(winpath "$WINE/include/ddk")" \
            -o "$(winpath "$out")" "$(winpath "$src")" \
            "$(winpath "$HERE/shim.c")" \
            ${FREE:+"$(winpath "$HERE/winshim.c")"} -lntdll $extra 2>&1
    fi
}

ok=0; bad=0
for t in $TESTS; do
    rm -f "$OUT/$t.exe"        # ver el comentario del filtro, abajo
    err="$(cc_one "$t")"
    # EL FILTRO MIRA `error:` EN MINUSCULA **Y** `Error:` EN MAYUSCULA.
    #
    # Con solo la primera se le escapaban los del ENSAMBLADOR, que los escribe
    # asi:  `...ccX6knCh.s:757: Error: symbol X is already defined`.
    #
    # Y el modo de fallar era el peor posible: `$OUT/$t.exe` es el .exe de la
    # compilada ANTERIOR, que sigue ahi.  La condicion lo encontraba, no veia
    # ningun `error:`, y el build decia `ok` sobre un binario que esta
    # compilada no habia producido.  Una vuelta entera del oraculo se midio
    # contra un artefacto viejo creyendo que llevaba el arreglo.
    #
    # Es la misma familia que la «copia versionada» de mas abajo: DOS
    # REGISTROS DEL MISMO HECHO —«lo que se acaba de compilar» y «el archivo
    # que hay en disco»— y nada que los ate.  Por eso ahora el .exe se BORRA
    # antes de compilar: si la compilada falla, no queda nada que confundir.
    if [ -f "$OUT/$t.exe" ] && [ -z "$(echo "$err" | grep -E 'error:|Error:|undefined reference')" ]; then
        ok=$((ok+1)); printf '  %-12s ok\n' "$t"
    else
        bad=$((bad+1))
        printf '  %-12s FALLA · %s\n' "$t" \
            "$(echo "$err" | grep -m1 -oE 'error:.*|undefined reference to .*')"
    fi
done

log "$ok compilan · $bad fallan · $(echo $KNOWN_SKIP | wc -w) saltados a proposito (ver $HERE/KNOWN)"
log "salida en $OUT/"

# ── LA COPIA QUE ENTRA EN LA IMAGEN ─────────────────────────────────────────
#
# src/CMakeLists.txt no empaqueta $OUT sino una copia versionada en
# src/test/dave-pe/, para que `just build` funcione en una maquina sin la
# particion de Windows montada ni wine.  Es una decision deliberada y tiene su
# coste: son DOS COPIAS DEL MISMO ARTEFACTO, y dos registros del mismo hecho se
# separan.
#
# Se separaron.  Una vuelta entera del oraculo se midio contra un .exe viejo —
# los arreglos del arnes estaban compilados en $OUT y la imagen seguia llevando
# el de antes, asi que la corrida decia que el arreglo no habia servido.
#
# Asi que la copia se hace AQUI, en el mismo paso que produce el original, y no
# a mano cuando alguien se acuerda.  Solo en modo freestanding: son los unicos
# que pueden correr sobre daVE, y pisar la copia con un .exe que importa
# kernel32 dejaria la imagen con un binario que no arranca.
if [ -n "$FREE" ] && [ "$bad" -eq 0 ]; then
    # LA LISTA ES LA MISMA QUE LA DE ARRIBA · escribirla dos veces es como se
    # separan: seis archivos nuevos se compilaron, se declararon en la imagen
    # y nunca se copiaron, asi que el sistema decia «no esta en el binstore»
    # sobre binarios que existian.
    for t in $TESTS; do
        [ -f "$OUT/$t.exe" ] || continue
        if ! cmp -s "$OUT/$t.exe" "$HERE/../dave-pe/ntdll_$t.exe"; then
            cp "$OUT/$t.exe" "$HERE/../dave-pe/ntdll_$t.exe"
            log "copia para la imagen ACTUALIZADA · ntdll_$t.exe"
        fi
    done
fi

[ "$bad" -eq 0 ]
