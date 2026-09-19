#!/usr/bin/env bash
# daVE · corre la suite ntdll de Wine contra una REFERENCIA y guarda el informe.
#
# QUIEN ES EL ORACULO, Y QUIEN NO
#
# El oraculo de verdad es WINDOWS REAL.  Estos tests estan escritos para correr
# sobre Windows y registrar que contesta Microsoft; esa es la linea base contra
# la que hay que diffear daVE.
#
# Lo que este script corre por defecto es WINE, que NO es el oraculo: es una
# segunda implementacion.  Sirve para dos cosas y ninguna mas — comprobar que
# los binarios se construyeron bien, y tener una referencia a mano.  Cuando la
# linea base venga de Windows, se pasa con --ref y el informe lo dice.
#
# Confundir las dos cosas seria el error clasico: medir contra una reimplementacion
# y llamarlo compatibilidad con el original.
#
# Uso:
#   bash tools/dave-ntdll-oracle.sh                    # referencia = wine local
#   bash tools/dave-ntdll-oracle.sh --ref win.log.d    # linea base ya capturada
#
# Para capturar la linea base DE VERDAD, en una maquina Windows 10/11 x64:
#   copiar build/dave-ntdll/*.exe, y por cada uno:
#       set WINETEST_PLATFORM=windows
#       sync.exe > sync.log 2>&1
#   traer los .log de vuelta y pasarlos con --ref.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

BIN="build/dave-ntdll"
OUT="build/dave-ntdll-ref"
REF=""
[ "${1:-}" = "--ref" ] && { REF="${2:-}"; shift 2; }

[ -d "$BIN" ] || { echo "[ntdll-oracle] falta $BIN · corre src/test/dave-ntdll/build.sh"; exit 2; }
mkdir -p "$OUT"

if [ -n "$REF" ]; then
    echo "[ntdll-oracle] linea base EXTERNA · $REF"
    SRC="$REF"
else
    command -v wine >/dev/null 2>&1 || { echo "[ntdll-oracle] sin wine y sin --ref"; exit 2; }
    echo "[ntdll-oracle] referencia = wine $(wine --version 2>/dev/null) · NO ES EL ORACULO"
    for exe in "$BIN"/*.exe; do
        n="$(basename "$exe" .exe)"
        timeout "${NTDLL_BUDGET:-300}" wine "$exe" > "$OUT/$n.log" 2>&1
        printf '%s' "."
    done
    echo
    SRC="$OUT"
fi

echo
printf '%-14s %10s %8s %8s %8s\n' archivo aserciones fallan todo saltadas
printf '%-14s %10s %8s %8s %8s\n' -------------- ---------- -------- -------- --------
tot=0; fail=0
for log in "$SRC"/*.log; do
    n="$(basename "$log" .log)"
    line="$(grep -aE '[0-9]+ tests executed' "$log" | tail -1)"
    if [ -z "$line" ]; then
        printf '%-14s %10s\n' "$n" "SIN INFORME"
        continue
    fi
    a=$(echo "$line" | sed -nE 's/.* ([0-9]+) tests executed.*/\1/p')
    td=$(echo "$line" | sed -nE 's/.*\(([0-9]+) marked as todo.*/\1/p')
    f=$(echo "$line" | sed -nE 's/.*, ([0-9]+) failures?\).*/\1/p')
    sk=$(echo "$line" | sed -nE 's/.*, ([0-9]+) skipped.*/\1/p')
    printf '%-14s %10s %8s %8s %8s\n' "$n" "${a:-?}" "${f:-?}" "${td:-?}" "${sk:-?}"
    tot=$((tot + ${a:-0})); fail=$((fail + ${f:-0}))
done
printf '%-14s %10s %8s\n' TOTAL "$tot" "$fail"
echo
echo "[ntdll-oracle] $tot aserciones · $fail fallos en la referencia"
[ -z "$REF" ] && echo "[ntdll-oracle] recordatorio: esto es WINE · la linea base de daVE tiene que salir de Windows real"
