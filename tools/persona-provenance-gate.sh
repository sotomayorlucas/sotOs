#!/usr/bin/env bash
# lucAs · EL PORTIN DE PROCEDENCIA
#
# Los binarios que corren dentro de una persona son binarios REALES de la
# distro, traidos de sus repos oficiales.  Eso solo vale si se puede comprobar,
# y comprobarlo es esto:
#
#   1 · INTEGRIDAD · cada archivo del manifiesto sigue siendo BYTE A BYTE el que
#       se importo.  Sin esto, un fixture se puede reemplazar en el arbol y
#       nadie se entera: es el unico camino por el que un binario que nadie
#       audito entra a correr dentro de la caja.
#   2 · VERIFICACION · ninguno entro con el verificador de su distro en rojo.
#   3 · HUERFANOS · todo binario que se empaqueta tiene procedencia.  Un fixture
#       sin manifiesto es exactamente el estado del que venimos: cuarenta
#       archivos y ninguna linea que diga de donde salieron.
#
# Los huerfanos se cuentan contra un TOPE escrito abajo, no se ignoran.  Bajar
# ese tope es el trabajo; que suba es una regresion y el portin lo dice.
#
# Exit: 0 = PASS · 1 = FAIL
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

# El tope de huerfanos · los fixtures que todavia no pasaron por el importador.
# Cada uno reimportado lo baja · el portin avisa cuando hay que bajarlo.
ORPHAN_CAP=34

BINDIR=src/test/sotOs-glibc-dyn/bin
MANDIR=src/test/personas

echo "=== PROCEDENCIA DE LOS BINARIOS DE PERSONA ==="
fails=0
fail(){ echo "FAIL · $1"; fails=$((fails+1)); }
ok(){   echo "OK   · $1"; }

shopt -s nullglob
mans=("$MANDIR"/*.manifest)
if [ ${#mans[@]} -eq 0 ]; then
    fail "no hay ningun manifiesto en $MANDIR"
else
    ok "${#mans[@]} manifiesto(s) de persona"
fi

covered=""
n_files=0
for m in "${mans[@]}"; do
    persona="$(basename "$m" .manifest)"
    img="$(awk -F'\t' '/^image/{print $2}' "$m")"
    dig="$(awk -F'\t' '/^digest/{print $2}' "$m")"
    [ -n "$img" ] || fail "$persona · el manifiesto no dice de que imagen salio"
    case "$dig" in
      *@sha256:*) ok "$persona · imagen anclada por digest" ;;
      *) fail "$persona · sin digest de imagen · «$img» es una etiqueta movil y la procedencia no reproduce nada" ;;
    esac

    while read -r f pkg ver verif sum; do
        [ -n "$f" ] || continue
        n_files=$((n_files+1))
        if [ ! -f "$f" ]; then
            fail "$persona · $f esta en el manifiesto y NO en el arbol"; continue
        fi
        real="$(sha256sum "$f" | cut -d' ' -f1)"
        if [ "$real" != "$sum" ]; then
            fail "$persona · $f CAMBIO desde que se importo"
            echo "       manifiesto: $sum"
            echo "       en el arbol: $real"
            continue
        fi
        case "$verif" in
          MISMATCH) fail "$persona · $f entro con el verificador de la distro en rojo" ;;
        esac
        [ -n "$pkg" ] && [ "$pkg" != "-" ] || fail "$persona · $f sin paquete de origen"
        [ -n "$ver" ] && [ "$ver" != "-" ] || fail "$persona · $f sin version de origen"
        covered="$covered $(basename "$f")"
    done < <(grep -a '^src/' "$m")
done
[ "$fails" -eq 0 ] && ok "$n_files archivo(s) con procedencia · sha256 coincide en todos"

# ── HUERFANOS · lo que se empaqueta y nadie sabe de donde salio ──────────────
orphans=0
orphan_list=""
for b in "$BINDIR"/*; do
    n="$(basename "$b")"
    case " $covered " in *" $n "*) continue;; esac
    orphans=$((orphans+1)); orphan_list="$orphan_list $n"
done
if [ "$orphans" -gt "$ORPHAN_CAP" ]; then
    fail "$orphans fixture(s) SIN procedencia · el tope es $ORPHAN_CAP"
    echo "       nuevos:$orphan_list"
elif [ "$orphans" -lt "$ORPHAN_CAP" ]; then
    ok "$orphans sin procedencia · BAJO del tope $ORPHAN_CAP · actualizalo en este archivo"
else
    ok "$orphans sin procedencia · igual al tope $ORPHAN_CAP (deuda conocida)"
fi

# ── EL MANIFIESTO NO PUEDE VIAJAR DENTRO DE LA CAJA ──────────────────────────
if grep -rqa "personas/.*\.manifest" src/CMakeLists.txt tools/*binstore* tools/*sysroot* 2>/dev/null; then
    fail "algun empaquetador referencia los manifiestos · un inventario de lo falsificado NO puede ir dentro"
else
    ok "los manifiestos no los empaqueta nadie"
fi

echo
if [ "$fails" -eq 0 ]; then
    echo "=== persona-provenance-gate: PASS ==="; exit 0
else
    echo "=== persona-provenance-gate: FAIL ($fails) ==="; exit 1
fi
