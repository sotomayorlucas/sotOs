#!/bin/sh
# uso: tests/cbmc.sh NOMBRE parse|dyn|full [HEADER]
# Corre CBMC sobre el contrato generado out/NOMBRE.h (o sobre el HEADER dado, para mutantes).
#   dyn: como parse, con el buffer como objeto de tamano simbolico (contratos de MAX_BYTES grande).
#   parse: solo reconocedor y parser (A1 a A4).   full: agrega encode(parse(b)) == b (A5).
# La cota de unwinding sale del propio header generado; --unwinding-assertions falla si no alcanza.
set -u
n=$1; mode=$2; hdr=${3:-out/$n.h}
P=$(out/comic-rs prefix "grammars/$n.comic"); PU=$(echo "$P" | tr a-z A-Z)
tag="$(basename "$hdr" .h)_$mode"
case "$mode" in
  parse) extra="-DNO_ENCODE"; key=UNWIND_PARSE ;;
  dyn) extra="-DNO_ENCODE -DDYN"; key=UNWIND_PARSE ;;
  *) extra=""; key=UNWIND_ENCODE ;;
esac
unw=$(grep -o "${PU}_${key} [0-9]*" "$hdr" | cut -d" " -f2)
wrap="out/cbmc_$tag.c"; log="out/cbmc_$tag.log"
printf '#include "%s"\n#include "%s"\n' "$PWD/$hdr" "$PWD/tests/cbmc_harness.c" > "$wrap"
start=$(date +%s)
timeout 500 cbmc "$wrap" -DP="$P" -DPU="$PU" $extra \
  --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --conversion-check \
  --undefined-shift-check --pointer-overflow-check --unwind "$unw" --unwinding-assertions > "$log" 2>&1
rc=$?
echo "$tag: unwind=$unw rc=$rc $(( $(date +%s) - start ))s; $(grep -c ': SUCCESS' "$log") propiedades SUCCESS, $(grep -c ': FAILURE' "$log") FAILURE; $(grep 'VERIFICATION' "$log")"
