#!/usr/bin/env bash
# sotOs · el parser del canal de control (include/mgmt/mgmt.h) bajo prueba y bajo fuzzing.  Solo host: no necesita KVM ni la VM.
#
#   1. los vectores generados por tools/mgmt_vectors.py (una implementacion INDEPENDIENTE, en Python) coinciden con los
#      commiteados;
#   2. el test unitario en C con ASan+UBSan consume esos vectores (394 comprobaciones);
#   3. se reproducen las entradas de regresion que el fuzzer encontro (tests/fuzz/mgmt/regress/);
#   4. libFuzzer corre un tiempo acotado desde los vectores como semillas, con invariantes: biyeccion (lo que se acepta es lo
#      que se produce), ida y vuelta de tramas, receptor acotado, texto del escritor siempre valido.
#   5. Fase 6: el segundo parser de bytes del host dentro del guest (src/mgmtd/cfg_parse.c: de CBOR a las palabras de PREPARE/COMMIT/ROLLBACK/REVERT/TXN) tiene
#      su prueba unitaria (ASan+UBSan), su fuzzer (invariantes: acotado e idempotente) y sus mutantes: cada uno tiene que hacer fallar la prueba Y el fuzzer.
#
# El lado Rust (host/sothostd/src/ctl_proto.rs) consume los MISMOS vectores y tiene su propia prueba de propiedades.
#
# Usage: tools/mgmt-fuzz-gate.sh [segundos_de_fuzz]     (por defecto 60; MGMT_FUZZ_SEED fija la semilla)
# Exit:  0 PASS · 1 FAIL · 2 falta una herramienta
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
SECS="${1:-60}"
SEED="${MGMT_FUZZ_SEED:-7}"
for t in clang python3; do command -v "$t" >/dev/null || { echo "[mgmt-fuzz] falta $t"; exit 2; }; done
W="$(mktemp -d "${TMPDIR:-/tmp}/mgmt-fuzz.XXXXXX")" || exit 2
trap 'rm -rf "$W"' EXIT
fail() { echo "FAIL · $*"; exit 1; }

echo "── 1. vectores independientes (Python) == los commiteados ──"
python3 tools/mgmt_vectors.py --check || fail "los vectores commiteados no coinciden con los que genera mgmt_vectors.py"

echo "── 2. test unitario en C (ASan+UBSan) ──"
clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror -Iinclude \
    src/mgmtd/mgmt_core.c src/test/mgmt_unit/mgmt_unit.c -o "$W/mgmt_unit" || fail "no compila mgmt_unit"
"$W/mgmt_unit" | tail -3 || fail "mgmt_unit"
"$W/mgmt_unit" >/dev/null || fail "mgmt_unit"

echo "── 3. fuzzer: regresiones ──"
clang -std=c11 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -Iinclude \
    src/mgmtd/mgmt_core.c src/test/mgmt_fuzz/fuzz_mgmt.c -o "$W/fuzz_mgmt" || fail "no compila el fuzzer"
nreg=$(find tests/fuzz/mgmt/regress -type f | wc -l)
[ "$nreg" -ge 1 ] || fail "no hay entradas de regresion"
"$W/fuzz_mgmt" -runs=0 tests/fuzz/mgmt/regress/ >"$W/reg.log" 2>&1 || { tail -20 "$W/reg.log"; fail "una entrada de regresion rompe el parser"; }
echo "PASS · $nreg entradas de regresion reproducidas"

echo "── 4. fuzzer: ${SECS}s desde los vectores ──"
mkdir -p "$W/corpus"
python3 tools/mgmt_vectors.py --corpus "$W/corpus" >/dev/null || fail "no se pudo generar el corpus"
"$W/fuzz_mgmt" -max_total_time="$SECS" -seed="$SEED" -timeout=5 -rss_limit_mb=2048 -print_final_stats=1 \
    "$W/corpus" tests/fuzz/mgmt/regress/ >"$W/fuzz.log" 2>&1
rc=$?
grep -E "^Done|stat::number_of_executed_units|stat::average_exec" "$W/fuzz.log"
if [ $rc -ne 0 ]; then
    grep -E "ERROR|SUMMARY|Test unit written|crash-|deadly" "$W/fuzz.log" | head -10
    mkdir -p tests/fuzz/mgmt/found && cp -f crash-* tests/fuzz/mgmt/found/ 2>/dev/null
    fail "el fuzzer encontro algo (rc=$rc) · la entrada quedo en tests/fuzz/mgmt/found/: minimizarla y pasarla a regress/"
fi
echo "── 5. cfg_parse (Fase 6): prueba unitaria, mutantes y fuzzer ──"
CP="-Iinclude -Isrc/mgmtd src/mgmtd/mgmt_core.c src/mgmtd/cfg_parse.c"
CPU=src/test/cfg_parse_unit/cfg_parse_unit.c; CPF=src/test/cfg_parse_fuzz/fuzz_cfg_parse.c
# libFuzzer ESCRIBE en el primer directorio de corpus lo que descubre: las semillas del repositorio se copian y el fuzzer trabaja sobre la copia (si no, cada corrida ensucia el arbol)
cpseeds() { rm -rf "$W/cpcorpus"; mkdir -p "$W/cpcorpus"; cp tests/fuzz/cfg_parse/seeds/* "$W/cpcorpus/"; }
clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror $CP $CPU -o "$W/cfg_parse_unit" || fail "no compila cfg_parse_unit"
"$W/cfg_parse_unit" | tail -1; "$W/cfg_parse_unit" >/dev/null || fail "cfg_parse_unit"
clang -std=c11 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -Wall -Wextra -Werror $CP $CPF -o "$W/fuzz_cfg_parse" || fail "no compila fuzz_cfg_parse"
for M in MUT_UNKNOWN_KEYS MUT_NO_MAX_ITEMS MUT_FLAGS_ANY MUT_KEEP_ON_FAIL MUT_EMPTY_OK; do
    clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -D$M $CP $CPU -o "$W/cp_mu" 2>/dev/null || fail "no compila el mutante $M"
    "$W/cp_mu" >/dev/null 2>&1 && fail "el mutante $M PASA la prueba unitaria: la prueba no ve ese defecto"
    clang -std=c11 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -D$M $CP $CPF -o "$W/cp_mf" 2>/dev/null || fail "no compila el fuzzer del mutante $M"
    cpseeds
    ( cd "$W" && ./cp_mf -max_total_time=10 -seed="$SEED" -timeout=5 cpcorpus/ >cp_mf.log 2>&1 ) && fail "el mutante $M sobrevive al fuzzer (10 s)"
    rm -f "$W"/crash-*
    echo "PASS · $M muere en la prueba unitaria y en el fuzzer"
done
nreg=$(find tests/fuzz/cfg_parse/regress -type f | wc -l)
"$W/fuzz_cfg_parse" -runs=0 tests/fuzz/cfg_parse/seeds/ tests/fuzz/cfg_parse/regress/ >"$W/cpreg.log" 2>&1 || { tail -20 "$W/cpreg.log"; fail "una semilla o una regresion rompe cfg_parse"; }
echo "PASS · cfg_parse: semillas y $nreg regresiones reproducidas"
CPS=$(( SECS / 2 )); [ "$CPS" -ge 10 ] || CPS=10
cpseeds
"$W/fuzz_cfg_parse" -max_total_time="$CPS" -seed="$SEED" -timeout=5 -rss_limit_mb=2048 -print_final_stats=1 "$W/cpcorpus/" tests/fuzz/cfg_parse/regress/ >"$W/cpfuzz.log" 2>&1
rc=$?
grep -E "^Done|stat::number_of_executed_units" "$W/cpfuzz.log"
if [ $rc -ne 0 ]; then
    grep -E "ERROR|SUMMARY|Test unit written|crash-|deadly" "$W/cpfuzz.log" | head -10
    mkdir -p tests/fuzz/cfg_parse/found && cp -f crash-* tests/fuzz/cfg_parse/found/ 2>/dev/null
    fail "el fuzzer de cfg_parse encontro algo (rc=$rc) · la entrada quedo en tests/fuzz/cfg_parse/found/: minimizarla y pasarla a regress/"
fi
echo "PASS · mgmt-fuzz-gate"
