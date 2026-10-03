#!/usr/bin/env bash
# sotOs · el parser del canal de control (include/mgmt/mgmt.h) bajo prueba y bajo fuzzing.  Solo host: no necesita KVM ni la VM.
#
#   1. los vectores generados por tools/mgmt_vectors.py (una implementacion INDEPENDIENTE, en Python) coinciden con los
#      commiteados;
#   2. el test unitario en C con ASan+UBSan consume esos vectores (394 comprobaciones);
#   3. se reproducen las entradas de regresion que el fuzzer encontro (tests/fuzz/mgmt/regress/);
#   4. libFuzzer corre un tiempo acotado desde los vectores como semillas, con invariantes: biyeccion (lo que se acepta es lo
#      que se produce), ida y vuelta de tramas, receptor acotado, texto del escritor siempre valido.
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
echo "PASS · mgmt-fuzz-gate"
