#!/usr/bin/env bash
# witness_unit · compila, corre, verifica desde afuera y prueba que cada mutante se note (en la prueba o en el verificador).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
D=$(mktemp -d) || exit 2; trap 'rm -rf "$D"' EXIT
SRC="src/test/witness_unit/witness_unit.c src/procd/witness.c src/procd/handlers_lifecycle.c src/procd/table.c
     src/sottrace/trace.c src/sottrace/commit.c src/sotos/sha256.c"
build() { local o=$1; shift # shellcheck disable=SC2086
    cc -std=gnu11 -O1 "$@" -DSOTTRACE_COMMIT_TICKS=200000ull -include src/test/witness_unit/fake_uart.h \
       -I include -I sotkernel/include -I sotkernel/libsot $SRC -o "$o"; }
# procd y sottrace cuentan por stdout lo que hacen: aca sobra
runs() { "$1" "$1.canal" "$1.detalle" > /dev/null; }

build "$D/unit" -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all || exit 1
runs "$D/unit" && python3 src/test/witness_unit/tamper.py "$D/unit.canal" "$D/unit.detalle" || exit 1
mutant() {
    build "$D/$1" -w "-D$1" || { echo "[witness-unit] FAIL · $1 no compila"; return 1; }
    if runs "$D/$1" 2> /dev/null && python3 tools/testimony-verify.py "$D/$1.canal" "$D/$1.detalle" > /dev/null; then
        echo "[witness-unit] FAIL · el mutante $1 no fue detectado"; return 1; fi
    echo "[witness-unit] mutante $1 detectado"
}
pids=()
for m in MUT_WITNESS_NO_WAIT MUT_WITNESS_GLUE MUT_WITNESS_SKIPS_N MUT_WITNESS_AFTER MUT_COMMIT_UNCHAINED MUT_COMMIT_FORGETS \
         MUT_COMMIT_RESET_BLIND; do mutant "$m" & pids+=($!); done
bad=0; for p in "${pids[@]}"; do wait "$p" || bad=1; done; exit $bad
