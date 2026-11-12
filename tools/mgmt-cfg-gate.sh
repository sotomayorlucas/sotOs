#!/usr/bin/env bash
# sotOs · Fase 6 · el MOTOR de transacciones de configuracion del engano (src/orch/mgmt_cfg_core.c), en el host, sin VM ni Docker.
#
# Lo enlaza contra el REGISTRO STO REAL (src/sto/registry.c) y un backend falso, asi que lo que corre es el mismo codigo que corre en orch:
#   1. pruebas dirigidas (validar/aplicar/verificar/commit/rollback, plazo, comparar-y-cambiar, alineado del STO con lo vivo, deshacer en orden,
#      el caso ABA que solo detecta la version del STO, que un rollback no pise un cambio ajeno, fallos de apply / journal / STO);
#   2. una prueba aleatoria con fallas inyectadas que comprueba invariantes tras CADA operacion;
#   3. 10 MUTANTES del motor (-DMUT_*): la prueba tiene que FALLAR con cada uno.
#
# Lo que esto NO prueba: el backend real (persona/egreso/niveles dentro de orch) ni el cable (mgmtd/CBOR); eso lo prueba tools/mgmt-write-gate.sh con la VM.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
command -v clang >/dev/null || { echo "SKIP · falta clang"; exit 0; }
out=$(mktemp -d /tmp/mgmt-cfg-gate.XXXXXX)
fails=0
check() { if [ "$2" = 0 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fails=$((fails + 1)); fi; }
CF="-std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/orch"
SRC="src/orch/mgmt_cfg_core.c src/sto/registry.c src/test/mgmt_cfg_unit/mgmt_cfg_unit.c"

clang $CF $SRC -o "$out/unit" 2>"$out/cc.log"; check "mgmt_cfg_unit compila sin advertencias (ASan+UBSan, -Werror)" $?
res=$("$out/unit" 2>&1 | tail -1); echo "INFO · $res"
echo "$res" | grep -q " 0 fallas"; check "mgmt_cfg_unit: dirigidas + aleatoria con fallas inyectadas, 0 fallas" $?

for m in MUT_RESTORE_NO_CAS MUT_NO_BASELINE MUT_NO_EXPIRY MUT_NO_ROLLBACK_ON_APPLY_FAIL MUT_NO_VERIFY MUT_REVERT_NO_DRIFT_CHECK MUT_COMMIT_IGNORES_STO MUT_JOURNAL_IGNORED MUT_REVERT_SKIP_UNDO MUT_ROLLBACK_KEEPS_STO; do
	clang $CF -D$m $SRC -o "$out/m" 2>/dev/null
	"$out/m" >/dev/null 2>&1; rc=$?
	if [ "$rc" != 0 ]; then echo "PASS · mutante $m: la prueba FALLA (cazado)"; else echo "FAIL · mutante $m: la prueba PASA (no cazado)"; fails=$((fails + 1)); fi
done
rm -rf "$out"
echo; echo "=== MOTOR DE CONFIGURACION: $([ "$fails" = 0 ] && echo PASS || echo "FAIL ($fails)") ==="
[ "$fails" = 0 ]
