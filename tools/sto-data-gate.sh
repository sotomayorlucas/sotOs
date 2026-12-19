#!/usr/bin/env bash
# sotOs · el plano de DATOS del servidor STO (v4): contenido en etapa, instalacion todo-o-nada, versiones y deshacer.  Sin VM ni Docker.
#
#   1. src/test/sto_unit (ASan+UBSan): pruebas dirigidas + una aleatoria contra un modelo de referencia escrito aparte.
#   2. 9 MUTANTES de src/sto/registry.c (-DMUT_*): el programa tiene que FALLAR con cada uno.
#   3. formal/tla/STOData.tla con TLC: el modelo se sostiene (exhaustivo en sus cotas) y, con los interruptores UseCAS=FALSE / RestoreVersion=FALSE,
#      TLC ENCUENTRA la violacion (las invariantes tienen filo).  SKIP de esta parte sin java o sin tla2tools.jar.
#
# Lo que esto NO prueba: que registry.c implemente el modelo (lo cubren 1 y 2) ni que el servidor IPC de ipc.c arme bien los mensajes (lo cubre el gate en vivo).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
command -v clang >/dev/null || { echo "SKIP · falta clang"; exit 0; }
out=$(mktemp -d /tmp/sto-data-gate.XXXXXX)
fails=0
check() { if [ "$2" = 0 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fails=$((fails + 1)); fi; }
CF="-std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror -Iinclude"

clang $CF src/sto/registry.c src/test/sto_unit/sto_unit.c -o "$out/sto_unit" 2>"$out/cc.log"; check "sto_unit compila sin advertencias (ASan+UBSan, -Werror)" $?
res=$("$out/sto_unit" 2>&1 | tail -1); echo "INFO · $res"
echo "$res" | grep -q " 0 fallas"; check "sto_unit: dirigidas + aleatoria contra el modelo de referencia, 0 fallas" $?

for m in MUT_NO_QUOTA_PRECHECK MUT_NO_BEFORE_IMAGE MUT_RYW_OFF MUT_UNDO_NO_OWNER MUT_UNDO_REUSABLE MUT_UNDO_NO_CAS MUT_UNDO_PARTIAL_CAS MUT_UNDO_NO_LOG MUT_UNDO_KEEP_VERSION; do
	clang $CF -D$m src/sto/registry.c src/test/sto_unit/sto_unit.c -o "$out/m" 2>/dev/null
	"$out/m" >/dev/null 2>&1; rc=$?
	if [ "$rc" != 0 ]; then echo "PASS · mutante $m: la prueba FALLA (cazado)"; else echo "FAIL · mutante $m: la prueba PASA (no cazado)"; fails=$((fails + 1)); fi
done

JAR="${TLA2TOOLS:-$HOME/.local/share/tla2tools.jar}"
# Donde suele quedar el jar: la variable, la carpeta personal, y las dos rutas de una instalacion de sistema.
for _j in "${TLA2TOOLS:-}" "$HOME/.local/share/tla2tools.jar" /usr/local/share/tla/tla2tools.jar /usr/share/java/tla2tools.jar; do
    if [ -n "$_j" ] && [ -f "$_j" ]; then JAR="$_j"; break; fi
done
if command -v java >/dev/null && [ -f "$JAR" ]; then
	tlc() { ( cd formal/tla && java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -deadlock -workers 4 -metadir "$out/tlc-$1" -config "$2" STOData.tla 2>&1 ); }
	r=$(tlc base STOData.cfg); echo "$r" | grep -q "No error has been found"; check "TLC: STOData se sostiene (exhaustivo: $(echo "$r" | grep -o '[0-9]* distinct states found' | tail -1))" $?
	for c in nocas keepver; do
		r=$(tlc $c STOData-$c.cfg); echo "$r" | grep -q "Invariant UndoRestores is violated"; check "TLC: con el defecto «$c» reintroducido en el modelo, UndoRestores se VIOLA (la invariante tiene filo)" $?
	done
else
	echo "SKIP · TLC (falta java o tla2tools.jar): la parte formal no se corrio"
fi
rm -rf "$out"
echo; echo "=== STO DATOS: $([ "$fails" = 0 ] && echo PASS || echo "FAIL ($fails)") ==="
[ "$fails" = 0 ]
