#!/usr/bin/env bash
# sotOs · Fase 8 · la FLOTA de sothostd, SIN VM: las pruebas del daemon contra un QEMU de mentira + el instalador del host + (con --mutants) los mutantes de la flota.
#
#   1. cargo test: la flota (host/sothostd/tests/fleet.rs: crear / lanzar tres / todo o nada / tope / puertos y MAC unicos / readopcion al reabrir / clonar desde un snapshot / destruir / la guarda de
#      memoria / roles por HTTP y reenvio de las rutas por instancia / la guarda se aplica UNA vez / plantillas entregadas) y las unitarias (fleet.rs, rbac.rs, config.rs, vm.rs::mem_tests);
#   2. el instalador (tools/install-host-gate.sh): instala en un prefijo temporal, el daemon instalado arranca y ve las plantillas, es idempotente, la unidad de systemd tiene KillMode=process y
#      con systemd de VERDAD un reinicio del servicio no mata a las VM;
#   3. (solo con --mutants) los mutantes de la flota (tools/sothostd-auth-mutants.py --set fleet): cada uno rompe una defensa de la flota y alguna prueba tiene que fallar; mas un control que sobrevive.
#
# Lo que esto NO prueba: varias VM de verdad a la vez ni el panel en un navegador (tools/fleet-live-gate.sh y tools/sothostd-ui-gate.sh), ni libvirt (docs/libvirt-evaluation.md es una evaluacion de escritorio).
# Usage: tools/sothostd-fleet-gate.sh [--mutants]     (por omision SIN mutantes: ~2 min; con ellos ~35 min)     Exit: 0 PASS · 1 FAIL · 2 falta una herramienta
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
for t in cargo python3 openssl curl; do command -v "$t" >/dev/null || { echo "[fleet-gate] falta $t"; exit 2; }; done
fail=0
check() { if [ "$2" -eq 0 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }

echo "── 1. cargo test (la flota contra un QEMU de mentira) ──"
LOG="$(mktemp "${HOME}/.cache/fleet-gate.cargo.XXXXXX")"; trap 'rm -f "$LOG"' EXIT
( cd host/sothostd && cargo test --offline 2>&1 | tee "$LOG" | grep -E "^test result|FAILED|panicked" )
n=$(grep -E "^test result: ok" "$LOG" | grep -oE "[0-9]+ passed" | awk '{s+=$1} END {print s+0}')
fl=$(grep -A200 "Running tests/fleet.rs" "$LOG" | grep -m1 "^test result" | grep -oE "[0-9]+ passed" | awk '{print $1}')
! grep -qE "^test result: FAILED|^error" "$LOG"; check "cargo test: $n pruebas, 0 fallas (${fl:-?} de integracion de la flota)" $?

echo "── 2. el instalador del host ──"
bash tools/install-host-gate.sh; check "el instalador instala, arranca, es idempotente y la unidad conserva las VM al reiniciar" $?

if [ "${1:-}" = "--mutants" ]; then
    echo "── 3. mutantes de la flota ──"
    python3 tools/sothostd-auth-mutants.py --set fleet; check "los mutantes de la flota se cazan y el de control sobrevive" $?
fi
echo
[ $fail -eq 0 ] && echo "=== SOTHOSTD FLEET: PASS ===" || echo "=== SOTHOSTD FLEET: FAIL ==="
exit $fail
