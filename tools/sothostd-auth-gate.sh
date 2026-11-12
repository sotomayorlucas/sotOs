#!/usr/bin/env bash
# sotOs · Fase 7 · la autenticacion (mTLS) y los roles de sothostd, SIN VM: pruebas unitarias del daemon + el listener TLS real + los MUTANTES que rompen cada defensa a proposito.
#
#   1. cargo test: la matriz de roles contra todas las rutas (el catalogo del codigo == el del documento), la guarda (Host, Origin, identidad, rol, CSRF, ritmo), el gestor de configuracion
#      (el rol sale de QUE se cambia), y 11 pruebas contra el listener TLS real (sin certificado, de otra CA, fuera del roster, TLS 1.2, revocacion con un WebSocket abierto, el teclado de la
#      consola solo para el admin, el tope de apretones de manos, una clave privada legible);
#   2. (solo con --mutants) 35 mutantes (tools/sothostd-auth-mutants.py): cada uno rompe una defensa y alguna prueba tiene que fallar; mas un mutante de CONTROL que no cambia nada y tiene que sobrevivir;
#   3. el escaner de secretos (tools/secrets-gate.py) con su autoprueba.
#
# Lo que esto NO prueba: el navegador con un certificado de cliente instalado de verdad ni un tunel SSH/VPN reales (ver docs/management-plane.md §12); lo del invitado esta en tools/mgmt-exposure-gate.py.
# Usage: tools/sothostd-auth-gate.sh [--mutants]    (por omision SIN mutantes: ~1 min; con ellos ~25 min)      Exit: 0 PASS · 1 FAIL · 2 falta una herramienta
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
for t in cargo python3 openssl; do command -v "$t" >/dev/null || { echo "[auth-gate] falta $t"; exit 2; }; done
fail=0
check() { if [ "$2" -eq 0 ]; then echo "PASS · $1"; else echo "FAIL · $1"; fail=1; fi; }

echo "── 1. cargo test (unitarias + listener TLS real) ──"
( cd host/sothostd && cargo test --offline 2>&1 | tee /tmp/sothostd-auth-gate.cargo.log | grep -E "^test result|FAILED|panicked" )
n=$(grep -E "^test result: ok" /tmp/sothostd-auth-gate.cargo.log | grep -oE "[0-9]+ passed" | awk '{s+=$1} END {print s+0}')
! grep -qE "^test result: FAILED|^error" /tmp/sothostd-auth-gate.cargo.log; check "cargo test: $n pruebas, 0 fallas" $?
rm -f /tmp/sothostd-auth-gate.cargo.log

echo "── 2. el escaner de secretos ──"
python3 tools/secrets-gate.py --no-local; check "ningun secreto sin justificar en lo versionado (y su autoprueba caza cada regla)" $?

if [ "${1:-}" = "--mutants" ]; then
    echo "── 3. mutantes de la autenticacion y los roles ──"
    python3 tools/sothostd-auth-mutants.py; check "los 35 mutantes se cazan y el de control sobrevive" $?
fi
echo
[ $fail -eq 0 ] && echo "=== SOTHOSTD AUTH: PASS ===" || echo "=== SOTHOSTD AUTH: FAIL ==="
exit $fail
