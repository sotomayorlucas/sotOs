#!/usr/bin/env bash
# sotOs · Fase 7 · secretos fuera del repositorio: escaner con autoprueba (planta un caso de cada regla) sobre lo versionado, y los almacenes locales (0600/0700, fuera de un arbol git).
# Detalle en tools/secrets-gate.py.  Solo host.  Exit: 0 PASS · 1 FAIL
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
python3 -u tools/secrets-gate.py "$@"; rc=$?
[ $rc -eq 0 ] && echo "=== SECRETOS: PASS ===" || echo "=== SECRETOS: FAIL ==="
exit $rc
