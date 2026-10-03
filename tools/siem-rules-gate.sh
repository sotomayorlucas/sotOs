#!/usr/bin/env bash
# sotOs · Fase 4 · CI de las reglas Sigma con Zircolite sobre sesiones grabadas de la VM real.  No necesita VM, ni OpenSearch, ni KVM.
# Detalle en tools/siem-rules-gate.py.  La primera vez baja Zircolite (version y sha256 fijados en host/siem/zircolite.lock) a ~/.cache/sotos-siem.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
command -v uv >/dev/null || { echo "SKIP · falta uv"; exit 0; }
exec python3 -u tools/siem-rules-gate.py "$@"
