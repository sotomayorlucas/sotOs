#!/usr/bin/env bash
# sotOs · Fase 5 · el gate OFFLINE de la cadena engano -> inteligencia -> deteccion: extraccion, ATT&CK, STIX 2.1, MISP (conversion), reglas Sigma generadas con Zircolite y Graph Hunter.
# No necesita VM, ni OpenSearch, ni MISP, ni KVM.  Detalle en tools/intel-gate.py.  La primera vez arma el entorno aislado de host/intel (uv, red) y baja los datos de ATT&CK y Zircolite
# (version y sha256 fijados); sin uv, sin red o sin el repositorio de Graph Hunter lo que no puede probar da SKIP, no PASS.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
command -v uv >/dev/null || { echo "SKIP · falta uv"; exit 0; }
exec python3 -u tools/intel-gate.py "$@"
