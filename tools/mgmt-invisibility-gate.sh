#!/usr/bin/env bash
# sotOs · Fase 2 · R1 · el canal de control (COM4 + mgmtd) es invisible para lucAs y daVE.  Detalle en tools/mgmt-invisibility-gate.py.
# Arranca la VM dos veces (con y sin la UART).  Necesita KVM y las imagenes (`just build`).  Usage: tools/mgmt-invisibility-gate.sh [--keep]
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
exec python3 -u tools/mgmt-invisibility-gate.py "$@"
