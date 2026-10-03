#!/usr/bin/env bash
# sotOs · Fase 2 · el canal de control contra la VM real (mgmtd en el guest, UART nueva en COM4/0x2E8).  Detalle en tools/mgmt-gate.py.
# Necesita KVM y las imagenes (`just build`).  Usage: tools/mgmt-gate.sh [--com2] [--timeout S]
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
exec python3 -u tools/mgmt-gate.py "$@"
