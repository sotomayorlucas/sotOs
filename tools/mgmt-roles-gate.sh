#!/usr/bin/env bash
# sotOs · Fase 7 · el criterio de salida: una persona con rol de SOLO LECTURA opera en vivo (VM real + mTLS).
# Detalle en tools/mgmt-roles-gate.py.  Necesita KVM y las imagenes (`just build`).  No usa Docker.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[mgmt-roles-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[mgmt-roles-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/mgmt-roles-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
