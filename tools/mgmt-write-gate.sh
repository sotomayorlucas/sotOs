#!/usr/bin/env bash
# sotOs · Fase 6 · el criterio de salida EN VIVO: cambiar un parametro del engano en caliente, revertirlo y ver ambas acciones en la auditoria (VM real + daemon + SSH).
# Detalle en tools/mgmt-write-gate.py.  Necesita KVM y las imagenes (`just build`).  No usa Docker.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[mgmt-write-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[mgmt-write-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/mgmt-write-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
