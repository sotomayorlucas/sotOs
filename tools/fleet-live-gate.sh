#!/usr/bin/env bash
# sotOs · Fase 8 · el criterio de salida EN VIVO: varias instancias desde UNA plantilla en UNA accion, vistas en un panel comun (VM real + daemon + SSH).
# Detalle en tools/fleet-live-gate.py.  Necesita KVM, las imagenes (`just build`) y ~9 GiB de RAM libre (tres VM de 4 GiB).  No usa Docker.
# sotk-serial: ocupa ~7 GiB reales de RAM y arranca tres VM a la vez: no puede correr en paralelo con otros gates
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[fleet-live-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[fleet-live-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/fleet-live-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
