#!/usr/bin/env bash
# sotOs · Fase 3 · EXPERIMENTO (no es un gate de la linea de base: tarda ~6 min): cuanto aguanta el canal de auditoria y que le cuesta al atacante.
# Detalle y lectura de los numeros en tools/telemetry-flood.py y docs/management-plane.md §8.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[telemetry-flood] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[telemetry-flood] no se compilo el daemon"; exit 2; }
exec python3 -u tools/telemetry-flood.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml \
    --n 3000 --sessions 4 --cmd ': < /etc/shadow' "$@"
