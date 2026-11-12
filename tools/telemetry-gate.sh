#!/usr/bin/env bash
# sotOs · Fase 3 · la telemetria en vivo contra la VM REAL: base, archivos NDJSON, syslog y WebSocket son el MISMO flujo, aun matando al daemon.
# Detalle en tools/telemetry-gate.py.  Necesita KVM, las imagenes (`just build`), ssh y el daemon (lo compila con `cargo --offline`).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[telemetry-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[telemetry-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/telemetry-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
