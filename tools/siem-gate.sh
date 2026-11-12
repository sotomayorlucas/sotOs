#!/usr/bin/env bash
# sotOs · Fase 4 · el criterio de salida EN VIVO: actividad del engano -> hallazgo en OpenSearch, con la latencia medida (VM real + Docker + Chrome).
# Detalle en tools/siem-gate.py.  Necesita KVM, Docker, las imagenes (`just build`), ~5 GB de RAM libres; si el stack del SIEM ya esta arriba lo reutiliza.
# NO entra en la linea de base paralela (corre dentro de bwrap: sin socket de Docker); se corre en serie, como telemetry-flood.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
command -v docker >/dev/null || { echo "SKIP · no hay docker"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[siem-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[siem-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/siem-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
