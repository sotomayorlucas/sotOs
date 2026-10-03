#!/usr/bin/env bash
# sotOs · Fase 5 · el criterio de salida EN VIVO: un atacante entra al engano (SSH, VM real), salta el hallazgo en Security Analytics, el IoC queda en MISP, sale una regla Sigma que cierra el
# ciclo y Graph Hunter muestra el grafo.  Detalle en tools/intel-live-gate.py.  Necesita KVM, Docker, las imagenes (`just build`), uv, ~9 GB de RAM libres si hay que levantar OpenSearch y MISP.
# NO entra en la linea de base paralela (corre dentro de bwrap: sin socket de Docker); se corre en serie, como siem-gate.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
command -v docker >/dev/null || { echo "SKIP · no hay docker"; exit 0; }
command -v uv >/dev/null || { echo "SKIP · falta uv"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[intel-live-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[intel-live-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/intel-live-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
