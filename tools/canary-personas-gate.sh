#!/usr/bin/env bash
# sotOs · Fase 8 · los señuelos de CADA persona (Alpine, Debian, Fedora, SUSE) emiten el evento de lectura de un señuelo (sot_kind 12) y la regla Sigma «lee credenciales» lo ve (VM real + daemon + SSH).
# Detalle en tools/canary-personas-gate.py.  Necesita KVM y las imagenes (`just build`).  No usa Docker.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[canary-personas-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[canary-personas-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/canary-personas-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
