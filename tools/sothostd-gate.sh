#!/usr/bin/env bash
# sotOs · sothostd (el daemon del host del plano de gestion) contra la VM REAL.
#
# Compila el daemon, corre sus pruebas unitarias y de ciclo de vida (contra un QEMU de mentira), y despues lo prueba con
# la VM de verdad: arranque con la linea de QEMU que arma el daemon, consola filtrada por WebSocket, snapshot que
# RESTAURA al invitado (no solo que el comando diga OK), pausa/reanudacion/reset, la VM SOBREVIVE a la muerte del
# daemon y se READOPTA, el log de auditoria con su cadena de hashes, y la imagen dorada intacta.
#
# Es la prueba del criterio de salida de la Fase 1 del roadmap sin abrir una terminal.  Detalle en tools/sothostd-gate.py.
#
# Necesita KVM y las imagenes (`just build`).  Compila con `cargo --offline` (dentro del sandbox del barrido paralelo no
# hay red): la primera vez en un clon nuevo hay que correr `cargo fetch` en host/sothostd.
#
# Usage: tools/sothostd-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[sothostd-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[sothostd-gate] falta $t · corre 'just build'"; exit 2; }; done
command -v cargo >/dev/null || { echo "[sothostd-gate] falta cargo"; exit 2; }
command -v qemu-img >/dev/null || { echo "[sothostd-gate] falta qemu-img (el overlay por instancia)"; exit 2; }

( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[sothostd-gate] no se compilo el daemon (¿falta 'cargo fetch'?)"; exit 2; }

echo "── pruebas unitarias y de ciclo de vida (QEMU de mentira) ──"
( cd host/sothostd && cargo test --offline 2>&1 | grep -E "^test result|FAILED|panicked" )
# `grep` sale 0 aunque haya fallas: la verdad es el codigo de cargo
( cd host/sothostd && cargo test --offline >/dev/null 2>&1 ) || { echo "FAIL · cargo test"; exit 1; }
echo "PASS · cargo test"

echo "── el daemon contra la VM real ──"
exec python3 -u tools/sothostd-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
