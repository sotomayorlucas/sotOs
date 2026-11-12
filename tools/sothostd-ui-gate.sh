#!/usr/bin/env bash
# sotOs · la UI web de sothostd en un NAVEGADOR REAL (Chrome headless por DevTools) contra la VM real.
#
# Ejecuta la pagina de verdad -- app.js, xterm.js, la CSP, los botones -- y es el criterio de salida de la Fase 1 literal:
# bootear, ver la consola, resetear y restaurar un snapshot desde el navegador sin abrir una terminal.  Detalle en
# tools/sothostd-ui-gate.py.  Sin Chrome/Chromium sale SKIP.
#
# Necesita KVM, las imagenes (`just build`) y el daemon compilado (lo compila con `cargo --offline`).
# Usage: tools/sothostd-ui-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ! command -v google-chrome >/dev/null && ! command -v google-chrome-stable >/dev/null && ! command -v chromium >/dev/null && ! command -v chromium-browser >/dev/null; then
  echo "SKIP · no hay Chrome/Chromium"; exit 0; fi
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[sothostd-ui-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[sothostd-ui-gate] falta $t · corre 'just build'"; exit 2; }; done
command -v cargo >/dev/null || { echo "[sothostd-ui-gate] falta cargo"; exit 2; }
command -v qemu-img >/dev/null || { echo "[sothostd-ui-gate] falta qemu-img"; exit 2; }
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[sothostd-ui-gate] no se compilo el daemon (¿falta 'cargo fetch'?)"; exit 2; }
exec python3 -u tools/sothostd-ui-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
