#!/usr/bin/env bash
# sotOs · el diseñador de personas de punta a punta: una persona nueva se diseña por la API, se lanza con una instancia y el atacante SSH la ve
# entera (VM real + daemon + SSH).  Detalle en tools/persona-designer-gate.py.  Necesita KVM, las imagenes (`just build`) y ~4,5 GiB libres.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[persona-designer-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
( cd host/sothostd && cargo build --release --offline 2>&1 | tail -3 ) || exit 2
[ -x host/sothostd/target/release/sothostd ] || { echo "[persona-designer-gate] no se compilo el daemon"; exit 2; }
exec python3 -u tools/persona-designer-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml "$@"
