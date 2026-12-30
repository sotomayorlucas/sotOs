#!/bin/sh
# SPDX-License-Identifier: MIT
# Corre todo lo que este repositorio afirma. Sale con 1 si algo falla.
# uso: tests/run_all.sh [--quick]     (--quick omite langsec y la nanoVM)
set -u
cd "$(dirname "$0")/.."
export PATH="$PWD/third_party/_cache/cargo/bin:$PATH"
export RUSTUP_HOME="$PWD/third_party/_cache/rustup" CARGO_HOME="$PWD/third_party/_cache/cargo"
fail=0
run() { echo; echo "### $1"; shift; "$@" || { fail=1; echo "### FALLA"; }; }

run "invariantes del SDF" python3 tests/check_sdf.py
run "enlaces de la documentacion" python3 tests/check_links.py
run "anillos de un solo escritor (host)" build/host/ring_test
run "capsulas firmadas (host)" build/host/capsule_test
run "cargador de invitados (host)" build/host/loader_test build/guest/modbus_server.elf
run "el invitado es un binario Linux: corre en qemu-aarch64" python3 tests/guest_on_linux.py
if [ "${1:-}" != "--quick" ]; then
  run "langsec (heredadas de MercuriOS)" tests/langsec.sh
  run "sotHyper: filtro del tunel (host)" build/host/tunnel_filter_test
  run "sotHyper: nanoVM detras de Mercury, en QEMU" python3 tests/smoke_nanovm_mercury.py
fi
run "corte vertical v0.1 en QEMU" python3 tests/smoke_qemu.py
echo
[ $fail = 0 ] && echo "TODO OK" || echo "HAY FALLAS"
exit $fail
