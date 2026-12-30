#!/bin/sh
# SPDX-License-Identifier: MIT
# Corre todo lo que este repositorio afirma. Sale con 1 si algo falla.
# uso: tests/run_all.sh [--quick]     (--quick omite langsec y la nanoVM)
set -u
cd "$(dirname "$0")/.."
export PATH="$PWD/third_party/_cache/cargo/bin:$PATH"
export RUSTUP_HOME="$PWD/third_party/_cache/rustup" CARGO_HOME="$PWD/third_party/_cache/cargo"
fail=0
skipped=0
# Una prueba que sale con 77 no pudo correr en este host (falta una biblioteca): se
# informa como OMITIDA, que no es lo mismo que pasar.
skippable() { "$@"; rc=$?; [ $rc = 77 ] && { skipped=$((skipped + 1)); echo "### OMITIDA"; return 0; }; return $rc; }
run() { echo; echo "### $1"; shift; "$@" || { fail=1; echo "### FALLA"; }; }

run "invariantes del SDF" python3 tests/check_sdf.py
run "enlaces de la documentacion" python3 tests/check_links.py
run "el LucAs del slot 0 no crecio: lo grafico solo esta en el slot grafico" python3 tests/check_lucas_split.py
run "anillos de un solo escritor (host)" build/host/ring_test
run "capsulas firmadas (host)" build/host/capsule_test
run "secuencia de capsulas en un slot (host)" build/host/capsule_intake_test
run "compositor: clics, arrastre, buffers y marcos (host)" build/host/compositor_test
run "cargador de invitados (host)" build/host/loader_test build/guest/modbus_server.elf
run "memfd y mmap de un invitado, y su entorno (host)" build/host/guest_shm_test build/guest/wl_demo.elf
run "el invitado es un binario Linux: corre en qemu-aarch64" python3 tests/guest_on_linux.py
run "wayland_bridge: traduccion, pools y copia de pixeles (host)" build/host/bridge_test
run "el mapa de teclado del puente es xkb valido (libxkbcommon del host)" skippable python3 tests/wl_keymap_check.py
run "el cliente Wayland es un cliente Linux: socket, SCM_RIGHTS y memfd reales" python3 tests/wl_client_on_linux.py
run "wayland_bridge con clientes reales en el host: wl_demo y libwayland-client" skippable python3 tests/wl_bridge_on_host.py
if [ "${1:-}" != "--quick" ]; then
  run "langsec (heredadas de MercuriOS)" tests/langsec.sh
  run "sotHyper: filtro del tunel (host)" build/host/tunnel_filter_test
  run "sotHyper: nanoVM detras de Mercury, en QEMU" python3 tests/smoke_nanovm_mercury.py
fi
run "corte vertical v0.1 y escritorio interactivo v0.2 en QEMU" python3 tests/smoke_qemu.py
echo
[ $skipped = 0 ] || echo "OMITIDAS: $skipped (no cuentan como aprobadas)"
[ $fail = 0 ] && echo "TODO OK" || echo "HAY FALLAS"
exit $fail
