#!/bin/sh
# SPDX-License-Identifier: MIT
# Corre todo lo que este repositorio afirma. Sale con 1 si algo falla.
# uso: tests/run_all.sh [--quick]     (--quick omite langsec y el perfil sin escritorio)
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
run "LucAs atiende exactamente 17 llamadas y el andamio grafico ya no existe" python3 tests/check_lucas_syscalls.py
run "anillos de un solo escritor (host)" build/host/ring_test
run "capsulas firmadas (host)" build/host/capsule_test
run "secuencia de capsulas en un slot (host)" build/host/capsule_intake_test
run "DNP3: CRC-16 y bloques (a mano) y contrato (generado), contra un modelo independiente (host)" build/host/dnp3_link_test build/host/dnp3_vectors.txt
run "mercury_gate: separacion entre slots y cupos de conexion (host)" build/host/gate_test
run "mercury_gate: un slot ausente (host)" build/host/gate_test sin-slot1
run "sotFS: WAL con CRC64, cortes a mitad de escritura, bits cambiados, disco lleno y blobs con SHA-256 (host)" build/host/sotfs_test
run "compositor: clics, arrastre, buffers y marcos (host)" build/host/compositor_test
run "cargador de invitados (host)" build/host/loader_test build/guest/modbus_server.elf
run "el invitado es un binario Linux: corre en qemu-aarch64" python3 tests/guest_on_linux.py
run "cargador de invitados con el invitado DNP3 (host)" build/host/loader_test build/guest/dnp3_outstation.elf
run "el invitado DNP3 (opendnp3 sin modificar) es un binario Linux: corre en qemu-aarch64, dentro de las 17 llamadas" python3 tests/dnp3_guest_on_linux.py
run "wayland_bridge: traduccion, pools y copia de pixeles (host)" build/host/bridge_test
run "el mapa de teclado del puente es xkb valido (libxkbcommon del host)" skippable python3 tests/wl_keymap_check.py
run "el cliente Wayland es un cliente Linux: socket, SCM_RIGHTS y memfd reales" python3 tests/wl_client_on_linux.py
run "wayland_bridge con clientes reales en el host: wl_demo y libwayland-client" skippable python3 tests/wl_bridge_on_host.py
run "tunel Wayland de sotHyper en el host: wl_demo -> wl_proxy -> wl_tunnel -> puente, y proxy hostil" python3 tests/wl_tunnel_on_host.py
if [ "${1:-}" != "--quick" ]; then
  run "langsec (heredadas de MercuriOS)" tests/langsec.sh
  run "sotHyper: filtro del tunel (host)" build/host/tunnel_filter_test
  run "perfil sin escritorio: el slot 1 (nanoVM) solo, con sotsh por el serie, en QEMU" python3 tests/smoke_nanovm_mercury.py
fi
run "escritorio unificado en QEMU, un solo arranque: slot 0 LucAs, slot 1 nanoVM, Shadow Twin, cupos por puerto y la ventana de la nanoVM" python3 tests/smoke_qemu.py
run "persistencia en QEMU: un .mrepro de Shadow Twin sobrevive a un reinicio con el mismo disco; watchdog del gemelo; disco dañado" python3 tests/persist_two_boots.py
echo
[ $skipped = 0 ] || echo "OMITIDAS: $skipped (no cuentan como aprobadas)"
[ $fail = 0 ] && echo "TODO OK" || echo "HAY FALLAS"
exit $fail
