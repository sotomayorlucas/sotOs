#!/bin/sh
# SPDX-License-Identifier: MIT
# Corre todo lo que este repositorio afirma. Sale con 1 si algo falla.
# uso: tests/run_all.sh [--quick]     (--quick omite langsec y el perfil sin escritorio)
#
# La arquitectura bajo prueba llega por el entorno (SOTOS_ARCH, que pone `make test`; sin
# ella es aarch64). La lista de pruebas es UNA: lo que una placa no tiene (hoy, sotHyper en
# RISC-V) lo dice la propia prueba y sale como OMITIDA, con el motivo, nunca como aprobada.
set -u
cd "$(dirname "$0")/.."
export SOTOS_ARCH="${SOTOS_ARCH:-aarch64}"
# Dónde están los binarios lo dice `make` (SOTOS_BUILD). Corrido a mano vale la misma regla que
# en el Makefile y en tests/board.py: la arquitectura por defecto en build/, el resto en
# build/<arquitectura>/.
[ "$SOTOS_ARCH" = aarch64 ] && B=build || B="build/$SOTOS_ARCH"
B="${SOTOS_BUILD:-$B}"
export SOTOS_BUILD="$B"
[ -d "$B" ] || { echo "no existe $B: correr 'make ARCH=$SOTOS_ARCH' primero" >&2; exit 1; }
echo "### arquitectura: $SOTOS_ARCH (binarios en $B)"
export PATH="$PWD/third_party/_cache/cargo/bin:$PATH"
export RUSTUP_HOME="$PWD/third_party/_cache/rustup" CARGO_HOME="$PWD/third_party/_cache/cargo"
fail=0
skipped=0
# Las partes que una prueba omite por dentro (tests/board.py, omitted()) se juntan acá.
export SOTOS_OMITTED="$(mktemp)"
trap 'rm -f "$SOTOS_OMITTED"' EXIT
# Una prueba que sale con 77 no pudo correr en este host (falta una biblioteca): se
# informa como OMITIDA, que no es lo mismo que pasar.
skippable() { "$@"; rc=$?; [ $rc = 77 ] && { skipped=$((skipped + 1)); echo "### OMITIDA"; return 0; }; return $rc; }
run() { echo; echo "### $1"; shift; "$@" || { fail=1; echo "### FALLA"; }; }

run "invariantes del SDF" python3 tests/check_sdf.py
run "enlaces de la documentacion" python3 tests/check_links.py
run "LucAs atiende exactamente 17 llamadas y el andamio grafico ya no existe" python3 tests/check_lucas_syscalls.py
run "el lector del serie que usan las pruebas del disco: lineas partidas por otros PDs" python3 tests/sotfs_serial.py
run "dAVE atiende exactamente 20 funciones de Windows, y su programa no importa otra" python3 tests/check_dave_imports.py
run "contratos congelados de 1.0: sot/*.h en las dos arquitecturas y el formato en disco de sotDB" python3 tests/check_frozen_contracts.py
run "imagenes firmadas: el receptor del slot, contra imagenes cortadas, cambiadas, de otra clave y de otro slot" "$B/host/image_test"
run "anillos de un solo escritor (host)" $B/host/ring_test
run "capsulas firmadas (host)" $B/host/capsule_test
run "secuencia de capsulas en un slot (host)" $B/host/capsule_intake_test
run "DNP3: CRC-16 y bloques (a mano) y contrato (generado), contra un modelo independiente (host)" $B/host/dnp3_link_test $B/host/dnp3_vectors.txt
run "RESP: largos en decimal (a mano) y contrato (generado), contra un modelo independiente (host)" $B/host/resp_wire_test $B/host/resp_vectors.txt
run "HTTP/1.1 estricto: lineas, cabeceras y largo del cuerpo (a mano) y contrato (generado), contra un modelo independiente; sus senuelos y su descriptor (host)" $B/host/http_wire_test $B/host/http_vectors.txt
run "HTTP/1.1 estricto: 31 defectos plantados en la etapa escrita a mano, que la prueba anterior tiene que ver" python3 tests/http_mutants.py
run "DNP3: fuzzing acotado de la etapa de enlace, con el mismo resultado en el host, aarch64 y riscv64" python3 tests/dnp3_fuzz.py
run "maquinas de sesion: el motor que interpreta la tabla de un protocolo (host)" $B/host/session_test
run "mercury_gate: separacion entre slots y cupos de conexion (host)" $B/host/gate_test
run "mercury_gate: un slot ausente (host)" $B/host/gate_test sin-slot1
run "sotFS: reparto del disco en dos zonas, WAL con CRC64, cortes a mitad de escritura, bits cambiados, bitacora llena y formato viejo rechazado (host)" $B/host/sotfs_test
run "almacen de artefactos sobre sotDB: claves, troceo, falla en cada operacion del disco, bits cambiados, vuelta atras, panico y pila (host)" $B/host/store_test
run "lector independiente de sotDB (Python) contra una base que escribio el motor, y un bit cambiado en cada pagina" python3 tests/sotdb_image_check.py
run "Z Server: superficies, escena, politica de ventanas, reinicio de z-wm, portapapeles y captura senuelo (host)" $B/host/zserver_test
run "slots senuelo: la huella de red de cada perfil, la demora de sus respuestas y las excepciones del equipo que aparentan (host)" $B/host/persona_test
run "slots senuelo: 18 defectos plantados en esa logica, que la prueba anterior tiene que ver" python3 tests/persona_mutants.py
run "sotTrace: numerar, encadenar, atender a las fuentes por turno y decir lo que se pierde (host)" $B/host/trace_test
run "sotTrace: 16 defectos plantados en esa logica, que la prueba anterior tiene que ver" python3 tests/trace_mutants.py
run "sotWeb: lo que el panel acepta de la red (HTTP estricto y la lista cerrada de acciones), y un millon de pedidos rotos (host)" $B/host/web_http_test
run "sotWeb: 23 defectos plantados en esa logica, que la prueba anterior tiene que ver" python3 tests/web_mutants.py
run "compositor: clics, arrastre, buffers y marcos; desde v1.4 repartos del mosaico y tamaño (host)" $B/host/compositor_test
run "Z Server v2: 27 defectos plantados en el mosaico y el tamaño, que las dos pruebas anteriores tienen que ver" python3 tests/zwm_mutants.py
run "cargador de invitados (host)" $B/host/loader_test $B/guest/modbus_server.elf
run "dAVE: el cargador de PE32+ con un ejecutable de Windows ARM64 de verdad, y roto de todas las formas (host)" $B/host/pe_test $B/guest/gauge.exe
run "dAVE: el mismo cargador con el servicio HTTP de Windows, que trae datos inicializados y una tabla con reubicaciones (host)" $B/host/pe_test $B/guest/httpd.exe
run "el invitado es un binario Linux: corre en la emulacion de usuario de QEMU" python3 tests/guest_on_linux.py
run "cargador de invitados con el invitado DNP3 (host)" $B/host/loader_test $B/guest/dnp3_outstation.elf
run "el invitado DNP3 (opendnp3 sin modificar) es un binario Linux: corre en la emulacion de usuario de QEMU, dentro de las 17 llamadas" python3 tests/dnp3_guest_on_linux.py
run "el invitado RESP (hiredis sin modificar) es un binario Linux: corre en la emulacion de usuario de QEMU, dentro de las 17 llamadas" python3 tests/resp_guest_on_linux.py
run "cargador de invitados con el invitado RESP (host)" $B/host/loader_test $B/guest/kv_server.elf
run "el invitado HTTP es un binario Linux: corre en la emulacion de usuario de QEMU, contesta dentro del contrato de salida y dentro de las 17 llamadas" python3 tests/http_guest_on_linux.py
run "cargador de invitados con el invitado HTTP (host)" $B/host/loader_test $B/guest/http_server.elf
run "wayland_bridge: traduccion, pools y copia de pixeles (host)" $B/host/bridge_test
run "el mapa de teclado del puente es xkb valido (libxkbcommon del host)" skippable python3 tests/wl_keymap_check.py
run "el cliente Wayland es un cliente Linux: socket, SCM_RIGHTS y memfd reales" python3 tests/wl_client_on_linux.py
run "wayland_bridge con clientes reales en el host: wl_demo y libwayland-client" skippable python3 tests/wl_bridge_on_host.py
run "tunel Wayland de sotHyper en el host: wl_demo -> wl_proxy -> wl_tunnel -> puente, y proxy hostil" python3 tests/wl_tunnel_on_host.py
if [ "${1:-}" != "--quick" ]; then
  run "langsec (heredadas de MercuriOS)" tests/langsec.sh
  run "sotDB: bateria del motor en el host (disco hostil, modelo, corrupcion, fuzzing), el unsafe contado y los dos destinos sin SO" make -s -C core/sotdb test
  run "sotHyper: filtro del tunel (host)" $B/host/tunnel_filter_test
  run "perfil sin escritorio: el slot 1 (nanoVM) solo, con sotsh por el serie, en QEMU" skippable python3 tests/smoke_nanovm_mercury.py
fi
run "escritorio unificado en QEMU, un solo arranque: slots LucAs, slot 1 nanoVM donde la placa lo tiene, Shadow Twin, cupos por puerto y ventanas" python3 tests/smoke_qemu.py
run "programas de Linux de verdad en el escritorio, en QEMU: havoc y swayimg de Alpine dentro de la nanoVM, con foco, teclado, arrastre y marco infalsificable" skippable python3 tests/desktop_apps_qemu.py
run "la nanoVM como puesto desechable, en QEMU: nano, htop, lsof, ip y ss de Alpine en su terminal, y slot 1 reset: vuelve de su imagen sin lo que se hizo, sin tocar al operador ni a los otros slots" skippable python3 tests/nanovm_apps_qemu.py
run "Z Server en QEMU: z-wm muerto y colgado con el escritorio en uso; z-core sigue componiendo y lo reinicia sin perder ventanas, sesion ni foco" skippable python3 tests/zserver_qemu.py
run "Z Server v2 en QEMU: los tres repartos, la division, promover, tamaño con teclado y con puntero, y z-wm reiniciado con todo eso en su lugar" python3 tests/zwm_qemu.py
run "la huella de red vista desde el cable, en QEMU: produccion sale tal cual, los senuelos con su TTL, ventana, opciones, demora y excepciones" python3 tests/net_persona_qemu.py
run "HTTP/1.1 estricto en QEMU: el slot 5 detras de la frontera; lo ambiguo no llega, solo lectura en vivo, señuelos en deception y lo que manda el atacante, guardado y firmado" python3 tests/http_qemu.py
run "un servicio de Windows detras de la frontera, en QEMU: httpd.exe sobre dAVE en el slot 6; datos, reubicaciones, argumentos y entorno; solo lectura en vivo; Shadow Twin con su gemelo dAVE" skippable python3 tests/dave_http_qemu.py
run "sotTrace en QEMU: eventos de las cuatro fuentes, el paquete forense firmado, su verificacion afuera, siete falsificaciones y un segundo arranque" python3 tests/trace_qemu.py
run "sotWeb en QEMU: el panel del operador por la red; cerrado hasta `web token`, nada sin token, cada accion de la lista y ninguna otra, el paquete forense bajado y verificado, cupo propio, y otro arranque" python3 tests/webapp_qemu.py
run "sotWeb en un navegador de verdad (Chrome sin cabeza) contra el sistema en QEMU: entrar con el token, los clics, los filtros, las capacidades, bajar el paquete, y bytes de un atacante que no se ejecutan" skippable python3 tests/webapp_browser.py
run "persistencia en QEMU: los .mrepro de Shadow Twin en sotDB sobreviven a un reinicio con el mismo disco; fs snapshot y fs verify; watchdog del gemelo; bitacora dañada" python3 tests/persist_two_boots.py
run "evidencia firmada que sale de la maquina y programas firmados que entran por sotDB, en QEMU; y el disco vuelto atras" python3 tests/evidence_qemu.py
run "slot comprometido en QEMU: un PD hostil con las capacidades del slot 2 contra la frontera, el compositor y sotsh; los demas slots siguen" python3 tests/hostile_slot_qemu.py
run "sotDB en QEMU: QEMU cortado en medio de una escritura, un bit cambiado, vuelta atras del superbloque, disco con el formato viejo y panico del motor" python3 tests/sotdb_faults_qemu.py
echo
[ $skipped = 0 ] || echo "OMITIDAS: $skipped (no cuentan como aprobadas)"
if [ -s "$SOTOS_OMITTED" ]; then
  echo "PARTES OMITIDAS dentro de pruebas que si corrieron: $(wc -l < "$SOTOS_OMITTED") (tampoco cuentan como aprobadas)"
  sed 's/^/  /' "$SOTOS_OMITTED"
fi
[ $fail = 0 ] && echo "TODO OK ($SOTOS_ARCH)" || echo "HAY FALLAS ($SOTOS_ARCH)"
exit $fail
