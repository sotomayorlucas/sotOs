# tests

```sh
make test                  # todo, sobre aarch64
make test-quick            # sin langsec ni el perfil sin escritorio
make ARCH=riscv64 test     # la misma lista, sobre riscv64 (binarios en build/riscv64/)

third_party/fetch_verify.sh   # una vez: CBMC y Kani, fijados (unos 900 MiB)
make verify                # verificación acotada: aparte de `make test`
make verify-mutants        # defectos plantados: cada arnés tiene que encontrar el suyo
```

La lista de pruebas es una sola para las dos arquitecturas. Cuál se prueba
llega por el entorno (`SOTOS_ARCH`, que pone `make`), y ninguna prueba nombra
una arquitectura, un emulador ni un transporte virtio: lo piden a `board.py`,
que lo lee de `system/board/<placa>/board.mk`, el mismo archivo que incluye
el `Makefile`. Lo que una placa no tiene (hoy, sotHyper en RISC-V) lo dice
la propia prueba: sale **omitida**, con el motivo, y `run_all.sh` lista al
final las pruebas omitidas enteras y las partes omitidas dentro de pruebas
que sí corrieron. Ninguna de las dos cosas cuenta como aprobada.

En RISC-V, sobre QEMU 11.1.4: `smoke_qemu.py` hace 83 comprobaciones y omite
tres partes (todo lo del slot 1); `hostile_slot_qemu.py` hace 47 y omite una
(el slot 1 como vecino); `net_persona_qemu.py` hace 44 y omite dos (lo que
necesita al slot 4); `persist_two_boots.py` y
`sotdb_faults_qemu.py`, las mismas comprobaciones que en AArch64;
`smoke_nanovm_mercury.py` se omite entera; `check_lucas_syscalls.py` omite el
control sobre el VMM. Las pruebas de host y las de los invitados bajo la
emulación de usuario (`qemu-riscv64`) corren todas. `check_sdf.py` no depende
de `SOTOS_ARCH`: comprueba siempre los tres SDF.

| Prueba | Qué comprueba | Sobre qué |
|---|---|---|
| `board.py` | no es una prueba: la placa bajo prueba (arquitectura, directorio del build, línea de QEMU, emulador de usuario, herramientas del compilador cruzado), leída de `board.mk`; y `omitted()`, con la que una prueba deja dicho qué parte no corrió y por qué | — |
| `check_sdf.py` | **desde v1.1**: I21 (la política de Z Server no ve píxeles, pantalla ni entrada; solo habla con `z_core`, es su hija y tiene menos prioridad) e I22 (ningún cliente comparte píxeles con otro; cada página de `sot/zsurface.h` tiene un escritor): 22 invariantes y 95, 73 y 12 defectos plantados. **Desde v0.9**: el slot 4 y los tres clientes Wayland del slot 1 (I9: cada región de píxeles la escribe solo el VMM y la lee solo el compositor): 78, 57 y 12 defectos plantados. **Desde v0.6**: I20, cómo se planifica `sotfs` ahora que aloja a sotDB y espera al disco mirando la cola (el driver de bloques, `mercury_gate` y `net_stack` con más prioridad que él; su presupuesto menor que su período; su pila, la que mide `host/store_test.c`), con 4 defectos plantados que valen para las dos placas: son 20 invariantes y 62, 50 y 12 defectos. El SDF no cambió. **Desde v0.5, además de lo que sigue**: B1 a B3, cada escritorio contra su placa (cada driver virtio tiene el transporte que `board.mk` le pasa a QEMU, con el IRQ y el disparo que le da el device tree; el reloj es el del device tree; toda región de DMA es RAM de la máquina que el kernel del SDK no administra, y ningún registro cae sobre RAM), contra el device tree que sDDF trae para la placa y, si están instalados, contra el que genera el QEMU de este host; 8 defectos plantados más, que valen para las dos placas. Y el escritorio de RISC-V (`clementina_riscv64.system`): los mismos 19 invariantes con el slot 1 comprobado como ausencia, R1 (es el sistema de `clementina.system` PD por PD: mapeos, canales, prioridad, presupuesto; solo puede diferir en el slot 1 y en lo de la placa) y R2 (no hay VMM, ni VM, ni una región del slot 1), con 46 defectos plantados: los 42 de los 58 que no nombran al slot 1, y 4 propios. El escritorio unificado: 19 invariantes (I1 a I14: sin gate no hay camino de la red a ningún slot; ningún par de slots tiene camino directo entre sí; nadie del lado de un slot toca la red, el reloj, el teclado, el puntero ni la pantalla; un solo escritor por región de contrato; la clase de un cliente del compositor sale de su canal; el SDF coincide con la tabla de slots del gate. Y de v0.3, I15 a I18: el disco es de `sotfs` y ningún slot, sotBox, invitado, gemelo, ni la red ni el escritorio tienen camino a `virtio_blk_drv` si no es a través de `sotfs`; `sotfs` solo habla con el driver, el gate y `sotsh_orch`; ninguna región tiene dos escritores salvo las del protocolo de sDDF y la memoria de un invitado, listadas una por una; el reloj del watchdog no ve nada y `timer_driver` sigue siendo solo de la red. Y de v0.4, I19: cada slot auditado tiene su gemelo, y un gemelo no comparte nada con su slot real, con otro gemelo, con la red ni con el escritorio: solo habla con `mercury_shadow`, por los canales que usa `shadow.c`) y coherencia con `layout.h`, `vm_layout.h` y el device tree del invitado, incluido que las regiones con dirección física fija no se superponen; 50 defectos plantados deben detectarse (14 de v0.4: el slot 2 y los gemelos). Lo mismo para el perfil sin escritorio (N1 a N9, 12 defectos plantados; N8: los slots 0 y 2 están en la tabla del gate y este SDF no les da anillos ni canal; N9: no tiene disco ni `sotfs` y el gate lo trata como ausente) | los SDF |
| `check_lucas_syscalls.py` | LucAs atiende exactamente las 17 llamadas de v0.1: lee la tabla `lucas_syscalls` de `lucas_slot.elf`, `twin_slot.elf` y, desde v0.4, `lucas_slot2.elf` y `twin_slot2.elf` (el slot DNP3 y su gemelo); ningún símbolo del puente ni del andamio gráfico enlazado; ni el árbol, ni el Makefile, ni los SDF lo nombran; el puente sí está en el VMM. La comprobación se prueba contra 5 defectos plantados | los binarios y el árbol |
| `check_links.py` | todo enlace interno de los `.md` resuelve dentro del árbol; ninguno sale del repositorio | el árbol |
| `check_frozen_contracts.py` | **desde v1.0**: los valores de `sot/*.h` (476 en 1.0; 664 con los contratos de Z Server, agregados en 1.1) (tamaños, lugares, constantes), calculados por los compiladores de las dos arquitecturas y el del host, son los congelados; y la base que escribe sotDB con una historia fija es byte a byte la de siempre. 6 defectos plantados | las cabeceras y el motor |
| `dnp3_fuzz.py` | **desde v1.0**: fuzzing acotado de `dnp3_link.c`, el mismo programa en el host, aarch64 y riscv64, con el mismo resumen. 5 defectos plantados | host y emulación de usuario |
| `stress_restarts_qemu.py` | **desde v1.0**, no está en `make test` sino en `make stress`: 12 reinicios seguidos de la nanoVM | QEMU |
| `host/zserver_test.c` | **desde v1.1**: la lógica pura de Z Server, 92 comprobaciones: qué descripciones de superficie se aceptan (y que de 200.000 al azar toda la aceptada cabe en la región); una escena hostil de `z_wm`; la política (el mismo mosaico, foco, arrastre y overlay de v1.0, y escritorios); que un `z_wm` reiniciado publica la misma escena; el portapapeles entre dominios; y que la captura de un invitado no tiene un píxel del operador ni de otro slot | host |
| `zserver_qemu.py` | **desde v1.1**: `z_wm` muerto (una falta de verdad) y colgado (un lazo sin fin) con la terminal, mercury-ui, wl_demo, havoc y swayimg abiertos: 30 comprobaciones. Las ventanas quedan donde estaban, con sus píxeles; la terminal no pierde ni media línea ni el foco; mientras está colgado la pantalla se sigue componiendo y Super+Esc funciona; reiniciado, vuelve a trabajar. Se omite donde no hay sotHyper | QEMU |
| `host/persona_test.c` | **desde v1.2**: la lógica de los slots señuelo, 45 comprobaciones. La forma que cada perfil le da a un segmento TCP (ventana, MSS, opciones y su orden, según lo que ofreció el par, en todas las combinaciones), que nunca anuncia más ventana ni más MSS de los que la pila acepta, la escala de ventanas en los dos sentidos, la demora (acotada, y la misma para el mismo contenido) y las excepciones Modbus del equipo que aparenta una tabla. Y que los slots de producción no tienen perfil ni excepciones nuevas | host |
| `persona_mutants.py` | **desde v1.2**: 18 defectos plantados, de a uno, en una copia de `persona.c` y de `decoy.c`; la prueba anterior tiene que fallar con cada uno | host |
| `net_persona_qemu.py` | **desde v1.2**: la huella de red vista desde el otro extremo del cable, 66 comprobaciones. La prueba reemplaza a la red de QEMU: recibe y manda tramas Ethernet crudas y habla TCP a mano, como un escáner. De cada puerto mira el TTL, la ventana, el MSS y las opciones del SYN-ACK según lo que ofreció el SYN, y los de los segmentos con datos; que los de producción salen los cinco iguales, tal cual la pila; la suma de verificación de todo segmento; la escala de ventanas en los dos sentidos; y, en deception y con el gate contestando por el slot 4 (así el camino tarda menos de un milisegundo y lo que se mide es la demora): que cada respuesta tarda lo que le toca a su contenido, ni menos ni 12 ms más; que tres retenidas a la vez salen cada una a su hora y el slot 0 contesta mientras tanto; y las excepciones del equipo que aparenta el slot 4 contra lo que sigue contestando el slot 0. También comprueba dos límites documentados, para que sigan siendo ciertos. Siete defectos plantados a mano en `net_stack.c` (sin demora, demora constante, temporizador sin pedir, retener esperando, ventana del par sin desescalar, TTL sin tomar, un puerto de producción con perfil) la hicieron fallar; esos no quedaron automatizados | QEMU |
| `check_dave_imports.py` | **desde v0.9**: dAVE atiende exactamente 20 funciones de Windows, leídas de la tabla de `dave_slot.elf`, en su orden; el ejecutable que confina no importa otra; LucAs no nombra a dAVE. 10 defectos plantados | los binarios |
| `host/pe_test.c` | **desde v0.9**: el cargador de PE32+ con un ejecutable real de Windows ARM64 y con ese mismo archivo roto campo por campo | host |
| `host/image_test.c` | **desde v0.9**: qué imágenes firmadas acepta un slot: con cada byte cambiado, de otra clave, de otro slot, cortada o desordenada, no | host |
| `host/ring_test.c` | anillos: cada extremo corre con los permisos de mapeo que le da el SDF (una escritura indebida mata la prueba); orden, registros, productor hostil | host |
| `host/dnp3_link_test.c` | la validación de DNP3 de punta a punta en el host: la etapa de enlace escrita a mano (`mercury/dnp3/dnp3_link.c`) y, detrás, los dos reconocedores generados. 430 tramas de `dnp3_vectors.py` (202 que se aceptan; 64 que rechaza el enlace: cada uno de los 17 CRC de una trama de tamaño máximo, un bit de cada bloque, tamaños que no cierran con `LEN`; 164 que rechaza el contrato: una por cada campo) contra el veredicto, la etapa y el offset que calcula un modelo en Python que no comparte código con el sistema. Además: el CRC contra dos valores publicados, que volver a armar una trama aceptada da los mismos bytes, y los límites de los buffers | host |
| `dnp3_frames.py`, `dnp3_vectors.py`, `dnp3_test_frames.py` | no son pruebas: una tercera implementación de la capa de enlace de DNP3 (CRC-16, bloques, cabeceras), el corpus con su veredicto esperado, y las tramas con nombre que usan `gate_test.c` y las pruebas en QEMU, incluidas las que se espera que arme el gate | host |
| `host/gate_test.c` | `mercury_gate` real contra un doble mínimo de Microkit (`host/stubs/`), con la prueba haciendo de `net_stack`, de los tres slots, de `sotsh`, de `sotfs` y de `mercury_shadow`: ruteo por puerto, una clave y una secuencia por enlace, atenuación por slot, un slot que no puede nombrar la conexión de otro, el tap solo del slot con gemelo, un slot ausente. De v0.3: cupos (saturar un slot y abrir el otro entero, en los dos sentidos, y un `net_stack` que miente con el id); evidencia hacia `sotfs` (un registro por evento; con `sotfs` sin consumir el gate cuenta lo que pierde y el tráfico sigue); `.mrepro` (lo arma el gate con su copia de la entrada; veredictos de muestra desconocida, de longitud falsa o de otra clase se descartan y se cuentan); señuelos (las ocho funciones en sus cantidades extremas pasan el contrato de salida, lecturas repetidas dan lo mismo, cada slot su tabla, métricas por clase, y los campos de v0.2 de la página de estado en su lugar). De v0.4, **DNP3 en el slot 2**: los mismos bytes reciben el veredicto del contrato del slot al que llegan; qué etapa rechaza cada trama, con qué estado y dónde; la delimitación (dos tramas pegadas, una partida); la correlación (secuencia o dirección equivocadas, una no solicitada, un CRC malo y una respuesta de otro protocolo no salen; un pedido sin contestar no inutiliza la conexión; los pedidos sin respuesta no dejan nada pendiente); la atenuación función por función; y cada negativa y cada señuelo comparados byte a byte, CRC incluidos, con la trama que arma `dnp3_test_frames.py`. Y el `.mrepro` de un hallazgo del slot 2, con la identidad del contrato DNP3 | host |
| `host/sotfs_test.c` | el `sotfs.c` del PD contra un archivo: formato en blanco, remontaje, punto de durabilidad, corte de la escritura en cada uno de 24 sectores, un sector persistido fuera de orden, un bit cambiado (al releer y al montar), superbloque dañado (no se reformatea), un dispositivo que informa escrituras que no hizo o que falla, y bitácora llena. **Desde v0.6**: el reparto del disco para todo tamaño, un superbloque con las zonas corridas y su CRC recalculado (no se monta), un disco con el formato 1 (no se monta ni se escribe), y en todos los casos que ninguna operación caiga fuera de la bitácora y que la zona de sotDB quede como estaba. Hace además de quien puede escribir el disco y recalcular los CRC64: un evento alterado así se acepta, y la prueba lo fija como límite. Los blobs ya no están acá: pasaron a sotDB | host |
| `host/store_test.c` | **desde v0.6**: `store.c` (el almacén de artefactos del PD) sobre el motor de sotDB de verdad, compilado para el host con su frontera con C, contra una imagen en memoria. Claves y troceo (un blob de 11 KiB, uno de 64 KiB, uno vacío, reemplazos más cortos y más largos sin trozos sobrantes, nombres que son prefijo de otro); **una falla en cada operación del dispositivo** de tres guiones, en tres variantes (corte con la escritura perdida, corte con la escritura a medias, falla pasajera sin reiniciar): queda lo anterior entero o lo nuevo entero, y si contestó que quedó, quedó; un bit cambiado en cada página, tres veces (nunca un dato incorrecto; las páginas del árbol, detectadas); el superbloque más nuevo vuelto atrás y, como **límite conocido**, la zona entera vuelta atrás (abre y verifica); generaciones fijadas; zona llena; zona en blanco o con basura (no se toca); el borde con C (punteros nulos, longitudes, una llamada que entra desde el dispositivo); **el pánico del motor**, en un proceso hijo; y cuánta pila usa el camino entero, medida en un hilo con la pila del PD | host |
| `sotdb_image_check.py` | **desde v0.6**: el lector independiente de sotDB (`sotfs_image.py`) contra una base con historia que escribe `store_test --dump` con el motor: misma generación, mismas claves y misma raíz; los artefactos y su troceo; la generación del otro superbloque; y, como control, un bit cambiado en cada página del árbol y de la cadena de libres tiene que hacer que el lector la rechace | host |
| `make -C core/sotdb test` | **desde v0.6 en `make test`** (no en `--quick`): la batería del motor de sotDB en el host (disco hostil, cortes en cada operación, modelo de referencia, corrupción de cada página, fuzzing), el conteo de `unsafe` y que el motor y su frontera compilen para los dos destinos sin sistema operativo. Qué cubre y qué no: `core/sotdb/README.md`. `test-long` y `mutants` se corren a mano | host |
| `host/capsule_intake_test.c` | un slot no se desfasa del gate por una cápsula huérfana, sin lugar o no verificada | host |
| `host/capsule_test.c` | hashes y Ed25519 contra vectores publicados (RFC 8032) y una firma maleada; cápsulas con 19 negativos | host |
| `host/loader_test.c` | carga del ELF invitado real, pila inicial, límites de `guest_ptr`, ELFs rotos | host |
| `host/compositor_test.c` | el compositor sin Microkit: clics, foco, apilado y arrastre (`scene`); protocolo y 18 casos de `create_buffer` sobre anillos reales (`wl_server`); qué píxeles puede alterar un cliente (`decor`) | host |
| `host/bridge_test.c` | `wayland_bridge` y el servidor de protocolo del compositor, reales, unidos por anillos: pools, copia de píxeles, mapa de teclado, cortes, contrapresión | host |
| `guest_on_linux.py` | el programa de los slots es un binario Linux: mismas respuestas bajo la emulación de usuario de QEMU para su arquitectura (`qemu-aarch64` o `qemu-riscv64`; vale para las cuatro filas que la nombran) | host |
| `dnp3_guest_on_linux.py` | el programa del slot DNP3 (opendnp3 2.0.1 sin modificar) es un binario Linux: 14 comprobaciones bajo `qemu-aarch64`. Lee, opera y escribe como una estación remota; con `-strace`, no usa ninguna llamada fuera de las 17 de LucAs; y deja fijado lo que este legado hace con las tramas que el contrato rechaza, que es la línea de base de los diferenciales de Shadow Twin | host |
| `wl_client_on_linux.py` | `wl_demo` es un cliente Wayland de Linux: bajo `qemu-aarch64` contra un servidor Wayland de socket que lee sus píxeles del `memfd` | host |
| `wl_bridge_on_host.py` | el puente alojado en un proceso (`host/bridge_host.c`) con `wl_demo` y con la libwayland-client real del host (ctypes); se omite la segunda parte si falta la biblioteca | host |
| `wl_tunnel_on_host.py` | el túnel Wayland de sotHyper con sockets de Linux reales: `wl_demo` y `wl_proxy` (los binarios del invitado) bajo `qemu-aarch64`, contra `wl_tunnel.c` + `bridge.c` + `wl_server.c` (`host/tunnel_host.c`). Y un proxy hostil: marca o largo inválidos, bloques fuera del pool, identificadores fuera de rango, tramas sin conexión, y un compositor que deja de consumir | host |
| `wl_keymap_check.py` | el mapa de teclado del puente compila en libxkbcommon y traduce teclas; se omite si falta la biblioteca | host |
| `langsec.sh` | pruebas heredadas de MercuriOS para comic (sin CBMC ni mutantes) | host |
| `host/tunnel_filter_test.c` | filtro del túnel de red de sotHyper: 3 tramas que pasan y 21 variantes de una sola diferencia que se descartan | host |
| `smoke_nanovm_mercury.py` | el slot 1 solo, en el perfil sin escritorio, donde `sotsh` habla por el serie y se pueden leer los contadores: 42 comprobaciones (pedido válido hasta el invitado y vuelta; inválido cortado o con señuelo sin llegar al invitado; los slots 0 y 2 ausentes en la tabla del gate; el túnel Wayland sin compositor; sin egreso directo; `sotsh` detiene y reinicia; y, de v0.3, **tres reinicios seguidos** con el invitado corriendo: cada vez arranca de cero, las cápsulas siguen en fase y el cupo del gate queda libre. Mientras el invitado arranca la prueba no le abre conexiones) | QEMU |
| `smoke_qemu.py` | la imagen del escritorio, **en un solo arranque**: 113 comprobaciones desde v0.8 (el slot 3 con RESP, el sondeo del enlace y la secuencia SELECT-OPERATE de DNP3); 94 en v0.6 (una más: `fs verify` recorre el árbol de sotDB y muestra generación y raíz; y los `.mrepro` se leen de sotDB). Red → Mercury → slot 0 (LucAs) con perfiles y atenuación; en deception, señuelos de la tabla del slot (eco de una escritura no permitida, valores estables de una lectura) y en hardening la excepción de siempre; red → Mercury → slot 1 (la nanoVM), con atenuación por slot desde `sotsh` y desde el lanzador; Shadow Twin sobre el slot 0 y no sobre el 1; **el segundo protocolo, red → Mercury → slot 2 (LucAs, opendnp3), DNP3 por `:20000`**: una lectura y un control válidos llegan al legado y vuelven; los mismos bytes por el puerto de Modbus se cortan, y al revés; en solo lectura `READ` pasa y `WRITE`, `DIRECT_OPERATE`, `SELECT` y `OPERATE` se cortan, y la escritura cortada no llegó al legado (su bit de reinicio sigue encendido; con rw, se apaga); en deception, la telemetría de la tabla de señuelos, el eco de un control y la negativa a una función fuera de contrato, con sus CRC, y silencio ante un CRC malo; Shadow Twin sobre el slot 2 con su propio gemelo: dos Tipo I (un `READ` sin objetos y una trama con FCB en 1) y un Tipo II (`COLD_RESTART`), y ningún hallazgo con tráfico válido; sus `.mrepro` leídos del disco; **cupos**: con las cuatro conexiones de un puerto tomadas, la quinta se corta y otro puerto sigue abriendo y atendiendo, para los tres puertos; la ventana que `wl_demo` abre desde adentro de la nanoVM, con su marco, el cursor, foco por clic, teclado, arrastre, apilado y Super+Esc; y detener y reiniciar la nanoVM (se van y vuelven sus ventanas y su red) | QEMU |
| `desktop_apps_qemu.py` | **desde v0.9**: dos programas de Linux de verdad (havoc y swayimg, de Alpine, sin modificar) en ventanas del escritorio a la vez, desde la nanoVM: 25 comprobaciones. La imagen que muestra el visor, comparada píxel por píxel con su PNG; el foco por clic; que lo que se escribe en la terminal lo ejecuta su shell (se ve por la red: detiene y arranca el servidor Modbus del invitado) y al operador no le llega; que el título no cambia el marco `SOTBOX`; arrastre, cierre y Super+Esc | QEMU |
| `evidence_qemu.py` | **desde v0.9**, tres arranques, 30 comprobaciones (26 en RISC-V): `fs export` saca paquetes firmados y numerados que `tools/verify_evidence.py` acepta, y no acepta con un carácter cambiado ni con otra clave; el slot 3 (y el 4 donde hay dAVE) carga desde sotDB un programa firmado y rechaza el cambiado, el de otro slot, el que tiene el SHA-256 puesto al día y el que tiene un bit cambiado en el disco, sin tocar al que corría; y un disco devuelto a un estado anterior: el sistema no lo nota, el verificador dice RETROCESO | QEMU |
| `persist_two_boots.py` | **persistencia entre arranques**, con un disco virtio-blk que es un archivo de `build/test/`: 38 comprobaciones en tres arranques de la imagen del escritorio. 1: disco en blanco; un Tipo I de Shadow Twin deja su `.mrepro`; el gemelo se cuelga (gancho de prueba), el watchdog vence no antes del plazo, lo reinicia y vuelve a auditar, y el slot 0 atiende todo el tiempo; y, por el slot 2, **un diferencial DNP3** (un `READ` sin objetos que el contrato rechaza y opendnp3 atiende) deja el suyo. Entre arranques: `sotfs_image.py` lee el archivo y encuentra los tres `.mrepro` (cada uno con la identidad de su contrato, el de Modbus o el de DNP3, y con lo que contestó su gemelo) y los eventos. 2: el mismo disco, sin regenerar; `sotsh` lee los `.mrepro`, los eventos y un blob, intactos, incluido el de DNP3. 3 (control): una copia con un bit cambiado dentro del primer `.mrepro`; el montaje corta ahí y no se entrega. **Desde v0.6 son 51 comprobaciones** y cambió lo que hay debajo: los `.mrepro` y el blob están en sotDB. 1: además, `fs snapshot` y `fs verify` (generación 4, seis claves, la raíz). Entre arranques: el lector independiente verifica la zona de sotDB entera y encuentra la misma generación y la misma raíz que mostró el sistema. 2: la base abre sin formatear con esa raíz; se fija la generación, se guarda un cuarto `.mrepro` y `fs verify` muestra la confirmada, nueva, y la fijada, intacta. 3 (control de la bitácora): el bit cambiado va en un evento; la bitácora corta ahí y la otra zona no se entera | QEMU |
| `sotdb_faults_qemu.py` | **desde v0.6, sotDB con el disco y el motor en contra**: 44 comprobaciones en siete arranques. Poblar; **matar a QEMU (SIGKILL) cuando el archivo del disco muestra una transacción a medio escribir** (páginas nuevas, ningún superbloque nuevo); reabrir: el lector independiente encuentra una generación confirmada entera, el sistema abre esa misma, la verifica y sigue guardando; **un bit cambiado en una página de sotDB**: `fs verify` dice que no verifica y el artefacto no se entrega; **el superbloque más nuevo vuelto atrás**: se abre la generación anterior y `fs verify` la da por buena (límite conocido, asentado); **un disco con el formato 1**: no se monta, se dice por qué y no se le escribe un byte; y **un pánico del motor** (imagen de prueba `build/probe/`): `sotfs` lo dice con archivo y línea, se detiene, no vuelve a escribir el disco, y la frontera sigue atendiendo, cortando y auditando. No prueba un corte de energía del anfitrión | QEMU |
| `hostile_slot_qemu.py` | **desde v0.7, un slot comprometido contra la frontera**: 29 comprobaciones en un arranque de una imagen aparte (`build/hostile/`), con el mismo SDF y un PD hostil (`hostile/hostile_slot.c`) en el lugar del slot 2. Usa todas las capacidades de ese slot: respuestas fuera de contrato, repetidas o sin pedido; registros para conexiones ajenas y con épocas inventadas; un cierre de la conexión anterior; registros mal formados, largos absurdos e índices imposibles en los dos sentidos; el anillo lleno sin parar; el protocolo Wayland roto; respuestas de control falsas; y escribir en memoria del gate. Después de cada ataque, los otros slots contestan por la conexión de antes y por una nueva, y ningún PD faltó salvo, al final, el hostil. El compositor y `sotsh` siguen obedeciendo al operador, y la ventana hostil, que se titula como la terminal, lleva marco de sotBox | QEMU |
| `host/resp_wire_test.c` + `resp_vectors.py` | **desde v0.8**: los largos en decimal de RESP (a mano) y sus dos contratos (generados), contra un modelo independiente en Python: 6167 mensajes, cada uno dado además de a un byte; delimitación, etapa y offset del rechazo, y el registro que sale | host |
| `host/session_test.c` | **desde v0.8**: el motor de las máquinas de sesión, con una de juguete: qué regla se aplica, qué se recuerda, qué pasa sin regla, y la cota de la clave | host |
| `resp_guest_on_linux.py` | **desde v0.8**: el programa del slot 3 (hiredis sin modificar) es un binario Linux dentro de las 17 llamadas; y deja fijado lo que ese legado hace con lo que el contrato rechaza | host |
| `cbmc/run.py` (`make verify`) | **desde v0.7, verificación acotada**, aparte de `make test`: `dnp3_link.c`, `sot/ring.h`, la apertura y el sellado de cápsulas y, desde v0.8, `resp_wire.c` y las tablas de sesión de DNP3 y RESP, y desde v1.1 lo que `z_core` le cree a un cliente y a `z_wm` (`zsurface.c`, `zscene.c`, a qué le pega el puntero y la copia final de píxeles), para toda entrada dentro de las cotas que dice cada arnés. 663 casos y 51 defectos plantados. Qué cubre y qué no: ARCHITECTURE, sección 6 | fuente C |
| `make -C core/sotdb kani` (`make verify`) | **desde v0.7**: lo mismo con Kani sobre el motor de sotDB. Los arneses y sus cotas están en `core/sotdb/README.md` | fuente Rust |
| `sotfs_image.py` | no es una prueba: un lector independiente (Python) de los formatos del disco, que usan las pruebas de QEMU y sirve para mirar una imagen a mano. Desde v0.6 lee el superbloque con las dos zonas, la bitácora, y **sotDB con una implementación propia**: superbloque dual, árbol con el SHA-256 de cada página contra su puntero, forma canónica de cada nodo, cadena de libres, y las claves del almacén. `sotdb_image_check.py` lo prueba a él | host |
| `sotfs_serial.py` | no es una prueba: las líneas que `sotfs` escribe en el serie de depuración y lo que hacen igual las dos pruebas de persistencia (arrancar con un disco, esperar el montaje, tipear en `sotsh`) | host |

`qemu_harness.py` arranca QEMU sin ventana, inyecta teclas por QMP en el
dispositivo virtio-keyboard, mueve y aprieta el puntero por QMP en el
dispositivo virtio-tablet (`input-send-event`) y captura la pantalla.
`smoke_nanovm_mercury.py` trae su propio arnés: ese perfil no tiene teclado ni
pantalla y a `sotsh` se le escribe por el puerto serie. El arnés del
escritorio publica tres puertos del host, uno por slot (`:502`, `:5020` y
`:20000`); el del perfil sin escritorio, dos. El del escritorio conecta
además un disco virtio-blk: uno nuevo, en blanco, por arranque, o el archivo
que se le pase (así se prueba la persistencia).

El serie de depuración lo comparten todos los PDs y cada uno escribe de a un
carácter: una línea puede quedar partida por la de otro. Las esperas de
arranque del arnés lo toleran (`split_ok`); lo que una prueba afirma sobre una
línea, no, con una excepción desde v0.5: `persist_two_boots.py` rearma las
líneas de `sotfs` antes de leerlas (`qemu_harness.lines_of` vuelve a juntar
los dos pedazos de una línea partida, sin inventar texto), porque en RISC-V
el montaje termina justo cuando otro PD escribe.

En el escritorio una prueba no puede leer lo que `sotsh` contesta (va a una
ventana) ni la consola del invitado de la nanoVM: de ese slot se sabe por la
red y por los píxeles. Por eso `smoke_qemu.py` mira colores (el cuadro de
`wl_demo` cambia de color con cada clic que recibe) y el perfil sin escritorio
sigue teniendo su prueba. Para sotFS, que solo existe en el escritorio, la
prueba lee el serie de depuración: `sotfs` repite ahí cada registro que le
entrega a `sotsh`, después de releerlo del disco y verificarlo, y lo que
dicen `fs snapshot` y `fs verify`.

Las pruebas de persistencia miran además **el archivo del disco** desde
afuera, con `sotfs_image.py`. `sotdb_faults_qemu.py` lo mira incluso con QEMU
corriendo, para saber cuándo hay una transacción a medio escribir y matarlo
ahí: funciona porque lo que QEMU ya escribió se ve en el archivo aunque QEMU
no lo haya sincronizado.

`smoke_qemu.py --keep-screenshots docs/img` regenera la captura del README
(`v04_desktop.png`). Las coordenadas de esa prueba dependen del mosaico de
1280x800: desde v0.4 la columna derecha tiene cuatro ventanas, no tres. En
una placa sin slot 1 vuelven a ser tres; los puntos que la prueba mira en los
dos casos caen en la misma ventana en ambos.

Las pruebas en QEMU dependen del tiempo: QEMU emula sin aceleración y cada
prueba espera segundos, no eventos. En una máquina con mucha carga de otros
procesos pueden fallar comprobaciones que en una máquina libre pasan siempre
(una línea del serie partida por la de otro PD, un invitado que tarda más en
arrancar). Si falla algo de eso, lo primero es volver a correr esa prueba
sola.

Si la máquina está ocupada y no se puede esperar, sirve darle a la corrida
más peso de CPU que al resto de la sesión, sin privilegios, con un *scope* de
systemd del usuario:

```sh
systemd-run --user --scope -p CPUWeight=10000 -- make test
```

Sirvió durante v0.5, con la máquina usando todos sus núcleos en otro trabajo
(carga de 100 en 22 núcleos). Sin eso, en esas condiciones, QEMU recibe una
fracción de un núcleo mientras el tiempo del invitado sigue corriendo, y
fallan por tiempo comprobaciones de todo tipo. Con eso, las fallas que
quedaron resultaron ser defectos de verdad, que la carga hacía visibles y no
causaba: una carrera en LucAs al cerrar conexiones, otra en `sotfs` al
arrancar, y dos lecturas frágiles del serie en la prueba de persistencia. Se
arreglaron los cuatro. No cambia qué se comprueba. Los resultados que se
informan de v0.5 son de `make test` y `make ARCH=riscv64 test` corridos
después, sin esto, con la máquina libre.

Una prueba que no puede correr en este host sale con 77 y `run_all.sh` la
informa como **omitida**, que no es lo mismo que aprobada.

Regla del repositorio: una comprobación que no puede fallar no cuenta. Las de
confinamiento prueban los dos sentidos (lo válido pasa, lo inválido no) o
comparan el mismo estímulo bajo dos configuraciones.

Lo que **no** hay: pruebas de rendimiento, de carga, de una inundación
sostenida sobre un puerto (los cupos se prueban con cinco conexiones, no con
mil), fuzzing del gate o del compositor en el target, ni hardware real.
Tampoco un corte de energía de verdad sobre sotFS (se cierra QEMU), ni un
gemelo que se cuelgue solo (se lo cuelga con un gancho). Ni un maestro DNP3
real contra el slot 2 (las tramas las arma `dnp3_frames.py`), ni una
herramienta de reconocimiento contra sus señuelos, ni una búsqueda automática
de diferenciales: los de DNP3 se encontraron probando a mano.
Tampoco una prueba de host de `userland/zserver/core_main.c` (la tabla de
clientes y el cableado con Microkit): eso solo lo ejercita `smoke_qemu.py`. Ni
un cliente enlazado con libwayland dentro de la nanoVM, ni GTK o SDL. La
prueba del slot hostil es una lista de ataques elegidos a mano, no una
búsqueda, y no mide canales laterales. Tampoco hay una
de reinicios de la nanoVM con conexiones entrando mientras arranca: así el
reinicio no es confiable y está escrito como límite, no como prueba.
