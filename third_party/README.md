# third_party · dependencias pinneadas, sin parches

Nada de terceros vive en el repositorio. `pins.lock` es la única fuente de
verdad y `fetch.sh` la materializa en `_cache/` verificando hash o commit.

**Regla: no se parchea.** `fetch.sh` falla si un árbol de git tiene cambios.

Una sola cosa se aparta de "usar upstream tal cual", y no es un parche: el
driver virtio-gpu de sDDF incluye una cabecera que sDDF borró. El `Makefile` la
recupera del historial del propio repositorio pinneado, en `build/compat/`
(OPEN_PROBLEMS P-07).

seL4 no se clona: se usa el binario que trae el SDK de Microkit.

Hay un compilador cruzado por arquitectura, los dos GCC 14.2: el de Arm para
AArch64 y, desde v0.5, el paquete de xPack para RISC-V (`riscv-none-elf`, con
`g++` y la variante rv64imafdc/lp64d). Su sha256 es el que publica el proyecto
junto al tarball. Son herramientas de build: los binarios del sistema se
enlazan sin `libgcc`, sin `newlib` y sin `libstdc++` en las dos arquitecturas.
El toolchain de Rust es uno, con un target por arquitectura
(`aarch64-unknown-none`, `riscv64gc-unknown-none-elf`).

Las **herramientas de verificación acotada** van aparte (v0.7): CBMC 6.11.0 y
Kani 0.69.0, con el compilador de Rust que ese Kani pide, están fijadas en
`verify.lock` y las baja `fetch_verify.sh`, a pedido. No hacen falta para
construir ni para `make test`, no se instala nada en el sistema y no cambian
el compilador con que se arma la imagen. Las usa `make verify`.

Tres de las dependencias no son infraestructura sino el **código legado que el
sistema confina**: libmodbus 3.1.10 (el servidor Modbus de los slots 0 y 1),
opendnp3 2.0.1 (la estación remota DNP3 del slot 2) y el lector de hiredis
0.14.1 (el almacén clave-valor RESP del slot 3). Valen las mismas reglas:
se obtienen de acá, se compilan sin modificar y cada una entra solo en su
programa invitado (`build/guest/*.elf`), nunca en un PD del sistema.

## Lo que corre dentro del invitado del slot 1 y no enlaza ningún PD

Además del kernel y el rootfs de referencia de libvmm, desde v0.9 van a la nanoVM
22 paquetes binarios de Alpine Linux 3.23 (`apk-*.apk` en `pins.lock`): `havoc`
(dominio público o MIT), `swayimg` (MIT) y las bibliotecas que enlazan, cada una
con la licencia que declara su paquete (`tar -xzOf <paquete> .PKGINFO`). No se
modifican y no están en el repositorio: se bajan y se comprueban por SHA-256.
