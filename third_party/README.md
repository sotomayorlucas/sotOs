# third_party · dependencias pinneadas, sin parches

Nada de terceros vive en el repositorio. `pins.lock` es la única fuente de
verdad y `fetch.sh` la materializa en `_cache/` verificando hash o commit.

**Regla: no se parchea.** `fetch.sh` falla si un árbol de git tiene cambios.

Una sola cosa se aparta de "usar upstream tal cual", y no es un parche: el
driver virtio-gpu de sDDF incluye una cabecera que sDDF borró. El `Makefile` la
recupera del historial del propio repositorio pinneado, en `build/compat/`
(OPEN_PROBLEMS P-07).

seL4 no se clona: se usa el binario que trae el SDK de Microkit.

Dos de las dependencias no son infraestructura sino el **código legado que el
sistema confina**: libmodbus 3.1.10 (el servidor Modbus de los slots 0 y 1) y
opendnp3 2.0.1 (la estación remota DNP3 del slot 2). Valen las mismas reglas:
se obtienen de acá, se compilan sin modificar y cada una entra solo en su
programa invitado (`build/guest/*.elf`), nunca en un PD del sistema.
