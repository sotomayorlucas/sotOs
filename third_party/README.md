# third_party · dependencias pinneadas, sin parches

Nada de terceros vive en el repositorio. `pins.lock` es la única fuente de
verdad y `fetch.sh` la materializa en `_cache/` verificando hash o commit.

**Regla: no se parchea.** `fetch.sh` falla si un árbol de git tiene cambios.

Una sola cosa se aparta de "usar upstream tal cual", y no es un parche: el
driver virtio-gpu de sDDF incluye una cabecera que sDDF borró. El `Makefile` la
recupera del historial del propio repositorio pinneado, en `build/compat/`
(OPEN_PROBLEMS P-07).

seL4 no se clona: se usa el binario que trae el SDK de Microkit.
