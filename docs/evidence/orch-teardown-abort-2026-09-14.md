# El reclamo de un sotBox suspendido aborta el root server — 2026-09-14

Cuando el cap de faults suspende a un cliente, la limpieza que sigue mata al
sistema entero. Un fault contenido se convierte en una caída total, que es lo
contrario de lo que sostiene la charla, así que conviene mirarlo antes del
viaje.

Observado sobre el tag `v1.5.0-24h-real-KVM` (`e7667b5`), build LEAN, WSL2 con
KVM anidado, durante `just demo-auto full` (acto 2, `egress-pip`).

Esta nota acota **dónde** ocurre. No propone una causa ni un arreglo.

## Qué se ve

```
[lucas] non-syscall fault cap reached (slot=1) · suspending client
[orch] sotBox pid=2 (slot=1) exited code=139 · reaping
[p2a] destroy resources slot=1 pid=2 fds=9 vfs=0 sock=0 pipe=4 lazy=0 replycaps=0 threads=1 arena=1
vka_cspace_free@vka.h:193 slot is not free: call vka_cnode_delete first
seL4 root server abort()ed
Debug halt syscall from user thread ... "sotOs-lucas-orch"
```

El `code=139` es el cap funcionando: `VM_FAULT_CAP_INITIAL` llega a cero y
suspende al cliente, como describe `known-gaps.md` §9j. Lo que falla es el
**reclamo posterior**, no la detección.

## Dónde está

En `sotbox_destroy` (`src/orch/sotbox_table.c`), entre el print de contadores y
el revoke del arena. Se sabe por lo que **no** llegó a imprimirse: un cierre
sano en la misma corrida sí emite

```
[arena] heavy revoke · pool slot 0 · ut=... · freed 8308 borrowed cslots ...
[p2a] destroy slot=0 pid=1 · arena revoked
```

y en el caso que aborta esas dos líneas no aparecen. En esa ventana corren, en
orden: `orch_shm_pool_free_owner`, `lucas_release_lazy_regions`,
`lucas_release_open_vfs_fds`, la suspensión de hilos, y el borrado explícito del
fault EP badgeado.

## Qué queda descartado

**No es ningún reply cap.** Era el sospechoso natural, porque
`src/orch/pipe.c:187` hace `vka_cspace_free` sobre `st->pipe_reply_cap`. Pero el
contador impreso dice `replycaps=0`, y ese contador suma **cuatro** campos
(`sotbox_table.c`): `saved_reply_cap`, `waiting_reply_cap`, `pipe_reply_cap` y
`console_reply_cslot`. Los cuatro estaban en cero al entrar a destruir.

> Corrección · la primera versión de esta nota decía que `replycaps` contaba
> sólo el cap del pipe. Era un grep parcial leído de más. La conclusión no
> cambia, pero pasa a apoyarse en los cuatro campos y no en uno.

Tampoco es `sotbox_drop_waiting_reply_cap`, que borra y recién después libera,
en el orden correcto.

## Causa · 2026-09-15

`sotbox_arena_revoke` (`src/orch/arena.c`) tiene dos caminos, y sólo uno barre.

El camino **no-heavy** recorre su rango de cslots y borra lo que quedó, con un
comentario que nombra exactamente el problema:

> delete any FOREIGN cap left behind — caps that are NOT children of this
> untyped and so survive the Revoke: the badged-EP mint, parked kernel reply
> caps, and a fork child's shared-TEXT cap-copies

El camino **heavy** no hace ese barrido. Da por hecho que el `Revoke` dejó todo
vacío y devuelve cada cslot prestado directo:

```c
for (int i = 0; i < g_heavy_nalloc[idx]; ++i)
    vka_cspace_free(orch_vka(), g_heavy_alloc[idx][i]);
```

Si en alguno quedó un cap foráneo, `vka_cspace_free` no falla suave: afirma y
aborta el root server. Por eso sólo aparece al matar un proceso a mitad, que es
cuando todavía tiene caps encima (`fds=9 pipe=4`), y nunca en el cierre limpio
(`fds=0 pipe=0`): ahí no queda nada foráneo que sobreviva al `Revoke`.

## Arreglo y verificación

Borrar cada cslot antes de devolverlo, que es lo que ya hace la otra rama.
Borrar un slot vacío es un no-op, así que el caso normal no cambia.

Medido el 2026-09-15, misma máquina, con `just demo-auto full`, entrando al
teardown con las mismas condiciones que antes lo mataban:

| | antes | después |
| --- | --- | --- |
| `seL4 root server abort` | sí | 0 |
| assert `slot is not free` | sí | 0 |
| revokes heavy completados | 0 | 4 |

```
[orch] sotBox pid=2 (slot=1) exited code=139 · reaping
[p2a] destroy resources slot=1 pid=2 fds=9 vfs=0 sock=0 pipe=4 lazy=0 replycaps=0 threads=1 arena=1
[arena] heavy revoke · pool slot 1 · ut=125572 · freed 9088 borrowed cslots + 128 MiB ut
[p2a] destroy slot=1 pid=2 · arena revoked
```

El fault contenido ya no se lleva el host. La corrida siguió después de esto y
`gtk3-demo` dibujó normalmente.

**Alcance:** una máquina, build LEAN, un disparador. Prueba que este camino deja
de abortar; no prueba que no queden otros caps foráneos sin barrer en otras
rutas, ni reemplaza un gate propio para el reclamo bajo fault.

## Por qué sólo se ve al matar a mitad

El mismo `sotbox_destroy` corre sin problema en el cierre limpio de la misma
corrida, con `fds=0 vfs=0 sock=0 pipe=0`. El que aborta entra con `fds=9` y
`pipe=4`: recursos todavía abiertos porque el proceso no salió, lo mataron. El
camino de teardown con recursos vivos es el que no está ejercitado.

## Límites

Una sola observación, una máquina, build LEAN, un solo disparador
(`egress-pip`). No se bisectó, no se buscó un reproductor mínimo y no se
inspeccionó el cuerpo de las cuatro funciones de esa ventana. La atribución por
lectura del log no alcanza acá: el serial intercala dos PDs, y este árbol ya
tiene una nota sobre ese error exacto.

## Por qué importa más que un bug cualquiera

`docs/operations/arsenal-demo.md` deja el perfil `full` fuera de la mesa por
esto. Y para la charla: el argumento de contención dice que un decoy
comprometido conserva sólo lo delegado. Un fault que termina abortando el root
server no contradice el modelo de capabilities, pero sí la disponibilidad del
host que lo aloja, y esa distinción conviene tenerla hecha antes de que la haga
alguien del público.
