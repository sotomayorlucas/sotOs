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

**No es el reply cap del pipe.** Era el sospechoso natural, porque
`src/orch/pipe.c:187` hace `vka_cspace_free` sobre `st->pipe_reply_cap`. Pero
`sotbox_table.c:235` cuenta ese cap en `reply_caps`, y el contador impreso dice
`replycaps=0`: en esta corrida el campo ya estaba en cero al entrar a destruir.
(En `pipe_resume_sotbox` el `seL4_Send` previo consume el reply cap, así que ese
`vka_cspace_free` opera sobre un slot ya vacío y es correcto.)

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
