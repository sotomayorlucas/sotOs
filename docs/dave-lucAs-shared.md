# daVE ↔ lucAs · qué se comparte y qué no

**Estado: APROBADO (2026-09-19).** Las tres decisiones que bloqueaban el
arranque quedaron tomadas:

| decisión | resuelto |
|---|---|
| partición (§4) | **aprobada** · arrancar por el Hito **1a** |
| telemetría (§3.1) | **(c) dos niveles** · evento fijo de 96 B con `cap_set_id`, caps en tabla lateral |
| bloqueo (§3.4) | **parks, como lucAs** · se guarda la reply cap y se contesta después |

Quedan abiertas §3.2 (el ring es lossy) y §3.3 (alcance transaccional de los
objetos NT). Ninguna bloquea el Hito 1a.

Lo que sigue tiene tres partes: lo que **se reutiliza tal cual**, lo que se
reutiliza **como patrón pero no como código**, y lo que **hay que decidir
antes de empezar** — incluidos cuatro puntos donde el goal asume
infraestructura que hoy no existe o que existe con una forma distinta.

---

## 1 · Lo que se comparte tal cual

### 1.1 · El bucle de faults (`src/lucas/fault_loop.c`)

`orch_fault_loop` recibe del endpoint badgeado, mapea badge → slot de sotBox y
llama a `lucas_handle_one_fault(st, label, mr0..mr3)`. Las etiquetas ya están:

```c
LUCAS_FAULT_NULL / CAP / UNKNOWN_SYSCALL / USER_EXCEPTION / TIMEOUT / VM
```

**`LUCAS_FAULT_UNKNOWN_SYSCALL` ya existe y ya se despacha.** El goal pide que
las syscalls NT crudas lleguen por `seL4_Fault_UnknownSyscall` y caigan en la
misma tabla `Nt*` que usa ntdll: el camino de entrada no hay que construirlo,
hay que ramificarlo por tipo de caja.

**Propuesta:** un discriminante en `lucas_state_t` (`abi = LINUX | NT`) leído en
la raíz del despacho. Una caja daVE entra por el mismo bucle y sale a
`nt_dispatch()` en vez de a `lucas_dispatch()`.

**Lo que NO hay que hacer:** un segundo bucle de faults. Un fault handler
duplicado es el defecto que este repo viene pagando en otras formas toda la
sesión — dos caminos para el mismo hecho, y sólo uno recibe los arreglos.

### 1.2 · Registros del TCB

`seL4_TCB_ReadRegisters` / `WriteRegisters` y la identificación del **hilo que
falló** (no el principal de la caja) ya están resueltas en `fault_loop.c`: se
busca en `st->thread_list[]` el TCB cuyo `rip` coincide con el `faultIP`.

Eso es exactamente lo que el Hito 3 necesita para fabricar un `CONTEXT`. Es
reutilizable sin cambios y **no es trivial**: el bug que arregla —volcar los
registros del hilo principal en vez de los del que falló— dejó indiagnosticable
un NULL-call de GTK.

### 1.3 · TLS

`seL4_TCB_SetTLSBase` ya se usa en `threading.c` para `clone()`. El goal pide lo
mismo para el TEB. Mismo mecanismo, distinto contenido: donde lucAs pone el
`struct pthread` de musl, daVE pone el TEB.

### 1.4 · Copia hacia/desde el cliente

`lucas_copy_to_client` / `lucas_copy_from_client` (`handlers_fs.c`) hacen
`dup_and_map` del frame en orch, copian y desmapean. Honran
`lucas_client_page_denied` (PROT_NONE).

**Aviso, con cicatriz reciente:** hay **dos** implementaciones de
`copy_from_client` — la de `handlers_fs.c` y `pipe_copy_from_client` en
`src/orch/pipe.c`. La segunda **no** consultaba páginas denegadas y dejaba que
el kernel leyera memoria `PROT_NONE`; lo encontró `sandbox_tells` esta semana.
daVE **no debe agregar una tercera**. Si `NtReadVirtualMemory` necesita una
variante, que sea un parámetro de la existente.

### 1.5 · Higiene de capabilities (`cap_invariants.h`)

`sotos_cap_alloc` / `release` / `check_live` + `SOTOS_ASSERT_CAP_LIVE`, espejo
ejecutable de `formal/tla/CSpaceLifecycle.tla`. Cero violaciones en corridas
completas.

Para daVE esto **no es opcional**: el goal dice «Handles = capabilities» y pide
una spec TLA+ del handle table que verifique no-escalation. El libro de caps ya
atrapó un doble-free en el camino de parks que nadie había visto. Toda cap que
respalde un `HANDLE` pasa por acá.

### 1.6 · El punto de despacho de deception que ya existe

`truth_get_machine(st, ...)` toma **la caja que pregunta**, no un global. Se
construyó esta semana exactamente con la forma que el goal pide para F_n: un
único punto donde aplicar la transformación sin tocar ningún renderer.

Para Hito 5, la categoría «system info» ya tiene su punto de enganche. Las
demás (timing, PEB flags, handle table, registry, CPUID) no.

---

## 2 · Lo que se comparte como patrón, no como código

### 2.1 · Entrega de señales ≠ despacho de excepciones

`lucas_signals_try_deliver()` arma un frame en el stack del **cliente**,
reescribe `rip`/`rsp`/`rdi`/`rsi` y `rt_sigreturn` lo restaura. El patrón
—fault → construir frame en el guest → redirigir → restaurar— es exactamente el
de `KiUserExceptionDispatcher`.

**Pero el código no se reutiliza, y conviene ser explícito sobre por qué.** El
comentario de `signals.c` lo dice sin adornos:

> *no es bit-compatible con `struct rt_sigframe`… `ucontext` sigue en NULL. Es
> una carencia REAL: un handler que lea ucontext se come un NULL.*

El Hito 3 exige un `CONTEXT` **completo** (incluido el estado FP/XMM para
`RtlVirtualUnwind`). Lo que se hereda es la plomería y las trampas ya pagadas
—alineación de 16 bytes, red zone de 128, el restorer como slot más bajo, la
máscara aplicada y restaurada— no el `struct`.

**Deuda conocida que daVE hereda si no se atiende:** hoy un SIGSEGV fatal **sin
handler** consume todo el tope de faults reintentando la misma instrucción antes
de matar, mientras Linux mata en el primer fault. Para lucAs es ruido; para daVE
es peor, porque el Hito 3 hace del fault un camino caliente y **el tiempo que
tarda un fault en resolverse es observable desde el binario** — o sea una huella
de temporización contra el Hito 5.

### 2.2 · El gestor de memoria

Reutilizable como **modelo**, con traducción directa:

| lucAs | daVE |
|---|---|
| `vma_table` (tipos planos, test de host) | rangos de `NtAllocateVirtualMemory` |
| `lucas_resv_region` (reserva + prot) | `MEM_RESERVE` vs `MEM_COMMIT` — *ya es la misma distinción* |
| `lazy_regions` (respaldo por demanda) | secciones mapeadas por demanda |
| `g_file_maps` (por inodo, cruza procesos) | `NtMapViewOfSection` compartido |
| arenas (`sotbox_arena_*`) | presupuesto de frames por proceso |

`lucas_resv_region` merece subrayado: **la separación reserva/commit de NT ya
está implementada en lucAs** porque `mmap(PROT_NONE)` grande + `mprotect` es el
mismo patrón que usa `pthread_create`. No hay que inventarla.

`vma_table` se compila igual dentro de lucAs y en un test de host
(`just test-vma-unit`, 9 grupos). Esa propiedad hay que conservarla: la
aritmética de handles y de rangos es donde los defectos son silenciosos.

### 2.3 · La tabla de fds **no** es la tabla de handles

`lucas_fd_t` no tiene cap ni `ACCESS_MASK`; tiene `mount`, `pipe`,
`sock_typefam`, `writes_denied` — especificidades de VFS y de tiers.

**Recomendación: tabla separada.** Reutilizar `lucas_fd_t` para `HANDLE` sería
meter dos significados en un campo, que es el defecto que aparece **diecinueve
veces** en el frente de syscalls (ver `docs/gvisor-oracle-findings.md`).

Lo que **sí** vale copiar es su forma:

- array por proceso, índice y no puntero, **porque `fork` copia
  `lucas_state_t` entero** y un puntero dejaría al hijo apuntando al padre;
- indirección a una descripción compartida (`ofd1`, 1-based a propósito: con
  0-based una entrada puesta a cero reclamaría la descripción 0 y aliasaría
  todos los fds). `NtDuplicateObject` necesita exactamente esa indirección.

---

## 3 · Lo que hay que decidir antes de escribir código

Cuatro puntos donde el goal asume algo que no está, o que está con otra forma.
No son objeciones al objetivo: son decisiones que si se toman por omisión se
pagan tarde.

### 3.1 · El schema de Graph Hunter no existe en este repo

No hay `graph_hunter` en el árbol. Lo que hay es `sotguard_event_t`
(`include/sotguard/event.h`):

```c
typedef struct { uint32_t pid; uint16_t type; uint16_t conn_id;
                 uint64_t timestamp; union { ... } detail; } sotguard_event_t;
_Static_assert(sizeof(sotguard_event_t) == 96, "...");
```

El goal pide por cada `Nt*` un evento **(sujeto, predicado, objeto, timestamp,
caps involucradas)**. «Caps involucradas» es un conjunto de tamaño variable y
**no entra**: la unión está congelada por un `_Static_assert` que existe
justamente para que nadie la agrande.

**Hay que elegir, y es una decisión de diseño, no de implementación:**

- **(a)** Un schema nuevo para daVE, con su propio ring, y un puente hacia
  `sotguard` para las reglas que ya consumen ese formato.
- **(b)** Extender `sotguard_event_t` con un arm de longitud variable — rompe el
  assert y el tamaño fijo del ring.
- **(c)** Eventos de dos niveles: uno fijo de 96 B con `cap_set_id`, y las caps
  en una tabla lateral.

**Mi recomendación es (c)**, por una razón concreta: conserva el ring de tamaño
fijo y sin malloc (que es lo que lo hace usable desde el camino de fault) y
mantiene un solo consumidor. Pero es tu decisión de producto, no mía.

### 3.2 · El ring es lossy, y el goal dice que la instrumentación no es opcional

`SOTGUARD_RING_CAPACITY 256`, y el comentario del emisor:

> *If the ring is full, the oldest event is overwritten (lossy).*

Para trazas de operador está bien. **Para un grafo de procedencia que alimenta
detección, no**: perder eventos en silencio hace indistinguible «no pasó» de
«se sobrescribió», y el goal apunta a que ese grafo sea input de
TempGAT-APT/CausalDefense.

Mínimo imprescindible: **un contador de descartes**, para que el grafo pueda
declararse incompleto en vez de mentir por omisión. Idealmente, contrapresión
en la ruta `Nt*` cuando el consumidor se atrasa.

Esto además ya tiene precedente medido en este repo: la cola de señales de
8 entradas descarta con un `printf` y por eso se pudo diagnosticar; un ring que
descarta callado no se diagnostica.

### 3.3 · «Objetos NT son STOs sin excepción» tiene un costo que hay que mirar

El STO de hoy (`src/sto/`, `formal/tla/STO.tla` v3) es un **servidor de
transacciones con OCC y caps envueltas**, con pools acotados:
`STO_MAX_TX`, `STO_MAX_OBJ_PER_TX`, `STO_MAX_WRAPPED_CAPS`,
`STO_MAX_COMMIT_LOG`.

Y es **excelente** para lo que daVE necesita en un aspecto que el goal no
menciona pero que es un regalo: `sto_cap_mode` ya distingue
`COMMIT_ONLY` / `ACTIVE_OK`, y las caps se **auto-revocan** cuando la
transacción aborta (invariante I4). Eso es, casi literal, la semántica de un
handle cuyo objeto muere.

El problema es de escala y de forma: un `NtCreateEvent` por cada evento de un
proceso Win32 es un objeto de vida larga y sin transacción natural. Hacer de
*cada* objeto NT una transacción STO choca contra `STO_MAX_TX`, y meterlos todos
en una transacción eterna anula el modelo.

**Lo que propongo poner en el documento de diseño antes de codificar:** separar
**identidad** (todo objeto NT tiene un id de objeto STO y su cap sale del
libro de caps) de **transaccionalidad** (sólo las operaciones que la necesitan
—el hive de registro del Hito 4, el commit de un write— abren una tx). Hoy el
goal las funde en una sola frase.

### 3.4 · Qué hilo ejecuta daVE

lucAs corre **dentro del bucle de faults de orch**, en un solo hilo. Eso
simplifica todo —los `static` de `handlers_*.c` no son reentrantes a propósito—
pero significa que un `Nt*` que bloquee **bloquea a todas las cajas**.

Ya se pagó: `rt_sigtimedwait` **no duerme**, y el comentario dice por qué —
«no hay nadie que pueda despertarnos sin un planificador de señales». El Hito 2
pide `WaitForMultipleObjects` con `WaitAll` y waits alertables, que es
exactamente eso.

Decidir antes de empezar: ¿daVE hereda el modelo de *parking* de lucAs
(guardar la reply cap, contestar después — `src/lucas/parks.c`, que ya es **por
hilo** y no por caja, y esa distinción fue un bug real), o daVE tiene hilo
propio? La respuesta cambia la firma de todas las `Nt*` que esperan.

---

## 4 · Propuesta de partición

| componente | decisión |
|---|---|
| bucle de faults, badge→slot, registros del TCB | **compartido**, ramificado por `abi` |
| `copy_{to,from}_client` + `client_page_denied` | **compartido**, sin variantes nuevas |
| libro de caps (`cap_invariants`) | **compartido**, obligatorio |
| `seL4_TCB_SetTLSBase` | **compartido** |
| modelo reserva/commit (`lucas_resv_region`) | **compartido** |
| aritmética de rangos (`vma_table`) | **compartido**, con test de host |
| frame de señales / `CONTEXT` | **independiente** · patrón sí, struct no |
| tabla de handles | **independiente** · forma sí, `lucas_fd_t` no |
| tabla `Nt*` + thunks ms_abi | **independiente** por definición |
| cadena de deception | **compartida en el punto de despacho** (`truth_*`), políticas propias |
| telemetría | **a decidir** · ver 3.1 y 3.2 |
| modelo de bloqueo (parks vs hilo propio) | **a decidir** · ver 3.4 |

---

## 5 · Qué haría primero, si esto se aprueba

El Hito 1 (loader PE) es el correcto para empezar y no depende de ninguna de
las cuatro decisiones abiertas —salvo una: su criterio de aceptación dice *«el
evento de provenance del `NtWriteFile` aparece en el log de Graph Hunter»*, que
depende de **3.1**.

**Sugerencia:** partir el Hito 1 en dos.

1. **1a** · el loader carga y el `.exe` imprime por un `NtWriteFile` mínimo
   sobre un STO de consola. Verificable sin schema nuevo.
2. **1b** · el evento aparece en el schema, una vez decidido 3.1.

Así el loader —que es trabajo largo y aislado— avanza mientras se decide la
telemetría, en vez de bloquearse detrás de ella.

---

## 6 · Una nota de método, porque esta semana costó

Todo lo que dice este documento sobre lucAs sale de **leer el código**, y
varias de las afirmaciones contradicen lo que yo mismo habría supuesto:

- creía que la entrega de señales era reutilizable, y su propio comentario dice
  que el frame no es bit-compatible;
- creía que había un `copy_from_client`, y hay dos — la segunda dejaba leer
  memoria `PROT_NONE`;
- el schema de Graph Hunter que el goal nombra **no existe** en el árbol.

La lección operativa del frente de syscalls aplica igual acá: **una superficie
que ninguna prueba cruza acumula supuestos que nadie paga hasta que algo los
cruza.** Para daVE eso significa que la tabla `Nt*` necesita su oráculo desde el
día uno —un binario que corre en Windows y en daVE y se compara— y no después.

---

## 7 · Consecuencias de las decisiones tomadas

**Telemetría (c).** El evento sigue siendo de tamaño fijo y sin `malloc`, que es
lo que lo hace usable desde el camino de fault. Un `cap_set_id` de 64 bits
referencia una tabla lateral con las caps involucradas. Consecuencia directa:
esa tabla también puede perderse, así que §3.2 (contador de descartes) deja de
ser opcional en cuanto el grafo se use para detección — el id quedaría colgado.

**Bloqueo por parks.** Toda `Nt*` que espera cambia de firma: devuelve
`STATUS_PENDING` hacia el bucle y la respuesta real viaja por la reply cap
guardada. `src/lucas/parks.c` ya es **por hilo** y no por caja — esa distinción
fue un bug real en lucAs y daVE la hereda ya resuelta.

Consecuencia que hay que aceptar explícitamente: **`WaitForMultipleObjects` con
`WaitAll` necesita un park que despierte con N condiciones**, y el modelo de
lucAs despierta por *tipo* (`LUCAS_PARK_CHILD`, `LUCAS_PARK_PIPE`…). Eso es
trabajo nuevo del Hito 2, no reutilización.

**Arrancar por 1a.** El criterio de aceptación del Hito 1 se parte:

- **1a** · el loader carga y un `.exe` imprime por un `NtWriteFile` mínimo.
  No depende de ninguna decisión abierta.
- **1b** · el evento aparece en el schema de dos niveles.
