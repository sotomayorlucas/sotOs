---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/spec/arena_spec.py
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# spec/arena_spec.py

**Propósito del archivo:** especificación ejecutable (nivel L0) de untyped / retype / capacidades / época de arena / kill-reap de sotKernel. Es el ORACLE de la implementación C (`core/kern.c`, `core/arena.c`): mismas operaciones, mismos invariantes, y un volcado canónico (`render`) byte a byte igual al de [[test_harness.c]] para compararlo tras cada paso en [[spec-difftest.py]]. Es un modelo, no una prueba: dice qué debe hacer el kernel y deja que un fuzzer busque un estado donde no lo haga. Corre en el host con Python 3.10+ (`Handle | None`). Se prueba con [[spec-test_arena_spec.py]]; ejecutado como script (`python3 arena_spec.py`) corre 200 semillas x 400 pasos y sale con 1 si alguna viola un invariante.

Invariantes (apéndice A de la hoja de ruta): I1 `a_base <= a_mark <= a_end`; I2 todo objeto vive en `[a_base, a_mark)`, sin solapes y con cabecera válida; I3 sin punteros crudos entre arenas (handles `(arena, offset, época)`); I4 ninguna lista intrusiva cruza arenas (la lista de durmientes de A solo guarda hilos de A); I5 una capacidad es válida si `cap.epoch == arena.epoch` y la arena está LIVE; I6 los manejadores de IPI no toman el BKL ni reservan, `kill` nunca espera y `reap` necesita todos los acks; Z un objeto recién retipado tiene todas sus páginas limpias.

## Estructuras y constantes
- `PAGE = 4096`; `A_LIVE`, `A_DYING`, `A_FREE`: estados de arena como cadenas `"LIVE"`, `"DYING"`, `"FREE"` (el C usa un enum `0/1/2`; `render` imprime el nombre).
- `OBJ_TYPES`: diccionario de los siete tipos de objeto válidos (`frame`, `cnode`, `tcb`, `endpoint`, `portal`, `notification`, `vspace`); el valor (1) no se usa; solo importa la pertenencia.
- `MUTATIONS`: tupla de 10 defectos reconstruibles pasados a `Model(mutation=...)`; cada uno está atado a un invariante (ver `Model`): `kill_no_epoch` (I5), `retype_past_end` (I1/I2), `retype_overlap` (I2), `reap_ignores_acks` (I6), `kill_waits` (I6), `ipi_takes_bkl` (I6), `sleeper_cross_arena` (I4), `sched_no_epoch` (I5), `retype_no_zero` (Z), `revoke_leaves_child` (I5/cdt).
- `Handle` (dataclass congelada, `arena_spec.py:42`): `arena` (id de arena, 1..), `offset` (en bytes desde 0 del pool), `epoch` (época de la arena cuando se creó el handle). Nombra un objeto sin puntero (I3); hashable.
- `Obj` (`:49`): `typ` (tipo de objeto), `offset`, `size` (bytes, múltiplo de `PAGE`), `fresh` (verdadero hasta el primer `touch`: no escrito desde el retype), `blocked_on` (`Handle` del endpoint en el que duerme; solo para `tcb`).
- `Cap` (`:58`): `cid` (id canónico 1,2,3,... en orden de creación), `handle`, `rights` (3 bits), `parent` (cid del padre en el árbol de derivación o `None`).
- `Arena` (`:66`): `aid`, `base`, `end`, `mark` (marca de agua), `epoch` (1 al inicio), `state`, `cpus` (conjunto congelado al kill: CPUs que pueden tener estado viejo), `acks` (CPUs que ya confirmaron), `objects` (offset → `Obj`), `sleepers` (lista de handles de hilos de ESTA arena), `pages` (índice de página → `"D"` sucia | `"Z"` limpia).

## Funciones

### `Handle`
`class Handle` (dataclass, `frozen=True`)  ·  `arena_spec.py:42`

**Qué hace:** contenedor inmutable `(arena, offset, epoch)`. Sin métodos propios. Ver «Estructuras».

### `Obj`
`class Obj` (dataclass)  ·  `arena_spec.py:49`

**Qué hace:** contenedor mutable de un objeto de kernel. `fresh` por defecto `True`, `blocked_on` por defecto `None`. Sin métodos propios.

### `Cap`
`class Cap` (dataclass)  ·  `arena_spec.py:58`

**Qué hace:** contenedor de una capacidad. `parent` por defecto `None`. Sin métodos propios.

### `Arena`
`class Arena` (dataclass)  ·  `arena_spec.py:66`

**Qué hace:** contenedor del estado de una arena. Por defecto `epoch=1`, `state=LIVE`, `cpus`/`acks` `frozenset()` vacíos y `objects`, `sleepers`, `pages` como colecciones nuevas (`field(default_factory=...)`). Sin métodos propios.

### `Model`
`class Model`  ·  `arena_spec.py:80`

**Qué hace:** estado del kernel más las operaciones. Atributos de instancia: `mut` (mutación activa o `None`), `ncpu`, `mem_pages` (tamaño del pool en páginas), `next_free` (marca de agua del pool no tipado, en páginas), `arenas` (aid → `Arena`), `caps` (cid → `Cap`), `next_cid` (próximo id canónico, empieza en 1), `mbox` (CPU → lista de aids pendientes de shootdown), `runq` (lista de `Handle`), `bkl_owner` (no se usa en ningún método), `traces` (lista de `(op, frozenset(categorías tocadas))` para comprobar I6). Las operaciones devuelven un id o `None` (los fallos) o nada, y registran un trace.

### `Model.__init__`
`def __init__(self, ncpu=2, mem_pages=64, mutation=None)`  ·  `arena_spec.py:83`

**Qué hace:** inicializa el estado vacío; afirma que `mutation` es `None` o está en `MUTATIONS`; crea un buzón vacío por CPU `0..ncpu-1`.
**Parámetros:** `ncpu` — CPUs; `mem_pages` — páginas del pool (el C usa `-DMEM_PAGES`, 64 por defecto); `mutation` — defecto a reconstruir.
**Estado que toca:** todos los atributos de la instancia.

### `Model._trace`
`def _trace(self, op, touched)`  ·  `arena_spec.py:98`

**Qué hace:** agrega `(op, frozenset(touched))` a `self.traces`. Las categorías son `bkl`, `arena`, `percpu`, `mbox`, `ack`, `wait`; `check` las revisa para I6.

### `Model._obj`
`def _obj(self, h: Handle)`  ·  `arena_spec.py:101`

**Qué hace:** devuelve el `Obj` en `arenas[h.arena].objects[h.offset]` o `None` si la arena o el objeto no existen. No mira estado ni época (es la búsqueda cruda; `lookup` es la que valida I5).
**La usan:** `wake_all`.

### `Model.lookup`
`def lookup(self, cid)`  ·  `arena_spec.py:105`

**Qué hace:** I5. Resuelve la capacidad `cid`: devuelve el `Obj` solo si la capacidad existe, su arena existe y está `LIVE`, y `handle.epoch == arena.epoch`; si no, `None`. Equivale a `k_lookup` en C.
**La usan:** `derive`, `touch`, `sleep_on`, `check` (I5), tests.

### `Model.arena_create`
`def arena_create(self, npages)`  ·  `arena_spec.py:116`

**Qué hace:** devuelve `None` si `npages <= 0` o `> mem_pages`. Primero busca una arena `FREE` del mismo tamaño (`end-base == npages*PAGE`) y la reutiliza: pasa a `LIVE`, `mark = base`, `objects = {}`, `sleepers = []`, `cpus`/`acks` vacíos (la memoria queda sucia; no toca la época: sigue la del ciclo anterior). Si no hay, y `next_free + npages > mem_pages`, `None` (solo una arena NUEVA necesita memoria fresca); si cabe crea la arena `aid = len(arenas)+1`, `base = next_free*PAGE`, páginas todas `"D"`. Traza `arena_create {bkl, arena}`.
**Devuelve:** el `aid` o `None`.
**Notas:** el C además rechaza cuando `narena + 1 >= ARENA_MAX` (no hay equivalente en la spec; `ARENA_MAX = 64` en `arena.h:48`, así que el C admite como máximo 63 arenas y la spec hasta 64, p. ej. 64 arenas de una página con `mem_pages = 64`: divergencia teórica que el fuzzer no alcanza, porque hace ~40 `arena_create` por corrida de 400 pasos, de 1..8 páginas, y el pool de 64 páginas se agota mucho antes).

### `Model.retype`
`def retype(self, aid, typ, npages)`  ·  `arena_spec.py:136`

**Qué hace:** devuelve `None` si la arena no existe o no es `LIVE`, `typ` no está en `OBJ_TYPES` o `npages <= 0`. Calcula `size = npages*PAGE`; si `mark + size > end` (salvo mutación `retype_past_end`) → `None`. Reserva en `off = mark`: pone las páginas en `"Z"` (salvo `retype_no_zero`, que las deja como estaban), crea `Obj`, avanza `mark += size` (salvo `retype_overlap`), crea una capacidad raíz con derechos `0b111` y handle `(aid, off, época)`. Traza `retype`.
**Devuelve:** el cid nuevo o `None`.
**Mutaciones:** `retype_past_end` (I1/I2), `retype_overlap` (I2), `retype_no_zero` (Z).

### `Model.derive`
`def derive(self, cid, rights)`  ·  `arena_spec.py:156`

**Qué hace:** `None` si `cid` no existe o `lookup(cid)` es `None` (capacidad vieja o arena muerta). Si no, crea una capacidad nueva con el MISMO handle, derechos `parent.rights & rights` y `parent=cid`. Traza `derive`.
**Devuelve:** el cid nuevo o `None`. Invariante: cdt (derechos <= padre).

### `Model.revoke`
`def revoke(self, cid)`  ·  `arena_spec.py:166`

**Qué hace:** si `cid` no existe, no hace nada (ni traza). Si existe, elimina recursivamente todas las capacidades derivadas (hijas directas, y para cada una sus descendientes, antes de borrarla); `cid` queda. Traza `revoke`. No consulta `lookup`: revoca aunque la arena esté muerta.
**Mutación:** `revoke_leaves_child`: si hay hijas, se omite la primera. Solo se manifiesta cuando la hija omitida es hija de una capacidad que SÍ se borra (un hijo sobrevive con el padre desaparecido: violación cdt "parent revoked but the child survives"), es decir, con profundidad >= 2.
**Usa:** `revoke` (recursión; la versión C es iterativa).

### `Model.delete`
`def delete(self, cid)`  ·  `arena_spec.py:178`

**Qué hace:** quita UNA capacidad. Sus hijos no se revocan: cada hijo cambia `parent` al padre de la víctima (`None` si era raíz). Luego borra `cid`. Traza `delete`. Si no existe, no hace nada.
**Notas:** el C (`k_delete`) hace lo mismo; el mutante `MUT_DELETE_ORPHANS` del C (hijos raíz) no tiene mutación equivalente en `MUTATIONS`, la detecta [[spec-difftest.py]] por divergencia de estado.

### `Model.touch`
`def touch(self, cid)`  ·  `arena_spec.py:190`

**Qué hace:** si `lookup(cid)` resuelve, pone `fresh = False` y marca como `"D"` (sucias) todas las páginas del objeto. No traza.

### `Model.sleep_on`
`def sleep_on(self, thread_cid, endpoint_cid)`  ·  `arena_spec.py:198`

**Qué hace:** si ambas capacidades resuelven (`lookup`), la primera es un `tcb`, la segunda un `endpoint` y el hilo no está ya bloqueado, hace `blocked_on = handle del endpoint` y encola el handle del hilo en `arenas[home].sleepers` con `home` = arena del hilo (I4); con la mutación `sleeper_cross_arena`, `home` es la arena del endpoint (viola I4). Traza `sleep_on`. En cualquier otro caso no hace nada.

### `Model.wake_all`
`def wake_all(self, aid)`  ·  `arena_spec.py:209`

**Qué hace:** recorre `arenas[aid].sleepers`; por cada handle, si su arena existe, está `LIVE` y la época coincide (I4/I5) y el objeto existe, le quita `blocked_on` y mete el handle en `runq`; las entradas obsoletas se descartan sin reanudar. Al final `sleepers` queda vacío (la lista `keep` nunca se llena). Traza `wake_all`.
**Notas:** `self.arenas[aid]` lanza `KeyError` si `aid` no existe; el C ignora ids fuera de rango. El fuzzer solo pasa ids válidos.

### `Model.enter_kernel`
`def enter_kernel(self, cpu, aid)`  ·  `arena_spec.py:223`

**Qué hace:** si la arena existe y es `LIVE`, añade `cpu` a `a.cpus` (esa CPU puede retener traducciones viejas). Traza `enter_kernel {bkl, percpu}`.

### `Model.schedule`
`def schedule(self)`  ·  `arena_spec.py:230`

**Qué hace:** saca handles del frente de `runq` hasta encontrar uno válido (arena existente, `LIVE`, época igual) y lo devuelve; los inválidos se descartan. Con `sched_no_epoch` devuelve el primero sin validar (I5). Devuelve `None` si la cola se vacía. No traza.

### `Model.arena_kill`
`def arena_kill(self, aid)`  ·  `arena_spec.py:240`

**Qué hace:** si la arena no existe o no es `LIVE`, no hace nada. Si no: sube `epoch` (salvo `kill_no_epoch`), pasa a `DYING`, `acks = ∅`, y por cada CPU de `a.cpus` (ordenadas) encola `aid` en `mbox[c]` y añade `mbox` al trace; no espera (regla I6). Con `kill_waits` añade `wait` al trace. Traza `arena_kill`.
**Notas:** el C además satura la época en `EPOCH_MAX` (la spec no, es un caso de 2^64 kills).

### `Model.ipi_handler`
`def ipi_handler(self, cpu)`  ·  `arena_spec.py:256`

**Qué hace:** simula el manejador sin BKL: vacía `mbox[cpu]` en orden, y por cada `aid` hace `a.acks |= {cpu}` (categoría `ack`). Trace con `percpu` (+`bkl` con `ipi_takes_bkl`). `check` exige que solo haya `percpu` y `ack`.

### `Model.arena_reap`
`def arena_reap(self, aid)`  ·  `arena_spec.py:268`

**Qué hace:** si la arena no existe o no es `DYING`, no hace nada. Si `acks != cpus` (salvo `reap_ignores_acks`) traza y vuelve (reintentar luego). Si todos confirmaron: estado `FREE`, `mark = base`, `objects = {}`, `sleepers = []` (la memoria no se limpia: zero-on-retype), y borra todas las capacidades cuyo handle apunta a esa arena (si no, un bucle create/kill llena la tabla; hallado por el test de estrés SMP). Traza `arena_reap`.
**Notas:** no reinicia `cpus`/`acks` (lo hace `arena_create` al reutilizar).

### `Model.dump`
`def dump(self)`  ·  `arena_spec.py:284`

**Qué hace:** devuelve un diccionario determinista (arenas con tupla de campos, caps, buzones) para diferenciar. No lo llama ningún archivo del repositorio (la comparación real usa `render`).

### `_h`
`def _h(h)`  ·  `arena_spec.py:298`

**Qué hace:** formatea un handle como `arena.offset.epoca`, o `-` si es `None`. Igual a `put_handle` de [[test_harness.c]].
**La usan:** `render`, [[spec-difftest.py]].

### `render`
`def render(m: "Model")`  ·  `arena_spec.py:302`

**Qué hace:** devuelve la línea canónica del estado, byte-idéntica a `dump()` de `core/test_harness.c`: por arena `a<id>:base:mark:end:epoch:ESTADO:cpus_bitmask:acks_bitmask:páginas:objetos:durmientes` (objetos ordenados por offset como `off.tipo.tamaño.fresh.blocked_on`; durmientes ordenados por `(arena, offset, epoch)`), ` | `, capacidades `c<id>:handle:derechos:padre-o-0` por id, ` | `, buzones `m<c>:id,id`, ` | `, cola de ejecución. Las máscaras de bits se calculan con `1 << cpu`.
**La usa:** [[spec-difftest.py]] (`gen`).

### `check`
`def check(m: Model)`  ·  `arena_spec.py:320`

**Qué hace:** devuelve la lista de invariantes violados (vacía = consistente). Por arena: I1; I2 (objeto fuera de `[base, mark)`, tipo malo, solape); I4 (durmiente de otra arena); Z (objeto `fresh` con alguna página no `"Z"`); I6 (arena `FREE` con `acks != cpus`). Por capacidad: I5 (resuelve en una arena no `LIVE` o con época distinta; o la arena está `DYING` sin que la época avanzara), cdt (el padre ya no existe; derechos mayores que los del padre). Por trace: I6 (el `ipi_handler` tocó algo distinto de `percpu`/`ack`; `arena_kill` con `wait`). Al final vacía `m.traces`.
**Usa:** `Model.lookup` · **La usan:** `fuzz`, [[spec-test_arena_spec.py]].

### `check_schedule`
`def check_schedule(m: Model, h)`  ·  `arena_spec.py:361`

**Qué hace:** si `h` es `None`, devuelve `[]`; si el handle devuelto por `schedule` apunta a una arena inexistente, no `LIVE` o de otra época, devuelve `["I5 schedule() resumed a thread of arena N (...)"]`.
**La usan:** `fuzz`, [[spec-test_arena_spec.py]].

### `fuzz`
`def fuzz(seed, steps=400, mutation=None, ncpu=2)`  ·  `arena_spec.py:372`

**Qué hace:** crea un `Model` y un `random.Random(seed)`, y en cada paso elige una operación por umbral de `rng.random()`: arena_create <0.10 (o sin arenas), retype <0.35, derive <0.42, revoke <0.46, delete <0.49, touch <0.52, sleep_on <0.60, wake_all <0.64, enter_kernel <0.74, arena_kill <0.82, ipi_handler <0.90, arena_reap <0.95, schedule el resto. Tras cada operación (menos `schedule`, que usa `check_schedule`) ejecuta `check`; al primer estado inconsistente devuelve `(violaciones, log)`; si no hay ninguno, `([], log)`. El log es la lista de tuplas de operación.
**Notas:** la misma distribución la copia `difftest.gen`. Las ramas con precondición (`cids` vacío, etc.) caen a la rama siguiente por los `elif`, igual que en `gen`.

### `__main__`
`if __name__ == "__main__"`  ·  `arena_spec.py:419`

**Qué hace:** corre `fuzz(s)` para `s` en `range(200)`, imprime `seed N: VIOLATION ...` por cada semilla que viole y un resumen; sale con 1 si alguna violó. Código de salida 0 = el modelo correcto no viola nada.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
