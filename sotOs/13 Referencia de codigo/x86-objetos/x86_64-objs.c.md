---
tipo: referencia-codigo
area: x86-objetos
fuente: sotkernel/core/arch/x86_64/objs.c
tags: [referencia, codigo, x86-objetos]
estado: completo
---

# core/arch/x86_64/objs.c

**Propósito del archivo:** implementa la syscall `SOT_SYS_OBJ` (número 14) y sus 46 operaciones `SOT_OBJ_*` (definidas en `include/sotk/abi.h`): arenas y presupuestos (untyped), retype, copy/delete/revoke de capabilities, mapeo de frames en espacios de direcciones, CNodes, TCBs (configurar, arrancar, suspender, registros), IRQ, puertos de E/S, frames de dispositivo y fault-frame. Corre en anillo 0, dentro del manejador de syscall, con el BKL tomado por el llamador. Se apoya en el modelo de `kern.c` (`k_*`: arenas, capabilities, epochs), en `uspace.c` (`uas_*`, tablas de páginas), en `sched.c` (hilos) y en `ipc.c` (que la llama de vuelta con `obj_payload` y `obj_xfer`). Declaración pública: [[x86_64-objs.h]].

Reglas que mantiene este archivo (del comentario de cabecera):
- **M1** un mapeo de usuario de un frame existe sólo mientras resuelva la capability que lo creó (I5): cada delete, revoke y kill termina con un barrido (`unmap_cid`, `unmap_descendants`, `unmap_arena`) que desmapea los registros cuya capability ya no resuelve.
- **M2** toda página que entrega un retype está en cero (Z), de verdad, antes de que la capability llegue al llamador (`memset` en `do_retype`).
- **M3** W^X: un mapeo que pide W y X a la vez se rechaza con `-SOT_EINVAL` (salvo que el `uas` tenga `allow_wx`).
- **M4** un slot nombra una capability por su id de 64 bits de `kern.c` y se re-resuelve con `k_lookup()` en cada uso, así que un arena muerto no es alcanzable por un slot lleno antes.
- **M5** matar un arena termina todo hilo que corre sobre algo de su interior (su objeto TCB, su CNode, su VSpace); las capabilities de un CNode muerto se devuelven.
- **M6** los registros de OTRO hilo (nunca los del llamador) se leen/escriben con una capability de su TCB: de un hilo no iniciado, o cuyo marco guardado es válido porque no está corriendo (detenido, esperando IPC o a su manejador de fallas, o expropiado y encolado). Eso vale mientras el planificador corre en una CPU; con hilos en varias CPUs habría que restringirlo a hilos que no estén corriendo. Un `rip`/`rsp` escrito debe ser dirección de usuario. (El comentario de cabecera del código se corrigió para decir esto; antes decía que sólo se veían mientras el hilo esperaba a su manejador de fallas, lo que el código nunca implementó.)
- `delete` NO forma parte del modelo verificado L1 todavía: empalma el árbol de derivación a mano (los hijos pasan al padre de la capability borrada), que es lo que hace que un revoke posterior de un ancestro los siga alcanzando. "Probado por tests, no demostrado".

Convención de argumentos de `obj_syscall`: `op = tf->rdi`, `a1 = tf->rsi`, `a2 = tf->rdx`, `a3 = tf->r8`, `a4 = tf->r9`; el resultado vuelve en `tf->rax` (un valor negativo es `-SOT_E*`; algunas operaciones devuelven un valor positivo, indicado en cada una).

Errores usados (`abi.h`): `SOT_EPERM`=1, `SOT_ENOENT`=2, `SOT_EAGAIN`=11, `SOT_ENOMEM`=12, `SOT_EFAULT`=14, `SOT_EBUSY`=16, `SOT_EEXIST`=17, `SOT_EINVAL`=22, `SOT_EPIPE`=32. El resultado por defecto de `obj_syscall` es `-SOT_EINVAL`: toda validación que falla con `break` sin asignar `r` lo devuelve.

## Estructuras y constantes

### Constantes y macros
- `SOTK_T0` (`objs.c:20`) — umbral de ticks (`25000`, sobreescribible) usado sólo en los trazos `SOTK_TRACE_SYS`.
- `MAX_MAP` (`objs.c:47`) — 65536: registros de mapeo vivos a la vez en todo el kernel (tamaño de `mtab`).
- `MAP_HASH` (`objs.c:49`) — `1u << 14` buckets de cada tabla hash (`hcid`, `hva`).
- `ROOT_SLOTS` (`objs.c:51`) — 1024 slots del CSpace de la tarea raíz (una imagen de producción lo compila con `1 << 17`). Los slots fijos de la raíz son `SOT_ROOT_*_SLOT` (1000..1005) de `abi.h`.
- `SELF` (`objs.c:53`) — `~0ULL`: en un operando de CNode/VSpace significa "el del llamador" (es `SOT_CNODE_SELF`).
- `DEV_CID` (`objs.c:54`) — `~0ULL`: la "capability" de un mapeo de dispositivo; ninguna capability real tiene ese id, así que el barrido M1 no lo toca.
- `MAX_UT` (`objs.c:94`) — 1024 entradas de `ut_tab`.
- `UT_ARENAS` (`objs.c:95`) — 16: arenas que puede poseer un presupuesto.
- `UT_ARENA_PAGES` (`objs.c:97`) — 8192 páginas (32 MiB): tamaño del arena que se crea cuando el más nuevo se llena.
- Mutantes `MUT_*` presentes en este archivo (defectos intencionales para comprobar que los tests los detectan): `MUT_OBJ_NO_SWEEP`, `MUT_OBJ_NO_SPLICE`, `MUT_OBJ_NO_TCBKILL`, `MUT_OBJ_KEEP_CNODE_CAPS`, `MUT_OBJ_NO_WAKE`, `MUT_OBJ_NO_ZERO`, `MUT_OBJ_NO_RIPCHECK`, `MUT_FF_NO_WRITE_CHECK`, `MUT_FF_STALE_USE`, `MUT_IO_NO_RANGE`, `MUT_DEV_ALLOW_RAM`, `MUT_UT_RESET_FORGETS`, `MUT_TCB_START_KEEPS_REGS`. Cada uno se describe en la función donde aparece. Trazos de depuración: `SOTK_TRACE_COPY`, `SOTK_TRACE_SYS` (sólo `kprintf`, sin efecto sobre el estado).

### `struct mrec` (`objs.c:61`)
Un registro por cada tramo de frame mapeado. Está en tres cadenas: por id de capability (`hcid`: delete/revoke de esa capability lo encuentra en O(1)), por (espacio, va) (`hva`: unmap por dirección) y por espacio (cadena propia de `uas.mhead`: los registros de un espacio muerto se descartan sin tocar sus tablas). El slot 0 de `mtab` no se usa: 0 significa "ninguno" en todos los enlaces.
- `m_as` — el `struct uas` donde está mapeado; `NULL` = registro libre (entonces `m_hcid` enlaza la lista de libres).
- `m_va` — dirección virtual inicial del tramo.
- `m_cid` — id de la capability (`kern.c`) que autorizó el mapeo, o `DEV_CID` para dispositivos.
- `m_npages` — páginas del tramo (tamaño del frame, o `s->badge` para un frame de dispositivo).
- `m_hcid` — siguiente en la cadena del hash por cid (o en la lista de libres).
- `m_hva` — siguiente en la cadena del hash por (espacio, va).
- `m_vnext`, `m_vprev` — vecinos en la lista doblemente enlazada del espacio (cabeza en `uas.mhead`).

### `struct vsobj` (`objs.c:70`)
Payload de un objeto `T_VSPACE`: la página 0 es esta cabecera (contiene sólo `struct uas as`), la página 1 es el PML4 y el resto es el pool de páginas de tablas (`uas_init_pool`). Se verifica con `_Static_assert` que cabe en 4096 bytes.

### `struct tcbobj` (`objs.c:75`)
Payload de un objeto `T_TCB` (una página). Describe un hilo que puede no haber arrancado aún. Campos:
- `ref` (`struct tref`) — el hilo del scheduler; `gen == 0` = todavía no hay hilo. Se resuelve con `tref_get` (NULL si el slot del hilo se liberó o reusó).
- `cs` (`struct cspace`) — copia de la vista del CSpace del hilo (puntero a slots + cantidad). El hilo usa `&tb->cs` como `t->cs`.
- `as` — el `struct uas` en el que corre.
- `cs_cid`, `vs_cid`, `fault_cid` — ids de capability del CNode, VSpace y endpoint de fallas con que se configuró (0 = "SELF"/ninguno); `tcb_resume` verifica que aún resuelvan.
- `fault_badge` — badge con que se envía a su endpoint de fallas.
- `entry`, `sp`, `arg` — `rip`, `rsp` y `rdi` en la primera instrucción.
- `ipcbuf` — va usuario de su `struct sot_ipcbuf` (0 = ninguno). `tls` — base TLS (`IA32_FS_BASE`).
- `prio` — prioridad 1..20 (0 = no configurada). `intercept` — todas las syscalls del hilo son fallas. `configured` — alguien llamó a configure/start/bind. `regs_valid` — `regs` contiene registros iniciales válidos.
- `flags` — bit 1 = FPU deshabilitada, bit 2 = ABI Linux (syscalls se vuelven fallas; refleja `intercept`), bit 4 = compat32, bit 8 = formato de falla SOT (`t->fmt`, lo pone `SOT_TCB_SOTFAULT`), bit 16 = reloj virtual (`t->vtsc`, lo pone `SOT_TCB_VTSC`; ver [[x86_64-vtsc.c]]). El comentario del campo en el código ya los lista todos.
- `regs` (`struct sot_regs`) — registros con los que arrancará un hilo no iniciado (escritos con `SOT_OBJ_REGS_WRITE` antes de `RESUME`).
`_Static_assert`: `sizeof(struct tcbobj) <= 4096`.

### `struct cap_slot` (definido en `ipc.h:41`, central a este archivo)
- `type` — `enum cap_type`: `CS_NONE` (vacío), `CS_EP`, `CS_NF`, `CS_THREAD`, `CS_UNTYPED`, `CS_ARENA`, `CS_OBJ`, `CS_IOPORT`, `CS_DEVMEM`, `CS_DEVFRAME`, `CS_IRQCTL`, `CS_IRQ`, `CS_ROOTCNODE`, `CS_REPLY`, `CS_ROOTVSPACE`, `CS_DUMMY`.
- `obj` — depende del tipo: `CS_UNTYPED`: índice en `ut_tab`; `CS_ARENA`: id de arena; `CS_OBJ/EP/NF`: id de arena que contiene el objeto; `CS_IOPORT`: primer puerto; `CS_IRQ`: GSI; `CS_REPLY`: id del hilo que espera la respuesta.
- `gen` — `CS_OBJ/EP/NF`: bit 0 = "puede transferir capabilities por IPC" (grant); `CS_IOPORT`: último puerto (inclusive); `CS_IRQ`: bit 0 = nivel, bit 1 = activo en bajo; `CS_REPLY`: generación del hilo.
- `badge` — badge de endpoints/notificaciones; en `CS_DEVFRAME`: nº de páginas.
- `cid` — `CS_OBJ/EP/NF`: id de capability de `kern.c`; `CS_ARENA`: la época (`a_epoch`) con que se hizo el slot; `CS_DEVFRAME`: dirección física; `CS_IRQ`: 1 = ligado a una notificación, 0 = no ligado.
`sizeof(struct cap_slot) == 32` (`_Static_assert`, 128 slots por página).

### `struct cspace` (`ipc.h:49`)
`slot` — arreglo de slots (estático para la raíz, payload de un CNode en otro caso); `n` — cantidad de slots.

### Tablas globales
- `mtab[MAX_MAP]` (`objs.c:89`) — tabla de `struct mrec`; `mfree` — cabeza de la lista de libres (índice, 0 = vacía; enlazada por `m_hcid`); `hcid[MAP_HASH]` y `hva[MAP_HASH]` — cabezas de las cadenas por cid y por (espacio, va) (0 = vacía).
- `pool_virt`, `pool_paddr` (`objs.c:91`) — dirección del kernel (mapa directo) y dirección física del pool de objetos. `o->k_off` de un objeto es el offset en el pool.
- `ut_tab[MAX_UT]` (`objs.c:99`) — presupuestos ("untyped"): `left` = páginas restantes, `total` = páginas con que nació, `used` = entrada en uso, `narenas` = cantidad de arenas que posee, `arenas[UT_ARENAS]` = sus ids de arena (el último es el más nuevo). Un `CS_UNTYPED` nombra un presupuesto por su índice. La entrada 0 es el pool completo (`MEM_PAGES`), en poder de la raíz.
- `arena_ut[ARENA_MAX]` (`objs.c:100`) — a qué presupuesto se cargó cada arena (para devolverle las páginas al reaparlo).
- `root_slots[ROOT_SLOTS]`, `root_cs` (`objs.c:101`) — el CSpace de la tarea raíz.
- `booted` — 1 tras `obj_boot`; `obj_syscall` devuelve `-SOT_EINVAL` mientras sea 0.

## Funciones

### `obj_payload`
`void *obj_payload(uint64_t cid, unsigned type, unsigned rights)`  ·  `objs.c:114`

**Qué hace:** devuelve la dirección del kernel (`pool_virt + o->k_off`) de la memoria del objeto de tipo `type` que la capability `cid` aún nombra con al menos `rights`. Resuelve `k_cap(cid)` y `k_lookup(cid)` (esta última aplica I5: la época del arena debe seguir vigente). Devuelve `NULL` si cualquiera es NULL, si `o->k_type != type` o si `rights & ~c->kc_rights != 0`.
**Parámetros:** `cid` — id de capability de `kern.c` · `type` — `enum obj_type` esperado (`T_FRAME`=1, `T_CNODE`=2, `T_TCB`=3, `T_ENDPOINT`=4, `T_NOTIFICATION`=6, `T_VSPACE`=7) · `rights` — máscara de derechos que la capability debe incluir (1=R, 2=W, 4=X).
**Devuelve:** puntero al payload, o `NULL`.
**Estado que toca:** ninguno (sólo lee `kst`).
**Precondiciones e invariantes:** respeta I5/M4: una capability de un arena muerto no resuelve y por tanto devuelve NULL.
**Usa:** `k_cap`, `k_lookup` · **La usan:** `slot_payload`, `SOT_OBJ_IRQ_BIND`, `SOT_OBJ_IRQ_SET`, `SOT_OBJ_TCB_CONFIGURE`, `SOT_OBJ_TCB_START`, y `ipc.c:144,221,229,364,387` (endpoints, notificaciones y fault-frame).
**Notas:** es la única función no `static` de este archivo que exporta el acceso a la memoria de objetos hacia `ipc.c`.

### `obj_phys`
`uint64_t obj_phys(void)`  ·  `objs.c:124`

**Qué hace:** devuelve `pool_paddr`, la dirección física del pool de objetos.
**Parámetros:** ninguno.
**Devuelve:** la dirección física (0 antes de `obj_boot`).
**Estado que toca:** ninguno (lee `pool_paddr`).
**Usa:** — · **La usan:** `root.c:144` (`bi->pool_paddr`), tests.
**Notas:** el comentario del encabezado dice "tests only", pero el arranque de la raíz también la usa.

### `obj_root_cspace`
`struct cspace *obj_root_cspace(void)`  ·  `objs.c:125`

**Qué hace:** devuelve `&root_cs`, el CSpace estático de la tarea raíz (`ROOT_SLOTS` slots).
**Devuelve:** puntero al `struct cspace` raíz (nunca NULL).
**Estado que toca:** ninguno.
**Usa:** — · **La usan:** `root.c:146` (`bi->root_slots = n`), `root.c:162` (`t->cs`), y `cn_resolve` (a través de `&root_cs` directo).

### `obj_boot`
`void obj_boot(void)`  ·  `objs.c:128`

**Qué hace:** inicializa la capa. `KASSERT(!booted)`; `k_init(cpus_expected)` arranca el modelo; reserva el pool con `boot_alloc(MEM_PAGES * PAGE, 4096)` (viene en cero, y el modelo parte en "D", conservador) y guarda `pool_virt`/`pool_paddr = v2p(pool_virt)`. Pone en cero `root_slots` y `ut_tab`; deja `ut_tab[0]` como usado con `left = total = MEM_PAGES`. Llena los slots fijos de la raíz: `SOT_ROOT_UNTYPED_SLOT` = `CS_UNTYPED` obj 0 (todo el pool), `SOT_ROOT_CNODE_SLOT` = `CS_ROOTCNODE`, `SOT_ROOT_VSPACE_SLOT` = `CS_ROOTVSPACE`, `SOT_ROOT_IOPORT_SLOT` = `CS_IOPORT` obj 0 gen `0xFFFF` (todos los puertos), `SOT_ROOT_IRQCTL_SLOT` = `CS_IRQCTL`, `SOT_ROOT_DEVMEM_SLOT` = `CS_DEVMEM`. Pone en cero `mtab`, `hcid`, `hva`, y arma la lista de libres: `mtab[i].m_hcid = i+1` (último 0) para i=1..MAX_MAP-1, `mfree = 1`. Marca `booted = 1`.
**Parámetros:** ninguno.
**Devuelve:** nada.
**Estado que toca:** todas las globales de la capa; el estado de `kern.c` (`k_init`); el asignador de arranque (`boot_alloc`).
**Precondiciones e invariantes:** se llama una sola vez y antes de que se congele el asignador de arranque (`root.c:128`). Tras volver, el pool entero es un único presupuesto en manos de la raíz.
**Usa:** `k_init`, `boot_alloc`, `v2p`, `memset`, `KASSERT` · **La usan:** `root.c:128`.

### `slot_in`
`static struct cap_slot *slot_in(struct cspace *cs, uint64_t idx)`  ·  `objs.c:154`

**Qué hace:** devuelve `&cs->slot[idx]`, o `NULL` si `cs == NULL` o `idx >= cs->n`.
**Parámetros:** `cs` — espacio (puede ser NULL) · `idx` — índice de slot.
**Devuelve:** puntero al slot o `NULL`.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** es la comprobación de cotas de todos los accesos a slots; tolera `cs == NULL` (propaga el fallo de `cn_resolve`).
**La usan:** `slot_at`, `obj_xfer`, `SOT_OBJ_RETYPE2`, `SOT_OBJ_CNODE_*`, `SOT_OBJ_TCB_CONFIGURE`, `SOT_OBJ_ISSUE`.

### `slot_at`
`static struct cap_slot *slot_at(struct tcb *cur, uint64_t idx)`  ·  `objs.c:160`

**Qué hace:** `slot_in(cur->cs, idx)`: el slot `idx` del CSpace del hilo llamador.
**Devuelve:** puntero al slot o `NULL` (fuera de cotas).
**Estado que toca:** ninguno.
**Usa:** `slot_in` · **La usan:** casi todas las operaciones de `obj_syscall`, `vs_resolve`, `cn_resolve`.

### `is_obj_slot`
`static int is_obj_slot(const struct cap_slot *s)`  ·  `objs.c:166`

**Qué hace:** verdadero si `s != NULL`, `s->cid != 0` y `s->type` es `CS_OBJ`, `CS_EP` o `CS_NF` (los tipos cuyo `cid` es una capability de `kern.c`).
**Devuelve:** 1/0.
**Estado que toca:** ninguno.
**Notas:** no verifica que la capability siga viva (eso lo hace `obj_cap`).
**La usan:** `obj_cap`, `slot_payload`, `slot_delete`, `SOT_OBJ_REVOKE`, `SOT_OBJ_CNODE_REVOKE`.

### `obj_cap`
`static struct kcap *obj_cap(struct cap_slot *s)`  ·  `objs.c:173`

**Qué hace:** devuelve el `struct kcap` que nombra un slot OBJ/EP/NF, siempre que aún resuelva: exige `is_obj_slot(s)`, `k_cap(s->cid) != NULL` y `k_lookup(s->cid) != NULL`; si no, `NULL`.
**Devuelve:** el `kcap` (para leer `kc_rights`, `kc_h`) o `NULL`.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** implementa M4 (re-resolución en cada uso).
**Usa:** `is_obj_slot`, `k_cap`, `k_lookup` · **La usan:** `slot_copy`, `SOT_OBJ_MAP`, `SOT_OBJ_UNMAP_FRAME`, `SOT_OBJ_FRAME_ADDR`, `SOT_OBJ_SET_FAULTFRAME`, `SOT_OBJ_INFO`.

### `slot_payload`
`static void *slot_payload(struct cap_slot *s, unsigned type, unsigned rights)`  ·  `objs.c:184`

**Qué hace:** payload del objeto de tipo `type` con al menos `rights` que nombra el slot; `obj_payload(s->cid, type, rights)` si `is_obj_slot(s)`, `NULL` si no.
**Devuelve:** puntero al payload o `NULL`.
**Estado que toca:** ninguno.
**Usa:** `is_obj_slot`, `obj_payload` · **La usan:** `cn_resolve`, `vs_resolve`, `SOT_OBJ_TCB_*`, `SOT_OBJ_REGS_*`, `SOT_OBJ_TCB_FLAGS`, `SOT_OBJ_TCB_SUSPEND`, `SOT_OBJ_TCB_BIND_SELF`.

### `arena_of`
`static struct arena *arena_of(struct cap_slot *s, uint32_t *aid)`  ·  `objs.c:191`

**Qué hace:** devuelve el arena vivo que nombra un slot. Falla (NULL) si `s == NULL`, `s->type != CS_ARENA`, `s->obj == 0`, `s->obj > kst.ks_narena`, el arena no está en `A_LIVE` o `a_epoch != s->cid`. Si resuelve, escribe `*aid = s->obj` y devuelve `&arena_tab[s->obj]`.
**Parámetros:** `s` — slot · `aid` — salida (el id), no se toca si falla.
**Devuelve:** `struct arena *` o `NULL`.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** M4 para arenas: la época del slot debe seguir vigente, así que un arena matado (y reapado/recreado) no se alcanza por un slot viejo.
**La usan:** `arena_reset`, `SOT_OBJ_RETYPE`, `SOT_OBJ_RETYPE2`, `SOT_OBJ_KILL`.

### `cn_resolve`
`static struct cspace *cn_resolve(struct tcb *cur, uint64_t sl, unsigned need, struct cspace *tmp)`  ·  `objs.c:206`

**Qué hace:** resuelve un operando de CNode. Si `sl == SELF` devuelve `cur->cs`. Si el slot `sl` del llamador es `CS_ROOTCNODE` devuelve `&root_cs` (sin comprobar `need`). Si no, exige que el slot nombre un objeto `T_CNODE` con derechos `need` (`slot_payload`) y que `k_lookup` resuelva; entonces llena `tmp->slot` con el payload y `tmp->n = k_size / sizeof(struct cap_slot)` y devuelve `tmp`. En cualquier otro caso `NULL`.
**Parámetros:** `cur` — hilo llamador · `sl` — slot del CNode o `SELF` · `need` — derechos requeridos (1=R para fuente, 2=W para destino, 3=R+W en configure) · `tmp` — espacio temporal de la vista del llamador (el resultado puede apuntar a él: vive sólo mientras viva el marco de `obj_syscall`).
**Devuelve:** `struct cspace *` o `NULL`.
**Estado que toca:** escribe `*tmp` en el caso de CNode objeto.
**Notas:** el caso `CS_ROOTCNODE` ignora `need` (la capability a la propia raíz da todos los derechos). `slot_at` con índice inválido da NULL y `slot_payload(NULL...)` NULL, así que un slot inexistente devuelve NULL.
**Usa:** `slot_at`, `slot_payload`, `k_lookup` · **La usan:** `SOT_OBJ_RETYPE2`, `SOT_OBJ_CNODE_*`, `SOT_OBJ_TCB_CONFIGURE`, `SOT_OBJ_ISSUE`.

### `vs_resolve`
`static struct uas *vs_resolve(struct tcb *cur, uint64_t sl)`  ·  `objs.c:226`

**Qué hace:** resuelve un operando de VSpace. `SELF` -> `cur->as`. Slot `CS_ROOTVSPACE` -> `cur->as` (una capability al espacio propio del llamador, no necesariamente el de la raíz). Si no, exige un objeto `T_VSPACE` con derecho W (2) y devuelve `&v->as`. `NULL` si no resuelve.
**Parámetros:** `cur` — hilo llamador · `sl` — slot o `SELF`.
**Devuelve:** `struct uas *` o `NULL`.
**Estado que toca:** ninguno.
**Usa:** `slot_at`, `slot_payload` · **La usan:** `SOT_OBJ_MAP`, `SOT_OBJ_UNMAP`, `SOT_OBJ_TCB_CONFIGURE`, `SOT_OBJ_VS_ALLOW_WX`.

### `hcid_of`
`static unsigned hcid_of(uint64_t cid)`  ·  `objs.c:239`

**Qué hace:** hash por id de capability: `((cid * 0x9E3779B97F4A7C15) >> 50) % MAP_HASH` (hash multiplicativo de Fibonacci; los 14 bits altos).
**Devuelve:** índice 0..`MAP_HASH`-1 en `hcid[]`.
**Estado que toca:** ninguno. **La usan:** `mrec_add`, `mrec_drop`, `unmap_cid`.

### `hva_of`
`static unsigned hva_of(const struct uas *as, uint64_t va)`  ·  `objs.c:245`

**Qué hace:** hash por (espacio, va): `((((uint64_t)as >> 4) ^ (va >> 12)) * 0x9E3779B97F4A7C15 >> 50) % MAP_HASH`.
**Devuelve:** índice en `hva[]`.
**Estado que toca:** ninguno. **La usan:** `mrec_add`, `mrec_drop`, `SOT_OBJ_MAP` (búsqueda de remap), `SOT_OBJ_UNMAP`.

### `mrec_add`
`static int mrec_add(struct uas *as, uint64_t va, uint64_t cid, uint64_t npages)`  ·  `objs.c:252`

**Qué hace:** toma un registro de la lista de libres (`mfree`; si es 0 devuelve -1), lo inicializa con `(as, va, cid, npages)` y lo inserta al frente de las tres cadenas: la de `hcid[hcid_of(cid)]`, la de `hva[hva_of(as, va)]` y la lista del espacio (`as->mhead`, ajustando `m_vprev` de la cabeza anterior).
**Parámetros:** `as` — espacio mapeado · `va` — inicio · `cid` — capability autorizante o `DEV_CID` · `npages` — páginas (se guarda en 32 bits).
**Devuelve:** 0 en éxito; -1 si la tabla está llena (los llamadores ya habían verificado `mfree != 0` y por eso ignoran el valor).
**Estado que toca:** `mtab`, `mfree`, `hcid`, `hva`, `as->mhead`.
**Precondiciones e invariantes:** llamarla DESPUÉS de mapear las páginas; ver M1: sin un registro, el barrido no podría desmapear.
**Usa:** `hcid_of`, `hva_of` · **La usa:** `SOT_OBJ_MAP` (frames y dispositivos).

### `chain_remove`
`static void chain_remove(uint32_t *head, uint32_t idx, size_t off_next)`  ·  `objs.c:274`

**Qué hace:** quita el registro `idx` de una cadena simple de `mtab`. Recorre desde `head` siguiendo el campo situado en el offset `off_next` de cada `struct mrec`; al encontrar `*pp == idx` lo reemplaza por el siguiente (`*pp = mtab[idx].<campo>`) y vuelve. Si no está, no hace nada.
**Parámetros:** `head` — puntero a la cabeza de la cadena (bucket de `hcid`/`hva`) · `idx` — registro a quitar · `off_next` — `offsetof(struct mrec, m_hcid)` o `m_hva`.
**Estado que toca:** la cadena indicada. Genérica sobre dos campos de enlace.
**La usa:** `mrec_drop`.

### `mrec_drop`
`static void mrec_drop(uint32_t i)`  ·  `objs.c:285`

**Qué hace:** olvida el registro `i` (sus páginas ya están desmapeadas, o su espacio desapareció): lo quita de `hcid` y `hva` (`chain_remove`), lo desenlaza de la lista del espacio (si `m_vprev != 0` ajusta su `m_vnext`, si no `m_as->mhead = m_vnext`; ajusta `m_vprev` del siguiente), lo pone en cero y lo devuelve a la lista de libres (`m_hcid = mfree; mfree = i`).
**Estado que toca:** `mtab`, `hcid`, `hva`, `mfree`, `m_as->mhead`.
**Precondiciones e invariantes:** `mtab[i].m_as` no puede ser NULL (se desreferencia).
**Usa:** `chain_remove`, `hcid_of`, `hva_of` · **La usan:** `mrec_unmap`, `drop_space`.

### `mrec_unmap`
`static void mrec_unmap(uint32_t i)`  ·  `objs.c:303`

**Qué hace:** desmapea las `m_npages` páginas del registro (`uas_unmap(m_as, m_va + p*PAGE)`, que limpia la hoja y hace flush) y luego `mrec_drop(i)`.
**Estado que toca:** tablas de páginas del espacio, y las de `mrec_drop`.
**Usa:** `uas_unmap`, `mrec_drop` · **La usan:** `unmap_cid`, `SOT_OBJ_MAP` (remap), `SOT_OBJ_UNMAP`.

### `unmap_cid`
`static void unmap_cid(uint64_t cid)`  ·  `objs.c:314`

**Qué hace:** M1: desmapea todo lo que mapeó la capability `cid`. Recorre la cadena `hcid[hcid_of(cid)]` (guardando `next` antes de borrar) y llama `mrec_unmap` en cada registro cuyo `m_cid == cid` (la cadena puede mezclar cids que colisionan). **Mutante `MUT_OBJ_NO_SWEEP`:** retorna de inmediato, sin barrer (defecto: queda un mapeo de usuario sin capability, viola M1/I5).
**Estado que toca:** `mtab`, tablas de páginas.
**Usa:** `hcid_of`, `mrec_unmap` · **La usan:** `unmap_descendants`, `unmap_arena`, `slot_delete`, `SOT_OBJ_UNMAP_FRAME`.

### `unmap_descendants`
`static void unmap_descendants(uint64_t cid)`  ·  `objs.c:329`

**Qué hace:** M1 para un revoke: antes de que `k_revoke(cid)` mate las capabilities derivadas de `cid`, las visita en preorden sin pila (`kc_child`, `kc_next`, `kc_parent` de `kst.ks_cap`, sin modificar el árbol) y llama `unmap_cid(n->kc_id)` en cada una; `cid` mismo NO se desmapea. Si `k_cap(cid)` es NULL o no tiene hijos, vuelve. Acotado a `2*MAX_CAPS+2` pasos para no ciclar.
**Estado que toca:** sólo mapeos (vía `unmap_cid`); el árbol queda intacto.
**Precondiciones e invariantes:** debe ejecutarse ANTES de `k_revoke` (después, los hijos ya no existen en el árbol).
**Usa:** `k_cap`, `unmap_cid` · **La usan:** `SOT_OBJ_REVOKE`, `SOT_OBJ_CNODE_REVOKE`.

### `unmap_arena`
`static void unmap_arena(uint32_t aid)`  ·  `objs.c:353`

**Qué hace:** M1 para un kill: recorre la lista de capabilities del arena (`kst.ks_acap[aid]`, enlazadas por `kc_anext`, tope `MAX_CAPS`) y llama `unmap_cid(kc_id)` para cada una.
**Estado que toca:** mapeos.
**Usa:** `unmap_cid` · **La usa:** `do_kill`.

### `drop_space`
`static void drop_space(struct uas *as)`  ·  `objs.c:361`

**Qué hace:** mientras `as->mhead != 0`, `mrec_drop(as->mhead)`: descarta los registros de un espacio que desaparece (sus tablas mueren con él, no hay nada que desmapear).
**Estado que toca:** `mtab`, `as->mhead`.
**Usa:** `mrec_drop` · **La usa:** `do_kill` (para cada `T_VSPACE` del arena muerto).

### `free_slot`
`static int free_slot(struct cap_slot *s)`  ·  `objs.c:368`

**Qué hace:** verdadero si `s != NULL` y `s->type == CS_NONE`. Un slot NULL (fuera de cotas) cuenta como NO libre.
**La usan:** `slot_copy`, `do_retype`, la mayoría de operaciones con slot destino.

### `slot_delete`
`static int64_t slot_delete(struct cap_slot *s)`  ·  `objs.c:375`

**Qué hace:** quita la capability de un slot (y su entrada en `kern.c`) y vacía el slot. Si es un slot OBJ/EP/NF: si el objeto es `T_TCB` y no queda ninguna otra capability al mismo objeto (recorre `kst.ks_acap[arena]` buscando otra con mismo `h_off` y `h_epoch`), y el hilo existe, no es `sched_current` ni de kernel, lo mata con `thread_kill` ("borrar la última capability a un TCB destruye el hilo"). Luego `unmap_cid(s->cid)` (lo que esta capability mapeó se va con ella) y `k_delete(s->cid)` (los hijos pasan al padre: operación verificada). Si el slot es `CS_NONE` devuelve `-SOT_EINVAL`. Para cualquier otro tipo no-OBJ (untyped, arena, ioport, irq...) sólo vacía el slot. Termina con `*s = {0}`. **Mutante `MUT_OBJ_NO_SPLICE`:** llama `k_revoke(s->cid)` antes de `k_delete`, de modo que los hijos mueren con su padre (defecto: rompe el empalme del árbol).
**Parámetros:** `s` — slot (no NULL en la práctica; el llamador lo verifica).
**Devuelve:** 0, o `-SOT_EINVAL` si el slot ya estaba vacío.
**Estado que toca:** el slot, `kst` (capability), mapeos, scheduler (kill de hilo).
**Precondiciones e invariantes:** preserva M1 (barrido del cid) y el empalme que mantiene alcanzables a los hijos por un revoke ancestral. Borrar un `CS_ARENA` no mata el arena (sólo suelta el slot).
**Usa:** `is_obj_slot`, `k_cap`, `k_lookup`, `tref_get`, `thread_kill`, `unmap_cid`, `k_revoke` (mutante), `k_delete` · **La usan:** `do_kill` (contenido de CNodes), `SOT_OBJ_DELETE`, `SOT_OBJ_CNODE_DELETE`.

### `slot_copy`
`static int64_t slot_copy(struct cap_slot *dst, struct cap_slot *src, uint64_t rights, uint64_t badge)`  ·  `objs.c:414`

**Qué hace:** deriva una capability de `src` en `dst` (que debe estar vacío): la nueva es hija de `src` (revocable por ella). Orden de evaluación:
1. Si `src` es `CS_UNTYPED` con `obj < MAX_UT` y su presupuesto ya se usó (`left != total`) -> `-SOT_EBUSY` ("un untyped usado no se copia; hacer revoke antes").
2. Si `src != NULL`, `dst` libre y `src->type` es uno de `CS_IOPORT`, `CS_DEVMEM`, `CS_DEVFRAME`, `CS_IRQCTL`, `CS_UNTYPED`, `CS_ARENA`, `CS_ROOTCNODE`, `CS_ROOTVSPACE`, `CS_DUMMY`, `CS_IRQ`: copia el slot tal cual (`*dst = *src`; autoridad que no es un objeto de arena: no revocable; `rights` y `badge` se ignoran) y devuelve 0.
3. Si `obj_cap(src) == NULL` o `dst` no libre -> `-SOT_EINVAL` (esto cubre `src`/`dst` NULL, `CS_NONE`, `CS_THREAD`, `CS_REPLY` y capabilities muertas).
4. `k_derive(src->cid, rights & 7)`; si falla -> `-SOT_ENOMEM`.
5. Llena `dst`: mismo `type` y `obj`; `cid` = la nueva; `badge` = (sólo EP/NF) `src->badge` si `badge == SOT_KEEP_BADGE` o el `badge` dado, 0 en otro caso; `gen` = 1 sólo si `src->gen & 1` y `rights & SOT_GRANT` ("grant se puede conservar o soltar, nunca ganar").
**Parámetros:** `dst` — slot destino (vacío) · `src` — slot fuente · `rights` — máscara (bits 0..2 = R/W/X que se pasan a `k_derive`; `SOT_GRANT`=8) · `badge` — badge nuevo o `SOT_KEEP_BADGE`.
**Devuelve:** 0; `-SOT_EBUSY`, `-SOT_EINVAL`, `-SOT_ENOMEM`.
**Estado que toca:** `*dst`, árbol de capabilities de `kern.c` (`k_derive`).
**Precondiciones e invariantes:** `k_derive` garantiza que los derechos de la hija sean un subconjunto de los del padre (no hay escalada). No toca mapeos.
**Usa:** `free_slot`, `obj_cap`, `k_derive` · **La usan:** `obj_xfer`, `SOT_OBJ_COPY`, `SOT_OBJ_CNODE_COPY`.
**Notas:** la copia de una capability `CS_ARENA` comparte `cid` (la época), por lo que el kill/reset del arena afecta a ambas copias por igual.

### `obj_xfer`
`int obj_xfer(struct tcb *from, uint64_t sidx, struct tcb *to, uint64_t didx)`  ·  `objs.c:436`

**Qué hace:** transferencia de una capability por IPC: toma el slot `sidx` del CSpace de `from` y el `didx` del de `to` (`slot_in`); si alguno es NULL o el tipo de origen no es `CS_EP`, `CS_NF` o `CS_OBJ` devuelve `-SOT_EINVAL`. Si no, `slot_copy(dst, src, 7 | (src->gen & 1 ? SOT_GRANT : 0), src->badge)`: mismos derechos (7 = RWX, acotados por `k_derive` a los del origen), mismo badge, y el grant se conserva si el origen lo tenía. El origen no se vacía (es una copia derivada, no un movimiento).
**Parámetros:** `from`/`to` — hilos emisor y receptor · `sidx`/`didx` — índices de slot en sus CSpaces.
**Devuelve:** el resultado de `slot_copy` (0, `-SOT_EBUSY` no ocurre para esos tipos, `-SOT_EINVAL`, `-SOT_ENOMEM`) o `-SOT_EINVAL`.
**Estado que toca:** el slot destino y el árbol de capabilities.
**Usa:** `slot_in`, `slot_copy` · **La usa:** `ipc.c:200` (entrega de capabilities en el mensaje).

### `within`
`static int within(const void *p, uint64_t lo, uint64_t hi)`  ·  `objs.c:447`

**Qué hace:** verdadero si la dirección `p` está en `[lo, hi)`.
**Estado que toca:** ninguno. **La usa:** `do_kill` (para decidir si un hilo usa memoria del arena).

### `tcb_resume`
`static int64_t tcb_resume(struct tcbobj *tb, unsigned cpu, uint32_t tcb_aid)`  ·  `objs.c:454`

**Qué hace:** arranca el hilo del scheduler que describe un TCB configurado, o despierta uno suspendido.
1. Si `tb->ref.gen != 0` y `tref_get(tb->ref)` da un hilo `t`: si `!t->suspended` -> `-SOT_EEXIST`; si no, `thread_resume(t)` y 0.
2. Si no hay hilo (ref vacío o hilo ya liberado), valida: `tb->configured`, `tb->cs.slot != NULL`, `tb->as != NULL`, `tb->prio != 0`, y `entry != 0 || regs_valid`; si no -> `-SOT_EINVAL`.
3. Verifica que `cs_cid`, `vs_cid`, `fault_cid` (los distintos de 0) aún resuelvan con `k_lookup`; si alguno murió -> `-SOT_EINVAL`.
4. `k_enter_kernel(cpu, tcb_aid)` y `thread_create_user(as, entry, sp, prio)`; toma `f = t->saved`.
5. Si `regs_valid`: carga en el trapframe rax..r15, rip, rsp y `rflags = (regs.rflags & 0x8D5) | 0x202` (sólo flags de usuario; IF puesto). Si no, sólo `f->rdi = tb->arg`.
6. `t->cs = &tb->cs`, `fault_cid`, `fault_badge`, `intercept`, `fmt = (flags & 8) != 0`, `vtsc = (flags & 16) != 0` (`objs.c:484`). Si `flags & 4` (compat32): `t->compat32 = 1`, `f->cs = 0x1B`, `f->ss = 0x4B`. `t->ipcbuf`, `t->fs_base = tb->tls`, `t->gs_base = regs.gs_base` (0 si no hay regs). `tb->ref = tref_of(t)`.
**Parámetros:** `tb` — payload del TCB · `cpu` — CPU que ejecuta (para el modelo) · `tcb_aid` — arena que contiene el TCB.
**Devuelve:** 0; `-SOT_EEXIST` (ya corre); `-SOT_EINVAL` (no configurado / algo murió).
**Estado que toca:** `tb->ref`, el nuevo hilo (`t`, su trapframe), el modelo (`k_enter_kernel`).
**Precondiciones e invariantes:** nada de lo que se configuró puede haber muerto desde entonces. No hay comprobación de que `thread_create_user` devuelva NULL: no puede devolverlo, porque `alloc_tcb` (`sched.c:73`) hace `panic("out of threads")` si no hay un `TCB` libre (el kernel se detiene, no devuelve error). Tampoco se valida `prio` aquí: `thread_create_user` lo exige con `KASSERT(prio > 0 && prio < SCHED_PRIOS - 1)` (`sched.c:153`, `SCHED_PRIOS = 32`); `SOT_OBJ_TCB_CONFIGURE`/`TCB_START` sólo dejan pasar 1..20; `SOT_OBJ_TCB_BIND_SELF` en cambio copia `cur->prio` sin validarla.
**Usa:** `tref_get`, `thread_resume`, `k_lookup`, `k_enter_kernel`, `thread_create_user`, `tref_of` · **La usan:** `SOT_OBJ_TCB_RESUME`, `SOT_OBJ_TCB_START`.
**Notas:** el bit 1 de `flags` (FPU deshabilitada) no se aplica aquí.

### `do_kill`
`static int64_t do_kill(struct tcb *cur, unsigned cpu, uint32_t aid)`  ·  `objs.c:513`

**Qué hace:** destruye un arena y todo lo que contiene. Pasos:
1. Calcula el rango del kernel del arena `[pool_virt + a_base, pool_virt + a_end)`.
2. Primera pasada sobre `MAX_THREADS` (vía `sched_tcb`): si el propio `cur` usa memoria del arena (su `as`, su `cs` o `cs->slot` caen dentro) devuelve `-SOT_EBUSY` sin tocar nada ("un hilo no puede terminarse a sí mismo así").
3. Segunda pasada: mata (`thread_kill`) todo hilo de usuario (no libre, no kernel, no `cur`, con `as`) que use memoria del arena. **Mutante `MUT_OBJ_NO_TCBKILL`:** no los mata.
4. Para cada objeto `T_TCB` del arena (`k_obj_first/k_obj_next`), mata el hilo asociado (`tb->ref`) si no es `cur` ni de kernel, sin importar en qué espacios corra (M5). Mismo mutante.
5. Para cada objeto `T_CNODE` del arena, ejecuta `slot_delete` en todos sus slots no vacíos y que no sean `CS_ARENA` (las capabilities de un CNode muerto se devuelven, sus slots de `kern.c` no se filtran). **Mutante `MUT_OBJ_KEEP_CNODE_CAPS`:** no entra en el cuerpo (los slots de `kern.c` se pierden).
6. Despierta a todo hilo `TS_BLOCKED` cuyo `wait_obj` esté dentro del arena y espere `W_RECV`, `W_SEND`, `W_NOTIFY` o `W_CALL_REPLY` con `reply_from.gen == 0`: `faulted = 0`, `saved->rax = -SOT_EPIPE`, `sched_wake`. **Mutante `MUT_OBJ_NO_WAKE`:** no los despierta (quedan colgados).
7. `k_arena_kill(aid)` (el modelo invalida la época), `k_ipi_handler(cpu)` (esta CPU acusa recibo del IPI de inmediato: está en un punto seguro), `unmap_arena(aid)` (M1) y, para cada `T_VSPACE` del arena, `drop_space` (los mapeos DENTRO de esos espacios se olvidan).
**Parámetros:** `cur` — hilo llamador · `cpu` — CPU actual · `aid` — id de arena vivo.
**Devuelve:** 0 o `-SOT_EBUSY` (el llamador vive dentro del arena).
**Estado que toca:** `kst`/`arena_tab` (estado del arena -> `A_DYING`), scheduler, `mtab`, tablas de páginas, CNodes del arena.
**Precondiciones e invariantes:** `aid` válido (los llamadores lo validan con `arena_of`). Al volver el arena está en `A_DYING`; su memoria se devuelve después con `do_reap`. Preserva M1 y M5, I5 (por el kill del modelo).
**Usa:** `sched_tcb`, `within`, `thread_kill`, `k_obj_first`, `k_obj_next`, `tref_get`, `slot_delete`, `sched_wake`, `k_arena_kill`, `k_ipi_handler`, `unmap_arena`, `drop_space` · **La usan:** `arena_reset`, `ut_reset`, `SOT_OBJ_KILL`.
**Notas:** `slot_delete` desde aquí puede matar hilos (si es la última capability a un TCB) y llama `unmap_cid`; los slots `CS_ARENA` se saltean para no tocar otros arenas.

### `do_reap`
`static int64_t do_reap(uint32_t aid)`  ·  `objs.c:590`

**Qué hace:** devuelve la memoria de un arena que ya fue matado. Si `aid == 0`, `aid > kst.ks_narena` o el arena no está en `A_DYING` -> `-SOT_EINVAL`. `k_arena_reap(aid)`; si sigue en `A_DYING` (el modelo todavía espera acuses de las CPUs) -> `-SOT_EAGAIN` y no reembolsa. Si no, `ut_tab[arena_ut[aid]].left += (a_end - a_base) / PAGE`: el presupuesto recupera sus páginas.
**Devuelve:** 0; `-SOT_EINVAL`; `-SOT_EAGAIN` (reintentar).
**Estado que toca:** `arena_tab`, `ut_tab[].left`.
**Notas:** el arena reapado no se quita de `ut_tab[].arenas[]` (eso lo hace `ut_reset`, que compacta `ut_tab[ut].arenas[]` dejando sólo las arenas que no quedaron `A_FREE`).
**Usa:** `k_arena_reap` · **La usan:** `arena_reset`, `ut_reset`, `SOT_OBJ_REAP`.

### `do_retype`
`static int64_t do_retype(unsigned cpu, uint32_t aid, uint64_t type, uint64_t pages, struct cap_slot *d)`  ·  `objs.c:603`

**Qué hace:** crea un objeto de tipo `type` y `pages` páginas en el arena `aid` y pone su capability en el slot `d`. Valida: `d` libre, `pages != 0`, `pages <= MEM_PAGES` (si no -> `-SOT_EINVAL`); `type` en {`T_FRAME`, `T_TCB`, `T_ENDPOINT`, `T_NOTIFICATION`, `T_CNODE`} o `T_VSPACE` con `pages >= 2` (cabecera + PML4); otros tipos -> `-SOT_EINVAL`. `k_enter_kernel(cpu, aid)`; `k_retype(aid, type, pages)`; si devuelve negativo -> `-SOT_ENOMEM`. Pone en cero las `pages` páginas del objeto (M2/Z; **mutante `MUT_OBJ_NO_ZERO`:** omite el `memset`, entrega memoria sucia). Si es `T_VSPACE`, `uas_init_pool(&v->as, base + PAGE, pages - 1)`: PML4 y pool de tablas a partir de la página 1. Llena `*d`: `type` = `CS_EP` (para endpoint), `CS_NF` (notificación) o `CS_OBJ`; `obj = aid`; `cid` = la nueva capability; `gen = 1` (grant) sólo para EP/NF.
**Parámetros:** `cpu` · `aid` — arena vivo · `type` — `T_*` · `pages` — tamaño · `d` — slot destino (puede ser NULL: cuenta como no libre).
**Devuelve:** 0; `-SOT_EINVAL`; `-SOT_ENOMEM` (arena sin espacio).
**Estado que toca:** `*d`, modelo (`k_retype`), la memoria del objeto (puesta en cero).
**Precondiciones e invariantes:** M2 / Z: la memoria entregada está en cero antes de que el llamador reciba la capability. No debe devolver -ENOMEM por otras causas: `ut_retype` interpreta `-SOT_ENOMEM` como "arena lleno".
**Usa:** `free_slot`, `k_enter_kernel`, `k_retype`, `k_cap`, `memset`, `uas_init_pool` · **La usan:** `ut_retype`, `SOT_OBJ_RETYPE`, `SOT_OBJ_RETYPE2`.

### `ut_retype`
`static int64_t ut_retype(unsigned cpu, unsigned ut, uint64_t type, uint64_t pages, struct cap_slot *d)`  ·  `objs.c:646`

**Qué hace:** retype desde un presupuesto (untyped). Hasta 2 intentos. En cada uno: si el presupuesto tiene arenas (`narenas > 0`) toma el más nuevo (`arenas[narenas-1]`), y si está `A_LIVE` hace `do_retype`; si el resultado no es `-SOT_ENOMEM` lo devuelve. En el primer intento fallido por falta de lugar (o sin arenas) crea otro arena: si `narenas == UT_ARENAS` -> `-SOT_ENOMEM`; `want = max(pages, UT_ARENA_PAGES)`; mientras `want >= pages`: si `left >= want` y `k_arena_create(want) > 0`, listo; si `want == pages` -> `-SOT_ENOMEM`; si no `want = max(want/2, pages)`. Después `left -= want`, `arena_ut[id] = ut`, y agrega el id a `arenas[]`. El segundo intento reintenta `do_retype` en el nuevo arena. Si ese también da -ENOMEM, devuelve ese -ENOMEM.
**Parámetros:** `cpu` · `ut` — índice en `ut_tab` · `type`, `pages`, `d` — como `do_retype`.
**Devuelve:** 0, `-SOT_EINVAL` (de `do_retype`), `-SOT_ENOMEM`.
**Estado que toca:** `ut_tab[ut]` (`left`, `arenas`, `narenas`), `arena_ut`, el modelo.
**Notas:** sólo mira el arena MÁS NUEVO; los anteriores con hueco no se reutilizan. Un objeto de más de `UT_ARENA_PAGES` páginas recibe un arena del tamaño exacto.
**Usa:** `do_retype`, `k_arena_create` · **La usa:** `SOT_OBJ_RETYPE2`.

### `arena_reset`
`static int64_t arena_reset(struct tcb *cur, unsigned cpu, struct cap_slot *s)`  ·  `objs.c:684`

**Qué hace:** revoke sobre un "untyped" que en realidad es un arena: todo lo que contiene muere y el slot recibe un arena nuevo vacío del mismo tamaño, del mismo presupuesto. Exige `arena_of(s, &aid)` (si no -> `-SOT_EINVAL`); guarda `ut = arena_ut[aid]` y `np = (a_end - a_base)/PAGE`; `do_kill` y `do_reap` (si alguno devuelve distinto de 0, devuelve ese error: `-SOT_EBUSY` o `-SOT_EAGAIN`). Luego, si `ut_tab[ut].left < np` o `k_arena_create(np) < 0` -> `-SOT_ENOMEM` (el slot sigue nombrando el arena muerto: todo lo que pase por él fallará). Si no, `left -= np`, `arena_ut[id] = ut`, `*s = {CS_ARENA, obj=id, cid=a_epoch}`.
**Devuelve:** 0, `-SOT_EINVAL`, `-SOT_EBUSY`, `-SOT_EAGAIN`, `-SOT_ENOMEM`.
**Estado que toca:** `*s`, `ut_tab`, `arena_ut`, todo lo de `do_kill`/`do_reap`.
**Usa:** `arena_of`, `do_kill`, `do_reap`, `k_arena_create` · **La usan:** `SOT_OBJ_ARENA_RESET`, `SOT_OBJ_CNODE_REVOKE`.

### `ut_reset`
`static int64_t ut_reset(struct tcb *cur, unsigned cpu, unsigned ut)`  ·  `objs.c:707`

**Qué hace:** revoke sobre un untyped. Para cada arena `aid` de `ut_tab[ut].arenas[]`: si está `A_LIVE` y `do_kill == 0`, hace `do_reap`; si en cambio estaba `A_DYING` (muerta pero no reapada) también hace `do_reap`. Después, si el arena sigue en un estado distinto de `A_FREE` (no se pudo terminar: el llamador corre dentro de ella, o el modelo aún no reconoció su muerte), la conserva: la copia hacia adelante en `arenas[]` (`keep++`) y marca `busy`. Al final `narenas = keep` y devuelve `-SOT_EBUSY` si `busy`, si no 0. La memoria vuelve al presupuesto a medida que se reapan las arenas.
**Parámetros:** `cur` hilo llamador · `cpu` su CPU · `ut` índice en `ut_tab`.
**Devuelve:** `int64_t`: 0 si todas las arenas quedaron `A_FREE` (y `narenas = 0`); `-SOT_EBUSY` si alguna no pudo terminarse (sigue contada en el presupuesto del untyped y se puede reintentar).
**Estado que toca:** `ut_tab[ut].arenas[]`, `ut_tab[ut].narenas`, todo lo de `do_kill`/`do_reap`.
**Notas (defecto corregido):** antes la función era `void` y ponía `narenas = 0` aun si un `do_kill` devolvió `-SOT_EBUSY` (el llamador vive dentro) o `do_reap` `-SOT_EAGAIN`: el arena quedaba viva o muriendo pero fuera del presupuesto, sus páginas no se reembolsaban, y la operación devolvía 0. Tampoco reapaba las que ya estaban `A_DYING`. Mutante `MUT_UT_RESET_FORGETS`: el cuerpo del bucle hace sólo kill+reap de las `A_LIVE` y `continue`, y tras el bucle fuerza `keep = 0; busy = 0`, es decir restaura el olvido y el 0 incondicional (el resto del cuerpo queda como código muerto).
**Usa:** `do_kill`, `do_reap` · **La usan:** `SOT_OBJ_UT_RESET`, `SOT_OBJ_CNODE_REVOKE`.

### `obj_syscall`
`struct trapframe *obj_syscall(struct trapframe *tf, struct tcb *cur)`  ·  `objs.c:738`

**Qué hace:** despachador de `SOT_SYS_OBJ`. Lee `op = tf->rdi`, `a1 = rsi`, `a2 = rdx`, `a3 = r8`, `a4 = r9`; `r = -SOT_EINVAL` por defecto; `cpu = this_cpu()->cpu_id`. Si `!booted`, `cur == NULL` o `cur->cs == NULL` escribe `-SOT_EINVAL` en `tf->rax` y vuelve. Si no, `switch (op)` sobre los 46 casos `SOT_OBJ_*` (subsecciones siguientes); un `op` desconocido deja `r = -SOT_EINVAL`. Al final `tf->rax = r` y devuelve el mismo `tf` (nunca cambia de hilo). La mayoría de las validaciones fallidas hacen `break` sin tocar `r`, de modo que el error es `-SOT_EINVAL`.
**Parámetros:** `tf` — marco de la syscall (entrada y salida) · `cur` — hilo llamador (`sched_current`).
**Devuelve:** `tf`, con el resultado en `tf->rax`; `SOT_OBJ_INFO` también escribe `tf->rdx`.
**Estado que toca:** según operación: slots del CSpace del llamador y de otros CNodes, `ut_tab`, `arena_tab`, `kst`, `mtab`, tablas de páginas, TCBs, tablas de IRQ, puertos de E/S (instrucciones `in`/`out`), MSR `IA32_FS_BASE`.
**Precondiciones e invariantes:** se ejecuta con el BKL tomado, en el contexto del hilo `cur`. Todo slot se re-resuelve en cada uso (M4); toda operación que destruye autoridad deja el sistema sin mapeos huérfanos (M1).
**Usa:** todas las auxiliares de este archivo y `copy_from_user`, `copy_to_user`, `user_range_ok`, `uas_*`, `k_*`, `irq_*` · **La usa:** `syscall.c:82`.

Cada operación se detalla a continuación. Convención: "slot" = índice en el CSpace del llamador (`slot_at(cur, ...)`), salvo donde se dice otro CNode.

#### SOT_OBJ_ARENA
`objs.c:738` · op 1. **Argumentos:** `a1` slot de un untyped, `a2` páginas, `a3` slot destino.
**Validaciones:** `a1` es `CS_UNTYPED` con `obj < MAX_UT` y `ut_tab[obj].used`; `a3` es un slot libre (si no, `-SOT_EINVAL`). `a2 == 0`, `ut_tab[obj].left < a2` o `k_arena_create(a2)` fallido -> `-SOT_ENOMEM`.
**Efectos:** `ut_tab[obj].left -= a2`, `arena_ut[id] = obj`, `*a3 = {CS_ARENA, obj=id, cid=a_epoch}`.
**Devuelve:** el id del arena (> 0, no 0) en éxito. Este es el único `r` positivo de las creaciones.
**Invariantes:** el presupuesto se carga por adelantado: la suma de arenas vivas no puede superar `total`.

#### SOT_OBJ_RETYPE
`objs.c:755` · op 2. **Argumentos:** `a1` slot de arena, `a2` tipo (`T_*`), `a3` páginas, `a4` slot destino.
**Validaciones:** `arena_of(s)` (slot `CS_ARENA` con época vigente y arena `A_LIVE`) y las de `do_retype` (destino libre, tipo permitido, páginas). Si el slot no es un arena válido, `-SOT_EINVAL`.
**Efectos:** un objeto en cero (M2) y su capability en el destino.
**Devuelve:** 0; `-SOT_EINVAL`; `-SOT_ENOMEM` (arena lleno).

#### SOT_OBJ_RETYPE2
`objs.c:761` · op 43. **Argumentos:** `a1` puntero de usuario a `struct sot_retype {src, type, pages, dst_cnode, dst_idx}`.
**Validaciones:** `copy_from_user` falla -> `-SOT_EFAULT`. `rt.dst_cnode` se resuelve con `cn_resolve(..., need=2)`; `rt.dst_idx` dentro de cotas; `rt.src` es slot propio. Si `src` es `CS_ARENA`: debe pasar `arena_of`; `do_retype`. Si es `CS_UNTYPED` con `obj < MAX_UT` usado: `ut_retype` (crea arenas a demanda). Cualquier otro tipo de `src` -> `-SOT_EINVAL`.
**Efectos:** igual a RETYPE pero el destino puede estar en cualquier CNode con derecho W. Con `SOTK_TRACE_COPY` imprime las fallas de `ut_retype`.
**Devuelve:** 0; `-SOT_EFAULT`; `-SOT_EINVAL`; `-SOT_ENOMEM`.

#### SOT_OBJ_UT_RESET
`objs.c:788` · op 44. **Argumentos:** `a1` slot de un untyped.
**Validaciones:** `CS_UNTYPED`, `obj < MAX_UT`, `used`; si no, `-SOT_EINVAL`.
**Efectos:** `ut_reset`: mata y reapa todos los arenas del presupuesto (también las que estaban `A_DYING`); las que no pueden terminarse siguen contadas en `narenas`.
**Devuelve:** el resultado de `ut_reset`: 0, o `-SOT_EBUSY` si alguna arena quedó sin terminar (corregido: antes devolvía 0 siempre). `-SOT_EINVAL` si no valida.

#### SOT_OBJ_ARENA_RESET
`objs.c:794` · op 45. **Argumentos:** `a1` slot de un arena.
**Validaciones/efectos/devuelve:** todo lo hace `arena_reset(cur, cpu, slot_at(cur, a1))`: kill + reap + arena nuevo del mismo tamaño en el mismo slot. Errores `-SOT_EINVAL` (no es arena vivo), `-SOT_EBUSY`, `-SOT_EAGAIN`, `-SOT_ENOMEM`.

#### SOT_OBJ_UT_SPLIT
`objs.c:797` · op 29. **Argumentos:** `a1` slot de un untyped, `a2` páginas, `a3` slot destino.
**Validaciones:** untyped válido y usado, destino libre, `a2 != 0` (si no, `-SOT_EINVAL`); `left >= a2` si no `-SOT_ENOMEM`; debe haber una entrada libre en `ut_tab` (busca desde 1 la primera con `used == 0`); si no, `-SOT_ENOMEM`.
**Efectos:** `ut_tab[src].left -= a2`; la entrada nueva `used = 1`, `left = total = a2`; destino = `CS_UNTYPED` con `obj = id` nuevo.
**Devuelve:** 0.
**Notas:** el hijo parte "sin usar" (`left == total`), así que se puede copiar con `SOT_OBJ_COPY`; las páginas no vuelven al padre si el hijo se borra (no hay refund en este archivo).

#### SOT_OBJ_UT_INFO
`objs.c:821` · op 30. **Argumentos:** `a1` slot de un untyped.
**Validaciones:** untyped válido y usado; si no, `-SOT_EINVAL`.
**Devuelve:** `ut_tab[obj].left` (páginas de presupuesto restantes). Sin efectos.

#### SOT_OBJ_COPY
`objs.c:826` · op 3. **Argumentos:** `a1` slot fuente, `a2` slot destino, `a3` máscara de derechos (bits R/W/X y `SOT_GRANT`), `a4` badge (o `SOT_KEEP_BADGE`).
**Validaciones y efectos:** todo en `slot_copy` (ver arriba): `-SOT_EBUSY` si es un untyped usado; copia directa de la autoridad que no es objeto de arena; derivación `k_derive` en los demás (`-SOT_EINVAL` si la fuente no resuelve o el destino no está libre; `-SOT_ENOMEM` si el modelo no tiene lugar).
**Devuelve:** 0 o error. Ambos slots dentro del CSpace del llamador (slot NULL -> `-SOT_EINVAL`).

#### SOT_OBJ_DELETE
`objs.c:829` · op 4. **Argumentos:** `a1` slot.
**Validaciones:** slot dentro de cotas y no `CS_NONE`; si no, `-SOT_EINVAL`.
**Efectos:** `slot_delete`: puede matar el hilo de un TCB (última capability), desmapea lo que mapeó, `k_delete` (empalma los hijos al padre) y vacía el slot.
**Devuelve:** 0.

#### SOT_OBJ_REVOKE
`objs.c:833` · op 5. **Argumentos:** `a1` slot.
**Validaciones:** `is_obj_slot` (OBJ/EP/NF) y `k_cap(cid) != NULL`; si no, `-SOT_EINVAL` (un untyped o arena aquí NO se revoca: eso se hace con `UT_RESET`/`ARENA_RESET` o `CNODE_REVOKE`).
**Efectos:** `unmap_descendants(cid)` y luego `k_revoke(cid)`: mueren todas las capabilities derivadas, no la propia.
**Devuelve:** 0.
**Invariantes:** M1 (se desmapea antes de revocar).

#### SOT_OBJ_CNODE_COPY
`objs.c:841` (rama `op == SOT_OBJ_CNODE_COPY`) · op 15. **Argumentos:** `a1` puntero a `struct sot_cnode_op {dst_cnode, dst_idx, src_cnode, src_idx, rights, badge}`.
**Validaciones:** `copy_from_user` -> `-SOT_EFAULT`; `dst_cnode` con `cn_resolve(need=2)` y `src_cnode` con `need=1` (`SELF` o slot de CNode/`CS_ROOTCNODE`); si alguno es NULL -> `-SOT_EINVAL`. Luego `slot_copy(slot_in(dc, dst_idx), slot_in(sc, src_idx), rights, badge)`.
**Efectos / devuelve:** igual que `SOT_OBJ_COPY` pero entre CNodes. Con `SOTK_TRACE_COPY` traza la copia de un `CS_IRQ`.

#### SOT_OBJ_CNODE_DELETE
`objs.c:842` · op 16. **Argumentos:** `a1` puntero a `struct sot_cnode_op`; sólo se leen `dst_cnode` y `dst_idx`.
**Validaciones:** `-SOT_EFAULT`; `cn_resolve(dst_cnode, need=2)` y `slot_in` (NULL -> `-SOT_EINVAL`); el slot no vacío (si está vacío r queda `-SOT_EINVAL`).
**Efectos:** `slot_delete` del slot. **Devuelve:** 0.

#### SOT_OBJ_CNODE_REVOKE
`objs.c:843` · op 17. **Argumentos:** como DELETE (`dst_cnode`, `dst_idx`).
**Validaciones:** `-SOT_EFAULT`; resolución del destino; el slot se despacha por tipo:
- `CS_UNTYPED` usado: `r = ut_reset(...)` (0 o `-SOT_EBUSY`, propagado; antes devolvía 0 siempre).
- `CS_ARENA`: `arena_reset` (errores propios).
- OBJ/EP/NF resoluble: `unmap_descendants` + `k_revoke`, 0.
- otro: `-SOT_EINVAL`.
**Efectos:** el revoke "universal" por CNode, incluye los untyped y arenas.

#### SOT_OBJ_MAP
`objs.c:880` · op 6. **Argumentos:** `a1` slot de un frame (`T_FRAME`) o de un `CS_DEVFRAME`, `a2` va destino (alineada a 4 KiB), `a3` derechos (bits 0..2 = R/W/X; bit 8 = `SOT_MAP_REMAP`), `a4` slot de VSpace o `SOT_CNODE_SELF`.
**Rama dispositivo (`CS_DEVFRAME`):** `prot = a3 & 7` se reduce a R|W (nunca X: se pide por defecto y se concede sin X). Exige espacio resoluble (`vs_resolve`), `UP_R` presente, `a2` alineada y `user_range_ok(a2, badge*PAGE)`; si no `-SOT_EINVAL`. Si alguna de las páginas ya está mapeada (`uas_pte & 1`) -> `-SOT_EEXIST`; si `mfree == 0` -> `-SOT_ENOMEM`. Mapea cada página con `uas_map(das, va, cid + n*PAGE, prot | UP_DEV)` (`cid` es la dirección física; UP_DEV = sin caché); si falta una página de tabla, deshace lo mapeado y `-SOT_ENOMEM`. Registra con `mrec_add(das, a2, DEV_CID, npages)`: sin capability real, el barrido nunca lo toca; sólo `SOT_OBJ_UNMAP` o la muerte del espacio lo quita.
**Rama frame:** exige `obj_cap(s)` resoluble y `T_FRAME`. Con `SOT_MAP_REMAP`, `prot &= kc_rights | UP_X` (la W que la capability no tenga se descarta en silencio; la X que no tenga se conserva y la comprobación siguiente la rechaza). Exige `prot & UP_R` y `prot & ~kc_rights == 0` (no más de lo que la capability permite) -> si no `-SOT_EINVAL`. Calcula `size = k_size`, `npages`; `vs_resolve` válido, `a2` alineada, `user_range_ok(a2, size)`. **M3:** `W` y `X` a la vez sin `as->allow_wx` -> `-SOT_EINVAL`. Con REMAP busca en la cadena `hva` un registro del mismo `(as, va, cid)` y lo desmapea (`mrec_unmap`). Luego exige que ninguna de las páginas esté mapeada (`-SOT_EEXIST`) y `mfree != 0` (`-SOT_ENOMEM`). `k_enter_kernel(cpu, s->obj)`, `k_touch(s->cid)` (el frame ya no es "fresco": Z), mapea cada página `pa = pool_paddr + k_off` con `prot` (más `UP_WX` si W+X); en falta de páginas de tabla deshace y `-SOT_ENOMEM`. `mrec_add(as, a2, s->cid, npages)`.
**Devuelve:** 0 o el error indicado.
**Invariantes:** M1 (el registro enlaza el mapeo con su capability), M3.
**Notas:** el remap no es atómico: el mapeo viejo se desmapea antes de validar el resto, de modo que un `-SOT_EEXIST`/`-SOT_ENOMEM` posterior deja el frame sin el mapeo previo. El mapeo se hace con cualquier VSpace con derecho W al que el llamador acceda, no sólo el propio.

#### SOT_OBJ_UNMAP
`objs.c:970` · op 7. **Argumentos:** `a1` va, `a2` slot de VSpace o `SELF`.
**Validaciones:** `vs_resolve` NULL -> `-SOT_EINVAL`. Busca en la cadena `hva[hva_of(as, a1)]` un registro con `m_as == as` y `m_va == a1` EXACTO (el inicio del tramo, no una página interior); si no hay -> `-SOT_ENOENT`.
**Efectos:** `mrec_unmap`: desmapea todo el tramo (todas sus páginas) y libera el registro. Sirve también para mapeos de dispositivo.
**Devuelve:** 0, `-SOT_EINVAL`, `-SOT_ENOENT`.

#### SOT_OBJ_UNMAP_FRAME
`objs.c:984` · op 28. **Argumentos:** `a1` slot de frame.
**Validaciones:** `obj_cap(s)` resoluble; si no `-SOT_EINVAL`.
**Efectos:** `unmap_cid(s->cid)`: desmapea todo lo que esa capability mapeó, en todos los espacios. **Devuelve:** 0.

#### SOT_OBJ_TCB_CONFIGURE
`objs.c:991` · op 18. **Argumentos:** `a1` slot de un TCB (derecho W), `a2` puntero a `struct sot_tcb_cfg {mask, cnode, vspace, fault, prio, flags, entry, sp, arg, ipcbuf, tls}`.
Sólo cambian los campos nombrados en `cfg.mask`; no cambia nada a menos que TODAS las validaciones pasen.
**Validaciones (en orden):** TCB resoluble con derecho 2 (si no `-SOT_EINVAL`); `copy_from_user` (`-SOT_EFAULT`); `mask & ~SOT_CFG_ALL` o `flags & ~(INTERCEPT|SOTFAULT|VTSC)` -> `-SOT_EINVAL` (`SOT_TCB_VTSC` = 4 es nuevo). Con `SOT_CFG_SPACE` y hilo ya iniciado (`live`): `-SOT_EEXIST` si `live == cur` o no viene `SOT_TCB_SOTFAULT` (sólo el controlador, con ese flag, puede re-fijar los espacios: exec). `SOT_CFG_PRIO`: 1..20. `SOT_CFG_CTX`: `entry` y `sp` en rango de usuario, `sp` alineado a 8. `SOT_CFG_IPCBUF`: si no es 0, rango de usuario por `sizeof(struct sot_ipcbuf)`, alineado a 8 y dentro de una página. `SOT_CFG_TLS`: si no es 0, rango de usuario. `SOT_CFG_SPACE`: `cn_resolve(cnode, need=3)` (R+W) y `vs_resolve(vspace)` no NULL; si `cnode != SELF` guarda su slot (`cn`), idem `vs`; si `fault != 0`, ese índice se busca en el CSpace NUEVO (`csv`), debe ser `CS_EP` con endpoint resoluble y derecho W; si `fault == 0` y se pidió `INTERCEPT` -> `-SOT_EINVAL` (interceptar sin a quién preguntar).
**Efectos:** SPACE: `tb->cs = *csv`, `tb->as`, `cs_cid`/`vs_cid`/`fault_cid` (0 si es SELF/ninguno), `fault_badge`; `intercept` se fija desde `flags & INTERCEPT` sólo si no viene `SOTFAULT` (que, en cambio, enciende el bit 8 de `tb->flags`); `SOT_TCB_VTSC` en `flags` enciende el bit 16 de `tb->flags` (`objs.c:1052`; nunca lo apaga); si hay hilo vivo se actualizan `live->as`, `cs`, `fault_cid`, `fault_badge`, `fmt` y `vtsc` (no `intercept`). PRIO: `tb->prio` y `thread_set_prio` en el vivo. CTX: `entry`, `sp`, `arg` (no afecta a un hilo vivo). IPCBUF/TLS: en `tb` y en el hilo vivo (`ipcbuf`, `fs_base`). Al final `configured = 1`.
**Devuelve:** 0; `-SOT_EFAULT`; `-SOT_EEXIST`; `-SOT_EINVAL`. Una máscara 0 es válida y sólo marca `configured`.

#### SOT_OBJ_TCB_RESUME
`objs.c:1087` · op 19. **Argumentos:** `a1` slot de un TCB (derecho W).
**Validaciones/efectos:** `slot_payload(T_TCB, 2)` (si no `-SOT_EINVAL`) y todo lo de `tcb_resume`: arranca el hilo configurado, o despierta uno suspendido. **Devuelve:** 0, `-SOT_EEXIST` (ya corre), `-SOT_EINVAL`.

#### SOT_OBJ_TCB_START
`objs.c:1095` · op 11. Forma corta: corre un hilo en el espacio y CSpace del propio llamador. **Argumentos:** `a1` slot de TCB, `a2` entry, `a3` tope de pila, `a4` = prio (bits 0..7) | slot de fault << 8 (`SOT_START_FAULT_SHIFT`) | `SOT_START_INTERCEPT` (bit 16).
**Validaciones:** `(a4 >> 17) != 0` o TCB irresoluble (derecho 2) -> `-SOT_EINVAL`; prio 1..20; `entry` y `sp` en rango de usuario y `sp & 7 == 0`; si el TCB ya tiene un hilo vivo -> `-SOT_EEXIST`; si `fault != 0`: el slot (en el CSpace del llamador) debe ser `CS_EP` con endpoint resoluble y W, y se guardan `fault_cid`/`fault_badge`; si `fault == 0` e `INTERCEPT` -> `-SOT_EINVAL`; sin ninguno se ponen en 0.
**Efectos:** rellena el `tcbobj` con `cs = *cur->cs`, `as = cur->as`, `cs_cid = vs_cid = 0`, `intercept`, `prio`, `entry`, `sp`, `arg = ipcbuf = tls = 0`, `regs_valid = 0`, `configured = 1`, y llama `tcb_resume`.
**Devuelve:** el resultado de `tcb_resume` (0, `-SOT_EEXIST`, `-SOT_EINVAL`).
**Notas:** los campos del tcbobj ya se modificaron aunque `tcb_resume` falle. Corregido: `regs_valid = 0` (la forma corta nombra entry y pila, y los registros escritos antes con `REGS_WRITE` no son con los que corre). Antes no se reiniciaba y `tcb_resume` arrancaba con `tb->regs` en lugar de `entry`/`sp`. Mutante `MUT_TCB_START_KEEPS_REGS`: omite el `regs_valid = 0` y restaura ese defecto.

#### SOT_OBJ_KILL
`objs.c:1138` · op 8. **Argumentos:** `a1` slot de un arena.
**Validaciones:** `arena_of` (arena vivo con época vigente); si no, `-SOT_EINVAL`.
**Efectos:** `do_kill`. **Devuelve:** 0 o `-SOT_EBUSY` (el llamador vive dentro). El arena queda `A_DYING`; el slot sigue ahí hasta `REAP`.

#### SOT_OBJ_REAP
`objs.c:1143` · op 9. **Argumentos:** `a1` slot de un arena.
**Validaciones:** el slot es `CS_ARENA` con `1 <= obj <= ks_narena` y corresponde a ESTA vida del arena: `arena_tab[obj].a_epoch == s->cid + 1` (el KILL movió la época exactamente una vez) o bien el arena está retirado en `EPOCH_MAX` (`a_epoch == EPOCH_MAX && s->cid >= EPOCH_MAX - 1`); si no, `-SOT_EINVAL`. Sin esa guarda un slot viejo podría terminar el reap de un dueño posterior del mismo id de arena. Es una guarda sin prueba: con las operaciones actuales no hay forma de construir un slot viejo (las capabilities de arena no se copian). Luego `do_reap` (`-SOT_EINVAL` si no está `A_DYING`; `-SOT_EAGAIN` si el modelo aún no terminó).
**Efectos:** devuelve las páginas al presupuesto y, si `r == 0`, vacía el slot. **Devuelve:** 0, `-SOT_EINVAL`, `-SOT_EAGAIN`.

#### SOT_OBJ_REGS_READ
`objs.c:1155` (compartido con `REGS_WRITE`, rama `op == SOT_OBJ_REGS_READ`) · op 13. **Argumentos:** `a1` slot de TCB (derecho R=1), `a2` puntero a `struct sot_regs` destino.
**Validaciones:** TCB resoluble; si el hilo asociado es `cur` -> `-SOT_EBUSY`.
**Efectos:** si el hilo existe lee su trapframe `t->saved` (rax..r15, rip, rsp, rflags, `fs_base`, `gs_base`); si no ha arrancado, usa `tb->regs` si `regs_valid`, o los valores iniciales (`rdi = arg`, `rip = entry`, `rsp = sp`, `rflags = 0x202`); en el caso no iniciado `fs_base = tb->tls`. `copy_to_user`.
**Devuelve:** 0, `-SOT_EFAULT`, `-SOT_EBUSY`, `-SOT_EINVAL`.
**Notas (M6):** el código sólo rechaza al propio llamador (`t == cur`); no comprueba el estado (`t->state`, `faulted`) del hilo destino (las únicas guardas son `slot_payload` + `tref_get` + `t == cur`). Eso es lo que el comentario de la regla M6 dice ahora: vale para cualquier hilo que no sea el llamador mientras el planificador corre en una CPU (el marco guardado es válido porque el hilo no está corriendo); con hilos en varias CPUs, `t->saved` de un hilo en ejecución no sería su estado vigente y habría que restringirlo. (El comentario anterior, que hablaba sólo de hilos esperando a su manejador de fallas, estaba desactualizado y se corrigió.)

#### SOT_OBJ_REGS_WRITE
`objs.c:1156` (rama de escritura) · op 14. **Argumentos:** `a1` slot de TCB (derecho W=2), `a2` puntero a `struct sot_regs` fuente.
**Validaciones:** TCB resoluble; hilo `!= cur` (`-SOT_EBUSY`); `copy_from_user` (`-SOT_EFAULT`); `user_range_ok(rip, 1)` y `user_range_ok(rsp, 1)` (si no `-SOT_EINVAL`; **mutante `MUT_OBJ_NO_RIPCHECK`:** omite este control y permitiría un rip de kernel o no canónico); `fs_base` no nulo debe estar en rango de usuario; `gs_base` no puede pasar de `USER_TOP` (se carga en `IA32_KERNEL_GS_BASE` en cada cambio de contexto y una base no canónica era un #GP en ring 0: antes no se validaba y `arch_prctl(ARCH_SET_GS)` llegaba hasta acá con el valor del invitado). `rflags` se sanea a `(rflags & 0x8D5) | 0x202`.
**Efectos:** si no ha arrancado: `tb->tls = fs_base`, `tb->regs = rg`, `regs_valid = 1`. Si hay hilo: copia los 15 registros generales, rip, rsp, rflags al trapframe; guarda `dbg_w[0..3]` (rip, rax, rsp, rflags); fija `f->err = 1` (los registros escritos vuelven por `iretq`, porque SYSRET pisaría `rcx` y `r11`); `fs_base`, `gs_base` del hilo.
**Devuelve:** 0, `-SOT_EFAULT`, `-SOT_EBUSY`, `-SOT_EINVAL`.
**Invariantes:** nunca una dirección de kernel ni no canónica en `rip`/`rsp` (salvo el mutante).

#### SOT_OBJ_TCB_FLAGS
`objs.c:1224` · op 37. **Argumentos:** `a1` slot de TCB (W), `a2` bits a limpiar, `a3` bits a poner.
**Validaciones:** TCB resoluble; el valor nuevo `(flags & ~a2) | a3` (con truncado a 32 bits) no puede tener bits fuera de `0x1F` (máscara `~31u`, antes `~15u`; si no `-SOT_EINVAL`); el bit 2 (ABI Linux) exige `fault_cid != 0`.
**Efectos:** `tb->flags` = el nuevo; `tb->intercept = flags & 2`; si hay hilo vivo: `intercept`, `fmt` (bit 8), `vtsc` (bit 16, `objs.c:1240`), `compat32` (bit 4) y `saved->cs`/`ss` (`0x1B`/`0x4B` compat32, `0x2B`/`0x23` normal).
**Devuelve:** los flags resultantes (>= 0).

#### SOT_OBJ_TCB_SUSPEND
`objs.c:1248` · op 33. **Argumentos:** `a1` slot de TCB (W).
**Validaciones:** TCB resoluble; sin hilo (no iniciado) -> `-SOT_EINVAL`; hilo `== cur` -> `-SOT_EBUSY`.
**Efectos:** `thread_suspend(t)`. **Devuelve:** 0.

#### SOT_OBJ_FRAME_ADDR
`objs.c:1264` · op 20. **Argumentos:** `a1` slot de un frame.
**Validaciones:** `obj_cap` resoluble y `T_FRAME`; si no `-SOT_EINVAL`. No comprueba derechos.
**Devuelve:** la dirección FÍSICA (`pool_paddr + k_off`), sirve para DMA. No hace `k_touch` (el modelo no se entera de que el frame puede ser escrito por un dispositivo; no verificado el impacto sobre Z).

#### SOT_OBJ_SET_FAULTFRAME
`objs.c:1273` · op 46. **Argumentos:** `a1` slot de un frame propio con derecho de escritura, o `~0` para limpiar.
**Validaciones:** `a1 == ~0` limpia (`cur->ffcid = 0`, 0). Si no: `obj_cap` resoluble y `T_FRAME`; `kc_rights & UP_W` (**mutante `MUT_FF_NO_WRITE_CHECK`:** omite este control: el kernel escribiría en un frame que el manejador no puede escribir); `k_size >= SOT_FAULTFRAME_WORDS * 8` (19 palabras); todos los fallos `-SOT_EINVAL`.
**Efectos:** `k_enter_kernel`, `k_touch(s->cid)` (el kernel lo escribirá: deja de ser "fresco", Z), `cur->ffcid = s->cid`. **Mutante `MUT_FF_STALE_USE`:** además cachea `cur->ffva` (dirección de kernel); un uso por dirección cacheada escribiría en un frame muerto.
**Devuelve:** 0.

#### SOT_OBJ_SET_IPCBUF
`objs.c:1299` · op 21. **Argumentos:** `a1` va del `struct sot_ipcbuf` del hilo llamador.
**Validaciones:** `user_range_ok(a1, sizeof(struct sot_ipcbuf))`, alineada a 8, y `(a1 & 0xFFF) + 1024 <= 4096` (dentro de una página); si no, `-SOT_EINVAL`.
**Efectos:** `cur->ipcbuf = a1`. **Devuelve:** 0.

#### SOT_OBJ_IOPORT_IN
`objs.c:1305` (compartido con OUT) · op 22. **Argumentos:** `a1` slot `CS_IOPORT`, `a2` puerto, `a3` tamaño (1, 2 o 4).
**Validaciones:** slot `CS_IOPORT`; tamaño en {1,2,4}; `port + size - 1 <= 0xFFFF`; `port >= s->obj` y `port + size - 1 <= s->gen` (rango inclusivo del slot; **mutante `MUT_IO_NO_RANGE`:** quita el chequeo de rango del slot). Cualquier fallo -> `-SOT_EPERM` (aquí no `-SOT_EINVAL`).
**Efectos:** ejecuta `inb`/`inw`/`inl`. **Devuelve:** el valor leído, sin signo.

#### SOT_OBJ_IOPORT_OUT
`objs.c:1306` · op 23. **Argumentos:** `a1` slot `CS_IOPORT`, `a2` puerto, `a3` tamaño, `a4` valor.
**Validaciones:** las mismas que IN (`-SOT_EPERM`).
**Efectos:** `outb`/`outw`/`outl` con `a4` truncado al tamaño. **Devuelve:** 0.

#### SOT_OBJ_ISSUE
`objs.c:1345` · op 42. **Argumentos:** `a1` puntero a `struct sot_issue {kind, src, dst_cnode, dst_idx, a, b}`.
**Validaciones:** `-SOT_EFAULT`; `src` slot propio no NULL; destino `cn_resolve(dst_cnode, need=2)` + `slot_in` y libre (si no `-SOT_EINVAL`). `kind == SOT_ISSUE_IOPORT`: `src` es `CS_IOPORT` y `a <= b <= 0xFFFF`, `a >= src->obj`, `b <= src->gen`. `kind == SOT_ISSUE_IRQ`: `src` es `CS_IRQCTL` y `(a & 0xFF) < IRQ_GSI_MAX` (48). Otro `kind` -> `-SOT_EINVAL`.
**Efectos:** IOPORT: destino `{CS_IOPORT, obj=a, gen=b}`. IRQ: destino `{CS_IRQ, obj=gsi, gen=(a>>8)&3, cid=0}` (no ligado; bit 0 = nivel, bit 1 = activo en bajo).
**Devuelve:** 0.

#### SOT_OBJ_IOPORT_MINT
`objs.c:1373` · op 24. **Argumentos:** `a1` slot `CS_IOPORT`, `a2` slot destino, `a3` primer puerto, `a4` último puerto.
**Validaciones:** `CS_IOPORT`; destino libre; `a3 <= a4 <= 0xFFFF`; `a3 >= s->obj`, `a4 <= s->gen`; si no, `-SOT_EINVAL`.
**Efectos:** destino `{CS_IOPORT, obj=a3, gen=a4}` (más angosta; no se registra como derivada en `kern.c`). **Devuelve:** 0.

#### SOT_OBJ_DEVFRAME
`objs.c:1381` · op 25. **Argumentos:** `a1` slot `CS_DEVMEM`, `a2` dirección física (alineada a 4 KiB), `a3` páginas (1..256), `a4` slot destino.
**Validaciones:** `CS_DEVMEM`, destino libre, `a2` alineada, `a3` en 1..256, `a2 < 2^46`, `a2 + a3*PAGE` sin overflow (`ck_add`) -> si no `-SOT_EINVAL`. Luego `-SOT_EPERM` si el rango se solapa con RAM del `memmap` (**mutante `MUT_DEV_ALLOW_RAM`:** desactiva esa prohibición), con la página del I/O APIC (`0xFEC00000..0xFEC01000`), con la del local APIC (`0xFEE00000..0xFEE01000`) o si `a2 < 0x100000` (el agujero legacy: BIOS, VGA, option ROMs).
**Efectos:** destino `{CS_DEVFRAME, cid = a2 (física), badge = a3 (páginas)}`.
**Devuelve:** 0.
**Invariantes:** la RAM sólo se obtiene por arenas, nunca por frames de dispositivo.

#### SOT_OBJ_IRQ_BIND
`objs.c:1408` · op 26. **Argumentos:** `a1` slot `CS_IRQCTL`, `a2` = gsi (bits 0..7) | nivel << 8 | activo-en-bajo << 9, `a3` slot de una notificación (derecho W), `a4` slot destino del handler.
**Validaciones:** `CS_IRQCTL`; destino libre; `a3` es `CS_NF` y su payload resoluble con derecho 2 (si no `-SOT_EINVAL`); `irq_bind` devuelve -2 -> `-SOT_EEXIST` (la línea ya tiene dueño); otro valor distinto de 0 -> `-SOT_EINVAL`.
**Efectos:** liga la línea a la notificación (con su `cid` y `badge`) y deja `{CS_IRQ, obj=gsi, gen=(a2>>8)&3, cid=1}` en el destino: `gen` guarda nivel | activo-en-bajo << 1, igual que `IRQ_GET`, de modo que un `IRQ_CLEAR` seguido de `IRQ_SET` religa la línea con el mismo nivel y polaridad (corregido: antes `gen = 0`). Sin prueba: no se puede observar desde anillo 3.
**Devuelve:** 0.

#### SOT_OBJ_IRQ_GET
`objs.c:1430` · op 35. **Argumentos:** `a1` slot `CS_IRQCTL`, `a2` gsi | nivel << 8 | activo-en-bajo << 9, `a3` slot destino.
**Validaciones:** `CS_IRQCTL`, destino libre, `(a2 & 0xFF) < IRQ_GSI_MAX`; si no `-SOT_EINVAL`.
**Efectos:** destino `{CS_IRQ, obj=gsi, gen=(a2>>8)&3, cid=0}`: un handler sin ligar. **Devuelve:** 0.

#### SOT_OBJ_IRQ_SET
`objs.c:1438` · op 36. **Argumentos:** `a1` slot `CS_IRQ`, `a2` slot de notificación (W).
**Validaciones:** `CS_IRQ`; `a2` `CS_NF` con payload resoluble y derecho 2; `irq_bind(s->obj, s->gen & 1, (s->gen >> 1) & 1, nf->cid, nf->badge)`: -2 -> `-SOT_EEXIST`, otro error -> `-SOT_EINVAL`.
**Efectos:** liga y desenmascara; `s->cid = 1`. **Devuelve:** 0.

#### SOT_OBJ_IRQ_CLEAR
`objs.c:1458` · op 38. **Argumentos:** `a1` slot `CS_IRQ`.
**Validaciones:** `CS_IRQ`, si no `-SOT_EINVAL`.
**Efectos:** `irq_unbind(s->obj)`: desliga la línea: `irq_unbind` (`irq.c:83`) enmascara la entrada del I/O APIC y deja `bind[gsi] = {0}` (`used = 0`), es decir la línea queda LIBRE en `irq.c` (el comentario del código lo dice así ahora; antes decía «the line stays this handler's, bound to nothing»): otro `IRQ_BIND`/`IRQ_SET` puede tomarla y entonces el `IRQ_SET` de este handler devolverá `-SOT_EEXIST`. Si la línea no estaba ligada (`used == 0`) no hace nada y igual devuelve 0. El `cid` del slot no se modifica (sigue valiendo 1 si estaba ligado). **Devuelve:** 0.

#### SOT_OBJ_IRQ_ACK
`objs.c:1465` · op 27. **Argumentos:** `a1` slot `CS_IRQ`.
**Validaciones:** `CS_IRQ` y `irq_ack(s->obj) == 0`; si no `-SOT_EINVAL`.
**Efectos:** desenmascara la línea de nuevo (se enmascara mientras hay una señal pendiente). **Devuelve:** 0.

#### SOT_OBJ_SAVE_CALLER
`objs.c:1470` · op 31. **Argumentos:** `a1` slot destino.
**Validaciones:** destino libre y `cur->reply_to.gen != 0` (hay un Call sin responder); si no `-SOT_EINVAL`.
**Efectos:** destino `{CS_REPLY, obj = reply_to.id, gen = reply_to.gen}` y `cur->reply_to = {0,0}`: la respuesta se guarda para después y el servidor puede atender a otro. Un `Send` sobre ese slot responde una vez. **Devuelve:** 0.

#### SOT_OBJ_SET_TLS
`objs.c:1478` · op 32. **Argumentos:** `a1` base TLS.
**Validaciones:** `a1 == 0` o `user_range_ok(a1, 1)`; si no `-SOT_EINVAL`.
**Efectos:** `cur->fs_base = a1` y `wrmsr(0xC0000100, a1)` (`IA32_FS_BASE`). **Devuelve:** 0.

#### SOT_OBJ_VS_ALLOW_WX
`objs.c:1485` · op 34. **Argumentos:** `a1` slot de VSpace (o `SELF`), `a2` 0/1.
**Validaciones:** `vs_resolve` no NULL; si no `-SOT_EINVAL`.
**Efectos:** `as->allow_wx = (a2 != 0)`: ese espacio puede tener páginas W+X a la vez (un invitado cuyo espacio no es del kernel vigilar). Afecta a `SOT_OBJ_MAP` (M3). **Devuelve:** 0.
**Notas:** con `SELF` o un slot `CS_ROOTVSPACE` cambia el espacio del propio llamador.

#### SOT_OBJ_SLOT_TYPE
`objs.c:1494` · op 41. **Argumentos:** `a1` slot.
**Efectos:** ninguno. **Devuelve:** 0 si el slot es vacío o está fuera de cotas; si no, `1 + s->type` (el valor de `enum cap_type` más 1).

#### SOT_OBJ_DUMMY
`objs.c:1498` · op 39. **Argumentos:** `a1` slot destino.
**Validaciones:** destino libre; si no `-SOT_EINVAL`.
**Efectos:** destino `{CS_DUMMY}`: capability de relleno (el runtime responde cuando se la invoca). **Devuelve:** 0.

#### SOT_OBJ_TCB_BIND_SELF
`objs.c:1505` · op 40. **Argumentos:** `a1` slot de un TCB sin iniciar (derecho W).
**Validaciones:** TCB resoluble, `tb->ref.gen == 0`, `cur->cs` y `cur->as` no NULL; si no `-SOT_EINVAL`.
**Efectos:** `tb->cs = *cur->cs`, `tb->as = cur->as`, `tb->prio = cur->prio`, `configured = 1`, `tb->ref = tref_of(cur)`: el objeto TCB pasa a nombrar al hilo llamador (el hilo inicial). **Devuelve:** 0.

#### SOT_OBJ_STAT
`objs.c:1518` · op 12. Sin argumentos. **Devuelve:** `sched_user_threads()` (cantidad de hilos de usuario vivos; para tests y contabilidad).

#### SOT_OBJ_INFO
`objs.c:1521` · op 10. **Argumentos:** `a1` slot.
**Validaciones:** `obj_cap` resoluble y `k_lookup` no NULL; si no `-SOT_EINVAL`.
**Efectos:** escribe `tf->rdx = k_size` (bytes). **Devuelve:** `k_type | kc_rights << 8`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
