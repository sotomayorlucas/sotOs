---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sotk/abi.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sotk/abi.h

**Propósito del archivo:** el ABI estable entre el kernel y el espacio de usuario: números de syscall, operaciones `SOT_OBJ_*`, estructuras de argumentos, códigos de error y la información de arranque. Lo incluyen el kernel y todo programa de usuario ([[libsot-sot.h]], [[include-sot-ipc.h]], ...); no puede depender de encabezados privados de ninguno de los dos lados. Convención: número de syscall en `rax`; argumentos en `rdi, rsi, rdx, r8, r9`; el resultado vuelve en `rax` y los errores como `-errno`. Las funciones de este archivo son las macros `SOT_INFO*`.

## Estructuras y constantes

### Syscalls (`rax`)
Los números `< 0x10` son llamadas al kernel y nunca se migran por un portal.
- `SOT_SYS_WRITE`=1 (consola de depuración: `rdi` = buffer, `rsi` = longitud), `SOT_SYS_EXIT`=2 (`rdi` = código), `SOT_SYS_NOP`=3, `SOT_SYS_MRET`=4 (dispatcher: volver de una migración por portal), `SOT_SYS_YIELD`=5, `SOT_SYS_SLEEP`=6 (`rdi` = ticks).
- IPC: `SOT_SYS_CALL`=7 (`rdi` = slot de endpoint, `rsi/rdx/r8/r9` = palabras), `SOT_SYS_RECV`=8, `SOT_SYS_REPLY`=9, `SOT_SYS_SEND`=10, `SOT_SYS_SIGNAL`=11, `SOT_SYS_WAIT`=12, `SOT_SYS_KILL`=13.
- `SOT_IPC_NB` = `1ULL << 62` — se hace OR en el slot de `rdi`: Send/Recv nunca bloquean.
- `SOT_SYS_OBJ`=14 — objetos de kernel: `rdi` = operación `SOT_OBJ_*`, `rsi/rdx/r8/r9` = sus argumentos (en libsot: `sot_obj(op, a, b, c, d)`).

### Operaciones `SOT_SYS_OBJ` (`SOT_OBJ_*`)
Un «slot» es un índice en el espacio de capacidades del proceso llamador. Se muestran los argumentos `rsi, rdx, r8, r9`.
- Memoria y objetos: `ARENA`=1 (untyped, páginas, slot destino: nueva arena), `RETYPE`=2 (arena, tipo, páginas, destino: objeto puesto a cero), `RETYPE2`=43 (`struct sot_retype *`: desde una arena o presupuesto a cualquier CNode escribible), `COPY`=3 (origen, destino, máscara de derechos, badge: capacidad derivada), `DELETE`=4 (slot), `REVOKE`=5 (slot: borra lo derivado de él), `KILL`=8 (arena: mueren todos sus objetos y sus frames se desmapean en todos lados), `REAP`=9 (arena: devuelve la memoria, solo tras confirmar el kill), `UT_SPLIT`=29 (untyped, páginas, destino: nuevo untyped con ese presupuesto), `UT_INFO`=30 (untyped: rax = páginas de presupuesto restantes), `UT_RESET`=44 (destruye todos los objetos hechos de él), `ARENA_RESET`=45 (destruye todo en la arena y deja una arena nueva del mismo tamaño).
- Mapeo: `MAP`=6 (frame, va, derechos `SOT_R/W/X` —con `SOT_MAP_REMAP` opcional—, VSpace o `SOT_CNODE_SELF`), `UNMAP`=7 (va, VSpace o SELF), `UNMAP_FRAME`=28 (frame: desmapea todo lo que esa capacidad mapeó), `FRAME_ADDR`=20 (frame: rax = dirección física, para DMA), `DEVFRAME`=25 (DevMem, dirección física alineada y no RAM, páginas, destino), `VS_ALLOW_WX`=34 (VSpace, 0/1: permite mapeos W+X a la vez; espacio de un guest).
- CNodes: `CNODE_COPY`=15 (`struct sot_cnode_op *`: Copy/Mint entre CNodes), `CNODE_DELETE`=16 (solo se leen `dst_cnode/dst_idx`), `CNODE_REVOKE`=17 (igual).
- Hilos: `TCB_START`=11 (tcb, entry, tope de pila, prioridad —ver `r9` abajo—: corre un hilo en el espacio del llamador), `TCB_CONFIGURE`=18 (tcb, `struct sot_tcb_cfg *`), `TCB_RESUME`=19, `TCB_SUSPEND`=33 (para el hilo; una llamada en espera se cancela y se reintenta al reanudar), `TCB_FLAGS`=37 (tcb, flags a borrar, flags a poner: rax = flags resultantes = `(flags & ~borrar) | poner`; bits válidos 2 = ABI Linux/intercepción —las syscalls se vuelven faltas; exige un endpoint de faltas configurado—, 4 = modo compatibilidad de 32 bits, 8 = faltas en layout de marco; el bit 1 se acepta sin efecto y cualquier bit fuera de 0..3 → error, ver `objs.c:1198`), `TCB_BIND_SELF`=40 (tcb sin arrancar: pasa a nombrar al hilo llamador), `REGS_READ`=13 / `REGS_WRITE`=14 (tcb, `struct sot_regs *`: registros de un hilo que espera a su handler de faltas; en WRITE, `rip/rsp` deben seguir en espacio de usuario y `rflags` se sanea), `SET_IPCBUF`=21 (va del `struct sot_ipcbuf` del hilo: alineada a 8, dentro de una página, mapeada), `SET_TLS`=32 (base TLS del hilo llamador), `SET_FAULTFRAME`=46 (frame escribible elegido por el llamador, o `~0` para quitarlo: como handler, el marco de registros de una falta UnknownSyscall se ESCRIBE en ese frame en lugar de copiarse al IPC buffer), `FPU_READ`=48 / `FPU_WRITE`=49 (tcb, buffer de 512 bytes: el área FXSAVE —x87/SSE— de un hilo que no corre o de uno sin arrancar, que empieza con lo escrito; lo que `REGS_READ/WRITE` son para los generales. Lo usan fork —el hijo hereda los `xmm` del padre—, execve —estado limpio— y el frame de señal —el handler no pisa los `xmm` del código interrumpido—; en WRITE se limpian los bits reservados de MXCSR, que harían fallar `fxrstor` en ring 0; leer un hilo sin arrancar al que nadie escribió es error), `TCB_CPUTIME`=50 (tcb: rax = nanosegundos de CPU que el hilo lleva ejecutados —los ciclos que `sched_switch` le cierra en cada cambio de contexto, `tcb.tsc_run`, convertidos con `tsc_hz`; si es el hilo que corre se le suma el tramo abierto—; solo lectura, permiso 2; un TCB sin hilo vivo es error como en `TCB_PROBES`. Es el `utime` de Linux: orch lo suma por proceso para `times`/`getrusage`/`clock_gettime` y lo da por hilo para `CLOCK_THREAD_CPUTIME_ID`).
- E/S e interrupciones: `IOPORT_IN`=22 (IOPort, puerto, tamaño 1/2/4: rax = valor), `IOPORT_OUT`=23 (… valor), `IOPORT_MINT`=24 (IOPort, destino, primero, último: capacidad más estrecha), `IRQ_BIND`=26 (IRQCtl, IRQ ISA 0..15, notificación con W, destino del handler), `IRQ_ACK`=27 (handler: desenmascara), `IRQ_GET`=35 (IRQCtl, `gsi | level<<8 | active_low<<9`, destino: handler sin vincular), `IRQ_SET`=36 (handler, notificación con W: vincula y desenmascara), `IRQ_CLEAR`=38 (handler: lo desvincula), `ISSUE`=42 (`struct sot_issue *`: capacidad IOPort o IRQ a un slot de cualquier CNode escribible).
- Misceláneas: `SAVE_CALLER`=31 (destino: la respuesta al último Call recibido como capacidad; un Send sobre ella responde una vez), `DUMMY`=39 (destino: capacidad de relleno; invocarla la responde el runtime), `SLOT_TYPE`=41 (slot: rax = 0 si vacío, si no un código de lo que contiene), `INFO`=10 (slot: rax = `tipo | derechos << 8`, rdx = tamaño en bytes), `STAT`=12 (rax = número de hilos de usuario vivos, para pruebas y contabilidad).
- Resultados de `SLOT_TYPE`: `SOT_SLOT_UNTYPED`=5, `SOT_SLOT_ARENA`=6 (0 = vacío; el kernel devuelve `1 + enum cap_type` de `core/arch/x86_64/ipc.h`: endpoint 2, notificación 3, thread 4, untyped 5, arena 6, objeto genérico 7, IOPort 8, ...; abi.h solo define 5 y 6).
- Obsérvese que los números 10 (`INFO`) y 12 (`STAT`) están fuera de orden respecto del resto, y que 10 y 12 coinciden con `SOT_SYS_SEND` y `SOT_SYS_WAIT` solo por pertenecer a espacios de numeración distintos (syscall vs operación `OBJ`).

### Marcos de falta, arranque de hilos y respuestas
- `SOT_FAULT_FRAME` = `1<<16` — bit en la etiqueta de un mensaje de falta entregado por el marco registrado: longitud 3 (las tres primeras palabras siguen en registros) y las 19 palabras del marco (`SOT_FAULTFRAME_WORDS`, mismo orden que MR0..MR18) están al inicio del frame registrado. Si el frame ya no existe (su arena murió) o no se registró ninguno, el mensaje llega como antes, de longitud 19, por el IPC buffer: el handler debe leer ambos.
- `SOT_MAP_REMAP` = 0x100 — bit en la palabra de derechos de `SOT_OBJ_MAP`: mapear un frame otra vez donde ya está reemplaza ese mapeo.
- Argumento `r9` de `TCB_START`: `prioridad | slot_de_endpoint_de_faltas << 8 (0 = ninguno) | SOT_START_INTERCEPT`; `SOT_START_FAULT_SHIFT`=8, `SOT_START_INTERCEPT`=`1<<16`. Una falta (page fault, #GP...) o, con INTERCEPT, cada syscall del hilo se vuelve un Call sobre ese endpoint: palabra 0 de la etiqueta = `tipo | vector << 8` (`SOT_FAULT_SYSCALL`=1, `SOT_FAULT_EXCEPTION`=2), palabra 1 = rip, palabra 2 = número de syscall o código de error, palabra 3 = rsp de usuario o cr2; el badge es el de la capacidad del endpoint. El hilo espera; el handler lee/escribe sus registros y hace Reply para reanudarlo.
- `SOT_REPLY_SYSRET` = 0x53 — etiqueta de un Reply a un hilo que espera por una falta UnknownSyscall: con al menos una palabra, completa la syscall en la misma entrada (`rax` = palabra 0, `rip` avanza tras la instrucción `syscall`, `rcx/r11` reflejan rip/rflags como SYSRET, resto de registros intactos). Cualquier otra etiqueta reanuda al hilo con los registros como los dejó el handler (REGS_WRITE).
- `SOT_CNODE_SELF` = `~0ULL` — en un operando de CNode: el espacio de capacidades del propio llamador.
- `struct sot_cnode_op` — `dst_cnode`, `dst_idx`, `src_cnode`, `src_idx` (CNode e índice destino/origen), `rights` (máscara), `badge` (`SOT_KEEP_BADGE` = conserva el de la fuente).
- `SOT_TCB_SOTFAULT` = 2 / `SOT_TCB_INTERCEPT` = 1 / `SOT_TCB_VTSC` = 4 — valores de `sot_tcb_cfg.flags`: las faltas llegan al handler en layout de marco (UnknownSyscall, VMFault, UserException) / cada syscall del hilo es una falta / su `RDTSC`/`RDTSCP` (y `CPUID`) muestran un reloj virtual que oculta el costo de la emulación del kernel (`abi.h:104`). `SOT_TCB_VTSC` se guarda como el bit 16 de los flags del TCB (`SOT_OBJ_TCB_FLAGS`), ver [[x86_64-vtsc.c]].
- `SOT_CFG_SPACE`=1 (cnode, vspace, fault, flags), `SOT_CFG_PRIO`=2, `SOT_CFG_CTX`=4 (entry, sp, arg), `SOT_CFG_IPCBUF`=8, `SOT_CFG_TLS`=16, `SOT_CFG_ALL`=31 — bits de `mask`.
- `struct sot_tcb_cfg` — `mask` (qué campos aplican; los demás quedan como están), `cnode` (slot de un CNode R+W, o `SOT_CNODE_SELF`: su espacio de capacidades), `vspace` (slot de VSpace con W, o SELF), `fault` (slot EN EL CNODE NUEVO DEL HILO, por índice, de un endpoint con W para sus faltas; 0 = ninguno), `prio` (1..20), `flags`, `entry`/`sp`/`arg` (rip, rsp y rdi en la primera instrucción), `ipcbuf` (va del IPC buffer, 0 = ninguno), `tls` (base TLS, `IA32_FS_BASE`).

### Mensajes IPC
Layout que espera el shim heredado: `rsi` = info: longitud en palabras (bits 0..6, máx. `SOT_MSG_MAX`), cantidad de capacidades (bits 7..8, máx. 3), etiqueta (bits 12..63); `rdx, r8, r9` = palabras 0..2; las palabras 3.. se leen del IPC buffer del emisor y se escriben en el del receptor (cada uno en su espacio). Las capacidades son los índices de slot del emisor en `caps[]` y llegan a los slots `recv_index, recv_index+1, ...` del receptor (un slot ocupado se salta); la info del receptor dice cuántas llegaron. Solo viajan por una capacidad de endpoint con el derecho de grant; un hilo sin IPC buffer recibe solo los registros.
- `SOT_MSG_MAX` = 120, `SOT_KEEP_BADGE` = `~0ULL`, `SOT_GRANT` = 8 (bit de derechos del COPY de endpoints/notificaciones: la copia puede llevar capacidades por IPC).
- `struct sot_ipcbuf` (1024 bytes, `_Static_assert`; equivale a `sot_IPCBuffer` x86_64): `tag`, `mr[120]` (`mr[0..2]` viajan en registros; solo `mr[3..]` se leen/escriben aquí), `user_data`, `caps[3]` (emisor: slots a enviar), `recv_cnode`, `recv_index`, `recv_depth` (receptor: primer slot para capacidades entrantes; cnode/depth sin uso).
- `struct sot_issue` — `kind` (`SOT_ISSUE_IOPORT`=1 / `SOT_ISSUE_IRQ`=2), `src` (slot IOPort/IRQCtl de origen en el cspace del llamador), `dst_cnode`/`dst_idx` (destino: CNode, o `SOT_CNODE_SELF`, e índice), `a`,`b` (IOPort: primero, último; IRQ: `a = gsi | level<<8 | active_low<<9`).
- `struct sot_retype` — `src` (arena o untyped/presupuesto del llamador), `type` (`SOT_T_*`), `pages` (tamaño del objeto), `dst_cnode`/`dst_idx` (dónde va la capacidad).
- `struct sot_regs` — `rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15, rip, rsp, rflags, fs_base, gs_base` (en ese orden; los dos últimos son los dos últimos campos de `sot_UserContext`).

### Derechos y tipos de objeto
- `SOT_R`=1, `SOT_W`=2, `SOT_X`=4.
- `SOT_T_FRAME`=1, `SOT_T_CNODE`=2, `SOT_T_TCB`=3, `SOT_T_ENDPOINT`=4, `SOT_T_PORTAL`=5, `SOT_T_NOTIFICATION`=6, `SOT_T_VSPACE`=7 (mismos números que el `enum obj_type` del kernel).

### Slots del root task
`SOT_ROOT_IOPORT_SLOT`=1000 (los 65536 puertos), `SOT_ROOT_IRQCTL_SLOT`=1001, `SOT_ROOT_DEVMEM_SLOT`=1002, `SOT_ROOT_UNTYPED_SLOT`=1003 (todo el pool de memoria), `SOT_ROOT_CNODE_SLOT`=1004 (su propio CNode), `SOT_ROOT_VSPACE_SLOT`=1005 (su propio espacio).

### Errores (devueltos negados en `rax`)
`SOT_EPERM`=1, `SOT_ENOENT`=2, `SOT_EAGAIN`=11, `SOT_ENOMEM`=12, `SOT_EFAULT`=14, `SOT_EBUSY`=16, `SOT_EEXIST`=17, `SOT_EINVAL`=22, `SOT_EPIPE`=32, `SOT_ENOSYS`=38 (números de errno de Linux), y `SOT_ENOTEP`=253: Call/Send sobre una capacidad que no es endpoint, notificación ni reply, es decir una invocación de objeto de kernel (el runtime del llamador la decodifica).

### Arranque en el root task
`SOT_BOOTINFO_VA`=`0x8010000000` (una página de solo lectura; `rdi` apunta ahí al entrar), `SOT_ROOT_STACK_TOP`=`0x8020000000`, `SOT_ROOT_STACK_PAGES`=16, `SOT_BOOTINFO_MAGIC`=`0x746F6F62736F74` (el comentario de abi.h dice «sotboot», pero los bytes de ese valor son `74 6F 6F 62 73 6F 74`: en little-endian en memoria se lee «tosboot» y como número de izquierda a derecha «toobsot»; el comentario no coincide con la constante), `SOT_BOOTINFO_VERSION`=1, `SOT_MAX_REGIONS`=32.
- `struct sot_region` — `base`, `size`, `type` (1 = RAM que el kernel dejó al root task, 2 = reservada), `pad`.
- `struct sot_bootinfo` — `magic`, `version`, `ncpu`, `tsc_hz`, `nregions` (entradas válidas de `regions[32]`), `pad`, `regions`, `pool_paddr`/`pool_pages` (la memoria que el kernel administra como arenas: dirección física y páginas; es el untyped del root task), `root_slots` (tamaño del espacio de capacidades del root task).

## Funciones

### `SOT_INFO`
`#define SOT_INFO(label, len, ncaps) ((uint64_t)(label) << 12 | (uint64_t)(ncaps) << 7 | (uint64_t)(len))`  ·  `abi.h:162`

**Qué hace:** empaqueta la palabra de info de un mensaje IPC: etiqueta en los bits 12..63, cantidad de capacidades en 7..8, longitud en 0..6.
**Parámetros:** `label`, `ncaps`, `len` — no se enmascaran: un `len > 127` o `ncaps > 3` corrompería los campos vecinos.
**Devuelve:** el valor de 64 bits para `rsi`.
**Estado que toca:** ninguno.
**La usa:** `sot__xfer`.

### `SOT_INFO_LABEL`
`#define SOT_INFO_LABEL(i) ((uint64_t)(i) >> 12)`  ·  `abi.h:163`

**Qué hace:** extrae la etiqueta de una palabra de info (bits 12..63).
**La usa:** `sot__xfer`.

### `SOT_INFO_LEN`
`#define SOT_INFO_LEN(i) ((uint64_t)(i) & 0x7F)`  ·  `abi.h:164`

**Qué hace:** extrae la longitud en palabras (bits 0..6, 0..127).
**La usa:** `sot__xfer` (que luego la recorta a 120).

### `SOT_INFO_NCAPS`
`#define SOT_INFO_NCAPS(i) (((uint64_t)(i) >> 7) & 3)`  ·  `abi.h:165`

**Qué hace:** extrae la cantidad de capacidades (bits 7..8, 0..3).
**La usa:** `sot__xfer`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
