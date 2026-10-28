---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/syscall.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/syscall.c

**Propósito del archivo:** despacho de syscalls (las de los programas de prueba F5 y las rutas a IPC/objetos), manejo de faltas de anillo 3 y `user_run`, que arma un espacio de usuario alrededor de un programa y lo ejecuta hasta que termina. Todo argumento que viene de anillo 3 se valida: buffers con `user_range_ok`, la dirección de retorno por canonicalidad y el rflags devuelto se fuerza a un valor seguro. Anillo 0. La entrada en ensamblador (`isr.S`) llama `syscall_dispatch` (`isr.S:178`). Programas de prueba: [[x86_64-user_prog.S]].

## Estructuras y constantes
- `USER_FLAGS` = `0x202`: IF=1, IOPL 0, sin TF/AC/NT/RF; lo único con que corre un hilo de usuario. `USER_STACK_PAGES` = 1; `USER_STACK_VA` = `USER_BASE + 0x100000`; `ENOSYS_` = -38.
- `cap_buf`, `cap_cap`, `cap_len` (static): buffer de captura de la consola (puntero, capacidad, bytes capturados).
- `cur_as`, `disp_as` (static `struct uas`), `cur_portal` (static `struct portal`): espacio del guest, espacio del dispatcher y el portal que los une, reutilizados por cada `user_run_cfg` (no reentrante).
- `cur_thread` (de `portal.h:50`): hilo "actual" de las pruebas F5 (campos `as`, `portal`, `depth`, `regs`).

## Funciones

### `canonical`
`static int canonical(uint64_t a)`  ·  `syscall.c:31`

**Qué hace:** devuelve verdadero si los bits 63:47 de `a` son todos 0 o todos 1 (`(int64_t)a >> 47` es 0 o -1), es decir si `a` es canónica en 48 bits.
**Estado que toca:** ninguno. **La usan:** `syscall_dispatch`.

### `console_capture_begin`
`void console_capture_begin(char *buf, unsigned cap)`  ·  `syscall.c:40`

**Qué hace:** fija `cap_buf = buf`, `cap_cap = cap`, `cap_len = 0`: desde ahora `SYS_WRITE` copia lo que imprime al buffer (hasta `cap` bytes).
**Parámetros:** `buf` — buffer del llamador, no se pone terminador · `cap` — capacidad.
**La usan:** `test_ipc.c`, `test_sched.c`.

### `console_capture_end`
`unsigned console_capture_end(void)`  ·  `syscall.c:48`

**Qué hace:** guarda `cap_len`, pone `cap_buf = NULL` (deja de capturar) y devuelve los bytes capturados.
**Devuelve:** número de bytes en el buffer. **La usan:** `test_ipc.c`, `test_sched.c`.

### `current_as`
`struct uas *current_as(void)`  ·  `syscall.c:57`

**Qué hace:** si el planificador está activo (`sched_active`) y `sched_current->as != NULL`, devuelve ese espacio; en otro caso `cur_thread.as` (el modo de `user_run`).
**Devuelve:** el espacio de quien hizo la syscall. **La usan:** `copy_from_user`, `copy_to_user` ([[x86_64-uspace.c]]).

### `syscall_dispatch`
`struct trapframe *syscall_dispatch(struct trapframe *tf)`  ·  `syscall.c:71`

**Qué hace:** pone `tf->err = 0` y evalúa en este orden:
1. Camino rápido de portal: si `cur_thread.portal != NULL`, `rax >= PORTAL_MIN_NR` (0x10) y el CR3 actual (sin PCID) es el PML4 de `cur_thread.as` (es decir, quien llama es el guest, no el dispatcher): `portal_migrate(tf)` y devuelve `tf` (el rip es la entrada del dispatcher, canónico por construcción).
2. Guest interceptado (`sched_active && sched_current->intercept`), chequeado ANTES de IPC (una syscall Linux 7..13 no es una llamada IPC): `ipc_fault(tf, sched_current, 1, rax, rsp)`; si devuelve marco, lo devuelve; si no queda manejador, `rax = -32` (la llamada falla, nunca se ejecuta) y devuelve `tf`.
3. Con planificador activo y `SYS_CALL <= rax <= SYS_KILL` (7..13): `ipc_syscall`. Con `rax == SOT_SYS_OBJ` (14): `obj_syscall`.
4. `switch (rax)` para las del F5 (ver subsecciones).
Tras el switch: `rflags = (rflags & 0x8D5) | USER_FLAGS` (solo conserva flags aritméticos); si `rip` no es canónico llama `user_fault(tf)` (un SYSRET a dirección no canónica fallaría en anillo 0: no se hace nunca); devuelve `tf`.
**Parámetros:** `tf` — marco de la syscall guardado por la entrada.
**Devuelve:** el marco a reanudar (puede ser de otro hilo tras `sched_switch`).
**Estado que toca:** `tf`, consola, planificador (`thread_exit`, `sched_block`, `sched_switch`), `cap_buf/cap_len`.
**Precondiciones e invariantes:** IF=0 y sin BKL de por medio (la entrada corre con SFMASK). `rdi` de `SYS_EXIT` se recorta a 16 bits.
**Usa:** `portal_migrate`, `ipc_fault`, `ipc_syscall`, `obj_syscall`, `copy_from_user`, `console_putc`, `thread_exit`, `sched_switch`, `sched_block`, `user_leave`, `portal_mret`, `user_fault` · **La usa:** `isr.S`.

#### SYS_WRITE (1)
Argumentos: `rdi` = puntero de usuario, `rsi` = longitud. Usa un `buf[128]` en la pila del kernel; si `n > 128` o `copy_from_user` falla, `rax = -14` (-EFAULT) y sale del `switch`. Si no, imprime cada byte con `console_putc` y, si hay captura activa y hay lugar, lo agrega a `cap_buf`. Devuelve `rax = n`. (Prueba: `prog_badptr` espera tres -14.)
#### SYS_EXIT (2)
Argumento: `rdi` = código. Con planificador activo: `thread_exit()` y `return sched_switch(tf)` (el marco del hilo se descarta). Sin planificador: `user_leave(rdi & 0xFFFF)` (no vuelve; `user_enter` retorna ese código a `user_run_cfg`).
#### SYS_YIELD (5)
`rax = 0`; si `!sched_active` (modo `user_run`, p. ej. el autotest de `main.c`: ahí `sched_current` aún no es un hilo) hace `break` hacia el final común y no hace nada más; si hay planificador, `return sched_switch(tf)` (cede el slice). Corregido: antes no comprobaba `sched_active` y `sched_switch` desreferenciaba un hilo inexistente en anillo 0. Mutante `MUT_NOSCHED_YIELD`: omite la comprobación `!sched_active` y restaura ese defecto (falta de página en anillo 0 al ceder sin planificador).
#### SYS_SLEEP (6)
Argumento: `rdi` = ticks. Si `!sched_active`: `rax = ENOSYS_` (-38) y `break` al final común (no hay hilo que dormir; corregido: antes desreferenciaba `sched_current` inexistente, falta de página en anillo 0). Si no: `sched_block(sched_current, sched_ticks + rdi)`, `rax = 0`, `return sched_switch(tf)`.
#### SYS_NOP (3)
`rax = 0`. Sigue al final común (saneo de rflags, canonicalidad).
#### SYS_MRET (4)
`portal_mret(tf)`: regresa de una migración de portal. Fuera de un portal (guest o sin dispatcher) el resultado es `-1` (-EPERM) según `portal.c:124`; la usan los programas `prog_mretdirect`.
#### default
Cualquier otro número: `rax = ENOSYS_` (-38).

### `user_fault`
`void user_fault(struct trapframe *tf)`  ·  `syscall.c:159`

**Qué hace:** si `tf->vec == 14` lee CR2; imprime `"user fault: vec ... err=... rip=... cr2=... -> program ended"` y llama `user_leave(USER_FAULT(vec))`, con el caso especial `vec == 0x80` (la syscall desde `syscall_dispatch`, rip no canónico) convertido a `USER_FAULT(13)`. No vuelve.
**Parámetros:** `tf` — marco del anillo 3.
**Estado que toca:** consola; termina la ejecución de `user_enter`.
**Precondiciones e invariantes:** anillo 3 nunca provoca pánico del kernel: la excepción termina el programa. `user_leave` retoma `user_enter`, así que sirve solo en el modo `user_run`; con planificador activo `trap_dispatch` solo llama a `user_fault` (`idt.c:105`) si `!sched_active` o el hilo actual es de kernel (si no, mata solo al hilo con `thread_exit`); `portal.c:130` la llama con `vec = 0x80` desde `portal_mret`.
**Usa:** `kprintf`, `user_leave` · **La usan:** `syscall_dispatch`, `idt.c:105`, `portal.c:130`.

### `user_run_cfg`
`uint64_t user_run_cfg(const struct run_cfg *c)`  ·  `syscall.c:174`

**Qué hace:** reserva con `boot_alloc` una página de código y otra de pila; `KASSERT(code_end - code_start <= 4096)` y copia el código byte a byte. `uas_init(&cur_as)`; mapea `code_va` R+X (nunca W) y `USER_STACK_VA` R+W (NX). Si `bench_pages`, reserva esas páginas, las mapea R+W en `BENCH_VA + p*4096` y devuelve su puntero del kernel en `*c->bench`. Fija `cur_thread.as = &cur_as`, `portal = NULL`, `depth = 0`. Si hay dispatcher (`disp_start != NULL`): copia el código a una página, reserva pila y página de registros, `uas_init(&disp_as)`, copia en `disp_as` la entrada PML4 que cubre `code_va` (la memoria del guest queda alias en el dispatcher), mapea código R+X en `DISP_BASE`, pila R+W en `DISP_STACK_VA` y regs R+W en `REGS_VA`, y arma `cur_portal` (`p_entry = DISP_BASE`, `p_as = &disp_as`) con `cur_thread.portal = &cur_portal` y `cur_thread.regs = regs`. Construye un `trapframe` en cero con `rip = code_va + entry_off`, `cs = 0x2B`, `ss = 0x23`, `rflags = USER_FLAGS`, `rsp = USER_STACK_VA + 4096 - 8`; `uas_switch(&cur_as)`; `rc = user_enter(&tf)`; al volver, `write_cr3(kernel_cr3)`, anula `portal` y `depth` y devuelve `rc`.
**Parámetros:** `c` — configuración (ver [[x86_64-syscall.h]]).
**Devuelve:** el código de salida (`rdi & 0xFFFF` de `SYS_EXIT`) o `USER_FAULT(vec)`.
**Estado que toca:** `cur_as`, `disp_as`, `cur_portal`, `cur_thread`, memoria de `boot_alloc` (nunca se libera), CR3, `*c->bench`.
**Precondiciones e invariantes:** código y dispatcher caben en una página; no reentrante (estáticos compartidos); corre antes de que el asignador se congele.
**Usa:** `boot_alloc`, `uas_init`, `uas_map`, `uas_switch`, `user_enter`, `write_cr3` · **La usan:** `user_run`, `test_portal.c`.

### `user_run`
`uint64_t user_run(const uint8_t *code_start, const uint8_t *code_end, uint64_t code_va, uint64_t entry_off)`  ·  `syscall.c:231`

**Qué hace:** arma un `run_cfg` solo con los cuatro campos del guest (sin dispatcher ni bench) y llama `user_run_cfg`.
**Devuelve:** lo mismo que `user_run_cfg`. **Usa:** `user_run_cfg` · **La usa:** `user_selftest` en `main.c:105`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
