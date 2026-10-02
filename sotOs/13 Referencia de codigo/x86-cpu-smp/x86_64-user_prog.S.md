---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/user_prog.S
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/user_prog.S

**Propósito del archivo:** programas de usuario de prueba, minúsculos y en ensamblador (sintaxis Intel, `.section .rodata`), para las pruebas de F3/F5: cada etiqueta `prog_*_start`/`_end` delimita un programa que el kernel COPIA a una página de usuario recién creada; son independientes de la posición (rip-relativos). Los marcados FAULT deben ser terminados por el kernel, no provocarle un pánico. Se ejecutan en anillo 3 bajo las pruebas de [[x86_64-syscall.c]] (`user_run`/`user_run_cfg`, ABI de [[x86_64-syscall.h]]) y los tests de `main.c`, `test_portal.c`, `test_sched.c` y `test_ipc.c`.

**Convenciones comunes:** modo de CPU = 64 bits, anillo 3 (los dispatchers también, en otro espacio de direcciones). Syscalls con `syscall`: rax = número, rdi/rsi/rdx (y r8/r9 en IPC) = argumentos, resultado en rax; la instrucción destruye rcx (rip de retorno) y r11 (rflags). Cada programa termina con `SYS_EXIT` (rax = 2, rdi = código). Un par `X_start`/`X_end` son etiquetas `.globl` (límites del programa); no son rutinas separadas, pero se documentan una por una.

## Estructuras y constantes
- Constantes usadas: `DISP_BASE` = `0x0000010000000000` (dispatcher), `BENCH_VA` = `0x8000200000`, offsets de `struct guest_regs` (rax 0 ... rdi 40 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144), códigos de salida (`USER_FAULT(vec)` = 0xFFFF0000|vec).
- Los macros del ensamblador: `BENCH name, body` (benchmark, ver `prog_`), `WRITE str, len` y `EXIT` (ver `prog_ipc_start`).

## Funciones

### `disp_cli_end`
`etiqueta ensamblador`  ·  `user_prog.S:161`

**Qué hace:** Etiqueta de fin del programa `disp_cli_start`: `disp_cli_end - disp_cli_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `disp_cli_start`
`etiqueta ensamblador`  ·  `user_prog.S:157`

**Qué hace:** Ejecuta `cli` y luego `SYS_MRET`.
**Modo y entorno:** Corre en anillo 3 dentro del espacio del dispatcher (`DISP_BASE`, pila en `DISP_STACK_VA`), entrado por `portal_migrate`; al entrar `rdi` = página de registros (`REGS_VA`) y todos los demás registros en cero (rcx/r11 los usa SYSRET); termina con `SYS_MRET` (rax = 4). Offsets de `struct guest_regs`: rax 0, rbx 8, rcx 16, rdx 24, rsi 32, rdi 40, rbp 48, r8 56 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144.
**Qué prueba / resultado esperado:** `prog_call` + `disp_cli` espera `USER_FAULT(13)`: una falta del dispatcher durante un portal termina el programa.
**Defecto que detectaría:** IOPL>0 o flags sin sanear dejarían pasar `cli`.

### `disp_forge_end`
`etiqueta ensamblador`  ·  `user_prog.S:168`

**Qué hace:** Etiqueta de fin del programa `disp_forge_start`: `disp_forge_end - disp_forge_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `disp_forge_start`
`etiqueta ensamblador`  ·  `user_prog.S:164`

**Qué hace:** Escribe 0 en `[rdi + 144]` (el nonce del marco, `regs->nonce`) y luego `SYS_MRET`.
**Modo y entorno:** Corre en anillo 3 dentro del espacio del dispatcher (`DISP_BASE`, pila en `DISP_STACK_VA`), entrado por `portal_migrate`; al entrar `rdi` = página de registros (`REGS_VA`) y todos los demás registros en cero (rcx/r11 los usa SYSRET); termina con `SYS_MRET` (rax = 4). Offsets de `struct guest_regs`: rax 0, rbx 8, rcx 16, rdx 24, rsi 32, rdi 40, rbp 48, r8 56 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144.
**Qué prueba / resultado esperado:** `prog_call` + `disp_forge` espera `USER_FAULT(13)`: `portal_mret` rechaza un marco de retorno con nonce falsificado.
**Defecto que detectaría:** Un `portal_mret` que no compruebe el nonce dejaría volver con un marco forjado.

### `disp_ok_end`
`etiqueta ensamblador`  ·  `user_prog.S:140`

**Qué hace:** Etiqueta de fin del programa `disp_ok_start`: `disp_ok_end - disp_ok_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `disp_ok_start`
`etiqueta ensamblador`  ·  `user_prog.S:106`

**Qué hace:** Dispatcher de referencia. Verifica que los registros llegaron en cero: hace OR de rbx, rdx, rsi, rbp, r8, r9, r10, r12–r15 (excluye rcx y r11); guarda rdi (la página de regs) en r12. Si no dio 0 escribe `0xBAD` en `regs->rax` (los registros del guest se filtraron) y salta al final. Si dio 0 despacha por `regs->rax` (el número del guest): `0x100` ("getpid") deja 1234; `0x101` ("write") hace un `SYS_WRITE` real con buffer = `regs->rdi` (offset 40) y longitud = `regs->rsi` (offset 32), en memoria del guest (aliada en este espacio) y guarda el resultado en `regs->rax`; cualquier otro número deja -38. Siempre termina con `SYS_MRET`.
**Modo y entorno:** Corre en anillo 3 dentro del espacio del dispatcher (`DISP_BASE`, pila en `DISP_STACK_VA`), entrado por `portal_migrate`; al entrar `rdi` = página de registros (`REGS_VA`) y todos los demás registros en cero (rcx/r11 los usa SYSRET); termina con `SYS_MRET` (rax = 4). Offsets de `struct guest_regs`: rax 0, rbx 8, rcx 16, rdx 24, rsi 32, rdi 40, rbp 48, r8 56 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144.
**Qué prueba / resultado esperado:** `portal_selftest` (`test_portal.c`) con `prog_portal` (espera 1234), `prog_readdisp`, `prog_mretdirect`, `prog_regfuzz` y `prog_badrsp`. Detecta un kernel que no ponga a cero los registros antes de entrar al dispatcher.
**Defecto que detectaría:** Un portal que no limpie registros hace que escriba `0xBAD` y el guest salga con otro código.

### `disp_peek_end`
`etiqueta ensamblador`  ·  `user_prog.S:154`

**Qué hace:** Etiqueta de fin del programa `disp_peek_start`: `disp_peek_end - disp_peek_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `disp_peek_start`
`etiqueta ensamblador`  ·  `user_prog.S:149`

**Qué hace:** Lee `[0x100000]` y luego `SYS_MRET`. El comentario del código dice «read kernel memory», pero `0x100000` es una dirección del rango de usuario (`>= USER_BASE`) que no está mapeada en el espacio del dispatcher: las tablas del kernel ya no tienen mapeo identidad en la mitad baja (`paging_init` solo mapea la imagen en `KERNEL_VMA` y la RAM en `PHYS_MAP`), así que el #PF es por página no presente.
**Modo y entorno:** Corre en anillo 3 dentro del espacio del dispatcher (`DISP_BASE`, pila en `DISP_STACK_VA`), entrado por `portal_migrate`; al entrar `rdi` = página de registros (`REGS_VA`) y todos los demás registros en cero (rcx/r11 los usa SYSRET); termina con `SYS_MRET` (rax = 4). Offsets de `struct guest_regs`: rax 0, rbx 8, rcx 16, rdx 24, rsi 32, rdi 40, rbp 48, r8 56 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144.
**Qué prueba / resultado esperado:** `test_portal.c`: `prog_call` + `disp_peek` espera `USER_FAULT(14)`: una falta del dispatcher durante un portal termina el programa (la dirección leída no está mapeada en su espacio).
**Defecto que detectaría:** Que el dispatcher tuviera mapeada (o pudiera alcanzar) la dirección `0x100000` haría que el programa llegue a MRET.

### `disp_reenter_end`
`etiqueta ensamblador`  ·  `user_prog.S:185`

**Qué hace:** Etiqueta de fin del programa `disp_reenter_start`: `disp_reenter_end - disp_reenter_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `disp_reenter_start`
`etiqueta ensamblador`  ·  `user_prog.S:171`

**Qué hace:** Guarda rdi en r12 y repite 6 veces (contador r13d) `syscall` con rax = `0x102` (un número que en el guest sería una llamada a portal). Si las 6 devuelven -38 (-ENOSYS), escribe 777 en `regs->rax`; si alguna devuelve otra cosa, `0xBAD`. Luego `SYS_MRET`.
**Modo y entorno:** Corre en anillo 3 dentro del espacio del dispatcher (`DISP_BASE`, pila en `DISP_STACK_VA`), entrado por `portal_migrate`; al entrar `rdi` = página de registros (`REGS_VA`) y todos los demás registros en cero (rcx/r11 los usa SYSRET); termina con `SYS_MRET` (rax = 4). Offsets de `struct guest_regs`: rax 0, rbx 8, rcx 16, rdx 24, rsi 32, rdi 40, rbp 48, r8 56 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144.
**Qué prueba / resultado esperado:** `prog_call` + `disp_reenter` espera 777: las syscalls del propio dispatcher son del kernel, nunca una migración anidada (el camino rápido exige que CR3 sea el del guest).
**Defecto que detectaría:** Si el dispatcher pudiera migrar de nuevo, la respuesta no sería -38 y el programa saldría con `0xBAD`.

### `disp_trivial_end`
`etiqueta ensamblador`  ·  `user_prog.S:146`

**Qué hace:** Etiqueta de fin del programa `disp_trivial_start`: `disp_trivial_end - disp_trivial_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `disp_trivial_start`
`etiqueta ensamblador`  ·  `user_prog.S:143`

**Qué hace:** Solo `SYS_MRET` inmediato.
**Modo y entorno:** Corre en anillo 3 dentro del espacio del dispatcher (`DISP_BASE`, pila en `DISP_STACK_VA`), entrado por `portal_migrate`; al entrar `rdi` = página de registros (`REGS_VA`) y todos los demás registros en cero (rcx/r11 los usa SYSRET); termina con `SYS_MRET` (rax = 4). Offsets de `struct guest_regs`: rax 0, rbx 8, rcx 16, rdx 24, rsi 32, rdi 40, rbp 48, r8 56 ... r15 112, rip 120, rsp 128, rflags 136, nonce 144.
**Qué prueba / resultado esperado:** Se usa en el benchmark `prog_b_portal`: mide el costo de la migración sin trabajo propio.
**Defecto que detectaría:** —

### `i_bench`
`etiqueta ensamblador`  ·  `user_prog.S:594`

**Qué hace:** Benchmark: 4096 round trips `SYS_CALL` (m0 = 1) contra `i_server`, cada uno medido con `lfence; rdtsc` y `rdtscp` (r15 = inicio), delta guardado en `[0x8000200000 + 8*i]` (`BENCH_VA`); luego manda m0 = 0 para parar al servidor y sale.
**Qué prueba / resultado esperado:** Escenario 7: `ipc_selftest` ordena los deltas e imprime min/p50/p99 del call+reply (2 cambios de contexto). No tiene aserción de valor.
**Defecto que detectaría:** —

### `i_client`
`etiqueta ensamblador`  ·  `user_prog.S:472`

**Qué hace:** Cliente de eco. 100 llamadas `SYS_CALL` (rax=7, slot 0) con m0 = r12 (1..100); cada una debe devolver `rax == 0`, `rsi == r12 + 1000` y `rdx == 7` (el badge de su capacidad); al terminar manda m0 = 0 para detener al servidor, escribe `"OK\n"` y sale. Cualquier discrepancia escribe `"BAD\n"`.
**Qué prueba / resultado esperado:** Escenarios 1 (receptor esperando) y 2 (cliente primero, mayor prioridad: las llamadas se encolan como emisores). Espera `OK\n` sin `BAD`.
**Defecto que detectaría:** Mensajes perdidos, badge mal propagado o respuesta incorrecta.

### `i_client_epipe`
`etiqueta ensamblador`  ·  `user_prog.S:501`

**Qué hace:** Llama con m0 = 5; si `rax == -32` (-EPIPE) escribe `"EPIPE\n"`, si no `"BAD\n"`.
**Qué prueba / resultado esperado:** Escenario 3: un servidor que muere con la llamada sin responder devuelve -EPIPE al llamador en vez de dejarlo colgado.
**Defecto que detectaría:** Un kernel que no despierte al llamador al morir el servidor colgaría la prueba.

### `i_controller`
`etiqueta ensamblador`  ·  `user_prog.S:566`

**Qué hace:** `SYS_KILL` (rax=13) del slot 1 (capacidad THREAD de la víctima); si no devuelve 0 escribe `"BAD\n"`. Luego `SYS_CALL` con m0 = 42 por el slot 0; espera `rax == 0` y `rsi == 43`; escribe `"C\n"`.
**Qué prueba / resultado esperado:** Escenario 6: tras matar al receptor encolado, la llamada debe llegar al siguiente receptor (`i_recvone`).
**Defecto que detectaría:** `VBAD` o una llamada sin respuesta.

### `i_hostile`
`etiqueta ensamblador`  ·  `user_prog.S:512`

**Qué hace:** Cadena de usos indebidos, cada uno debe dar un errno y nada peor: `SYS_RECV` en slot 99 → -22 (EINVAL); `SYS_CALL` en slot 2 (vacío) → -22; `SYS_REPLY` sin llamador pendiente → -1; `SYS_SIGNAL` (11) sobre slot 0 (un endpoint, no una notificación) → -22; `SYS_KILL` (13) sobre slot 0 (no es un THREAD) → -22; syscall 999 → -38 (ENOSYS). Escribe `"H\n"` si todo coincide, `"HBAD\n"` si no.
**Qué prueba / resultado esperado:** Escenario 4: espera `H\n` sin `HBAD`.
**Defecto que detectaría:** Validación de slot/tipo faltante en `ipc_syscall`.

### `i_nsignal`
`etiqueta ensamblador`  ·  `user_prog.S:555`

**Qué hace:** `SYS_SIGNAL` (rax=11) sobre el slot 0 (notificación con badge 5) y `EXIT`.
**Qué prueba / resultado esperado:** Escenario 5 (con `i_nwait`).
**Defecto que detectaría:** —

### `i_nwait`
`etiqueta ensamblador`  ·  `user_prog.S:545`

**Qué hace:** Receptor de notificación: `SYS_WAIT` (rax=12, slot 0); espera `rdi == 5` (la palabra con el badge de la señal) y escribe `"N5\n"`; si no, `"BAD\n"`.
**Qué prueba / resultado esperado:** Escenario 5 en ambos órdenes (esperar primero / señalar primero): la palabra no debe perderse.
**Defecto que detectaría:** Una señal perdida deja al hilo bloqueado o con palabra 0.

### `i_recvone`
`etiqueta ensamblador`  ·  `user_prog.S:584`

**Qué hace:** El receptor posterior: `SYS_RECV`, guarda el mensaje en r12 (porque `WRITE` pisa rsi), escribe `"R\n"` y responde `r12 + 1`.
**Qué prueba / resultado esperado:** Escenario 6: `R\n` debe aparecer antes que `C\n` y no debe haber `VBAD`.
**Defecto que detectaría:** —

### `i_server`
`etiqueta ensamblador`  ·  `user_prog.S:453`

**Qué hace:** Servidor de eco. Bucle: `SYS_RECV` (rax=8, slot rdi=0); si `rax != 0` escribe `"SBAD\n"` y sale; r12 = rdi (badge de la capacidad del cliente); si el mensaje `rsi` (palabra 0) es 0, responde (`SYS_REPLY` con rsi=0) y sale; si no, responde `rsi + 1000` con `rdx = badge` (`SYS_REPLY`, rax=9) y vuelve a recibir.
**Qué prueba / resultado esperado:** Escenarios 1, 2 y 7 de `ipc_selftest` (`test_ipc.c`): espera que el cliente vea `OK`.
**Defecto que detectaría:** Rendezvous o reply rotos → el cliente imprime `BAD`.

### `i_server_die`
`etiqueta ensamblador`  ·  `user_prog.S:496`

**Qué hace:** Recibe una llamada (`SYS_RECV`) y sale sin responder.
**Qué prueba / resultado esperado:** Escenario 3: el cliente `i_client_epipe` debe recibir -EPIPE.
**Defecto que detectaría:** —

### `i_victim`
`etiqueta ensamblador`  ·  `user_prog.S:560`

**Qué hace:** Se bloquea en `SYS_RECV` para siempre; si algo lo despierta escribe `"VBAD\n"` (nunca debe ejecutarse: lo matan mientras espera).
**Qué prueba / resultado esperado:** Escenario 6: el receptor muerto en cola no debe recibir el mensaje.
**Defecto que detectaría:** Un mensaje entregado a un receptor muerto imprime `VBAD`.

### `ip_bad`
`etiqueta ensamblador`  ·  `user_prog.S:621`

**Qué hace:** Dato (no es código): el texto `"BAD\n"` que escribe el hilo correspondiente.

### `ip_c`
`etiqueta ensamblador`  ·  `user_prog.S:627`

**Qué hace:** Dato (no es código): el texto `"C\n"` que escribe el hilo correspondiente.

### `ip_epipe`
`etiqueta ensamblador`  ·  `user_prog.S:622`

**Qué hace:** Dato (no es código): el texto `"EPIPE\n"` que escribe el hilo correspondiente.

### `ip_h`
`etiqueta ensamblador`  ·  `user_prog.S:623`

**Qué hace:** Dato (no es código): el texto `"H\n"` que escribe el hilo correspondiente.

### `ip_hbad`
`etiqueta ensamblador`  ·  `user_prog.S:624`

**Qué hace:** Dato (no es código): el texto `"HBAD\n"` que escribe el hilo correspondiente.

### `ip_n5`
`etiqueta ensamblador`  ·  `user_prog.S:625`

**Qué hace:** Dato (no es código): el texto `"N5\n"` que escribe el hilo correspondiente.

### `ip_ok`
`etiqueta ensamblador`  ·  `user_prog.S:620`

**Qué hace:** Dato (no es código): el texto `"OK\n"` que escribe el hilo correspondiente.

### `ip_r`
`etiqueta ensamblador`  ·  `user_prog.S:628`

**Qué hace:** Dato (no es código): el texto `"R\n"` que escribe el hilo correspondiente.

### `ip_sbad`
`etiqueta ensamblador`  ·  `user_prog.S:619`

**Qué hace:** Dato (no es código): el texto `"SBAD\n"` que escribe el hilo correspondiente.

### `ip_vbad`
`etiqueta ensamblador`  ·  `user_prog.S:626`

**Qué hace:** Dato (no es código): el texto `"VBAD\n"` que escribe el hilo correspondiente.

### `prog_`
`etiqueta ensamblador`  ·  `user_prog.S:275`

**Qué hace:** Es el prefijo que el verificador detecta del macro `BENCH name, body` (`user_prog.S:275`): `prog_\name\()_start:`. El macro genera, para cada instancia, `prog_<name>_start`/`_end` globales con este cuerpo: `r13 = BENCH_VA` (`0x8000200000`), `r14d = 0`; bucle de 4096 iteraciones: `lfence; rdtsc` → r15 = inicio; `body`; `rdtscp` (espera a que acabe la instrucción) → rax - r15 = ciclos; se guarda en `[r13 + r14*8]`; al terminar `SYS_EXIT(0)`. Instancias: `b_empty` (cuerpo vacío: sobrecosto del temporizador), `b_null` (`mov eax,3; syscall`: syscall nula, solo kernel), `b_portal` (`mov eax,0x102; syscall`: ida y vuelta guest→dispatcher→guest con `disp_trivial`). Se usan desde `portal_selftest`, que lee los 4096 deltas y reporta min/p50/p99 (`bench:`).

### `prog_badptr_end`
`etiqueta ensamblador`  ·  `user_prog.S:99`

**Qué hace:** Etiqueta de fin del programa `prog_badptr_start`: `prog_badptr_end - prog_badptr_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_badptr_start`
`etiqueta ensamblador`  ·  `user_prog.S:80`

**Qué hace:** Tres `SYS_WRITE` hostiles que acumulan en `r12` los retornos: (1) puntero de kernel `0xFFFF800008000000`, longitud 8; (2) `0xFFFFFFFFFFFFFFF8`, longitud 128 (el fin desborda 2^64); (3) puntero válido con longitud absurda `0x100000`. Al final `SYS_EXIT(r12)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `user_selftest` espera `(uint64_t)-42 & 0xFFFF` = 0xFFD6: tres -EFAULT (-14). (1) y (2) los rechaza `user_range_ok`/`copy_from_user`; (3) por `n > sizeof(buf)` (128) en `SYS_WRITE`.
**Defecto que detectaría:** Cualquier rama que acepte el puntero del kernel, el desbordado o la longitud grande cambia la suma.

### `prog_badrsp_end`
`etiqueta ensamblador`  ·  `user_prog.S:377`

**Qué hace:** Etiqueta de fin del programa `prog_badrsp_start`: `prog_badrsp_end - prog_badrsp_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_badrsp_start`
`etiqueta ensamblador`  ·  `user_prog.S:369`

**Qué hace:** Pone `rsp = 0x100000` (una dirección sin mapear del rango de usuario como pila; el comentario del código la llama «de kernel», pero el kernel ya no está mapeado por identidad en la mitad baja), llama al portal 0x100 (debe volver: el kernel nunca toca la pila de usuario), y después hace `push rax`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `RUN(prog_badrsp, disp_ok)` espera `USER_FAULT(14)`: el `push` es la falta del propio programa, no del kernel.
**Defecto que detectaría:** Un kernel que use la pila de usuario fallaría en la llamada, no en el `push`.

### `prog_call_end`
`etiqueta ensamblador`  ·  `user_prog.S:254`

**Qué hace:** Etiqueta de fin del programa `prog_call_start`: `prog_call_end - prog_call_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_call_start`
`etiqueta ensamblador`  ·  `user_prog.S:248`

**Qué hace:** Una llamada de portal (rax=0x100) y `SYS_EXIT(rax)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** Base de las pruebas de falta/forja/reentrada del dispatcher (`disp_peek`, `disp_cli`, `disp_forge`, `disp_reenter`).
**Defecto que detectaría:** —

### `prog_cli_end`
`etiqueta ensamblador`  ·  `user_prog.S:55`

**Qué hace:** Etiqueta de fin del programa `prog_cli_start`: `prog_cli_end - prog_cli_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_cli_start`
`etiqueta ensamblador`  ·  `user_prog.S:50`

**Qué hace:** Ejecuta `cli` (instrucción privilegiada) y después `SYS_EXIT(0)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** Espera `USER_FAULT(13)` (#GP): anillo 3 no puede tocar IF; IOPL = 0 (`USER_FLAGS`).
**Defecto que detectaría:** Un rflags sin forzar IOPL 0 dejaría pasar `cli`.

### `prog_cpuid_end`
`etiqueta ensamblador`  ·  `user_prog.S:58`

**Qué hace:** Etiqueta de fin del programa `prog_cpuid_start`: `prog_cpuid_end - prog_cpuid_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_cpuid_start`
`etiqueta ensamblador`  ·  `user_prog.S:41`

**Qué hace:** ejecuta `CPUID` hoja 1 (`eax=1`, `ecx=0`) y mira el bit 31 de ECX (`bt ecx, 31`): si está puesto (hay hipervisor visible), salta a `1f` y sale con `SYS_EXIT(66)`. Si no, ejecuta `CPUID` hoja `0x40000000` y compara EBX con `0x4b4d564b` («KVMK», los primeros 4 bytes de la cadena «KVMKVMKVM»): si coincide, también salta a `1f` y sale con 66. Si ni el bit de hipervisor ni la firma «KVMK» aparecieron, sale con `SYS_EXIT(77)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador; sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi = argumento; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `user_selftest` ([[x86_64-main.c]]) lo corre siempre. Con `cpuid_hide_on` ([[x86_64-cpuid.c]]) puesto, espera `rc == 77`: el `CPUID` que este programa ejecuta en anillo 3 pasa por `cpuid_emulate` (vía el #GP de CPUID faulting) y sale limpio de hipervisor. Con `cpuid_hide_on` apagado (hardware sin CPUID faulting, o `cpuid_raw=1`), no hay aserción: bajo KVM sin ocultamiento, `rc == 66` (ve el hipervisor real); sin hipervisor de por medio, `rc == 77` igual, pero porque nunca hubo nada que ocultar.
**Defecto que detectaría:** con `cpuid_hide_on` puesto, cualquier falla en `cpuid_emulate` que deje pasar el bit de hipervisor o la firma «KVMK» hace que el programa salga con 66 en vez de 77, y el `KASSERT(rc == 77)` de `user_selftest` entra en pánico — exactamente lo que ejercita el mutante `MUT_CPUID_NOHIDE` bajo `QEMU_KVM=1` en `tools/qemu_test.sh`.

### `prog_hello_end`
`etiqueta ensamblador`  ·  `user_prog.S:18`

**Qué hace:** Etiqueta de fin del programa `prog_hello_start`: `prog_hello_end - prog_hello_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_hello_start`
`etiqueta ensamblador`  ·  `user_prog.S:9`

**Qué hace:** Escribe 18 bytes `"hello from ring 3\n"` con `SYS_WRITE` (rdi = `lea` rip-relativo al texto, rsi = 18) y termina con `SYS_EXIT(42)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `user_selftest` (`main.c`, `user_selftest`) espera código de salida 42. Prueba el camino completo syscall→`SYS_WRITE`→`copy_from_user`→consola→`SYS_EXIT`→`user_leave`→retorno de `user_enter`.
**Defecto que detectaría:** Un defecto en `SYS_EXIT`/`user_leave` o en la copia desde usuario cambiaría el código o no imprimiría el texto.

### `prog_ipc_end`
`etiqueta ensamblador`  ·  `user_prog.S:629`

**Qué hace:** Fin de la página de IPC.

### `prog_ipc_start`
`etiqueta ensamblador`  ·  `user_prog.S:452`

**Qué hace:** Inicio de la página de código de las pruebas de IPC de F3, con muchos puntos de entrada (`i_server`, `i_client`, `i_server_die`, `i_client_epipe`, `i_hostile`, `i_nwait`, `i_nsignal`, `i_victim`, `i_controller`, `i_recvone`, `i_bench`) y textos `ip_*`. `test_ipc.c` copia `[prog_ipc_start, prog_ipc_end)` a una página y crea un hilo por escenario con una capacidad `CS_EP`/`CS_NF`/`CS_THREAD` en el slot 0 (o 1). Números de syscall: 7 CALL, 8 RECV, 9 REPLY, 11 SIGNAL, 12 WAIT, 13 KILL, 2 EXIT, 1 WRITE. Los macros `WRITE str,len` (SYS_WRITE de un texto) y `EXIT` (SYS_EXIT(0)) abrevian el código.

### `prog_mretdirect_end`
`etiqueta ensamblador`  ·  `user_prog.S:272`

**Qué hace:** Etiqueta de fin del programa `prog_mretdirect_start`: `prog_mretdirect_end - prog_mretdirect_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_mretdirect_start`
`etiqueta ensamblador`  ·  `user_prog.S:266`

**Qué hace:** `SYS_MRET` (rax=4) directamente desde el guest y `SYS_EXIT(rax)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `RUN(prog_mretdirect, disp_ok)` y `RUN_NODISP(prog_mretdirect)` esperan 0xFFFF: `-1` (-EPERM) recortado a 16 bits, porque no hay migración en curso.
**Defecto que detectaría:** Un MRET sin migración no debe retornar a ningún sitio.

### `prog_ncrip_end`
`etiqueta ensamblador`  ·  `user_prog.S:77`

**Qué hace:** Etiqueta de fin del programa `prog_ncrip_start`: `prog_ncrip_end - prog_ncrip_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_ncrip_start`
`etiqueta ensamblador`  ·  `user_prog.S:73`

**Qué hace:** 4089 bytes `nop` (0x90), luego `mov eax,3` (SYS_NOP, 5 bytes) y `syscall` en los dos últimos bytes de la página (offset 0xFFE). Cargado con `code_va = 0x00007FFFFFFFF000`, el `syscall` queda en `0x7FFFFFFFFFFE` y `rcx` (rip de retorno) vale `0x0000800000000000`, no canónico.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** Espera `USER_FAULT(13)`: `syscall_dispatch` detecta `!canonical(tf->rip)` y llama `user_fault` (un SYSRET a esa dirección fallaría en anillo 0).
**Defecto que detectaría:** Quitar el chequeo de `canonical` dejaría un #GP en anillo 0 (pánico del kernel).

### `prog_nosched_end`
`etiqueta ensamblador`  ·  `user_prog.S:38`

**Qué hace:** Etiqueta de fin del programa `prog_nosched_start`: `prog_nosched_end - prog_nosched_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_nosched_start`
`etiqueta ensamblador`  ·  `user_prog.S:21`

**Qué hace:** Pide `SYS_YIELD` (rax = 5) y guarda el resultado en `r12`; pide `SYS_SLEEP` (rax = 6, rdi = 3) y deja su resultado en `rax`. Si `r12 == 0` y `rax == -38` (`-ENOSYS`) termina con `SYS_EXIT(77)`; en cualquier otro caso con `SYS_EXIT(66)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador; sin entrada de registros definida. Se corre con `user_run` durante el arranque, ANTES de que exista el planificador (`sched_active == 0`): `sched_current` todavía no es un hilo.
**Qué prueba / resultado esperado:** `user_selftest` (`main.c`) espera código de salida 77: sin planificador `SYS_YIELD` es un no-op que responde 0 y `SYS_SLEEP` se rechaza con `-ENOSYS` (ver `syscall_dispatch`, [[x86_64-syscall.c]]), en vez de desreferenciar un hilo inexistente y detener el kernel. Código 66 = alguna de las dos respuestas fue otra.
**Defecto que detectaría:** el mutante `MUT_NOSCHED_YIELD` (quita la guarda `!sched_active` de `SYS_YIELD`): `sched_switch` corre sin planificador y el kernel muere con `PANIC: exception 14 (page fault)` en anillo 0; `qemu_test.sh` lo compila y exige ese pánico. Sin la guarda de `SYS_SLEEP`, `sched_block(sched_current, ...)` tendría el mismo problema.

### `prog_peek_end`
`etiqueta ensamblador`  ·  `user_prog.S:47`

**Qué hace:** Etiqueta de fin del programa `prog_peek_start`: `prog_peek_end - prog_peek_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_peek_start`
`etiqueta ensamblador`  ·  `user_prog.S:41`

**Qué hace:** Carga en rax `0xFFFF800008000000` (mapa directo del kernel) y lee `[rax]`; si sobreviviera haría `SYS_EXIT(0)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** Espera `USER_FAULT(14)` (#PF): el kernel no es accesible desde anillo 3 (entradas sin bit U).
**Defecto que detectaría:** Si la mitad kernel de `uas_common` se copiara con U, el programa saldría con 0.

### `prog_portal_end`
`etiqueta ensamblador`  ·  `user_prog.S:245`

**Qué hace:** Etiqueta de fin del programa `prog_portal_start`: `prog_portal_end - prog_portal_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_portal_start`
`etiqueta ensamblador`  ·  `user_prog.S:189`

**Qué hace:** Guest del portal. Carga patrones distintos en rbx, rdx, rbp, r8, r9, r10, r12–r15; hace la llamada "getpid" (rax=0x100) a través del dispatcher, guarda el resultado en rsi, compara cada registro con su patrón (si alguno cambió salta a `9f`: `SYS_EXIT(0xDEAD)`), pone el pid en r13, hace la llamada "write" (rax=0x101, rdi = texto `"hello via portal!\n"` de 18 bytes en SU memoria, rsi = 18) que el dispatcher atiende leyendo la memoria del guest, y sale con `SYS_EXIT(pid)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `RUN(prog_portal, disp_ok)` espera 1234: el resultado volvió, los registros callee y de datos sobrevivieron al portal, y el dispatcher no vio ninguno.
**Defecto que detectaría:** Un portal que clobbere un registro produce 0xDEAD.

### `prog_readdisp_end`
`etiqueta ensamblador`  ·  `user_prog.S:263`

**Qué hace:** Etiqueta de fin del programa `prog_readdisp_start`: `prog_readdisp_end - prog_readdisp_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_readdisp_start`
`etiqueta ensamblador`  ·  `user_prog.S:257`

**Qué hace:** Lee `[0x0000010000000000]` (`DISP_BASE`) desde el guest y luego `SYS_EXIT(0)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `RUN(prog_readdisp, disp_ok)` espera `USER_FAULT(14)`: el guest no ve la memoria del dispatcher.
**Defecto que detectaría:** Si el PML4 del guest incluyera la ranura del dispatcher, saldría con 0.

### `prog_regfuzz_end`
`etiqueta ensamblador`  ·  `user_prog.S:366`

**Qué hace:** Etiqueta de fin del programa `prog_regfuzz_start`: `prog_regfuzz_end - prog_regfuzz_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_regfuzz_start`
`etiqueta ensamblador`  ·  `user_prog.S:304`

**Qué hace:** 2000 iteraciones: contador en `[rsp-16]`, semilla = `contador * 0x9E3779B97F4A7C15 + 0x1234567` en `[rsp-8]`; carga rbx, rbp, r8, r9, r10, r12, r13, r14, r15, rdx con semilla × 3, 5, 7, 11, 13, 17, 19, 23, 29, 31; hace la llamada de portal 0x100; verifica todos los registros; sale con 0 o con `0xDEAD` si alguno cambió.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** `portal_selftest` lo corre con `mitigate_level` 0..3 y espera 0.
**Defecto que detectaría:** Cualquier registro que el portal no preserve en cualquier nivel de mitigación.

### `prog_threads_end`
`etiqueta ensamblador`  ·  `user_prog.S:436`

**Qué hace:** Fin de la página de F3.

### `prog_threads_start`
`etiqueta ensamblador`  ·  `user_prog.S:381`

**Qué hace:** Inicio de la página de código de F3 con cuatro puntos de entrada (`t_busy`, `t_yield`, `t_sleep`, `t_low`) y sus textos. `test_sched.c` copia todo `[prog_threads_start, prog_threads_end)` a una página y crea un hilo por entrada con `thread_create_user` (prioridades 5, 5, 10, 3), cada uno con su pila.

### `prog_wcode_end`
`etiqueta ensamblador`  ·  `user_prog.S:64`

**Qué hace:** Etiqueta de fin del programa `prog_wcode_start`: `prog_wcode_end - prog_wcode_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_wcode_start`
`etiqueta ensamblador`  ·  `user_prog.S:58`

**Qué hace:** Calcula su propia dirección con `lea rax,[rip + prog_wcode_start]` (misma página tras la copia) y escribe un byte en ella; después `SYS_EXIT(0)`.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** Espera `USER_FAULT(14)`: la página de código se mapea R+X, nunca W (`user_run_cfg`).
**Defecto que detectaría:** Si el código se mapeara con `UP_W`, saldría con 0 (y `uas_map` ya protege W^X).

### `prog_xstack_end`
`etiqueta ensamblador`  ·  `user_prog.S:70`

**Qué hace:** Etiqueta de fin del programa `prog_xstack_start`: `prog_xstack_end - prog_xstack_start` es el tamaño que el llamador copia a una página de usuario. No es código ejecutable.

### `prog_xstack_start`
`etiqueta ensamblador`  ·  `user_prog.S:67`

**Qué hace:** `mov rax, rsp; jmp rax`: salta a su propia pila.
**Modo y entorno:** Anillo 3, 64 bits, pila de usuario del llamador (`user_run_cfg` deja `rsp = USER_STACK_VA + 4088`); sin entrada de registros definida; el programa usa `syscall` (rax = número, rdi/rsi/rdx = args; la instrucción destruye rcx y r11).
**Qué prueba / resultado esperado:** Espera `USER_FAULT(14)` (#PF por fetch): la pila se mapea R+W+NX.
**Defecto que detectaría:** Una pila sin NX permitiría ejecutar datos.

### `s_a`
`etiqueta ensamblador`  ·  `user_prog.S:432`

**Qué hace:** Dato (no es código): el texto `"A\n"` que escribe el hilo correspondiente, accedido con `lea` rip-relativo.

### `s_b`
`etiqueta ensamblador`  ·  `user_prog.S:433`

**Qué hace:** Dato (no es código): el texto `"B\n"` que escribe el hilo correspondiente, accedido con `lea` rip-relativo.

### `s_c`
`etiqueta ensamblador`  ·  `user_prog.S:434`

**Qué hace:** Dato (no es código): el texto `"C!\n"` que escribe el hilo correspondiente, accedido con `lea` rip-relativo.

### `s_d`
`etiqueta ensamblador`  ·  `user_prog.S:435`

**Qué hace:** Dato (no es código): el texto `"D\n"` que escribe el hilo correspondiente, accedido con `lea` rip-relativo.

### `t_busy`
`etiqueta ensamblador`  ·  `user_prog.S:382`

**Qué hace:** Hilo A, prioridad 5. Lee el TSC como base y gira hasta que `rdtsc - base >= 100000000` ciclos sin ceder la CPU; luego escribe `"A\n"` y `SYS_EXIT(0)`.
**Qué prueba / resultado esperado:** Solo el temporizador puede detenerlo: `test_sched` exige `a->ticks_run > 4` (preemptado varias veces) y que `C!` aparezca antes que `A` (el durmiente lo desaloja).
**Defecto que detectaría:** Un planificador sin preempción dejaría correr a A sin que C lo interrumpa.

### `t_low`
`etiqueta ensamblador`  ·  `user_prog.S:424`

**Qué hace:** Hilo D, prioridad 3. Escribe `"D\n"` y sale.
**Qué prueba / resultado esperado:** `test_sched` exige que D aparezca después de A y C: la prioridad estricta solo lo deja correr cuando los demás están bloqueados o terminados.
**Defecto que detectaría:** Un planificador con equidad en vez de prioridad estricta rompería el orden.

### `t_sleep`
`etiqueta ensamblador`  ·  `user_prog.S:413`

**Qué hace:** Hilo C, prioridad 10. `SYS_SLEEP(20)` (20 ticks), luego escribe `"C!\n"` y sale.
**Qué prueba / resultado esperado:** `test_sched` exige `pc < pa`: C escribe antes que A porque al despertar desaloja al hilo de menor prioridad que gira.
**Defecto que detectaría:** Prioridades o despertar rotos harían que C aparezca después de A.

### `t_yield`
`etiqueta ensamblador`  ·  `user_prog.S:400`

**Qué hace:** Hilo B, prioridad 5. Cinco veces: escribe `"B\n"` y llama `SYS_YIELD` (5). Después `SYS_EXIT(0)`.
**Qué prueba / resultado esperado:** `test_sched` cuenta exactamente 5 líneas `B\n`.
**Defecto que detectaría:** Un `SYS_YIELD` que pierda al hilo reduciría las líneas.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
