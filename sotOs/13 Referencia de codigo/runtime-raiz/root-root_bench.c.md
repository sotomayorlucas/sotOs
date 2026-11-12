---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/root/root_bench.c
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# root/root_bench.c

**Propósito del archivo:** micro-benchmark del costo de una syscall de invitado, medido de tres maneras en un solo arranque (misma imagen en QEMU/KVM y en hardware real). Es una tarea raíz alternativa (se enlaza con [[root-start.S]] y [[root-root.ld]] con `tools/build_bench.sh`; la corre `tools/bench_guest_syscall.sh`). Corre en anillo 3. Un hilo "invitado" hace N syscalls por modo, y cada una es una falta (la tarea raíz es el manejador); el invitado mide cada una con `rdtsc`. Las tres respuestas del manejador:
- **A** (original): los registros llegan por el buffer IPC; el manejador responde con `SOT_OBJ_REGS_WRITE` del marco completo y un `Reply` simple.
- **B**: `SOT_REPLY_SYSRET`: un solo `Reply` lleva el resultado (los registros siguen llegando por el buffer IPC).
- **C**: `SOT_REPLY_SYSRET` más `SOT_OBJ_SET_FAULTFRAME`: los registros se escriben en una página que ofrece el manejador.
Cada muestra incluye falta + `Recv` del manejador + respuesta + reanudación. Las unidades son ticks de TSC (no de reloj de núcleo). Imprime min / p50 / p90 / p99 por modo y el sobrecosto de `rdtsc`.

## Estructuras y constantes
- `N` (8192): muestras por modo. `WARM` (1024): iteraciones de calentamiento que no se registran. `NMODE` (3): modos A, B, C.
- `VA(n)`: macro, dirección `0x0000008040000000 + n * 0x1000`: páginas contiguas (de a 4 KiB) en el espacio de la raíz. `VA(0)` es el buffer IPC de la raíz y `VA(1)` la página del marco de falta.
- `res[NMODE][N]` (`volatile uint64_t`): muestras (ticks) escritas por el invitado, leídas al final por la raíz. `calib[N]`: muestras de calibración de `rdtsc`.
- `gstack[8192]`: pila del hilo invitado, alineada a 16.
- Números de syscall "falsos" que el invitado usa para hablar con el manejador: `90+modo` (anuncia que empieza un modo), `40+modo` (la syscall medida, con argumentos 1, 2, 3) y `200` (fin). No son syscalls de verdad: el manejador las recibe como faltas.

## Funciones

### `VA`
`#define VA(n) (0x0000008040000000ULL + (uint64_t)(n) * 0x1000)`  ·  `root/root_bench.c:17`

**Qué hace:** macro con forma de función: dirección virtual de la página número `n` a partir de `0x8040000000`.
**Parámetros:** `n` — índice de página. **Estado que toca:** ninguno. **La usan:** `setup` y `_start_c`.

### `memset`
`void *memset(void *d, int c, size_t n)`  ·  `root/root_bench.c:19`

**Qué hace:** relleno byte a byte, no estándar-optimizado. Existe porque el programa se compila freestanding y el compilador puede emitir llamadas a `memset` (p. ej. al inicializar `struct sot_msg m = { 0 }`).
**Devuelve:** `d`. **Estado que toca:** escribe `n` bytes en `d`.

### `tsc`
`static inline uint64_t tsc(void)`  ·  `root/root_bench.c:26`

**Qué hace:** lee el contador TSC con `lfence; rdtsc; lfence` (las vallas evitan que `rdtsc` se reordene con las instrucciones vecinas) y arma `hi << 32 | lo`.
**Devuelve:** el TSC en ticks. **Estado que toca:** ninguno (clobber de memoria como barrera de compilador).
**La usan:** `guest` y `_start_c` (calibración).

### `putdec`
`static void putdec(uint64_t v)`  ·  `root/root_bench.c:35`

**Qué hace:** imprime `v` en decimal por la consola de depuración: arma los dígitos al revés en un buffer de 21 bytes y los escribe con un único `sot_write`. `v == 0` imprime "0".
**Estado que toca:** consola de depuración. **La usan:** `report`, `setup`, `_start_c`.

### `sort`
`static void sort(uint64_t *a, unsigned n)`  ·  `root/root_bench.c:48`

**Qué hace:** ordena `a[0..n)` ascendente con shell sort (sin recursión ni asignación de memoria).
**Estado que toca:** el arreglo `a`. **La usan:** `_start_c` (calibración y cada modo, para sacar percentiles).

### `report`
`static void report(const char *name, const uint64_t *s, unsigned n)`  ·  `root/root_bench.c:62`

**Qué hace:** imprime `name`, y `min` (`s[0]`), `p50` (`s[n/2]`), `p90` (`s[n*9/10]`), `p99` (`s[n*99/100]`).
**Precondiciones e invariantes:** `s` debe estar ya ordenada (los índices de percentil suponen eso).
**La usan:** `_start_c`.

### `guest`
`static void guest(void)`  ·  `root/root_bench.c:73`

**Qué hace:** es el hilo invitado. Para cada modo 0..2: hace `sot_syscall3(90+modo)` (le avisa al manejador); luego `N + WARM` veces hace `t0 = tsc(); sot_syscall3(40+modo, 1, 2, 3); t1 = tsc();` y, pasada la entrada en calor, guarda `t1 - t0` en `res[modo][i - WARM]`. Al final hace `sot_syscall3(200)` y gira para siempre.
**Estado que toca:** `res`.
**Precondiciones e invariantes:** corre en modo "interceptado" (`SOT_START_INTERCEPT`): cada `syscall` es una falta atendida por la raíz, así que mide el viaje completo.
**La usa:** se lanza con `SOT_OBJ_TCB_START` desde `_start_c`.

### `setup`
`static void setup(uint64_t *ep_recv)`  ·  `root/root_bench.c:93`

**Qué hace:** arma los objetos con 10 llamadas `sot_obj` y valida cada resultado (el primero, `ARENA`, debe ser `> 0`; los demás `== 0`; si no, imprime `bench: setup step N failed` y `sot_exit(1)`). Los pasos: arena de 8 páginas en el slot 50; endpoint en 51; copia con derecho W y badge 9 en 52 (el endpoint de faltas del invitado) y copia R en 53 (la del manejador); TCB en 54; frame en 55 mapeado en `VA(0)` y registrado con `SET_IPCBUF` como buffer IPC de la raíz; otro frame en 56 mapeado en `VA(1)` (el futuro marco de falta, se registra recién al empezar el modo C).
**Parámetros:** `ep_recv` — salida: se escribe 53, el slot de recepción.
**Estado que toca:** el espacio de capacidades y de direcciones de la raíz; crea la `struct sot_msg m` sin uso.
**Usa:** `sot_obj`, `putdec`, `sot_exit` · **La usa:** `_start_c`.

### `_start_c`
`void _start_c(const struct sot_bootinfo *bi)`  ·  `root/root_bench.c:119`

**Qué hace:**
1. `setup`; mide el costo de un par de `tsc` (N veces), ordena, imprime `bench: rdtsc pair: min .. p50 ..`.
2. Lanza el invitado con `TCB_START(54, guest, &gstack[8192-16], prio 10 | endpoint 52 << 8 | INTERCEPT)`; si falla, imprime y sale con 1.
3. La primera syscall llega en el formato "crudo": lee los registros (`REGS_READ`), pone `rg.rip = m.w[1]` (en ese formato la palabra 1 es el `rip`, ya después de la syscall), los reescribe (`REGS_WRITE`, sin cambiar nada; solo fija `rip`), cambia al hilo al formato de marco de falta (el que usa LucAs) con `TCB_FLAGS(54, borrar 0, poner 10)` —bits 2 y 8— y verifica que el bit 8 del resultado quedó puesto (si no: "no fault-frame layout" y sale 1) y responde con `sot_reply` simple.
4. Bucle: `Recv`; si la etiqueta tiene `SOT_FAULT_FRAME` toma `nr = ff[0]`, `rip = ff[15]` de la página `VA(1)`; si no, `nr = m.w[1]` (rax) y `rip = ib->mr[15]` del buffer IPC. Si `nr` está en `90..92`, fija `mode`; en el modo 2 llama `SET_FAULTFRAME(56)` (falla → "SET_FAULTFRAME failed", sale 1) y responde con `SOT_REPLY_SYSRET` (1 palabra, valor 0). Si `nr == 200` sale del bucle. Si no, responde según el modo: **A**: reconstruye un `struct sot_regs` desde el buffer (`rax=0`, `rbx=m.w[2]`, `rcx=rip+2`, `rdx..rbp`, `r8..r10`, `r11=mr[17]`, `r12..r15=mr[11..14]`, `rip=rip+2`, `rsp=mr[16]`, `rflags=mr[17]`; la correspondencia MR↔registro coincide con el orden del marco de falta (`sot_UnknownSyscall_*` de `types.h`: RAX..R15 = MR0..14, FaultIP = 15, SP = 16, FLAGS = 17, Syscall = 18); `mr[10]` (R11) no se usa porque `r11` se reconstruye con `rflags` (`mr[17]`), como hace SYSRET), hace `REGS_WRITE` y un `Reply` con etiqueta 0; **B** y **C**: un solo `Reply` con `SOT_REPLY_SYSRET`.
5. Al terminar imprime `\f` (página nueva en consola de framebuffer), un encabezado, y por cada modo copia las muestras a `tmp`, ordena, imprime con `report` y guarda el p50; imprime cuántas "por mil" más rápido que A son B y C, `bench: done` y `sot_exit(0)`.
**Parámetros:** `bi` — información de arranque; no se usa (`(void)bi`).
**Devuelve:** no retorna.
**Estado que toca:** `res`, `calib`, `gstack`, capacidades 50..56, consola.
**Precondiciones e invariantes:** necesita al menos una arena en `SOT_ROOT_UNTYPED_SLOT`. Los valores de `rip`/rax por layout dependen del kernel (invariantes de `SOT_REPLY_SYSRET` descritos en `abi.h`).
**Usa:** `setup`, `tsc`, `sort`, `report`, `putdec`, `sot_*` · **La usa:** [[root-start.S]].
**Notas:** no hay mutante `-DMUT_*` para este archivo: es medición, no prueba de corrección; el resultado se interpreta con `tools/bench_guest_syscall.sh`. El manejador de `_start_c` imprime lo mismo en todas las corridas y no revisa que `rax` devuelto al invitado sea el esperado (el invitado no verifica el valor).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
