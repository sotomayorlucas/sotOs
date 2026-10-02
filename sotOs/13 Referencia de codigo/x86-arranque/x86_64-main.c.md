---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/main.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/main.c

**Propósito del archivo:** `kmain`, el arranque del BSP en C, y los autotests de arranque (excepciones, paginación W^X, programas hostiles de anillo 3). Corre en anillo 0 desde `long_high` ([[x86_64-entry.S]]) sobre `kboot_stack_top`. El orden importa y se verifica sobre la marcha: consola -> mapa de memoria -> mapa libre -> asignador de arranque -> GDT/IDT/TSS -> autotest de excepciones -> tablas W^X (auditadas antes y después) -> framebuffer -> características de CPU -> TSC -> decisión de ocultar el hipervisor en CPUID ([[x86_64-cpuid.c]]) -> arranque de los AP -> autotests de usuario/portal/planificador/IPC -> frecuencia efectiva del núcleo -> tarea raíz -> `boot_handoff()` que congela el asignador -> reproducción de las mediciones del propio kernel -> segunda medición de frecuencia. Los autotests terminan en `KASSERT` (pánico si fallan).

## Estructuras y constantes

- `QEMU_EXIT_PORT` = `0xF4`: puerto del dispositivo `isa-debug-exit` de QEMU. `outb(0xF4, 0x10)` termina QEMU con estado 33 (`(0x10 << 1) | 1`); `panic` usa `0x11` (estado 35).
- `__kernel_end` (símbolo del enlazador): fin de la imagen (virtual).
- `boot_max_cpus` (`unsigned`, inicial `MAX_CPUS`): tope de CPU pedido con `cpus=N` en la línea de comandos; lo lee `smp_prepare`.
- `boot_proto` (`extern volatile uint32_t`): lo escribe `entry.S`: 1 = PVH, 2 = Multiboot2.
- `prog_*_start/end`: programas de usuario embebidos (`user_prog.S`): `hello`, `peek`, `cli`, `wcode`, `xstack`, `ncrip`, `badptr`, `nosched`, `cpuid` (ver [[x86_64-user_prog.S]] en `x86-cpu-smp`).
- Constantes usadas: `USER_BASE` (`0x10000`), `USER_FAULT(vec)` = `0xFFFF0000 | vec` (resultado de `user_run` cuando el programa tomó una excepción).
- Funciones declaradas aquí y definidas en otro archivo: `serial_init`, `tsc_init`, `portal_selftest`, `mitigate_init`, `sched_selftest`, `root_run(top)`, `ipc_selftest`, `console_replay_bench`, `console_bench_freeze` ([[x86_64-serial.c]]), `cpu_clock_report` ([[x86_64-tsc.c]]), `cpuid_hide_init` ([[x86_64-cpuid.c]]).
- Macros de compilación que cambian el comportamiento: `SELFTEST_SMP` (ejecuta `smp_stress_bsp()` antes del handoff) y `SELFTEST_PANIC` (hace un `boot_alloc` tras el handoff, que debe provocar `KASSERT`: prueba que el asignador quedó congelado).

## Funciones

### `cpu_features`
`static void cpu_features(void)`  ·  `main.c:30`

**Qué hace:** lee `CPUID` y lo imprime. Hoja 0 (máximo y fabricante: `ebx`, `edx`, `ecx` en ese orden forman la cadena de 12 caracteres); hoja 1; hoja 7 subhoja 0 solo si `max >= 7` (si no, `r7[1] = r7[2] = 0`); hoja `0x80000000` (máximo extendido) y, si alcanza, `0x80000001` y `0x80000007` (con `r80[3]`, `r87[3]` puestos en 0 por defecto). Llama a `cpu_enable_protections()` (SMEP/SMAP/UMIP donde existan) y luego imprime dos líneas: `cpu: <vendor>  SMEP=.. SMAP=.. UMIP=..` (bits 20, 21, 11 de CR4, tras habilitarlos) y `cpu: PCID INVPCID FSGSBASE PKU VMX x2APIC RDTSCP TSC-invariant` (bits: hoja 1 ecx 17; hoja 7 ebx 10 y 0; hoja 7 ecx 3; hoja 1 ecx 5 y 21; hoja `0x80000001` edx 27; hoja `0x80000007` edx 8).
**Devuelve:** nada.
**Estado que toca:** CR4 (vía `cpu_enable_protections`), consola.
**Precondiciones:** solo informa; el BSP ya está en modo largo con tablas del kernel.
**Usa:** `cpuid`, `cpu_enable_protections`, `read_cr4`, `kprintf` · **La usa:** `kmain`.
**Notas:** el `%d` recibe valores `uint32_t` (promovidos); no hay efecto práctico.

### `exception_selftest`
`static void exception_selftest(void)`  ·  `main.c:62`

**Qué hace:** comprueba que una excepción llega a `trap_dispatch` y vuelve. `trap_expect(3, 0)` + `int3` (trap: `rip` ya está tras la instrucción); `trap_expect(6, 2)` + `ud2` (falla #UD: salta sus 2 bytes); `trap_expect(-1, 0)` desarma; `KASSERT(trap_expect_hits() == 2)`; imprime «idt: #BP and #UD delivered and returned».
**Escenario/defecto que detecta:** IDT mal cargada, un `isr` sin el marco correcto o `trap_dispatch` que no avanza `rip` (cuelgue o doble falla/pánico), o un número de aciertos distinto de 2.
**Usa:** `trap_expect`, `trap_expect_hits` · **La usa:** `kmain`.

### `paging_selftest`
`static void paging_selftest(void)`  ·  `main.c:74`

**Qué hace:** audita W^X antes y después de instalar las tablas del kernel. `wx_audit(read_cr3(), &boot)` sobre las tablas de arranque e imprime hojas y cuántas son escribibles+ejecutables; `KASSERT(boot.writable_exec > 0)` (las tablas de arranque violan W^X a propósito: prueba que el auditor es capaz de fallar). Llama a `paging_init()` y justo después a `fbcon_init()` (el mapeo de arranque ya no existe: la consola de framebuffer debe pasar a su propio mapeo antes del siguiente `kprintf`); vuelve a auditar `now` y `KASSERT(now.leaves > 0 && now.writable_exec == 0)`.
**Escenario/defecto que detecta:** un auditor ciego (que siempre diga 0) o tablas del kernel con alguna página W+X. Con `SELFTEST_WX_BUG` (`image_flags` devuelve `W` para `.text`) el segundo `KASSERT` debe fallar.
**Usa:** `wx_audit`, `paging_init`, `fbcon_init`, `read_cr3` · **La usa:** `kmain`.

### `user_selftest`
`static void user_selftest(void)`  ·  `main.c:102`

**Qué hace:** corre programas de anillo 3 con `user_run(start, end, base, 0)` y verifica lo que el kernel hizo con cada uno. Primero `hello`: debe terminar con código 42 (salida normal). Luego, cada programa hostil debe ser terminado por el kernel con la excepción correcta y dejar el kernel en pie: `peek` (lee memoria del kernel) -> `USER_FAULT(14)` (#PF); `cli` -> `USER_FAULT(13)` (#GP, instrucción privilegiada); `wcode` (escribe en su página de código R+X) -> #PF; `xstack` (ejecuta su pila) -> #PF; `ncrip` cargado en `0x00007FFFFFFFF000` (su `syscall` queda al final de la página, `rcx` no canónico) -> `USER_FAULT(13)`: SYSRET a un RIP no canónico se rechaza, no se ejecuta; `badptr` (tres `write` con punteros hostiles: dirección del kernel, puntero cuyo final desborda 2^64, longitud absurda) -> código de salida `(uint64_t)-42 & 0xFFFF`, es decir tres `-EFAULT` (-14 x 3); `nosched` (Yield/Sleep antes de que exista el planificador) -> 77. Por último `cpuid` ([[x86_64-user_prog.S]] en `x86-cpu-smp`, lo que ve el `CPUID` de anillo 3): si `cpuid_hide_on` ([[x86_64-cpuid.c]]), exige `KASSERT(rc == 77)` (el programa no vio ni el bit de hipervisor ni «KVMK») e imprime «user: CPUID from ring 3 shows no hypervisor»; si `cpuid_hide_on` es falso no hay `KASSERT` (nada se pudo ocultar: la CPU no soporta CPUID faulting, o `cpuid_raw=1` lo apagó) y solo imprime «user: CPUID from ring 3 is the real one (..)» con «no hypervisor to hide» si `rc == 77` o «the hypervisor is visible: nothing could hide it here» si no.
**Imprime:** «user: hello exited with ..», «user: three hostile syscall pointers -> exit code ..», «user: Yield and Sleep before the scheduler exists are answered, not fatal», «user: CPUID from ring 3 shows no hypervisor» o «user: CPUID from ring 3 is the real one (..)», «user: 5 hostile programs ended by the kernel, 3 hostile pointers refused, none survived».
**Defectos que detectaría:** páginas de usuario con permisos de más (R/W/X), SMEP/SMAP/UMIP sin activar, el kernel aceptando punteros de usuario sin validar (`user_range_ok`/`copy_from_user`), SYSRET con RIP no canónico, o (con `cpuid_hide_on`) un `cpuid_emulate` roto que deje ver el hipervisor real al anillo 3 — el mutante `MUT_CPUID_NOHIDE` ([[x86_64-cpuid.c]]) hace fallar justo este `KASSERT`.
**Usa:** `user_run`, `KASSERT`, `cpuid_hide_on` · **La usa:** `kmain`.

### `cmdline_uint`
`static unsigned cmdline_uint(const char *key, unsigned dflt)`  ·  `main.c:142`

**Qué hace:** busca en `boot_cmdline` una palabra `key=N` y devuelve N. Recorre cada posición `p` de la cadena; si `p` no es el comienzo de la cadena y el carácter anterior no es un espacio, la salta (la clave debe empezar una palabra: `xcpus=3` no coincide con `cpus`). Compara `key` carácter a carácter desde `p`; si `key` se agotó y el siguiente carácter es `=`, lee dígitos decimales (`v = v*10 + d`) mientras `v < 100000` (el valor queda acotado: una cadena larga de dígitos no puede dar la vuelta) y devuelve `v`. Si no hay coincidencia, `dflt`.
**Parámetros:** `key` — nombre sin `=` (ej. `"cpus"`) · `dflt` — valor por omisión.
**Devuelve:** el valor numérico (acotado como arriba); 0 si tras `=` no hay dígitos.
**Estado que toca:** ninguno (lee `boot_cmdline`).
**Notas:** el valor devuelto puede superar 99999 solo por el último dígito (el tope se comprueba antes de cada dígito: máximo 999999). `boot_cmdline` solo se llena con Multiboot2 (ver [[x86_64-memmap.c]]); en PVH queda vacía y siempre se devuelve `dflt`.
**La usa:** `kmain` (`cpus`).

### `kmain`
`void kmain(uint64_t start_info)`  ·  `main.c:165`

**Qué hace:** arranque del BSP. Pasos:
1. `ka` = `v2p(__kernel_end)` redondeado a 4096 (fin físico de la imagen); `proto = boot_proto`.
2. `serial_init()`; imprime «sotkernel F1 x86_64».
3. `memmap_parse(start_info, proto)`; si devuelve distinto de 0: `panic("no usable boot memory map ...")`.
4. `boot_max_cpus = cmdline_uint("cpus", MAX_CPUS)`; si es 0 o mayor que `MAX_CPUS`, vuelve a `MAX_CPUS`.
5. Imprime el protocolo (`multiboot2` o `pvh`) y la línea de comandos; `fbcon_early()` (consola de framebuffer temprana, antes de las tablas propias, si el framebuffer está bajo 4 GiB); `memmap_print()`; `freemap_build(ka)`; lista módulos y rangos libres (marca `(heap)` el elegido). `KASSERT(freemap_heap < freemap_n)`.
6. `top` = fin del rango del heap; `bootalloc_init(base, top)`.
7. Módulos por debajo de 1 MiB (GRUB puede dejarlos en memoria convencional): el kernel nunca mapea ese rango y el trampolín de AP vive allí; se copian al heap con `boot_alloc` (redondeado a página, alineado a 4096) byte a byte bajo el mapeo identidad de arranque, y se actualiza `modules[i].base` con la dirección física nueva (`any2p`).
8. `smp_prepare()` (después de mover los módulos: coloca el trampolín en `0x8000`).
9. `percpu[0].cpu_id = 0`; `cpu_tables_init(&percpu[0])`; `pic_disable()`; `syscall_init()`; `exception_selftest()`; `paging_selftest()` (que llama `paging_init` y, justo después, `fbcon_init()`, que reubica la consola de framebuffer al mapeo sin caché); `cpu_features()`; `tsc_init()`; `cpuid_hide_init(cmdline_uint("cpuid_raw", 0) == 0)` ([[x86_64-cpuid.c]]: decide, antes de que arranque ningún AP, si el anillo 3 verá el hipervisor; los AP siguen esa decisión en `ap_main`); `kernel_cr3 = read_cr3()`; `smp_start()` y `KASSERT(cpus_online == cpus_expected)`; `mitigate_init()`; `user_selftest()`; `portal_selftest()`; `sched_selftest()`; `ipc_selftest()`; `cpu_clock_report("before the root task")` ([[x86_64-tsc.c]]); `console_bench_freeze()` ([[x86_64-serial.c]]: a partir de aquí ya no se guardan más líneas «bench:», porque lo que sigue lo imprime la tarea raíz).
10. Si `nmodules > 0`, `root_run(top)` (arranca la tarea raíz con el resto de memoria).
11. `smp_stress_bsp()` si `SELFTEST_SMP`; `boot_handoff()`: el asignador queda congelado (I: el anillo 0 no asigna nada después; todo objeto posterior sale de un retype sobre un untyped); imprime lo que resta para untypeds; con `SELFTEST_PANIC`, un `boot_alloc(16, 16)` posterior debe fallar con `KASSERT`.
12. `console_replay_bench()` ([[x86_64-serial.c]]: reimprime las líneas «bench:» guardadas, que en un framebuffer con scroll ya desaparecieron de la pantalla); `cpu_clock_report("after the benchmark")` (el reloj al que terminó de correr la tarea raíz, para comparar con el de antes).
13. Imprime «sotkernel: F1 boot ok». Si `proto != 2` (PVH/QEMU): `outb(0xF4, 0x10)` (QEMU sale con estado 33); en Multiboot2 (hardware real) no hay puerto de salida, así que la pantalla queda como está. Termina en bucle `hlt`.
**Parámetros:** `start_info` — dirección física del puntero de arranque (`hvm_start_info` o la información Multiboot2), pasada en `rdi` por `long_high`.
**Devuelve:** no retorna.
**Estado que toca:** `boot_max_cpus`, `percpu[0]`, `modules[]`, `kernel_cr3`, el asignador de arranque, tablas de página, MSR, consola.
**Precondiciones e invariantes:** corre en un solo BSP, con IF = 0 hasta que la planificación lo habilite; tras `boot_handoff()` no se reserva memoria en anillo 0.
**Usa:** todo lo anterior, incluido `cpuid_hide_init`, `cpu_clock_report`, `console_bench_freeze`, `console_replay_bench` · **La usa:** `long_high` ([[x86_64-entry.S]]).
**Notas:** el texto «sotkernel F1 x86_64» aparece antes de cualquier cosa: con framebuffer, se acumula en `console_early` y se reproduce en `fbcon_early` (o en `fbcon_init` si el framebuffer está sobre 4 GiB). `SELFTEST_*` no son mutantes `MUT_*` sino configuraciones de prueba.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
