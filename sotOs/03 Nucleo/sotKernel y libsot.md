---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotkernel, libsot, migracion]
estado: completo
---

# sotKernel y libsot

**sotKernel** (`sotkernel/core`, ≤10 000 líneas en el núcleo de confianza) es el kernel propio de sotOs: reemplaza a seL4. Los programas lo usan a través de **libsot** (`sotkernel/include/sot/`, cabeceras sin dependencias) y del runtime **sotrt** (`sotkernel/rt`).

> **Sobre "verificado":** no se afirma verificación sin nivel. Cada módulo declara el suyo: **L0** tests y fuzz (con mutantes), **L1** CBMC, **L2** Frama-C.

## El modelo

- **Capacidades, arenas y BKL.** Los planificadores y el IPC corren hoy en **una sola CPU** (las demás CPU se levantan, atienden IPI y se detienen en `hlt`); el BKL y su protocolo de IPI/ack existen y se prueban con el estrés SMP (`smp_stress.c`) y el modelo TLA+, pero **todavía no envuelven las rutas reales del kernel** (ver `sotkernel/docs/tcb-budget.md`). Las operaciones van por una sola entrada (`SOT_SYS_OBJ`): `RETYPE2`, `COPY` (con badge), `CNODE_COPY`, `MAP`/`UNMAP`, `DEVFRAME`, `UT_SPLIT`/`UT_RESET`, `TCB_CONFIGURE`/`RESUME`/`SUSPEND`/`FLAGS`, `REGS_READ`/`WRITE`, `SAVE_CALLER`, `ISSUE` (puertos e IRQ).
- **Presupuestos que no vuelven.** `UT_SPLIT` es permanente; lo que se libera es lo construido (`UT_RESET`).
- **IPC nativo.** Un mensaje es un valor (`sot_msg_t`): palabras 0-2 por registros, el resto y las capacidades por el buffer IPC de cada hilo. Una entrada al kernel por llamada.

## libsot (cabeceras)

| Cabecera | Qué da |
|---|---|
| `slots.h`, `vareserve.h` | slots libres y rangos de direcciones |
| `mem.h` | frames, devframes, `sot_obj_new`, ventanas de lectura (`sot_peek_frame_r`) |
| `proc.h`, `spawn.h`, `cspace.h`, `stack.h`, `elf.h`, `load.h` | crear y lanzar procesos (dos fases: configurar, lanzar) |
| `space.h`, `guest.h` | páginas de un invitado: tabla, memoria, reciclaje con puesta a cero |
| `ipc.h` | mensajes (`sot_msg_*`) |
| `io.h` | puertos, IRQ, consola de depuración |
| `cpio.h` | lector de archivos `newc` |
| `types.h` | tipos, derechos, atributos de mapeo, registros, constantes del marco de fallo |

Todo con pruebas de host bajo ASan/UBSan (`tests/host/libsot`).

## sotrt y sotsys

- **sotrt**: arranque de un programa (pila de arranque, TLS estático del primer hilo, buffer IPC por hilo, constructores, salida).
- **sotsys**: la capa de llamadas de sistema que musl pide (`__sysinfo`): heap estático (brk y mmap anónimo), escritura a consola en trozos de 128 bytes (el kernel descarta lo que pase de eso), salida por el kernel.

## Cómo se construye

Build propio en `cmake/` (`environment.cmake`, `musl.cmake`, `cpio.cmake`). musl y lwIP se compilan desde sus fuentes; el único cambio a musl es el gancho de llamadas (`sotkernel/rt/musl/syscall_arch.h`).

## Estado de la migración (2026-10-01)

| Hito | Estado |
|---|---|
| M1 tipos · M2 IPC | hechos |
| M3 memoria (root, orch, drivers y invitados sobre libsot) | hecho |
| M4 root (partición de memoria y untypeds por su cuenta) | hecho |
| M5 fallos | **hecho:** IPC nativo y bucles de fallos con `sot_msg_t`; la respuesta completa la syscall en **una** entrada (`SOT_REPLY_SYSRET`) y el marco de registros llega en una **página compartida** (`SOT_OBJ_SET_FAULTFRAME`), ver abajo |
| M6 E/S (`sot/io.h`) | hecho |
| M7 limpieza | hecho: borrados `vendor`, `compat`, `kernel/`, `patches/{kernel,seL4,seL4_libs}` y el cmake-tool; build desde cero |

**Verificado en esta rama (`sotkernel/native-api`, publicada en `sotomayorlucas/sotOs`):** barrido de 30 gates con rc=0 sobre el árbol final; `musllibc` (musl v1.2.5) y `lwip` (savannah, mismo SHA) fijados a upstream en `deps.lock`; comentarios de `src/`, `dave/`, build y CI sin seL4 (los ADR, la evidencia y el paper lo conservan como historia).

**Medido en una máquina física una vez** (Core Ultra 7 155H, ver tabla abajo y [[Hardware real]]); falta repetirlo con las líneas de calibración a la vista para separar el efecto de la frecuencia.

## SOT_REPLY_SYSRET (M5)

Un `Reply` con etiqueta `SOT_REPLY_SYSRET` (0x53) y al menos una palabra, a un hilo que espera una falta de syscall en el formato de marco de falta, hace en el kernel: `rax` = palabra 0, `rip` += 2, `rcx`/`r11` reflejan `rip`/`rflags` como SYSRET, y el resto de registros queda como estaba. Sustituye a `WriteRegisters` + `Reply` en el camino rápido de LucAs (`sot_msg_reply_sysret` en `sot/ipc.h`). Cualquier otra etiqueta reanuda al hilo como lo dejó el manejador.

- **Pruebas (L0):** `sotkernel/root/root_main.c` con dos mutantes que deben fallar: `MUT_SYSRET_NO_ADVANCE` y `MUT_SYSRET_ANY_LABEL`; suite `qemu_test.sh` con 40 OK.
- **Medición** (`fastpath-gate`, invitado KVM sobre un Linux real): `getpid` 13 240 → 12 292 ciclos (−7 %), `sched_yield` 12 574 → 11 544 (−8 %).

## Página compartida del marco de falta (M5)

El manejador registra un frame escribible con `SOT_OBJ_SET_FAULTFRAME` (orch lo hace al entrar a `orch_fault_loop`, en `0x6e0000000000`). Cuando le llega una falta de syscall, el kernel escribe las 19 palabras del marco en ese frame (sin copia a espacio de usuario ni buffer IPC) y entrega un mensaje con la etiqueta marcada `SOT_FAULT_FRAME` y longitud 3; `sot__xfer` lo reconstruye como el mensaje de siempre. El kernel guarda solo el id de la capability y la resuelve con su época en cada uso (I5): si la arena del frame muere, o se borra la capability, o pierde el derecho de escritura, el mensaje llega por el buffer IPC. Registrar exige un frame con derecho de escritura.

- **Pruebas (L0):** `root_main.c` (rechazo de frame de solo lectura y de un endpoint, entrega por el frame, muerte de la arena del frame con el guest en espera) con `MUT_FF_NO_WRITE_CHECK` y `MUT_FF_STALE_USE`; suite `qemu_test.sh` con 42 OK; 30 gates en rc=0.
- **Medición con `fastpath-gate`** (ruta completa de LucAs): `sched_yield` 11 544 → ~11 370 ciclos (−1,5 %); `getpid` dentro del ruido.
- **Medición aislada** (`root/root_bench.c`, tres respuestas en un mismo arranque):

| Respuesta | KVM sin aislar | KVM aislado | Laptop física (UEFI) |
|---|---|---|---|
| A. original (`REGS_WRITE` + `Reply`) | 1 713 | 4 110 | 3 822 |
| B. `SOT_REPLY_SYSRET` | 1 471 (−14,1 %) | 3 527 (−14,2 %) | 3 236 (−15,3 %) |
| C. + página compartida | 1 398 (−18,4 %) | 3 365 (−18,1 %) | 3 042 (−20,4 %) |

Mediana de ticks de TSC por syscall de guest (falta + `Recv` + respuesta + reanudación), `root/root_bench.c`. «KVM sin aislar»: 12 corridas fijadas a una CPU, governor `powersave`, turbo activo. «KVM aislado» (`tools/bench_isolated.sh`): 20 corridas, governor `performance`, turbo apagado, rango de medianas entre corridas 4 096..4 254 (≈4 %). «Laptop física»: Core Ultra 7 155H arrancada desde un pendrive (`build/sotk-bench.iso`), una sola corrida, foto de la pantalla. **La mejora relativa es estable en las tres (−14 a −15 % para B, −18 a −20 % para C); las cifras absolutas dependen de la frecuencia del núcleo** (TSC a frecuencia fija: el turbo apagado o un arranque sin gestor de frecuencia cuestan más ticks). Que la física (3 822) quede cerca de la aislada (4 110) es coherente con que arranque sin turbo, pero no está comprobado: faltan las líneas `timer overhead` y `null syscall` de esa máquina.

## Defectos corregidos al documentar

Al escribir la [[Referencia de codigo|referencia de código]] aparecieron defectos reales, ya corregidos con una prueba cada uno (estado completo en [[Hallazgos de la documentación]]): la cola de espera de un endpoint que se agotaba con hilos muertos y paraba el kernel, `thread_set_prio` que duplicaba al hilo en dos colas, `SYS_YIELD`/`SYS_SLEEP` sin planificador (falta de página en anillo 0), `ut_reset` que olvidaba arenas, `TCB_START` que usaba registros viejos, un llamador de `Call` que quedaba colgado si el servidor tomaba otra, y varios en `libsot` y `sotrt`. Cada uno tiene un mutante (el kernel roto a propósito) que `qemu_test.sh` exige detectar; la suite da 60 comprobaciones. Quedan sin arreglar dos del modelo verificado con CBMC (buzón de shootdown lleno, `k_wake_all`) y la fuga de slots de pila en `sot_spawn_configure`.

## Fidelidad: lo que ve un programa

Primer rasgo de engaño a nivel de CPU, pensado para las demos en QEMU/KVM (`core/arch/x86_64/cpuid.c`, ver [[x86_64-cpuid.c]]): bajo KVM el kernel activa **CPUID faulting** y emula `CPUID` para todo el anillo 3. Un programa ya no ve el bit de hipervisor (hoja 1, ECX bit 31) ni «KVMKVMKVM» en la hoja `0x40000000`, que responde como una CPU Intel sin hipervisor. Es lo primero que mira el código que detecta sandboxes. Se prueba con un programa de anillo 3 (`prog_cpuid`) y el mutante `MUT_CPUID_NOHIDE`, bajo KVM (`QEMU_KVM=1`). **El perfil de CPU es por caja** (`lucas_state_t.hide_vm`, conmutado por hilo en el cambio de contexto con `cpuid_switch` y `vtsc_switch`): una caja **NT** se presenta como una máquina **sin hipervisor** (CPUID oculto y reloj virtual), y una caja **Linux** como **la máquina tal cual es**, un invitado KVM, que es lo que dicen su propio `cpuinfo` y su `dmesg`. Mentir en una superficie y decir la verdad en otra es lo que delata, así que cada persona elige una historia y la sostiene entera. Mutante `MUT_CPUID_ALWAYS_HIDE`.

**Reloj virtual** (`vtsc.c`, [[x86_64-vtsc.c]]): los hilos con el flag `SOT_TCB_VTSC` (el que lleva una caja NT, ver el perfil por caja de arriba) tienen `RDTSC`/`RDTSCP` trampeados (`CR4.TSD` por hilo) y reciben un reloj virtual que no avanza mientras trabaja el kernel: el costo de la trampa y del VM exit del `CPUID` se aprende como la menor brecha entre dos emulaciones y se resta. Medido bajo KVM con un hilo del root task: dos `RDTSC` seguidos 24 ticks (reales: 64), `RDTSC`/`CPUID`/`RDTSC` 184 (reales: 10 616). Mutante `MUT_VTSC_NO_COMPENSATE`. **Comprobado con un binario real:** `cpuevade.exe` (un PE de mingw-w64, sin CRT, en `src/test/dave-pe/cpuevade-src/`) corre dentro de daVE y mira exactamente lo que mira una muestra evasiva; por defecto dice `BARE METAL` (bit de hipervisor 0, sin nombre de proveedor, `RDTSC;RDTSC` 24 ticks, `RDTSC;CPUID;RDTSC` 184) y arrancando con `cpuid_raw=1 vtsc_raw=1` dice `VM DETECTED` (bit 1, «KVMKVMKVM», 1 906 ticks). Gate: `tools/dave-cpuevade-gate.sh` (necesita KVM). **Perfil de CPU por celda** (`SOT_CFG_CPUPROF`): cada hilo lleva su `struct sot_cpu_profile` y CPUID contesta desde él — la **firma** (hoja 1 EAX: familia, modelo, stepping) y la **marca** (hojas 0x80000002..4), que es exactamente la línea `model name` de `/proc/cpuinfo`. Hasta acá el kernel escondía el bit de hipervisor pero dejaba pasar el procesador del **anfitrión**: `/proc/cpuinfo` decía «Intel(R) Xeon(R) Gold 6248» y CPUID decía el Core Ultra 7 155H de la máquina de la demo. Una comparación y se cae el relato — la misma clase de delator que era «QEMU» en las cadenas DMI.

Los datos vienen **de arriba**, no de una tabla copiada en el kernel: `src/lucas/cpu_profile.h` los arma desde `hw_identity.h` (personas Linux) y `hw_persona.h` (cajas NT), que son los mismos archivos que alimentan cpuinfo y las tablas SMBIOS. Un hecho, un sitio. Y **esconder el hipervisor y elegir el modelo son dos ejes distintos**: la caja NT esconde, la Linux admite ser el invitado KVM que es, y las dos muestran el procesador que declara su propia persona. Un hilo **sin** perfil no paga nada: CPUID no le falla y ve el del anfitrión. Mutante `MUT_CPUID_HOST_MODEL`.

Comprobado con un binario real: `cpuevade.exe` lee la marca dentro de daVE y ve «Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz», el mismo procesador que dice su tabla SMBIOS; arrancando con `cpuid_raw=1` ve el del anfitrión, que es la prueba de que la marca sale del perfil y no del hardware (`tools/dave-cpuevade-gate.sh`). Del lado Linux, `tools/fidelity-vm-gate.sh` comprueba que el procesador que nombra `/proc/cpuinfo` es el de la identidad (antes lo leía y no lo miraba), y `sandbox_tells.bin` suma una comprobación de coherencia que cruza CPUID con `/proc/cpuinfo` — **esa última está probada contra el host Linux, no observada todavía desde dentro del invitado**.

## Plano de gestión: la flota del lab (Fase 8)

Una persona con rol de operador **lanza tres señuelos de una plantilla con una sola acción y los ve juntos, con su salud, en el panel** (`tools/fleet-live-gate.sh`, VM real, 43 comprobaciones). Es **un solo daemon con N instancias** —cada una con su QEMU, su MAC, sus puertos del pool, su canal de control, su telemetría y su carpeta—, una sola auditoría con hash encadenado que dice quién y de cuál instancia, y la guarda de la Fase 7 aplicada una vez. Las plantillas (`host/templates/`: Alpine, Debian, Fedora y un sensor aislado) las cura un admin en disco: el operador elige *cuál* y *cuántas*, **no** el egreso ni la memoria. La persona de la plantilla llega sola al invitado cuando el canal de escritura está listo. Se puede clonar desde un snapshot (la origen detenida; el clon restaura en su primer arranque) y destruir (admin, repetir el nombre). Hay un instalador de usuario con unidad de systemd y una guía de operación (`docs/operations.md`).

Lo que originó el diseño: **el invitado no arranca con menos de 4 GiB** (medido: con 1 y 2 GiB no), ~2,2 GiB reales cada uno, así que en 15 GiB caben **tres**; una guarda de memoria se niega a arrancar lo que no cabe. Y `KillMode=process` en la unidad: sin él, reiniciar el servicio mataría las VM (probado con systemd de verdad, con un control). libvirt se evaluó sobre el papel (no está instalado): por ahora no; su argumento más fuerte es el confinamiento de QEMU, no la escala.

Los mutantes de la flota (27, más un control) mostraron tres defensas sin prueba; las tres la tienen ahora. Y usar la flota mostró un agujero en la guarda de memoria: lanzar tres señuelos de una vez pasaba las tres comprobaciones (ninguna había tocado todavía su RAM) y dejó el swap lleno; ahora la guarda descuenta lo que las ya arrancadas aún pueden tomar. Y una sesión de atacante de prueba mostró otro agujero, de detección: el evento de lectura de un señuelo (`sot_kind` 12, el que espera la regla «lee credenciales») solo salía para la persona Alpine en el tier 2; Debian, Fedora y SUSE servían sus señuelos en silencio. Corregido —cada persona declara sus señuelos y el camino de lectura le pregunta a la de la sesión— y verificado con una VM real por persona (`tools/canary-personas-gate.sh`; con el código viejo da 12 fallas). De paso apareció que **en la persona SUSE el shell no esperaba a sus hijos** (`sleep 3` volvía al instante y la salida de `cat` llegaba con un comando de retraso): su bash 4.4 pasa el `-1` de `wait4(-1)` en 32 bits y el guest lo leía como el pid 4294967295 y daba `ECHILD`. Corregido truncando los pids del invitado a `pid_t` (32 bits) y cubierto por el mismo gate de los señuelos.Dicho tal cual: **la capacidad es la RAM** (tres señuelos por máquina de 15 GiB); el panel es de **un solo host**; un **clon es el mismo invitado** (mismo hostname), no un señuelo distinto; **no medí si un señuelo alcanza los puertos de los otros por `10.0.2.2`**; y la superficie nueva **no tuvo revisión adversarial independiente**. Detalle y límites: `docs/management-plane.md` §13.

## Plano de gestión: endurecimiento (Fase 7)

El panel exige **TLS 1.3 con certificado de cliente** (mTLS, CA propia del laboratorio) y un **roster** que dice quién es cada huella y con qué rol (`viewer` < `operator` < `admin`, alineados con el catálogo de operaciones; una prueba compara el código con las tablas del documento). Cada entrada de auditoría dice **quién** hizo cada cosa. Otra persona opera con rol de solo lectura sin acceso al host (`tools/mgmt-roles-gate.py`, VM real).

Lo que originó la fase no estaba en el roadmap: **el panel de las Fases 1–6 era alcanzable por el atacante del señuelo.** La red `user` de QEMU hace que `10.0.2.2` sea el `127.0.0.1` del host; con el egreso en `guarded` (el valor por defecto del asistente del operador) un `wget` desde dentro del señuelo devolvió el HTML del panel con su token anti-CSRF. Se midió, no se supuso. Hoy lo único que alcanza ahí es un apretón TLS que termina sin certificado (y queda contado en la auditoría). Pero **todo otro servicio de loopback del host sigue alcanzable** desde el engaño por omisión (OpenSearch, MISP…): lo cierra `[net] restrict = true`, a costa del egreso real. Y el SIEM tenía la contraseña de demostración de `kibanaserver`: ya no (rotada con `securityadmin`, verificada contra el stack real).

Dos revisiones adversariales de agentes sin contexto (una leyendo el código, otra atacando una instancia real) encontraron una alta, cuatro medias y varias bajas, **ninguna crítica**, y todas se corrigieron salvo lo que `docs/management-plane.md` §12.6 dice. **Eso no es el pentest independiente que el roadmap pide, y la fase no está cerrada sin él**; el paquete para quien lo haga está en `docs/pentest/`. Tampoco se probó un Chrome con un certificado instalado de verdad ni un túnel SSH/VPN reales. Detalle y límites: `docs/management-plane.md` §12.

## Plano de gestión: escritura transaccional (Fase 6)

Se puede **cambiar un parámetro del engaño en caliente, revertirlo —desde la API o desde la página— y ver las dos acciones en la auditoría** (`tools/mgmt-write-gate.sh`, VM real, 60 comprobaciones). Los cambios son personalidad (la de las sesiones nuevas), nivel de contención de un proceso del atacante, egreso (`off` o `guarded`, nunca `open`) y escenarios (un conjunto con nombre de cambios que se aplica como **una** transacción, y se guarda como snapshot de la VM).

La escritura **no es un valor por defecto**: existe sólo si el despliegue la pide (`[control] write = true` → fw_cfg `opt/sotos/mgmt_write`). Entonces [[orch]] le da a `mgmtd` un **segundo badge** (`0xA012`) del mismo endpoint; sin él, las operaciones 48–63 vuelven `DENIED` porque el kernel estampa el badge. Cada cambio sigue **validar → aplicar → releer por otra vía → asentar en la auditoría → confirmar**; si la auditoría no puede asentar, se deshace. Un cambio que no se confirma a tiempo se revierte **solo** (*commit confirmed*): un daemon que cae no deja el engaño a medias.

Para que «transacción reversible sobre STOs» no fuera una frase hubo que **hacer real el servidor [[sto]]**: no guardaba datos ni podía deshacer nada, y el WAL de sotfs es *redo-only* y sólo registra archivos. Lucas eligió implementarlo: el STO v4 guarda contenido con versión, instala todo-o-nada y tiene `UNDO` con comparar-y-cambiar por versión; el WAL **persiste** el estado (registro `CONFIG`, que la compactación conserva aparte) y el STO **deshace**. Hay modelo TLA+ (`STOData.tla`: 2 763 877 estados, y con dos defectos reintroducidos TLC encuentra la violación), prueba unitaria contra un modelo de referencia aparte con 9 mutantes, y un motor en C puro (`mgmt_cfg_core`) con 10 mutantes.

Lo que se descubrió: el asistente de armado de sesión deja el egreso en `guarded` (DNS real) si se acepta el valor por defecto; un cliente SSH que muere **no** termina la shell del guest (sigue contando como sesión viva); el WAL de sotfs se inicializa perezosamente, así que el primer registro de configuración fallaba hasta forzar el arranque; y la compactación del WAL habría perdido justo la configuración más vieja.

Dicho tal cual: **lanzar o matar phantom forks no está** (no hay operación de operador que libere las ranuras, y lanzar uno cae en un defecto abierto de la Fase 4); el modelo TLA+ no prueba el C; sólo persona y egreso se persisten; y sin autenticación hasta la Fase 7 los roles sólo se registran. Detalle y límites: `docs/management-plane.md` §11.

## Plano de gestión: el SIEM open source (Fase 4)

El NDJSON de `sothostd` llega a **OpenSearch con Security Analytics** (contenedores en la misma máquina, solo loopback, versiones fijadas) por un shipper de Fluent Bit, con un mapping estricto que **sale del mismo contrato** que valida las líneas. Un detector con dos reglas Sigma propias convierte en hallazgos un **fork fantasma** (un proceso de nivel 2 que hace `fork()`: pid positivo, ningún TCB detrás) y un **sondeo de temporización** (RDTSC repetido de un PE de daVE). Cada regla se prueba con **Zircolite** sobre sesiones grabadas de la VM real y contra un oráculo independiente, y el gate en vivo exige que SIEM, Zircolite y oráculo digan lo mismo.

Lo que se midió, y lo que no era como se esperaba:

- **Latencia evento → hallazgo:** con el detector a 10 s, p50 7,3 s y p95 10,9 s; a 60 s, p50 34,9 s y p95 52,9 s. Es el ciclo del detector más menos de un segundo de shipper e indexado.
- **Security Analytics falla en silencio de tres maneras:** un campo `query` objeto (OCSF lo usa en DNS) cuelga la creación del detector en un bucle de reintentos; un modificador numérico (`|gte`) se acepta y nunca coincide; dos disparadores duplican cada hallazgo. Y reindexar un `_id` repite el hallazgo: con `create` el SIEM queda *efectivamente una vez* aunque la exportación sea «al menos una vez».
- **El kernel tenía un bug que envenenaba la señal de sondeo:** `alloc_tcb` no reiniciaba las cuentas de RDTSC/CPUID, y tras un sondeo real **cada** programa siguiente salía como sondeador. Arreglado, con prueba y mutante en el kernel.
- **El phantom fork se observó por primera vez en un arranque real**, con un fixture nuevo (`fork-synth`).

Dicho tal cual: «toda actividad dentro de un phantom fork» no es observable hoy (solo la creación del fantasma emite evento, y una sesión SSH nunca lo produce); por **Linux** el sondeo no se distingue de un arranque (CPython hace más `CPUID` que el fixture evasivo); la shell del señuelo lee el canario en cada comando, así que no hay regla sobre eso; `kibanaserver` queda con la contraseña de demostración (es un usuario reservado); y tras una sesión SSH los fixtures del operador fallan (abierto). Detalle: `docs/management-plane.md` §9 y `host/siem/README.md`.

## Plano de gestión: del engaño a la inteligencia y la detección (Fase 5)

Un atacante entra por SSH al señuelo, y la cadena completa corre sola: **salta el hallazgo** en Security Analytics, el **IoC y las técnicas de ATT&CK** quedan en **MISP** (como STIX 2.1 validado), sale una **regla Sigma generada** que se carga en el SIEM y cierra el ciclo (si su infraestructura vuelve, salta sin que nadie escriba nada), y **Graph Hunter** muestra el grafo de procedencia. Se midió con tres sesiones de atacante contra la VM real (`tools/intel-live-gate.sh`).

Dos ideas ordenan todo:

- **Comportamiento vs. indicador.** Lo que el atacante *hizo* (salió a una IP, escribió en cron, leyó una credencial, pivoteó) se detecta y se mapea a ATT&CK, pero **no** es un IoC; el IoC es lo que identifica su *infraestructura* y se busca en otra red. Hoy: las IP públicas a las que la sesión intentó llegar.
- **El sensor no inventa.** `sottrace` no emite dominios, líneas de comandos ni hashes: por eso los IoC son sólo IP y las reglas generadas sólo vigilan destinos. Para ir más lejos, el guest tiene que emitir más.

Lo que se midió, y lo que no era como se esperaba:

- **El lazo cerrado funciona:** el atacante vuelve a su IP y la regla **generada** salta sola en 10 s (el ciclo del detector), sólo sobre ese destino; si trae una IP nueva, la **misma** regla se actualiza (mismo id y título) y la IP nueva también dispara. MISP **correlaciona** las sesiones por la IP compartida.
- **Dos trampas silenciosas más:** Security Analytics busca la regla por **título** (un conteo en el título crea una regla nueva por cada IoC), y **MISP bloquea el uuid de todo evento que se borra**, así que reimportar la misma sesión da 403.
- **Cargar una regla no es retroactivo:** el SIEM evalúa lo nuevo; mirar hacia atrás es del grafo de Graph Hunter.

Dicho tal cual: toda IP pública cuenta como IoC (un CDN legítimo quedaría marcado: no hay lista de exclusión) y la escritura de `authorized_keys` no se observa. Detalle y límites en `docs/management-plane.md` §10.

## Plano de gestión: la telemetría en vivo (Fase 3)

Un solo flujo —lo que sottrace escribe por COM2— alimenta a la vez la interfaz web y el SIEM. El daemon del host sigue ese archivo (uno por arranque), valida cada línea contra el contrato, la **sella con su propio reloj** (el `tsc` del invitado queda aparte, como dato), la guarda en SQLite en modo WAL y desde esa única copia la exporta como NDJSON rotado (y a syslog si se pide), la consulta por API y la transmite por WebSocket. Lo que decide cómo es:

- **El mismo evento, con el mismo id, en todas partes.** El desplazamiento del archivo se confirma en la misma transacción que los eventos que produjo, y se publica *después* del commit: matando al daemon a mitad del flujo, la base tiene `seq` 1..N sin huecos ni repetidos, y el WebSocket, la base, el archivo y syslog entregaron exactamente lo mismo. El texto de un evento es idéntico byte a byte en el WebSocket y en el archivo.
- **Nada se arregla en silencio.** Una línea que no cumple el contrato se descarta con su razón y se cuenta; la pérdida del invitado (aviso *Events Lost*), los duplicados y el atraso son métricas Prometheus. El sello se hace por empalme de texto, sin re-serializar, así que el cuerpo del invitado llega intacto.
- **daVE entra por el mismo pipe como personalidad de Windows**: su plano de procedencia (sujeto-predicado-objeto) sale como `sot_kind` 32, y el lanzamiento de procesos de lucAs como 31 (esquema 1.2). El arranque pasa a formar parte de la identidad `(instancia, arranque, uid)`, que cierra la deuda de que los ids se reusaban entre arranques.
- **La interfaz** muestra los eventos en vivo con filtros (personalidad, tipo, conexión), un árbol de procesos que **crece en vivo** (modelado por *encarnaciones*, porque el pid se reutiliza) y la cadena causal; los sondeos RDTSC/CPUID tienen su propio color.

Medido contra la VM real: 602 eventos sin rechazos ni pérdidas; retraso evento→navegador p50 307 ms, p95 821 ms; con el drenaje encendido una carga de 4 sesiones SSH en paralelo tarda ×0,99 (por debajo de lo que el experimento resuelve) y **229 eventos/s se guardan sin perder ninguno**.

Dicho tal cual: **no se alcanzó el techo de COM2** —el límite que apareció es el del propio invitado, que atiende las syscalls de todas las sesiones en un solo hilo—; el camino de pérdida del invitado está probado por unidades pero **nunca se provocó en un arranque real**; el fork sintético («phantom») no se vio en un arranque real; el grafo es SVG propio y **no se reutilizó Graph Hunter**; el roadmap decía «por el canal de control» y se usó COM2 (el canal de control es de solo lectura y de una petición en vuelo); y si el operador apaga el drenaje (`sottrace off`) el host solo lo nota por la ausencia de anclas. Detalle: `docs/management-plane.md` §8.

## Plano de gestión: el canal de control (Fase 2)

El daemon del host habla con el guest por una **UART nueva en COM4 (`0x2E8`)**, separada de COM2 (la telemetría): un canal saturado no puede impedir la orden de parar, y control no es telemetría. Del otro lado la atiende `mgmtd`, un proceso nativo con **tres capacidades y ninguna más**: sus 8 puertos de E/S (estrechados con `SOT_OBJ_IOPORT_MINT`; al arrancar lee 12 puertos ajenos y **el kernel niega los 12**, y el saludo lo anuncia), un endpoint de solo lectura a orch y un endpoint de observador al servidor STO. Detalle, límites y números en `docs/management-plane.md` §7.

Lo que decide cómo es:

- **El protocolo existe tres veces y las tres coinciden a la primera.** CBOR **canónico** (cada valor, una sola codificación) implementado en C (dentro del guest, C puro sin libc), en Rust (el host) y en Python (el generador de vectores, independiente de las dos). Que el formato sea biyectivo permite fuzzear con un invariante fuerte —*decodificar y recodificar devuelve la entrada*— y no solo «no se cayó»: 3,3 millones de ejecuciones, 0 fallas, y el fuzzer encontró un defecto real en los primeros 4 minutos (el constructor escribía siempre `ver = 1`).
- **«Solo lectura» es de forma, no una comparación.** `mgmtd` no tiene una lista de operaciones permitidas: reenvía a orch lo que no conoce, y el despachador de orch tiene cinco ramas de lectura y un `default`. Las operaciones CONTROL de sotabi (reap, política de egreso, promote…) vuelven `DENIED` porque **no hay camino hacia ellas**. Lo que esto no es: el despachador vive dentro de orch, así que la separación ahí es por estructura del código y no por espacio de direcciones. Nivel **L1**.
- **La invisibilidad se probó arrancando la VM dos veces** (con y sin la UART) y comparando lo que ven lucAs (por el SSH señuelo, en dos distros tras el pivote lateral) y daVE (un PE real). Las personas son delgadas —casi ninguna de las rutas de serie existe—, así que la prueba fuerte es la **diferencial**. Y encontró algo que no era del canal: `execve` y `stat` resolvían el nombre contra **todo el binstore**, así que `/bin/sotOs-mgmtd` (y `sotOs-shell`, `sotOs-sto`) hacía aparecer un archivo con tamaño real y, con `execve`, cargaba el ELF nativo como proceso Linux (moría con `rc=139`, distinto del `applet not found` de un nombre inventado). Visto en rojo, arreglado, visto en verde.
- **El costo en tiempo se midió y apareció un defecto del kernel.** Cronometrando con el reloj del host una carga de syscalls dentro de la persona, 6 arranques con el canal contra 6 sin él, el canal costaba **+4,5 %** (≈ 1 µs por syscall). No era el sondeo ni los despertares de `mgmtd`: `schedule()` recorría los 64 bloques de control **en cada cambio de contexto mientras cualquier hilo durmiera**. Guardar una cota del primer despertar lo llevó a **0,989** (p = 0,58), indistinguible, y acelera también el arranque sin canal. Un costo que aparece cuando un hilo duerme es una señal que el guest puede medir.
- **El tiempo es el del host**: dos lecturas de `HEALTH` con 3 s de por medio dieron 3001 ms en el host y 3001 ms en el guest.

Tres decisiones de Lucas (2026-10-03) quedaron implementadas:

- **daVE entra al pipe como una personalidad de Windows.** Cada evento de una celda lleva `device.os.type_id` (el campo estándar de OCSF: 100 Windows, 200 Linux), sellado por sottrace al publicar según el ABI de la celda, no por el emisor. Medido en una VM real: el sondeo CPUID/RDTSC sale con 200 desde una sonda Linux y con 100 desde `cpuevade.exe`, un PE real, y los 355 eventos validan contra el contrato 1.1. Lo que falta: el plano de procedencia propio de daVE sigue sin salir como NDJSON (Fase 3).
- **`console.view` muestra la sotShell**, más simple para una persona y para un agente; hay una vista de texto plano (`/api/v1/console/text`) rotulada `untrusted` porque mezcla lo que eligió el atacante con la salida del sistema.
- **`mgmtd` figura en `sotctl process`**: se anuncia a procd con sesión 0. Probado escribiendo `sotctl process` en la sotShell de una VM real (mismo pid que el canal); el atacante sigue sin verlo (`sotctl` no existe en su shell y su `ps` filtra por sesión).

Dicho tal cual: `OVERLAY`/`ANOMALY`/`TRACE`/`WAL` **no están** (sotabi las rinde como texto con bytes del atacante adentro; hay que escribir lectores estructurados), `mgmtd` no aparece en `sotctl process` (los nativos no están en procd), si orch no sondea `mgmtd` espera (y muere en silencio), y solo se midió el costo de tiempo en la persona Linux (no con un PE de daVE).

## Plano de gestión: el daemon del host (Fase 1)

`host/sothostd/` (Rust + axum, nombre provisional) envuelve la VM por QMP y sirve una consola web en `127.0.0.1`. Cumple el criterio de salida de la Fase 1 —*bootear, ver la consola, resetear y restaurar un snapshot desde el navegador sin abrir una terminal*— y lo prueba tres veces: 88 pruebas contra un QEMU de mentira que habla QMP de verdad, un gate contra la **VM real** (52 comprobaciones) y otro con la **página en un Chrome real** (26).

Lo que decide cómo es:

- **La VM sobrevive al daemon.** QEMU corre en su propio grupo de procesos y el daemon readopta una VM viva al arrancar (pidfile + QMP). Un honeypot que se apaga porque se reinició el panel de control es un tell (R7).
- **Disco = overlay qcow2 por instancia.** QEMU solo hace snapshots sobre qcow2 y `sotfs.img` es raw. Además deja de escribir en la imagen dorada (los gates sí lo hacen), y si la dorada cambió desde que se creó el overlay **se niega a arrancar**: un overlay sobre otra base es un disco inconsistente que no avisa.
- **«Restaurado» se mide, no se lee.** Se guarda con 3 asteriscos en el campo de contraseña del login, se teclean 5 más, se restaura, se teclea 1: dio **4, no 9**, por la API y desde la página.
- **La consola al navegador pasa por una lista blanca.** Lo grave no es OSC 52 sino que, con la entrada habilitada, una consulta del terminal (`CSI c`, `CSI 6n`, `ESC Z`) hace que xterm.js **escriba la respuesta en la consola del operador**: un guest hostil teclea en ella sin que nadie toque nada. El primer filtro lo rompió un test de propiedad (`C2` + `ESC` + `C2` + `9B` dejaba `C2 9B`, un CSI de 8 bits, porque descartar bytes los agrupa); ahora decodifica UTF-8 de verdad. 900 000 flujos aleatorios, cero violaciones.
- **Un servicio en loopback no está a salvo por estar en loopback**: cualquier página que el operador abra puede intentar hablarle. `Host` (DNS rebinding), `Origin`, token anti-CSRF y CSP viven en un solo middleware, para que ninguna ruta nueva se los olvide.

Hallazgos dichos tal cual: el invitado **no atiende el apagado ACPI** (medido: 20 s sin apagarse), así que el único apagado limpio es teclear `poweroff` en la consola, que es `admin`; y **no hay autenticación hasta la Fase 7** —el token viaja en el HTML de `/`, frena a una página ajena pero no a otro usuario del mismo host—. Una de mis pruebas medía mal (657 bytes de «la entrada se filtra» que eran el login terminando de dibujarse): el defecto era de la prueba, y se arregló esperando a que la consola esté quieta.

## Plano de gestión: el contrato (Fase 0)

La hoja de ruta del plano de gestión web y del pipeline hacia un SIEM abierto empieza por fijar tres contratos (eventos, amenaza, operaciones) y el protocolo del canal de control. Están en `docs/management-plane.md`; el de eventos es **ejecutable**: `tools/sottrace_schema.py` genera el JSON Schema (`docs/schemas/sottrace-event-v1.schema.json`) desde una tabla única, la sincroniza con el enum `SG_EV_*` de `event.h` y valida el flujo real, leyendo **bytes** con UTF-8 estricto (los otros chequeos abrían con `errors='replace'`, que esconde justo lo que este contrato existe para atrapar).

Escribirlo destapó tres defectos del flujo, los tres con prueba y mutante:

- **Una línea podía salir cortada a mitad de JSON, y el atacante lo elegía.** El drenaje usaba un buffer de 512 B; cada byte de control en un nombre de archivo se escapa a seis caracteres, así que 63 de ellos pasaban de 900 B y el corte se llevaba el bloque `unmapped` del final: `sot_kind`, `conn_id`, `parent_uid`. Un `touch` con bytes de control le borraba a su propio evento los atributos forenses. Ahora el buffer es de 1024 B, medido contra los 30 tipos × 5 contenidos hostiles (peor caso: 914 B), y el test falla si el peor caso pasa de 960.
- **Un byte `0xFF` en un nombre de archivo producía UTF-8 inválido** dentro de una línea que decía ser JSON. Es un nombre legal en Linux, y los parsers estrictos (Fluent Bit, OpenSearch) lo rechazan o lo mutilan. Ahora una secuencia bien formada pasa tal cual (`café` se lee `café`) y un byte suelto sale como U+FFFD: se pierde su valor, la línea no se rompe.
- **El canal de auditoría no era NDJSON puro, y el ancla de reloj ni siquiera salía por él.** El aviso de pérdida salía como texto plano dentro del flujo, y el ancla del TSC era un `printf` a COM1: medido, **0 anclas en COM2 y 2 en COM1**, así que el consejo de `just sensor` («estampá el archivo de auditoría con `sottrace_ocsf.py`») no podía funcionar. Los dos son ahora eventos JSON (kind 0, un aviso del canal). El intervalo del ancla también salió de una medición: con una cada 3 s eran 49 de 386 líneas (~12% de un canal casi ocioso) sin mejorar el ajuste, porque el TSC es lineal e invariante y lo que lo mejora es la longitud de la línea de base; quedó en ~11 s.

También: `lateral_pivot` sacaba dos claves de fabricante de **primer nivel** (`unmapped_target`, `landed`); se movieron a `unmapped` *antes* de congelar el esquema porque no las leía nadie (se buscó en todo el árbol). `cadence`, que sí leen `agent_classify.py` y `dataset-build.py`, se congeló tal cual. Y el `id` del evento pasó a ser atómico: no se pudo demostrar que orch emita desde un solo hilo.

Lo que el documento deja **sin resolver**, dicho tal cual: no hay campo «personalidad» porque daVE tiene su propio plano de procedencia (más rico que el de sottrace) que nunca sale como NDJSON; la invisibilidad del canal de control no la verifica ningún test; y el drenaje síncrono de COM2 es una señal de tiempo medible por una celda Linux que nadie ha medido.

**La cadena causal.** Hasta acá el evento de sottrace no tenía id propio ni padre: lo único que relacionaba dos eventos era compartir `pid` —que es agrupación, no causa— o `conn_id`, y el orden era por TSC, que **admite empates** (lo dice su propio test). Un consumidor no podía reconstruir «esto pasó por causa de aquello», que es exactamente lo que necesita un grafo de procedencia. Había un contador global para esto, `g_trace_seq`, declarado `unused` con el comentario «no reader yet»: existía y no lo usaba nadie.

Ahora cada evento lleva `id` (global, monótono; el 0 nunca es un id válido, así que `parent == 0` significa «sin padre» sin centinela aparte) y `parent` = **el último evento de la misma conexión**. La conexión es el hilo de la historia de un atacante: se conecta, teclea, lee archivos, se mueve de lado. Por eso la cadena se arma por `conn_id` y no por hilo ni por pid — un `fork` hereda la sesión y sigue siendo la misma conversación. Lo sella `ring_publish`, que es el único punto por donde pasan todos los eventos, y por eso el sello entra en la cadena de integridad.

Dos decisiones que importan. **Solo 8 de los 19 emisores reciben `conn_id`**, así que lo que el atacante *hace* (archivos, syscalls, el canario) saldría sin conexión y la cadena solo tendría los eventos de red; la celda le presta la suya (`cow_session`, que *es* el `conn_id` de su sesión SSH), sincronizada en el despacho de faltas y no en los seis sitios que la asignan —olvidarse de uno significa eventos que pierden su conexión en silencio—. Y la tabla de últimos es de mapeo directo con el `conn_id` guardado en la ranura para **detectar la colisión**: encadenar una conversación a otra sería peor que no encadenar nada, así que cuando dos conexiones caen en la misma ranura la cadena se corta y **se cuenta** (`sottrace_conn_chain_breaks`, impreso en el pie forense solo si no es cero).

Medido en una sesión real con el export encendido (`tools/causal-chain-gate.sh`): **159 enlaces para los 160 eventos de la sesión** —todos menos el primero, que por definición no tiene padre—, cero enlaces cruzando conexiones, y lo encadenado incluye `FS_OPEN`, `FS_READ`, `CANARY_READ`, la cadencia de tipeo y el ciclo de vida. En el escenario del gate de NDJSON, que es consola de operador más knocks TCP, son 3 enlaces de 337 eventos: la cadena es sana igual, pero la **cobertura** solo se ve con una sesión, y por eso el gate nuevo existe aparte. En el export, `metadata.uid` (que es estándar OCSF) y `unmapped.parent_uid` — el padre va en `unmapped` porque OCSF no tiene causalidad evento-a-evento y forzarla en un campo que significa otra cosa describiría mal el dato.

El evento pasó de 96 a 112 bytes. No es gratis: el anillo general son 9×1024 entradas y el forense 9×256, así que cada byte de la cabecera son ~11 KiB de orch.

**El sondeo del entorno ahora deja rastro.** Hasta acá el kernel atrapaba `RDTSC`/`RDTSCP` y `CPUID` y los contestaba **en silencio**: un programa que corre `RDTSC;CPUID;RDTSC` para saber si está en un hipervisor producía tres `#GP` y ni un evento de telemetría. La pregunta más delatora que hace un atacante era la única que no se registraba. Ahora cada hilo lleva su cuenta (`probe_rdtsc`/`probe_cpuid`, leídas por `SOT_OBJ_TCB_PROBES`), orch las muestrea cada 256 faltas y emite `SG_EV_ENV_PROBE`, que sale como hallazgo **OCSF 2004 `sandbox-evasion`** con las dos cuentas crudas en `unmapped`. Los contadores son acumulativos, así que muestrear de a saltos no pierde ninguna pregunta: solo demora el aviso. Mutante `MUT_NO_PROBE_COUNT`, y el gate `tools/sottrace-json-gate.sh` lo prueba de punta a punta — `sandbox-tells` le pregunta al procesador y el hallazgo aparece en el NDJSON.

Asimetría dicha tal cual: `CPUID` se cuenta para **toda** celda (desde el perfil por celda, todas tienen uno), pero `RDTSC` solo para las cajas **NT**, porque sin `CR4.TSD` la instrucción no falla y el kernel no la ve. Trampearla solo para contar le costaría un `#GP` a cada `RDTSC` de una celda Linux y le **cambiaría el tiempo**, que es exactamente lo que no se puede hacer.

Límites, dichos tal cual: bajo TCG (sin CPUID faulting) no se puede ocultar y el kernel lo anuncia; y los **flags y la caché siguen siendo los del anfitrión** (hoja 1 ECX/EDX, hoja 4), así que un programa que cruce el modelo con el juego de flags o con el tamaño de caché ve la diferencia

### Identidad de hardware de la persona Linux

Lo que un programa lee para saber si está en una VM de laboratorio (cadenas DMI, MAC, modelo de CPU, UUID, registro de arranque) vive ahora en un solo archivo, `src/lucas/hw_identity.h`, y todas las superficies lo usan. Antes decía «QEMU / OVMF / `52:54:00` / UUID en ceros», lo primero que mira el código evasivo, y contradecía la CPU que la persona afirma (un Xeon Platinum 8259CL es una pieza solo de Amazon). Ahora es un invitado KVM de VPS cualquiera, con hipervisor presente (`hypervisor` en cpuinfo, «Hypervisor detected: KVM» en dmesg, disco y red virtio) pero sin nombrar a QEMU. Las superficies coinciden entre sí: DMI↔dmesg, MAC↔`/sys/class/net`↔IPv6 link-local (EUI-64), disco↔`/proc/partitions`↔`diskstats`↔`/dev`↔mounts, y la línea de comandos de dmesg↔`/proc/cmdline`. También expone la **tabla SMBIOS** en `/sys/firmware/dmi/tables` (la que lee `dmidecode`) y los buses **PCI** y **virtio**, que antes no existían aunque `/proc/modules` declarara los controladores virtio cargados. Gate: `tools/fidelity-vm-gate.sh` (necesita KVM), que además corre el `dmidecode` **real del anfitrión** sobre los bytes que sirve el guest. **La identidad es una elección de relato, no un dato de la máquina**: cambiarla es editar ese archivo; la MAC del cable es la que pone el lanzador (`-device virtio-net-pci,mac=…`), y en un despliegue real conviene igualarla. **Persona Windows (daVE), parcial:** la política «sandbox limpio» ahora también reescribe, en sitio y sin cambiar el largo del dato, los valores `SystemBiosVersion` e `Identifier` de `HKLM\HARDWARE\DESCRIPTION\System` (antes solo escondía claves de VM); `hwident.exe` (PE de mingw-w64) lo comprueba bajo las tres políticas (`tools/dave-hwident-gate.sh`). También responde la **tabla SMBIOS** por `NtQuerySystemInformation(SystemFirmwareTableInformation, 'RSMB')` —lo que leen `GetSystemFirmwareTable` y WMI— y el identificador del **disco** (`HARDWARE\DEVICEMAP\Scsi`). Y la **placa de red**: `Control\Class\{4d36e972-…}\0000` y `NetworkCards\1`, que en Windows existen siempre y en daVE no existían — y *esa* era la divergencia, no el OUI de QEMU: daVE no implementa `GetAdaptersInfo` ni `\Device\Nsi`, así que la MAC verdadera no se filtraba por ningún sitio porque no había sitio. La política limpia reescribe `DriverDesc`, `Description`, `ProviderName`, `ComponentId` y `NetworkAddress`, y los tres nombres del adaptador concuerdan entre sí: la placa que dice la descripción es la que dice el par VEN/DEV del ID PCI. Las cuatro puertas salen de una sola identidad, `dave/deception/hw_persona.h`, que describe un PC de escritorio común: **no es la identidad de las personas Linux** (un VPS KVM), y cada una es coherente consigo misma. 20 comprobaciones en `tools/dave-hwident-gate.sh`.

Dos límites dichos tal cual: la MAC de la persona es de **administración local** (como la de la persona Linux), no un OUI de Intel, así que quien traduzca OUI→fabricante y lo compare con `DriverDesc` ve la diferencia — cerrarlo es cambiar una línea de `hw_persona.h` con un OUI de Intel de verdad, y aquí no se inventa uno. Y una muestra que llame a `GetAdaptersInfo` no encuentra `iphlpapi`: falta la superficie, no es que mienta.

## Hardware real

El kernel arranca también por **Multiboot2 + UEFI** (GRUB) y escribe en el **framebuffer** de la máquina, sin necesitar puerto serie. `tools/make_baremetal_iso.sh` genera una ISO para un pendrive con el benchmark; los resultados quedan en pantalla. Ensayado en QEMU con OVMF (1 y 4 CPU) leyendo el resultado de una captura de pantalla (`tools/baremetal_boot_test.sh`, parte de `qemu_test.sh`); **probado en una sola máquina física (el benchmark corrió); no en otras**. Procedimiento y límites en [[Hardware real]] (`sotkernel/docs/baremetal.md`).

## CBMC de `k_delete` (L1, dirigido)

El paso inductivo no alcanza el defecto `MUT_DELETE_ORPHANS`: necesita tres capacidades (padre, víctima, hijo) y `MAX_CAPS` debe ser potencia de 2, así que 4, que no terminó en 25 min. `sotkernel/core/cbmc_delete.c` construye la cadena A > B > C con las operaciones reales y borra cualquiera de las tres; el kernel correcto verifica y el mutante se rechaza en segundos (`tools/check_cbmc_delete.sh`, integrado en `check_cbmc.sh`). Cota: esa forma de árbol, no una prueba general. CBMC está en `~/.local/opt/cbmc/usr/bin/cbmc`.

## Segunda placa de red (lwIP)

Con `tools/lwip-egress-apk-demux.sh` (dos virtio-net, egress `on` por `fw_cfg`) el guest hace `apk update` por la segunda placa contra un espejo local de Alpine: `OK: 5525 distinct packages`, `RC=0`, el servidor recibió el `GET`. El tráfico no sale a internet. Los gates `apk-net-*` solo arrancan una placa y con egress apagado, así que no ejercitan este driver. `just sensor` tampoco: usa una sola placa.


Para el detalle función por función de todo `sotkernel/` ver la [[Referencia de codigo|referencia de código]] (y [[Hallazgos de la documentación]]).

Ver [[root]], [[orch]], [[Modelo de capacidades]], [[Gates]].
