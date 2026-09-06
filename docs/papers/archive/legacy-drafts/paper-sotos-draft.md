> **Borrador histórico, conservado para comparación (2026-09-05).** La fuente canónica es [sotos-paper-reconciled.md](paper/sotos-paper-reconciled.md). Sus límites y evidencia prevalecen sobre las afirmaciones desactualizadas de este cuerpo. Véase [la nota de reconciliación](paper/RECONCILIATION.md).

# sotOs: un Host de Engaño con Seguridad por Capacidades sobre seL4 — Fidelidad de ABI Linux y Hospedaje de Wine para Honeypots de Alta Interacción

> **Borrador** — estructura y estilo según el template JAIIO/ES (`Graph_Hunter_JAIIO_ES`).
> Autor: Lucas Sotomayor. Citas en formato autor-año; lista completa en *Referencias*.

**sotOs: A Capability-Secure Deception Host on seL4 — Linux-ABI Fidelity and Wine Hosting for High-Interaction Honeypots**

**Abstract.** High-interaction honeypots maximize deception fidelity by exposing real software, but inherit the full attack surface of the host OS: a compromised decoy can become a pivot. Low-interaction honeypots are safe but trivially fingerprinted. We present *sotOs*, a deception host built on the seL4 formally-verified microkernel that resolves this tension structurally: every decoy workload runs as a capability-confined task ("sotBox") whose only authority is what the orchestrator explicitly grants, while a user-level Linux-ABI supervisor (LUCAS) provides enough fidelity to run *unmodified* Linux binaries — a dynamic musl/glibc loader, 205 dispatch cases (195 distinct handlers), a writable log-structured VFS, futex, AF_UNIX with SCM_RIGHTS fd-passing, and a Wayland compositor. We show the host running stock Alpine `gtk3-demo`, SDL2 and Doom over real Wayland/`wl_shm`, and — as the strongest fidelity result — hosting **Wine** to execute a Windows PE console program end-to-end (PE loader, wineserver IPC, segment ABI, multi-process bootstrap) with **zero host faults**. We characterize precisely the boundary between kernel-level capability (fully closed) and Windows service-stack configuration (the remaining wine-application frontier). The result is a deception host that is simultaneously believable (runs real Linux and Windows software) and containable (capability isolation with a verified TCB).

**Keywords:** honeypot, deception, seL4, microkernel, capability security, Linux ABI, Wine, Wayland, high-interaction.

---

# sotOs: un Host de Engaño con Seguridad por Capacidades sobre seL4 — Fidelidad de ABI Linux y Hospedaje de Wine

**Resumen.** Los honeypots de alta interacción maximizan la fidelidad del engaño exponiendo software real, pero heredan toda la superficie de ataque del sistema operativo anfitrión: un señuelo comprometido puede convertirse en pivote. Los de baja interacción son seguros pero se detectan trivialmente. Presentamos *sotOs*, un host de engaño construido sobre el microkernel formalmente verificado seL4 que resuelve esa tensión de forma estructural: cada carga de trabajo señuelo corre como una tarea confinada por capacidades ("sotBox") cuya única autoridad es la que el orquestador concede explícitamente, mientras un supervisor de ABI Linux en espacio de usuario (LUCAS) aporta la fidelidad necesaria para ejecutar binarios Linux *sin modificar* — un cargador dinámico musl/glibc, 205 llamadas al sistema, un VFS escribible log-structured, futex, AF_UNIX con paso de descriptores vía SCM_RIGHTS y un compositor Wayland. Mostramos el host ejecutando `gtk3-demo` de Alpine sin modificar, SDL2 y Doom sobre Wayland/`wl_shm` real, y —como resultado de fidelidad más fuerte— hospedando **Wine** para ejecutar un programa de consola PE de Windows de extremo a extremo (cargador PE, IPC con wineserver, ABI de segmentos, bootstrap multiproceso) con **cero faults del host**. Caracterizamos con precisión la frontera entre la capacidad a nivel de kernel (completamente cubierta) y la configuración del stack de servicios de Windows (la frontera restante, a nivel de aplicación de Wine). El resultado es un host de engaño simultáneamente creíble (corre software Linux y Windows real) y contenible (aislamiento por capacidades con una TCB verificada).

**Palabras clave:** honeypot, engaño, seL4, microkernel, seguridad por capacidades, ABI Linux, Wine, Wayland, alta interacción.

---

## 1. Introducción

### 1.1 Engaño y honeypots: contexto y necesidad

El engaño defensivo (*cyber deception*) es una disciplina proactiva que siembra activos falsos —credenciales, servicios, hosts— para detectar, demorar y estudiar a un adversario que ya superó el perímetro. Su instrumento clásico es el *honeypot*: un sistema cuyo único propósito legítimo es ser atacado, de modo que cualquier interacción es, por construcción, sospechosa. La señal de un honeypot tiene una relación señal/ruido excepcional comparada con la telemetría de producción, porque no existe tráfico benigno que filtrar.

La utilidad de un honeypot depende de dos propiedades en tensión directa:

1. **Fidelidad.** Cuanto más se parece el señuelo a un sistema real, más tiempo permanece el adversario, más TTPs revela y menos probable es que abandone al detectar el engaño.
2. **Contención.** El señuelo no debe convertirse en un trampolín: el atacante que logra ejecución de código en el honeypot no debe poder pivotar hacia la red real ni escapar del sandbox.

### 1.2 Planteo del problema: fidelidad contra contención

La taxonomía tradicional ubica a los honeypots en un espectro que hace explícita esta tensión:

1. **Baja interacción.** Emulan servicios (un banner SSH, un puerto que responde) sin ejecutar el software real. Son seguros —no hay un SO completo que comprometer— pero un atacante moderadamente capaz los detecta en segundos: la emulación se desvía del comportamiento real en los bordes (errores, *timing*, *fingerprints* de protocolo).
2. **Alta interacción.** Exponen un sistema operativo y software reales (un Linux completo, un servidor real). Son creíbles pero peligrosos: el honeypot es un host real con su superficie de ataque completa. Comprometerlo otorga al adversario un punto de apoyo genuino, y contenerlo exige máquinas virtuales o jaulas cuya TCB (kernel del host, hipervisor, monitor) es ella misma grande y no verificada.

El problema central es que **la fidelidad se ha comprado históricamente con superficie de ataque**: para que el señuelo se comporte como un sistema real hay que correr código real, y correr código real en un SO monolítico significa heredar su modelo de confianza ambiental (un proceso con UID 0, o que explota una falla del kernel, manda). La contención se delega entonces a una capa externa —VM/hipervisor/namespaces— que añade complejidad y cuya corrección no está garantizada.

### 1.3 Propuesta y objetivos

Proponemos invertir la relación: en lugar de añadir contención *sobre* un SO de alta fidelidad, construimos la fidelidad *sobre* una base cuya contención es estructural y mínima. Esa base es **seL4**, un microkernel cuya implementación está formalmente verificada y cuyo modelo de autoridad es estrictamente por capacidades: una tarea no posee más autoridad que las capacidades que le fueron explícitamente entregadas. *sotOs* es un host de engaño construido sobre seL4 en el que cada carga de trabajo señuelo corre como una tarea confinada (un "sotBox") y la fidelidad —correr software Linux (y Windows) sin modificar— la aporta un supervisor de ABI en espacio de usuario, fuera de la TCB del kernel.

Los objetivos específicos son:

1. **Definir una arquitectura de host de engaño sobre seL4** que separe el plano de orquestación/política (el orquestador `orch`), el plano de fidelidad de ABI (el supervisor `LUCAS`) y los señuelos confinados (`sotBoxes`), con la TCB de aislamiento reducida al microkernel verificado.
2. **Implementar un supervisor de ABI Linux** suficientemente completo para ejecutar binarios de Alpine/musl y glibc sin recompilar: cargador dinámico, 205 llamadas al sistema, un VFS escribible, futex, señales, `fork`/`vfork`/`execve`, `mmap`/`MAP_FIXED`, y IPC AF_UNIX con paso de descriptores.
3. **Demostrar fidelidad gráfica de alta interacción**: ejecutar aplicaciones GUI sin modificar (`gtk3-demo` de Alpine, SDL2, Doom) sobre un compositor Wayland real y memoria compartida `wl_shm`.
4. **Demostrar el caso límite de fidelidad: hospedar Wine** para ejecutar un programa PE de consola de Windows de extremo a extremo, ejercitando simultáneamente el cargador PE, la IPC con `wineserver`, la ABI de segmentos (`%fs`/`%gs`, TEB/PEB) y el bootstrap multiproceso, todo con cero faults del host.
5. **Integrar primitivas de engaño** —unidades de persistencia que nunca disparan, dominios y credenciales canario, *functors* silenciados— que sirven mentiras a los sotBoxes Tier-2 sin tocar los secretos reales.
6. **Validar contención y fidelidad** mediante una batería de *gates* automatizados y una campaña de validación adversarial, con el criterio rector de que todo fallo debe ser "a nivel aplicación" (un DLL faltante, un servicio que no arranca) y nunca un fault del host (CapFault, #GP, VMFault).

## 2. Estado del arte

### 2.1 Honeypots y frameworks de engaño

El uso de señuelos para detectar y estudiar adversarios se remonta a Stoll (1989) y fue sistematizado por Spitzner (2002). Las plataformas de honeypot de baja interacción —Honeyd (Provos, 2004), Cowrie (Oosterhof, 2016), Dionaea (DinoTools, 2024)— emulan servicios y son ampliamente usadas por su seguridad, pero su superficie emulada las hace detectables. Los frameworks de engaño de investigación y operación, como MITRE Engage (MITRE, 2022), se centran en sembrar señuelos en sistemas de producción, no en proveer un host señuelo seguro de alta interacción. sotOs se ubica en la categoría de alta interacción pero ataca su debilidad fundamental —la contención— desde la arquitectura del kernel en vez de delegarla a una VM externa.

### 2.2 Microkernels y seL4

seL4 (Klein et al., 2009) es el primer kernel de propósito general con prueba formal de corrección funcional, extendida luego a propiedades de seguridad —integridad, confidencialidad y *non-interference* (Murray et al., 2013)—. Su modelo de autoridad es por capacidades: no hay autoridad ambiental. Esto lo convierte en una base natural para sistemas que requieren contención fuerte con una TCB pequeña. Trabajos previos lo han usado para particionamiento de sistemas de misión crítica y para *separation kernels*; sotOs explora un uso distinto: usar la contención por capacidades como sustrato de un host de engaño, donde el objetivo no es solo aislar componentes confiables entre sí sino hospedar código *hostil* con fidelidad de SO real.

### 2.3 Capas de compatibilidad de ABI y virtualización ligera

Ejecutar binarios Linux sin modificar fuera de Linux tiene precedentes: la capa binaria de FreeBSD, WSL1 (Microsoft, 2016) (una implementación de la ABI Linux sobre el kernel NT), gVisor (Young et al., 2019) (un kernel de aplicación en espacio de usuario que intercepta syscalls para sandboxing), y los *unikernels* (Madhavapeddy et al., 2013). sotOs se asemeja a gVisor en que interpone un supervisor de ABI en espacio de usuario, pero difiere en su base de confianza (un microkernel verificado en vez del kernel Linux del host) y en su objetivo (engaño de alta interacción, no aislamiento de cargas confiables). La contención de sotOs no depende de la corrección del supervisor de ABI: aunque LUCAS fuese comprometido, el sotBox sigue confinado por las capacidades que seL4 le otorgó.

### 2.4 Wine como capa de compatibilidad Windows

Wine implementa la API Win32 y el cargador PE sobre POSIX, traduciendo las llamadas `Nt*` a syscalls del host y delegando estado global de proceso/sesión a un demonio (`wineserver`) vía AF_UNIX y memoria compartida. Hospedar Wine es un banco de pruebas exigente para una capa de ABI: ejercita simultáneamente el cargador dinámico, `mmap`/`MAP_FIXED` en rangos fijos, la ABI de segmentos para TEB/PEB, `fork`/`execve`, IPC AF_UNIX con paso de descriptores y secciones de memoria compartida. Por eso lo elegimos como el caso límite de fidelidad de sotOs.

## 3. Arquitectura de sotOs

### 3.1 Modelo de capacidades y planos de la arquitectura

sotOs arranca como una *root task* de seL4 que recibe la autoridad inicial (untypeds, el CSpace raíz, los dispositivos) y la reparte. Sobre ella corren tres planos:

- **`orch` (orquestador).** Plano de política y orquestación: decide qué señuelos arrancar, administra las arenas de memoria (los *untypeds* y *cslots* que respaldan cada sotBox), enruta IPC (Wayland, AF_UNIX) y aplica la política de engaño. Es el "dueño" del espacio de direcciones compartido con LUCAS.
- **`LUCAS` (supervisor de ABI Linux).** Comparte el espacio de direcciones de `orch` y traduce la ABI Linux: recibe los *faults* de syscall de los sotBoxes (cada syscall del guest es un fault dirigido a un *endpoint* con *badge* que identifica al emisor), los despacha a los manejadores por dominio (archivos, memoria, proceso, red, scheduler) y devuelve resultados. Implementa además primitivas OpenBSD (`pledge`/`unveil`) para narrar la autoridad de cada sotBox.
- **`sotBoxes`.** Las cargas señuelo confinadas. Cada una es una tarea seL4 con su propio CSpace/VSpace y un *endpoint* de fault *badged*; su única vía de autoridad hacia el exterior es ese endpoint. Un sotBox puede ser Tier-0 (confiable, p. ej. el compilador interno) o Tier-2 (no confiable; el destino del engaño).

La propiedad clave es que la **contención no depende de la corrección de LUCAS**: un sotBox solo puede tocar las páginas que se le mapearon y solo puede invocar al endpoint que se le entregó. Aunque LUCAS contuviera un bug explotable, el sotBox comprometido seguiría sin capacidades para alcanzar la red real o el estado de otros sotBoxes. La TCB de *aislamiento* es el microkernel verificado; LUCAS es TCB de *fidelidad*, no de contención.

### 3.2 LUCAS: fidelidad de la ABI Linux

LUCAS implementa 205 casos de despacho (195 manejadores distintos) x86-64 a través de una tabla de despacho (`dispatch.c`) y manejadores por dominio. El principio de diseño rector es de fidelidad anti-detección: *un Linux real casi nunca devuelve `ENOSYS` para una syscall común*, de modo que el supervisor cierra agresivamente las brechas que delatarían al honeypot, devolviendo siempre la semántica plausible en vez de un error sintético. Las capacidades centrales incluyen:

- **Cargador dinámico.** Carga binarios ELF dinámicos resolviendo el intérprete (`ld-musl`/`ld-linux`), relocando el PIE y construyendo el `auxv` que el loader exige.
- **Memoria.** `mmap` anónimo y respaldado por archivo (con materialización *lazy* en *fault* para los segmentos `.so` grandes), `mprotect`, `brk`, y —específico para cargadores tipo Windows— reservas `MAP_FIXED` en rangos bajos sin respaldo de frames (reserva `PROT_NONE` + *commit* de subrangos).
- **Procesos.** `fork` (copia ansiosa del espacio de direcciones), `vfork` real (el hijo comparte la VSpace del padre y el padre bloquea hasta `execve`/`_exit`), `execve` con reemplazo completo de espacio de direcciones, `wait4`, señales.
- **Concurrencia.** `futex` (la primitiva de sincronización de musl/glibc), `clone` para hilos POSIX, `set_robust_list`, `rseq`.
- **VFS y E/S.** Familia completa de archivos (`openat`, `statx`, `getdents64`, mutaciones), `epoll`/`poll`/`select`, `eventfd`, tuberías, y la familia de scheduler (`sched_*affinity`, `sched_*scheduler`, `sched_*param`, prioridades) sobre un modelo de una CPU/`SCHED_OTHER`.
- **Red e IPC.** Sockets AF_UNIX con *rendezvous* por path (`bind`/`listen`/`connect`/`accept`), `sendmsg`/`recvmsg`, y —pieza crítica para Wine— paso de descriptores vía `SCM_RIGHTS` entre sotBoxes (duplicación del objeto-fd al receptor cruzando espacios de direcciones).

### 3.3 VFS, sotfs y primitivas de engaño

El almacenamiento se organiza en regiones sobre una imagen de bloque respaldada por virtio-blk: una región de *stdlib* (la biblioteca estándar de Python empaquetada), un *binstore* (binarios estáticos pre-empaquetados), un **sysroot** de solo lectura (~80–128 MiB; el árbol Alpine sin modificar más los subconjuntos de fixtures y de Wine) y una región escribible respaldada por un *write-ahead log* (`sotfs`, log-structured). El VFS multiplexa varios *backends* por prefijo de montaje: el sysroot de solo lectura en `/`, el grafo escribible `sotfs` en `/tmp`, `/proc`, una PTY, memoria compartida POSIX y montajes específicos (framebuffer de Doom, WAD).

Sobre este sustrato corre la maquinaria de engaño. Las unidades de "persistencia" del adversario (servicios y *timers* de tipo `systemd` con un flag `F_persistence`) se cargan pero **nunca disparan** y se auditan: un `backdoor.timer` sembrado por el atacante queda registrado pero diferido para siempre, capturando la intención sin permitir la ejecución. Se siembran dominios canario (resoluciones DNS que disparan auditoría), credenciales sintéticas (*tripwires*) y *functors* silenciados/sombra que sirven respuestas falsas a los sotBoxes Tier-2 mientras los secretos reales permanecen intactos. La política es explícita: todo lo marcado como `/canary-*` o credencial instalada es un señuelo; el comportamiento observable (escrituras, sockets, conexiones) se endurece a nivel de los manejadores, no crasheando al malware —el engaño requiere que el adversario *siga corriendo*— sino sirviéndole mentiras consistentes.

## 4. Implementación: de syscalls a aplicaciones gráficas

La fidelidad se construyó incrementalmente, cada peldaño defendido por un *gate* automatizado. Hitos:

- **Loader dinámico y POSIX base.** Ejecución de binarios musl/glibc dinámicos, con `futex`, `statfs`, materialización *lazy* de segmentos `.so`, y `MAP_FIXED` de baja dirección (reserva *frame-less* + *commit* de subrangos), validado por el *gate* `mapfixed` (el patrón exacto del *preloader* de Wine, desacoplado).
- **Compositor Wayland real.** `orch` enruta el socket `wayland-0` y un *pool* `wl_shm`; las aplicaciones cliente hacen *commit* de *surfaces* a *buffers* de memoria compartida que el compositor compone.
- **GUI de alta interacción sin modificar.** `gtk3-demo` de Alpine renderiza continuamente sobre Wayland/`wl_shm` (*frames* de 852×699), junto con SDL2 y tres variantes de Doom (`doom`, `doomsdl`, `chocodoom`, `doomwl`). La certificación "v2.5 Linux GTK production" registra: 16/16 *gates*, cero faults. Esto demuestra que sotOs hospeda *toolkits* gráficos reales —no emulados— con fidelidad de píxel.
- **Pila de red.** Una implementación de TLS 1.3 hecha a mano (P-256/P-384, el conjunto de *cipher suites* de nginx, *fingerprints* JA3S/JA4S byte-exactos) que permite a un señuelo presentar un *handshake* TLS indistinguible del de un servidor real.

## 5. Caso de estudio: hospedar Wine (el hito M1)

El caso límite de fidelidad es ejecutar un binario de Windows. Definimos el hito **Wine M1**: `wine hello.exe` —un PE de consola que hace `WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), …)`— debe imprimir `hello from a Windows PE on sotOs` y salir limpio, **con cero faults del host**. El criterio rector: *si falla, que falle como Wine* (un DLL faltante, una syscall no implementada, un error de prefijo) *y no como sotOs* (un CapFault, un #GP del host, una VMFault son bloqueantes).

### 5.1 La cadena de bootstrap y los muros cerrados

Wine ejercita cada borde débil del loader/mmap/threading/IPC a la vez. El bootstrap atraviesa: el *launcher* `wine` → `execve` del `wine-preloader` → reejecución del `ld-musl` → init de `ntdll`/`kernel32`/`kernelbase` → datos de localización (NLS) → IPC con `wineserver` → carga del PE → entrada → `WriteFile`. Los muros cerrados, en orden, incluyeron:

- **#GP del bootstrap del loader.** No era un problema de ABI de segmentos sino de `execve` sin semántica POSIX completa: el reemplazo de espacio de direcciones no limpiaba las regiones *lazy*/reservadas, dejando *faults* respaldados por *handles* muertos. Se resolvió limpiando esas tablas en el camino de recarga completa.
- **`vfork` y `execve` de PE/ELF dinámico.** `clone(CLONE_VM|CLONE_VFORK)` requería un `vfork` verdadero (el hijo comparte la VSpace viva y el padre bloquea); `wineserver` (PIE + `ld-musl`) requería discriminar por `PT_INTERP` para usar el cargador dinámico solo cuando corresponde.
- **IPC con wineserver (Fase 4 completa).** *Rendezvous* AF_UNIX, `pwrite64`, *record-locking* `fcntl`, materialización del nodo socket `S_IFSOCK`, `recvmsg`/`sendmsg` por canal, **paso de descriptores `SCM_RIGHTS`** (la pieza más grande: duplicar el objeto-fd al receptor cruzando sotBoxes), y `O_NONBLOCK`/`EAGAIN` para romper el *deadlock* del protocolo.
- **`KUSER_SHARED_DATA` y el despacho de syscalls.** El *flag* `SystemCall` en `0x7ffe0308` selecciona la vía de despacho que `ntdll` usa; sembrarlo correctamente evita que `NtAllocateVirtualMemory` se malinterprete como `munmap`.
- **El plomería de la consola (el muro final de M1).** El *launcher* corre el PE de consola *en proceso*, de modo que sus *fds* 0/1/2 son los *handles* estándar de `hello.exe`. Wine sondea esos *fds* con `ioctl(TIOCGWINSZ)`; al reportarlos LUCAS como TTYs, Wine asumía una shell interactiva, adjuntaba un *conhost* inexistente y anulaba `hStdOutput` → `WriteFile` no hacía nada. La solución: reportar los *fds* del *launcher* de Wine como no-TTY, de modo que los *handles* válidos sobreviven y `WriteFile` llega al serial.

### 5.2 Resultado M1 y endurecimiento del camino completo

Con la plomería de consola resuelta, `wine hello.exe` imprime la cadena (dos veces, vía stdout y stderr), sale con código 0 y **cero faults del host**. La traza muestra la cadena exacta: `wineserver` entrega el *fd* de consola vía `SCM_RIGHTS`, y el *launcher* emite `write(fd, .rdata@PE+0x2000, 33 bytes)` —33 = la longitud exacta de la cadena M1—.

Posteriormente se endureció el camino *completo* (no el atajo en que `wineboot` fallaba temprano):

- **Completitud de scheduler.** Se cerró `ENOSYS` en `sched_setaffinity` y su familia, dejando la traza libre de `ENOSYS`.
- **CRT/NLS.** `msvcrt.dll` inicializa al sembrar la *codepage* 20127 (US-ASCII) y la tabla de normalización NFC; `wineboot` progresa hasta lanzar `services.exe`.
- **`fork` completo de la banda alta de Wine.** Wine reserva pilas de hilo y TEBs por `NtAllocateVirtualMemory` cerca del tope del espacio de usuario de 47 bits (`0x7ffffe…`), regiones que ninguna lista de LUCAS rastreaba. En vez de perseguir cada dirección, `fork` ahora escanea los 64 MiB superiores y copia solo las páginas *committed* (el chequeo de mapeo descarta las no mapeadas en O(1)), replicando todas las regiones altas de todos los hilos en una pasada.
- ***Pool* de arenas pesadas.** El bootstrap de Wine es multiproceso (*launcher* → `wineboot` → `services.exe` → hijos), y cada proceso profundo carga `ntdll`+`kernel32`+… y necesita una arena pesada. Una única arena pesada hacía que `services.exe` cayera a una arena regular y agotara su *cspace* cargando `ntdll` (el "error 1359"). Un *pool* de cuatro arenas pesadas permite que los procesos concurrentes coexistan; `wineboot` pasa a salir con código 0 (limpio).
- **Clausura de DLLs builtin.** Se iteró el cierre del conjunto de DLLs del *service stack* (userenv, shell32+base GUI, ole32/coml2, crypto, red) hasta que no quedan *imports* faltantes.
- **Prefijo Windows navegable (M2a).** El *prefix* pre-horneado se completó con el árbol de directorios que el *launcher* recorre (`drive_c`, `dosdevices/c:`, `C:\windows\{system32,fonts,temp}`, perfiles de usuario), y se corrigió `mkdir` para distinguir `EEXIST` de `ENOSPC` —antes colapsaba todo fallo a "No space left on device", abortando el `mkdir` que el propio Wine hace sobre el esqueleto—. Así `C:\windows` resuelve y `chdir` funciona.
- **Sección `__wine_user_shared_data` (M2b).** Wine mapea esta sección como `MAP_SHARED` escribible respaldada por un *handle* tmpmap des-enlazado, cuyo *seed-read* devuelve `EISDIR`. En vez de implementar el *write-back* `MAP_SHARED` cruzando procesos —una función POSIX grande que Wine no necesita aquí, pues la sección es *zero-init*— se reconoce el caso y se deja la página en cero, tanto para el mapeo de lectura-escritura del *launcher* como para el de solo-lectura de `services.exe`, sembrando además el *byte* selector `SystemCall` en `KUSER_SHARED_DATA[0x308]`.

### 5.3 La frontera sotOs/Wine

Tras estos cierres, **todos los gaps de capacidad de sotOs en el camino del *service stack* están cubiertos**: cierre de DLLs completo, `fork` robusto, *pool* de arenas, sección de memoria compartida, IPC AF_UNIX con `SCM_RIGHTS`, y el prefijo Windows navegable — con cero faults del host a lo largo de un boot de ~148.000 líneas de traza, y `wineboot` saliendo limpio (código 0). La frontera restante es estrictamente de nivel-aplicación de Wine. El SCM (`services.exe`) carga, corre, crea su *endpoint* RPC `\\.\pipe\svcctl` y registra la interfaz `svcctl`, pero **termina** (código 0) en vez de quedar como demonio, de modo que `rpcss`/`plugplay` no arrancan. El diagnóstico recorrió siete capas sucesivas a lo largo de ~18 *boots* —desde `chdir`/`mkdir` (resueltas por el prefijo navegable) y la sección `__wine_user_shared_data` (en sus mapeos de lectura-escritura y de solo-lectura), hasta el *listen* RPC sobre *named pipe* y, finalmente, el ciclo de vida del hilo servidor de RPC y la espera de `exit_event` del SCM— y la conclusión es inequívoca: **no es un *gap* de capacidad de sotOs** (cero faults del host en toda la cadena), sino el ciclo de vida de servicios/RPC/sesión de Wine compuesto con un **registro pre-horneado incompleto** (la traza muestra una base de autostart escasa, p. ej. `Tcpip type not set, skipping`). Esto delimita con precisión el aporte: sotOs es plenamente capaz de hospedar el bootstrap de Wine *fault-free*; **completar el stack de servicios de Windows es trabajo de configuración del entorno Windows —registro y persistencia de RPC sobre *named pipes*—, no del microkernel.**

## 6. Validación

La validación combina *gates* automatizados y una campaña adversarial:

- **Gates de capacidad.** `mapfixed` (semántica de reserva/commit `MAP_FIXED`), `gtk3-demo-window` (GUI sobre Wayland), *python-canary*, *ssh-shell-fidelity*, `tls13` (handshake byte-exacto) y `wine` (el PE de consola). Cada *gate* clasifica los fallos: los de nivel-aplicación (DLL faltante, syscall no implementada) cuentan como progreso; cualquier `CapFault`/`#GP`/`VMFault`/`code=139`/`EPROTO` es bloqueante.
- **No-regresión.** Un boot del *auto-demo* sin teclado ejercita la superficie no-Wine completa (mapfixed ALL PASS, unidades `wal`/`procd`/`sotnano`, compositor Wayland, Doom) con cero faults, confirmando que las mejoras de ABI no regresan a otros *guests*.
- **Campaña adversarial.** Validación "deceives / contains / endures": el host sirve mentiras consistentes (engaña), confina al adversario por capacidades (contiene) y permanece estable bajo carga (perdura).
- **Portabilidad.** Todos los *gates* corren bajo KVM (cuando hay `/dev/kvm`) o TCG (emulación pura, determinista), con la configuración del kernel ajustada (PCID off bajo TCG).

**Criterio de éxito.** La medida transversal de sotOs no es "cuántas apps corren" sino *cómo* fallan las que aún no corren: todo fallo observado en el límite es de nivel-aplicación (DLL, servicio, prefijo), nunca un fault del host. Esa es la evidencia de que la contención por capacidades se sostiene mientras la fidelidad crece.

## 7. Conclusiones y trabajo futuro

sotOs muestra que la tensión clásica de los honeypots —fidelidad contra contención— puede resolverse estructuralmente apoyando la fidelidad sobre un microkernel verificado en vez de delegar la contención a una capa externa. El supervisor de ABI Linux en espacio de usuario logra fidelidad suficiente para correr binarios Linux sin modificar, *toolkits* gráficos reales sobre Wayland, y —el resultado más fuerte— el bootstrap completo de Wine para ejecutar un PE de Windows con cero faults del host. La contención no depende de la corrección del supervisor: aun comprometido, el señuelo sigue confinado por las capacidades de seL4.

El trabajo futuro se ordena en tres líneas: (i) **completar el *service stack* de Windows** —el árbol de directorios del prefijo ya está cubierto, de modo que el trabajo restante es un registro pre-horneado más completo y la persistencia del servidor RPC sobre *named pipes* para que el SCM quede como demonio— y, sobre esa base, hospedar aplicaciones Win32 con GUI vía `winewayland`; (ii) **endurecer y medir el engaño** con campañas adversariales más amplias y métricas de tiempo-de-detección por parte del atacante; y (iii) **formalizar las propiedades de contención** del diseño de sotBox apoyándose en las pruebas de *non-interference* de seL4 (Murray et al., 2013).

## Referencias

DinoTools (2024). *Dionaea — a malware-capturing honeypot*. https://github.com/DinoTools/dionaea

Klein, G., Elphinstone, K., Heiser, G., Andronick, J., Cock, D., Derrin, P., Elkaduwe, D., Engelhardt, K., Kolanski, R., Norrish, M., Sewell, T., Tuch, H., & Winwood, S. (2009). seL4: Formal verification of an OS kernel. En *Proceedings of the 22nd ACM Symposium on Operating Systems Principles (SOSP '09)* (pp. 207–220). ACM.

Madhavapeddy, A., Mortier, R., Rotsos, C., Scott, D., Singh, B., Gazagnaire, T., Smith, S., Hand, S., & Crowcroft, J. (2013). Unikernels: Library operating systems for the cloud. En *Proceedings of the 18th International Conference on Architectural Support for Programming Languages and Operating Systems (ASPLOS '13)* (pp. 461–472). ACM.

Microsoft (2016). *Windows Subsystem for Linux — Documentation*. https://learn.microsoft.com/windows/wsl/

MITRE Corporation (2022). *MITRE Engage: An Adversary Engagement Framework*. https://engage.mitre.org/

Murray, T., Matichuk, D., Brassil, M., Gammie, P., Bourke, T., Seefried, S., Lewis, C., Gao, X., & Klein, G. (2013). seL4: From general purpose to a proof of information flow enforcement. En *2013 IEEE Symposium on Security and Privacy (S&P)* (pp. 415–429). IEEE.

Oosterhof, M. (2016). *Cowrie SSH/Telnet Honeypot*. https://github.com/cowrie/cowrie

Provos, N. (2004). A virtual honeypot framework. En *Proceedings of the 13th USENIX Security Symposium* (pp. 1–14). USENIX Association.

Spitzner, L. (2002). *Honeypots: Tracking Hackers*. Addison-Wesley Professional.

Stoll, C. (1989). *The Cuckoo's Egg: Tracking a Spy Through the Maze of Computer Espionage*. Doubleday.

Wayland Project (2024). *The Wayland Protocol*. https://wayland.freedesktop.org/

The Wine Project (2024). *WineHQ — Run Windows applications on Linux, BSD, Solaris and macOS*. https://www.winehq.org/

Young, E. G., Zhu, P., Caraza-Harter, T., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2019). The true cost of containing: A gVisor case study. En *11th USENIX Workshop on Hot Topics in Cloud Computing (HotCloud '19)*. USENIX Association.
