# Hilos de usuario en varias CPU · diseño

Estado al 2026-12-19. sotKernel arranca todas las CPU y usa una. Este documento dice qué
falta para que los hilos de usuario (las sotBoxes, orch, una vCPU) corran en varias, y en qué
pasos.

## Dónde está hoy

- Las CPU secundarias arrancan, cargan sus tablas, activan protecciones y x2APIC, y se quedan
  en `hlt` (`smp.c`, `ap_main`). Atienden IPI (el de invalidación de TLB, `VEC_SHOOTDOWN`),
  pero ningún hilo de usuario corre en ellas.
- El planificador es uno: `sched_current`, `sched_ticks`, las colas `runq[prio][]` y la lista
  de durmientes son globales (`sched.c`). El temporizador periódico se arma solo en la CPU de
  arranque (`sched_start_timer`).
- Toda entrada al kernel toma el cerrojo global: llamadas (`syscall.c`) e interrupciones
  (`idt.c`). El protocolo del cerrojo con los IPI y el acuse de las CPU al matar una arena
  está modelado en TLA+ (`spec/BklIpi.tla`), con tres configuraciones de defecto que deben
  fallar. Una de ellas es justo la de este trabajo: **volver a usuario sin comparar la época**
  (`BklIpi-noepoch.cfg`, invariante `NoRunAfter`).
- Hay estado por CPU (`struct percpu`: pila, GDT/TSS, `switch_tsc`) y una prueba de estrés
  (`smp_stress.c`, con `SELFTEST_SMP`) que ejercita cerrojo, IPI y acuses entre CPU.
- En espacio de usuario, orch es un solo hilo que atiende las syscalls de todas las cajas.

Consecuencia medible hoy: dieciséis cajas se reparten una CPU, y un invitado del hipervisor
ocupándola deja a todas esperando.

## Qué se gana y qué no

Con un cerrojo global el kernel sigue siendo de a uno. Lo que se paraleliza es el **tiempo en
anillo 3**: el código del invitado de una sotBox entre dos syscalls, y una vCPU. Las syscalls
de las cajas las sigue resolviendo orch, que es un hilo: una carga hecha de syscalls no
escala. Una carga de cómputo (compilar, comprimir, un intérprete) sí, y es además lo que un
atacante mira: `nproc` dice N y `make -j` tiene que rendir como N.

No se propone quitar el cerrojo global. El modelo, la especificación ejecutable y las pruebas
diferenciales lo suponen, y el presupuesto de líneas no da para cerrojos finos.

## Pasos

### S1 · Estado del planificador por CPU, sin cambiar el comportamiento

`sched_current` pasa a `this_cpu()->current`. Cada CPU tiene su hilo ocioso. Las colas siguen
siendo globales y siguen protegidas por el cerrojo. Las CPU secundarias siguen en `hlt`.

- Hecho cuando: `just test-sotkernel` y `just test-sotkernel-boot` pasan sin cambios de
  resultado; `just sotkernel-loc` dentro del tope del módulo del planificador.
- Riesgo: medio. Toca el camino de cada cambio de contexto, pero no cambia qué corre dónde.

### S2 · Un hilo no corre en dos CPU

Cada hilo lleva en qué CPU está corriendo (o ninguna). `sched_pick` no entrega un hilo que
está corriendo en otra. Se añade a la especificación ejecutable (`spec/`) y a la prueba
diferencial, con su mutante: un planificador que ignora la marca tiene que ser detectado.

- Hecho cuando: el mutante `MUT_SCHED_DOUBLE_RUN` es detectado por la prueba diferencial y por
  un `KASSERT` en la prueba de arranque con varias CPU.
- Riesgo: medio.

### S3 · Las CPU secundarias planifican

Temporizador en cada CPU. `ap_main` entra al planificador en vez de quedarse en `hlt`. Un hilo
que pasa a estar listo despierta con un IPI a una CPU ociosa. Al volver a anillo 3 se compara
la época de la arena del hilo, que es la regla que `NoRunAfter` exige.

Lo que hay que revisar uno por uno, porque hoy supone una CPU:

- **Página compartida del marco de fallo y `SOT_REPLY_SYSRET`**: el manejador (orch) y el hilo
  que falló pueden estar ahora en CPU distintas a la vez. El hilo está bloqueado mientras orch
  escribe, pero hay que comprobarlo contra el código, no suponerlo.
- **TSC virtual y CPUID con trampa**: el descuento es por hilo; el TSC de cada CPU puede
  diferir. Hay que usar el desfase por CPU o exigir TSC invariante y sincronizado, y medirlo.
- **Estado de punto flotante**: guardar y restaurar al migrar de CPU.
- **Invalidación de TLB**: desmapear o cambiar permisos en un espacio que corre en otra CPU.
  El IPI existe; falta saber en qué CPU está cargado cada espacio.
- **PCID**: los identificadores son por CPU.
- **IBPB y relleno de RSB** al cambiar entre cajas: por CPU.

- Hecho cuando: la prueba de estrés SMP corre con hilos de usuario reales en N CPU sin
  violaciones; `just demo-ssh` pasa con `-smp 4`; un bucle de cómputo en dos cajas tarda lo
  mismo que en una (medido, con la máquina y la cifra); los tres defectos de `BklIpi` siguen
  fallando en TLA+ (requiere `tla2tools.jar`, hoy ausente en la máquina de desarrollo).
- Riesgo: alto. Es el cambio de anillo 0 más grande desde el planificador.

### S4 · Afinidad y reparto

Política mínima: orch en una CPU fija; las cajas, repartidas; una vCPU, en la suya. El `nproc`
que ve una caja lo decide su persona y tiene que coincidir con lo que puede usar de verdad.

- Hecho cuando: `/proc/cpuinfo`, `sched_getaffinity` y el rendimiento medido de `make -j`
  cuentan la misma historia dentro de una caja.

### S5 · orch deja de ser el cuello

Fuera de este documento. Con S3 hecho, el límite pasa a ser el hilo único de orch. Partirlo
(un hilo de fallos por grupo de cajas) rompe la suposición «sin cerrojos entre LucAs, sotFS y
sotNet» que hoy evita una clase entera de errores. Es una decisión aparte y se toma con
mediciones de S3 en la mano.

## Relación con el hipervisor

`vm-integration-design.md` necesita S3 para su paso V5b (la vCPU en otra CPU) y para invitados
con varias vCPU. Sus pasos V1 a V4 no dependen de este documento.

## Verificación

- S1 y S2 entran en la especificación ejecutable y en la prueba diferencial: son lógica.
- S3 es en gran parte hardware (APIC, TSC, TLB). Se prueba con estrés y mutantes en QEMU con
  KVM y varias CPU, y queda en nivel L0. Decirlo así en `tcb-budget.md`.
- Nada de esto se ha probado en hardware físico con varias CPU más allá del arranque.
