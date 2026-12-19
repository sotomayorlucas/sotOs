# Lista de trabajo del turno nocturno

La lee `.claude/skills/night-shift/SKILL.md`. Solo se trabajan los ítems con `estado: todo`.

| Estado | Quién lo pone | Significa |
| --- | --- | --- |
| `todo` | una persona | aceptado para una noche |
| `proposed` | el auditor nocturno | hallazgo sin aceptar; no se ejecuta |
| `done` | el turno | confirmado y verificado (el commit está en el ítem) |
| `blocked` | el turno | se intentó y no cerró; el motivo y el parche están anotados |
| `needs-human` | cualquiera | requiere una decisión, un medio o una máquina que el turno no tiene |

Un ítem sirve si cabe en un cambio pequeño y su «hecho cuando» es un comando. Áreas: `sotos`
(todo lo que no es anillo 0), `sothyper` (el hipervisor: `vmx*`, `svm*`, `vmm_*`), `kernel`
(el resto de `sotkernel/core`). Tipo `campaña`: no cambia código, corre y guarda evidencia.

---

## sotHyper

### H-001 · Prueba de host del decodificador de instrucciones MMIO
- área: sothyper
- estado: todo
- riesgo: bajo
- evidencia: `sotkernel/root/vmm_mmio.c` decodifica a mano la instrucción que provocó la
  salida (`mmio_exit`, con varios `goto unsupported`). Ninguna prueba de `tests/host/` lo
  compila: hoy solo se ejercita arrancando un invitado.
- objetivo: separar el decodificador en una función pura (bytes de la instrucción y modo →
  registro, tamaño, dirección, lectura o escritura, longitud) sin cambiar su comportamiento,
  y probarla en el host bajo ASan/UBSan con una tabla de codificaciones (`mov` de 8/16/32/64
  bits con y sin REX, `movzx`, prefijo de tamaño, las formas que hoy se rechazan).
- hecho cuando: receta `just test-vmm-mmio-decode` en la lista de `test`, con un mutante que
  la prueba detecte; `SOTK_VMX=1 bash sotkernel/tools/build_kernel.sh` compila y el VMM
  compila con `sotkernel/tools/build_vmm.sh` (leer su cabecera: necesita un `bzImage` o un `BIOS=`;
  si no hay ninguno, se informa «VMM sin compilar» y el ítem queda `needs-human`); `just test-sotkernel-boot` sin etapas que
  antes pasaran y ahora fallen.

### H-002 · Tabla de paridad Intel/AMD de las salidas del invitado
- área: sothyper
- estado: todo
- riesgo: bajo
- evidencia: `vmx_vm.c` (636 líneas) y `svm_vm.c` (594) atienden las salidas por separado;
  no hay documento ni prueba que diga que cubren lo mismo.
- objetivo: `sotkernel/docs/vm-exits.md` con una fila por motivo de salida: qué hace VMX, qué
  hace SVM, qué recibe el VMM en `struct sot_vm_run`. Cada diferencia se marca como «decisión»
  (con su motivo, si el código lo dice) o como «sin explicar». No se cambia código: las
  diferencias sin explicar se añaden a esta lista como `proposed`.
- hecho cuando: el documento existe, cada fila cita archivo y línea, `just tidy` y
  `just repo-check` pasan.

### H-003 · `run_windows.sh` apunta a la carpeta personal de otra máquina
- área: sothyper
- estado: todo
- riesgo: bajo
- evidencia: `sotkernel/tools/run_windows.sh:8` y `:11` usan `/home/lucas/sotOs/media/…`
  como valor por defecto de `ISO` y de `DISK=new`.
- objetivo: los valores por defecto salen de la raíz del repositorio (`media/` junto a
  `sotkernel/`), y el script dice con un mensaje claro qué falta si la ISO no está.
- hecho cuando: `bash -n` pasa; con `ISO` sin definir y sin ISO, el script termina con código
  distinto de cero y el mensaje, **sin arrancar QEMU** (el turno no arranca Windows); no queda
  ninguna ruta `/home/` en `sotkernel/tools/`.

### H-004 · Prueba de host del comparador del HPET en modo de 32 bits
- área: sothyper
- estado: todo
- riesgo: bajo
- evidencia: `sotkernel/root/vmm_mmio.c:158` calcula cuánto pasó el contador del comparador,
  con un caso aparte para `Tn_32MODE_CNF` que se añadió para Windows (commit `8e3bad99`).
  Es aritmética con vuelta de contador y no tiene prueba.
- objetivo: prueba de host de esa función: comparador delante y detrás, vuelta de 32 bits,
  temporizador periódico, modo de 64 bits.
- hecho cuando: receta `just test-vmm-hpet` en `test`, con mutante (comparar los 64 bits en
  modo de 32) detectado.

### H-005 · Regresión nocturna del hipervisor
- área: sothyper
- tipo: campaña
- estado: todo
- riesgo: bajo
- objetivo: `just test-sotkernel-boot` cinco veces seguidas. Anotar por corrida: resultado de
  cada etapa, etapas `SKIP`, y los ticks mínimos de `rdtsc;cpuid;rdtsc` (como es y oculto).
- hecho cuando: los registros están en `$NIGHT_OUT/H-005/` y el informe tiene la tabla. Una
  etapa que pasa unas veces y otras no es un hallazgo: se añade como `proposed` con los
  registros.

### H-006 · Etapa «Linux sobre el hipervisor» sin núcleo invitado
- área: sothyper
- estado: needs-human
- riesgo: bajo
- evidencia: la etapa necesita `LINUX_BZIMAGE` y la imagen no está en el repositorio ni en
  esta máquina; hoy esa etapa dice `SKIP` en cada corrida.
- falta: poner un `vmlinuz-virt` de Alpine en la máquina y su ruta en `tools/night/night.env`
  (`LINUX_BZIMAGE=…`). El turno no descarga nada.

### H-007 · SVM no se puede ejecutar en esta máquina
- área: sothyper
- estado: needs-human
- riesgo: medio
- evidencia: la máquina es Intel (`kvm_intel nested=Y`); las etapas SVM de
  `qemu_test.sh` dicen `SKIP`.
- falta: una máquina AMD con SVM anidado para correr `just test-sotkernel-boot` sobre lo que
  el turno cambie en `svm*.c`. Hasta entonces, todo cambio ahí queda «compila, sin ejecutar».

### H-008 · V1 del diseño: el módulo de VM en la imagen de sotOs, apagado
- área: sothyper
- estado: todo
- riesgo: medio
- evidencia: `CMakeLists.txt` construye el kernel con `SOTK_PRODUCTION=1` y sin `SOTK_VMX`;
  `sotkernel/docs/vm-integration-design.md`, paso V1.
- objetivo: enlazar el módulo en la imagen de producción sin que nada suyo corra en el
  arranque (`vmx_selftest`/`vmx_vm_boot` y sus pares SVM fuera con `SOTK_PRODUCTION`), y que
  `SOT_OBJ_VM_*` responda `-SOT_ENOSYS` donde no hay extensión.
- hecho cuando: `just build` produce la imagen; el serial de `just demo-ssh` es el de antes
  salvo, como mucho, una línea que diga si hay VMX; `just demo-ssh` PASS; `just sotkernel-loc`
  dentro de los topes; `just test-sotkernel-boot` sin cambios de resultado.

### H-009 · V2 del diseño: el monitor separado de su arranque como tarea raíz
- área: sothyper
- estado: todo
- riesgo: medio
- evidencia: `sotkernel/root/vmm_main.c` mezcla el bucle de salidas con el arranque como
  tarea raíz y con los blobs incrustados; `vm-integration-design.md`, paso V2.
- objetivo: mover el monitor a un archivo propio que reciba lo que necesita por una
  estructura (capacidad, frames, imagen del invitado). `vmm_main.c` queda como el `main` de
  prueba sobre él. Sin cambios de comportamiento.
- hecho cuando: `just test-sotkernel-boot` da las mismas líneas `OK`/`SKIP` que antes del
  cambio (comparar los dos registros); el monitor compila solo, sin `start.S` ni
  `vmm_blobs.S`.

### H-010 · Pruebas de host de PIC y PIT del VMM
- área: sothyper
- estado: todo
- riesgo: bajo
- evidencia: `pic_write`, `pic_pending`, `pic_taken`, `pit_start`, `pit_poll` en
  `sotkernel/root/vmm_main.c` no tienen prueba; `vm-integration-design.md`, paso V3.
- modelo a seguir: `src/test/vmm_apic_unit/` (el LAPIC y el I/O APIC ya tienen prueba, receta
  `just test-vmm-apic-unit`).
- objetivo: sacarlos a un archivo propio sin cambiar comportamiento y probarlos en el host:
  secuencia de inicialización ICW1–ICW4, máscara, prioridad, EOI, cascada; PIT en modo 2 y 3.
- hecho cuando: receta `just test-vmm-pic-pit` en `test` con un mutante detectado;
  `just test-sotkernel-boot` sin cambios de resultado.

### H-011 · V4 del diseño: la VM como objeto del kernel
- área: sothyper
- estado: needs-human
- riesgo: alto
- evidencia: `vmx_vm.c` y `svm_vm.c` guardan una única VM en una estructura estática;
  `SOT_OBJ_VM_*` se autoriza con `CS_DEVMEM` (`objs.c`).
- falta: aprobar el paso V4 de `vm-integration-design.md`. Cambia `sotk/abi.h` y el anillo 0
  en los dos fabricantes, y esta máquina no ejecuta SVM.

### H-012 · El I/O APIC reentrega un pin de nivel que está en servicio
- área: sothyper
- estado: proposed
- riesgo: medio
- evidencia: `sotkernel/root/vmm_apic.c`, `ioapic_write`: al escribir la mitad baja de una
  entrada de nivel, desenmascarada y con la línea alta, llama a `ioapic_deliver` sin mirar el
  bit de remote IRR. Comprobado el 2026-12-19 con una sonda sobre la prueba de host: con el
  vector en servicio, reescribir la entrada deja el vector otra vez en el IRR
  (`irr_cls=4 remote_irr=1`). En el chip, con remote IRR puesto no hay entrega hasta el EOI.
  Efecto: una interrupción de más tras el EOI cuando el invitado enmascara y desenmascara
  dentro del manejador.
- objetivo: no entregar si remote IRR está puesto; la entrega ocurre en el EOI, que ya
  reentrega si la línea sigue alta.
- hecho cuando: un caso nuevo en `src/test/vmm_apic_unit/` falla con el código de hoy y pasa
  con el cambio; `just test-sotkernel-boot` con `LINUX_BZIMAGE` definido arranca Linux igual
  que antes. Sin esa etapa el cambio no se puede aprobar: cambia lo que ve un invitado real.

## Kernel

### K-001 · `SYS_SLEEP` suma los ticks sin comprobar desborde
- área: kernel
- estado: todo
- riesgo: medio
- evidencia: `sotkernel/core/arch/x86_64/syscall.c`, caso `SYS_SLEEP`:
  `sched_block(sched_current, sched_ticks + tf->rdi)` con `rdi` del anillo 3. Un valor cercano
  a 2^64 da un plazo ya vencido. Hoy es inofensivo (el hilo despierta enseguida), pero es
  aritmética de usuario sin `__builtin_add_overflow`, contra la regla del proyecto.
- objetivo: saturar el plazo. Añadir el caso a las pruebas de arranque del planificador.
- hecho cuando: `just test-sotkernel` (sin contar TLA+, ver E-001) y `just test-sotkernel-boot`
  pasan; `just sotkernel-loc` dentro del tope; el caso nuevo falla si se quita la saturación.

### K-002 · Comentarios de `uspace.c` que ya no describen el código
- área: kernel
- estado: done
- turno 2026-12-19: commit «noche · K-002 · …» en `night/2026-12-19`. Dos comentarios
  corregidos (cabecera y `user_range_ok`); binario idéntico en 4 configuraciones. Sin arranque.
- riesgo: bajo
- evidencia: nota de la auditoría del 2026-12-19: comentarios desfasados en
  `sotkernel/core/arch/x86_64/uspace.c`. Sin detalle: el primer paso es comprobar cada
  comentario contra el código y listar los que mienten.
- objetivo: corregir solo los comentarios que contradicen al código. Sin cambios de código.
- hecho cuando: el diff solo toca comentarios; `bash sotkernel/tools/build_kernel.sh` produce
  un binario idéntico al de antes (comparar con `cmp`); `just sotkernel-loc` pasa.

### K-003 · S1 del diseño SMP: estado del planificador por CPU
- área: kernel
- estado: needs-human
- riesgo: medio
- evidencia: `sched_current` y las colas son globales (`sched.c`); las CPU secundarias quedan
  en `hlt` (`smp.c`, `ap_main`).
- falta: aprobar `sotkernel/docs/smp-design.md`. S1 no cambia el comportamiento y podría
  hacerse en una noche, pero es el primer paso de un cambio de anillo 0 que conviene decidir
  entero. Además `just test-sotkernel-tla` no evalúa en esta máquina (E-001), y es la prueba
  que cuida este protocolo.

## sotOs

### S-001 · Avisos del compilador en `src/orch` y `src/lucas`
- área: sotos
- estado: todo
- riesgo: bajo
- evidencia: `just build` da 32 avisos. Propios del árbol: `/*` dentro de comentario
  (`backends_static.c` ×5, `sotbox_table.c`, `execve.c`, `orch/main.c`), variables asignadas
  y no usadas (`badge`, `done_badge` en `orch/main.c`) y cinco `-Wformat-truncation` en
  `orch/main.c`. El `#warning` de `persona_identity.h` es deliberado y se deja.
- objetivo: quitar esos avisos sin cambiar comportamiento. Los de truncado se revisan uno por
  uno: si el truncado puede ocurrir de verdad, es un defecto y se arregla el tamaño o se
  comprueba el retorno; no se silencian con un pragma.
- hecho cuando: `just build` sin avisos fuera de `external/` y del `#warning` de persona;
  `just test` pasa; `just demo-ssh` PASS.

### S-002 · procd guarda una ranura donde va un pid
- área: sotos
- estado: todo
- riesgo: medio
- evidencia: `src/procd/handlers_lifecycle.c:90` hace `p->ppid = req->caller_slot`, y el
  comentario del archivo (línea 19) dice que el hijo hereda `parent->synthetic_pid`. Hoy no
  se nota porque el llamador es 0.
- objetivo: decidir con el código cuál es el contrato (los consumidores de `ppid`:
  `procd_table_first_zombie_child`, `wait4`, `/proc`) y hacer que el código y el comentario
  digan lo mismo, con una prueba de host de SPAWN con un padre de ranura y pid distintos.
- hecho cuando: la prueba nueva está en `test` y falla con el código de hoy si el contrato es
  el del comentario; `just test` pasa; `just demo-ssh` PASS.

### S-003 · La figura de capas del PDF se sale del margen
- área: sotos
- estado: todo
- riesgo: bajo
- evidencia: `pdflatex` reporta `Overfull \hbox (12.7pt too wide)` en la figura «capas» de
  `docs/architecture/sotos-arquitectura.tex`.
- objetivo: ajustar anchos de esa figura.
- hecho cuando: tres pasadas de `pdflatex` sin `Overfull` por encima de 1pt y sin referencias
  indefinidas; el PDF regenerado queda junto al `.tex`.

### S-004 · Campaña M-FULL de arranques independientes
- área: sotos
- tipo: campaña
- estado: todo
- riesgo: bajo
- objetivo: `python3 tools/full-boot-campaign.py --boots 12 --out "$NIGHT_OUT/S-004"` sobre
  una imagen recién construida en el árbol del turno (leer antes su `--help`: la batería
  completa puede requerir `just build-full`).
- hecho cuando: el informe da cuántos arranques pasaron, fallaron o no se pudieron evaluar y
  qué dijo el canal enmarcado de cada uno. No cierra M-FULL: aporta una noche de evidencia.

### S-005 · Liberación de sesión de sotFS como unidad en el WAL
- área: sotos
- estado: needs-human
- riesgo: alto
- evidencia: `TODO(sotfs-session):` en `src/lucas/backends_sotfs.c`.
- falta: cambia el formato del WAL en disco (un tipo de marco nuevo). El turno no cambia
  formatos en disco sin una decisión escrita sobre el marco y la compatibilidad.

### S-006 · `MAP_SHARED` escribible entre procesos
- área: sotos
- estado: needs-human
- riesgo: alto
- evidencia: `TODO(mmap-shared):` en `src/lucas/handlers_mem.c`.
- falta: es una caché de páginas, no un ítem de una noche. Hay que partirlo en pasos con un
  diseño antes de que entre en esta lista.

### S-007 · M1 del diseño: caché de páginas como módulo puro
- área: sotos
- estado: todo
- riesgo: bajo
- evidencia: `docs/architecture/04-mmap-compartido.md`, paso M1. No toca `handlers_mem.c`.
- objetivo: `include/lucas/page_cache.h` (tabla (inodo, página) → entrada con contador y bit
  de sucio; buscar, tomar, soltar, listar sucias, truncar), sin dependencias del kernel.
- hecho cuando: `just test-page-cache-unit` en `test`, bajo ASan/UBSan, con dos mutantes
  detectados (soltar sin decrementar; truncar sin desprender).

### S-008 · B1 del diseño: separar «nombrado por el WAL» de «de nadie»
- área: sotos
- estado: todo
- riesgo: medio
- evidencia: `docs/architecture/05-sotfs-bloques-huerfanos.md`, paso B1. La auditoría
  (`sotfs_blk_audit_*`) ya existe y da una sola cifra.
- objetivo: durante la reproducción del WAL, anotar cada bloque que un registro de bloques
  nombra, se aplique o no; la línea `post-init` da las dos cifras. **No se libera nada.**
- hecho cuando: prueba de host con un registro que falla al aplicarse y un bloque que nadie
  nombra; `just test` pasa; `just demo-ssh` PASS y la línea nueva aparece en el serial;
  `tools/wine-prefix-persist-gate.sh` sigue leyendo `orphaned=` y `aliased=`.

### S-009 · B3 del diseño: liberar al arrancar los bloques de nadie
- área: sotos
- estado: needs-human
- riesgo: alto
- evidencia: `05-sotfs-bloques-huerfanos.md`, paso B3.
- falta: es la única parte que escribe en disco. Necesita B1 y B2 medidos en imágenes reales
  y una decisión explícita.

## Entorno

### E-001 · Las comprobaciones TLA+ no corren en esta máquina
- área: sotos
- estado: needs-human
- riesgo: bajo
- evidencia: `just test-sotkernel-tla` falla con «sin java o tla2tools.jar»: falta
  `~/.local/share/tla2tools.jar` (medido el 2026-12-19). Arrastra a `just test-sotkernel`,
  `just verify` y `just verify-cspace`.
- falta: descargar `tla2tools.jar` (la ruta la da `tools/tlc.sh`). Hasta entonces el turno
  cuenta TLA+ como **no evaluado** en su línea de base, y no acepta ítems que toquen
  `formal/` o `sotkernel/spec/*.tla`.

### E-002 · `just format-check` no puede evaluar
- área: sotos
- estado: needs-human
- riesgo: bajo
- evidencia: exige clang-format 18.1.8; la máquina tiene 21.1.8.
- falta: instalar la versión fijada, o decidir cambiarla.
