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

### H-001 · Incorporar el parche del decodificador de instrucciones MMIO
- área: sothyper
- estado: done
- riesgo: medio
- evidencia: el turno 2026-12-19 lo implementó y lo dejó sin confirmar, con veredicto
  INCONCLUSIVE: la única etapa que ejecuta el VMM modificado daba `SKIP` por falta de kernel
  invitado. El parche está en `build/night/2026-12-19/H-001.patch` (6 archivos: el
  decodificador pasa a `sotkernel/root/vmm_mmio_decode.{c,h}`, prueba en
  `tests/host/source/vmm_mmio_decode_test.c`). Comprobado el 2026-12-19 sobre `2cb43ef1`:
  `git apply --check --exclude=justfile` pasa; el trozo de `justfile` no aplica porque el
  archivo cambió. Desde ese día hay kernel invitado y la etapa corre (77 OK en la base).
- objetivo: aplicar el parche sin su trozo de `justfile` y reescribir a mano la receta
  `test-vmm-mmio-decode-unit` y su entrada en la lista de `test`. Añadir a la prueba una
  comparación del decodificador nuevo contra el de `HEAD` (`git show HEAD:sotkernel/root/vmm_mmio.c`,
  compilado aparte) sobre la misma familia pseudoaleatoria de instrucciones.
- único cambio de comportamiento admitido: con `len < immsz` el decodificador nuevo rechaza
  donde el viejo leía fuera del búfer. Cualquier otra diferencia entre los dos es un fallo.
- hecho cuando, los cuatro con rc 0:
  1. `just test-vmm-mmio-decode-unit` (los 3 mutantes `MUT_MMIO_DECODE_*` detectados y la
     comparación sin diferencias fuera del caso admitido);
  2. `just test`;
  3. `bash sotkernel/tools/build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-h001.elf`;
  4. `just test-sotkernel-boot`, con las cinco líneas «Linux guest» y «broken VMX root … Linux»
     en `OK` y la misma cuenta de `OK` que la línea de base del turno.
  `LINUX_BZIMAGE` y `TLA2TOOLS` salen de `tools/night/night.env`. Si la etapa del invitado dice `SKIP`, el ítem no se confirma.
- hecho el 2026-12-25, a mano, con el visto bueno de Lucas («Vamos con eso»):
  - el parche ya no aplicaba tal cual: desde el 19 cambiaron `vmm_mmio.c` (la tarjeta de red,
    la prueba del HPET) y `build_vmm.sh` (H-009). Aplicado a tres bandas; dos conflictos, los
    dos de lista (un `#include` y la lista de archivos del monitor), resueltos a mano. El
    cuerpo del decodificador entró sin conflicto.
  - dos cosas distintas del enunciado, por seguir cómo está hoy el árbol: la prueba vive en
    `src/test/vmm_mmio_decode_unit/` con las otras catorce del monitor, no en
    `tests/host/source/`; y la receta se llama `test-vmm-mmio-decode-unit`.
  - la comparación pedida (`mmio_exit_drive.c`): el manejador entero, `mmio_exit`, compilado
    dos veces, sobre `vmm_mmio.c` como lo tiene git antes del cambio (blob b03d1a77, de
    754cecc4) y sobre el de hoy, con la familia de la prueba del decodificador
    (`mmio_family.h`, la misma para los dos programas): 200 000 rondas por 17 longitudes
    informadas. Se compara lo que un invitado y un dispositivo distinguirían: si se sirvió,
    cuánto avanza rip, qué registro se escribe con qué, y cada llamada al dispositivo con su
    valor. **Dicen lo mismo**: 783 578 accesos servidos, 2 611 230 rechazados, 996 938
    llamadas al dispositivo. El caso admitido (MOV r/m, imm con longitud informada menor que
    su inmediato) son 5 192, no se comparan: el programa viejo no los corre (leía antes de
    su búfer) y el nuevo los rechaza todos sin tocar el dispositivo.
  - `just test-vmm-mmio-decode-unit`, rc 0: 86 casos de tabla, los tres mutantes
    `MUT_MMIO_DECODE_*` detectados por la tabla y los tres por la comparación. En una copia
    sin historia la comparación dice SKIP (no hay de dónde sacar el archivo viejo).
  - de paso: `just test-vmm-hpet-unit` compila `vmm_mmio.c` entero y dejó de enlazar con el
    decodificador aparte; se le añadió el archivo nuevo.
  - los cuatro del «hecho cuando», rc 0 (`build/night/2026-12-24-manual/H-001/`): la receta
    de arriba; `just test` 79 de 79; `build_vmm.sh` con el kernel invitado; y
    `just test-sotkernel-boot` 137 OK, 0 FAIL, 3 SKIP, las mismas 140 líneas que la tanda
    anterior (H-038), cifras aparte, con las 13 líneas «Linux guest» y las 4 «broken … Linux»
    en OK. Los 3 SKIP son los de UEFI en metal, sin verificar. La etapa del invitado no dio
    SKIP: el decodificador nuevo corrió dentro del monitor en cada arranque de Linux.
  - no comprobado: AMD (ahí la CPU no informa la longitud y la calcula el decodificador;
    eso lo cubre la tabla en el host, no una máquina), Windows.


### H-002 · Tabla de paridad Intel/AMD de las salidas del invitado
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: `vmx_vm.c` (636 líneas) y `svm_vm.c` (594) atienden las salidas por separado;
  no hay documento ni prueba que diga que cubren lo mismo.
- objetivo: `sotkernel/docs/vm-exits.md` con una fila por motivo de salida: qué hace VMX, qué
  hace SVM, qué recibe el VMM en `struct sot_vm_run`. Cada diferencia se marca como «decisión»
  (con su motivo, si el código lo dice) o como «sin explicar». No se cambia código: las
  diferencias sin explicar se añaden a esta lista como `proposed`.
- hecho cuando: el documento existe, cada fila cita archivo y línea, `just tidy` y
  `just repo-check` pasan.
- hecho el 2026-12-24: `sotkernel/docs/vm-exits.md`, 25 filas: 7 iguales, 6 con una decisión
  escrita, 12 con algo sin explicar. Es lectura del código: el lado de AMD no se ejecutó
  (H-007). Las sin explicar son H-021 a H-025, más H-015 que ya estaba.

### H-003 · `run_windows.sh` apunta a la carpeta personal de otra máquina
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: `sotkernel/tools/run_windows.sh:8` y `:11` usan `/home/lucas/sotOs/media/…`
  como valor por defecto de `ISO` y de `DISK=new`.
- objetivo: los valores por defecto salen de la raíz del repositorio (`media/` junto a
  `sotkernel/`), y el script dice con un mensaje claro qué falta si la ISO no está.
- hecho cuando: `bash -n` pasa; con `ISO` sin definir y sin ISO, el script termina con código
  distinto de cero y el mensaje, **sin arrancar QEMU** (el turno no arranca Windows); no queda
  ninguna ruta `/home/` en `sotkernel/tools/`.
- comprobado el 2026-12-24: ya estaba hecho (los valores salen de `$MEDIA`, fuera del repositorio).
  Sin ISO termina con código 2 y el mensaje antes de compilar o arrancar nada; `bash -n` pasa;
  ninguna ruta `/home/` en `sotkernel/tools/`.

### H-004 · Prueba de host del HPET del VMM (comparador y modo de 32 bits)
- área: sothyper
- estado: done
- riesgo: bajo
- depende de: H-001 (los dos tocan `sotkernel/root/vmm_mmio.c`; si H-001 no se confirmó esta
  noche, este ítem se salta).
- evidencia: el HPET vive en `sotkernel/root/vmm_mmio.c` (`hpet_cfg`, `hpet_tcfg[3]`,
  `hpet_tcmp[3]`, `hpet_poll`, `hpet_deadline`). El cálculo de cuánto pasó el contador del
  comparador tiene un caso aparte para `Tn_32MODE_CNF`, añadido para Windows (commit
  `8e3bad99`). Es aritmética con vuelta de contador y no tiene prueba.
- modelo a seguir: `src/test/vmm_apic_unit/vmm_apic_unit.c` (el modelo compilado dentro de la
  prueba, con un `vmm.h` propio y un reloj que la prueba mueve a mano; ASan y UBSan).
- objetivo: prueba de host con estos casos: contador parado y en marcha; comparador delante y
  detrás del contador; un disparo y periódico; vuelta del contador de 32 bits con
  `Tn_32MODE_CNF`; el mismo caso en 64 bits; `hpet_deadline` devuelve el vencimiento más
  cercano de los tres temporizadores. Sin cambiar el comportamiento del HPET: si hace falta
  mover código para poder compilarlo aparte, el movimiento va sin cambios de lógica.
- hecho cuando, con rc 0: `just test-vmm-hpet-unit` (receta nueva, en la lista de `test`, con
  el mutante `MUT_HPET_32BIT_AS_64` —comparar los 64 bits en modo de 32— detectado);
  `just test`; `just test-sotkernel-boot` con la misma cuenta de `OK` que la línea de base.
- hecho el 2026-12-24: `src/test/vmm_hpet_unit/`, 43 comprobaciones; el archivo del monitor se
  compila entero dentro de la prueba, sin mover código. Hecho a mano, sin esperar a H-001.

### H-005 · Regresión nocturna del hipervisor
- área: sothyper
- tipo: campaña
- estado: done
- riesgo: bajo
- objetivo: `just test-sotkernel-boot` cinco veces seguidas. Anotar por corrida: resultado de
  cada etapa, etapas `SKIP`, y los ticks mínimos de `rdtsc;cpuid;rdtsc` (como es y oculto).
- hecho cuando: los registros están en `$NIGHT_OUT/H-005/` y el informe tiene la tabla. Una
  etapa que pasa unas veces y otras no es un hallazgo: se añade como `proposed` con los
  registros.
- hecho el 2026-12-24, a mano, sobre `2feb039a` (Intel Core Ultra 7 155H, KVM anidado; la
  máquina no estuvo ociosa: en paralelo se editó y se corrieron pruebas de host livianas).
  Registros en `build/night/2026-12-24-manual/H-005/` (`run1.log` … `run5.log`, `summary.txt`,
  `report.md`), fuera de git.

  | corrida | rc | OK | FAIL | SKIP | segundos |
  |---|---|---|---|---|---|
  | 1 | 0 | 91 | 0 | 3 | 294 |
  | 2 | 0 | 91 | 0 | 3 | 295 |
  | 3 | 0 | 91 | 0 | 3 | 294 |
  | 4 | 0 | 91 | 0 | 3 | 291 |
  | 5 | 0 | 91 | 0 | 3 | 293 |

  Ninguna etapa cambió de resultado entre corridas. Los tres `SKIP` son los mismos en las
  cinco: las etapas de UEFI («OVMF or python PIL missing»), que por tanto no se comprobaron.

  Ticks de `rdtsc; cpuid; rdtsc`, tal como los imprime cada etapa:

  | medida | 1 | 2 | 3 | 4 | 5 |
  |---|---|---|---|---|---|
  | raíz VMX, oculto (lo que ve el invitado) | 112 | 106 | 112 | 104 | 82 |
  | raíz VMX, como es (coste de la salida) | 13764 | 14340 | 13738 | 13772 | 14338 |
  | Linux invitado, mejor caso oculto | 330 | 336 | 330 | 336 | 336 |
  | Linux invitado, como es (la etapa da «~35000») | 35000 | 35000 | 35000 | 35000 | 35000 |
  | Linux tras una pausa, mediana de diez | 1194 | 846 | 1159 | 1153 | 1214 |
  | Linux tras una pausa, media de diez | 10848 | 853 | 977 | 968 | 940 |
  | Linux con una instrucción trazada, mejor caso | 1304 | 2327 | 2119 | 1690 | 1594 |

  Lo que sí varía: la etapa «after a pause» da siempre `OK` porque es una medida, no un
  umbral, pero el criterio que ella misma imprime (pafish quiere la media bajo 1000) no se
  cumplió en la corrida 1 (media 10848, una muestra con el retraso del hipervisor de abajo) y
  se cumplió por poco en las otras cuatro (853 a 977). La mediana pasa de 1000 en cuatro de
  las cinco. Es el mismo hecho que ya recoge H-015 (2); no se abre ítem nuevo.

### H-006 · Etapa «Linux sobre el hipervisor» sin núcleo invitado
- área: sothyper
- estado: done
- riesgo: bajo
- resuelto el 2026-12-19 por una persona, sin commit: `vmlinuz-virt` de Alpine v3.23
  (Linux 6.18.60, sha256 `0c41150f…7978`) en `~/.local/share/sotos-guest/`, y su ruta en
  `tools/night/night.env`. Con él, `just test-sotkernel-boot` da 77 `OK` y las cinco líneas del
  invitado Linux sobre VMX pasan, mutantes incluidos.
- ojo: la etapa exige `Linux version 6\.` en el registro del invitado. Un kernel 7.x (el de
  esta Debian, o un Alpine posterior) la hace fallar por esa comprobación, no por el VMM.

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
- estado: done
- riesgo: medio
- evidencia: `CMakeLists.txt` construye el kernel con `SOTK_PRODUCTION=1` y sin `SOTK_VMX`;
  `sotkernel/docs/vm-integration-design.md`, paso V1.
- objetivo: enlazar el módulo en la imagen de producción sin que nada suyo corra en el
  arranque (`vmx_selftest`/`vmx_vm_boot` y sus pares SVM fuera con `SOTK_PRODUCTION`), y que
  `SOT_OBJ_VM_*` responda `-SOT_ENOSYS` donde no hay extensión.
- hecho cuando: `just build` produce la imagen; el serial de `just demo-ssh` es el de antes
  salvo, como mucho, una línea que diga si hay VMX; `just demo-ssh` PASS; `just sotkernel-loc`
  dentro de los topes; `just test-sotkernel-boot` sin cambios de resultado.
- visto el 2026-12-25: el cambio ya estaba en el árbol desde 8ea6d4d9 (2026-12-19) y la
  evidencia de arriba es anterior. `CMakeLists.txt` construye el kernel con
  `SOTK_PRODUCTION=1 SOTK_VMX=1`. Lo que faltaba era comprobarlo; eso es lo hecho aquí.
- una diferencia con el objetivo: `vmx_vm_boot` y `svm_vm_boot` NO quedan fuera en
  producción. Reservan la memoria del módulo (133 páginas, 532 KiB, en una CPU con VMX; nada
  en una sin extensión) y tienen que hacerlo antes de que el asignador se congele. No
  encienden VMX ni corren un invitado. Fuera quedan las autopruebas.
- comprobado, criterio por criterio:
  - `just build` produce la imagen, y su kernel (146656 bytes) es el mismo archivo que el
    construido a mano con el módulo; sin el módulo pesa 111416.
  - el serial: arrancado 12 s con la misma imagen raíz, el kernel con módulo y sin él dan,
    como conjunto de líneas y sin contar cifras, una sola diferencia, la línea
    `boot: VM module present, off until a monitor asks for a VM`. Además cambia una cifra de
    una línea que ya estaba: dónde empieza la memoria libre (0x3475000 pasa a 0x347e000).
  - `just demo-ssh` PASS, con esa línea en su serial y ninguna de autoprueba.
  - `just sotkernel-loc`: base 7252 de 10000; el módulo, 2592 de 3000, aparte del total.
  - `just test-sotkernel-boot`, repetida con la máquina tranquila: 137 OK, 0 FAIL, 3 SKIP (los
    tres de UEFI en metal); las mismas líneas que la tanda de H-009 más las cuatro nuevas.
- etapas nuevas, cada una con su mutante: sobre un kernel de producción el módulo no dice
  nada en el arranque salvo su línea y el invitado de anillo 0 corre cuando el monitor lo pide
  (mutante `MUT_PROD_VM_SELFTEST`: la autoprueba corre en producción); y en una CPU emulada
  sin VMX ni SVM el kernel arranca y la primera `SOT_OBJ_VM_*` contesta `-SOT_ENOSYS`
  (mutante `MUT_VMX_UP_NO_READY`: sigue sin preguntar y el kernel se detiene con un fallo de
  página). A mano, además: un Linux invitado arranca hasta su init sobre el kernel de
  producción (`rdtsc;cpuid;rdtsc` mínimo 320 ticks).
- la primera corrida de la tanda dio 136 OK y 1 FAIL en una etapa que este cambio no toca
  (`MUT_VMX_CALIB_UNCHECKED` con el costo en escalón: el mutante dio 246 ticks ocultos y la
  etapa pide más de 300). El kernel de esa etapa es el mismo archivo, byte a byte, antes y
  después de este cambio. Medido aparte: cazado 20 arranques de 20, con cifras de 708 a 1392.
  Queda como propuesta H-039.
- lo que no se comprobó: una máquina real sin la extensión (lo probado es una CPU emulada),
  AMD (solo compila; el camino de SVM sin extensión tampoco), y el módulo usado desde sotOs:
  nada en sotOs pide una VM todavía (V4).

### H-009 · V2 del diseño: el monitor separado de su arranque como tarea raíz
- área: sothyper
- estado: done
- riesgo: medio
- evidencia: `sotkernel/root/vmm_main.c` mezcla el bucle de salidas con el arranque como
  tarea raíz y con los blobs incrustados; `vm-integration-design.md`, paso V2.
- objetivo: mover el monitor a un archivo propio que reciba lo que necesita por una
  estructura (capacidad, frames, imagen del invitado). `vmm_main.c` queda como el `main` de
  prueba sobre él. Sin cambios de comportamiento.
- hecho cuando: `just test-sotkernel-boot` da las mismas líneas `OK`/`SKIP` que antes del
  cambio (comparar los dos registros); el monitor compila solo, sin `start.S` ni
  `vmm_blobs.S`.
- hecho el 2026-12-25: el monitor es `sotkernel/root/vmm_monitor.c` (el archivo de antes,
  movido) y entra por `vmm_run(const struct vmm_boot *)` (`vmm.h`): frecuencia del TSC,
  capacidad con la que se pide la VM, Frame de la RAM, Frame de la ROM, y las tres imágenes
  con su largo. `vmm_main.c` (67 líneas) es la tarea raíz de prueba: comprueba la información
  de arranque, corta los Frames del Untyped raíz, apunta a los blobs y llama al monitor.
  `tools/build_vmm.sh` enlaza primero el monitor solo (`ld -r`, sin `start.S`, sin
  `vmm_main.c`, sin `vmm_blobs.S`) y se detiene si le queda sin definir algo que no sea
  `memcpy`, `memset` o `strlen`; todo monitor que construye la tanda pasa por ahí.
- lo que encontró el enlace a solas: `vmm_acpi.c` leía el largo del firmware directamente del
  blob incrustado para decidir dónde va el bloque PM. Ahora lo recibe (`guest_fw_bytes`), y su
  prueba de host pone esa cifra en vez de fabricar el blob.
- comprobado: etapa nueva en `qemu_test.sh` con su mutante (`MUT_MONITOR_NAMES_BLOB`: un
  monitor que toma la imagen incrustada en vez de la que le dieron no construye, y por ese
  motivo). `just test-sotkernel-boot` con la máquina tranquila: 133 OK, 0 FAIL, 3 SKIP (los
  tres de UEFI en metal, como siempre); contra el registro de H-036 (b), las mismas 135
  líneas `OK`/`SKIP` sin contar cifras, más la de la etapa nueva. `just test` 77/77;
  compila sin `SOTK_VMX`; las dos configuraciones del monitor (Windows, SeaBIOS de
  diagnóstico) compilan; `just test-vmm-console` pasa.
- la primera corrida de la tanda no vale como evidencia: el anfitrión pasó a tener unas 17
  CPU de trabajo ajeno a mitad y dio 127 OK, 5 FAIL, 4 SKIP (dos arranques del invitado que no
  llegaron a su línea, su mutante, y dos guardas de tiempo de IPC). Es el síntoma de H-038.
  No está demostrado que la carga fuera la causa; el mismo árbol, tranquilo, dio 0 FAIL.
- lo que sigue pasando por fuera de la estructura: el disco del host de prueba (`vmm_blk.c`
  toma los puertos de E/S y el Untyped de la tarea raíz por su ranura; es V6), las direcciones
  virtuales fijas donde el monitor mapea RAM y ROM, y el tamaño de la RAM, que es de
  compilación.
- lo que no se comprobó: que otro programa que no sea una tarea raíz pueda arrancar el
  monitor (no existe ninguno; hace falta V4), Windows (no se arrancó) y AMD (solo compila).
  El orden de reserva cambió en el modo con firmware: el Frame de la ROM se corta antes que la
  memoria del disco del host, y antes iba después.

### H-010 · Pruebas de host de PIC y PIT del VMM
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: `pic_write`, `pic_pending`, `pic_taken`, `pit_start`, `pit_poll` en
  `sotkernel/root/vmm_main.c` no tienen prueba; `vm-integration-design.md`, paso V3.
- modelo a seguir: `src/test/vmm_apic_unit/` (el LAPIC y el I/O APIC ya tienen prueba, receta
  `just test-vmm-apic-unit`).
- objetivo: sacarlos a un archivo propio sin cambiar comportamiento y probarlos en el host:
  secuencia de inicialización ICW1–ICW4, máscara, prioridad, EOI, cascada; PIT en modo 2 y 3.
- hecho cuando: receta `just test-vmm-pic-pit` en `test` con un mutante detectado;
  `just test-sotkernel-boot` sin cambios de resultado.
- hecho el 2026-12-24: el modelo pasó sin cambios de lógica a `sotkernel/root/vmm_pic.h`;
  `src/test/vmm_pic_unit/`, 40 comprobaciones, tres mutantes. La cascada no se prueba porque
  no existe: el esclavo solo recuerda su máscara (ver H-020).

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
- estado: done
- riesgo: medio
- resuelto el 2026-12-19 en sesión con una persona, sin commit todavía: `ioapic_write` no
  entrega si remote IRR está puesto (`sotkernel/root/vmm_apic.c`); la entrega ocurre en el EOI.
  Caso 13 de `src/test/vmm_apic_unit/` y mutante `MUT_IOAPIC_UNMASK_IGNORES_RIRR` en
  `just test-vmm-apic-unit`. `just test-sotkernel-boot` con el invitado Linux: 77 `OK`, igual
  que antes del cambio.

### H-013 · Qué accesos son las ~2 000 salidas por EPT por segundo de un invitado con la CPU ocupada
- área: sothyper
- estado: done
- riesgo: bajo
- aceptado: por Lucas el 2026-12-25
- evidencia: `docs/decisions/0009-hybrid-guests.md`, tabla de la línea base: con el invitado
  ocupado y sin E/S hay unas 2 000 salidas `SOT_VMEXIT_EPT` y unas 1 900 `SOT_VMEXIT_INTR` por
  segundo. No se midió a qué direcciones van; el LAPIC emulado es el candidato, sin confirmar.
- hecho el 2026-12-25, solo medir: el monitor cuenta las salidas por EPT por página (24) y, de
  0xFEC00000 para arriba, por registro (40); el byte de operador `0x12` imprime las dos listas
  antes de la línea de contadores, y `guest_exit_rates.py` saca una segunda tabla con las
  cinco páginas y los cinco registros más tocados por carga.
- resultado, dos corridas: todas van a la página del LAPIC, a dos registros. Con la CPU
  ocupada, unas 1 000 escrituras de fin de interrupción (0x0B0) y unas 960 de la cuenta
  inicial del temporizador (0x380) por segundo: dos salidas por tic del invitado. El I/O APIC
  y el HPET solo se tocan al arrancar. La fila por dirección está en el ADR 0009.
- lo que no dice: el invitado de la medida no tiene disco, red ni PCI.

### H-014 · Paso a paso en AMD (I2 del plan híbrido)
- área: sothyper
- estado: needs-human
- riesgo: alto
- evidencia: `sotkernel/core/arch/x86_64/svm_vm.c`, `vm_run`: una corrida con `step` responde
  `-SOT_ENOSYS`, y la salida por permisos (`NPF` con la entrada presente) no pasa por la
  compensación del TSC. En Intel las dos cosas están hechas y probadas (commit de I2).
- falta: una máquina AMD con `kvm_amd nested=1`. El mecanismo es `RFLAGS.TF` más intercepción
  de `#DB`: hay que conservar el TF propio del invitado, que PUSHF/POPF/IRET no lo delaten, y
  limpiar o reinyectar según DR6.BS. Sin ejecutarlo no se puede dar por bueno.
- hecho cuando: en AMD, `just test-sotkernel-boot` pasa la misma etapa de traza que en Intel
  (1900 trampas iguales, costo por instrucción bajo `SOTK_GUEST_HIDE_MAX`) con los tres
  mutantes detectados, y desaparece el `SKIP` de «single-step (I2) is not implemented on AMD».

### H-015 · `rdtsc; cpuid; rdtsc` se ve cuando la salida es fría: falta AMD y falta el metal
- área: sothyper
- estado: needs-human
- riesgo: alto (anillo 0, invariante 2)
- evidencia: pafish v0.6 «traced» y al-khaser v1.1.0 BAD sobre Windows 10 LTSC 2021 en el
  módulo de VM (2026-12-19, Intel anidado). `sotkernel/docs/hybrid-guest-plan.md`, W1.
- hecho en Intel el 2026-12-19: el procesador guarda el TSC del instante de la salida, el
  `rdtsc` que sigue a un `cpuid` se atrapa y se contesta desde ese ancla
  (`anchor_step` en `sotkernel/core/arch/x86_64/vmx_vm.c`). Etapa nueva en
  `just test-sotkernel-boot` (mediana de diez muestras con pausa) y mutante
  `MUT_VM_NO_TSC_ANCHOR`. Medido anidado: mediana 416–852 ticks (antes 3 756–6 497).
- falta: (1) AMD: `svm_vm.c` sigue restando el mínimo; no hay guardado del TSC en la salida,
  hay que atrapar RDTSC y estimar. Necesita máquina AMD. (2) En hardware sin anidar no se ha
  medido nada: anidado, una muestra de cada tantas trae el retraso del hipervisor de abajo
  (decenas de miles de ticks) y la MEDIA, que es lo que mira pafish, se pasa de 1000 en
  parte de las corridas. (3) Un detector que lea el reloj TRES veces ve el coste de la
  segunda lectura atrapada.
- añadido el 2026-12-25, al hacer H-034. Medido en esta máquina: el coste de una salida en
  marcas del TSC no es una constante, cambia con el paso del reloj del núcleo (4,8 a 4,6 GHz,
  un 4 %, durante milisegundos, con la máquina tranquila) y con el núcleo (13 700, 72 500 y
  139 000 según el tipo). El módulo resta mínimos guardados, que salen del momento más rápido.
  **Hipótesis, sin probar**: que la salida «fría» del metal sea en buena parte una salida a
  menos frecuencia (tras una pausa el núcleo vuelve despacio y tarda en subir) y no solo
  cachés fríos; encajaría con los 1477 de mediana. Cómo comprobarlo, ahí: leer APERF y MPERF
  alrededor de la salida (anidado, KVM no los da) y ver si el exceso sigue a ese cociente.
### H-016 · Windows no ve ningún `COM1` en el invitado
- área: sothyper
- estado: needs-human
- riesgo: bajo
- aceptado: por Lucas el 2026-12-25
- evidencia: `echo x > \\.\COM1` da «The system cannot find the file specified» en Windows 10
  sobre el módulo de VM; el DSDT declara `\_SB.COM1` (PNP0501) en `sotkernel/root/vmm_acpi.c`.
- hecho cuando: se sabe por qué `serial.sys` no arranca el dispositivo (prueba de host del AML
  o del 16550 que lo reproduzca) y está arreglado o descartado por escrito.
- hecho el 2026-12-25, sin Windows: COM1 colgaba de `\_SB`, al lado de PCI0, y el `_CRS` de
  PCI0 entrega a sus propios dispositivos los puertos 0 a 0xCF7, que incluyen 0x3F8. El
  teclado PS/2 ya estaba bajo el puente ISA por esa misma razón; el puerto serie no. Ahora
  está en `\_SB.PCI0.ISA_.COM1`. `just test-vmm-acpi-unit` tiene una regla nueva (ningún
  dispositivo de fuera de PCI0 pide un puerto o una dirección de una ventana de PCI0) y el
  mutante `MUT_ACPI_COM1_AT_ROOT`, que cae en esa regla. El invitado Linux encuentra el puerto
  por PnP igual que antes (`00:02: ttyS0 at I/O 0x3f8 (irq = 4)`; era `00:00`).
- descartado al leer: el 16550 del monitor distingue el divisor (DLAB) de los registros de
  datos, que es lo que mira `serial.sys` antes de aceptar un puerto, y contesta 0xC0 en el
  registro de identificación con la FIFO encendida.
- falta: que la colocación sea la causa es una lectura, no está probado en Windows, que se
  arranca a mano. En el invitado: `mode COM1` o `echo x > \\.\COM1` sin error, y «Puerto de
  comunicaciones (COM1)» en el Administrador de dispositivos. Si sigue sin aparecer, el código
  de error del dispositivo en el Administrador dice por dónde seguir.

### H-017 · el apagado de Windows no corta el invitado
- área: sothyper
- estado: needs-human
- riesgo: bajo
- evidencia: tras `shutdown /s` la pantalla queda en negro y el invitado sigue; último puerto
  0xB004 (PM1a_CNT del PIIX4). El DSDT no declaraba `\_S5`: Windows no tenía cómo cortar.
- hecho el 2026-12-24: el DSDT declara `\_S5` (tipo 5) y una escritura en PM1a_CNT con SLP_EN
  y ese tipo termina el invitado (`sotkernel/root/vmm_pm.h`); `just test-vmm-pm-unit` con dos
  mutantes.
- falta: comprobarlo con Windows, que se arranca a mano: `shutdown /s` debe acabar con
  `vmm: the guest powered off (ACPI S5)`. Sin esa corrida no está cerrado.

### H-018 · el invitado no tiene SMBIOS
- área: sothyper
- estado: needs-human
- riesgo: medio (lo que diga la tabla es parte de la persona)
- aceptado: por Lucas el 2026-12-25
- evidencia: al-khaser marca 16 consultas WMI vacías (memoria, sensores, ranuras, conectores)
  y las cadenas del disco y de ACPI. Resultados en `~/.local/share/sotos-guest/results/`.
- hecho cuando: hay tablas SMBIOS generadas desde la persona, con prueba de host, y esas
  consultas dejan de venir vacías en una corrida manual.
- hecho el 2026-12-25, sin Windows: el monitor arma una tabla SMBIOS 2.8
  (`sotkernel/root/vmm_smbios.c`) con el constructor que ya usaban las personas
  (`dave/deception/smbios.c`, ampliado sin cambiar lo que daVE sirve: su tabla sale byte a byte
  igual). Lo que la máquina ES sale de la propia VM: nombre, firma y cachés del procesador por
  CPUID, un procesador, la RAM del invitado como un módulo. Quién DICE ser está en un solo
  archivo, `sotkernel/root/vmm_machine.h`. Estructuras: 0, 1, 2, 3, 4, 7 (una por nivel de
  caché), 16, 17, 19, 20 y 127.
- cómo llega: con firmware, dos archivos de fw_cfg (`etc/smbios/smbios-tables` y
  `-anchor`); sin firmware (Linux directo), la entrada en 0xF0000 y la tabla detrás.
- comprobado: `just test-vmm-smbios-unit` (cuatro procesadores, tres tamaños de RAM, las dos
  entregas, la comprobación del monitor con entradas hostiles; seis mutantes). En la prueba de
  arranque: Linux imprime la identidad que leyó; SeaBIOS y OVMF, sin disco, dejan la tabla del
  monitor (13 estructuras, la identidad, la RAM) y el monitor la relee como un sistema
  operativo. Mutantes: sin colocar, Linux dice «DMI not present»; con el ancla mal, SeaBIOS
  deja su propia tabla («Bochs») y OVMF ninguna.
- la identidad es una decisión de Lucas y no está tomada. Lo que hay mientras tanto no nombra
  fabricante ni modelo («To Be Filled By O.E.M.», BIOS «EDK II», que es el firmware con el que
  arranca Windows). Cambiarla es editar `vmm_machine.h`; las pruebas leen de ahí.
- falta: (1) elegir la identidad; (2) la corrida manual en Windows: de las 16 consultas, esta
  tabla debería contestar 6 (Win32_CacheMemory, Win32_PhysicalMemory, Win32_MemoryDevice,
  Win32_MemoryArray, Win32_SMBIOSMemory, CIM_Memory); que WMI las conteste no está visto.
  Las otras 10 leen la placa (conectores, ranuras, sondas, ventilador) o la zona térmica de
  ACPI: H-037.
- límites: en un procesador híbrido las cachés son las del núcleo donde arrancó el monitor;
  el CPUID del invitado puede dar otras más tarde. Un módulo de 2560 MiB no existe como DIMM.
  Bajo SeaBIOS la tabla dice BIOS «EDK II»: ese camino es de pruebas. AMD: escrito (fabricante
  y hoja de cachés propias) y probado solo en la prueba de host.

### H-019 · una etapa de «módulo de arranque hostil» falla de vez en cuando con exit 35
- área: kernel
- estado: done
- riesgo: desconocido (un pánico del kernel base bajo TCG, sin el módulo de VM)
- aceptado: por Lucas el 2026-12-25
- evidencia: 2026-12-20, `just test-sotkernel-boot`: `hostile boot module 'no_load'` y, otra
  vez, `'truncated'` salieron con 35 en vez de 33; 2 de unas 11 corridas completas. A mano,
  la de `truncated` 40 veces seguidas: 0 fallos. El mensaje del pánico no quedó guardado;
  desde ese día `expect` lo imprime al fallar.
- hecho cuando: se conoce el `PANIC` (la próxima vez que falle queda en el registro) y hay
  una causa, o una prueba que lo reproduce.
- reproducido el 2026-12-25, al hacer K-005: la misma línea de QEMU de la etapa
  (`-kernel … -initrd <módulo> -cpu max`, TCG) con QEMU fijado a un núcleo y bucles ocupados
  en ese núcleo. Kernel de antes: con un bucle, 11 arranques de 20 acaban en 35; con dos, 20
  de 20 con `truncated` y 20 de 20 con `no_load`. Los 51 con el mismo mensaje:
  `PANIC: kassert failed: pc < pa (arch/x86_64/test_sched.c:84)`. El pánico es del autotest
  del planificador, que corre antes de que el kernel mire el módulo: no tiene que ver con el
  módulo hostil, y esas dos etapas solo eran las que estaban arrancando cuando tocó.
- arreglado por K-005 (`b7f8a5bc`). Kernel nuevo, seis bucles en el núcleo de QEMU: 50
  arranques de 50 con `truncated` y 50 de 50 con `no_load` salen con 33.
- lo que no se sabe: que los dos fallos del 2026-12-20 fueran este pánico. Su mensaje no se
  guardó. Lo que hay es que este pánico da ese mismo síntoma en esas etapas con muy poca
  carga ajena, y que en 160 arranques con contención no apareció ningún otro.

### H-020 · el PIT del monitor: la lectura del contador y un plazo vencido
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: `pit_read` en `sotkernel/root/vmm_pic.h` devuelve siempre el byte bajo de lo que
  queda, también cuando el acceso es bajo-alto (un invitado que lee los dos bytes recibe dos
  veces el bajo), y no hay orden de «latch» (0x43 con acceso 0). Si `pit_poll` llega tarde,
  `pit.next_fire - rdtsc()` da la vuelta y la lectura es basura. Linux y Windows no leen el
  canal 0 con el HPET presente; un invitado sin HPET sí lo haría. Visto al escribir la prueba
  de H-010, que no fija ese comportamiento.
- objetivo: lectura en dos bytes con «latch», y cero cuando el plazo ya pasó.
- hecho cuando: `just test-vmm-pic-pit` cubre la lectura bajo-alto con un mutante detectado;
  `just test-sotkernel-boot` sin cambios de resultado.
- hecho el 2026-12-24 (aceptado por Lucas ese día): el canal 0 lee los bytes que pidió la
  palabra de control (bajo, alto, o bajo y después alto), cada byte en vivo como en el chip; la
  palabra de control con acceso 0 es la orden de «latch» y ya no reprograma el canal (antes dejaba
  `access` en 0 y el canal no aceptaba más cuentas); un plazo vencido que nadie sondeó se lee
  como cero. `just test-vmm-pic-pit`: 62 comprobaciones, mutantes `MUT_PIT_READ_LOW_ONLY`,
  `MUT_PIT_LATCH_REPROGRAMS` y `MUT_PIT_LATE_WRAPS` detectados. `just test-sotkernel-boot` rc 0,
  91 OK, 0 FAIL, 3 SKIP, como la línea de base.
- lo que NO está probado: ningún invitado real leyó el canal 0 (Linux y Windows no lo hacen con
  el HPET). La orden de lectura de vuelta (0x43 con los bits 7 y 6 a 1) sigue sin atenderse. En
  un modo periódico, entre el vencimiento y el sondeo el chip real ya habría recargado; aquí se
  lee cero.

### H-021 · En Intel un NMI del host entra al invitado
- área: sothyper
- estado: done
- riesgo: medio
- evidencia: `vmx_vm.c:132` pide solo los bits 0 y 6 del control de pin; sin el bit 3 («NMI
  exiting») el procesador entrega el NMI por el vector 2 del invitado. SVM lo intercepta
  (`svm_vm.c:127`, `I1_NMI`) y lo toma el host. `sotkernel/docs/vm-exits.md`, fila «NMI del host».
- ojo: con el bit puesto el motivo 0 pasa a cubrir excepción **y** NMI, y el `case 0` de hoy
  avanza `rip` creyendo que es un `INT3`; hay que mirar el tipo en la información de la
  interrupción. Y el host tiene que tomar el NMI él mismo después de la salida.
- hecho cuando: el control lleva el bit 3; un NMI termina la corrida con `SOT_VMEXIT_INTR` sin
  tocar `rip`; `just test-sotkernel-boot` sin cambios de resultado; y, si se puede armar, una
  etapa que inyecta un NMI desde el monitor de QEMU mientras corre el invitado, con su mutante.
- hecho el 2026-12-24 (aceptado por Lucas ese día): el control de pin lleva el bit 3. El motivo
  0 mira el tipo: si es un NMI, la corrida termina con `SOT_VMEXIT_INTR` sin tocar `rip`, el
  kernel lo dice («vm: an NMI arrived while the guest ran: the host takes it») y llama a su
  propio manejador con `int $2`, porque la salida ya consumió el NMI. La etapa se pudo armar:
  `tools/guest_nmi_test.sh` arranca el invitado de anillo 0 en su variante que espera
  (`-DWAIT_NMI`) y envía un NMI desde el monitor de QEMU. Antes del cambio, 6 de 6 envíos que
  cayeron con el invitado corriendo le llegaron al invitado. Después, 5 de 5 los tomó el host.
  Tres etapas más: la comprobación y los mutantes `MUT_VMX_NMI_TO_GUEST` (sin el bit) y
  `MUT_VMX_NMI_DROPPED` (sale pero nadie lo toma; ahí se ve además que el invitado sigue donde
  estaba y termina su espera).
- **consecuencia que hay que saber**: el manejador del kernel para un NMI en anillo 0 es un
  `panic`. Antes un NMI de la máquina durante un invitado lo recibía el invitado y el host
  seguía; ahora el host se para con «exception 2 (NMI)». Es lo mismo que ya pasaba con un NMI
  mientras corre el propio kernel, y lo mismo que hace el camino de AMD.
- lo que NO está probado: en hardware real. Cerca de una vez de cada seis el NMI cae mientras
  corre el host y no el invitado (el monitor sondea el puerto serie del host en cada vuelta);
  la etapa repite hasta cinco veces. Que la corrida devuelve `SOT_VMEXIT_INTR` al monitor solo
  se ve con el mutante que no llama al manejador, porque con el código bueno el host se para.

### K-004 · Un NMI mientras corre un hilo de anillo 3 mata a ese hilo
- área: kernel
- estado: done
- riesgo: medio (anillo 0: el despachador de excepciones)
- evidencia: leído al hacer H-021, sin ejecutar. `trap_locked` (`sotkernel/core/arch/x86_64/idt.c`)
  trata el vector 2 como cualquier excepción: desde anillo 0, `panic`; desde anillo 3, el fallo
  va al manejador del hilo o el hilo termina («user fault: vec 2»). Un NMI no lo causa el hilo
  que estaba corriendo: es de la máquina. Hoy nada en el kernel arma una fuente de NMI, así que
  solo llega por un error de hardware o desde fuera (el monitor de QEMU).
- hecho cuando: decidido por escrito qué hace el kernel con un NMI (contarlo y seguir, o parar
  siempre con su diagnóstico), igual desde anillo 0 y desde anillo 3; una etapa que envía un NMI
  desde el monitor de QEMU con un programa de anillo 3 corriendo, y su mutante. Si la decisión
  es seguir, la etapa de H-021 cambia: el host ya no se para.
- aceptado por Lucas el 2026-12-25; hecho ese día. La evidencia, que era lectura, ahora está
  medida: tres veces de tres, una NMI con un programa de anillo 3 corriendo daba `user fault:
  vec 2 … thread 2 ended` y el arranque acababa en `F1 boot ok`.
- la decisión: **parar siempre con su diagnóstico**, igual desde los dos anillos, antes de
  pedir el cerrojo grande y sin pasar por el manejador del hilo. Está en
  `docs/decisions/0010-nmi-policy.md`, con la otra opción y lo que haría falta para ella.
  La tomó Claude y el ADR quedó en `proposed`; **Lucas la aceptó el 2026-12-25** y el ADR está
  en `accepted`. Con esta decisión la etapa de H-021 no cambia.
- tres etapas en `just test-sotkernel-boot`: NMI con el procesador en anillo 3, NMI con el
  procesador ocioso en anillo 0 (el root dormido), y el mutante `MUT_NMI_TO_THREAD` (la
  conducta de antes). `guest_nmi_test.sh` acepta ahora la línea que espera antes de enviar la
  NMI, y `build_root.sh` un `-DROOT_WAIT_NMI=<anillo>`.
- lo que NO está probado: que se decide antes del cerrojo (ninguna etapa tiene otra CPU
  reteniéndolo; es lectura); hardware real; la ventana en que `gs` es el del usuario.

### H-022 · En Intel MONITOR y MWAIT corren en el invitado aunque CPUID dice que no existen
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: `vmx_vm.c:705` tiene `case 36` y `case 39` que inyectan `#UD`, pero `proc_base`
  (`vmx_vm.c:134`) no lleva los bits 10 ni 29, así que esas salidas nunca llegan. `vm_cpu.c:50`
  esconde el bit MONITOR de CPUID. En AMD sí salen y dan `#UD` (`svm_vm.c:129`). Es una forma
  de ver que el procesador no es el que CPUID describe (invariante 1), y en hardware real un
  MWAIT del invitado duerme la CPU de verdad.
- hecho cuando: una etapa de `qemu_test.sh` con un invitado que ejecuta MONITOR y comprueba
  que recibe `#UD`, y el mutante sin los dos bits detectado; `just test-sotkernel-boot` sin
  otros cambios; compila sin `SOT_VMX`.
- hecho el 2026-12-24 (aceptado por Lucas ese día): `proc_base` pide las dos salidas
  (`MONITOR_EXITS`), y los `case 36` y `case 39` que ya inyectaban `#UD` ahora se alcanzan. El
  invitado de la etapa es nuevo: `sotkernel/guest/ring0.S`, 4 KiB que el monitor arranca en el
  vector de reinicio como si fueran un firmware (`tools/build_ring0.sh`), pasa a modo protegido
  con su IDT y dice por el puerto 0x402 qué hizo cada instrucción. Hace falta porque MONITOR y
  MWAIT fallan en anillo 3 antes de que se consulte al hipervisor: un proceso de Linux no puede
  preguntarlo. Antes del cambio: «MONITOR -> ran», «MWAIT -> ran». Después: `#UD` las dos, con
  2 salidas atendidas por el kernel. Dos etapas más en `just test-sotkernel-boot`
  (`MUT_VMX_NO_MONITOR_EXIT` detectado).
- lo que NO está probado: en hardware real. Anidado, el «corre» del mutante es KVM ejecutando
  la instrucción como si no hiciera nada; en una máquina real ese MWAIT dormiría la CPU. Con
  otro KVM debajo (uno que diera `#UD` por su cuenta) el mutante no se distinguiría.

### H-023 · En Intel hay instrucciones del invitado que lo acaban en vez de darle una excepción
- área: sothyper
- estado: done
- riesgo: medio
- evidencia: caen en `default` (`vmx_vm.c:762`, `SOT_VMEXIT_ERROR`): INVEPT (motivo 50) e
  INVVPID (53), que faltan en la lista de `#UD` de `vmx_vm.c:704`; una escritura en CR4 con el
  bit 13 (motivo 28, por la máscara de `vmx_vm.c:173`), donde un procesador sin VMX da `#GP`;
  y un cambio de tarea por hardware (motivo 9), que AMD ejecuta sin salida. Un invitado puede
  acabarse a sí mismo con una instrucción, y esa diferencia con una máquina real se ve.
- objetivo: `#UD` para 50 y 53; `#GP` para la escritura de CR4.VMXE; el cambio de tarea se
  decide aparte (emularlo es mucho código: quizá solo decirlo en el mensaje del monitor).
- hecho cuando: una etapa con un invitado que ejecuta INVEPT y otra que escribe CR4 con el bit
  13, las dos comprobando la excepción, con un mutante cada una; `just test-sotkernel-boot`.
- hecho el 2026-12-24 (aceptado por Lucas ese día): los motivos 50 y 53 entran en la lista de
  `#UD`; el motivo 28 (solo sale una escritura en CR4 que pone VMXE) inyecta `#GP` y CR4 no se
  escribe. Antes: «the VMX module gave up, reason 6 qualification 0x32» en el primer INVEPT.
  Después, con el invitado de anillo 0 de H-022: «INVEPT -> #UD», «INVVPID -> #UD», «CR4.VMXE
  written -> #GP», «CR4.VMXE reads back clear». Cuatro etapas más en `just test-sotkernel-boot`:
  la comprobación, los mutantes `MUT_VMX_INVEPT_ENDS` y `MUT_VMX_CR4_ENDS`, y la del cambio de
  tarea.
- el cambio de tarea por hardware: **no se emula** (decisión escrita en `vm-exits.md`). Sigue
  acabando al invitado, pero el kernel dice por qué. Si algún día hace falta un invitado de 32
  bits con puerta de tarea, es un ítem nuevo.
- lo que NO está probado: en hardware real; ni que Windows o Linux sigan arrancando igual más
  allá de la etapa de Linux de `just test-sotkernel-boot` (Windows es manual).

### H-024 · En AMD corren instrucciones que CPUID esconde, y un OUTS con prefijo puede leer de otro segmento
- área: sothyper
- estado: needs-human
- riesgo: medio
- depende de: H-007 (no hay máquina AMD donde ejecutarlo).
- evidencia, leída y no ejecutada: `svm_vm.c:127`–`129` no intercepta RDTSCP ni INVLPGA; RDTSCP
  está escondido en CPUID (`vm_cpu.c:83`) y en Intel da `#UD`. Para un OUTS, sin la ayuda de
  decodificación el segmento se supone DS (`svm_vm.c:555`), así que un prefijo de segmento se
  ignora.
- hecho cuando: en una máquina AMD, una etapa con un invitado que ejecuta RDTSCP e INVLPGA y
  recibe `#UD`; el caso de OUTS, arreglado o descartado por escrito.
- escrito el 2026-12-24 (aceptado por Lucas ese día), **sin ejecutar en AMD**: `svm_vm.c`
  intercepta RDTSCP (`I2_RDTSCP`) e INVLPGA (`I1_INVLPGA`) y las dos salidas inyectan `#UD`.
  Los números (bit 7 de la segunda palabra de intercepciones, bit 26 de la primera, códigos
  0x87 y 0x7A) salen del manual de AMD de memoria; los dos códigos de salida coinciden con
  `/usr/include/x86_64-linux-gnu/asm/svm.h`, los dos bits de intercepción no tienen con qué
  contrastarse en esta máquina. Compila en cada kernel de `just test-sotkernel-boot`.
- la etapa está escrita en el bloque de AMD de `qemu_test.sh` (el invitado de anillo 0 de
  H-022, que ahora ejecuta también RDTSCP e INVLPGA, y el mutante `MUT_SVM_HIDDEN_INSN_RUNS`),
  y **nunca ha corrido**. En Intel el mismo invitado da `#UD` para las dos (dos etapas más:
  la comprobación y el mutante `MUT_VMX_RDTSCP_RUNS`), lo que prueba el invitado y no el
  código de AMD.
- el OUTS con prefijo de segmento: **descartado por escrito** en `vm-exits.md`, con el motivo
  y lo que costaría arreglarlo. Es una decisión mía sobre un caso que no puedo ejecutar: si no
  convence, vuelve a abrirse.
- falta: una máquina AMD con SVM anidado (H-007) y `just test-sotkernel-boot` en ella. Hasta
  entonces esto es «compila, sin ejecutar».

### H-025 · Asimetrías menores entre VMX y SVM que hoy no ve el invitado
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: `sotkernel/docs/vm-exits.md`. (a) `case 54` de `vmx_vm.c:697` no se alcanza: la
  salida por WBINVD no se pide. (b) El plazo ya vencido solo se comprueba antes de entrar
  dentro de `if (vm.pt)` (`vmx_vm.c:536`); SVM lo comprueba siempre. (c) `qual` de
  `SOT_VMEXIT_ERROR` es el motivo de VMX en un lado y el código de SVM en el otro, y
  `abi.h:241` describe solo el primero. (d) VMX hace VMXON en una sola CPU (`vmx_vm.c:121`);
  SVM sigue a la VM si cambia de CPU (`svm_vm.c:409`). Esto último hay que resolverlo antes de
  que K-003 mueva hilos entre CPUs.
- hecho cuando: cada letra arreglada o descartada por escrito en `vm-exits.md`;
  `just test-sotkernel-boot` sin cambios de resultado.
- hecho el 2026-12-24 (aceptado por Lucas ese día):
  (a) decidido: WBINVD corre en el invitado en Intel y sale en AMD, con el mismo efecto; el
  `case 54` muerto se quitó.
  (b) arreglado: el plazo ya vencido se comprueba antes de cada entrada, con temporizador de
  preempción o sin él. Con `SELFTEST_VMX_NO_PT` (el módulo como en una CPU sin temporizador)
  y el código anterior, una corrida con el plazo vencido entraba y el invitado avanzaba hasta
  su primera E/S; ahora vuelve con motivo 3 y el invitado donde estaba.
  (c) decidido: `qual` de `SOT_VMEXIT_ERROR` sigue siendo el número del propio procesador;
  `abi.h` describe ahora los dos espacios. **Solo cambió el comentario de `abi.h`**, ningún
  valor ni estructura.
  (d) arreglado a medias, que es lo que se puede hoy: el módulo recuerda en qué CPU hizo
  VMXON y una llamada desde otra devuelve `-SOT_EBUSY`. Mover la VM queda para K-003.
  Cinco etapas más en `just test-sotkernel-boot`: tres del plazo (con temporizador, sin él, y
  el mutante `MUT_VMX_DEADLINE_NEEDS_PT`) y dos de la CPU (`SELFTEST_VM_OTHER_CPU` y el mutante
  `MUT_VMX_ANY_CPU`).
- lo que NO está probado: (d) con una segunda CPU de verdad: el planificador no mueve hilos, así
  que la etapa usa un kernel que cree que la VM vive en otra CPU. (b) en una máquina que de
  verdad no tenga temporizador de preempción. Nada de esto en AMD.
- 2026-12-25, la etapa del mutante `MUT_VMX_DEADLINE_NEEDS_PT` falló una vez en una tanda
  («not caught») y, a mano, se escapó en 1 arranque de 24: la corrida volvió como interrumpida
  y con el invitado donde estaba. La lectura, sin medir: el tic del host ya estaba pendiente en
  esa entrada, que entonces acaba antes de la primera instrucción del invitado. Un arranque así
  no dice nada del mutante, así que la etapa hace hasta tres y le basta uno en que el invitado
  se movió. Las dos etapas del kernel correcto no se repiten. El módulo no cambió.

### H-026 · El monitor aceptaba rangos del invitado cuya suma da la vuelta
- área: sothyper
- estado: done
- riesgo: medio (anillo 3, invariante 3; no cambia la ABI)
- evidencia: encontrado el 2026-12-24 al leer `vmm_ahci.c` para su prueba de host (V3).
  (a) `gpa_ptr` (`vmm_main.c`), por donde pasa toda dirección que da el invitado, comparaba
  `gpa + n <= RAM_BYTES_`. Con una `gpa` a menos de `n` de 2^64 la suma da la vuelta, queda
  pequeña y la función devolvía `ram + gpa`: un puntero hasta `n` bytes por DEBAJO de la RAM
  del invitado. `n` lo elige el invitado en una entrada de PRDT de AHCI (hasta 4 MiB) y en una
  transferencia DMA de fw_cfg (hasta 4 GiB). (b) La escritura del único archivo escribible de
  fw_cfg (`etc/ramfb`) comparaba `fw_pos + len > flen` en 32 bits, y la posición la mueve el
  invitado con un «skip» de cualquier longitud: con 0xFFFFFFF0 + 0x20 la suma es 0x10, pasa, y
  se escribía en `ramfb_cfg + 0xFFFFFFF0`. (c) El primer latido del monitor volcaba 2 KiB a
  partir de un puntero de 64 bits leído de la memoria del invitado (0xF0E58), sin validar, en
  todas las compilaciones: resto de la depuración del arranque de Windows.
- hecho el 2026-12-24: `sotkernel/root/vmm_gpa.h` (`span_in`, `gpa_lookup`: ninguna suma de
  dos números del invitado) y `gpa_ptr` pasa a ser `gpa_lookup`; fw_cfg usa `span_in`; el
  volcado queda detrás de `VMM_HOOKBIOS` y pasa por `gpa_ptr`, igual que dos comparaciones del
  recorredor de tablas de esa misma compilación de depuración. De paso: `fwcfg_add_rw` con la
  tabla llena ya no vuelve escribible el último archivo.
- hecho cuando, con rc 0: `just test-vmm-gpa-unit` (223 546 comprobaciones contra la misma
  pregunta hecha en 128 bits; mutante `MUT_GPA_SUM_WRAPS`) y `just test-vmm-fwcfg-unit`
  (`vmm_pc.c` compilado entero dentro de la prueba, 577 comprobaciones; mutantes
  `MUT_FWCFG_WRITE_WRAPS` y `MUT_GPA_SUM_WRAPS`); `just test`; `just test-sotkernel-boot` con
  la misma cuenta de `OK`.
- lo que NO está probado: ningún invitado real intentó ninguna de las tres cosas, así que no
  se sabe si eran explotables o solo tiraban el monitor (debajo de la RAM hay hasta 2 MiB de
  holgura del mismo marco; lo de más abajo no se miró). Con el código anterior la prueba de
  fw_cfg muere por una escritura fuera de todo objeto; eso es lo demostrado. AHCI, la tarjeta
  de red e IDE pasan por `gpa_ptr` pero no tienen prueba de host con direcciones hostiles.

### H-027 · V3: prueba de host de las tablas ACPI; al RSDP del camino con firmware nadie le calculaba la suma
- área: sothyper
- estado: done
- riesgo: bajo (anillo 3; una orden más en el guion del cargador)
- evidencia: `sotkernel/root/vmm_acpi.c` no tenía prueba (V3 de `vm-integration-design.md`:
  «cada archivo `root/vmm_*.c` tiene una receta `test-vmm-…`»). Al escribirla falló en la
  primera comprobación del camino con firmware: `acpi_fwcfg` pone a cero el byte de suma del
  RSDP y el guion `etc/table-loader` tiene órdenes de suma para el RSDT y el FADT pero ninguna
  para el RSDP, cuyo campo `rsdt` sí se parchea. Falta desde `79a60097`; antes de ese commit se
  recalculaba solo la suma extendida, no la de los primeros 20 bytes.
- hecho el 2026-12-24: `src/test/vmm_acpi_unit/` (el constructor compilado entero dentro de la
  prueba). Comprueba firmas, longitudes, sumas, punteros, que cada longitud de paquete del AML
  anide exacta, que cada plantilla de recursos llegue a su marca de fin y que mínimo, máximo y
  longitud de cada rango concuerden; por el camino directo y por el del firmware, EJECUTANDO el
  guion en dos ubicaciones y con la aritmética de suma de SeaBIOS y la de OVMF. Arreglo: una
  orden `ADD_CHECKSUM` para el RSDP.
- hecho cuando, con rc 0: `just test-vmm-acpi-unit` (1618 comprobaciones en tres
  configuraciones: 128 MiB, 2560 MiB y un firmware del tamaño de OVMF; mutantes
  `MUT_ACPI_RSDP_NO_SUM`, `MUT_ACPI_SUM_NOT_ZEROED`, `MUT_ACPI_BAD_PKGLEN` y
  `MUT_ACPI_PCI_WINDOW`); `just test`; `just test-sotkernel-boot` con la misma cuenta de `OK`.
- lo que NO está probado: el cargador de la prueba está escrito a partir de la descripción de
  la interfaz, no es el de SeaBIOS ni el de OVMF, y ningún firmware real se arrancó con el
  guion nuevo. OVMF escribe su propio RSDP, así que el arranque de Windows no debería notarlo,
  pero no se repitió (es manual). La comprobación de alineación de UBSan va apagada en esta
  prueba: el constructor escribe campos sin alinear a través de punteros convertidos.

### H-028 · Con SeaBIOS el FADT queda sin DSDT ni FACS, y ninguna etapa arranca un firmware
- área: sothyper
- estado: needs-human
- riesgo: medio (lo que lee el firmware; el arranque de Windows por OVMF depende de ello)
- evidencia: leído al escribir H-027. Por el camino con firmware `tables()` deja a cero
  `FADT.DSDT` y `FADT.FIRMWARE_CTRL` (`vmm_acpi.c`, `if (hw_reduced || !fw)` e `if (!fw)`) y
  llega al DSDT y al FACS por dos huecos en la cola del blob. OVMF enlaza él mismo esas tablas
  en el FADT al instalarlas; SeaBIOS ejecuta el guion y nada más, así que con SeaBIOS un SO
  encontraría un FADT sin DSDT. Junto con la suma del RSDP (H-027) puede ser la causa del bucle
  de `bootmgr` en modo BIOS que quedó pendiente en `sotkernel/docs/tcb-budget.md` («sigue en el
  bucle», igual que QEMU con `acpi=off`): es una hipótesis, sin comprobar. Además
  `just test-sotkernel-boot` no arranca ningún firmware dentro del monitor: todo el camino de
  `acpi_fwcfg` se prueba hoy solo a mano, con Windows.
- hecho cuando: (1) una etapa nueva arranca SeaBIOS (`/usr/share/seabios/bios.bin`; `SKIP` si
  no está) sin disco en el monitor y comprueba desde el monitor que el RSDP del segmento F suma
  cero y que por él se llega a FADT, MADT, HPET y DSDT; (2) decidido por escrito si el camino de
  SeaBIOS se mantiene (y entonces el guion parchea `FADT.DSDT` como hace QEMU) o se retira;
  (3) Windows por OVMF arrancado a mano una vez después del cambio.
- aceptado por Lucas el 2026-12-25. Hechas (1) y (2) ese día; **falta (3), que es de una persona**:
  `bash sotkernel/tools/run_windows.sh` con la imagen instalada, una vez. Por eso `needs-human`.
- lo medido antes de tocar nada, con una construcción de prueba del monitor (`VMM_TEST_ACPI`)
  que lee las tablas como las lee un SO cuando el firmware dice que no tiene de dónde arrancar:
  con SeaBIOS el RSDP del segmento F suma cero y lleva a FADT, MADT y HPET, pero **el FADT no
  tiene DSDT ni FACS** (la evidencia, ahora ejecutada). Con OVMF el FADT sí los tiene: los
  enlaza él desde los dos huecos de la cola.
- (2) decidido: el camino de SeaBIOS **se mantiene** y el guion parchea `FADT.DSDT` y
  `FADT.FIRMWARE_CTRL` con ADD_POINTER, antes de la suma del FADT, como el guion de QEMU. Los
  dos huecos de la cola del blob desaparecen. Motivo: es un solo guion para los dos firmwares
  (el de la cola solo servía a OVMF), SeaBIOS arranca en menos de un segundo y es la única
  forma barata de probar el camino del firmware sin Windows, y el modo BIOS de Windows sigue
  pendiente. Queda escrito también en `sotkernel/docs/tcb-budget.md`.
- (1) dos etapas nuevas en `just test-sotkernel-boot`, no una: SeaBIOS (RSDP en el segmento F,
  RSDT) y OVMF (RSDP por la tabla de configuración de su tabla de sistema, XSDT), cada una sin
  disco, con 128 MiB, y cada una con su mutante: `MUT_ACPI_FADT_NO_DSDT` (el guion de antes: con
  SeaBIOS el FADT queda sin DSDT) y `MUT_ACPI_DSDT_UNREACHED` (nada en el guion lleva al DSDT:
  OVMF nunca lo ve). El guion de antes no es mutante para OVMF, y la etapa lo dice. Dan `SKIP`
  si falta `bios.bin` u `OVMF.fd`. La prueba de host (`just test-vmm-acpi-unit`) exige ahora
  que el FADT lleve los dos punteros con los dos firmwares, que se sume después de parcheado y
  que no quede nada en la cola; detecta los dos mutantes.
- lo que NO está probado: **Windows no se arrancó** con el guion nuevo, ni por OVMF ni por
  SeaBIOS. OVMF solo, sin disco, instala las mismas 4 tablas y el mismo DSDT (0x216 bytes) con
  el guion nuevo que con el viejo: eso es lo que hay, y no es lo mismo que ver a Windows leerlas.
  La hipótesis sobre el bucle de `bootmgr` en modo BIOS sigue sin comprobar: ahora se puede
  (`BIOS=/usr/share/seabios/bios.bin bash sotkernel/tools/run_windows.sh`, a mano). Nada de esto
  corre en AMD (H-007). Que OVMF sigue cada ADD_POINTER hasta la tabla a la que apunta, y que
  QEMU parchea estos dos campos así, sale de memoria de sus fuentes, no de leerlas hoy.

### H-033 · La etapa del mutante del ancla del TSC no lo detectó una vez de trece
- área: sothyper
- estado: done
- riesgo: bajo (solo la etapa; el módulo no cambia)
- evidencia: 2026-12-25, primera tanda de comprobaciones de H-028
  (`build/night/2026-12-24-manual/H-028-intento1/boot.log`): `MUT_VM_NO_TSC_ANCHOR` midió una
  mediana de 1710 ticks y la raya de `qemu_test.sh` está en 2000, así que la etapa dijo «not
  caught» y la tanda acabó con un FAIL. En las otras doce corridas guardadas el mutante midió
  de 2667 a 4857, y el kernel correcto de 505 a 1200. La segunda tanda, sobre el mismo árbol,
  midió 3743 y pasó entera. H-028 no toca ese camino (las tablas del arranque directo de Linux
  salen byte a byte iguales: lo comprueba `just test-vmm-acpi-unit`). Es la medición, anidada,
  con una raya fija: una vez de trece cae del otro lado.
- hecho cuando: la etapa del mutante no depende de un solo arranque (hasta tres, y basta uno
  por encima de la raya, como los cinco intentos de la etapa del NMI) o se compara con la
  mediana del kernel correcto de esa misma corrida; decidido cuál y por qué; la etapa del
  kernel correcto NO se toca (ahí repetir sería esconder un fallo). Diez tandas seguidas sin
  que falle.
- aceptado por Lucas el 2026-12-25 («Continua»); hecho ese día. Solo cambia la etapa del
  mutante en `sotkernel/tools/qemu_test.sh`; el módulo y la etapa del kernel correcto, no.
- medido, máquina tranquila: el mutante, 30 arranques, mediana de 1628 a 5222, tres por debajo
  de la raya de 2000 (uno de cada diez, como la vez de trece de antes). El kernel correcto, 30
  arranques entre los 12 de hoy a mano y los 18 de las tandas guardadas: de 337 a 1227.
- decidido: hasta tres arranques del mutante y basta uno por encima de la raya. Por qué no
  compararlo con el kernel correcto de la misma corrida: no separa mejor. En la corrida que
  falló el mutante dio 1710 y el correcto 1131 (×1,5); en las demás la razón va de ×2,5 a
  ×5,3, y las dos cifras se mueven con el estado del núcleo (H-034). La pregunta de esta
  etapa es si la medida PUEDE ver el defecto; la del kernel correcto es si lo esconde siempre,
  y esa sigue siendo de un solo arranque.
- control: con el kernel correcto puesto en el lugar del mutante la etapa dice «not caught in
  three boots» (tres veces, nueve arranques: 416 a 760). Tres intentos no convierten un
  kernel correcto en «caught».
- el «hecho cuando» pedía diez tandas seguidas; lo que se corrió: **la etapa sola diez veces
  seguidas** (copia reducida del guion, mismo texto de etapa): diez OK, 2159 a 4499. Más dos
  tandas completas (3332 y 5067; la primera acabó con un FAIL de otra etapa, K-005). No son
  diez tandas completas.

### H-034 · En algunos arranques el coste de salida «oculto» sale unas 550 marcas más alto
- área: sothyper
- estado: done
- riesgo: medio (es la medida del invariante 2; el arreglo toca la calibración del módulo)
- evidencia: 2026-12-25, primera tanda de comprobaciones de K-004
  (`build/night/2026-12-24-manual/K-004-intento1/boot.log`): la etapa «VMX root: the exit cost
  is not hidden» midió 568 con la raya en 300, y la tanda acabó con un FAIL. En las 13 corridas
  guardadas de antes: 44 a 132. No es de K-004: a mano, alternando el kernel del commit
  anterior y el nuevo, ocho arranques de cada uno, el de antes dio 652 y 628 en dos y el nuevo
  550 en uno. En esos arranques las tres cifras de la fase suben juntas (652/709/812 contra
  108/160/278 de un arranque normal) y la medida «as it is» no cambia (13720 a 13800), así que
  lo que cambia es lo que se resta. `vmx_run` (`vmx.c`) resta el MÍNIMO de la fase anterior
  (`hidden_extra = g.rbx - VMX_TARGET_TICKS`): si ese mínimo sale 550 marcas por debajo de lo
  habitual en un arranque, toda la fase siguiente queda 550 por encima. Catorce arranques más,
  con las tres columnas, no dieron ninguno alto, así que **no se vio** ese mínimo bajo: es una
  lectura del código, no una medida. En total hoy: 4 arranques altos de 31.
- por qué importa: es el mismo cálculo que esconde el coste al invitado de verdad; si la
  calibración sale mal en un arranque de cada ocho, ese invitado ve 650 marcas donde debería
  ver 100. Puede tener que ver con que la media de pafish se cumpla solo en 8 de 12 corridas
  (H-005); no está comprobado.
- hecho cuando: (1) el autotest imprime lo que restó (`hidden_extra`) y el mínimo, la media y
  el máximo de la fase de la que lo sacó; (2) treinta arranques seguidos y dicho, con esos
  números, qué pasa en los altos; (3) según eso: otra forma de calibrar (no un mínimo suelto),
  o la etapa repite la calibración, con su mutante. Sin (2) no se toca la raya de la etapa.
- aceptado por Lucas el 2026-12-25 («Continua»); hecho ese día. La raya de la etapa no se tocó.
- la causa, medida. El coste de la MISMA salida en marcas del TSC no es una constante: el TSC
  corre a ritmo fijo y la salida tarda ciclos del núcleo. Fuera de toda VM, un bucle fijo
  fijado a la CPU 1 (4,8 GHz) tarda ×1,000 el 94–97 % del tiempo y ×1,020 / ×1,045 el resto:
  el núcleo baja a 4,7 y 4,6 GHz durante un milisegundo o unos pocos, **también con la máquina
  tranquila**. 4,8/4,6 son 530 marcas de una salida anidada de 12 200. El autotest restaba lo
  medido una fase antes: si la fase oculta cae entera en uno de esos tramos lee 620 en vez de
  100. Eso eran los arranques altos (los dos niveles salen en las tres medidas: 13 700 / 14 300
  sin ocultar, 12 200 / 12 720 la calibración).
- un primer arreglo que NO bastó, y por qué queda escrito: repetir la calibración en una
  cuarta fase y comparar mínimos. Con la máquina tranquila, 48 arranques: 3 dieron 618–622 con
  las dos calibraciones iguales (el mínimo solo necesita UNA muestra rápida, y la fase oculta
  entera fue lenta). Comparar fases enteras no lo ve.
- lo que hay: (1) la última fase son dos medidas intercaladas muestra a muestra, las pares con
  la salida oculta y las impares la calibración otra vez; a cuatro microsegundos, ven el mismo
  reloj. (2) La calibración son dos mitades (pares, impares), cada una con su mínimo: si no
  coinciden, el mínimo de 128 muestras no es una cifra en ese núcleo en ese momento (el otro
  hilo del núcleo ocupado, un núcleo lento donde la salida cuesta 50 000 marcas). El kernel
  dice «it held» solo si todo coincide a 100 marcas (`vm_calib_verdict`, `vmx.h`), y la etapa
  juzga la cifra solo en un arranque así (hasta ocho; si ninguno, `SKIP`, que no es un OK).
- medido con el kernel final, 180 arranques. Máquina tranquila, 60: 59 juzgables, cifra 52 a
  142; el otro lo marcó (638). Con doce bucles ocupados puestos por mí, 120: 79 juzgables,
  cifra 4 a 242; 41 marcados, 29 de ellos por encima de la raya. Ninguna cifra por encima de
  la raya en un arranque juzgable; las 30 que hubo, todas marcadas.
- etapas y mutante: `SELFTEST_VMX_COST_STEP` (cada salida cuesta 600 marcas más desde la fase
  oculta → «it MOVED»), `SELFTEST_VMX_COST_UNEVEN` (las muestras impares de la calibración
  cuestan 300 más → «it is NOT ONE figure») y `MUT_VMX_CALIB_UNCHECKED`, que da por buena
  cualquier calibración, detectado en los dos casos.
- lo que NO arregla, y también está medido: **el módulo de verdad tiene la misma
  sensibilidad**. `vmx_vm.c` resta mínimos guardados (`emin`, `wmin`) y `svm_vm.c` el mínimo
  del autotest. La etapa «a traced instruction costs the process» (raya 4000): 1427 a 2577 en
  ocho arranques con la máquina tranquila; con mis doce bucles, 2752 a 428 469 en once (diez
  por encima de la raya). La primera tanda de este ítem falló justo ahí (4484) con la máquina
  cargada por procesos que no eran míos. Queda como H-036.
- sin probar: AMD. `svm.c` lleva el mismo intercalado y el mismo veredicto, y el programa
  invitado es el mismo; **escrito y compilado, nunca ejecutado** (H-007). Los dos ganchos
  `SELFTEST_VMX_COST_*` son solo de Intel. Hardware sin anidar: nada.

### H-035 · En Intel un evento cortado a media entrega se pierde
- área: sothyper
- estado: done
- riesgo: medio (anillo 0, en el camino de toda salida; un error ahí entrega dos veces)
- evidencia: leído el 2026-12-25, sin ejecutar. Si una salida llega mientras el procesador
  está entregando una interrupción o una excepción al invitado, el procesador lo anota: en
  Intel en la información de vectorización por IDT (campo 0x4408 del VMCS), en AMD en
  `EXITINTINFO`. `svm_vm.c:478` la copia de vuelta a `EVENTINJ` en cada salida. `vmx_vm.c` no
  lee ese campo nunca (lee 0x4400, 0x4402, 0x4404, 0x440C y 0x440E), así que el evento no se
  vuelve a entregar. Si era una interrupción que el monitor inyectó, para el monitor ya salió
  de su modelo: el invitado pierde un tic o la interrupción de un disco.
- cuándo puede pasar: la entrega escribe en la pila del invitado y lee su IDT. Con todo el
  RAM mapeado de entrada eso no sale. Sí sale con una trampa de permisos de I1 puesta sobre
  la página de la pila o de la IDT (vigilar escrituras en una página del kernel del invitado
  es justo para lo que está I1), y con un invitado que ponga la pila en una dirección sin
  mapear.
- hecho cuando: el invitado de anillo 0 con la pila en una página que el monitor vigila
  contra escritura y una interrupción inyectada: la recibe exactamente una vez, y el monitor
  ve antes su salida de permisos; mutante sin la reinyección (la interrupción no llega);
  la fila de `sotkernel/docs/vm-exits.md` pasa a «igual»; `just test-sotkernel-boot` sin FAIL.
  En AMD queda leído, como todo (H-007).
- aceptado por Lucas el 2026-12-25 («Continua»); hecho ese día.
- reproducido antes de tocar nada (ya no solo leído): invitado de anillo 0 (`guest/ring0.S`
  con `-DCUT_DELIVERY`) que programa una interrupción del temporizador y deja la página de su
  pila de solo lectura para el monitor (`VMM_TEST_PROT`). Con el kernel de antes, 3 de 3: «the
  interrupt cut off mid-delivery NEVER arrived (the monitor saw its write to the stack's
  page)». El monitor ya la había dado por tomada, así que tampoco llegaba ninguna otra.
- el arreglo (`vmx_vm.c`): tras cada salida se lee la información de vectorización por IDT
  (0x4408); si es válida, el evento vuelve a la inyección de la entrada siguiente tal cual,
  con su código de error (0x440A), la longitud de la instrucción si era un `INT`, y sin el
  bloqueo de NMI si era un NMI. Con el arreglo, 3 de 3: «arrived once, after the monitor saw
  its write». El invitado da tres vueltas más por el hipervisor con las interrupciones
  abiertas antes de contar: una segunda copia habría llegado ahí.
- etapa y mutante en `just test-sotkernel-boot`: `MUT_VMX_NO_REINJECT` (la interrupción no
  llega nunca). La fila de `sotkernel/docs/vm-exits.md` pasa a «igual»: 13 iguales, 3 sin
  explicar.
- lo que NO está probado: solo la interrupción externa inyectada cortada por una trampa de
  permisos sobre la pila. Una excepción del propio invitado, un `INT n` o un NMI cortados a
  media entrega van por el mismo código y **no tienen prueba**. Tampoco la IDT vigilada. Si
  la entrega se corta por una dirección sin mapear, el monitor sigue decodificando la
  instrucción de `rip` como si ella hubiera hecho el acceso: es de antes y sigue igual (haría
  falta un campo nuevo en `abi.h`, que no se tocó). AMD: `svm_vm.c` ya lo hacía; su etapa
  está escrita y **sin ejecutar** (H-007). Hardware sin anidar: nada.

### H-036 · Lo que el módulo esconde se calibra una vez y la máquina cambia de paso
- área: sothyper
- estado: done
- riesgo: alto (anillo 0, invariante 2)
- aceptado: por Lucas el 2026-12-25
- evidencia: H-034, 2026-12-25. Con la máquina tranquila una instrucción trazada le cuesta al
  proceso invitado 1427 a 2577 marcas (ocho arranques); con doce bucles ocupados en el
  anfitrión, 2752 a 428 469 (once arranques). El módulo resta mínimos guardados (`emin`,
  `wmin` en `vmx_vm.c`; `svm_cpuid_extra` en `svm_vm.c`) y la misma salida cuesta otro número
  de marcas cuando el núcleo cambia de paso de reloj, el hilo pasa a un núcleo más lento o el
  otro hilo del núcleo está ocupado. Un invitado lo ve sin más que medir dos veces.
- dos partes, separables: (a) las etapas de tiempo del módulo (`a traced instruction`,
  `rdtsc;cpuid;rdtsc costs a process`, el ancla) fallan con carga ajena en el anfitrión: que
  digan `SKIP` cuando el arranque no es juzgable, como hace ya el autotest, en vez de un FAIL
  que no es del cambio. (b) El módulo: escalar lo que resta por el reloj del núcleo en ese
  momento (APERF/MPERF en el metal; anidado no existen) o fijar el hilo de la VM a un núcleo.
- hecho cuando: (a) con doce bucles ocupados la tanda no da FAIL en esas etapas (da OK o
  SKIP) y con la máquina tranquila las juzga; (b) decidido por escrito qué garantiza el
  invariante 2 cuando el anfitrión cambia de frecuencia, y una etapa que lo mida.
- (a) hecho el 2026-12-25. Cada arranque cronometrado de `qemu_test.sh` mide el trabajo que
  hizo el anfitrión mientras tanto y que no era suyo (tiempo ocupado de `/proc/stat` menos el
  tiempo de CPU de su propio QEMU), en CPU. Tres etapas de Intel y su gemela de AMD pasan por
  `timed`: cifra dentro de la raya, OK; fuera de la raya con el anfitrión tranquilo, FAIL;
  fuera de la raya con más de 1,0 CPU de trabajo ajeno (`SOTK_FOREIGN_MAX`), SKIP, que no es
  un OK. Una cifra que falta, un reloj que retrocede o una mediana de cero siguen siendo FAIL.
  La prueba de la consola del monitor medía el atraso del reloj del invitado contra diez
  segundos fijos; ahora contra lo que tardó esa misma corrida en levantar al invitado, y un
  reloj un minuto atrasado o adelantado sigue dando FAIL (control nuevo en la receta).
- medido con el anfitrión ocupado por otros trabajos de Lucas (5 a 7 CPU ajenas): la
  instrucción trazada, 3097 a 10 668 marcas en diez arranques, cinco por encima de la raya; el
  guion reducido con las etapas tal como están, cuatro veces: un SKIP y ningún FAIL. Con el
  mutante `MUT_VMX_NO_TSC` en el lugar del kernel correcto: tres SKIP con el anfitrión ocupado
  y tres FAIL si se sube el umbral a 10 CPU. Ese es el precio: con el anfitrión ocupado una
  falla de verdad en estas etapas no se juzga.
- visto después, en la tanda de H-016 (2026-12-25): con unas 11,7 CPU de trabajo ajeno, seis
  etapas del invitado Linux dieron FAIL y no eran etapas que juzgan un tiempo: eran arranques
  que no llegaron a su línea esperada (tres etapas y los tres mutantes que dependen de ellas).
  El mismo árbol, con la máquina tranquila: 125 OK, 0 FAIL. (a) no cubre ese caso: un arranque
  que no termina con el anfitrión ocupado sigue siendo FAIL.
- lo que falta de (a): no hubo máquina tranquila para correrlo. Que ahí el trabajo ajeno mida
  menos de 1,0 CPU está visto solo por las piezas (el QEMU propio se descuenta bien: 3,6 s de
  CPU en una ventana de 3,7 s). El umbral de 1,0 CPU está elegido, no medido: no hay datos
  entre un anfitrión tranquilo y cinco CPU de trabajo ajeno. No se usaron los doce bucles del
  enunciado para no frenar más los otros trabajos.
- (b) el 2026-12-25: la decisión está redactada y sin firmar en
  `docs/decisions/0011-invariant-2-and-the-hosts-pace.md`, con tres opciones (decir el
  límite; escalar por APERF/MPERF; fijar núcleo y paso en el metal) y la recomendación de
  quien la redactó: la primera ahora, la tercera para el metal después de K-003. La etapa que
  lo mide está en `qemu_test.sh`: arranca el invitado otra vez con un bucle ocupado por cada
  dos CPU, que ella misma lanza y para, y escribe las dos cifras. Mide; no juzga la cifra.
  Dos corridas con 5 a 6 CPU ajenas de base: 3518 y 3946 marcas; con los bucles encima, 9743
  y 254 745. En una tercera, con 10,7 CPU ajenas, el invitado no llegó a dar cifra: la etapa
  dice SKIP en ese caso.
- con la máquina tranquila (tanda de (b), `build/night/2026-12-24-manual/H-036b/`): el trabajo
  ajeno medido fue 0,0 CPU, las tres etapas de tiempo se juzgaron y dieron OK (352, 716 y 2184
  marcas), y la etapa que mide dio 2184 marcas sin carga y 3539 con sus once bucles
  (11,3 CPU). Eso cierra lo que (a) tenía sin ver en una máquina tranquila; el umbral de
  1,0 CPU sigue elegido, no medido.
- firmada el 2026-12-25: Lucas aceptó la recomendación (decir el límite ahora; fijar núcleo y
  paso en el metal después de K-003; no escalar por APERF/MPERF). El texto del invariante 2
  lleva desde ese día la condición «mientras el núcleo que corre a la vCPU mantiene su paso»
  (skill `sothyper`, `tools/console/status.json`). El estado del invariante sigue siendo «no
  cumple» por los 1477 ticks del metal (H-015).

### H-037 · el SMBIOS del invitado no describe la placa
- área: sothyper
- estado: needs-human
- riesgo: medio (es identidad: qué conectores y ranuras tiene la máquina)
- aceptado: por Lucas el 2026-12-25; espera a que elija la identidad de máquina de H-018, de la que depende
- evidencia: de las 16 consultas WMI que al-khaser encuentra vacías, 10 no las contesta la
  tabla de H-018: Win32_Fan, Win32_VoltageProbe, Win32_PortConnector, CIM_Sensor,
  CIM_NumericSensor, CIM_TemperatureSensor, CIM_VoltageSensor, CIM_PhysicalConnector, CIM_Slot
  (estructuras 8, 9, 26, 27 y 28) y los contadores de zona térmica (un `\_TZ` en el DSDT).
- hecho cuando: la identidad elegida en H-018 trae su lista de conectores, ranuras y sondas,
  el constructor las emite, `just test-vmm-smbios-unit` las lee, y en una corrida manual esas
  consultas dejan de venir vacías. La zona térmica, aparte, con su regla en
  `just test-vmm-acpi-unit`.
- depende de: la identidad de H-018.

### H-038 · con el anfitrión ocupado, un arranque del invitado que no termina es FAIL
- área: sothyper
- estado: done
- riesgo: bajo (solo la prueba)
- aceptado: por Lucas el 2026-12-25
- evidencia: tanda de H-016 del 2026-12-25 (`build/night/2026-12-24-manual/H-016/boot.log`):
  con unas 11,7 CPU de trabajo ajeno, seis etapas del invitado Linux dieron FAIL porque el
  arranque no llegó a su línea esperada; el mismo árbol con la máquina tranquila, 0 FAIL.
  H-036 (a) solo cubre las etapas que juzgan un tiempo.
- hecho cuando: está medido cuánto tarda cada arranque del invitado con 0, 4 y 12 CPU de
  carga ajena, y un arranque que agota su tiempo con el anfitrión ocupado dice SKIP con la
  misma regla de H-036 (a); con el anfitrión tranquilo sigue siendo FAIL.
- medido el 2026-12-25 (60 arranques; segundos desde que arranca la tarea raíz hasta la
  última línea del invitado, con un kernel sin la correa para ver también los que pasan de
  ella). El trabajo ajeno es el medido en cada arranque, no el pedido: no hubo máquina
  tranquila, así que **el caso de 0 CPU no está medido**.

  | bucles propios | trabajo ajeno medido | arranque Linux | arranque con traza | pasan de 5 s |
  | --- | --- | --- | --- | --- |
  | 0 | 5,2 a 7,9 CPU | 3,25 a 4,00 s | 3,37 a 4,16 s | 0 de 20 |
  | 4 | 5,3 a 11,0 CPU | 3,23 a 4,12 s | 3,42 a 4,00 s | 0 de 20 |
  | 12 | 15,6 a 17,4 CPU | 4,01 a 7,25 s | 4,04 a 7,34 s | 14 de 20 |

  La tarea raíz de un kernel de prueba tiene cinco segundos (`root.c`); pasado ese tiempo el
  kernel sigue, termina con rc 33 y al invitado le faltan sus líneas. Con seis CPU ajenas el
  margen es de un segundo.
- el cambio (`sotkernel/tools/qemu_test.sh`, solo la prueba): los arranques de invitado
  (Linux sobre VMX y SVM, y los de firmware) pasan por `gb`, que los acota como a los de
  tiempo. Si el arranque agotó su tiempo (la línea de los cinco segundos del kernel, o el
  `timeout` de QEMU) con más de `FOREIGN_MAX` (1,0 CPU) de trabajo ajeno, añade una línea
  al serial, y lo que se juzgue sobre ese serial y no esté (`expect`, un mutante «not
  caught», una cifra de `timed` que falta) dice `SKIP · … NOT JUDGED`. Lo que el arranque sí
  mostró se juzga igual, y un pánico en el log del invitado sigue siendo FAIL.
- comprobado con arranques reales y las funciones de la propia tanda, con catorce bucles
  propios (17,6 a 19,9 CPU ajenas): de cinco arranques, cuatro agotaron los cinco segundos y
  sus tres juicios dijeron SKIP; el que terminó se juzgó normal (y un defecto que no mostró
  fue FAIL). Con `SOTK_FOREIGN_MAX=9999`, que hace contar a cualquier anfitrión como
  tranquilo, los cuatro arranques cortados de cinco dieron FAIL en sus tres juicios.
- dos tandas completas con el cambio:
  - con el anfitrión cargado como estaba (`build/night/2026-12-24-manual/H-038-cargado/`,
    12 a 17 CPU ajenas en los arranques afectados): 131 OK, **0 FAIL**, 9 SKIP. Seis etapas
    pasaron de OK a SKIP y ninguna otra cambió: cuatro mutantes y una etapa cuyo arranque
    se cortó, y una de tiempo que ya cubría H-036. Son del mismo grupo que dio los seis FAIL
    de la tanda de H-016.
  - con menos carga (`…/H-038/`): 137 OK, 0 FAIL, 3 SKIP (los tres de UEFI en metal, sin
    verificar); las 140 líneas iguales a las de la tanda de H-039, cifras aparte.
  - en las dos: `just test` 78 de 78, kernel sin VMX y las dos configuraciones del monitor
    compilan.
- no comprobado: un arranque cortado en una máquina de verdad tranquila (se usó el umbral
  subido en su lugar); el lado SVM, que nunca corrió; un arranque de firmware cortado.
- no tocado: la correa de cinco segundos. Con el margen medido, alargarla quitaría más
  SKIP que esta regla; es una decisión aparte.

### H-039 · la etapa del mutante de calibración juzga un solo arranque y una vez no lo cazó
- área: sothyper
- estado: done
- riesgo: bajo (solo la prueba)
- aceptado: por Lucas el 2026-12-25
- evidencia: tanda de H-008 del 2026-12-25 (`build/night/2026-12-24-manual/H-008/boot.log`):
  `FAIL · broken VMX root (MUT_VMX_CALIB_UNCHECKED): not caught (hidden: 246)`, con el
  anfitrión tranquilo. La etapa arranca una vez el kernel mutante con
  `SELFTEST_VMX_COST_STEP` y pide que la cifra oculta pase de 300. El mismo kernel, arrancado
  20 veces aparte, dio de 708 a 1392 las 20. Un arranque de 29 conocidos no llegó.
- sin explicar: por qué ese arranque dio 246. Puede ser que el mínimo saliera de una muestra
  tomada en otro núcleo o a otro paso de reloj; no está medido.
- hecho cuando: está medido en 200 arranques con qué frecuencia el mutante da menos de 300 y
  qué dice el kernel de su calibración en esos arranques, y la etapa o bien repite como
  `held_boot` (hasta ocho) o bien juzga otra cifra, sin dejar de cazar al mutante.
- medido el 2026-12-25, 200 arranques por tanda, con el anfitrión haciendo de 1,5 a 10 CPU
  de trabajo ajeno (mediana 5,7; no hubo máquina tranquila):
  - el mutante con el escalón (`SELFTEST_VMX_COST_STEP` + `MUT_VMX_CALIB_UNCHECKED`): 197
    dieron de 650 a 3102 marcas y **3 dieron 208, 54 y 0**. Con el de la tanda de H-008 son
    4 de 229 arranques conocidos, un 1,7 %.
  - qué dice el kernel de su calibración en esos tres: la calibración tomada entre las
    muestras ocultas quedó a 116, −46 y −202 marcas de la de antes, cuando el escalón de la
    prueba la sube 718 (mediana de los 200). O sea: la calibración se tomó en un tramo en que
    la salida costaba de 500 a 800 marcas más que durante la fase oculta, y esa bajada se
    comió el escalón de 600. Es la explicación que la evidencia tenía como posible; el
    porqué de cada bajada (paso de reloj, otro núcleo) sigue sin separar. En un arranque la
    calibración salió de 57 798 antes y 19 466 durante: el hilo cambió de núcleo.
  - control, el kernel SIN mutar con el mismo escalón: 200 de 200 dijeron «it MOVED»; ninguno
    dio a la vez «it held» y una cifra sobre la raya. Cuatro dieron 300 o menos (0, 26, 60,
    282), los cuatro marcados.
  - la etapa hermana (`SELFTEST_VMX_COST_UNEVEN` + el mutante): 200 de 200 cazados (mitades a
    262..1182 marcas). No se toca.
- el cambio (`sotkernel/tools/qemu_test.sh`, solo la prueba): la etapa arranca el mutante
  hasta ocho veces, como `held_boot`, y le basta un arranque que diga «it held» con la cifra
  sobre la raya; si no fue el primero, la línea dice cuál. Repetir no la hace pasar sola: sin
  la mutación ningún arranque cumple las dos cosas (el control de arriba).
- comprobado reproduciendo los arranques grabados contra la función de la etapa: mutante,
  193 ventanas de ocho, cazado en las 193 (191 al primer arranque, 2 al segundo); sin mutar,
  25 ventanas, ninguna; ocho arranques bajos seguidos, «not caught».
- tanda completa (`build/night/2026-12-24-manual/H-039/`): arranque 137 OK, 0 FAIL, 3 SKIP
  (los tres de UEFI en metal, sin verificar); la etapa cazó al mutante al primer arranque
  (790 marcas). `just test` 78 de 78; kernel sin VMX y las dos configuraciones del monitor
  compilan.
- visto de paso y sin tocar: la etapa del kernel correcto con el escalón («it MOVED», un
  arranque) falla si la bajada natural deja la diferencia en 100 o menos. Pasó en 1 de los
  400 arranques con escalón (−46). Ahí repetir sí podría tapar un detector roto: queda
  anotado, no propuesto.

### K-005 · El autotest del planificador compara dos relojes y una vez perdió la carrera
- área: kernel
- estado: done
- riesgo: bajo (solo el autotest de arranque: `test_sched.c` y el hilo `t_busy` de `user_prog.S`)
- aceptado: por Lucas el 2026-12-25
- evidencia: 2026-12-25, primera tanda de comprobaciones de H-033
  (`build/night/2026-12-24-manual/H-033-intento1/boot.log`): un arranque del kernel base bajo
  KVM con dos CPU acabó en `PANIC: kassert failed: pc < pa (arch/x86_64/test_sched.c:84)`, y
  las dos etapas que juzgan ese arranque dieron FAIL. H-033 solo toca `qemu_test.sh`. A mano,
  treinta arranques de ese mismo kernel con la misma línea de QEMU: ninguno.
- la causa, que estaba leída y ahora está reproducida: el hilo que gira contaba 100 M de marcas
  del TSC y el que duerme, 20 tics del temporizador. Con QEMU fijado a un núcleo y seis bucles
  ocupados en ese mismo núcleo, el kernel de antes falla 12 arranques de 12 bajo KVM (todos en
  la aserción de la línea anterior, `a->ticks_run > 4`, que es la misma carrera vista antes) y
  6 de 6 bajo TCG (4 ahí y 2 en `pc < pa`). Con dos bucles y TCG, 20 de 20 en `pc < pa`.
- hecho el 2026-12-25: el que duerme deja una marca en la memoria que comparten los cuatro
  hilos y el que gira espera esa marca; el TSC queda solo como tope (3·10⁹ marcas, alrededor
  de un segundo). `KASSERT(*mark == 1)` añadida. Con la misma contención el kernel nuevo: 12 de
  12 y 6 de 6, y 200 arranques de 200 bajo KVM (cuatro núcleos, seis bucles en cada uno).
- tres etapas nuevas en `just test-sotkernel-boot`: (1) el mutante `MUT_SLEEP_WAKES_LATE`, un
  dormido que despierta cinco segundos tarde, salta en `pc < pa` (el que gira agota su tope);
  (2) `SELFTEST_SCHED_HOLE`, un hueco hecho a propósito, el hilo de arranque retiene el
  temporizador 200 M de marcas a los diez tics del giro, que es lo que le hace a una CPU
  virtual un anfitrión cargado: la prueba pasa; (3) ese mismo hueco con el giro como era
  (`MUT_SPIN_BY_TSC`): salta en `pc < pa`.
- distinto de lo que pedía el ítem: el mutante es «despierta cinco segundos tarde» y no «no
  despierta hasta que no queda nadie» (con el tope de un segundo el efecto es el mismo y es una
  línea); los 200 arranques fueron con seis bucles en el núcleo de QEMU y no con doce bucles
  sueltos, porque ahí el kernel de antes falla siempre y con doce sueltos casi nunca.
- lo que no arregla: el tope sigue siendo del TSC. Un anfitrión que retenga la CPU virtual
  alrededor de un segundo entero durante el giro todavía haría fallar la prueba.

### H-029 · V3: prueba de host del AHCI con direcciones y longitudes hostiles
- área: sothyper
- estado: done
- riesgo: bajo (prueba; el modelo no cambia salvo lo que la prueba encuentre)
- evidencia: `sotkernel/root/vmm_ahci.c` (511 líneas) toma del invitado la lista de órdenes, la
  tabla de órdenes, cada entrada de PRDT (dirección de 64 bits, hasta 4 MiB) y la dirección de
  las FIS recibidas, y no tiene prueba de host; es el dispositivo por el que se vio H-026. Leído
  y sin probar: `READ LOG EXT` escribe cada página al principio del PRDT y cuenta 512 bytes por
  cada una, así que con más de una página informa de más bytes de los que escribió.
- modelo a seguir: `src/test/vmm_fwcfg_unit/` (el archivo entero dentro de la prueba, la RAM del
  invitado en un bloque del montón de su tamaño exacto, `gpa_ptr` real).
- hecho cuando, con rc 0: `just test-vmm-ahci-unit` en `just test`, con la secuencia de un
  controlador (IDENTIFY, lecturas y escrituras de 28 y 48 bits, PACKET con READ(10)), los
  casos hostiles (PRDT fuera de la RAM, que termina en 2^64, LBA más cuenta fuera del disco,
  `CLB` y `FB` fuera de la RAM) y al menos un mutante.
- hecho el 2026-12-24 (aceptado por Lucas ese día): `src/test/vmm_ahci_unit/`, 61108
  comprobaciones (60000 son la de «no pidió nada fuera del disco» tras cada orden al azar).
  La RAM del invitado se compara byte a byte con una copia después de cada orden: solo cambia
  lo que la orden nombra. Mutantes: `MUT_GPA_SUM_WRAPS`, `MUT_AHCI_NO_LBA_BOUND`,
  `MUT_AHCI_LOG_REPEATS` y `MUT_AHCI_BAD_POINTER_SILENT`.
- lo que encontró, arreglado en el mismo commit: (1) `READ LOG EXT` de más de una página, como
  estaba leído; ahora las páginas van una tras otra y la cuenta es la de lo escrito. (2) Una
  orden cuya lista o cuya tabla no estaba en la RAM desaparecía: `PxCI` limpio, sin error y sin
  interrupción. Ahora el puerto marca error fatal de bus (`PxIS` bit 29), se para, y esa orden
  y las siguientes quedan en `PxCI` hasta que el controlador limpia `ST`.
- lo que la prueba NO encontró: ningún acceso fuera de la RAM ni fuera de los discos, con
  ninguna de las direcciones hostiles ni en las 60000 órdenes al azar.
- lo que NO está probado: ningún sistema operativo real ejerció el camino del error fatal; el
  bit 29 y «las órdenes quedan en `PxCI`» salen de la especificación AHCI de memoria. Windows
  no se arrancó después del cambio (es manual), aunque el camino normal no cambia: `run_slot`
  devuelve 0 siempre que la lista y la tabla están en la RAM. El modelo sigue rechazando una
  entrada de PRDT que no sea de sectores enteros (la prueba lo fija como está, no lo juzga).
  El IDE (`vmm_ide.c`) sigue sin prueba de host.

### H-030 · El canal 2 del PIT tiene el mismo defecto de lectura que tenía el canal 0
- área: sothyper
- estado: done
- riesgo: medio (Linux puede calibrar su reloj con este canal)
- evidencia: visto al hacer H-020. `pit2_read` (`sotkernel/root/vmm_pc.c`) devuelve siempre el
  byte bajo, y `pit2_ctl` toma la orden de «latch» (acceso 0) por un modo y deja el canal sin
  cargar. La calibración rápida de Linux (`quick_pit_calibrate`) lee el canal 2 de dos en dos
  bytes y hoy tiene que estar fallando y cayendo en otro método; arreglarlo puede cambiar con
  qué calibra el invitado, y con ello las etapas de tiempo: por eso va aparte.
- hecho cuando: una prueba de host del canal 2 (lectura bajo-alto, «latch», puerta del puerto
  0x61) con su mutante; `just test-sotkernel-boot` con la línea «tsc: Detected» del invitado
  igual que antes o la diferencia explicada.
- hecho el 2026-12-25 (aceptado por Lucas el 24): el canal 2 lee de dos en dos bytes, toma la
  orden de «latch» sin perder la cuenta, se para con la puerta bajada (y en los modos 2 y 3
  recarga al subirla), sigue desde 0xFFFF tras el final en modo 0, y hace la cuenta sin el
  producto que se salía de 64 bits a la hora y pico de cargada. `just test-vmm-pit2-unit`
  (38852 comprobaciones con tres frecuencias de TSC; mutantes `MUT_PIT2_READ_LOW_ONLY`,
  `MUT_PIT2_LATCH_REPROGRAMS`, `MUT_PIT2_GATE_IGNORED` y `MUT_PIT2_TICKS_OVERFLOW`). Contra el
  modelo anterior la prueba falla en la primera lectura de dos bytes.
- **la evidencia de arriba estaba mal en un punto**: en esta máquina Linux no calibra con el
  canal 2. El invitado recibe las hojas 0x15 y 0x16 de CPUID y toma de ahí la frecuencia; su
  registro no tiene la línea «Fast TSC calibration», ni antes ni después. Arranqué el invitado
  cuatro veces con el monitor de antes y cuatro con el nuevo: «tsc: Detected» sigue en cada
  arranque a lo que el propio sotKernel midió al arrancar (entre 2995,45 y 2996,02 MHz, con los
  dos monitores), no al cambio.
- lo que NO está probado: ningún invitado real lee el contador del canal 2 en esta máquina.
  En AMD no hay hoja 0x15 y Linux sí llamaría a `quick_pit_calibrate`: antes fallaba en la
  primera vuelta y caía en la calibración lenta; ahora puede salirle bien o mal según lo que
  cueste cada lectura del puerto, y no se ha ejecutado (H-007). La orden de relectura del 8254
  (puerto 0x43 con los bits 7 y 6 puestos) sigue sin atender en los dos canales. El modo 3 con
  una cuenta impar se trata como la par de debajo.

### H-031 · El invitado puede poner en CR4 bits de características que CPUID le esconde
- área: sothyper
- estado: done
- riesgo: medio
- evidencia: visto al hacer H-023. La máscara de CR4 del módulo de Intel lleva solo el bit 13
  (`F_CR4_MASK` en `vmx_vm.c`). Cualquier otro bit que el procesador real acepte lo acepta el
  invitado sin salida, también los de características que `vm_cpu.c` esconde en CPUID: en un
  procesador que de verdad no las tuviera, esa escritura daría `#GP`. Con SMXE (bit 14) puesto,
  GETSEC sale con el motivo 11, que cae en `default` y acaba al invitado. No se ejecutó ningún
  caso: falta saber qué bits esconde CPUID y cuáles acepta esta máquina.
- hecho cuando: una tabla, en `vm-exits.md`, de cada bit de CR4 contra lo que CPUID anuncia al
  invitado; los que no se anuncian, en la máscara con `#GP`; una etapa del invitado de anillo 0
  que intenta poner uno y su mutante. Lo mismo mirado en `svm_vm.c`, que no intercepta ninguna
  escritura en CR4 (sin ejecutar: H-007).
- hecho el 2026-12-25 (aceptado por Lucas el 24), en Intel: `vm_cr4_allowed()` (`vm_cpu.c`)
  saca de las respuestas de `vm_cpuid()` los bits de CR4 que un procesador con ese CPUID acepta;
  todo lo demás va en la máscara de CR4 del VMCS, se lee como 0 y ponerlo da `#GP`. VMXE y SMXE
  nunca entran. La tabla está en `vm-exits.md` («CR4, bit por bit»).
- medido antes y después con el invitado de anillo 0 (`-DWITH_CR4_BITS`), anidado: antes ponía
  UMIP, OSXSAVE y PKE; ahora los tres dan `#GP`, DE (que CPUID sí anuncia) entra y se lee, y
  GETSEC da `#UD`. Etapa nueva y mutante `MUT_VMX_CR4_OPEN` en `just test-sotkernel-boot`.
  Linux arranca igual, a mano y en su etapa.
- una cosa de la evidencia no se pudo reproducir aquí: SMXE ya daba `#GP` antes del cambio,
  porque KVM no ofrece SMX y lo rechaza él. Que «con SMXE puesto GETSEC acaba al invitado»
  sigue siendo lectura del código, no una ejecución.
- lo que NO está probado: hardware sin anidar (qué bits acepta el procesador real es lo que
  cambia); Windows no se arrancó con la máscara nueva (es manual), y si pone un bit sin mirar
  CPUID recibirá `#GP` donde antes no; los números de bit de CPUID salen del manual de memoria
  (los de CR4 coinciden con `asm/processor-flags.h`, salvo KL, PKS y UINTR, que no están ahí).
- AMD: mirado y **no escrito**. `svm_vm.c` no intercepta ninguna escritura en CR4, y hacerlo
  obliga a llevar a cabo a mano cada escritura (con su vaciado de TLB) en el camino de todo
  arranque. Sin máquina donde ejecutarlo es H-032.

### H-032 · En AMD el invitado puede poner en CR4 bits de características que CPUID le esconde
- área: sothyper
- estado: proposed
- depende de: H-007 (una máquina AMD)
- riesgo: alto (toda escritura en CR4 de todo invitado pasaría por código nuevo)
- evidencia: lo que queda de H-031. En Intel la máscara de CR4 lo resuelve sin emular nada. SVM
  no tiene máscara: `svm_vm.c` no intercepta escrituras en CR4, así que el invitado pone
  cualquier bit que el procesador real acepte (PCIDE, OSXSAVE, PKE, UMIP, CET según el modelo),
  aunque `vm_cpuid()` no anuncie la característica. Leído, sin ejecutar.
- lo que haría falta: interceptar la escritura (palabra de intercepciones de CR, bit 20; salida
  0x14), sacar el registro de la ayuda de decodificación (o decodificar la instrucción donde no
  la haya), dar `#GP` si el valor lleva un bit fuera de `vm_cr4_allowed()` y, si no, escribir
  CR4 en el VMCB, pedir el vaciado de TLB cuando cambian PGE, PAE, PSE o SMEP, y avanzar. Un
  error ahí rompe todo arranque en AMD de formas difíciles de ver (entradas de TLB globales
  que sobreviven a un cambio de PGE).
- hecho cuando: en una máquina AMD, la etapa del invitado de anillo 0 con `-DWITH_CR4_BITS` en
  el bloque de AMD de `qemu_test.sh` da lo mismo que en Intel, con su mutante, y Linux arranca.

### H-040 · las etapas arrancan el kernel invitado que haya en la variable, sin decir cuál
- área: sothyper
- estado: done
- riesgo: bajo (solo la prueba)
- aceptado: por Lucas el 2026-12-25 (ADR 0012 y su enmienda: sotOs identifica el kernel por su
  suma, que queda en un archivo versionado, y la etapa dice qué kernel corrió y falla si la
  suma no coincide)
- evidencia: `qemu_test.sh` arrancaba lo que `LINUX_BZIMAGE` nombrara y solo exigía
  `Linux version 6\.`. Dos tandas con kernels distintos daban registros que no decían con cuál
  se habían hecho, y las medidas del tablero se mezclaban.
- hecho cuando: la tanda dice qué kernel arrancó antes de sus etapas de Linux, falla si su suma
  no está en un archivo versionado, y eso tiene su prueba de host con mutantes.
- el cambio (solo la prueba):
  - `sotkernel/tools/guest-kernel.lock`: una línea por kernel aceptado, con su suma, su papel
    (`stages`, exactamente uno; `reference`, para comparar a mano) y un nombre. Hoy: el del
    perfil `guest-test` de sotLinux (Linux 6.18.71) para las etapas, y el `vmlinuz-virt`
    6.18.60 de Alpine como referencia.
  - `sotkernel/tools/guest_kernel_id.sh`: busca la suma de una imagen en ese archivo y dice una
    línea, `OK` con el nombre o `FAIL`.
  - `qemu_test.sh` lo llama antes de las etapas de Linux, en VMX y en SVM.
  - `just test-guest-kernel-id`, en la lista de `just test`.
- comprobado el 2026-12-25:
  - `just test-guest-kernel-id`: 10 OK. Mutantes: la imagen con un byte más, un archivo vacío,
    sin archivo, un papel que nadie definió, dos kernels para las etapas, una suma de 63 dígitos.
  - tanda completa con el kernel fijado y la máquina tranquila: rc 0 en 424 s, 138 OK, 0 FAIL,
    3 SKIP (los tres de UEFI, sin verificar). La línea nueva nombra
    `sotlinux-guest-test-6.18.71`; las otras 140, cifras aparte, son las de la tanda de H-001
    con el kernel de Alpine.
  - mutante de la tanda entera, con el mismo kernel y un byte más al final: rc 1 en 425 s,
    137 OK, 1 FAIL, 3 SKIP. El FAIL es la línea nueva, con la suma y «is not in
    guest-kernel.lock»; las otras 140 líneas no cambian.
  - `just test-vmm-console` pasa con ese kernel; `just test`, 80 de 80.
  - los dos registros están en `build/night/2026-12-25-manual/H-040/` (`boot.log` y
    `mutante.log`), donde la consola web los lee.
- no comprobado: el lado SVM, que nunca corrió. El kernel y el monitor no cambiaron: no hay
  nada que compilar con y sin `SOTK_VMX=1`.
- fuera del repositorio: `tools/night/night.env` apunta al kernel de sotLinux, y deja el de
  Alpine en `LINUX_BZIMAGE_REF`. Para cambiar el kernel de las etapas se cambia el archivo de
  sumas en el mismo commit que informa la tanda con el nuevo.

### H-041 · `run_linux.sh` solo arranca el userland que él mismo arma
- área: sothyper
- estado: done
- riesgo: bajo (solo una herramienta de mano)
- aceptado: por Lucas el 2026-12-25 (ADR 0012, punto 4 de «Dónde esta propuesta se aparta de
  las notas», y su enmienda: el perfil `minimal` lo consume la consola a mano)
- evidencia: el guion armaba siempre su initramfs alrededor de un BusyBox estático. No había
  forma de arrancar sobre el monitor un sistema con su propio `init`.
- hecho cuando: `ROOTFS=<cpio> LINUX=<bzImage> bash sotkernel/tools/run_linux.sh` arranca ese
  initramfs tal cual, y el camino de antes sigue igual.
- el cambio: `ROOTFS` en `run_linux.sh`. De paso el guion dice qué kernel arranca, con el
  nombre de `guest-kernel.lock` si está ahí; si no está lo avisa y sigue, porque a mano se
  puede arrancar cualquiera.
- comprobado el 2026-12-25:
  - sin `ROOTFS`: `just test-vmm-console` pasa, con sus dos mutantes.
  - con `ROOTFS`: el perfil `minimal` de sotLinux (su kernel y su userland) arranca sobre el
    monitor hasta pedir usuario, da una sesión de `root` por la consola serie, corre un
    programa en C enlazado dinámicamente con su glibc, y se apaga en orden con `poweroff`:
    el monitor termina la corrida (rc 33). Con `reboot` baja en orden igual, y el monitor lo
    toma también como el fin: la máquina no vuelve. Tres veces, las tres igual. La sesión la
    maneja y la juzga la prueba de sistema de sotLinux, no este repositorio.
  - la cabecera del guion decía que no había apagado por ACPI; con ese kernel lo hay, y ahora
    lo dice.
  - lo que esa sesión encontró está en H-042.
- no comprobado: AMD; más de 128 MiB.

### H-042 · un Linux sobre el monitor anota cuatro errores que en QEMU/KVM no anota
- área: sothyper
- estado: needs-human
- aceptado: por Lucas el 2026-12-26, como incidencia reproducible de compatibilidad y de
  diagnóstico. El veredicto negativo se conserva: la prueba de `minimal` sobre el monitor sigue
  fallando en su paso «limpio», y no se relaja para que pase. No bloquea el cierre de
  sotLinux 0.1, cuyo alcance es QEMU/KVM. Queda en `needs-human` y no en `todo` porque antes de
  tocar nada faltan las dos decisiones de diseño de abajo.
- riesgo: medio (toca la línea de arranque que el monitor da a Linux y sus registros de ACPI)
- evidencia: tres kernels sobre el monitor, el 2026-12-25 y el 26: el del perfil `minimal` de
  sotLinux (seis arranques), y los dos de `guest-kernel.lock`, el de las etapas y el de Alpine
  (un arranque cada uno, con el initramfs de `run_linux.sh`). El registro del kernel de los
  tres trae los mismos cuatro mensajes de nivel error:

  ```
  PCI: Fatal: No config space access function found
  ACPI Error: Could not enable GlobalLock event
  ACPI Error: No response from Global Lock hardware, disabling lock
  ACPI Error: Could not enable RealTimeClock event
  ```

  y estos avisos: dos de ACPI que acompañan a esos errores, `i8042: Warning: Keylock active`,
  `i8042: Failed to disable AUX port, but continuing anyway... Is this a SiS?`,
  `x86/CPU: Running old microcode`, `APIC: Stale IRR: …00000001`,
  `acpi PNP0A03:00: MMCONFIG is disabled` y `PCI: System does not support PCI`. La imagen de
  `minimal` en QEMU/KVM a secas: ningún mensaje de nivel error entre 247, y ninguno de esos
  avisos en su consola.
- por qué importa: cualquier proceso con permiso para leer el registro del kernel lo ve. Una
  máquina cuyo bloqueo global de ACPI no responde y que no tiene acceso al espacio de
  configuración PCI no se parece a un PC. Las etapas no lo ven: su `init` no lee niveles.
- leído, sin ejecutar: el primero sale de `pci=off` en la línea de arranque que el monitor le
  da a Linux (`vmm_monitor.c`). Los de ACPI, de que las tablas declaran el bloque PM1a_EVT y
  Linux escribe ahí los bits de habilitación de dos eventos fijos, los relee y no los encuentra.
- lo que haría falta decidir antes de tocar nada: si el monitor guarda esos bits o si las
  tablas dejan de declarar esos eventos; y si un Linux arrancado por el monitor puede ver el
  PCI que el monitor ya emula para un firmware. Lo segundo es además lo que un invitado con
  disco necesita.
- hecho cuando: el paso «limpio» de la prueba de `minimal` sobre el monitor pasa (ningún mensaje
  de nivel error), las etapas siguen dando lo mismo, y hay una etapa propia que lee los niveles
  del registro del invitado, con su mutante.
- dónde está la evidencia: los mensajes con su nivel, kernel por kernel, en
  `build/night/2026-12-26-manual/H-042/`, que no se versiona; y en el repositorio de sotLinux,
  con el registro de su cierre de 0.1.
- no comprobado: AMD; qué de esto ve un Windows; si cada aviso, uno por uno, aparece también
  en un PC de verdad con ese kernel (el de microcódigo puede venir del procesador anfitrión).

## Kernel

### K-001 · `SYS_SLEEP` suma los ticks sin comprobar desborde
- área: kernel
- estado: done
- riesgo: medio
- evidencia: `sotkernel/core/arch/x86_64/syscall.c`, caso `SYS_SLEEP`:
  `sched_block(sched_current, sched_ticks + tf->rdi)` con `rdi` del anillo 3. Un valor cercano
  a 2^64 da un plazo ya vencido. Hoy es inofensivo (el hilo despierta enseguida), pero es
  aritmética de usuario sin `__builtin_add_overflow`, contra la regla del proyecto.
- objetivo: saturar el plazo. Añadir el caso a las pruebas de arranque del planificador.
- hecho cuando: `just test-sotkernel` (sin contar TLA+, ver E-001) y `just test-sotkernel-boot`
  pasan; `just sotkernel-loc` dentro del tope; el caso nuevo falla si se quita la saturación.
- hecho el 2026-12-24: `sched_deadline` satura (también en `sched_wait_all_user_until`); el caso
  está en la prueba del planificador y el mutante `MUT_SLEEP_WRAP` se detecta en el arranque.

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
- cuando se mueva un hilo entre CPUs: el módulo de VM de Intel se niega desde otra CPU
  (`-SOT_EBUSY`, H-025). El paso que mueva hilos tiene que mover también la VM o fijar a su CPU
  el hilo que la maneja, y cambiar la etapa «a call from a CPU other than the VM's».

## sotOs

### S-001 · Avisos del compilador en `src/orch` y `src/lucas`
- área: sotos
- estado: done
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
- medido el 2026-12-25, antes de tocar nada: recompilando las 317 unidades propias con sus
  órdenes de la construcción, 35 avisos (no 32) más los dos `#warning` deliberados. Los que la
  evidencia no nombraba: 14 de truncado y no 5 (`execve.c` ×4, `backends_static.c`,
  `backends_proc.c`, `handlers_abi.c`, `lucas_l1.c`, `dave_box.c`), sangría engañosa en
  `src/sotfs/graph.c` y `dave/nt/peb.c`, una macro definida dos veces, cuatro parámetros sin
  uso, `badge` también en `sotinit/main.c`, un puntero a `main` convertido a otro tipo en
  `src/root/start.c`, una comparación siempre falsa en `src/root/bootstrap.c`, el comentario
  de la cabecera generada `persona_packages.h` y un aviso del enlazador en el vDSO.
- hecho el 2026-12-25: `just build` con todas las fuentes propias recompiladas (378 pasos, 311
  compilaciones de C) da solo los dos `#warning` deliberados: el de `persona_identity.h` y el
  de `ssh_weakcreds.h`, que es de la misma familia y la evidencia no nombraba. `just test`
  77/77 (una receta nueva). `just demo-ssh` PASS.
- dos avisos eran defectos:
  - `sotfs_free_inode` (`src/sotfs/graph.c`): la limpieza de la ranura había quedado fuera de
    su guarda desde 6a5773fa (una línea metida entre un `if` sin llaves y su sentencia). Con
    un id que no nombra ningún inodo ponía a cero 72 bytes delante de la tabla, que es lo
    primero del grafo. Ninguno de los cinco llamadores de hoy pasa un id así (leído, no
    medido). Prueba nueva `just test-sotfs-free-inode-unit` con su mutante
    (`MUT_SOTFS_FREE_INODE_UNGUARDED`: 72 bytes escritos delante del grafo con cada uno de
    los cinco ids malos).
  - `renameat2(RENAME_EXCHANGE)` (`src/lucas/handlers_abi.c`): el nombre temporal
    `<nuevo>.sotos-xchg` se cortaba con un camino de 245 bytes o más, y con 255 quedaba igual
    al camino nuevo. Ahora un camino que no deja sitio al sufijo se rechaza con
    `ENAMETOOLONG`. Leído, no corrido: ninguna prueba llega a `renameat2`.
- los otros doce de truncado, uno por uno: en seis el corte podía ocurrir y se agrandó el
  búfer a su peor caso (el documento sembrado de daVE, la línea de `/etc/passwd` de la
  persona, `/proc/sys/kernel/hostname` con un nombre de más de 24 bytes, dos líneas de error
  con un código de tres cifras, el estado de la persona diseñada); en `rpm -qi` las tres
  partes de la versión se nombran donde están en vez de copiarse a búferes más chicos; el
  saludo de `ssh` sale en dos escrituras que caben; en el intérprete de la persona se
  comprueba el retorno y un nombre que no cabe no se busca; y en `<nombre>.bin` el largo ya
  estaba comprobado y se copia con ese largo. Ninguno se silenció con un pragma.
- lo que no se comprobó: ninguno de los cortes se provocó en la imagen (haría falta una
  persona con campos de 60 a 95 bytes); la salida de siempre es la que `just demo-ssh` mira.
  `vdso.so` es el mismo archivo byte a byte con y sin el aviso del enlazador.

### S-002 · procd guarda una ranura donde va un pid
- área: sotos
- estado: done
- riesgo: medio
- evidencia: `src/procd/handlers_lifecycle.c:90` hace `p->ppid = req->caller_slot`, y el
  comentario del archivo (línea 19) dice que el hijo hereda `parent->synthetic_pid`. Hoy no
  se nota porque el llamador es 0.
- objetivo: decidir con el código cuál es el contrato (los consumidores de `ppid`:
  `procd_table_first_zombie_child`, `wait4`, `/proc`) y hacer que el código y el comentario
  digan lo mismo, con una prueba de host de SPAWN con un padre de ranura y pid distintos.
- hecho cuando: la prueba nueva está en `test` y falla con el código de hoy si el contrato es
  el del comentario; `just test` pasa; `just demo-ssh` PASS.
- hecho el 2026-12-24: el contrato es el pid (`wait` busca hijos por `synthetic_pid`, `fork` y
  `clone` lo anotan así, y `truth_core.c` lo traduce como pid). SPAWN anota ahora el pid de
  quien ocupa la ranura que llama, o 0 si no hay nadie vivo ahí. `just test-procd-spawn-unit`:
  con el código anterior el padre no podía cosechar a su hijo en cuanto una ranura se reusaba.
  Hoy todos los llamadores de orch pasan ranura 0, así que en el sistema no cambia nada.

### S-003 · La figura de capas del PDF se sale del margen
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: `pdflatex` reporta `Overfull \hbox (12.7pt too wide)` en la figura «capas» de
  `docs/architecture/sotos-arquitectura.tex`.
- objetivo: ajustar anchos de esa figura.
- hecho cuando: tres pasadas de `pdflatex` sin `Overfull` por encima de 1pt y sin referencias
  indefinidas; el PDF regenerado queda junto al `.tex`.
- comprobado el 2026-12-25, sin cambiar el documento: ya estaba resuelto. El desborde de
  12,7pt era del `.tex` anterior (10cf7089, líneas 231 a 250; compilado hoy lo sigue dando) y
  se fue al reescribir el documento en 2cb43ef1. El `.tex` de hoy, en tres pasadas: un solo
  `Overfull`, de 0,62pt (línea 210, una ruta en la tabla de componentes), ningún aviso de
  LaTeX y ninguna referencia indefinida; 33 páginas. El PDF confirmado tiene el mismo texto
  que el recién compilado (`pdftotext` sin diferencias), así que no se regeneró.

### S-004 · Campaña M-FULL de arranques independientes
- área: sotos
- tipo: campaña
- estado: done
- riesgo: bajo
- objetivo: `python3 tools/full-boot-campaign.py --boots 12 --out "$NIGHT_OUT/S-004"` sobre
  una imagen recién construida en el árbol del turno (leer antes su `--help`: la batería
  completa puede requerir `just build-full`).
- hecho cuando: el informe da cuántos arranques pasaron, fallaron o no se pudieron evaluar y
  qué dijo el canal enmarcado de cada uno. No cierra M-FULL: aporta una noche de evidencia.
- corrida el 2026-12-25 por la tarde (no de noche), sobre la imagen 854a5790 recién
  construida con el árbol limpio, perfil FULL; evidencia en
  `build/night/2026-12-24-manual/S-004/` (un renglón por intento en `campaign.log`, que la
  consola web lee como una corrida; la carga del anfitrión cada 10 s en `carga.txt`).
- resultado, doce intentos: **11 pasaron, 0 fallaron, 1 no se pudo evaluar**.
  - los 11 evaluados: las dos fixtures (`ransomware-demo`, `udp-send`) arrancaron, ninguna
    cadena de fallo en el serial (ABSENT las cinco que se buscan), canal enmarcado
    INTACT con 4431 registros en cada uno, y el canal reproduce el serial crudo, que tenía
    2 o 3 líneas rotas por intento. De 34 a 51 s cada uno.
  - el intento 12 no arrancó: `BLOCKED: another QEMU is running` (un QEMU de otro trabajo de
    la máquina estaba vivo en ese instante; no se paró). No dice nada de la imagen.
- el anfitrión no estaba tranquilo: entre 4 y 19 CPU ocupadas de 22 durante los intentos
  (trabajo ajeno más el QEMU propio); los tres primeros, con 16 a 19, tardaron 50 s y los
  demás unos 35. Pasaron igual.
- aparte, para tener un duodécimo arranque evaluado: `S-004-suplemento/`, un intento con la
  máquina casi quieta: pasó, canal INTACT con 4429 registros, 31 s. Y
  `S-004-suplemento-bloqueado/`, un intento que lancé con dos QEMU ajenos vivos por un
  descuido en mi espera: bloqueado, sin evaluar.
- lo que esto no dice: doce arranques no acotan un fallo de uno en doce (con 12 de 12
  buenos, un fallo de 1 en 12 se habría escapado una vez de cada tres). M-FULL sigue abierto.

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
- estado: done
- riesgo: bajo
- evidencia: `docs/architecture/04-mmap-compartido.md`, paso M1. No toca `handlers_mem.c`.
- objetivo: `include/lucas/page_cache.h` (tabla (inodo, página) → entrada con contador y bit
  de sucio; buscar, tomar, soltar, listar sucias, truncar), sin dependencias del kernel.
- hecho cuando: `just test-page-cache-unit` en `test`, bajo ASan/UBSan, con dos mutantes
  detectados (soltar sin decrementar; truncar sin desprender).
- hecho el 2026-12-24: `include/lucas/page_cache.h`, solo cabecera. La clave lleva la sesión
  (regla de tiers del diseño). La prueba compara 200 000 operaciones al azar contra un modelo
  ingenuo. Nada lo usa todavía: M2 es el paso que lo conecta a `handlers_mem.c`.

### S-008 · B1a: la auditoría de bloques distingue «nombrado por el WAL» de «de nadie»
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: `docs/architecture/05-sotfs-bloques-huerfanos.md`, paso B1. La auditoría de
  `src/sotfs/blkdev.c` (`sotfs_blk_audit_begin`, `_claim`, `_orphans`) da una sola cifra:
  bloques marcados en el mapa que el grafo no reclama. Para poder liberar hay que saber cuáles
  de esos nombra todavía algún registro del WAL.
- objetivo: solo la parte pura, en `src/sotfs/blkdev.c` e `include/sotfs/blkdev.h`: una
  función `sotfs_blk_audit_name(int blk)` que marca un bloque como nombrado por el WAL, y una
  consulta que devuelve las dos cifras por separado (nombrados sin dueño, y de nadie) con una
  muestra de cada clase. `sotfs_blk_audit_orphans` conserva su firma y su resultado.
  **No se toca la reproducción del WAL ni la línea de arranque, y no se libera nada**: eso es
  S-010.
- hecho cuando, con rc 0: `just test-blkdev-unit`, con casos nuevos en
  `src/test/blkdev_unit/blkdev_unit.c` (un bloque reclamado y nombrado no es huérfano; uno
  nombrado y sin reclamar cuenta como «nombrado»; uno marcado que nadie nombra ni reclama
  cuenta como «de nadie»; nombrar un bloque fuera de rango o sin marcar no cambia las cifras)
  y el mutante `MUT_BLK_AUDIT_IGNORES_NAMES` detectado, además del que ya existe; `just test`.
- hecho el 2026-12-24: `sotfs_blk_audit_name` y `sotfs_blk_audit_split`; los cuatro casos
  pedidos y el mutante nuevo. Nada lo llama en el arranque: eso sigue siendo S-010.

### S-010 · B1b: la reproducción del WAL nombra sus bloques y el arranque da las dos cifras
- área: sotos
- estado: needs-human
- riesgo: medio
- depende de: S-008.
- evidencia: mismo paso B1. Entra en la imagen: cambia la reproducción del WAL
  (`src/sotfs/wal_replay.c`) y la línea `[sotfs] blkdev · post-init` de
  `src/lucas/backends_sotfs.c`, que lee `tools/wine-prefix-persist-gate.sh`.
- falta: decidir el formato de la línea. Hoy es `used= live= orphaned= aliased=`; añadir un
  campo no rompe al gate, cambiar el significado de `orphaned=` sí.
- hecho cuando: `just demo-ssh` PASS con la línea nueva en el serial;
  `tools/wine-prefix-persist-gate.sh` sigue leyendo `orphaned=` y `aliased=`.

### S-011 · Una prueba de la flota depende de la memoria libre del host y falla a veces
- área: sotos
- estado: done
- riesgo: bajo
- aceptado: por Lucas el 2026-12-25
- evidencia: `host/sothostd/tests/fleet.rs`,
  `lanzar_varias_de_una_vez_no_pasa_la_guarda_con_la_misma_ram_libre`: lee `MemAvailable` real
  y fija `min_free_mb` con 120 MiB de holgura. El 2026-12-19 falló una vez dentro de
  `just test` (la segunda VM arrancó) y pasó tres veces sola y en la corrida siguiente; la
  memoria disponible del host se había movido entre la lectura y el lanzamiento.
- reproducido el 2026-12-25: con un proceso que toma y suelta 600 MiB cada 60 ms la prueba
  falla 16 corridas de 20, de tres maneras (la segunda VM arranca; la primera no cabe; con la
  primera apagada la segunda sigue sin caber).
- hecho el 2026-12-25: el daemon lee la memoria disponible del archivo que dice
  `[fleet] meminfo` (por omisión `/proc/meminfo`), que se inyecta en cada instancia igual que
  el margen, y la prueba pone un archivo fijo con una cifra que ningún host tiene (2^30 MiB):
  si la guarda leyera la memoria real, la primera VM no cabría. Con la misma carga, 20
  corridas de 20. Dos mutantes nuevos en `tools/sothostd-auth-mutants.py`
  (`flota-memoria-archivo-ignorado`, `flota-meminfo-sin-inyectar`).
- lo que sigue leyendo la máquina: lo que una VM ya ocupó (el RSS del QEMU de mentira, unos
  MiB contra una holgura de 136).

### S-012 · un nombre de máquina de más de 64 bytes desborda el campo de `uname`
- área: sotos
- estado: done
- riesgo: bajo
- aceptado: por Lucas el 2026-12-25
- evidencia: visto al cerrar S-001. `persona/persona.c` acepta un `hostname` de hasta 95
  bytes y `persona_validate` (`persona/invariants.c`) solo comprueba que no esté vacío;
  `src/lucas/handlers_proc.c` lo copia con `strcpy` a `utsname.nodename`, que es de 65. Las
  personas del árbol tienen nombres cortos y la persona diseñada por fw_cfg se rechaza con
  más de 23 caracteres: hace falta un `.toml` nuevo con un nombre largo para llegar. Leído,
  no provocado.
- hecho cuando: `persona_validate` rechaza un nombre de máquina de más de 64 bytes (el
  límite de Linux) con un veredicto propio, hay un caso en la prueba de host de la persona y
  su mutante, y `uname` no usa `strcpy` para ese campo.
- qué hacía el desborde (leído al arreglarlo): los hasta 31 bytes de más caían en el campo
  siguiente de la misma estructura (`release`), que se llena después. No se escribía fuera
  de la estructura: `uname -n` habría contestado los primeros 65 bytes del nombre pegados
  al release del kernel.
- hecho el 2026-12-25:
  - `persona_validate` rechaza un nombre de más de 64 bytes con `PERSONA_ERR_HOSTNAME_LONG`
    («nombre de maquina de mas de 64 bytes»). Vale para los dos caminos por los que entra
    una persona: el catálogo (`persona/catalog.c`) y fw_cfg (`src/orch/main.c`), que ya
    llamaban a la validación.
  - `uname` llena sus campos variables (nombre, release, versión) con `lx_uts_set`
    (`include/lucas/uts_field.h`), que no escribe más de 64 bytes y un cero. La versión del
    kernel de una sesión admite 79 bytes y también iba con `strcpy` a un campo de 65; la más
    larga del catálogo mide 61, así que hoy no desbordaba.
  - `just test-persona-invariants-unit` (nueva, en `just test`: 78 de 78): cinco casos nuevos
    en `tests/persona_invariants.c` (64 bytes pasa; 65 y 95 se rechazan por ese motivo; un
    `.toml` con 80 bytes se lee entero y se rechaza), la prueba de `lx_uts_set` con el campo
    entre dos vecinos con patrón, y dos mutantes (`MUT_PERSONA_HOSTNAME_UNBOUNDED`,
    `MUT_UNAME_FIELD_UNBOUNDED`), detectados los dos.
  - de paso: `tests/persona_build.sh` (invariantes, pureza y señuelos de la persona) no la
    corría `just test`; ahora sí, dentro de esa receta.
  - en la imagen: `just demo-ssh` PASS y `uname -a` contesta la misma línea de antes
    (`Linux prod-db-01 6.6.30-0-lts #1-Alpine SMP PREEMPT_DYNAMIC 2024-05-22 10:00:00 x86_64`).
  - no comprobado: el desborde no se provocó en la imagen antes del arreglo, ni se arrancó la
    imagen con una persona de nombre largo después (el catálogo la rechaza al cargar: leído).

### S-009 · B3 del diseño: liberar al arrancar los bloques de nadie
- área: sotos
- estado: needs-human
- riesgo: alto
- evidencia: `05-sotfs-bloques-huerfanos.md`, paso B3.
- falta: es la única parte que escribe en disco. Necesita B1 y B2 medidos en imágenes reales
  y una decisión explícita.

### S-013 · Una caja sin sesión recibe éxito por escrituras que no se guardan
- área: sotos
- estado: done
- riesgo: medio
- resuelto el 2026-12-28: Lucas firmó la decisión 2 del ADR 0013. Su árbol de procesos pasa a una
  vista propia (`src/lucas/file_view.c`). Antes, 15 de 15 desmentidas; ahora `just gate-coherence reread`
  exige 0 y da 0, y falla con `MUT_VIEW_ALONE`.

### S-014 · Vías que llegan a la verdad desde Tier 1 y Tier 2
- área: sotos
- estado: done
- riesgo: medio
- cerrado el 2026-12-28 con la decisión 2, y probado por `tier-reread`: `ftruncate`, `copy_file_range`, la
  vuelta a disco de un mapeo compartido, `rename` y `unlink` en Tier 1.
- cerrado el 2026-12-29, lo que quedaba: los enlaces simbólicos van por vista, `/dev/shm` es un subárbol de sotFS, y un socket
  local pasa si la otra punta es de la misma vista y si no, no. Aparecieron dos más, y también están: los avisos de `inotify` y
  las señales (`kill` a un pid de otra vista). Lo prueban `just gate-coherence` y `just gate-coherence reread`, con seis mutantes.

### S-015 · El WAL de sotFS guarda la ruta cortada a 63 bytes
- área: sotos
- estado: proposed
- riesgo: medio
- evidencia: leído, sin ejecutar. `sotfs_handle_t.path` mide 64 y `op_write` se la pasa a
  `sotfs_journal_write`. Una escritura de Tier 0 a una ruta relativa al montaje más larga quedaría anotada
  con otro nombre, y la reproducción no la encontraría. La clave del overlay tenía el mismo defecto.
- objetivo: reproducirlo con un arranque, una escritura a una ruta de más de 63 bytes y otro arranque.

### S-016 · Un cambio de tier se registra después de hacerse
- área: sotos
- estado: done
- riesgo: medio
- resuelto el 2026-12-28: Lucas firmó la decisión 4 del ADR 0013. `procd` registra primero, y sin su acuse la
  caja queda detenida (`src/lucas/tier_hold.c`). Lo prueban `just test-tier-hold-unit` y
  `just gate-coherence acuse`, con mutantes. De paso, dos escrituras que bajaban el registro ya no están.

### S-017 · `chmod` de una sesión sobre un archivo de la base lo ven las demás
- área: sotos
- estado: done
- riesgo: medio
- resuelto el 2026-12-29: los permisos que pone una vista quedan en ella (`lucas_sotfs_session_chmod`). Lo comprueba
  `just gate-coherence`, con la sesión siguiente y con otra a la vez, y falla con `MUT_CHMOD_TRUTH`.

### S-018 · Con la máquina saturada, el TCP del invitado corta una sesión `exec` que tarda
- área: sotos
- estado: proposed
- riesgo: bajo
- evidencia: medido el 2026-12-28 con 18 procesos ocupando 22 hilos y tres QEMU: `[tcp-timer] conn=… idle …
  (no progress) · RST + free` antes de entregar la salida, 4 de 6 corridas con el ADR 0013 y 1 de 3 en
  `f26e61e9`. El cliente ve «closed by remote host». Sin carga, 0 de 6.
- objetivo: no contar como abandono el tiempo en que la caja sigue corriendo y no hay nada por enviar.

### S-019 · El registro de `procd` no sobrevive a 1 024 eventos ni a un apagado
- área: sotos
- estado: done
- riesgo: medio
- resuelto el 2026-12-29 con la decisión 5 del ADR 0013: cada cambio de tier sale de la máquina antes de hacerse, por
  una UART que solo `procd` puede escribir, y el detalle de orch queda comprometido por un SHA-256 encadenado.

### S-020 · Nadie puede terminar a mano una caja detenida
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: medido el 2026-12-28 con `just build-tier-nack 100000000`: la caja queda detenida y el resto sigue.
  `cmd_kill` de sotShell imprime «not yet implemented» y devuelve éxito.
- objetivo: que `kill <pid>` marque la caja con `marked_for_teardown`, que ya cosecha cajas suspendidas, y que
  la lista de sotShell muestre cuáles están detenidas y esperando qué tier.
- hecho el 2026-12-30: `kill <pid>` la termina con SIGKILL, su padre lo ve en `wait4` y `procd` lo anota. `just gate-all-boxes` mata una de
  once y comprueba que las otras diez y la sesión siguen. Falta que `list` diga cuáles están detenidas, y no se probó con una detenida.

### S-021 · El panel de COM3 de `run-4pane` no muestra nada
- área: sotos
- estado: proposed
- riesgo: bajo
- evidencia: leído, no corrido. `com3_init` busca la UART en 0x3E8 y root no le emite a orch ese rango desde H1
  (`io_caps` en `src/root/main.c`): la sonda falla y la salida de orch sigue en COM1, mezclada con la consola.
- objetivo: decidir si vuelve (un rango más para orch) o si se saca el panel y `com3_*`.

### S-022 · La IOMMU, para que orch no pueda escribir la memoria de `procd`
- área: sotos
- estado: needs-human
- riesgo: alto
- evidencia: leído. orch programa el DMA de las virtio y la máquina no tiene VT-d (H6 de `docs/hardening.md`): un orch
  comprometido puede escribir la memoria de `procd` y hablar por su canal. Lo que ya salió no lo alcanza.
- falta: decidir si H6 entra ahora; son días de trabajo.

### S-023 · Gates que fallan desde antes, también en `f26e61e9`
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: medido el 2026-12-29. `causal-chain-gate.sh` y `telemetry-gate.sh`: la huella del cliente SSH
  (`sot_kind=33`) rompe el contrato, «activity_name: 'Input Line' was expected». `sottrace-json-gate.sh`:
  `sandbox-tells` arranca y no llega a imprimir su veredicto antes de que termine el guion. Los tres se corrieron con
  la imagen de este árbol; los de `causal-chain` y `sottrace-json`, también con la de `f26e61e9`, y dan lo mismo.
- también `mgmt-invisibility-gate.sh`, en las dos imágenes: compara `/proc/interrupts` entre dos arranques como si fuera
  fijo, y sus cuentas salen de los segundos desde el arranque (`src/lucas/backends_proc.c`).
- también, medido el 2026-12-29 con las dos imágenes: `procfs-live-gate.sh` («only 1 distinct maps size»). `gtk-gate.sh`
  falla igual en `f26e61e9` («gtk3-widget-factory did not spawn»). Y `py-e2e-gate.sh` y `wine-gate.sh` esperan la línea
  `busybox canary shell`, que el código ya no imprime: no llegan a probar nada.
- no son dos los que esperan esa línea sino dieciséis (leído el 2026-12-29): los siete `egress-*` de instalación, DNS, HTTP y
  Python, `arena-churn`, `gtk3-demo-window`, `gvisor-oracle`, `python-repl`, `shell-trusted`, `tools-fs`, `wine-crt`, y los dos
  de arriba. Salió del código en `fdff05ab`, y el arranque interactivo abre ahora el login del operador.
- el smoke, igual: de sus seis fallos, cinco esperan textos que el código ya no imprime (`dropped to user space`, `vka ready`, y
  `obsd-γ`, `sotFS-α` y `sotnet-γ`, que perdieron la letra en `00df31a1`).
- objetivo: que el esquema distinga el tipo 33 del 26 (`tools/sottrace_schema.py`), encontrar por qué no termina
  `sandbox-tells`, comparar `/proc/interrupts` sin sus cuentas, y que `test-gate-markers` rechace un gate que espera un texto
  que ninguna fuente imprime.
- hecho el 2026-12-30: el login del operador está en un solo lugar, `tools/lib/operator-console.sh`, y los gates llegan a su prueba.
  Al llegar encontraron tres defectos de verdad: S-029, S-036 y el número de actividad de la huella SSH. `test-gate-markers` rechaza
  una espera que ninguna fuente imprime y un conteo de fallos con los textos de seL4 (eran 52). El smoke perdió sus cinco rojos.
- también pasan `python-canary`, `procfs-live` y `sottrace-json` (los tres esperaban textos viejos; el segundo encontró S-039).
  `mgmt-invisibility` compara `/proc/interrupts` sin sus cuentas, y entero da 99 de 99 (mide tiempo: con otra carga al lado se
  pone en rojo solo). Y `gtk`, el
  último: tres causas en fila (S-057).

### S-024 · Dos sesiones se encuentran por los puertos de `127.0.0.1`
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-29 con dos sesiones SSH: A corre `nc -l -p 9999`, B corre `nc 127.0.0.1 9999` y se conecta
  (`[connect] pid=5 → 127.0.0.1:9999 loopback → listener[0]`). La tabla de los que escuchan (`g_unix_listeners`) es una para
  todas las vistas, también para los sockets con ruta. Es la ley 3 del ADR 0013: pueden comparar notas.
- hecho el 2026-12-30, con D3 firmada: cada puerto y cada socket con ruta es de la vista que lo abrió, y otra recibe lo mismo que en un
  número donde no hay nadie. Tampoco se encuentran una sesión y un programa que está en la verdad. `just gate-coherence` y
  `just gate-coherence reread`, que fallan con la imagen anterior, y `just test-file-view-unit`, con cinco mutantes.
- límites: 16 conexiones locales para todas las vistas juntas. Falta la otra mitad de D3, que contesten los servicios que la persona
  declara: S-033.

### S-025 · Lo que se acepta sobre un archivo y no se guarda
- área: sotos
- estado: proposed
- riesgo: medio
- evidencia: medido el 2026-12-29 en una sesión SSH: `chown 1000 f; stat -c %u f` da `0`, y `touch -d 2001-01-01 f` no cambia la
  fecha, también en un archivo propio. `chmod 600 /etc/hostname` contesta éxito y `stat` sigue en `644`: los archivos que la
  persona trae fijos no tienen dónde guardarlo. Es la ley 1.
- objetivo: dueño y fechas por vista, como los permisos; y para los fijos, copiar arriba antes de cambiar, como ya hace escribir.

### S-026 · Con dos sesiones `exec` a la vez, el cliente de una no termina
- área: sotos
- estado: proposed
- riesgo: medio
- evidencia: medido dos veces el 2026-12-29, igual con el código de `7510497c`: `ssh host 'echo uno; sleep 3; …; echo tres'`, y dos
  segundos después otra más corta. La corta termina. La larga entrega toda su salida al terminar, y su `ssh` sigue esperando hasta
  que se apaga la máquina. Además, la salida de un `exec` llega toda junta al final: en Linux, `echo uno` se ve enseguida.
  Con terminal pasa algo parecido (visto el 2026-12-30): lo que imprime un `python3` en segundo plano no aparece mientras duerme.
- objetivo: que el cierre de una sesión no dependa de las otras, y que la salida salga cuando se escribe.

### S-027 · Con la salida apagada, el puerto 53 de una sesión sale a la red
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-29 con la red de QEMU cerrada y su captura, desde una sesión SSH y con `opt/sotos/egress=off`, que al
  arrancar dice «no real wire». Salían las consultas a cualquier IP y al servidor de `resolv.conf`, los datagramas mal formados,
  TCP/53 a 10.0.2.3, los sockets crudos y lo dirigido a 127.0.0.1. Con `guarded`, además, un SYN a cualquier IP. Por TCP 8080, UDP
  4444, HTTP y UDP 5555 no salía nada. La regla estaba en cuatro lugares que no coincidían.
- hecho: una sola pregunta, `lucas_egress_may_leave` (`src/lucas/egress_policy.c`). `off`: nada. `guarded`: el 53 solo a 1.1.1.1 y
  10.0.2.3. Lo que no sale se sigue contando en `anomaly`. `just gate-egress-wire` falla con la imagen anterior en los dos modos.
- límites: en `guarded` se puede tunelizar por el resolvedor permitido, y hacia 10.0.0.0/8 `anomaly` no pone tope. TCP a 10.0.2.2, que
  es el loopback del host, seguía saliendo también en `off` (S-032). Los dos resolvedores están fijos en `include/sotnet/dns.h`.

### S-028 · La caja de la ranura 15 no se puntúa
- área: sotos
- estado: done
- riesgo: medio
- evidencia: leído, sin ejecutar. El pid interno es la ranura más uno (`src/orch/spawn.c`), así que la última lleva el 16, y las tablas
  de `src/anomaly/main.c` miden 16 y exigen `pid < 16`: esa caja no suma puntos, no tiene tope de bytes y no sube de tier.
- objetivo: dimensionar las tablas con `SOTBOX_MAX_SLOTS` y una prueba de anfitrión que recorra todas las ranuras.
- hecho el 2026-12-30: el puntaje pasó a `src/anomaly/score.c`, con un registro por caja del tamaño de `SOTBOX_MAX_SLOTS`.
  `just test-anomaly-score-unit` recorre las 16 y tiene dos mutantes. Además, una caja nueva ya no hereda los bytes que mandó la
  anterior de su ranura.

### S-029 · El reloj del invitado arranca siempre el 15 de septiembre de 2026
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: medido el 2026-12-29: `date` da `Tue Sep 15 12:00:03 UTC 2026` en dos arranques. Es `LUCAS_CLOCK_EPOCH_SEC`, que vale si
  nadie pasa `opt/sotos/epoch`; no lo pasan la flota ni `scripts/sotos-run.sh`.
- objetivo: que las dos vías pasen la hora del host, y un gate que compare las dos.
- era más que una seña: con esa fecha, ningún HTTPS verificado andaba con un certificado emitido después (medido el 2026-12-30 con
  example.com, vigente desde el 24 de noviembre). Ya había pasado en junio y en septiembre.
- hecho el 2026-12-30: root lee el reloj de la placa y le pasa el número a orch, que sigue sin acceso a esos puertos (H1).
  `opt/sotos/epoch` manda si está; la constante queda como piso. `just test-rtc-unit`.

### S-030 · La prueba del límite de escrituras de sothostd falla si el servidor va lento
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: el CI del pull request 298, el 2026-12-29: `tests/fleet.rs:479` contó 21 donde espera 20. El límite repone dos fichas por
  segundo con el reloj real, y las 25 peticiones tardaron más de medio segundo. `src/api.rs:1582` tiene la misma forma.
- objetivo: admitir lo repuesto en el tiempo transcurrido, y que un mutante con la guarda aplicada dos veces siga cayendo.
- hecho el 2026-12-30: las dos aceptan las fichas repuestas en el tiempo que duró la vuelta, y ninguna más.

### S-031 · El `ping` de la persona Debian imprimía basura sin parar
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-29 en una sesión con la persona Debian: `ping -c 1 10.0.2.2` repetía `0 bytes from : icmp_seq=0 ttl=0
  (truncated)` miles de veces por segundo y no terminaba.
- causa: dos. `recvmsg` sobre un socket común sin nada pendiente contestaba 0, que es «llegó uno vacío»; y se le daba un socket de
  ping sin privilegios, que Linux niega de fábrica y que acá no recibía nada.
- hecho: `recvmsg` espera o dice `EAGAIN`, como `recvfrom`; el otro socket da `EACCES` y iputils usa el crudo. Lo comparan
  `lucas-abi-probe` y `tools/lateral-pivot-gate.sh`.

### S-032 · Con la salida apagada, el señuelo llegaba al loopback del host
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-29 en un contenedor sin red, con un servidor web en su 127.0.0.1 y `opt/sotos/egress=off`: un
  `wget http://10.0.2.2:8099/` desde una sesión SSH leyó la página en 0,2 s. En la red `user` de QEMU, 10.0.2.2 es el host.
- hecho: apagada, hacia 10.0.2.0/24 solo sale el ping (`lucas_egress_may_leave`). 10.0.2.2, 10.0.2.3 y la propia caja rechazan la
  conexión; el resto de la red no tiene ruta. Antes, un puerto cerrado del host se veía igual, y los otros vecinos daban un
  `timed out` instantáneo. El intento queda en la traza; antes no quedaba. `just gate-egress-wire` falla con la imagen anterior.
- límites: en `guarded` y `on` el host se sigue alcanzando; eso lo cierra `restrict` (D4 de la guía de desarrollo). Ahí la conexión
  a un vecino tampoco quedaba en la traza; queda desde el 2026-12-30. «Sin ruta» se contesta enseguida, y un Linux tarda unos tres segundos en decirlo.

### S-033 · La caja dice que escucha en puertos a los que ella misma no puede entrar
- área: sotos
- estado: proposed
- riesgo: medio
- evidencia: medido el 2026-12-29 en una sesión SSH, persona Alpine: `netstat -ltn` muestra `0.0.0.0:22`, `0.0.0.0:5432` y
  `127.0.0.1:5432`; conectarse a `127.0.0.1:22` da `Connection refused`, y a `10.0.2.15:22` también (`timed out` instantáneo antes de
  S-032). El 22 atiende a quien entra de afuera. Un `ssh localhost` lo muestra. Conectarse al 5432 no se probó.
- hecho cuando: todo puerto que la caja anuncia acepta una conexión desde adentro, o no se anuncia, y un gate compara las dos listas.

### S-034 · El operador veía como mucho ocho cajas
- área: sotos
- estado: done
- riesgo: alto
- evidencia: leído el 2026-12-30. La respuesta de orch lleva ocho cajas por mensaje y ahí terminaba, sin decir que faltaban; hay
  lugar para 16. Un atacante con ocho procesos vivos trabajaba en el noveno sin que `list`, `sotinfo` ni el panel lo mostraran.
- hecho: la respuesta dice cuántas hay y el que pregunta pide el resto. `just gate-all-boxes` deja diez procesos vivos y compara.

### S-035 · La persona Windows no tiene archivos señuelo
- área: sotos
- estado: proposed
- riesgo: medio
- evidencia: leído el 2026-12-30: `persona/win-desk-01.toml` no declara ninguno, y el evento de lectura de un señuelo sale del camino
  de lucas, por el que daVE no pasa. Una muestra que robe credenciales en Windows no dispara esa regla.
- hecho cuando: daVE sirve al menos un archivo de credenciales falso, su lectura emite `sot_kind` 12 y la regla Sigma lo cuenta.

### S-036 · Con la salida en `guarded`, la caja del operador tampoco salía
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30 al reparar los gates de red: `egress-install` y `py-e2e` daban `SINKHOLE … (guarded · not allowlisted)`
  desde la caja de confianza. `sotctl policy net` dice «operator Tier-0e egress is unaffected», y `guarded` es lo que deja el
  asistente de la consola. Era así desde junio, y nadie lo vio porque esos gates no corrían.
- hecho: `lucas_egress_may_leave` pregunta quién es: sin cable, la sesión del atacante o el operador. Mutante
  `MUT_EGRESS_OPERATOR_GUARDED`.

### S-037 · Con un atacante conectado, la consola del operador no respondía
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30 al escribir `gate-all-boxes`: `list` contesta en medio segundo sin sesiones, y con una sesión SSH
  abierta no contesta nunca. El bucle que corre mientras hay un atacante atendía solo `sotctl`; a las teclas de la consola les
  contestaba un error. Por el puerto serie, `list` habría dicho «0 entries» (leído).
- hecho: mirar, contener y los archivos se atienden en los dos bucles (`src/orch/operator_watch.c`). Lanzar un programa (`python`,
  `doom`) sigue sin poder hacerse con una sesión abierta.

### S-038 · Cortar la red no cortaba lo que ya estaba abierto
- área: sotos
- estado: done
- riesgo: alto
- evidencia: leído el 2026-12-29 y medido el 2026-12-30: `sotctl policy net off` movía una bandera que solo se mira al conectar.
- hecho: `lucas_egress_enforce` aplica la política a lo abierto, desde `sotctl` y desde el panel. `just gate-egress-cut`: en la captura
  de red, ninguna trama al servidor desde un segundo después de la orden; la sesión sigue viva y una conexión nueva se rechaza.
- límites: no hay tope de tasa para lo permitido, ni forma de llenar la lista de `guarded` (1.4 de la guía).

### S-039 · Los programas que lanza orch decían ser busybox
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30: `python3 -c 'print(open("/proc/self/maps").read())'` mostraba `/bin/busybox`. Igual `apt` y `apk`
  (leído). Los cinco lanzadores no anotaban la ruta del programa.
- hecho: `sotbox_set_exe`. `procfs-live-gate` compara el mapa de `python3` con el de `cat`.

### S-040 · Una ruta vacía contestaba por la carpeta actual, y `fchdir` no hacía nada
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30: `pip install` se caía listando `""` después de que `stat("")` le dijera que era una carpeta.
- hecho: `ENOENT` como Linux; `fchdir` cambia de carpeta. `lucas-abi-probe` compara las 36 respuestas nuevas.

### S-041 · `process_vm_readv` sobre otro proceso daba siempre `EPERM`
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: medido el 2026-12-30 con `lucas-abi-probe` corrido como root: Linux contesta `EFAULT` (la dirección no existe en el otro) y
  el señuelo `EPERM`, y el atacante es root.
- hecho: root, o un antepasado, lee y escribe la memoria de otro proceso de su vista; uno terminado da `ESRCH`. El probador compara
  con Linux la lectura, la escritura y las dos fallas.

### S-042 · Las cajas pesadas recibían 64 MiB
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30: `egress-pipdeps` termina en `MemoryError` y la consola dice `heavy acquire … (64 MiB)`. Desde
  `7f27c199` (octubre) root parte la memoria en 27 bloques iguales; antes tocaban 128 MiB.
- hecho: tres de los once bloques de las pesadas salen de a dos. Solo hay cuatro pesadas vivas a la vez, y la región de ranuras da
  para tres de 128 y una de 64. Las 16 cajas comunes no pierden nada.

### S-043 · El CD-ROM de sotHyper no decía por qué fallaba una lectura
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: al escribir `test-vmm-ide-unit`, el 2026-12-30: `REQUEST SENSE` borraba el motivo antes de contestarlo; tres órdenes mandaban
  más que el largo pedido; con un límite de bytes impar los datos llegaban corridos; un `READ(12)` de 4 GiB o más daba la vuelta; y
  `vmm_blk.c` comparaba el fin del disco con una suma.
- hecho: los cinco, y con las dos pruebas nuevas el paso V3 del diseño queda completo. No se volvió a instalar Windows con el cambio.

### S-044 · Con la salida guardada se podía sacar un archivo por DNS
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30: en `guarded`, 260 trozos de un archivo puestos en nombres de DNS salieron los 260 hacia el
  resolvedor. Llegan al dueño del dominio por cualquier resolvedor del mundo.
- hecho: un tope para todo el señuelo (`src/lucas/dns_meter.c`): unas 250 consultas de una vez y después unas 2000 por hora. Lo
  cortado se contesta `REFUSED`, deja el hallazgo `DNS_TUNNEL` (tipo 34) y anomaly cuenta los bytes. TCP/53 no sale.
  `just gate-egress-dns-cap` mira la captura; sobre la imagen anterior falla.
- de paso: un nombre de más de 63 letras no se leía, y quien preguntaba no recibía respuesta. Ahora se resuelve.
- límites: por debajo del tope todavía salen unos 24 bytes por segundo. Es el precio de que los nombres resuelvan.

### S-045 · Con la salida encendida, el atacante alcanzaba la red interna de quien aloja el señuelo
- área: sotos
- estado: done
- riesgo: alto
- evidencia: leído el 2026-12-30: en `on`, `lucas_egress_may_leave` decía que sí a todo. QEMU lleva 192.168.x, 172.16.x y
  169.254.169.254 (las credenciales de una nube) a la red del host.
- hecho: la sesión del atacante no llega a esas redes en ningún modo, salvo que estén en la lista. La caja del operador sí llega.
  Mutante `MUT_EGRESS_INSIDE`, y dos sondas nuevas en `tools/egress-wire-gate.sh`.
- límites: `10.0.2.2`, el `127.0.0.1` del host, sigue abierto en `guarded` y `on` (D4).

### S-046 · Cuatro clientes cortados dejaban al señuelo sin atender a nadie
- área: sotos
- estado: done
- riesgo: alto
- evidencia: visto en el panel y medido el 2026-12-30: se mata el cliente SSH con el shell abierto, y la caja sigue en
  `WAIT_CONSOLE` para siempre. Hay cuatro lugares: al quinto visitante se le cierra la conexión. `kill -9 $$` hacía lo mismo.
- causa: dos. Las conexiones con shell estaban exentas del cierre cuando el otro lado se va, sin plazo; y el fin de la sesión
  corría solo si el shell terminaba por `exit`, no si lo mataba una señal.
- hecho: un FIN del cliente termina la sesión a los dos segundos, como en `sshd`; y el fin de la sesión corre en
  `sotbox_destroy`, por donde pasan todas las cajas. `just gate-ssh-hangup` (falla en la imagen anterior) y
  `just test-tcp-hangup-unit`, con dos mutantes.

### S-047 · Una conexión que moría de golpe figuraba abierta para siempre
- área: sotos
- estado: done
- riesgo: bajo
- evidencia: leído y visto el 2026-12-30: el evento de cierre salía de dos de los caminos por los que muere una conexión, no de un
  RST, del tope de retransmisiones ni del de ociosidad.
- hecho: sale de `tcp_conn_free`, una vez por conexión anunciada.

### S-048 · Dejar una clave en `authorized_keys` no se avisaba como persistencia
- área: sotos
- estado: done
- riesgo: medio
- evidencia: visto en el panel el 2026-12-30: escribir `/etc/crontabs/root`, que es el cron de Alpine, daba persistencia 0. La lista
  tenía `/etc/cron.*`, systemd y tres archivos de root. La regla Sigma ya decía que `authorized_keys` quedaba sin cubrir.
- hecho: `sotos_path_is_foothold` suma la clave propia, el cron por usuario de Alpine y Debian, los scripts de arranque, los de cada
  login y `ld.so.preload`, para root y para `/home`. El mapa de ATT&CK suma T1098.004 y T1546.004.
- límites: crear una cuenta no se avisa: lo hace también cualquier paquete.

### S-049 · En Debian, Fedora y SUSE todos los binarios se leían igual
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30 después de un pivote a Debian: `which ping` respondía «line 2: @@: not found». El programa que corre es
  el de la distro, pero leerlo devolvía busybox: el script no se reconocía como script, y `md5sum` de cualquier binario daba lo mismo.
  La búsqueda miraba además la persona del arranque y no la de la sesión: `stat /usr/bin/strace` decía que no existe.
- hecho: se lee, se mide y se ejecuta el mismo archivo, según la persona de quien pregunta. `lateral-pivot-gate` compara los `md5` con
  los de los binarios de Debian.

### S-050 · Un programa static-pie no cargaba
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30 al correr `wine-gate` por primera vez desde octubre: `wine-preloader` da `Exec format error`. No tiene
  cargador y es independiente de la posición; se lo ponía en la dirección 0, que sotKernel no acepta. Así salen los binarios de Rust
  para musl y muchos de Go, que es lo que un visitante baja.
- hecho: todo `ET_DYN` recibe una base, tenga cargador o no. `just gate-static-pie`: el atacante baja uno por SSH, y dice lo mismo que
  en Linux.

### S-051 · Los hilos no se esperaban, y dormir era uno por proceso
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30 con el mismo programa: dos hilos que suman 600 veces con un mutex recursivo daban 41. `clone` no
  escribía el número del hilo donde se lo piden (`CLONE_PARENT_SETTID`), y glibc lo usa: con un 0, `pthread_join` vuelve sin esperar y
  todos los hilos son «el mismo dueño» del mutex. Al arreglarlo apareció el segundo: si un hilo dormía y otro esperaba un mutex, el
  que dormía no despertaba nunca.
- hecho: el número se escribe antes de que el hilo corra, y es el que dan `clone` y `gettid` y el que aceptan `tgkill` y los demás; y
  hay una entrada de sueño por hilo. Afectaba a todo programa con hilos de las personas glibc.
- límites: una señal dirigida a un hilo la atiende cualquiera de los del proceso.

### S-052 · Escribir donde no se puede giraba para siempre
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30 siguiendo a Wine: 52.000 faltas por segundo en la misma instrucción. Los atajos que traen páginas
  contestaban «ya está mapeada» también cuando la falta era de permiso, y el programa volvía a fallar. En un programa dinámico,
  escribir en una constante alcanzaba para dejar a orch atendiendo eso.
- hecho: una falta de permiso es `SIGSEGV`, como en Linux; y si algún respaldo dice que sí y no alcanza, a las mil iguales se corta y
  se dice cuál era. Lo comprueba `just gate-static-pie`.

### S-053 · Apagar una página y volver a prenderla no la devolvía
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30: `mprotect(PROT_NONE)` y después los permisos de antes. La cuenta interna no anotaba que estaba
  apagada, así que «ya los tenía». Es lo que hacen los recolectores de Go, Java y V8, y un cargador al ubicar una biblioteca.
- también: un `fork` daba al hijo páginas con permisos viejos, constantes escribibles, y le quitaba el `.bss` de las bibliotecas
  instaladas en sotFS; y `mprotect` sobre una página de archivo sin tocar daba `EACCES`.
- hecho: los cuatro, con sus casos en `just gate-static-pie`. Con esto y S-050, Wine vuelve a correr un `.exe` de consola y uno con
  la CRT de Microsoft.

### S-054 · Wine espera cinco minutos antes de correr el programa
- área: sotos
- estado: proposed
- riesgo: bajo
- evidencia: medido el 2026-12-30 con `wine-crt-gate`: `run_wineboot boot event wait timed out`, y recién entonces el programa imprime
  y termina bien. `wineboot` corre y termina, pero no da el aviso; `services.exe` no se miró. Con el prefijo ya armado no debería ni
  hacer falta.
- hecho cuando: el programa imprime en menos de treinta segundos y el gate vuelve a su ventana de dos minutos.

### S-055 · Con la máquina cargada, una sesión podía perder el principio de su salida
- área: sotos
- estado: done
- riesgo: medio
- evidencia: visto el 2026-12-30 dos veces en once corridas de `watch-combo`, con otro gate al lado: al atacante no le llegó nada
  anterior a la mitad de `cat /etc/passwd`, ni el primer prompt.
- causa: medida en la segunda: el servidor leyó 1299 bytes en dos veces, y los primeros 1024 no salieron a la red. Con la primera
  salida va una consulta de cursor de 52 bytes; las dos cosas no entraban en un buffer de 1088, salía la consulta y los datos se
  tiraban en silencio. Pasa solo si la primera salida se junta de a 1024. Leída, otra: el cursor de lectura se ponía después de pedir
  el shell, y lo que escribiera en el medio se salteaba.
- hecho: el buffer es del tamaño de los dos, y si algo no entra se dice; el cursor se pone antes. No hay una prueba que fuerce el
  caso: se repitió `watch-combo` con carga.

### S-056 · Sesenta y dos casos de gVisor en que sotOs no contesta como Linux
- área: sotos
- estado: proposed
- riesgo: medio
- evidencia: medido el 2026-12-30 con `tools/gvisor-oracle-gate.sh`, la suite fija en `76c2715c`: 609 casos coinciden y 62 no. Con el
  código anterior, 421 coinciden y la corrida se cuelga al llegar a `MMap`; las que llegó a dar divergen igual, así que no son de
  esta rama. Los grupos: `Getdents` (16), `Rename` y `Renameat2` (11), `Lseek` con `SEEK_DATA`/`SEEK_HOLE` (9), `Open` por enlaces de
  `/proc` (6), `Stat` (6), `MMap` (4).
- hecho cuando: cada grupo coincide o tiene su motivo escrito, y el tope baja con él. Empezar por `Getdents`: listar una carpeta
  es lo primero que hace cualquiera.

### S-057 · `epoll` avisaba siempre, también a quien pedía un aviso por cambio
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30: `gtk3-widget-factory` vigila con `EPOLLET` un eventfd que nunca vacía, y giraba para siempre: 95 MB de
  registro y ningún cuadro. Así registra Go todos sus sockets, y mio y tokio su despertador.
- hecho: `EPOLLET` y `EPOLLONESHOT`, comparados con Linux en `just gate-static-pie`. También: cerrar un `epoll` lo suelta (un proceso
  podía abrir ocho en toda su vida) y un fd cerrado sale de las listas.
- después aparecieron dos topes del compositor: 704 páginas por ventana, de cuando el kernel anterior no dejaba más, y 64 objetos para
  todos los programas del arranque. Con 1024 y 512, `gtk-gate` pasa: 10.121 cuadros.
- límites: la tabla de objetos del compositor sigue siendo una para todos, y el que termina no devuelve los suyos.

### S-058 · Un programa que creaba hilos tiraba la máquina entera
- área: kernel
- estado: done
- riesgo: alto
- evidencia: visto el 2026-12-30 al correr el smoke completo: `PANIC: out of threads`. sotKernel tiene 64 hilos para todo el sistema, y
  crear uno de más era pánico. Además, un hilo que terminaba guardaba su lugar hasta que muriera el proceso: unas cuarenta y cinco
  creaciones, una tras otra, alcanzaban. Lo puede hacer cualquiera con `python` desde adentro del señuelo.
- hecho: el kernel contesta `-ENOMEM` (`TCB_RESUME`); un hilo que termina, o un `exec` desde un programa con hilos, devuelve el suyo y
  su página; y los últimos 14 lugares son para procesos nuevos: al que pide de más se le dice `EAGAIN`, como Linux en su límite.
  `just gate-static-pie`: 200 hilos de a uno, y con 34 a la vez entra otro visitante.
- límites: 64 sigue siendo poco para un servidor con hilos; subirlo cuesta 9 KB cada uno y revisar las colas de `ipc.c`.

### S-059 · La consola del operador se quedaba muda, o decía lo que no era
- área: sotos
- estado: done
- riesgo: medio
- evidencia: visto el 2026-12-30 al buscar por qué el guion del smoke no terminaba. Un programa gráfico no termina solo, y desde la
  consola por puerto serie, o en el arranque sin nadie, orch no la atendía mientras tanto: ni `kill`. Con teclado sí hay salida, F12.
  Además, con un atacante adentro `simreboot` contestaba `rc=0` sin reiniciar, y `poweroff` no apagaba, culpaba al puerto de ACPI y
  cerraba la consola.
- hecho: sin teclado la consola se atiende con el programa abierto, y el guion lo cierra con `kill` (`sleep <segundos>` es nuevo);
  `poweroff` apaga siempre; `simreboot` dice que no se hizo. `just gate-all-boxes`, `tools/gtk-gate.sh` y `just gate-gtk3-window`.
  El smoke pasa entero, 55 de 55, y tarda 133 s en vez de gastar su tope.
- límites: con una caja viva no se puede lanzar otro programa ni reiniciar; hay que terminarla antes.

### H-043 · La prueba de SeaBIOS escuchaba por un solo puerto
- área: sothyper
- estado: done
- riesgo: bajo
- evidencia: medido el 2026-12-30 con el SeaBIOS 1.17 de Fedora 43: cuatro comprobaciones de `test-sotkernel-boot` en rojo. Primero se
  anotó que el firmware no terminaba de arrancar, y no era así: arrancaba y esperaba. El de 128 KB no usa el puerto serie como pantalla
  y dice «No bootable device» solo por el de depuración, `0x402`; el monitor lo buscaba en COM1.
- hecho: el monitor reconoce la frase en los dos puertos, cada uno con su lugar en ella, porque el de 256 KB los usa a la vez y salen
  intercalados. Pasan las dos variantes, en un segundo. Es código de prueba (`VMM_TEST_ACPI`): el monitor de siempre no cambia.

### S-060 · Con la salida apagada, el señuelo llegaba al loopback del host diciéndole `127.0.0.1`
- área: sotos
- estado: done
- riesgo: alto
- evidencia: medido el 2026-12-30 con la salida por omisión (apagada) y un servidor en el 127.0.0.1 del host: desde una sesión SSH,
  `nc 127.0.0.1 5432` le mandó una línea y leyó su respuesta. Si adentro no escuchaba nadie, `connect` armaba la trama igual y la
  mandaba al cable; del otro lado, la red `user` de QEMU entrega lo dirigido a 127.0.0.1 en el del host. Lo mismo con todo `127.x` y,
  por lo que dice el código, en los tres modos. S-032 había cerrado solo `10.0.2.2`, y el juez de la captura daba por buenas las conexiones a `127.x`.
- hecho: una conexión TCP a uno mismo (`127.0.0.0/8`, `0.0.0.0` y la propia IP) se contesta adentro: el que escucha, o
  `Connection refused`. No llega al cable en ningún modo, y el intento queda en la traza. `just gate-egress-wire` falla con la imagen
  anterior (`TCP a 127.0.0.1:8099`), y el juez ya no perdona nada dirigido a uno mismo.
- límites: `0.0.0.0` contestaba «conectado» aunque nadie escuchara; ahora es lo que dice Linux. Conectarse a la propia IP se rechaza
  siempre, también si uno escucha ahí (S-033).

### S-061 · Una sesión se enteraba de qué archivos tenía tomados otra, y con qué pid
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30 con dos sesiones SSH y el `python3` de la imagen: A toma `/tmp/welcome` con `fcntl.lockf`; a B le
  contestan `Resource temporarily unavailable`, y `F_GETLK` le dice el pid de A. La tabla se buscaba por el inodo, que es de la base.
- hecho: cada archivo tomado es de la vista que lo tomó, con la misma regla que los puertos (S-024). Lo que toma un programa ya caído
  tampoco frena a la verdad. `just gate-coherence` y `just test-reclock-unit`, con mutante.
- límites: hay lugar para 64 en total, contando todas las vistas. `flock` contesta siempre que sí, también dentro de una misma sesión.

### S-062 · `kill` a un proceso propio contestaba que sí y no hacía nada
- área: sotos
- estado: done
- riesgo: medio
- evidencia: medido el 2026-12-30 en una sesión SSH: de seis `sleep` en segundo plano, `kill` terminó a dos; los otros cuatro
  terminaron solos. `kill` devolvía 0 en los seis, y un `wait` sobre uno que no termina no vuelve nunca. Se buscaba al destino en la
  tabla de `procd` por su número de ranura, y `procd` numera de otra manera: encontraba a otro o a nadie, y ahí contestaba «enviada».
- hecho: a una caja viva de su vista, nombrada con el pid que se le mostró, la señal le llega. `just gate-coherence` termina a seis.
- límites: a un pid que no existe, una sesión todavía recibe éxito y no `No such process` (visto en el registro), y por lo
  que dice el código pasa igual con los procesos que inventa la persona.

## Entorno

### E-001 · Las comprobaciones TLA+ no corren en esta máquina
- área: sotos
- estado: done
- riesgo: bajo
- resuelto el 2026-12-19 por una persona, sin commit: TLA+ instalado en
  `/usr/local/share/tla/tla2tools.jar`. Los tres `tlc.sh` lo buscan en
  `~/.local/share/tla2tools.jar`, así que hace falta `TLA2TOOLS` (está en
  `tools/night/night.env`) o un enlace en esa ruta. Con la variable: `just test-sotkernel-tla`
  (5 de 5), `just verify` (13 min, 68 M de estados), `just verify-cspace`,
  `just verify-cspace-regression`, `just verify-threadfacts` y `tools/sto-data-gate.sh` dan lo
  esperado.
- ojo: las corridas de TLC dejan `*_TTrace_*.tla` y `sotkernel/spec/states/` sin seguimiento;
  hay que borrarlos antes de un commit. `just doctor` no comprueba ni Java ni TLA+.

### E-002 · `just format-check` no puede evaluar
- área: sotos
- estado: needs-human
- riesgo: bajo
- evidencia: exige clang-format 18.1.8; la máquina tiene 21.1.8.
- falta: instalar la versión fijada, o decidir cambiarla.
