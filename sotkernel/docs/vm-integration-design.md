# sotHyper dentro de sotOs · diseño

Estado al 2026-12-19. Qué falta para que el hipervisor sea un servicio de sotOs y no un
programa de prueba, y en qué pasos se llega. Cada paso tiene un criterio que una máquina
puede comprobar.

## Dónde está hoy

Lo que sigue se leyó del código, no de notas.

- **El módulo de VM no está en la imagen de sotOs.** `CMakeLists.txt` construye el kernel con
  `SOTK_PRODUCTION=1` y sin `SOTK_VMX`. El módulo solo se enlaza en las imágenes que arma
  `sotkernel/tools/qemu_test.sh`.
- **El VMM es una tarea raíz alternativa.** `tools/build_vmm.sh` enlaza `root/vmm_main.c` con
  `root/start.S` y `root/root.ld`: ocupa el lugar de `root`, así que donde corre el VMM no
  corren orch, procd ni ninguna sotBox. El núcleo invitado, el initramfs y el BIOS van
  incrustados en el binario (`root/vmm_blobs.S`).
- **Hay una sola VM en todo el kernel, con una vCPU.** `vmx_vm.c` y `svm_vm.c` guardan el
  invitado en una estructura estática (`static struct { … } vm`). No existe un tipo de objeto
  VM: `SOT_OBJ_VM_MAP/SET/GET/RUN` (`objs.c`) no reciben qué VM, y se autorizan con cualquier
  capacidad de memoria de dispositivo (`CS_DEVMEM`).
- **Mientras el invitado corre, el resto del sistema no.** `VM_RUN` es una llamada al sistema:
  corre con el cerrojo global tomado y vuelve cuando hay una salida que el VMM debe atender o
  cuando vence `run.deadline` (temporizador de preempción de VMX). Las CPU secundarias están
  en `hlt` (`smp.c`, `ap_main`), así que no hay otra CPU donde seguir.
- **La memoria del invitado no pertenece a ninguna arena.** `vm_map` instala en EPT la
  dirección física de un frame. Si ese frame muere (su arena se mata), el EPT sigue apuntando
  a la página. Hoy no se nota porque el VMM nunca libera nada.
- **Los dispositivos hablan con el hardware del host de prueba**, no con servicios de sotOs:
  el disco del invitado es un virtio-blk que el VMM maneja directamente (`vmm_blk.c`), la
  consola es el COM1 físico.

Lo que sí está resuelto y no hay que rehacer: el invitado no ve el hipervisor, el costo de las
salidas está oculto en el TSC, Intel y AMD comparten contrato (`struct sot_vm_run`), Linux
arranca hasta su init y Windows Setup llega a particionar un disco.

## A dónde hay que llegar

Una VM es un recurso más de una sotBox. orch (o un proceso `vmm` lanzado por orch) crea una
VM con una capacidad, le da memoria de la arena de la caja, la corre, y cuando la caja muere
la VM muere con ella, como hoy mueren sus hilos y sus frames. El invitado usa el disco y la
red que sotOs le presenta, con la misma política de tiers que una caja Linux: lo que escribe
queda contenido, lo que saca a la red va al Internet sintético.

## Pasos

Están ordenados para que cada uno deje el sistema funcionando y verificable. Los tres
primeros no cambian ninguna interfaz.

### V1 · El módulo en la imagen de sotOs, apagado

`SOTK_VMX=1` en el kernel que construye `CMakeLists.txt`, sin la autoprueba de arranque
(`vmx_selftest`, `vmx_vm_boot` quedan fuera con `SOTK_PRODUCTION`). El módulo detecta la CPU,
enciende VMX/SVM solo si alguien pide una VM, y si no hay extensión responde `-SOT_ENOSYS`.

- Hecho cuando: `just build` produce la imagen con el módulo; todos los gates de arranque de
  sotOs pasan igual que antes (misma salida serie, salvo una línea que diga si hay VMX);
  `just sotkernel-loc` sigue dentro de los topes; en una máquina sin virtualización anidada el
  arranque no cambia.
- Riesgo: bajo. Hay que comprobar que nada del módulo corre en el arranque en producción.
- Estado (2026-12-19, en el árbol de trabajo): hecho. `CMakeLists.txt` construye el kernel con
  `SOTK_VMX=1`; con `SOTK_PRODUCTION` quedan fuera `vmx_selftest` y `svm_selftest`, y quedan
  `vmx_vm_boot`/`svm_vm_boot`, que solo reservan memoria. El encendido ya era perezoso
  (`vm_up`, en el primer `SOT_OBJ_VM_*`). La línea nueva del serial es
  `boot: VM module present, off until a monitor asks for a VM`. **Sin comprobar:** el arranque
  de la imagen en una máquina sin la extensión, y cualquier cosa en AMD.
- Comprobado el 2026-12-25 (H-008), con dos etapas nuevas en `qemu_test.sh` y sus mutantes:
  sobre un kernel de producción con el módulo, en el arranque no habla nada suyo salvo esa
  línea, y el invitado de anillo 0 corre cuando un monitor lo pide (es la única etapa que
  parte de VMX apagado: los kernels de prueba ya lo encendieron en su autoprueba); y en una
  CPU emulada sin VMX ni SVM el mismo kernel arranca y contesta `-SOT_ENOSYS` a la primera
  llamada del monitor. El serial del kernel de la imagen con y sin el módulo, como conjunto de
  líneas: una de más, la del módulo; cambia además la cifra de dónde empieza la memoria libre
  (el kernel ocupa 9 páginas más). En una CPU con VMX el módulo reserva en el arranque 133
  páginas (532 KiB). **Sigue sin comprobar:** una máquina real sin la extensión (lo de arriba
  es una CPU emulada), AMD, y el módulo dentro de sotOs: nada en sotOs pide una VM todavía.

### V2 · El VMM como programa de libsot, no como tarea raíz

Separar `vmm_main.c` en dos: el monitor (bucle de salidas y dispositivos) y su arranque. El
monitor recibe por argumentos lo que hoy toma como tarea raíz: capacidad de la VM, frames de
memoria, y de dónde leer el núcleo invitado. La variante de prueba (tarea raíz, blobs
incrustados) queda como un `main` fino sobre el mismo monitor, para que `qemu_test.sh` siga
probando lo mismo.

- Hecho cuando: `just test-sotkernel-boot` pasa sin cambios de resultado, y el monitor compila
  también como biblioteca sin `start.S` ni `vmm_blobs.S`.
- Riesgo: bajo. Es mover código; el comportamiento lo fija la prueba existente.
- Estado (2026-12-25, H-009): hecho en lo que dice. El monitor es `root/vmm_monitor.c` y entra
  por `vmm_run(const struct vmm_boot *)` (`root/vmm.h`): la frecuencia del TSC, la capacidad
  con la que se pide la VM, el Frame de la RAM del invitado, el Frame de la ROM del firmware y
  las imágenes (núcleo, initramfs, firmware) con su largo. `root/vmm_main.c` es la tarea raíz
  de prueba que arma eso con el Untyped raíz y los blobs incrustados. `tools/build_vmm.sh`
  enlaza primero el monitor solo y se detiene si nombra algo que no sean `memcpy`, `memset` y
  `strlen`; al hacerlo apareció que `vmm_acpi.c` leía el largo del firmware del blob, y ahora
  lo recibe. **Lo que sigue pasando por fuera de la estructura:** el disco del host de prueba
  (`vmm_blk.c` toma los puertos de E/S y el Untyped de la tarea raíz por su ranura; es V6), las
  direcciones virtuales fijas donde el monitor mapea la RAM y la ROM, y el tamaño de la RAM,
  que es de compilación. **Sin comprobar:** que otro programa que no sea la tarea raíz pueda
  arrancarlo; no existe todavía ninguno (hace falta V4).

### V3 · Pruebas de host del modelo de dispositivos

Antes de mover dispositivos de sitio, fijar lo que hacen. Decodificador MMIO y HPET (ítems
H-001 y H-004 de `tools/night/backlog.md`), después PIC/PIT, IOAPIC/LAPIC, IDE/ATAPI y AHCI.
Cada uno compilado en el host bajo ASan/UBSan con una secuencia de accesos tomada de lo que
hacen Linux y Windows (los commits `K3 ·` describen esas secuencias), y un mutante.

- Hecho cuando: cada archivo `root/vmm_*.c` tiene una receta `test-vmm-…` en `just test`.
- Riesgo: bajo. No cambia el VMM.

### V4 · La VM como objeto del kernel

Un tipo `T_VM` creado con `RETYPE` desde un untyped, dentro de una arena. El estado que hoy es
estático (`vm` en `vmx_vm.c` y `svm_vm.c`: VMCS o VMCB, tablas EPT o NPT, registros, FPU del
invitado) pasa a vivir en la memoria del objeto. Las operaciones `SOT_OBJ_VM_*` reciben la
capacidad de la VM en lugar de una `CS_DEVMEM`.

Consecuencias que hay que diseñar con cuidado, porque tocan el anillo 0:

- **Vida.** Matar la arena tiene que apagar la VM: `VMCLEAR`, soltar las tablas, y que una VM
  a medio correr no pueda reanudarse. Es el mismo problema que «un hilo de una arena muerta no
  vuelve a correr», y la especificación ya tiene la regla (época de la arena comparada en cada
  uso). La VM se suma a la prueba diferencial C contra especificación.
- **Memoria.** `VM_MAP` guarda, junto a cada entrada de EPT, la identidad y la época del frame.
  Antes de entrar al invitado se comprueba que la arena de la memoria sigue viva. Lo simple y
  suficiente: la memoria del invitado tiene que salir de la misma arena que la VM, y entonces
  mueren juntas.
- **Presupuesto.** El módulo mide hoy 2182 líneas de un tope nominal de 3000. Convertir el
  estado estático en por objeto no debería costar más de unas doscientas.
- **Autorización.** Crear una VM exige una capacidad que root entrega solo a quien debe.

- Hecho cuando: dos VM corren alternadas en la misma imagen de prueba y ninguna ve a la otra;
  matar la arena de una no afecta a la otra y deja a la primera sin poder correr
  (`VM_RUN` devuelve error); un mutante que no compruebe la época es detectado; el VMM de
  prueba sigue pasando `qemu_test.sh`.
- Riesgo: alto. Cambia `sotkernel/include/sotk/abi.h` y el anillo 0. No es un ítem de una
  noche sin esta decisión tomada; partido en V4a (objeto y vida), V4b (memoria con época),
  V4c (dos VM) sí lo es.

### V5 · El invitado no congela el sistema

Con una sola CPU planificando hilos de usuario, la única defensa es el plazo de `VM_RUN`. Dos
caminos, y el segundo depende de `smp-design.md`:

- **V5a, sin SMP.** El VMM corre al invitado en tramos cortos (el plazo ya existe) y cede la
  CPU entre tramos. El kernel trata una VM corriendo como un hilo más para el reparto de
  tiempo: una interrupción del temporizador saca al invitado igual que a un hilo. Hay que
  medir cuánto le cuesta a una sotBox tener un invitado al lado.
- **V5b, con SMP.** El hilo que corre la vCPU vive en otra CPU.

- Hecho cuando: con un Linux invitado ocupado en un bucle, `just demo-ssh` pasa y la latencia
  de una syscall de invitado de sotBox no empeora más de un factor que se fija al medir la
  primera vez.

### V6 · Dispositivos servidos por sotOs

- Disco: un archivo de sotFS (o una región del disco de sotOs) en lugar del virtio-blk del
  host. En tier 2, escrituras a una capa por sesión, igual que una caja.
- Red: una NIC virtual cuyo otro extremo es sotNet, con la política de egreso de la caja.
- Consola: un pty de sotOs, para que el operador entre con `sotctl`.
- Imagen del invitado: desde sotFS, no incrustada.

- Hecho cuando: un Linux invitado arranca dentro de la imagen normal de sotOs desde un
  archivo, escribe en su disco, y tras matar la caja el archivo base no cambió.

### V7 · La VM en el plano de gestión

procd conoce la VM como un proceso de la caja; anomaly recibe sus eventos (salidas raras,
intentos de detección); sothostd la lista. La persona decide qué CPU y qué DMI ve el invitado,
con la misma tabla que usa daVE.

## Lo que este diseño no decide

- **Varias vCPU por invitado.** Depende de `smp-design.md` y de la entrega de interrupciones
  entre vCPU. Hoy una.
- **Windows como invitado de producción.** Setup llega a particionar; falta instalar y
  arrancar el sistema instalado. Es trabajo del modelo de dispositivos y se hace a mano con
  `run_windows.sh`, no en un turno desatendido.
- **Qué se verifica y a qué nivel.** El módulo está en L0 (pruebas y mutantes). Si `T_VM`
  entra al modelo de arenas, su ciclo de vida hereda el nivel de ese modelo; el resto sigue
  en L0 y hay que decirlo así.

## Qué no se puede comprobar en la máquina de desarrollo actual

Es Intel: todo lo de `svm*.c` queda compilado y sin ejecutar hasta correrlo en una AMD con SVM
anidado. Los pasos V4 y V5 tocan los dos fabricantes.
