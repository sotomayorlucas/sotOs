# Endurecimiento · seL4 primero, sotKernel despues

Cada punto es una **propiedad + un gate + un mutante**, no un parche: el gate prueba la
propiedad desde donde ataca el adversario (la sesion del atacante, ring 3) y el mutante
es la version rota que el gate TIENE que atrapar.  Un punto esta **migrado** cuando el
mismo gate pasa sobre sotKernel (`sotkernel/tools/run_gate_sotk.sh`).

- Rama: `sel4/hardening`, desde `arsenal-eu26-freeze-2026-10-28`.  No entra a
  `demo/sel4-arsenal-eu` antes de Black Hat Arsenal (7-10 dic 2026) salvo que arregle la
  estabilidad de la demo.
- Capa **compartida** (orch, lucAs, daVE, red): el mismo codigo en las dos ramas; migrar es
  un commit «port de <hash>».
- Capa **kernel** (configuracion o parche de seL4): en sotKernel se reimplementa; el gate
  es lo que prueba que quedo equivalente.
- Ports pendientes entre ramas: `tools/port_status.py [origen] [destino]`.

Estado: `—` sin empezar · `en curso` · `hecho <commit>` · `n/a`.

## Puntos

| # | Propiedad | Capa | Gate / mutante | seL4 | sotKernel |
|---|---|---|---|---|---|
| H1 | orch no tiene el `IOPort` de todo el rango: solo 0xCF8-0xCFF, los BAR de virtio y el serial que usa | compartida (root distinto en cada rama) | `tools/io-authority-gate.sh` (EMITE + ORCH) / mutante: el rango del PIT ensanchado a 0x0000-0x00FF (FAIL, 6 fugas) | hecho: 11 rangos; falta un cap por BAR acunado despues de enumerar (hoy la ventana 0xC000-0xFFFF) | hecho: 12 rangos (+COM4 para mgmtd); aca orch puede estrechar con IOPORT_MINT, asi que el cap por BAR no necesita a root |
| H2 | un invitado Linux que ejecuta `syscall` con un numero del kernel (incluidas las `Debug*`) recibe un fault, nunca el servicio | kernel | `tools/kernel-surface-gate.py` (rdx -1..-40 y rax 1..14) / kernel sin 0007 (FAIL: marcador en el serial y la maquina parada con -14) | hecho 4cfbe028 (kernel 0007), en demo f0b18c94 | PASS sin cambios (la intercepcion se chequea antes del despacho) |
| H3 | todo registro que el usuario escribe (fs/gs base, rip, rsp, rflags) se valida antes de llegar al kernel; uno no canonico da EPERM/EINVAL, nunca una excepcion del kernel | kernel | `tools/kernel-regs-gate.py` (src/test/kregs) / mutante pendiente: sin 0006 ni la guarda de orch | PASS; lucAs valida rip y muere si WriteRegisters falla | PASS (native: el bucle de rt_sigreturn colgaba orch, arreglado en lucAs) |
| H4 | `arc4random` como OpenBSD: borrado rapido de la clave en cada recarga, entropia nueva (RDRAND) cada 1,6 MB, nada sin sembrar | compartida | `just test-sotos-unit` (host, ASan/UBSan) / MUT_NO_FKE, MUT_NO_RESEED, MUT_NO_INIT_GUARD (los tres atrapados) | hecho | hecho (sysfuzz y kernel-surface PASS sobre sotKernel) |
| H5 | la regla de rafagas de sotGuard mide tiempo de reloj (mas de 10 escrituras en 100 ms), cada evento llega una vez al motor, y el pump corre mientras se atiende al atacante | compartida | `just test-sotos-unit` (host: MUT_PRODUCER_TS, MUT_NO_WINDOW, MUT_NO_CURSOR atrapados) + `tools/sotguard-burst-gate.py` (40 escrituras seguidas = 1 veredicto; 20 cada 50 ms = 0) / mutantes en la VM: sin el tick en `orch_fault_loop` (FAIL: rafaga sin veredicto) y MUT_PRODUCER_TS (FAIL: la escritura lenta da veredicto) | hecho | hecho (gate PASS sobre sotKernel: 40 en 80 ms = 1 veredicto, lenta = 0) |
| H6 | el DMA de virtio queda confinado por la IOMMU (VT-d): un driver no puede escribir fuera de sus buffers | kernel + drivers | — (falta el gate: un dispositivo que intente DMA fuera de sus buffers) | en curso: medido (ver notas); no implementado | — |
| H7 | lo que se presenta corre un kernel de release (sin `KernelDebugBuild`: sin syscalls de depuracion, sin nombres de TCB, sin aserciones) con `KernelPrinting`, y los gates siguen viendo los fallos del host | config | `tools/kernel-release-gate.py` (CONFIG, IMAGEN, FALLOS) / mutante: un build debug (`--build ../sotOs-sel4/build`: FAIL) | hecho: demo-auto, sysfuzz, kernel-surface, kernel-regs, io-authority, sotguard-burst y meltdown-boot PASS con el kernel de release | n/a: sotKernel no tiene build debug (no hay syscalls de depuracion; KASSERT queda prendido a proposito) |
| H8 | sin SKIM (ADR-005) solo arranca una CPU que no es vulnerable a Meltdown, y lo dice en cada arranque | config + kernel | `tools/meltdown-boot-gate.py` (persona arranca y dice «no vulnerable»; `rdctl-no=off` y `-arch-capabilities` no arrancan) / mutante: kernel sin 0008 (FAIL: una Intel sin el MSR arranca con un warning) | hecho (kernel 0008) | hecho (`meltdown_check` en main.c; mutante sin la llamada: FAIL, arrancaba hasta con RDCL_NO=0) |
| H9 | menos parches al kernel fuera de la prueba, y el pin al dia: cada parche con su estado contra upstream, la lista en el paper | kernel | la bateria entera sobre el pin nuevo (demo-auto, sysfuzz, kernel-surface, kernel-regs, io-authority, sotguard-burst, meltdown-boot, kernel-release, pktfuzz) | hecho: pin 1326364 → f833266 (79 commits, fixes de fastpath/IOSpace/CopyRegisters), 0006 borrado (upstream 6c975e3), los otros siete regenerados sin fuzz; PR/RFC a upstream: pendiente del OK de Lucas | n/a |
| H10 | una trama o una syscall del atacante no cuelga el orch entero: los parsers de red fuera del espacio que tiene las caps de orch | compartida | paso 1: `tools/pktfuzz-gate.py` (3000 tramas hostiles inyectadas hacia el invitado con tramas de control; orch de pie y la red anda) / mutante MUT_PKTFUZZ_ARP (parser ARP que confia en hlen): FAIL, orch muere y se lleva la sesion | en curso: paso 1 PASS; la separacion no esta hecha | paso 1 PASS sobre sotKernel (control 30/30 y 30/30) |

## Solo sotKernel

| # | Propiedad | Gate / mutante | Estado |
|---|---|---|---|
| K1 | borrar la capability de un dispositivo desmapea lo que mapeo; `IOPort`/`DevFrame` revocables (copiar, acunar o emitir hace un hijo; revocar mata a los descendientes y sus mapeos; borrar pasa los hijos al padre) | root task de sotKernel (25 comprobaciones K1, `qemu_test.sh`) / `MUT_DEV_NO_SWEEP`, `MUT_DEV_NO_REVOKE` atrapados | hecho: tabla de capabilities de dispositivo en `objs.c` (mini-CDT con generacion) |
| K2 | las llamadas de objetos e IPC corren bajo el BKL | `KASSERT(bkl_mine())` en `obj_syscall`/`ipc_syscall` / `MUT_NO_BKL`: panic en la primera llamada | hecho: el BKL se toma en la entrada de syscall (salvo el fast path del portal) y en toda trampa desde ring 3 (salvo la IPI de shootdown) |
| K3 | lo que corre en ring 0 es lo que se cuenta, el tope de 10000 es del TCB base y se hace cumplir por módulo | `tools/loc.py --modules` (`just sotkernel-loc`): falla si un módulo pasa su tope o si un archivo no tiene módulo | hecho: imagen de producción (`SOTK_PRODUCTION=1`, la que arranca sotOs) **7077** líneas; imagen completa 8217 (la cuenta vieja daba 7624: excluía los `test_*.c` que se enlazaban). **Decidido por Lucas el 2026-10-29 (opción 1):** VMX root sale del tope: módulo opcional aparte, nominal 3000 y sin medir; queda 1150 sin asignar para la IOMMU de H6. Ver la enmienda en `tcb-budget.md` |
| K4 | L1 sobre las validaciones de registros de `objs.c` (donde estaba el panic de GS base); `MUT_DELETE_ORPHANS` | `tools/check_cbmc_regs.sh` (CBMC, simbolico total, sin cota) / `MUT_REGS_GS_ANY`, `MUT_REGS_RFLAGS_ALL` rechazados; `check_cbmc_delete.sh` / `MUT_DELETE_ORPHANS` rechazado | hecho: `regcheck.h` (lo que `objs.c` usa) demostrado para toda entrada |
| K5 | politica de IBPB decidida y medida en el camino real | `tools/guest-fence-gate.py [--cost]` / `MUT_NO_GUEST_FENCE` | hecho: IBPB + RSB al dejar un invitado hacia otro espacio, eIBRS siempre prendido donde existe; costo medido +3,5 % por syscall del invitado (72 700 vs 70 214 ticks) |
| K6 | segunda microarquitectura en metal (G1), idealmente AMD | ISO `sotOs-gate-logs/k6/sotk-k6-suite.iso` (la bateria del root en pantalla) | en curso: AMD emulado (TCG EPYC-Rome y Genoa) pasa las 1075 comprobaciones; **falta el metal** y aparecio un hueco: sin CPUID faulting en AMD |

## Notas

- **H3 · el `rt_sigreturn` de lucAs restaura lo que el invitado escribe.** No lee un ucontext de
  Linux: busca cerca de rsp su propio `struct lucas_sigframe` (src/lucas/signals.c) por un numero
  magico constante, en memoria del invitado.  El invitado arma uno y elige rip/rsp/rflags (en Linux
  pasa lo mismo: es SROP), y lucAs los pasa a WriteRegisters sin mirarlos: en seL4 los sanea el
  kernel (`Mode_sanitiseRegister`, mascara de rflags).  Para migrar H3 a sotKernel no alcanza con
  que pase el gate hoy: conviene que lucAs mismo rechace un rip/rsp no canonico o de la mitad del
  kernel, asi la propiedad no depende del kernel de abajo.  **Hecho:** sotKernel rechaza la escritura en
  vez de sanear, y el hilo repetia rt_sigreturn para siempre con orch girando; ahora lucAs da SIGSEGV.
  Queda una diferencia de fidelidad: con rsp invalido sotKernel tambien rechaza, y el proceso muere
  aunque su rip no use la pila (en Linux y en seL4 sigue).
- **H5 · la regla de rafagas no corria, y si hubiera corrido contaba eventos.**  Tres defectos
  juntos: los productores sellaban `timestamp` con un contador por sitio (dos escrituras siempre a
  "1 ns"), asi que once escrituras en la vida de un proceso eran una rafaga; el pump releia las 16
  mas nuevas en cada tick y las volvia a contar; y el pump solo avanzaba en el loop principal de orch,
  no en `orch_fault_loop`, que es donde se atiende al atacante: ningun log guardado tenia un
  veredicto.  Ahora el bus sella con el TSC, el pump drena con cursor (`sotguard_since`) despues de
  cada fault y el motor resetea el pid al cosecharlo.  La ventana de 1 ms no se habia medido: una
  escritura servida cuesta ~2,2 ms en seL4 (kernel debug, KVM), once no cabian nunca; quedo en 100 ms.
  Los veredictos siguen siendo solo observacion (Phase 3): se imprimen, no promueven de tier.
- **H8 · upstream solo avisaba en el caso que importa.**  seL4 ya niega el arranque si
  IA32_ARCH_CAPABILITIES existe sin RDCL_NO, pero una Intel que no publica el MSR (microcodigo
  anterior a 2018, o un hipervisor que lo esconde) arrancaba con «probably vulnerable, consider
  enabling».  Sin SKIM el mapa directo de toda la RAM esta en las tablas del usuario: eso es leer
  orch, las otras celdas y las claves.  0008 lo convierte en fail-closed.  sotKernel no tenia
  ninguna comprobacion y tampoco separa tablas.  Aparte, y sin arreglar: TCG `-cpu max` (el camino
  sin KVM del justfile) no arranca seL4 porque el kernel pide PCID («PCIDs not supported»).
- **H7 · release no quiere decir mudo.**  `KernelPrinting` no depende de `KernelDebugBuild`: con
  debug apagado y printing prendido sigue `seL4_DebugPutChar` (la salida de todo userland) y siguen
  `KERNEL EXCEPTION` y los `userError`, que es lo que buscan los gates en HOST_FAULTS.  Se van
  DebugHalt, DebugNameThread, DebugSnapshot, DebugCapIdentify y el resto: con un kernel de release,
  la clase entera de H2 deja de existir en vez de quedar bloqueada.  En el codigo de sotOs solo habia
  un `seL4_DebugHalt` (el POWEROFF de orch), ahora detras de `CONFIG_DEBUG_BUILD`.  La demo de
  Arsenal sigue con el kernel debug: entra despues de Londres o si Lucas lo pide.
- **H9 · los parches del kernel contra upstream (seL4 master f833266, 28-oct-2026).**  Pin anterior
  1326364 (6-ago); entre los dos hay 79 commits, varios que nos tocan: `a4f893b` (el fastpath de
  x86 no chequeaba que el ASID fuera valido: bug de comportamiento, y el fastpath esta prendido),
  `859465e` (entrada al slowpath desde el fastpath), `d73fd9a` (chequeo final de la cap al
  desmapear IOSpace, que H6 va a usar), `b681cc4` (CopyRegisters sanea), `aa95d30` (valida el
  modulo de arranque).  Estado de cada parche:

  | parche | que hace | upstream | destino |
  |---|---|---|---|
  | 0001 | guarda la RSP de usuario en la trampa de syscall (ADR-005) | no | se va con SKIM: con un trampolin no hace falta escribir datos del kernel desde la entrada |
  | 0002 | `seL4_TCBFlag_linuxABI`: toda syscall del hilo es un fault (ADR-006) | no | RFC: es la interfaz que el paper necesita; hoy fuera de la prueba |
  | 0003 | `seL4_X86_ExecuteNever` en los mapeos (NX/W^X) | el bit `xd` existe en las tablas, no en la API | candidato a PR: chico y sin estado |
  | 0004 | `seL4_TCBFlag_compat32` (WoW64 de daVE) | no | RFC junto con 0002 |
  | 0005 | `seL4_X86_CopyFPU` en CopyRegisters (fork/execve/senales) | no | candidato a PR |
  | 0006 | SetTLSBase rechaza una base no canonica | **arreglado por upstream** (`6c975e3`, 23-oct, sanea en vez de rechazar) | se borra al mover el pin; ya no hace falta reportarlo |
  | 0007 | un hilo linuxABI no llega a las syscalls de depuracion | n/a (el bug es de 0002) | se pliega en 0002; con H7 (kernel de release) esas syscalls ni existen |
  | 0008 | sin SKIM, una Intel sin RDCL_NO no arranca | no (upstream solo avisa) | candidato a PR |

  Los siete que quedan aplican sobre master (con fuzz en c_traps.c y syscall.c: se regeneran
  al mover el pin).  Para el paper: la lista de parches con este estado, y que todo lo que corre
  sobre ellos esta fuera de la prueba de seL4.
- **H6 · medido, no implementado.**  La maquina de la demo es `pc` (i440fx) sin VT-d: la IOMMU de
  seL4 (KernelIOMMU ON) no tiene nada que encender ("ACPI: 0 IOMMUs detected"), y cada driver le da
  al dispositivo direcciones fisicas crudas (`seL4_X86_Page_GetAddress`).  Con `-M q35` +
  `-device intel-iommu,intremap=off` seL4 la detecta y la enciende (dominios de 16 bits, 3 niveles,
  tabla de contexto del bus 0) y root arranca igual.  Lo que falta, en orden: (1) la demo pasa a
  q35 (revisar H1: puertos de PM/reset de q35, y la huella de hardware de la persona); (2) cada
  virtio con `iommu_platform=on,disable-legacy=on` (si no, QEMU deja que el dispositivo se saltee la
  vIOMMU); (3) root acuna un IOSpace por dispositivo PCI (badge = request id) y lo entrega al
  proceso del driver; (4) los seis usuarios de DMA (sotfs: virtio-blk y virtio-net; orch:
  virtio-gpu, input, mouse y el egreso lwIP) mapean sus colas y buffers en el IOSpace
  (`sel4utils_make_iommu_dma_alloc` ya existe en seL4_libs); (5) el gate: un buffer de DMA
  deliberadamente fuera del IOSpace tiene que dar un fault de VT-d, no una escritura.  Son dias de
  trabajo con riesgo para la demo; no entra a Arsenal.
- **H10 · paso 1, aguantar; paso 2, separar.**  SSH y TLS ya corren fuera de orch (net-synth); en
  orch quedan la pila de src/sotnet (arp, dhcp, dns, ipv6, tcp), lwIP del egreso y el driver de
  virtio-net.  pktfuzz prueba que hoy aguantan 3000 tramas hostiles y el mutante prueba lo que
  cuesta que no: un parser roto mata a orch y con el la sesion del atacante, en silencio.  Tres
  cosas que salieron midiendo:
  - orch no atiende la RX solo: `sotnet_poll()` corre cuando lucAs sirve una syscall de red, con 4
    buffers.  Con la sesion quieta las tramas se apilan y QEMU las tira (el gate descarga en bucle
    mientras inyecta).
  - `arp_cache_learn` aprende de cualquier ARP sin preguntar y pisa la MAC del gateway:
    envenenamiento ARP desde la LAN (con slirp no hay LAN; en un despliegue con tap si).
  - una caida de orch no deja rastro en la consola: root le crea el endpoint de faults
    (sel4utils) y nunca lo escucha; durante la demo root esta bloqueado en otra llamada, asi que
    hace falta un hilo de root sobre ese endpoint que imprima `ORCH FAULT` (y sumarlo a HOST_FAULTS).
    Los gates hoy lo ven solo porque la shell deja de contestar.
  El paso 2 es sacar src/sotnet a su propio proceso sin las caps de orch, con la RX por un anillo
  compartido.
- **K · lo que salio haciendolos.**  K1: los mapeos de dispositivo se anotaban con un id comodin que
  ningun barrido tocaba; ahora son de la capability que los hizo.  K2: el scheduler sigue siendo de
  una CPU (las AP quedan ociosas), asi que hoy el BKL es un atomico sin contencion por entrada; es la
  condicion para que otra CPU corra hilos.  K3: la imagen que arrancaba sotOs corria en cada arranque
  las pruebas de ring 3 (programas hostiles, portal, scheduler, IPC) y el estres SMP, en ring 0; ahora
  solo la imagen de pruebas las trae.  K5: la cerca del portal (`mitigate_cross`) era la unica, y el
  portal es de prueba: el camino que usa sotOs (syscall interceptada -> IPC a orch -> otro espacio) no
  tenia ninguna mitigacion; el 3,5 % es mas que el IBPB solo (~470 ciclos) porque orch arranca con el
  predictor frio.  K6: sotKernel solo sabe el CPUID faulting de Intel; en AMD dice «no CPUID faulting:
  ring 3 sees the real CPUID» y el perfil de CPU de la persona no tiene efecto (el hilo con perfil ve
  «AMD EPYC»): en metal AMD la persona no esconde ni el procesador ni el hipervisor.  AMD tiene su
  propio mecanismo (CpuidUserDis en HWCR, en las familias que lo traen) o hay que interceptar CPUID por
  otro lado: es trabajo de K6.
- **K3 · spike de VMX root (2026-10-29).**  El módulo opcional existe: 506 líneas (no 3000), un invitado de 64 bits con paginación
  propia bajo EPT, que no ve el hipervisor, VMX ni las hojas 0x4000_0000, y cuyo `rdtsc; cpuid; rdtsc` baja de ~34 600 a ~90–115 ticks
  (objetivo 100).  Honesto: baja el **mínimo**; la media (300–780) y el máximo (7 000–16 000) siguen visibles, medidos solo bajo KVM
  anidado, y solo se esconde el costo de CPUID.  Falta todo lo de un invitado real (MSR, E/S, EPT, interrupciones, vCPU como objeto):
  estimado, sin medir, 1100–1600 líneas más.  `SOTK_VMX=1`; detalle en `tcb-budget.md`.
- **K3 · Linux sobre el módulo VMX (2026-10-29).**  Linux 6.18.58 (Alpine `vmlinuz-virt`) arranca hasta su `init` sobre la API de
  vCPU de sotKernel, con un VMM en ring 3 (538 líneas, fuera del TCB) que hace de UART/PIC/PIT/CMOS.  Ve «bare hardware»: sin
  `hypervisor`, `vmx` ni `avx`.  Su `rdtsc; cpuid; rdtsc` baja de 35 000–42 000 a un mínimo de 1000–1500 ticks (media 5700–7400),
  medido solo bajo KVM anidado.  El módulo en ring 0 mide **1070 líneas**.  Windows no se probó: no hay imagen y falta toda la
  plataforma (firmware, ACPI, APIC, PCI, disco, red).  Detalle y límites en `tcb-budget.md`.
- **K3 · hacia Windows, paso 1 (2026-10-29).**  Linux arranca ahora con ACPI, LAPIC e IOAPIC (antes `noapic nolapic acpi=off`), sobre un
  decodificador de MMIO y APIC/ACPI nuevos en el VMM (fuera del TCB).  La ISO de Windows 10 LTSC 2021 de evaluación está en
  `/home/lucas/sotOs/media/` (no versionada).  Windows **no arrancó todavía**: faltan chipset y PCI, disco y CD, firmware, pantalla y
  teclado, y un temporizador.  Orden y detalle en `tcb-budget.md`.
