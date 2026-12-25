# sotHyper · las salidas del invitado en Intel y en AMD

Estado al 2026-12-24, leído del código. Una fila por motivo de salida: qué hace el módulo de
VMX, qué hace el de SVM y qué recibe el monitor en `struct sot_vm_run`. Sirve al invariante 4
(«Intel y AMD se comportan igual»): dice dónde se cumple, dónde la diferencia es una decisión
escrita y dónde nadie la explicó.

**Lo que este documento no es.** Es una lectura del código, no una medición. El lado de AMD no
se puede ejecutar en la máquina de desarrollo (H-007), así que ninguna fila de SVM está
comprobada en marcha. Los números de línea son los del día de la fecha; cada fila cita además
el texto del `case`, que es lo que hay que buscar si el archivo se movió.

Archivos: `sotkernel/core/arch/x86_64/vmx_vm.c` (Intel), `svm_vm.c` (AMD), `vm_cpu.c` (CPUID
y MSR, común a los dos), `vm.c` (reparto y tablas de segundo nivel) y
`sotkernel/include/sotk/abi.h` (el contrato). El monitor es `sotkernel/root/vmm_monitor.c`.

Cómo leer la última columna:

- **igual**: el mismo resultado por el mismo camino o por uno equivalente.
- **decisión**: distinto, y el código dice por qué (se cita dónde).
- **sin explicar**: distinto, y ningún comentario lo justifica. Cada una está en
  `tools/night/backlog.md` como `proposed`, con su número.

## Qué salidas pide cada lado

| | VMX | SVM |
|---|---|---|
| Interrupciones externas | sí, control de pin bit 0 (`vmx_vm.c:132`) | sí, `I1_INTR` (`svm_vm.c:127`) |
| NMI | sí, control de pin bit 3 (`NMI_EXITS`, `vmx_vm.c`) | sí, `I1_NMI` (`svm_vm.c:127`) |
| Plazo | temporizador de preempción, si la CPU lo tiene (`vmx_vm.c:130`) | no hay; el tick del host (`svm_vm.c:13`) |
| CPUID, HLT, toda la E/S, MSR por mapa | sí (`vmx_vm.c:134`; CPUID sale siempre) | sí (`svm_vm.c:127`) |
| MSR sin salida | SYSENTER, STAR/LSTAR/CSTAR/SFMASK, bases de FS/GS, KernelGSBase, PAT **y EFER** (`vmx_vm.c:99`) | los mismos **menos EFER** (`svm_vm.c:102`) |
| Excepciones | ninguna; `#BP` si la corrida lo pide (`vmx_vm.c:435`) | igual (`svm_vm.c:364`) |
| MONITOR, MWAIT | sí: `proc_base` lleva los bits 10 y 29 (`MONITOR_EXITS`, `vmx_vm.c`) | sí (`svm_vm.c:129`) |
| WBINVD | no se pide, por decisión (H-025): corre en el invitado | sí, `I2_WBINVD` (`svm_vm.c:128`) |
| RDTSC | solo justo después de una salida por CPUID (`vmx_vm.c:518`) | nunca |
| Escrituras en CR4 | las que tocan VMXE (`vmx_vm.c:173`) | ninguna |
| Segundo nivel | EPT (`vmx_vm.c:169`) | paginación anidada (`svm_vm.c:136`) |

## Las salidas, una por una

| Motivo | VMX (Intel) | SVM (AMD) | El monitor recibe | |
|---|---|---|---|---|
| Interrupción del host | motivo 1 → fin de la corrida (`vmx_vm.c:623`) | `SVM_EXIT_INTR` → igual (`svm_vm.c:480`) | `SOT_VMEXIT_INTR`; vuelve a llamar | igual |
| NMI del host | sale (motivo 0 con tipo 2 en la información de la interrupción): fin de la corrida sin tocar `rip`, y el kernel llama a su propio manejador (`int $2`), porque la salida ya consumió el NMI | `SVM_EXIT_NMI` → fin de la corrida; al reponer GIF el procesador lo entrega al host (`svm_vm.c:481`) | `SOT_VMEXIT_INTR` en los dos, si el manejador del host volviera: hoy un NMI en anillo 0 es un `panic`, así que la máquina se para ahí con el motivo dicho | **igual** desde H-021. En Intel lo comprueba la etapa que envía un NMI desde el monitor de QEMU (`tools/guest_nmi_test.sh`), con los mutantes `MUT_VMX_NMI_TO_GUEST` y `MUT_VMX_NMI_DROPPED`; en AMD, sin ejecutar |
| Plazo del monitor (`deadline`) | motivo 52, el temporizador, si la CPU lo tiene; si ya venció no entra, **con temporizador o sin él** (`vmx_vm.c`) | lo corta el tick del host, y cada entrada lo comprueba (`svm_vm.c:435`) | `SOT_VMEXIT_INTR` | **decisión** (`svm_vm.c:13`) sobre quién corta; la comprobación antes de entrar, **igual** desde H-025 (etapas con `SELFTEST_VMX_NO_PT`, mutante `MUT_VMX_DEADLINE_NEEDS_PT`) |
| Ventana de interrupción | motivo 7 → el bucle inyecta (`vmx_vm.c:626`) | `SVM_EXIT_VINTR` con una pendiente → igual (`svm_vm.c:484`) | nada (cuenta en `exits_cpu`); `injected` = 1 cuando entra | **decisión**: una interrupción virtual hace de ventana y de umbral (`svm_vm.c:11`) |
| La prioridad (CR8) baja de la clase retenida (`irr_cls`) | motivo 43, umbral de TPR (`vmx_vm.c:690`) | `SVM_EXIT_VINTR` sin pendiente (`svm_vm.c:489`) | `SOT_VMEXIT_INTR`, con `tpr` al día | **decisión** (la misma) |
| CPUID | `vm_cpuid` y avanza (`vmx_vm.c:630`); el reloj sigue desde un ancla tomada en el instante de la salida (`vmx_vm.c:308`) | `vm_cpuid` y avanza (`svm_vm.c:491`); al reloj se le resta el coste mínimo medido (`svm_vm.c:444`) | nada (`exits_cpu`) | las hojas, **igual** (`vm_cpu.c:17`); el reloj, **sin explicar** en el código: es H-015, ya en la lista |
| RDTSC tras un CPUID | motivo 16: contesta el ancla y quita la trampa (`vmx_vm.c:645`) | no existe: RDTSC nunca sale | nada (`exits_cpu`) | la misma diferencia · H-015 |
| RDMSR, WRMSR | `vm_rdmsr` / `vm_wrmsr`; lo que no se ofrece, `#GP` (`vmx_vm.c:658`, `vmx_vm.c:674`) | lo mismo, y EFER aparte, con SVME escondido (`svm_vm.c:500`, `svm_vm.c:332`) | nada (`exits_cpu`) | **decisión**: VMRUN exige SVME en el EFER real (`svm_vm.c:9`) |
| HLT | avanza y devuelve (`vmx_vm.c:693`) | igual (`svm_vm.c:525`) | `SOT_VMEXIT_HLT`, `rip` ya pasado | igual |
| INVD, WBINVD | INVD sale (motivo 13) y el kernel hace `wbinvd`; WBINVD no sale: corre en el invitado | las dos salen y el kernel hace `wbinvd` (`svm_vm.c:529`) | nada (`exits_cpu`) | **decisión** (H-025, 2026-12-24): el efecto es el mismo en los dos, vaciar las cachés; en AMD cuesta además una salida. El `case 54` que no se alcanzaba se quitó. Interceptarlo en Intel no añade nada, y quitar la intercepción en AMD no se puede ejecutar aquí (H-007) |
| Instrucciones de la extensión | VMCALL y las de VMX, motivos 18 a 27, más INVEPT (50) e INVVPID (53) → `#UD` (`vmx_vm.c`) | VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT → `#UD` (`svm_vm.c:535`). INVLPGA se intercepta (`I1_INVLPGA`) → `#UD`, sin ejecutar | nada | **igual** desde H-023 (etapa del invitado de anillo 0, mutante `MUT_VMX_INVEPT_ENDS`); INVLPGA desde H-024, sin ejecutar en AMD |
| MONITOR, MWAIT | salen (motivos 36 y 39) → `#UD` (`vmx_vm.c`) | salen → `#UD` (`svm_vm.c:536`) | nada | iguales desde H-022; en Intel lo comprueba la etapa del invitado de anillo 0 (`guest/ring0.S`), con el mutante `MUT_VMX_NO_MONITOR_EXIT` |
| XSETBV | motivo 55 → `#UD` (`vmx_vm.c:705`) | `SVM_EXIT_XSETBV` → `#UD` (`svm_vm.c:536`) | nada | igual |
| RDTSCP | sin el control que lo habilita, el procesador da `#UD`, como dice CPUID (`vm_cpu.c:83`); la etapa del invitado de anillo 0 lo comprueba (mutante `MUT_VMX_RDTSCP_RUNS`) | se intercepta (`I2_RDTSCP`) → `#UD` (`svm_vm.c`) | nada | **igual** desde H-024, **en AMD sin ejecutar** (H-007): compila, y su etapa está escrita |
| E/S por puerto (IN, OUT) | motivo 30 (`vmx_vm.c:709`); la longitud sale del VMCS | `SVM_EXIT_IOIO` (`svm_vm.c:540`); la longitud, de `EXITINFO2 − rip` | `SOT_VMEXIT_IO`: `io_port`, `io_size`, `io_in`, `io_value`, y el estado para decodificar | igual |
| E/S de cadenas (INS, OUTS) | la dirección lineal la da el procesador (`vmx_vm.c:727`) | se calcula: base del segmento más `rsi`/`rdi`; el segmento de un OUTS sale de la ayuda de decodificación, **y sin ella se supone DS** (`svm_vm.c:555`) | además `io_str`, `io_addr`, `io_count` | **decisión** (H-024, 2026-12-24) para el OUTS con prefijo de segmento sin la ayuda de decodificación: se deja. Solo se da en una CPU AMD anterior a 2011 o anidado bajo un hipervisor que no pase esa ayuda; el invitado tendría que hacer un OUTS con prefijo FS o GS hacia un puerto emulado, que ningún sistema previsto hace; y lo que sale mal es el dato que recibe el dispositivo, leído de DS: no se toca memoria fuera de la del invitado, porque el monitor traduce y valida la dirección igual. Arreglarlo pide que el monitor decodifique el prefijo y un bit nuevo en `io_str` (cambio de ABI), sin poder ejecutarlo. El resto, **igual** |
| Memoria que nada mapea | motivo 48 sin permisos en la entrada (`vmx_vm.c:732`); `qual` es la cualificación entera; `instr_len` del VMCS | `SVM_EXIT_NPF` con la entrada ausente (`svm_vm.c:567`); `qual` es 1, 2 o 4 (lectura, escritura, búsqueda); `instr_len` = 0 | `SOT_VMEXIT_EPT`: `gpa`, `qual` (bit 1: escritura), estado completo | **decisión**: SVM no da la longitud y el monitor decodifica igual (`svm_vm.c:4`, `vmm_mmio_decode.c:20`) |
| Acceso que `SOT_OBJ_VM_PROT` prohíbe | motivo 48 con permisos (`vmx_vm.c:736`); da la dirección lineal; **el tiempo de la salida se esconde del reloj del invitado** (`vmx_vm.c:740`) | `SVM_EXIT_NPF` con la entrada presente (`svm_vm.c:568`); sin dirección lineal; el tiempo **no** se esconde | `SOT_VMEXIT_EPT_PERM`: `gpa`, `qual` (bits 0 a 2), `gla` y `gla_valid` | **decisión**: `abi.h:274` (la dirección) y `svm_vm.c:361` (el tiempo) |
| Paso único (`step`) | bandera de trampa del monitor, motivo 37 (`vmx_vm.c:746`); una instrucción que el kernel emuló cuenta como el paso (`vmx_vm.c:749`) | la corrida se rechaza antes de entrar, `-SOT_ENOSYS` (`svm_vm.c:358`) | `SOT_VMEXIT_STEP` en Intel; el error en AMD | **decisión** (`svm_vm.c:359`); es H-014 |
| `INT3` con `step_int3` | motivo 0 → se salta, con la longitud que da el procesador (`vmx_vm.c:617`) | `SVM_EXIT_EXC(3)` → `rip + 1` (`svm_vm.c:476`) | nada (`exits_cpu`) | igual para `INT3` de un byte |
| Triple fallo | motivo 2 (`vmx_vm.c:759`) | `SVM_EXIT_SHUTDOWN` (`svm_vm.c:573`) | `SOT_VMEXIT_SHUTDOWN` | igual |
| Escribir CR4 con el bit 13 (VMXE) | sale (motivo 28) → `#GP`, y CR4 no se escribe (`vmx_vm.c`) | no sale: el procesador da `#GP`, el bit es reservado en AMD | nada | **igual** desde H-023: el invitado recibe `#GP` en los dos (en Intel lo comprueba la etapa del invitado de anillo 0, mutante `MUT_VMX_CR4_ENDS`) |
| Escribir en CR4 un bit de una característica que CPUID esconde (UMIP, PCIDE, OSXSAVE, PKE, CET…) | sale (motivo 28) → `#GP`: la máscara es todo lo que `vm_cr4_allowed()` no da, calculada del CPUID del propio invitado (`vm_cpu.c`); tabla abajo | no sale: no se intercepta ninguna escritura en CR4, así que si el procesador real tiene la característica el bit **se pone** | nada | **sin explicar** en AMD · H-032. En Intel desde H-031 (etapa del invitado de anillo 0, mutante `MUT_VMX_CR4_OPEN`). En AMD hace falta interceptar toda escritura en CR4 y llevarla a cabo a mano, con su vaciado de TLB: está en el camino de todo arranque y no se escribe sin poder ejecutarlo |
| Un evento cortado a media entrega (la salida llega mientras el procesador entregaba una interrupción o una excepción al invitado) | se entrega otra vez: tras cada salida el módulo lee la información de vectorización por IDT (campo 0x4408) y, si es válida, la vuelve a poner en la inyección de la entrada siguiente, con su código de error (0x440A) y la longitud de la instrucción si era un `INT` (`vmx_vm.c`, «H-035») | se entrega otra vez: `EXITINTINFO` vuelve a `EVENTINJ` antes de mirar el motivo (`svm_vm.c:478`) | nada: para el monitor la interrupción ya salió de su modelo; ve la salida que cortó la entrega (por ejemplo `SOT_VMEXIT_EPT_PERM`) y sigue | **igual** desde H-035 (2026-12-25). En Intel, ejecutado: antes la interrupción no llegaba nunca; ahora llega una vez (etapa del invitado de anillo 0 con la pila en una página vigilada, y mutante `MUT_VMX_NO_REINJECT`). En AMD, leído; su etapa está escrita y sin ejecutar. Límite en los dos: si la entrega se cortó por una dirección SIN MAPEAR, el monitor sigue tratando la salida como un acceso de la instrucción en `rip` |
| Cambio de tarea por hardware | sale siempre (motivo 9); no se emula: el kernel lo dice («vm: the guest asked for a hardware task switch…») y devuelve error | no se intercepta: lo hace el procesador | en Intel `SOT_VMEXIT_ERROR` con `qual` 9 | **decisión** (H-023, 2026-12-24): emularlo son unas doscientas líneas de anillo 0 para invitados de 32 bits que usan una puerta de tarea, y ninguno de los invitados previstos (Linux y Windows de 64 bits) lo hace. La diferencia entre los dos fabricantes queda, y es visible: en AMD ese invitado sigue, en Intel se acaba con su motivo dicho |
| La entrada falla | VMLAUNCH/VMRESUME devuelve error (`vmx_vm.c:587`) o el estado del invitado no vale (`vmx_vm.c:596`) | `SVM_EXIT_INVALID`, por `default` (`svm_vm.c:576`) | `SOT_VMEXIT_ERROR` | igual, salvo `qual` (fila siguiente) |
| Cualquier otro motivo | `default` → `qual` = el motivo de VMX (`vmx_vm.c`) | `default` → `qual` = el código de SVM (`svm_vm.c:578`) | `SOT_VMEXIT_ERROR`; el monitor solo lo imprime (`vmm_monitor.c`) | **decisión** (H-025): `qual` lleva el número del propio procesador, así que son dos espacios de números y quien lo lee tiene que saber el fabricante. `abi.h` describe ahora los dos (solo cambió el comentario). Unificarlos sería cambiar la ABI para un valor que hoy solo se imprime |

## CR4, bit por bit

Un procesador que no tiene una característica rechaza su bit de CR4 con `#GP`. Lo que CPUID
anuncia al invitado sale de `vm_cpuid()` (`vm_cpu.c`), y de sus mismas respuestas sale la lista
de bits que el invitado puede poner (`vm_cr4_allowed()`): en Intel todo lo demás va en la
máscara de CR4 y se lee como 0. Los números de bit de CR4 coinciden con
`asm/processor-flags.h` del sistema, salvo KL, PKS y UINTR, que no están ahí; los de CPUID
salen del manual, de memoria.

| Bit de CR4 | Nombre | Lo anuncia | ¿Se le anuncia al invitado? | Si el invitado lo pone |
|---|---|---|---|---|
| 0, 1 | VME, PVI | CPUID.1:EDX bit 1 | sí, si el procesador lo tiene | se pone |
| 2 | TSD | 1:EDX bit 4 | sí | se pone |
| 3 | DE | 1:EDX bit 2 | sí | se pone (la etapa lo comprueba) |
| 4 | PSE | 1:EDX bit 3 | sí | se pone |
| 5 | PAE | 1:EDX bit 6 | sí | se pone |
| 6 | MCE | 1:EDX bit 7 | sí | se pone |
| 7 | PGE | 1:EDX bit 13 | sí | se pone |
| 8 | PCE | nada: está siempre | — | se pone |
| 9 | OSFXSR | 1:EDX bit 24 | sí | se pone |
| 10 | OSXMMEXCPT | 1:EDX bit 25 | sí | se pone |
| 11 | UMIP | 7.0:ECX bit 2 | no (ECX de la hoja 7 va a cero) | `#GP` (la etapa lo comprueba) |
| 12 | LA57 | 7.0:ECX bit 16 | no | `#GP` |
| 13 | VMXE | 1:ECX bit 5 | no | `#GP`, diga CPUID lo que diga |
| 14 | SMXE | 1:ECX bit 6 | no | `#GP`, diga CPUID lo que diga; sin él GETSEC da `#UD` y no llega a salir (la etapa comprueba las dos cosas) |
| 16 | FSGSBASE | 7.0:EBX bit 0 | sí | se pone |
| 17 | PCIDE | 1:ECX bit 17 | no | `#GP` |
| 18 | OSXSAVE | 1:ECX bit 26 | no | `#GP` (la etapa lo comprueba; es el bit del mutante) |
| 19 | KL | 7.0:ECX bit 23 | no | `#GP` |
| 20 | SMEP | 7.0:EBX bit 7 | sí | se pone |
| 21 | SMAP | 7.0:EBX bit 20 | sí | se pone |
| 22 | PKE | 7.0:ECX bit 3 | no | `#GP` (la etapa lo comprueba) |
| 23 | CET | 7.0:ECX bit 7 o 7.0:EDX bit 20 | no | `#GP` |
| 24 | PKS | 7.0:ECX bit 31 | no | `#GP` |
| 25 | UINTR | 7.0:EDX bit 5 | no | `#GP` |
| 27, 28 | LASS, LAM_SUP | 7.1:EAX bits 6 y 26 | no (la subhoja 1 va a cero) | `#GP` |
| 32 | FRED | 7.1:EAX bit 17 | no | `#GP` |
| 15, 26, 29–31, 33–63 | reservados | — | — | `#GP` |

Antes de H-031 la máscara llevaba solo el bit 13. Medido en esta máquina, anidado: el invitado
de anillo 0 ponía UMIP, OSXSAVE y PKE; SMXE ya daba `#GP`, porque KVM no ofrece SMX a su
invitado y lo rechaza antes de que este módulo opine (en hardware sin anidar, con un
procesador que tenga SMX, habría entrado, y GETSEC habría acabado al invitado). El sotKernel
no activa ni claves de protección ni XSAVE para sí, así que nada del invitado llegaba al host
por ahí: era un invitado distinto del procesador que CPUID le describe. Linux arranca igual
con la máscara nueva (comprobado a mano y en su etapa); Windows no se ha arrancado.

## Lo que no es una salida y también difiere

- **Los permisos de segundo nivel.** EPT tiene un bit para leer, otro para escribir y otro
  para ejecutar; la paginación anidada tiene escritura y no-ejecución. `SOT_OBJ_VM_PROT`
  exige siempre lectura, así que los dos ofrecen lo mismo. **Decisión** (`vm.c:61`).
- **La VM en otra CPU.** SVM lo contempla: al cambiar de CPU enciende SVME ahí y vacía la TLB
  anidada (`svm_vm.c:409`). VMX hace VMXON una vez, en la CPU donde se creó la VM, y no la
  mueve: desde H-025 recuerda cuál es y una llamada desde otra devuelve `-SOT_EBUSY` en vez
  de fallar en anillo 0. Hoy el planificador es de una sola CPU (`sched.c:2`), así que la
  negativa solo se puede ver con un kernel que cree que la VM vive en otra
  (`SELFTEST_VM_OTHER_CPU`, mutante `MUT_VMX_ANY_CPU`). **Decisión**: mover la VM (VMCLEAR en
  la CPU vieja, VMXON y VMPTRLD en la nueva) queda para cuando S1 del diseño SMP (K-003) mueva
  hilos; hasta entonces, negarse.
- **El lado de entrada** (terminar una E/S, completar un acceso a memoria de dispositivo,
  `rip_adv`, `inject`, `tpr`) es el mismo código en los dos archivos, línea por línea
  (`vmx_vm.c:436` y `svm_vm.c:365`). **Igual.**

## Resumen

De 27 filas, al 2026-12-25: 13 iguales, 11 donde la diferencia es una decisión escrita, y 3 sin
explicar: las dos del reloj (H-015) y, desde H-031, los bits de CR4 de características escondidas
en AMD (H-032), una fila que antes no existía porque en Intel pasaba lo mismo. El evento
cortado a media entrega, que Intel perdía y AMD volvía a entregar, lo cerró H-035 el mismo día
que se encontró; esa fila faltaba porque la tabla se escribió salida por salida y esto no es
una salida. Cuando se escribió
la tabla eran 25 filas: 7, 6 y 12; H-021 a H-025 cerraron diez. De las 13 iguales, dos (RDTSCP e INVLPGA) lo son por código de AMD escrito
ese día y **nunca ejecutado**; todo el lado de AMD de esta tabla está leído, no corrido (H-007).
Los ítems, agrupados por lo que había que hacer:

| Ítem | Qué | Se puede probar aquí |
|---|---|---|
| H-015 (ya estaba) | el reloj del invitado tras CPUID: ancla en Intel, resta en AMD | solo Intel |
| H-021 | un NMI del host entraba al invitado en Intel | **hecho** (2026-12-24), anidado |
| H-022 | MONITOR y MWAIT corrían en el invitado en Intel | **hecho** (2026-12-24), anidado |
| H-023 | INVEPT, INVVPID y CR4.VMXE acababan al invitado en Intel; el cambio de tarea lo sigue acabando, por decisión | **hecho** (2026-12-24), anidado |
| H-024 | RDTSCP, INVLPGA y OUTS con prefijo en AMD | escrito y compilado (2026-12-24); **sin ejecutar**: hace falta la máquina (H-007) |
| H-025 | menores sin efecto en el invitado: `case 54` muerto, plazo sin temporizador, `qual` de error, VMX en otra CPU | **hecho** (2026-12-24): dos arregladas con su etapa, dos decididas por escrito |
| H-031 | el invitado ponía en CR4 bits de características que CPUID esconde | **hecho** en Intel (2026-12-25), anidado; en AMD es H-032, sin escribir |
| H-035 | en Intel un evento cortado a media entrega se perdía | hecho (2026-12-25) en Intel, ejecutado; AMD ya lo hacía, leído |

Lo que esta tabla no cubre, porque no se leyó a fondo: los registros de depuración, `#MC`,
SMI e INIT, y el estado XSAVE del invitado, que `vmx_vm.c` ya anota como
pendiente (`vmx_vm.c:8`).
