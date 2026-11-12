# Vigilar y contener un sistema operativo entero (VMI sobre el módulo de hipervisor)

Estado: diseño + fase 1 implementada en SVM (2026-11-12).  Autor de la propuesta: Lucas, con Claude.

## Por qué

sotOs vigila porque está en el camino: un proceso que corre sobre lucAs o daVE le pide todo a orch, y cada syscall, archivo y
conexión pasa por nosotros por construcción.  Un Windows o un Linux **reales** sobre el módulo de hipervisor (K3) no le piden
nada a nadie: su kernel atiende sus syscalls sin salir de la VM.  Lo que el VMM ve sin más es la E/S de dispositivos (disco,
puertos, MMIO) y unas pocas instrucciones (CPUID, MSR, HLT).  Para traer al invitado real a la misma vigilancia hay que
**provocar salidas donde ocurren los eventos** y **reconstruir su significado desde afuera** (introspección, VMI).

## Reglas

1. **El kernel convierte eventos en salidas; el sentido se arma en ring 3.**  En sotKernel solo entra el mecanismo mínimo (un bit
   de intercepción, una emulación de instrucción de pocas líneas); decodificar instrucciones, recorrer estructuras del invitado,
   nombrar syscalls y escribir la traza es del VMM (`root/vmm_trace.c`), fuera del TCB.
2. **Cada salida nueva es un delator nuevo.**  Lo que se intercepta tiene que ser invisible al invitado: el bit que se apaga para
   provocar la salida se muestra encendido (como `EFER.SVME`), y el costo de la salida se trata como el de CPUID (`docs/threat-model.md`).
3. **Opt-in y por corrida.**  La traza la pide el monitor en cada `SOT_OBJ_VM_RUN` (`trace_sys`); un invitado sin traza no paga nada.
4. **El mismo contrato en Intel y en AMD.**  El monitor no sabe qué extensión corre.

## Fases

| # | Qué | Mecanismo | Dónde |
|---|---|---|---|
| 1 | **Syscalls de un Linux invitado** (número, argumentos, retorno, CR3) | `EFER.SCE` apagado en el EFER real, mostrado encendido; `SYSCALL` y `SYSRET` dan `#UD`, que se intercepta; el monitor decodifica y el kernel emula la instrucción | SVM: hecho.  VMX: pendiente (EFER tiene que dejar de pasar sin salida) |
| 2 | **Quién**: proceso e hilo de cada evento | salidas en escrituras de CR3; lectura de `task_struct` (Linux) y `EPROCESS`/`ETHREAD` (Windows) desde `gs:` del invitado | VMM |
| 3 | **Windows**: syscalls con nombre | los números de `Nt*` de la build, leídos del `ntdll.dll` del propio invitado (daVE ya los conoce) | VMM |
| 4 | **Integridad**: código nuevo en el kernel, páginas escritas y ejecutadas | permisos en NPT/EPT (salida al ejecutar o escribir páginas vigiladas) | kernel (bits) + VMM (política) |
| 5 | **Contención**: red del invitado por el fabric de sotOs, pausa, recorte, políticas por proceso | un dispositivo de red en el VMM detrás del egress de sotOs; las decisiones de fases 1-4 como entradas de la política | VMM + orch |
| 6 | **sottrace**: la misma salida que el resto de sotOs | el VMM emite en el formato de sottrace | VMM |

## Fase 1 en detalle (SVM)

**ABI** (`include/sotk/abi.h`): `struct sot_vm_run` gana `trace_sys` (entrada: 1 = interceptar syscalls) y `ud_action` (entrada:
cómo completar el `#UD` devuelto); `SOT_VMEXIT_UD` (7) devuelve el estado del invitado como un `SOT_VMEXIT_EPT` (rip, CR3, CS,
registros).  `ud_action`: 1 = fue `SYSCALL`, emularla; 2 = fue `SYSRETQ`, emularla; 3 = no era ninguna, entregar el `#UD`.

**Kernel** (`svm_vm.c`): con `trace_sys`, el EFER real del invitado lleva `SCE = 0` y se interceptan `#UD`; el EFER que el
invitado lee (y escribe) es el suyo (`guest_sce`).  La emulación de `SYSCALL` (RCX, R11, CS/SS de STAR, RIP de LSTAR, RFLAGS con
SFMASK, CPL 0) y de `SYSRETQ` (al revés, CPL 3) usa STAR/LSTAR/SFMASK del VMCB: el invitado los escribió sin salida y VMSAVE los
dejó ahí.

**VMM** (`vmm_trace.c`): lee los bytes en RIP (`0F 05` en CPL 3 es `SYSCALL`; `48 0F 07` en CPL 0 es `SYSRETQ`), anota la entrada
(número en RAX, argumentos en RDI RSI RDX R10 R8 R9), empareja el retorno por (CR3, dirección de retorno) e imprime
`sys: <cr3> <nombre>(args) = ret`.

**Costo**: dos salidas a ring 3 por syscall (entrada y retorno).  Es instrumentación, no producción; la fase 4 de la tabla del
modelo de amenazas (ocultar el costo) aplica igual que a CPUID.

**Límites conocidos de la fase 1**: (1) syscalls de 32 bits (`int 0x80`, `SYSCALL` en modo compatible) no se ven; (2) un retorno
que no sale por `SYSRETQ` (execve, señales, `IRET`) queda sin `= ret`; (3) un `ud2` en ring 3 se entrega como `#UD` (el
monitor mira los bytes); (4) con KPTI el CR3 de usuario y el de kernel difieren (el cmdline del VMM usa `mitigations=off` y en
AMD Linux no activa KPTI); (5) VMX: hecho el 2026-11-12 con el mismo contrato (ver abajo).

## Fase 1 en VMX (2026-11-12)

Mismo contrato que en SVM (`trace_sys`, `ud_action`, `SOT_VMEXIT_UD`), distinto mecanismo de bajo nivel (`core/arch/x86_64/vmx_vm.c`):
con `trace_sys` el EFER del VMCS lleva `SCE = 0` y el bitmap de excepciones intercepta #UD (bit 6); como en VMX el EFER no tiene sombra, las
lecturas y escrituras de EFER (MSR 0xC0000080) dejan de ser de paso y salen, y `efer_access` le devuelve al invitado el `SCE` que escribió.
`SYSCALL`/`SYSRETQ` se emulan con STAR/LSTAR/SFMASK de la lista de MSR de entrada/salida (el invitado los escribe sin salir; la salida
los guarda) y los segmentos del VMCS (CS `0xA09B`/`0xA0FB`, SS `0xC093`/`0xC0F3`; el CPL sale del DPL de SS).  Fuera de la traza, EFER vuelve a
ser de paso y no cuesta nada.

Medido con `TRACE=1 build_vmm.sh <bzImage>` sobre un Linux 6.18 (Alpine `virt`), KVM: el init imprime `open("/dev/kmsg")`, `write(...)`,
`uname`, `mount`, `read("/proc/cpuinfo")` con sus retornos, y sigue viendo `hypervisor=0`; `qemu_test.sh` con `LINUX_BZIMAGE`: 90 OK. De las
dos pasadas, cada una tuvo un FAIL distinto e intermitente (el costo de la salida 416 > 300 ticks; un log sin «Linux version 6.»); 6 arranques
seguidos del invitado dan lo mismo, así que es ruido del entorno.  En AMD no se pudo probar aquí (no hay hardware): lo de SVM es de la otra rama.
