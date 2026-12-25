# 0009 · Invitados híbridos en sotHyper: Linux propio y Windows real

**Status:** accepted (2026-12-19)
**Date:** 2026-12-19
**Deciders:** propietario de sotOs.
**Plan:** [sotHyper híbrido](../../sotkernel/docs/hybrid-guest-plan.md); se apoya en los pasos
V1–V7 de [vm-integration-design](../../sotkernel/docs/vm-integration-design.md).

## Context

Un señuelo que «es» un servidor necesita un sistema operativo entero, no una capa de
compatibilidad. sotHyper ya arranca Linux hasta su `init` sin que el invitado vea el
hipervisor. El plan propone tres planos de control que no dependen de modificar al invitado:
lo que sotOs sirve por debajo (disco, red, firmware), introspección sin agente con trampas de
EPT/NPT, y un agente dentro del invitado como opción acotada.

Hoy la ABI de VM tiene una sola salida de memoria, `SOT_VMEXIT_EPT` («GPA sin mapear»). No hay
permisos por página, ni salida por violación de permisos, ni paso a paso. Sin eso no hay
introspección, y añadirlo cambia `sotkernel/include/sotk/abi.h` y gasta presupuesto del módulo
de anillo 0.

## Decisiones

El propietario firmó las cinco el 2026-12-19. En las cuatro primeras, «apruebo las 5
decisiones» firma la opción de la columna «propuesta». La quinta no tenía propuesta y la
respondió aparte: daVE «sigue con compatibilidad amplia» (win32k, .NET), no se congela en
detonación de muestras. Con esto queda levantada la condición del plan para tocar `abi.h` y
empezar I1.

| # | Decisión | Opciones | Propuesta | Firmado |
| --- | --- | --- | --- | --- |
| 1 | Cambio de ABI: `SOT_OBJ_VM_PROT`, `SOT_VMEXIT_EPT_PERM`, paso a paso | aceptar · rechazar | aceptar, en un solo cambio de ABI y no en tres | Lucas, 2026-12-19 |
| 2 | Paridad Intel/AMD para la introspección | mecanismo común (NX por página + paso a paso) · excepción escrita al invariante 4 | mecanismo común: la máquina de desarrollo es Intel y una excepción dejaría la rama AMD sin ejecutar nunca | Lucas, 2026-12-19 |
| 3 | Versiones de Windows objetivo | Server 2022/2025 · Win10 LTSC 2021 · Windows 11 (pide vTPM) | LTSC 2021 primero, porque `run_windows.sh` ya llega a su instalador; Windows 11 fuera | Lucas, 2026-12-19 |
| 4 | Agente firmado dentro del invitado | sí (solo escritorio, certificado EV) · no | no por ahora | Lucas, 2026-12-19 |
| 5 | Alcance de daVE | congelar en detonación de muestras · seguir con compatibilidad amplia | sin propuesta: depende de para qué se use daVE fuera del señuelo | Lucas, 2026-12-19: **sigue con compatibilidad amplia** |

## Línea base medida (F0.2)

Salidas del invitado por segundo, por motivo, medidas el 2026-12-19 con
`python3 sotkernel/tools/guest_exit_rates.py --secs 10`. Dos corridas; la tabla es la segunda, y la primera difiere en menos de un 3 % por celda.

- Máquina: Intel Core Ultra 7 155H, KVM anidado (sotKernel corre dentro de QEMU/KVM, y el
  invitado dentro de sotKernel). Los números absolutos no valen para hierro.
- Invitado: Linux 6.18.60 (`vmlinuz-virt` de Alpine v3.23), 1 vCPU, initramfs de busybox,
  `pci=off`. **No hay disco ni red**: falta la carga de E/S real que el plan pide en I5.
- Columnas: las cuatro primeras son salidas que llegan al VMM (`SOT_VMEXIT_IO`, `_HLT`,
  `_INTR`, `_EPT`); «atendidas en el kernel» es `exits_cpu` (CPUID, MSR y demás que el módulo
  resuelve sin salir a anillo 3).

| Carga | s | E/S por puerto | HLT | interrupción del anfitrión | EPT (MMIO) | atendidas en el kernel | total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ocioso (el intérprete espera una tecla) | 10.3 | 70 | 26 | 2 | 98 | 46 | 241 |
| CPU en modo usuario (bucle del intérprete) | 9.8 | 215 | 2 | 1899 | 1996 | 71 | 4181 |
| llamadas al sistema y memoria (dd de /dev/zero a /dev/null) | 10.3 | 132 | 2 | 1911 | 1980 | 414 | 4440 |
| creación de procesos (fork+exec de /bin/true) | 10.0 | 204 | 2 | 1889 | 1994 | 334 | 4422 |
| salida por la consola serie (yes a ttyS0) | 8.1 | 75037 | 4 | 547 | 6809 | 5841 | 88238 |
| tmpfs: escribir y leer 32 MiB | 10.3 | 251 | 2 | 1904 | 2007 | 160 | 4324 |

Lo que la tabla dice y lo que no:

- Con la CPU ocupada el piso es de unas 4 400 salidas por segundo sin que el invitado haga
  E/S: unas 1 900 por interrupción del anfitrión y unas 2 000 por EPT. Esas 2 000 están
  medidas desde el 2026-12-25 (tabla siguiente): son todas del LAPIC emulado.
- La consola serie cuesta una salida por byte: 75 000 por segundo. Un invitado que escriba
  mucho por ahí paga eso antes de cualquier trampa de introspección.
- Sirve como denominador para §3.2 del plan: una trampa en una página caliente se compara
  contra estas cifras, no contra cero.

### A dónde van las salidas por EPT (H-013, 2026-12-25)

El monitor cuenta cada salida `SOT_VMEXIT_EPT` por página del invitado y, en las páginas de
los controladores de interrupción y del HPET, por registro; `guest_exit_rates.py` imprime la
diferencia entre dos lecturas. Misma máquina, mismo invitado y mismas cargas que la tabla de
arriba; dos corridas, la tabla es la segunda y la primera difiere en menos de un 3 % por celda
salvo en la carga de la consola serie (3 727 y 5 436 escrituras de EOI por segundo: durante
la primera el anfitrión tenía otro trabajo). Salidas por segundo:

| Carga | EPT | LAPIC + 0x0B0 (EOI) | LAPIC + 0x380 (cuenta inicial del temporizador) | otras direcciones |
| --- | ---: | ---: | ---: | ---: |
| ocioso (el intérprete espera una tecla) | 98 | 45 | 52 | 0 |
| CPU en modo usuario (bucle del intérprete) | 1983 | 1021 | 963 | 0 |
| llamadas al sistema y memoria (dd de /dev/zero a /dev/null) | 1970 | 1003 | 967 | 0 |
| creación de procesos (fork+exec de /bin/true) | 1978 | 1016 | 962 | 0 |
| salida por la consola serie (yes a ttyS0) | 6396 | 5436 | 960 | 0 |
| tmpfs: escribir y leer 32 MiB | 1996 | 1033 | 962 | 0 |

- Toda salida por EPT de este invitado en marcha es una escritura en la página del LAPIC
  (0xFEE00000), y son dos registros: el fin de interrupción y la cuenta inicial del
  temporizador. Con la CPU ocupada el invitado rearma su temporizador unas 960 veces por
  segundo y da fin a unas 1 000 interrupciones: dos salidas por tic.
- El I/O APIC (0xFEC00000) y el HPET (0xFED00000) solo se tocan durante el arranque: 664 y 46
  accesos antes de la primera carga, ninguno después.
- Con la consola serie el fin de interrupción sube a 5 400 por segundo (las interrupciones del
  puerto serie); el rearme del temporizador no cambia.
- Lo que no dice: este invitado no tiene disco, red ni PCI (`pci=off`). Las tablas del monitor
  guardan las primeras 24 páginas y los primeros 40 registros que ve; aquí sobró sitio (la
  columna «resto» de la herramienta dio cero), con un invitado con más dispositivos puede no
  sobrar y la herramienta lo dice.

## Consequences

- Con las decisiones 1 y 2 aceptadas, I1 e I2 entran en el módulo de anillo 0, que hoy mide
  2182 de 3000 líneas (`just sotkernel-loc`). V4 ya tiene reservadas unas 200.
- Sin la decisión 1 el plan se reduce al plano «debajo del SO»: W1–W3 y L1, sin introspección.
- daVE y la VM con Windows real avanzan en paralelo: daVE no se reduce a detonar muestras, así
  que sus hitos de compatibilidad siguen compitiendo por tiempo con W1–W3.
- Arrancar Windows es manual (ISO local, interactivo). No es trabajo de un turno nocturno.
