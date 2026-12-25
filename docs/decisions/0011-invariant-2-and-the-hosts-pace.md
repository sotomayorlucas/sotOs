# 0011 · Qué garantiza el invariante 2 cuando el anfitrión cambia de paso

**Status:** accepted (2026-12-25): **A ahora; C como camino para el metal, después de K-003 y
de medir en hardware; B no.** Es la recomendación de quien redactó, tal como estaba.
**Date:** 2026-12-25
**Deciders:** propietario de sotOs. Lucas la aceptó el 2026-12-25 al dar por buena la lista de
decisiones pendientes, que nombraba esta recomendación («Vamos con eso»). Redactada por
Claude al trabajar H-036 de `tools/night/backlog.md`, cuya parte (b) pide esta decisión por
escrito.

## Context

El invariante 2 de sotHyper dice que el coste de una salida no se nota en el reloj del
invitado. El módulo de VM lo sostiene restando del TSC del invitado lo que la salida costó.
Lo que resta no es lo que costó esa salida: son mínimos guardados (`emin`, `wmin`, `hmin`,
`smin`, `pmin` en `sotkernel/core/arch/x86_64/vmx_vm.c`; `svm_cpuid_extra` en `svm_vm.c`) y
una cifra calibrada una vez al arrancar (`vmx_cpuid_extra`).

Un mínimo es el mejor caso visto. La misma salida cuesta más marcas del TSC cuando el núcleo
baja de paso de reloj, cuando el hilo pasa a un núcleo más lento (la máquina de pruebas es
híbrida) o cuando el otro hilo del núcleo está ocupado. La diferencia queda en el reloj del
invitado. Medido, todo anidado bajo KVM en un Core Ultra 7 155H:

| Qué | Anfitrión | Marcas que ve el proceso invitado |
| --- | --- | --- |
| una instrucción trazada (H-034) | tranquilo, 8 arranques | 1427 a 2577 |
| una instrucción trazada (H-034) | doce bucles ocupados, 11 arranques | 2752 a 428 469 |
| una instrucción trazada (H-036 a) | 5 a 7 CPU de trabajo ajeno, 10 arranques | 3097 a 10 668 |
| una instrucción trazada (la etapa que mide, dos corridas) | 5 a 6 CPU de trabajo ajeno | 3518 y 3946 |
| la misma, en el arranque siguiente | lo anterior más once bucles de la etapa (16 a 19 CPU) | 9743 y 254 745 |
| la etapa que mide, una corrida | tranquilo (0,0 CPU de trabajo ajeno) | 2184 |
| la misma, en el arranque siguiente | once bucles de la etapa (11,3 CPU) | 3539 |

La raya de esa etapa es 4000. En hardware sin anidar hay una sola medida:
`rdtsc; cpuid; rdtsc` da 1477 de mediana y pafish pide menos de 1000 (H-015, causa sin
determinar).

Anidado y en el metal el problema no es el mismo. Anidado, el anfitrión es un Linux con otros
trabajos y sotKernel no manda sobre él. En el metal sotKernel es dueño de la máquina: lo que
cambia el paso es el propio procesador (su control de frecuencia, la temperatura) y lo que
sotOs ponga a correr en el hilo hermano o mueva de núcleo.

## Opciones

**A. Decir el límite.** El invariante vale mientras el núcleo que corre a la vCPU mantiene el
paso con el que el módulo tomó sus mínimos. Fuera de esa condición el invitado puede ver el
coste, y eso no es un fallo del módulo. Las pruebas ya lo tratan así desde H-036 (a): una
etapa que juzga un tiempo dice `SKIP` cuando el anfitrión estuvo ocupado. No cuesta código.
Cuesta que el invariante promete menos de lo que promete hoy su texto.

**B. Escalar lo que se resta por el paso del núcleo.** Leer APERF y MPERF en cada salida y
escalar los mínimos por su cociente. Añade líneas al anillo 0. El cociente es un promedio
sobre un intervalo: corrige una deriva lenta, no un cambio de paso dentro de una salida, y no
dice nada del hilo hermano ni de un núcleo distinto. Anidado bajo KVM esos registros no están
(lo anota H-036), así que no se puede probar en esta máquina sin arrancar el metal.

**C. Quitar la causa en el metal.** Fijar la vCPU a un núcleo, dejar libre su hilo hermano y
fijar el paso de ese núcleo (rendimiento mínimo igual al máximo, sin turbo). Los mínimos
vuelven a ser lo que la salida cuesta. Cuesta el rendimiento y la energía de ese núcleo, y
necesita afinidad en el planificador, que hoy maneja una CPU (`sotkernel/docs/smp-design.md`,
sin aprobar; K-003). Anidado no aplica.

## Recomendación de quien redacta

**A ahora**, porque es lo que el código y las pruebas ya hacen y solo falta escribirlo. **C
como camino para el metal**, después de K-003 y de medir en hardware. **B no**: corrige la
parte que menos pesa en las medidas y no se puede probar aquí.

## Si se firma A

Se firmó A el 2026-12-25 y lo que sigue quedó hecho ese día: el texto del invariante lleva la
condición en la skill `sothyper` y en `tools/console/status.json`.

- El texto del invariante 2 (skill `sothyper`, `tools/console/status.json`) gana la condición:
  «mientras el núcleo que corre a la vCPU mantiene su paso».
- El estado del invariante sigue siendo «no cumple» mientras el metal dé 1477 contra 1000.
- La etapa que lo mide es la de `sotkernel/tools/qemu_test.sh` que arranca el invitado dos
  veces, con el anfitrión como esté y con bucles ocupados que la propia etapa lanza y para, y
  escribe las dos cifras con el trabajo ajeno que hubo. Mide; no juzga la cifra.

## Lo que no se sabe

- Cuánto de los 1477 del metal es paso de reloj y cuánto es otra cosa (H-015). Es una medida.
- Si C basta para bajar de 1000 en el metal.
- AMD: nada medido.
