# 0010 · Qué hace sotKernel con una NMI

**Status:** accepted (2026-12-25). El código ya hacía lo que dice.
**Date:** 2026-12-25
**Deciders:** propietario de sotOs. Lucas la aceptó el 2026-12-25 al dar por buena la lista de
decisiones pendientes («Vamos con eso»). Redactada por Claude al cerrar K-004 de
`tools/night/backlog.md`, que pedía la decisión por escrito.

## Context

El despachador de excepciones (`sotkernel/core/arch/x86_64/idt.c`) trataba el vector 2 como
cualquier otra excepción. Desde anillo 0, `panic`. Desde anillo 3, el fallo iba al manejador
del hilo, o el hilo terminaba. Medido el 2026-12-25, tres veces de tres, con una NMI enviada
por el monitor de QEMU mientras un programa de anillo 3 corría: `user fault: vec 2 … thread 2
ended`, y el arranque seguía hasta `F1 boot ok`.

Una NMI no la causa el hilo que estaba corriendo. Es de la máquina: un error de hardware, un
perro guardián, o una persona que le pregunta a una máquina que ya no responde dónde está.
Hoy nada en el kernel arma una fuente de NMI.

## Opciones

**A. Contarla y seguir.** Para que seguir sea correcto hace falta lo que el kernel no tiene:

- una entrada que no decida `swapgs` por el anillo del que viene: una NMI entre un `SYSCALL`
  y su `swapgs` llega en anillo 0 con el `gs` del usuario;
- una guarda contra la NMI anidada: una excepción dentro del manejador termina en `iretq`,
  que vuelve a dejar pasar NMI sobre la misma pila (el vector 2 tiene pila propia, IST 1);
- y aun así, una NMI que avisa de un error de hardware quedaría contada y olvidada.

**B. Parar siempre, con su diagnóstico.**

## Decisión

**B.** El kernel se para ante cualquier NMI, igual desde anillo 0 que desde anillo 3, y dice
dónde estaba:

```
PANIC: exception 2 (NMI) in ring 3: rip=… cs=… rflags=… rsp=…; an NMI is the machine's, never a thread's: the kernel stops
```

- No es un fallo del hilo: no va a su manejador ni lo termina.
- Se decide antes de pedir el cerrojo grande. Otra CPU puede tenerlo y no soltarlo nunca, y
  esa es justo la máquina a la que se le manda una NMI.

## Consecuencias

- La etapa de H-021 no cambia: una NMI que llega mientras corre un invitado sale del
  invitado, la toma el host, y el host se para.
- Una máquina en producción se para ante una NMI. Es la conducta segura mientras no haya
  quien sepa qué significa esa NMI.
- El día que el kernel arme una fuente propia (un perro guardián, un contador de
  rendimiento), esta decisión se revisa, y con ella los tres puntos de la opción A.

## Cómo se comprueba

`just test-sotkernel-boot`, tres etapas: NMI con el procesador en anillo 3, NMI con el
procesador ocioso en anillo 0, y el mutante `MUT_NMI_TO_THREAD`, que devuelve la conducta
anterior.

**Lo que no se comprobó:** que se decida antes del cerrojo es lectura del código, porque
ninguna etapa tiene otra CPU reteniéndolo; nada de esto corrió en hardware real; y la
ventana en que `gs` es el del usuario no se ejercitó (`panic` no usa `gs`, pero eso también
es lectura).
