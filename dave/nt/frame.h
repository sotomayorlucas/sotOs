/*
 * daVE · del frame de una syscall CRUDA a los argumentos · Hito 1a
 *
 * Es el eslabon que falta entre `seL4_Fault_UnknownSyscall` y
 * `dave_nt_dispatch`: el kernel entrega registros, la tabla Nt* espera un
 * array de `argc` enteros.
 *
 * DOS COSAS QUE, SI SE ESCRIBEN DE MEMORIA, "FUNCIONAN" MAL
 *
 * 1 · EL PRIMER ARGUMENTO ESTA EN r10, NO EN rcx.
 *
 *     La instruccion `syscall` de x86-64 PISA rcx con el RIP de retorno.  Por
 *     eso todo stub de ntdll empieza con `mov r10, rcx` — decodificado de
 *     ntdll 10.0.26100.9444:
 *
 *         4c 8b d1        mov r10, rcx
 *         b8 08 00 00 00  mov eax, 8        ; NtWriteFile en ese build
 *         0f 05           syscall
 *
 *     Leer rcx daria como primer argumento la direccion de retorno.  Y no
 *     falla: `NtWriteFile` recibiria un HANDLE con pinta de puntero, devolveria
 *     INVALID_HANDLE, y el analisis buscaria el problema en la tabla de
 *     handles.
 *
 * 2 · DEL QUINTO ARGUMENTO EN ADELANTE, LA PILA · EN rsp+0x28.
 *
 *     El ABI de Microsoft para x64 pasa los cuatro primeros en rcx/rdx/r8/r9 y
 *     el resto en la pila, con 32 bytes de "shadow space" reservados por el
 *     llamador.  En el sitio de llamada el quinto va a [rsp+0x20]; el `call`
 *     empuja la direccion de retorno y `syscall` NO toca rsp, asi que en el
 *     momento del fault esta en [rsp+0x28].
 *
 *     VERIFICADO sobre un sitio de llamada real de ntdll (0x18001e840), no
 *     deducido:
 *
 *         mov %r13,0x40(%rsp)     ; arg 9 · Key
 *         mov %r13,0x38(%rsp)     ; arg 8 · ByteOffset
 *         mov %r14d,0x30(%rsp)    ; arg 7 · Length
 *         mov %rdi,0x28(%rsp)     ; arg 6 · Buffer
 *         mov %rax,0x20(%rsp)     ; arg 5 · IoStatusBlock
 *         call 0x180160eb0        ; NtWriteFile
 *
 *     Cinco huecos para los cinco argumentos que no entran en registros, en
 *     orden ascendente desde 0x20.  Dentro del callee, +8 por la direccion de
 *     retorno.
 *
 * SI LA PILA NO SE PUEDE LEER, NO SE RELLENA CON CEROS
 *
 * Un cero inventado en `Length` convierte una escritura en un exito vacio, y
 * uno en `IoStatusBlock` la convierte en una violacion de acceso que no
 * ocurrio.  Se devuelve error y el despacho no llega a pasar.
 */
#ifndef DAVE_NT_FRAME_H
#define DAVE_NT_FRAME_H

#include <stdint.h>
#include "io.h"          /* dave_nt_mem_t */
#include "../nt_table.h" /* DAVE_NT_MAX_ARGS */

/* Los registros que el fault entrega.  Los nombres son los del hardware a
 * proposito: traducirlos a "arg0..argN" aca seria esconder justo la decision
 * que hay que poder auditar. */
typedef struct {
    uint64_t rax;   /* numero de syscall */
    uint64_t r10;   /* argumento 1 · NO rcx */
    uint64_t rdx;   /* argumento 2 */
    uint64_t r8;    /* argumento 3 */
    uint64_t r9;    /* argumento 4 */
    uint64_t rcx;   /* pisado por `syscall` · el RIP de retorno */
    uint64_t rsp;
    uint64_t rip;   /* FaultIP */
} dave_nt_frame_t;

typedef enum {
    DAVE_FRAME_OK        =  0,
    DAVE_FRAME_E_ARGC    = -1,  /* argc mayor que DAVE_NT_MAX_ARGS */
    DAVE_FRAME_E_STACK   = -2,  /* la pila no se pudo leer entera */
    DAVE_FRAME_E_RSP     = -3,  /* rsp nulo o desalineado */
    DAVE_FRAME_E_ARG     = -4,
    /* La firma de esa Nt* no se conoce · ver `known` en nt_thunks.h.  Es un
     * error PROPIO y no un `E_ARG` cualquiera porque significa otra cosa: el
     * marco estaba perfecto, lo que falta es saber como ensancharlo. */
    DAVE_FRAME_E_NOSIG   = -5,
} dave_frame_err_t;

/* El desplazamiento del argumento `i` (0-based, i >= 4) desde rsp. */
#define DAVE_FRAME_STACK_OFF(i)  (0x28u + 8u * ((i) - 4u))

/* Llena `out` con los `argc` argumentos.  Las posiciones no usadas se ceran:
 * deterministas y no restos de la llamada anterior.
 *
 * `mem` solo hace falta si argc > 4. */
int dave_nt_args_from_frame(const dave_nt_frame_t *f, uint8_t argc,
                            const dave_nt_mem_t *mem,
                            uint64_t out[DAVE_NT_MAX_ARGS]);

/* El camino completo · numero → entrada → argc → argumentos → despacho.
 *
 * Es lo que el bucle de faults va a llamar cuando la caja sea de ABI NT, y
 * cae en el MISMO dave_nt_dispatch que usa ntdll.  Tener un despachador
 * aparte para las syscalls crudas seria el defecto que este arbol viene
 * pagando: dos caminos para el mismo hecho, y solo uno recibe los arreglos. */
uint32_t dave_nt_dispatch_frame(void *ctx, uint32_t build,
                                const dave_nt_frame_t *f,
                                const dave_nt_mem_t *mem, uint64_t *out);

/* ── EL THUNK DE WoW64 · Hito 7 ───────────────────────────────────────────
 *
 * Un hilo de 32 bits llama con la convencion `stdcall`: TODOS los argumentos
 * en la pila, cada uno de CUATRO bytes.  La misma `Nt*` los espera en el ABI
 * de 64: cuatro en registros y el resto de ocho en ocho.
 *
 * Convertir es ensanchar, y ensanchar tiene DOS reglas que no son la misma:
 *
 *   · un PUNTERO de 32 bits se extiende con CEROS · vive por debajo de 4 GiB
 *     y el valor de arriba es cero de verdad;
 *   · un PSEUDO-HANDLE se extiende con SIGNO · `NtCurrentProcess()` es
 *     (HANDLE)-1, que en 32 bits es 0xFFFFFFFF y en 64 tiene que ser
 *     0xFFFFFFFFFFFFFFFF.  Con ceros queda 0x00000000FFFFFFFF, que no es «yo
 *     mismo»: es un handle que no existe.
 *
 * Y NO se puede decidir mirando el valor sin saber QUE es el argumento.
 * `0xFFFFFFFF` es a la vez el pseudo-handle «yo mismo», un ACCESS_MASK
 * perfectamente legal y una direccion de la ultima pagina del espacio de 32
 * bits.  Por eso WoW64 de verdad lleva una TABLA DE THUNKS POR PARAMETRO, y
 * daVE ahora tambien: `dave/nt_thunks.c`, generada de los prototipos de
 * `external/wine-tests/include/winternl.h` — la misma cabecera contra la que
 * compilan las suites que daVE usa de oraculo.
 *
 * La regla anterior reconocia los dos pseudo-handles POR SU VALOR.  Acertaba
 * el caso comun y fallaba el resto en silencio: a un PUNTERO de 0xFFFFFFFF le
 * ponia el signo y quedaba 0xFFFFFFFFFFFFFFFF, con lo cual la telemetria
 * informaba una direccion que el programa nunca nombro.  Para un sistema cuyo
 * producto es la procedencia, eso es peor que no contestar.
 *
 * DE DONDE SALE EL PUNTERO A LOS ARGUMENTOS
 *
 * De EDX, no de ESP, y eso es la convencion de NT y no una eleccion:
 *
 *     mov eax, <numero>
 *     lea edx, [esp+4]     ; SALTEA la direccion de retorno
 *     int 0x2E
 *     ret <argc*4>         ; stdcall · el callee limpia
 *
 * Asi es como ntdll de 32 bits llamaba al kernel hasta XP, y el `lea` esta
 * ahi por una razon: el stub se invoca con `call`, asi que en `[esp]` hay una
 * direccion de RETORNO y los argumentos empiezan cuatro bytes mas arriba.
 *
 * Leerlos de ESP «porque ahi estan» funcionaria solo para un binario escrito
 * a mano que no usa `call`.  Para cualquier PE32 de verdad, el primer
 * argumento seria la direccion de retorno — un puntero valido, plausible, y
 * completamente equivocado. */
/* `hmask` viene de `dave_nt_thunk_hmask()`: bit i = el parametro i es un
 * HANDLE y se ensancha CON SIGNO.  Todo lo demas, con ceros. */
int dave_nt_args_from_stack32(uint32_t argptr, uint8_t argc, uint16_t hmask,
                              const dave_nt_mem_t *mem,
                              uint64_t out[DAVE_NT_MAX_ARGS]);

/* El camino completo para un hilo de 32 bits · numero en eax, argumentos en
 * la pila.  Va a la MISMA tabla que los de 64 bits, que es la restriccion del
 * goal: dos tablas se separan, y separarse aqui significa que una muestra de
 * 32 bits vea un sistema distinto del que ve la misma muestra de 64. */
uint32_t dave_nt_dispatch_frame32(void *ctx, uint32_t build, uint32_t eax,
                                  uint32_t argptr, const dave_nt_mem_t *mem,
                                  uint64_t *out);

#endif /* DAVE_NT_FRAME_H */
