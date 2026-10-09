/*
 * daVE · EXCEPCIONES · Hito 3.
 *
 * POR QUE IMPORTA MAS DE LO QUE PARECE
 *
 * Hoy cualquier fault mata la caja.  Para un binario que falla, bien; para uno
 * que FALLA A PROPOSITO, es una medicion equivocada — y fallar a proposito es
 * una tecnica, no un accidente:
 *
 *   · un `int3` suelto es el anti-debug mas viejo que hay: sin depurador la
 *     excepcion vuelve al programa, con depurador se la queda el; una muestra
 *     que no recibe su propia excepcion sabe que la estan mirando;
 *   · una division por cero dentro de un `__try` es control de flujo
 *     ofuscado — el salto real esta en el manejador;
 *   · y un packer suele desempacarse dentro de un manejador para que el
 *     volcado de memoria de un analista caiga en el sitio equivocado.
 *
 * Una caja que mata al proceso en el primer fault convierte las tres en «el
 * binario se rompio», que es justo lo contrario de lo que pasa.
 *
 * LO QUE HAY Y LO QUE NO
 *
 * HAY: manejadores VECTORIZADOS (RtlAddVectoredExceptionHandler), que es la
 * lista que NT consulta ANTES que cualquier otra cosa, y NtContinue para
 * volver.  Con eso un binario puede sobrevivir a su propio fault, que es la
 * parte observable.
 *
 * NO HAY: el SEH con tablas de desenrollado (.pdata/.xdata).  Eso es un
 * motor entero —buscar la funcion, correr los filtros, desenrollar marcos— y
 * queda DICHO, no disimulado.  Un `__try/__except` compilado todavia no se
 * ejecuta; un manejador vectorizado si.
 *
 * LOS LAYOUTS SALEN DE winnt.h · EXCEPTION_RECORD y el CONTEXT de x64 estan
 * verificados contra la cabecera, con los offsets anotados al lado.
 */
#ifndef DAVE_NT_EXCEPT_H
#define DAVE_NT_EXCEPT_H

#include <stdint.h>
#include "io.h"

/* Codigos de excepcion · shared/ntstatus.h. */
#define DAVE_EXC_ACCESS_VIOLATION   0xC0000005u
#define DAVE_EXC_BREAKPOINT         0x80000003u
#define DAVE_EXC_SINGLE_STEP        0x80000004u
#define DAVE_EXC_INT_DIVIDE_BY_ZERO 0xC0000094u
#define DAVE_EXC_ILLEGAL_INSTRUCTION 0xC000001Du
#define DAVE_EXC_PRIV_INSTRUCTION   0xC0000096u

/* EXCEPTION_RECORD en x64 · winnt.h.
 *   +0x00 ExceptionCode(4) +0x04 ExceptionFlags(4) +0x08 ExceptionRecord(8)
 *   +0x10 ExceptionAddress(8) +0x18 NumberParameters(4) +0x1C relleno
 *   +0x20 ExceptionInformation[15]
 * Total 0x98.  Los 4 de relleno tras NumberParameters son parte del contrato:
 * sin ellos el primer parametro se lee a caballo. */
#define DAVE_EXCREC_SIZE  0x98

/* CONTEXT de x64 · winnt.h.  Solo se rellenan los campos que daVE conoce; el
 * resto queda en cero y eso esta DICHO — un programa que lea XMM de aqui lee
 * ceros, no basura. */
#define DAVE_CONTEXT_SIZE      0x4D0
#define DAVE_CTX_FLAGS_OFF     0x030
#define DAVE_CTX_SEGCS_OFF     0x038
#define DAVE_CTX_EFLAGS_OFF    0x044
#define DAVE_CTX_RAX_OFF       0x078
#define DAVE_CTX_RIP_OFF       0x0F8
/* CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS · lo que daVE sabe llenar. */
#define DAVE_CONTEXT_FULL      0x0010000Bu

/* El orden de los 16 enteros TAL COMO estan en el CONTEXT, desde +0x78.
 * NO es el orden de los registros de x86 ni el de sotKernel: es el de Microsoft, y
 * confundirlo pone rsp donde va rbx — que no falla, corrompe. */
typedef struct {
    uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rip;
    uint32_t eflags;
} dave_exc_regs_t;

#define DAVE_VEH_MAX 8
#define DAVE_APC_MAX 8

/* dave_apc_t vive en io.h · lo necesitan los dos lados (quien encola y
 * quien entrega), y un tipo definido dos veces es el defecto de siempre con
 * la peor de las caras: compila. */

typedef struct {
    /* Manejadores VECTORIZADOS · NT los consulta ANTES que el SEH, en orden,
     * y el primero que devuelve CONTINUE_EXECUTION gana.  El orden importa y
     * por eso es un vector y no un conjunto: `first` los pone al principio. */
    uint64_t veh[DAVE_VEH_MAX];
    uint32_t n_veh;

    /* Cuantas excepciones se han entregado, y cuantas sobrevivieron · la
     * diferencia es la señal.  Un binario que provoca excepciones y las
     * maneja todas esta haciendo algo a proposito. */
    uint32_t n_raised, n_handled;
    uint32_t n_breakpoint;      /* int3 · el anti-debug mas viejo */

    /* La COLA de APCs · por hilo, en orden de llegada.  NT los entrega FIFO y
     * eso importa: un atacante que encola dos —uno que prepara y otro que
     * ejecuta— depende del orden. */
    dave_apc_t apc[DAVE_APC_MAX];
    uint32_t   n_apc;
    /* Cuantos se encolaron con la rutina FUERA de todo modulo mapeado · es la
     * misma señal que un hilo que arranca fuera, y por el mismo motivo. */
    uint32_t   n_apc_outside_module;
    uint32_t   n_apc_delivered;
    /* SEH de x64 · el despachador de usuario tambien recorre los MARCOS (__except, catch de C++), asi que hay a quien entregar
     * aunque no haya VEH.  Lo pone la caja para PE32+; en 0, sin VEH no se despacha (lo de antes). */
    uint8_t  seh_frames;
} dave_exc_t;

void dave_exc_init(dave_exc_t *e);

/* Registra un manejador · `first` lo pone al principio de la lista.
 * Devuelve un "handle" (el propio puntero) o 0 si no hay sitio. */
uint64_t dave_exc_add_veh(dave_exc_t *e, int first, uint64_t handler);
int      dave_exc_remove_veh(dave_exc_t *e, uint64_t handle);

/* QUE HACER CON UN FAULT.
 *
 * Construye el EXCEPTION_RECORD y el CONTEXT en la pila del hilo, y devuelve
 * los registros con los que hay que REANUDARLO para que entre al despachador.
 *
 * Devuelve 1 si hay que despachar, 0 si no hay manejador y la caja tiene que
 * morir.  Que sean dos respuestas y no un codigo de error es a proposito: el
 * llamador tiene que decidir entre dos cosas muy distintas. */
/* Escribe un CONTEXT (CONTEXT_FULL, cs/ss de usuario) en `at` · lo usa la caja para el
 * contexto inicial que LdrInitializeThunk continua. */
int dave_exc_put_context(dave_io_ctx_t *c, uint64_t at, const dave_exc_regs_t *r);

int dave_exc_raise(dave_io_ctx_t *c, dave_exc_t *e, uint32_t code,
                   uint64_t addr, const dave_exc_regs_t *in,
                   uint64_t dispatcher, dave_exc_regs_t *out);

/* Encola un APC para `tid`.  Devuelve 1 si entro. */
int dave_apc_queue(dave_exc_t *e, uint64_t tid, uint64_t routine,
                   uint64_t a1, uint64_t a2, uint64_t a3);

/* ¿Hay alguno para `tid`?  Lo SACA de la cola y lo devuelve en `out`.
 * Sacarlo aqui y no al entregarlo es a proposito: entre «lo tome» y «lo
 * entregue» no puede pasar nada que lo vuelva a tomar. */
int dave_apc_take(dave_exc_t *e, uint64_t tid, dave_apc_t *out);

/* Prepara al hilo para ENTRAR al despachador de APCs.  Misma mecanica que una
 * excepcion —CONTEXT en la pila y los registros reescritos— y por eso comparte
 * el escritor de CONTEXT: dos serian dos registros del mismo layout. */
int dave_apc_deliver(dave_io_ctx_t *c, dave_exc_t *e, const dave_apc_t *a,
                     const dave_exc_regs_t *in, uint64_t dispatcher,
                     dave_exc_regs_t *out);

/* Registra NtContinue y NtRaiseException · dave/nt/except.c. */
int dave_except_register(void);

#endif /* DAVE_NT_EXCEPT_H */
