/*
 * daVE · HITO 7 · la tabla de THUNKS POR PARAMETRO
 *
 * Un hilo de 32 bits pasa todo en la pila, de cuatro bytes en cuatro.  La
 * misma `Nt*` los espera en el ABI de 64.  Convertir es ensanchar, y ensanchar
 * tiene DOS reglas que no son la misma:
 *
 *   · un PUNTERO, un ULONG, un ACCESS_MASK o un BOOLEAN se extienden con
 *     CEROS · viven por debajo de 4 GiB y el valor de arriba es cero de verdad;
 *   · un HANDLE se extiende CON SIGNO · `NtCurrentProcess()` es (HANDLE)-1,
 *     que en 32 bits es 0xFFFFFFFF y en 64 tiene que ser 0xFFFFFFFFFFFFFFFF.
 *     Con ceros queda 0x00000000FFFFFFFF, que no es «yo mismo» sino un handle
 *     que no existe.  Y un handle de verdad es pequenio y positivo, asi que la
 *     extension con signo lo deja igual: una sola regla cubre los dos casos.
 *
 * Y NO SE PUEDE DECIDIR MIRANDO EL VALOR.
 *
 * `0xFFFFFFFF` es a la vez el pseudo-handle «yo mismo», un ACCESS_MASK
 * perfectamente legal y una direccion de la ultima pagina del espacio de 32
 * bits.  daVE reconocia los dos pseudo-handles POR SU VALOR, y esa regla
 * acierta el caso comun y falla el resto en silencio: ensancharle el signo a
 * un puntero produce 0xFFFFFFFFFFFFFFFF, y entonces la telemetria informa una
 * direccion que el programa nunca nombro.  Para un sistema cuyo producto es la
 * procedencia, eso es peor que no contestar.
 *
 * Hay que saber QUE ES el argumento.  Lo dice el prototipo, y los prototipos
 * salen de `external/wine-tests/include/winternl.h` — la MISMA cabecera contra
 * la que compilan las suites que daVE usa de oraculo.
 *
 * LO QUE NO SE SABE, SE DICE
 *
 * Las once `NtUser*` de WIN32K no estan en `winternl.h`: viven en otra tabla
 * de NT.  Sus parametros SI incluyen handles —un `HWND` lo es—, asi que
 * dejarles la mascara en cero no seria «ninguna regla»: seria LA REGLA
 * EQUIVOCADA, aplicada en silencio.  Llevan `known = 0` y el thunk de 32 bits
 * se niega a ensancharlas.
 */
#ifndef DAVE_NT_THUNKS_H
#define DAVE_NT_THUNKS_H

#include <stdint.h>

typedef struct {
    const char *name;    /* pegado al nombre de dave/nt_table.c · ver abajo */
    uint16_t    hmask;   /* bit i = el parametro i es un HANDLE */
    uint8_t     known;   /* 0 = no hay prototipo · no se ensancha, se rechaza */
} dave_nt_thunk_t;

extern const dave_nt_thunk_t DAVE_NT_THUNKS[];
extern const unsigned        DAVE_NT_THUNKS_N;

/* La fila `n` corresponde al id `n+1` de la tabla Nt*, porque el generador la
 * emite EN ESE ORDEN.  Un orden implicito es exactamente la clase de acuerdo
 * que se rompe sin que nadie se entere, asi que se comprueba: devuelve 0 si
 * los 154 nombres coinciden, o el indice (1-based) del primero que no.
 *
 * Lo llama la prueba de host, que es donde tiene que fallar — en el build, no
 * en una muestra de 32 bits que de golpe recibe el handle de otra funcion. */
unsigned dave_nt_thunks_check(void);

/* La mascara del id interno `id`, o 0 si esta fuera de rango.
 * `*known` recibe 0 cuando la firma no se conoce. */
uint16_t dave_nt_thunk_hmask(uint16_t id, int *known);

#endif /* DAVE_NT_THUNKS_H */
