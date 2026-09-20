/*
 * daVE · numeros de syscall por BUILD de Windows
 *
 * El camino de entrada que esto habilita es el que el goal pide explicitamente:
 * un binario que ejecuta `syscall` crudo con un numero en rax —la tecnica
 * estandar para saltear los hooks de userland— llega por
 * seL4_Fault_UnknownSyscall y tiene que caer en la MISMA tabla Nt* que usa
 * ntdll.
 *
 * NO EXISTE "EL NUMERO DE NtWriteFile"
 *
 * Existe uno por build.  Por eso la tabla se indexa por (build, sysno) y no
 * por sysno, y por eso cada tabla lleva de donde salio: archivo, version y
 * sha256 del ntdll.dll del que se extrajo.  Un numero de syscall sin el build
 * del que salio no significa nada.
 *
 * LA REGLA QUE HACE QUE ESTO SEA CORRECTO Y NO SOLO COMODO
 *
 *   El build que daVE DICE ser tiene que ser el build cuya tabla usa.
 *
 * daVE le informa un build al binario (PEB->OSBuildNumber, y el Hito 5 puede
 * mentir sobre el).  Si la mentira y la tabla se separan, una muestra que
 * calcula sus numeros a partir del build informado va a ejecutar la funcion
 * equivocada — y eso no se nota, se analiza mal.  Es el mismo defecto que este
 * arbol viene pagando en todas sus formas: dos registros del mismo hecho que
 * se separan.
 *
 * TRES RESULTADOS, NO DOS
 *
 * Un numero crudo puede terminar en tres sitios distintos, y fundirlos
 * perderia justo la informacion util:
 *
 *   · no hay tabla para ese build        · daVE no puede ni mirar
 *   · el numero no existe en ese build   · la muestra esta probando, o trae
 *                                          numeros de OTRA version
 *   · existe y daVE no lo modela         · se sabe QUE pidio, y eso es una
 *                                          entrada para la hoja de ruta
 */
#ifndef DAVE_NT_SYSCALLS_H
#define DAVE_NT_SYSCALLS_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint16_t    sysno;
    const char *name;     /* el nombre Nt*, sin el prefijo Zw */
} dave_raw_syscall_t;

typedef struct {
    uint32_t                  build;
    const char               *version;   /* 10.0.26100.9444 */
    const char               *sha256;    /* del ntdll.dll de origen */
    const dave_raw_syscall_t *rows;      /* ordenadas por sysno */
    size_t                    n;
} dave_syscall_build_t;

/* La tabla de un build, o NULL si no hay ninguna. */
const dave_syscall_build_t *dave_syscalls_for_build(uint32_t build);

/* El nombre Nt* de un numero crudo en ese build, o NULL.
 * NULL cubre dos casos distintos que el llamador separa con
 * dave_syscalls_for_build: sin tabla, o numero inexistente. */
const char *dave_nt_raw_syscall_name(uint32_t build, uint32_t sysno);

/* La tabla de WIN32K · la segunda de NT, la de ventanas.  Sale de
 * win32u.dll con el mismo criterio que la de ntdll: no se inventa ningun
 * numero.  Ver tools/dave-extract-win32k.py. */
const dave_raw_syscall_t *dave_win32k_rows(size_t *n);

/* Los builds disponibles · `*n` recibe cuantos. */
const dave_syscall_build_t *const *dave_syscall_builds(size_t *n);

#endif /* DAVE_NT_SYSCALLS_H */
