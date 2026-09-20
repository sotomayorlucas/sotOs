/*
 * daVE · KUSER_SHARED_DATA · la pagina que se lee SIN syscall
 *
 * EL AGUJERO QUE ESTA PAGINA TAPA
 *
 * En x64 hay datos del sistema que el programa lee DIRECTAMENTE de memoria, sin
 * pasar por el kernel: la hora, el contador de ticks, la version, si hay un
 * depurador de kernel.  Windows los publica en una pagina de solo lectura
 * mapeada en 0x7FFE0000 en TODO proceso.
 *
 * Eso convierte a la pagina en la superficie de deception mas importante que
 * hay, y en la unica que un enganche sobre `Nt*` NO alcanza:
 *
 *   · `NtGetTickCount` y `NtQuerySystemTime` no son syscalls · su ntdll es un
 *     `jmp` a codigo de usuario que lee de aqui (decodificado de ntdll
 *     10.0.26100.9444, ver nt_table.c);
 *   · `GetTickCount()` de kernel32 tampoco baja al kernel;
 *   · y cualquier packer lee la pagina EL MISMO, sin llamar a nadie.
 *
 * Es el hallazgo F1 de docs/dave-findings.md, y era requisito pendiente del
 * Hito 5 desde que se escribio: una politica que miente sobre el tiempo por la
 * tabla `Nt*` y deja la pagina con la verdad es una politica que se contradice
 * a si misma, y la contradiccion es MAS detectable que cualquiera de las dos
 * respuestas por separado.
 *
 * LOS VALORES SALEN DEL MISMO SITIO QUE LAS Nt*
 *
 * `boot_time_100ns`, `uptime_100ns`, `qpc_freq` y `n_processors` del contexto
 * · los mismos que contestan `SystemTimeOfDayInformation` y
 * `SystemBasicInformation`.  Dos registros del mismo hecho se separan, y aqui
 * separarse seria dejar una maquina cuyo reloj no cuadra consigo mismo — que
 * es un tell que ninguna maquina real tiene.
 *
 * LOS OFFSETS SON LOS DE `external/wine-tests/include/ddk/wdm.h`, que es la
 * cabecera contra la que compila el oraculo.  Van copiados en los comentarios
 * de cada campo para que se puedan comprobar sin abrir otro archivo.
 */
#ifndef DAVE_NT_KUSER_H
#define DAVE_NT_KUSER_H

#include <stdint.h>
#include "io.h"

/* Donde vive · es una direccion FIJA del ABI de NT, no una eleccion de daVE.
 * Un programa la tiene escrita en su codigo. */
#define DAVE_KUSER_BASE  0x000000007FFE0000ull
#define DAVE_KUSER_SIZE  0x1000u

/* Cada tick vale 15,625 ms · `ms = (TickCountQuad * Multiplier) >> 24`, y con
 * este multiplicador la cuenta da 15,625.  Es el valor de Windows y no uno
 * elegido: el programa hace ESA multiplicacion, asi que cambiarlo cambia la
 * hora que el programa calcula, no la que daVE guarda. */
#define DAVE_KUSER_TICK_MULT   0x0FA00000u
#define DAVE_KUSER_TICK_100NS  156250ull

/* Escribe la pagina entera en `base` usando la verdad del contexto.
 * Devuelve un NTSTATUS. */
uint32_t dave_kuser_write(dave_io_ctx_t *c, uint64_t base);

#endif /* DAVE_NT_KUSER_H */
