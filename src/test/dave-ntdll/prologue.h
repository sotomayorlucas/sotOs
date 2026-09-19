/*
 * daVE · lo MINIMO que wine/test.h necesita y que sus includes no traen.
 *
 * SIN UN SOLO #include, Y ESO ES EL PUNTO.
 *
 * La primera version de este archivo incluia <windef.h>.  Eso rompia la suite
 * entera: los tests de Wine hacen
 *
 *     #include "ntstatus.h"
 *     #define WIN32_NO_STATUS
 *     #include "windef.h"
 *
 * y ese orden es un CONTRATO — WIN32_NO_STATUS le dice a winnt.h que no
 * redefina los STATUS_* que ntstatus.h acaba de definir.  Forzar windef.h
 * ANTES del archivo rompe el contrato: winnt.h define STATUS_WAIT_0 como DWORD,
 * ntstatus.h lo redefine como NTSTATUS, y a partir de ahi los tipos se
 * desordenan hasta «'NTSTATUS' undeclared».
 *
 * El sintoma aparecia en siete de los quince archivos y en ninguno decia
 * «alguien incluyo windef antes de tiempo».
 *
 * Asi que aqui no hay includes: solo las dos funciones de consola y las dos
 * constantes que wine/test.h usa para el color ANSI y que ni windef ni winbase
 * declaran.
 */
#ifndef DAVE_WINE_PROLOGUE_H
#define DAVE_WINE_PROLOGUE_H

#define ENABLE_PROCESSED_OUTPUT             0x0001
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING  0x0004

__declspec(dllimport) int  __stdcall GetConsoleMode(void *h, unsigned long *mode);
__declspec(dllimport) int  __stdcall SetConsoleMode(void *h, unsigned long mode);

/* Y el tipo NTSTATUS.
 *
 * Cinco de los tests (file, directory, error, atom, pipe) incluyen
 * `wine/test.h` ANTES de `winternl.h`.  test.h usa STATUS_ABANDONED_WAIT_0, que
 * ntstatus.h define como `((NTSTATUS) 0x80)`, y en ese punto NTSTATUS todavia
 * no existe.  En el arbol de Wine el makefile lo resuelve por otro camino;
 * compilando archivo por archivo, no.
 *
 * `long` es el tipo REAL —winnt.h de Wine dice `typedef LONG NTSTATUS`— asi
 * que esto no inventa nada: adelanta un typedef identico, y C permite
 * repetirlo.  Si algun dia NO fuera identico, el compilador lo diria. */
typedef long NTSTATUS;

#endif
