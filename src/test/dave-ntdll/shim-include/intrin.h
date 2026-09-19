/*
 * daVE · `intrin.h` vacio, a proposito.
 *
 * Dos tests (time.c, exception.c) incluyen <intrin.h>.  En el arbol de Wine
 * eso lo resuelve Wine; compilando con mingw lo resuelve el intrin.h de mingw,
 * que REDEFINE los intrinsecos (_InterlockedAnd64 y companyia) que el winnt.h
 * de Wine ya definio — y el compilador para.
 *
 * Los intrinsecos que esos tests usan ya estan declarados por winnt.h de Wine,
 * asi que la cabecera correcta aqui es una que no haga nada.  Es el mismo
 * trato que el resto del shim: se reemplaza un archivo de SOPORTE del arbol de
 * origen, nunca una asercion.
 */
#ifndef DAVE_INTRIN_SHIM_H
#define DAVE_INTRIN_SHIM_H

/* Lo unico que los tests usan de aqui y que winnt.h de Wine NO declara.
 * Se escribe con el builtin de GCC, no con asm a mano: el builtin es el mismo
 * `rdtsc` y ademas deja que el compilador sepa que hace. */
static __inline__ unsigned long long __rdtsc(void)
{
    unsigned int lo, hi;
    __asm__ __volatile__ ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

#endif
