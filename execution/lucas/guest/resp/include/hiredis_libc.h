/* SPDX-License-Identifier: MIT
 * Las declaraciones que hiredis espera de la libc y que mlibc.h no tiene. El Makefile la
 * incluye delante de read.c y de sds.c. vsnprintf y strchr solo las nombran funciones de
 * sds.c que el enlazador descarta: están declaradas y no definidas. */
#pragma once
#include <mlibc.h>
void *calloc(size_t count, size_t size);
void *realloc(void *p, size_t n);
int vsnprintf(char *dst, size_t cap, const char *fmt, va_list ap);
char *strchr(const char *s, int c);
