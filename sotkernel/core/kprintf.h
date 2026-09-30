/* kprintf.h -- console output for Ring 0.  No allocation, no locale, no floating point. */
#ifndef SOTK_KPRINTF_H
#define SOTK_KPRINTF_H

void	console_putc(char);		/* provided by the architecture layer (serial) */
#include <stdarg.h>
void	kvprintf(const char *, va_list);
void	kprintf(const char *, ...) __attribute__((format(printf, 1, 2)));

#endif /* SOTK_KPRINTF_H */
