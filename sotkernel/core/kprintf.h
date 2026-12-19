/* kprintf.h -- console output for Ring 0.  No allocation, no locale, no floating point. */
#ifndef SOTK_KPRINTF_H
#define SOTK_KPRINTF_H

void	console_putc(char);		/* provided by the architecture layer (serial) */
void	console_putc_raw(char);		/* COM1 and the screen only: a user write, which console_frame() records whole */
void	console_frame(uint32_t writer, const char *buf, unsigned n);	/* the framed channel: one record, stamped with the writer */
void	frame_init(void);
#include <stdarg.h>
#include <stdint.h>
void	kvprintf(const char *, va_list);
void	kprintf(const char *, ...) __attribute__((format(printf, 1, 2)));

#endif /* SOTK_KPRINTF_H */
