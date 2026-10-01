/* fbcon.h -- a text console on the framebuffer the loader gave us: real machines often have no serial port. */
#ifndef SOTK_FBCON_H
#define SOTK_FBCON_H

void	fbcon_init(void);		/* after paging_init: maps the framebuffer and replays what was printed before */
void	fbcon_putc(char c);
extern int fbcon_ready;

#endif
