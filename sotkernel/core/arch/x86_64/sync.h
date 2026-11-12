/* sync.h -- interrupt flag and the big kernel lock (BKL). */
#ifndef SOTK_SYNC_H
#define SOTK_SYNC_H

#include <stdint.h>

static inline void cpu_relax(void) { __asm__ volatile("pause" ::: "memory"); }
static inline void irq_enable(void) { __asm__ volatile("sti" ::: "memory"); }
static inline void irq_disable(void) { __asm__ volatile("cli" ::: "memory"); }

/* Syscall entry runs with IF=0 (SFMASK), so bkl_lock() disables interrupts itself.  While it spins it POLLS
 * this CPU's shootdown mailbox (rule I6): an IPI cannot be taken with IF=0, and whoever waits for our ack
 * must not be able to deadlock against us.  The caller re-enables interrupts when it returns to "user". */
void	bkl_lock(void);
void	bkl_unlock(void);
int	bkl_mine(void);				/* this CPU holds the BKL (K2: object and IPC calls assert it) */
void	bkl_drop_mine(void);			/* release it if this CPU holds it (a path that never returns to the entry) */

struct percpu;
void	shootdown_serve(struct percpu *);	/* the handler body: per-CPU state and one atomic ack, nothing else */
void	shootdown_post(void);			/* under the BKL, after k_arena_kill(): publish to every frozen CPU */

#endif /* SOTK_SYNC_H */
