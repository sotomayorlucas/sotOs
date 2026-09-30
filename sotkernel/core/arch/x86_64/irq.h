/* irq.h -- external interrupts through the I/O APIC, delivered as notifications.  One binding per line (GSI 0..47). */
#ifndef SOTK_IRQ_H
#define SOTK_IRQ_H

#include <stdint.h>

#define IRQ_VEC_BASE	48
#define IRQ_GSI_MAX	48

struct trapframe;

int	irq_bind(unsigned gsi, unsigned level, unsigned active_low, uint64_t nf_cid, uint64_t badge);
void	irq_unbind(unsigned gsi);
int	irq_ack(unsigned gsi);				/* unmask the line again */
struct trapframe *irq_dispatch(struct trapframe *);	/* vector IRQ_VEC_BASE.. */

#endif /* SOTK_IRQ_H */
