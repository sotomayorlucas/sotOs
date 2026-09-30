/* smp.h -- application processor bring-up (INIT-SIPI-SIPI through a real-mode trampoline). */
#ifndef SOTK_SMP_H
#define SOTK_SMP_H

#include <stdint.h>

extern volatile unsigned cpus_online;
extern unsigned cpus_expected;
extern uint64_t kernel_cr3;

struct percpu;
void	smp_stress_ap(struct percpu *);		/* smp_stress.c: an AP's role in the SMP stress test */
void	smp_stress_bsp(void);
void	smp_prepare(void);	/* early, while the boot identity map lives: find CPUs, stage the trampoline */
void	smp_start(void);	/* after paging + TSC: start every AP and wait for it */

#endif /* SOTK_SMP_H */
