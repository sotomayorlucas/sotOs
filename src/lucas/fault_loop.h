#ifndef SOTOS_LUCAS_FAULT_LOOP_H
#define SOTOS_LUCAS_FAULT_LOOP_H

struct lucas_state;

/* Run the companion's fault loop. Returns when the client exits. */
void lucas_fault_loop(struct lucas_state *st);

#endif /* SOTOS_LUCAS_FAULT_LOOP_H */
