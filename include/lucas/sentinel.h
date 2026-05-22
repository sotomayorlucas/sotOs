#ifndef LUCAS_SENTINEL_H
#define LUCAS_SENTINEL_H

#include <stdint.h>

struct lucas_state;
void sentinel_on_write(struct lucas_state *st, uint64_t fd, uint64_t bytes);

#endif
