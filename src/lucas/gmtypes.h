/* lucas/gmtypes.h · the types of the guest-memory interface (lucas/gm.h), kept apart so state.h can use them. */
#ifndef LUCAS_GMTYPES_H
#define LUCAS_GMTYPES_H

#include <stdint.h>

typedef struct { void *res; } gm_res_t;        /* `.res == NULL` means "no reservation" (a failed gm_reserve); otherwise the range's start */
typedef struct { uint64_t cptr; } gm_obj_t;    /* a kernel object of the guest: its capability's slot */

#endif
