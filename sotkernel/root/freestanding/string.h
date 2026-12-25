/* string.h for the one source the monitor builds that was written for a hosted compiler (dave/deception/smbios.c): the three functions
 * it calls, which root/vmm_main.c defines.  On the include path of that one file only (tools/build_vmm.sh). */
#ifndef VMM_FREESTANDING_STRING_H
#define VMM_FREESTANDING_STRING_H

#include <stddef.h>

void *memset(void *d, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
size_t strlen(const char *s);

#endif
