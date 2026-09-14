#ifndef SOTOS_TEST_ARCH_STDIO_H
#define SOTOS_TEST_ARCH_STDIO_H
#include <stddef.h>
typedef size_t (*write_buf_fn)(void *, size_t);
write_buf_fn sel4muslcsys_register_stdio_write_fn(write_buf_fn writer);
#endif
