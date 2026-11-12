#ifndef SOTOS_TEST_RT_H
#define SOTOS_TEST_RT_H
#include <stddef.h>
typedef size_t (*write_buf_fn)(void *, size_t);
write_buf_fn sotrt_stdio_hook(write_buf_fn writer);
#endif
