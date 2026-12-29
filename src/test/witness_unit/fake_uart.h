/* Se incluye antes que todo (-include): las puertas de E/S de la prueba son una 16550 simulada. */
#include <stdint.h>
#include "../../../sotkernel/libsot/sot.h"
int64_t fake_obj(uint64_t op, uint64_t cap, uint64_t port, uint64_t size, uint64_t val);
#define SOT_OBJ_FN fake_obj
