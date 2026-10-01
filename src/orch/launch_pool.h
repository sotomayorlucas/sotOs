#ifndef ORCH_LAUNCH_POOL_H
#define ORCH_LAUNCH_POOL_H

#include <orch/sotbox.h>

/* Borrow zeroed process storage. The owner string must outlive the process.
 * NULL means this owner is already live or all three slots still own objects.
 * Call spawn synchronously before another acquisition: borrowing an unused
 * slot is not a reservation. Failed spawns and reaped processes are reusable.
 * The pool owns storage; the normal exit path alone destroys sotKernel resources. */
lucas_state_t *orch_demo_acquire(const char *owner);

#endif
