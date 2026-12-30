# virtio GPU driver no longer builds since the transport refactor (ff465ea2)

**Repository:** au-ts/sddf
**Checked against:** tag `0.7.0` (`650ace5d`) and `main` at `94cdb7e3` (2026-12-09)

## What happens

`drivers/gpu/virtio/gpu.c` does not compile:

```
drivers/gpu/virtio/gpu.c:21:10: fatal error: sddf/virtio/virtio.h: No such file or directory
```

## Why

Commit `ff465ea2` ("virtio: make transport layer agnostic") removed
`include/sddf/virtio/virtio.h` and renamed `virtio_queue.h` to `queue.h`. The
network and block drivers were moved to `sddf/virtio/transport/`, but
`drivers/gpu/virtio/gpu.c` still includes both old headers and still accesses
`virtio_mmio_regs_t` directly:

```c
#include <sddf/virtio/virtio.h>
#include <sddf/virtio/virtio_queue.h>
```

`examples/gpu` is therefore broken too.

## How to reproduce

Build `examples/gpu` for `qemu_virt_aarch64` at either revision.

## Workaround we use

Without changing the driver, we restore the removed header from the repository's
own history into a build directory that only this object sees:

```sh
git show 'ff465ea242cfc00137c82e5a81223d2d36538c91^:include/sddf/virtio/virtio.h' > compat/sddf/virtio/virtio.h
echo '#include <sddf/virtio/queue.h>' > compat/sddf/virtio/virtio_queue.h
```

With that, the driver builds with `aarch64-none-elf-gcc` 14.2 and works under
QEMU 11.1 (`virtio-gpu-device`, 2D, no blob): display info, create 2D, attach
backing, set scanout, transfer and flush.

## Two smaller things noticed while using it

1. **Queue size.** `virtio_gpu_init` asserts `regs->QueueNumMax >= VIRTQ_QUEUE_SIZE`,
   where `VIRTQ_QUEUE_SIZE` is `GPU_QUEUE_CAPACITY_DRV` from the project's
   `gpu_config.h`. `examples/gpu/include/gpu_config.h` sets it to 1024. On QEMU
   11.1 the control queue of `virtio-gpu-device` reports a maximum of 64, so the
   assertion fails with the example's value; we had to use 64. (The network
   driver handles this by taking `MIN(host capacity, driver maximum)`.)

2. **Request id used as an index.** `handle_request` does `reqsbk[req.id]` where
   `reqsbk` has `GPU_QUEUE_CAPACITY_DRV` entries and `req.id` comes from the
   request queue. With the virtualiser in front this is presumably always in
   range. A client connected directly to the driver, as we do with a single
   client, has to keep its ids below the queue capacity or the driver writes out
   of bounds. A bounds check that answers `GPU_RESP_ERR_INVALID_PARAMETER` would
   make the driver robust to its client.

## Offer

We can send a PR that ports the driver to `virtio_transport_*`, if that is
welcome.
