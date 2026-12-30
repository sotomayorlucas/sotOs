# virtio net driver writes the feature *number* instead of the feature *bit* for VIRTIO_F_VERSION_1

**Repository:** au-ts/sddf
**Checked against:** tag `0.7.0` (`650ace5d`) and `main` at `94cdb7e3` (2026-12-09)

## What the code does

`drivers/network/virtio/common/ethernet.c`, in `eth_setup()`:

```c
virtio_transport_set_driver_features(&dev, 0, VIRTIO_NET_F_MAC);
virtio_transport_set_driver_features(&dev, 1, VIRTIO_F_VERSION_1);
```

`VIRTIO_F_VERSION_1` is defined in `include/sddf/virtio/feature.h` as the bit
number, `32`. The MMIO transport writes the value as given:

```c
regs->DriverFeaturesSel = select;
regs->DriverFeatures = driver_features;
```

So with `select = 1` the driver writes `32` (`0b100000`) to the high feature
word. That sets feature bit 37 and leaves bit 32 (`VIRTIO_F_VERSION_1`) clear.

## What we think was intended

```c
virtio_transport_set_driver_features(&dev, 1, 1u << (VIRTIO_F_VERSION_1 - 32));
```

The GPU driver has a macro for exactly this (`BIT_HIGH(n)` in
`drivers/gpu/virtio/gpu.c`).

The first call has the same shape. `VIRTIO_NET_F_MAC` is defined in
`ethernet.h` as the bit number `5`, so writing it as a value (`0b101`) sets bits
0 and 2 (`VIRTIO_NET_F_CSUM` and `VIRTIO_NET_F_CTRL_GUEST_OFFLOADS`) and leaves
bit 5 clear. Presumably intended: `1u << VIRTIO_NET_F_MAC`.

## Observed impact

None that we could see. With QEMU 11.1, `-global virtio-mmio.force-legacy=false`
and `virtio-net-device`, the driver initialises, `FEATURES_OK` sticks, and TCP
traffic works in both directions. We are reporting it from reading the code; we
did not find a device that rejects the negotiation. A stricter device, or one
where bit 37 means something, could behave differently.

## Related

`drivers/blk/virtio/block.c` writes `0` to both feature words, so it does not
acknowledge `VIRTIO_F_VERSION_1` either. We did not look into whether that is
deliberate.
