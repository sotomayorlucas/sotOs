#ifndef SOTFS_STORAGE_VIRTIO_NET_H
#define SOTFS_STORAGE_VIRTIO_NET_H
#include <stdint.h>
int virtio_net_probe(void);
int virtio_net_present(void);
uint32_t virtio_net_bar0(void);
int virtio_net_init_queues(void);
#endif
