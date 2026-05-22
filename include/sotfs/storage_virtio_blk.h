#ifndef SOTFS_STORAGE_VIRTIO_BLK_H
#define SOTFS_STORAGE_VIRTIO_BLK_H

#include <stdint.h>

int virtio_blk_probe(void);
int virtio_blk_present(void);
uint32_t virtio_blk_bar0(void);

#endif
