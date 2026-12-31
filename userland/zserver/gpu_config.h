/* SPDX-License-Identifier: MIT */
/* Parámetros que el driver virtio-gpu de sDDF espera del proyecto. */
#pragma once
#include <sddf/gpu/queue.h>
#include <sddf/gpu/events.h>
#include "layout.h"
#define GPU_QUEUE_CAPACITY_DRV          L_GPU_QUEUE_CAP
#define GPU_DATA_REGION_SIZE_DRV        0x1000
#define GPU_QUEUE_REGION_SIZE_DRV       0x2000
#define GPU_VIRTIO_METADATA_REGION_SIZE 0x200000
#define GPU_VIRTIO_DATA_REGION_SIZE     0x200000
