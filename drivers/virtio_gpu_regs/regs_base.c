/* SPDX-License-Identifier: MIT
 * regs_base · dónde busca sus registros el driver virtio-gpu de sDDF, en las placas
 * donde el SDF no se lo puede decir.
 *
 * El driver (third_party, sin modificar) lee una variable global, `virtio_regs`, y
 * le suma un offset fijo de 0xe00: está escrito para una máquina cuyo transporte
 * virtio-mmio de la GPU cae en ese offset de su página, como QEMU `virt` en AArch64,
 * donde alcanza con que el SDF ponga en `virtio_regs` la dirección del mapeo
 * (setvar_vaddr). En una máquina cuyos transportes empiezan al principio de la
 * página, `virtio_regs` tiene que valer "donde está mapeada la página, menos lo que
 * el driver le va a sumar de más", y eso no es la dirección de ningún mapeo: el SDF
 * no lo puede expresar.
 *
 * Este archivo es esa cuenta, y nada más: define la variable con su valor inicial.
 * Se enlaza junto al driver solo en las placas que lo piden (GPU_REGS_FROM_BUILD en
 * board.mk); ahí el driver se compila con -fcommon para que su declaración sin valor
 * y esta definición sean la misma variable. No hay código: el driver no cambia de
 * comportamiento, solo de dónde saca un número.
 *
 * Límite: depende de que el driver siga llamando `virtio_regs` a esa variable y
 * sumándole 0xe00. Si upstream lo cambia, el enlace o el arranque fallan a la vista
 * (el driver no encuentra el dispositivo); el arreglo de fondo es portar el driver
 * al transporte nuevo de sDDF, que es P-07.
 */
#include <stdint.h>
#include "layout.h"

#define SDDF_GPU_REGS_OFFSET 0xe00ull    /* VIRTIO_MMIO_GPU_OFFSET del driver de sDDF */

uintptr_t virtio_regs = L_GPUDRV_MMIO_VADDR + L_GPU_MMIO_PAGE_OFF - SDDF_GPU_REGS_OFFSET;
