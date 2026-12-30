/* SPDX-License-Identifier: MIT
 * mkcfg · genera los blobs de configuración que los componentes de sDDF leen
 * de secciones ELF (.device_resources, .net_*_config, .timer_client_config...).
 *
 * Upstream los genera con `sdfgen` a partir de un metaprograma Python que
 * también emite el SDF. Clementina mantiene el SDF escrito a mano
 * (system/clementina.system es un documento de arquitectura que se lee), así
 * que este programa cumple la otra mitad: incluye las cabeceras de sDDF sin
 * modificar y vuelca las estructuras. x86_64 y aarch64 son LP64 little-endian
 * con las mismas reglas de alineación para estos tipos, así que el layout del
 * host coincide con el del target (lo afirma el _Static_assert de abajo para
 * los tamaños que dependen de punteros).
 *
 * Las direcciones virtuales, IDs de canal y tamaños que aparecen acá TIENEN
 * que coincidir con system/clementina.system. tests/check_sdf.py lo verifica.
 *
 * uso: mkcfg <dir-salida>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sddf/resources/device.h>
#include <sddf/network/config.h>
#include <sddf/timer/config.h>
#include "layout.h"

_Static_assert(sizeof(void *) == 8 && sizeof(region_resource_t) == 16, "LP64");

static const char *outdir;

static void dump(const char *name, const void *p, size_t n)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", outdir, name);
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(p, 1, n, f) != n) { perror(path); exit(1); }
    fclose(f);
}

static device_resources_t dev(void)
{
    device_resources_t d;
    memset(&d, 0, sizeof d);
    memcpy(d.magic, DEVICE_MAGIC, DEVICE_MAGIC_LEN);
    return d;
}

static void dev_region(device_resources_t *d, uint64_t vaddr, uint64_t size, uint64_t io)
{
    d->regions[d->num_regions].region.vaddr = (void *)vaddr;
    d->regions[d->num_regions].region.size = size;
    d->regions[d->num_regions].io_addr = io;
    d->num_regions++;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "uso: mkcfg <dir>\n"); return 2; }
    outdir = argv[1];

    /* virtio_input_drv: por cada dispositivo, sus registros y su página de DMA. */
    {
        static const uint8_t irq_ids[L_INPUT_NDEV] = { L_INPUT_IRQ_ID_KBD, L_INPUT_IRQ_ID_PTR };
        device_resources_t d = dev();
        for (unsigned k = 0; k < L_INPUT_NDEV; k++) {
            dev_region(&d, L_INPUT_MMIO_VADDR + L_INPUT_MMIO_OFF + k * L_INPUT_MMIO_STEP, 0x200, 0);
            dev_region(&d, L_INPUT_DMA_VADDR + k * L_INPUT_DMA_SIZE, L_INPUT_DMA_SIZE,
                       L_INPUT_DMA_PADDR + k * L_INPUT_DMA_SIZE);
            d.irqs[d.num_irqs++].id = irq_ids[k];
        }
        dump("virtio_input_drv.device_resources", &d, sizeof d);
    }
#include "mkcfg_net.inc"
    return 0;
}
