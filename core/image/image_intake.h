/* SPDX-License-Identifier: MIT
 * image_intake · recibe por trozos la imagen firmada de un programa y dice si
 * vale (sot/image.h). Lo enlaza cada slot que puede cargar un programa desde
 * sotDB. Sin dependencias de Microkit.
 *
 * Tiene un solo lugar: empezar a recibir otra imagen olvida la anterior. El
 * programa que está corriendo no se entera, porque su cargador ya la copió.
 *
 * Qué garantiza: image_ready() devuelve un programa solo si llegó entero y en
 * orden, su cabecera la firmó `public_key`, es para `slot`, y su SHA-256 es el de
 * la cabecera. Los bytes que devuelve son los que se verificaron: están en
 * memoria de este PD.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sot/image.h>

typedef enum {
    IMAGE_OK = 0,               /* llegó entera y vale */
    IMAGE_MORE,                 /* el trozo entró; faltan */
    IMAGE_E_ORDER,              /* un trozo fuera de lugar, vacío o que se pasa del total */
    IMAGE_E_SIZE,               /* el total no puede ser el de una imagen */
    IMAGE_E_HEADER,             /* la cabecera no tiene la forma */
    IMAGE_E_SLOT,               /* se firmó para otro slot */
    IMAGE_E_SIGNATURE,
    IMAGE_E_HASH,
} image_status_t;

typedef struct image_intake {
    uint32_t slot;
    const uint8_t *public_key;  /* 32 bytes */
    uint32_t total, have;       /* de la que se está recibiendo */
    bool ready;
    uint8_t bytes[SOT_IMAGE_MAX];
} image_intake_t;

void image_init(image_intake_t *in, uint32_t slot, const uint8_t public_key[32]);
void image_forget(image_intake_t *in);
/* Recibe un trozo. Con cualquier error se olvida lo recibido: hay que empezar de nuevo desde 0. */
image_status_t image_receive(image_intake_t *in, uint32_t at, uint32_t total, const uint8_t *chunk, uint32_t len);
/* El programa verificado, o NULL si no hay ninguno. */
const uint8_t *image_ready(const image_intake_t *in, size_t *len, uint32_t *version);
const char *image_why(image_status_t status);
