/* SPDX-License-Identifier: MIT
 * sot/image.h · la imagen de un programa invitado, firmada, tal como se guarda
 * en sotDB y como la recibe el slot que la va a correr.
 *
 * Es una cabecera fija y, a continuación, los bytes del programa (un ELF para
 * un slot LucAs, un PE32+ para dAVE). La cabecera dice para qué slot es, su
 * versión, su largo y su SHA-256, y lleva una firma Ed25519 de todo eso. El
 * hash solo no alcanza: sotDB detecta una página cambiada, pero un disco
 * reescrito entero trae hashes coherentes. La firma, no.
 *
 * Quién firma: una herramienta del host (tools/sotimg.c), con la clave `images`
 * (tools/mkkeys.c). Ningún PD tiene esa semilla; el slot tiene la pública.
 *
 * El camino. sotsh_orch pide el blob a sotfs trozo por trozo y se lo pasa al
 * slot, por los canales de control que ya existen: ninguno de los tres comparte
 * memoria nueva. sotsh_orch no decide si la imagen vale: solo la transporta.
 *
 * Qué NO dice la firma: que la versión sea la última. Quien pueda reescribir el
 * disco puede volver a poner una imagen anterior que también se firmó; el slot
 * informa la versión que carga y no recuerda la que hubo.
 */
#pragma once
#include <stdint.h>

#define SOT_IMAGE_MAGIC "SOTIMG1"          /* con su byte 0 final: 8 bytes */
#define SOT_IMAGE_DOMAIN "sotos/image/v1"  /* se antepone a lo firmado, con su byte 0 final */

typedef struct sot_image_hdr {
    uint8_t magic[8];
    uint32_t slot;              /* el slot para el que se firmó: en otro no se carga */
    uint32_t version;           /* número del operador; solo se informa */
    uint32_t len;               /* bytes del programa que siguen */
    uint32_t _rsvd;             /* 0 */
    uint8_t sha256[32];         /* del programa */
    uint8_t signature[64];      /* Ed25519 de SOT_IMAGE_DOMAIN y los 56 bytes anteriores */
} sot_image_hdr_t;
_Static_assert(sizeof(sot_image_hdr_t) == 120, "la cabecera de una imagen mide 120 bytes");

#define SOT_IMAGE_SIGNED 56u               /* bytes de la cabecera que cubre la firma */
#define SOT_IMAGE_MAX (64u * 1024u)        /* cabecera y programa: lo que entra en un blob de sotDB */

/* SOT_CTL_SLOT_IMAGE (a un slot): arg[0] = posición, arg[1] = largo total, y los
 * bytes de ese trozo a continuación del pedido. Los trozos van en orden desde 0;
 * con el último el slot la verifica y, si vale, arranca de nuevo con ella. Si no
 * vale, el programa que corría sigue corriendo. arg[1] = 0 la olvida: el próximo
 * arranque es con la imagen con la que se construyó el sistema. */
#define SOT_CTL_SLOT_IMAGE 10
#define SOT_IMAGE_CHUNK 1024u
