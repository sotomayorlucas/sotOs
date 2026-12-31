/* SPDX-License-Identifier: MIT
 * sot/export.h · el paquete de evidencia que sale de la máquina: un `.mrepro`
 * con el estado de sotDB del que se tomó, numerado y firmado.
 *
 * Cabecera, `.mrepro` (sot/evidence.h) y firma Ed25519, en ese orden. Los
 * enteros, en little-endian. Lo arma sotfs con su clave (`sotfs`, tools/mkkeys.c)
 * y lo comprueba tools/verify_evidence.py, que no comparte código con él.
 *
 * Para qué el contador. sotDB no puede saber si le devolvieron el disco de la
 * semana pasada: no hay nada fuera del disco con qué comparar. El que verifica sí
 * puede, porque está afuera. Cada paquete lleva un número que sotfs confirma en
 * sotDB ANTES de firmarlo, y el SHA-256 del paquete anterior. Quien verifica
 * recuerda el último que vio: un disco que volvió atrás repite un número ya
 * usado, o sigue una cadena que no es la que se vio.
 *
 * Qué garantiza: quién lo firmó, que no se cambió, y su orden respecto de los
 * que el verificador ya vio.
 * Qué NO: nada para quien verifica un solo paquete sin haber visto otro; nada
 * contra quien tenga la semilla de sotfs (con las claves de desarrollo, que son
 * públicas, cualquiera); ni que el `.mrepro` cuente algo cierto: dice lo que
 * sotDB tenía.
 */
#pragma once
#include <stdint.h>
#include <sot/evidence.h>

#define SOT_EXPORT_MAGIC "SOTEVD1"          /* con su byte 0 final: 8 bytes */
#define SOT_EXPORT_DOMAIN "sotos/evidence/v1" /* se antepone a lo firmado, con su byte 0 final */

typedef struct sot_export_hdr {
    uint8_t magic[8];
    uint64_t counter;           /* 1, 2, 3...: no se repite en la vida de un disco */
    uint64_t generation;        /* de sotDB, al leer el `.mrepro` */
    uint64_t mrepro_seq;        /* cuál es */
    uint64_t mrepro_count;      /* de cuántos que había */
    uint8_t root[32];           /* raíz Merkle de esa generación */
    uint8_t previous[32];       /* SHA-256 del paquete `counter - 1` sin su firma; en cero si es el primero */
    uint8_t mrepro_sha256[32];
    uint32_t mrepro_len;
    uint32_t _rsvd;             /* 0 */
} sot_export_hdr_t;
_Static_assert(sizeof(sot_export_hdr_t) == 144, "la cabecera de un paquete mide 144 bytes");

#define SOT_EXPORT_SIGNATURE 64u
#define SOT_EXPORT_MAX (sizeof(sot_export_hdr_t) + SOT_MREPRO_MAX + SOT_EXPORT_SIGNATURE)
