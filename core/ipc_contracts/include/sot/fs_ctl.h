/* SPDX-License-Identifier: MIT
 * sot/fs_ctl.h · operaciones de control propias de sotfs, sobre sot/ctl.h.
 *
 * sotfs contesta además las comunes: SOT_CTL_PING, SOT_CTL_STATUS y
 * SOT_CTL_LOG (los últimos eventos persistidos, releídos del disco).
 *
 * Las que llevan datos viajan como lo hace SOT_CTL_EXEC: el registro es
 * sot_ctl_req_t seguido de bytes. sotfs valida el nombre y las longitudes
 * contra el registro.
 */
#pragma once
#include <stdint.h>

enum {
    SOT_CTL_FS_MREPRO = 32,   /* arg[0] = 0: lista de los últimos .mrepro; arg[0] = n: el n-ésimo más nuevo, entero */
    SOT_CTL_FS_BLOBS = 33,    /* lista de blobs registrados, con su SHA-256 */
    SOT_CTL_FS_PUT = 34,      /* registra un blob. Siguen: nombre, un byte 0, contenido */
    SOT_CTL_FS_GET = 35,      /* lee un blob verificando su SHA-256. Sigue: nombre */
};

#define SOT_FS_NAME_MAX 32u               /* [A-Za-z0-9._-]+ */
#define SOT_FS_PUT_MAX 1024u              /* contenido de un blob registrado por control */
#define SOT_FS_REQ_MAX (sizeof(sot_ctl_req_t) + SOT_FS_NAME_MAX + 1u + SOT_FS_PUT_MAX)
