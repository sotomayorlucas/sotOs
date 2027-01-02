/* SPDX-License-Identifier: MIT
 * sot/fs_ctl.h · operaciones de control propias de sotfs, sobre sot/ctl.h.
 *
 * sotfs contesta además las comunes: SOT_CTL_PING, SOT_CTL_STATUS y
 * SOT_CTL_LOG (los últimos eventos persistidos, releídos del disco).
 *
 * Las que llevan datos viajan como lo hace SOT_CTL_EXEC: el registro es
 * sot_ctl_req_t seguido de bytes. sotfs valida el nombre y las longitudes
 * contra el registro.
 *
 * Desde v0.6 los `.mrepro` y los blobs viven en sotDB, dentro de sotfs: las
 * operaciones 32 a 35 no cambiaron de número, de argumentos ni de forma de
 * respuesta. Las dos de abajo (36 y 37) son nuevas y se agregaron al final.
 * v0.9 agregó, también al final, la 38 y la 39; v1.3, la 40.
 */
#pragma once
#include <stdint.h>

enum {
    SOT_CTL_FS_MREPRO = 32,   /* arg[0] = 0: lista de los últimos .mrepro; arg[0] = n: el n-ésimo más nuevo, entero */
    SOT_CTL_FS_BLOBS = 33,    /* lista de blobs registrados, con su SHA-256 */
    SOT_CTL_FS_PUT = 34,      /* registra un blob. Siguen: nombre, un byte 0, contenido */
    SOT_CTL_FS_GET = 35,      /* lee un blob verificando su SHA-256. Sigue: nombre */
    SOT_CTL_FS_SNAPSHOT = 36, /* arg[0] = SOT_FS_SNAPSHOT_*: fija la generación confirmada de sotDB, o suelta las fijadas */
    SOT_CTL_FS_VERIFY = 37,   /* recorre y verifica el árbol entero de sotDB: la generación confirmada y las fijadas */
    SOT_CTL_FS_CHUNK = 38,    /* arg[0] = índice. Sigue: nombre. Contesta el largo del blob (u32 LE) y ese trozo, en crudo */
    SOT_CTL_FS_EXPORT = 39,   /* arg[0] = n: el n-ésimo `.mrepro` más nuevo como paquete firmado (sot/export.h), en base64 */
    SOT_CTL_FS_TRACE = 40,    /* arg[0] = n: los últimos n registros de sotTrace (0: todos) como JSONL firmado, por el
                               * serie de depuración. El formato está en tools/verify_forensic_bundle.py.
                               * arg[1] != 0 (v1.5): en vez del serie, por el anillo hacia sot_web (sot/web.h), y solo
                               * los más nuevos que entren ahí */
    SOT_CTL_FS_WEBTOKEN = 41, /* el token del operador para sotWeb de este arranque, como texto (v1.5) */
};

/* Lo que firma sotfs en un paquete de sotTrace, en este orden: este texto (con su 0 final), la
 * cantidad de registros, la posición del primero y la generación de sotDB (u64 LE cada uno), la
 * raíz Merkle de esa generación (32 bytes), el SHA-256 de los registros (cada uno como su posición,
 * u64 LE, seguida de sus 112 bytes tal como están guardados), la cantidad de cargas de señuelos
 * (u64 LE) y el SHA-256 de las cargas (cada una como su posición, u64 LE, seguida de su encabezado
 * sot_payload_t y de sus bytes, tal como están guardados; sot/evidence.h). */
#define SOT_TRACE_EXPORT_DOMAIN "sotOs Clementina: paquete forense de sotTrace v1"

/* arg[0] de SOT_CTL_FS_SNAPSHOT. */
enum {
    SOT_FS_SNAPSHOT_PIN = 0,      /* fija la última generación confirmada e informa su número y su raíz */
    SOT_FS_SNAPSHOT_RELEASE = 1,  /* suelta todas las fijadas */
};

#define SOT_FS_NAME_MAX 32u               /* [A-Za-z0-9._-]+ */
#define SOT_FS_PUT_MAX 1024u              /* contenido de un blob registrado por control */
#define SOT_FS_REQ_MAX (sizeof(sot_ctl_req_t) + SOT_FS_NAME_MAX + 1u + SOT_FS_PUT_MAX)
