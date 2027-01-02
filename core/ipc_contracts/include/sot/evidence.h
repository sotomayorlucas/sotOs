/* SPDX-License-Identifier: MIT
 * sot/evidence.h · evidencia para persistir: mercury_gate -> sotfs.
 *
 * Un anillo simple (sot/ring.h) con un solo productor, mercury_gate, y un solo
 * consumidor, sotfs. Cada registro (sot_ring_put_rec) es un sot_evid_hdr_t
 * seguido de `len` bytes. Si el anillo está lleno el gate descarta el registro
 * y lo cuenta: persistir nunca frena el camino de datos.
 *
 * Tres clases de evidencia:
 *   SOT_EVID_EVENT    un evento de la bitácora de la frontera, tal cual (sot_mev_t)
 *   SOT_EVID_MREPRO   un artefacto `.mrepro`: un caso reproducible de diferencial
 *                     entre el contrato y el código legado
 *   SOT_EVID_PAYLOAD  (v1.3) lo que mandó quien recibió un señuelo, entero: el evento
 *                     lleva solo los primeros 32 bytes del mensaje, y de un atacante
 *                     interesa todo (la contraseña que probó está en el cuerpo)
 *
 * `.mrepro` (el nombre viene de MercuriOS): lo mínimo para volver a producir el
 * hallazgo sin el sistema andando. La entrada cruda y el veredicto del contrato
 * los pone mercury_gate, de su copia privada del mensaje; el veredicto del
 * gemelo y lo que el gemelo contestó vienen de mercury_shadow (sot/verdict.h),
 * que no tiene camino propio hacia el disco. Lo que NO trae: hora (la frontera
 * no tiene reloj) ni el estado previo del legado.
 *
 * sotfs valida longitudes contra el registro y guarda el contenido sin
 * interpretarlo; quien lo lee después lo trata como texto no confiable.
 */
#pragma once
#include <stdint.h>

enum { SOT_EVID_EVENT = 1, SOT_EVID_MREPRO = 2, SOT_EVID_PAYLOAD = 3 };

typedef struct sot_evid_hdr {
    uint16_t kind;        /* SOT_EVID_* */
    uint16_t _rsvd;
    uint32_t len;         /* bytes que siguen */
} sot_evid_hdr_t;

#define SOT_MREPRO_MAGIC 0x3150524Du     /* "MRP1" */
#define SOT_MREPRO_INPUT_MAX 260u        /* un ADU Modbus/TCP. Una trama DNP3 puede medir hasta 292:
                                          * de una más larga que esto no se arma artefacto (v0.4) */
#define SOT_MREPRO_REPLY_MAX 260u

/* Veredicto del gemelo (twin_status). */
enum {
    SOT_TWIN_ACCEPTED = 0,        /* contestó normalmente: actuó sobre el mensaje */
    /* 1..0xfe: el código con que lo rechazó, propio del protocolo del slot: la excepción
     * Modbus o, desde v0.4, los bits de negativa de IIN2 de una respuesta DNP3 */
    SOT_TWIN_SILENT = 0xff,       /* cerró sin contestar */
    SOT_TWIN_TIMEOUT = 0x100,     /* no terminó a tiempo: lo cortó el watchdog */
    SOT_TWIN_FAULTED = 0x101,     /* faltó en su dominio desechable */
};

typedef struct sot_mrepro {
    uint32_t magic;               /* SOT_MREPRO_MAGIC */
    uint8_t slot;                 /* slot real por el que entró el mensaje */
    uint8_t differential;         /* SOT_MEV_SHADOW_* (sot/mercury_events.h): qué clase de diferencial */
    uint16_t conn;
    uint64_t tap_seq;             /* secuencia de la muestra en el tap de Shadow Twin */
    uint16_t contract_status;     /* veredicto del contrato en el gate (COMIC_E_*, 0 = acepta) */
    uint16_t twin_status;         /* SOT_TWIN_* */
    uint32_t contract_err_at;     /* offset donde el contrato rechazó */
    uint32_t input_len;           /* bytes de la entrada cruda */
    uint32_t reply_len;           /* bytes de lo que contestó el gemelo */
    uint8_t grammar_hash[32];     /* identidad del contrato que dio el veredicto */
    /* siguen input_len bytes de entrada y reply_len bytes de respuesta del gemelo */
} sot_mrepro_t;                   /* 64 bytes */

#define SOT_MREPRO_MAX (sizeof(sot_mrepro_t) + SOT_MREPRO_INPUT_MAX + SOT_MREPRO_REPLY_MAX)

/* La carga de un señuelo (v1.3): el mensaje al que la frontera contestó con un señuelo en vez de
 * entregarlo. Lo arma mercury_gate de su copia privada del mensaje. `event_seq` es el número del
 * evento SOT_MEV_DECOY* que quedó en su bitácora por ese mismo mensaje: con eso, y con el número de
 * montaje, se encuentra su registro en sotTrace (sot/trace.h). Quien lo lee después lo trata como
 * lo que es: bytes elegidos por un atacante. */
#define SOT_PAYLOAD_MAGIC 0x31594150u    /* "PAY1" */
#define SOT_PAYLOAD_MAX 292u             /* el mensaje más largo de cualquier protocolo (PROTO_MSG_MAX) */

typedef struct sot_payload {
    uint32_t magic;               /* SOT_PAYLOAD_MAGIC */
    uint8_t slot;                 /* el slot al que iba */
    uint8_t kind;                 /* SOT_MEV_DECOY, SOT_MEV_DECOY_READ o SOT_MEV_DECOY_WRITE */
    uint16_t conn;
    uint16_t status;              /* por qué no pasó: el estado del contrato, o 0 si lo frenó la atenuación */
    uint16_t _rsvd;
    uint32_t len;                 /* bytes del mensaje, que siguen a este encabezado */
    uint32_t mount;               /* 0 al salir del gate; sotfs pone el número de montaje al guardarlo */
    uint32_t _rsvd2;
    uint64_t event_seq;           /* sot_mev_t.seq del evento que lo acompaña */
} sot_payload_t;                  /* 32 bytes */

_Static_assert(sizeof(sot_payload_t) == 32, "sot_payload_t es parte del formato guardado en sotDB");
