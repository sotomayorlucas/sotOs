/*
 * cfg_parse.h -- de los cuerpos CBOR de las operaciones de configuracion (Fase 6) a las palabras del cable con orch (include/mgmt/cfg_wire.h).
 *
 * C PURO, sin libc ni IPC: es el segundo parser de bytes del host dentro del guest (el primero es mgmt_core.c), asi que se prueba y se fuzzea en el host.  Los cuerpos ya
 * pasaron `mgmt_cbor_validate` (son CBOR canonico acotado); aca se exige ademas la FORMA: un mapa con exactamente las claves que se entienden (un campo desconocido es un error:
 * quien manda algo que este agente no entiende esta pidiendo algo distinto de lo que se va a hacer), tipos enteros, y a lo sumo CW_MAX_ITEMS cambios.
 */
#ifndef MGMTD_CFG_PARSE_H
#define MGMTD_CFG_PARSE_H

#include <stdint.h>
#include <mgmt/mgmt.h>
#include <mgmt/cfg_wire.h>

#define CFG_PARSE_MAX_WORDS	(CW_PREP_ITEMS + CW_MAX_ITEMS * CW_PREP_ITEM_WORDS)

typedef struct {
	uint64_t w[CFG_PARSE_MAX_WORDS];
	unsigned len;
} cfg_words_t;

/* PREPARE {0 flags (0|1), 1 ttl_ms, 2 [ {0 param, 1 key, 2 value, 3 expect?} ... ]} -> w[0]=flags w[1]=ttl w[2]=n y n items de CW_PREP_ITEM_WORDS.  0 = ok · <0 = forma invalida. */
int cfg_parse_prepare(mgmt_span_t body, cfg_words_t *out);

/* {0 id} -> w[0]=id (COMMIT, ROLLBACK, REVERT, TXN).  0 = ok · <0 = forma invalida. */
int cfg_parse_id(mgmt_span_t body, cfg_words_t *out);

#endif
