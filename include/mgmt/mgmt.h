/*
 * mgmt.h -- el protocolo del canal de control entre el host (sothostd) y mgmtd, dentro del guest.
 *
 * Es C PURO: sin libc mas alla de <stdint.h>/<stddef.h>, sin asignacion de memoria, sin E/S.  Eso es a proposito.  El
 * parser de este archivo lee bytes que vienen de OTRO lado de una frontera de confianza, y tiene que poder (a) correr
 * dentro de un proceso del guest con 16 KiB de pila, (b) probarse entero en el host y (c) fuzzearse con cobertura
 * guiada.  Ver docs/management-plane.md §4 y §6.
 *
 * Tres capas, de abajo hacia arriba:
 *
 *   trama     SYNC(5E A7) | LEN u16 BE | PAYLOAD | CRC32C u32 BE sobre LEN||PAYLOAD.  Un UART real puede corromper; el
 *             emulado no, pero el canal tiene que sobrevivir al metal.  Se resincroniza solo.
 *   CBOR      un subconjunto CANONICO de RFC 8949: cada valor tiene UNA sola codificacion.  El decodificador RECHAZA todo
 *             lo demas (longitudes indefinidas, enteros no minimos, claves repetidas o desordenadas, tags, floats, UTF-8
 *             invalido, profundidad > 8).  Que sea biyectivo es lo que hace fuzzeable el diferencial con el lado Rust.
 *   mensaje   un mapa {0 ver, 1 type, 2 id, 3 op, 4 status, 5 body} -- claves ENTERAS chicas, en orden creciente.
 *
 * El `body` va ULTIMO a proposito (clave 5): un builder lo escribe en streaming despues de la cabecera, sin conocer su
 * largo de antemano.
 */
#ifndef MGMT_MGMT_H
#define MGMT_MGMT_H

#include <stddef.h>
#include <stdint.h>

/* ── constantes del protocolo (v1) ─────────────────────────────────────────────────────────────────────────────── */

#define MGMT_SYNC0		0x5E
#define MGMT_SYNC1		0xA7
#define MGMT_PAYLOAD_MAX	8192u		/* LEN maximo; una trama completa mide LEN + 8 */
#define MGMT_FRAME_MAX		(MGMT_PAYLOAD_MAX + 8u)
#define MGMT_PROTO_VER		1u

/* Limites del decodificador CBOR: acotan el trabajo y la memoria de un mensaje hostil. */
#define MGMT_CBOR_DEPTH_MAX	8
#define MGMT_CBOR_STR_MAX	4096u
#define MGMT_CBOR_COUNT_MAX	256u
#define MGMT_CBOR_ITEMS_MAX	2048u

enum mgmt_type { MGMT_T_HELLO = 0, MGMT_T_HELLO_ACK = 1, MGMT_T_REQ = 2, MGMT_T_RSP = 3, MGMT_T_ERR = 4 };

/* Claves del mapa envoltorio. */
enum mgmt_key { MGMT_K_VER = 0, MGMT_K_TYPE = 1, MGMT_K_ID = 2, MGMT_K_OP = 3, MGMT_K_STATUS = 4, MGMT_K_BODY = 5 };

enum mgmt_status {
	MGMT_OK = 0,
	MGMT_E_BADVER = 1,	/* ninguna version en comun */
	MGMT_E_BADOP = 2,	/* la operacion no existe */
	MGMT_E_DENIED = 3,	/* existe, pero este canal no tiene la CAPACIDAD (no es un chequeo: falta el permiso) */
	MGMT_E_BADARGS = 4,
	MGMT_E_BUSY = 5,
	MGMT_E_INTERNAL = 6,
	MGMT_E_TOO_LARGE = 7,
	MGMT_E_NOHELLO = 8,	/* se pidio algo antes del saludo */
	MGMT_E_BADMSG = 9,	/* el mensaje no es canonico / le faltan campos */
	/* Fase 6 (escritura transaccional) */
	MGMT_E_CONFLICT = 10,	/* el valor esperado no es el vivo, o hay un cambio MAS NUEVO sobre el mismo parametro (comparar-y-cambiar) */
	MGMT_E_REFUSED = 11,	/* la operacion es valida pero la politica la frena y pide `force` (confirmacion explicita) o no se permite nunca */
	MGMT_E_NOTFOUND = 12,	/* no existe el parametro/proceso/transaccion pedido */
	MGMT_E_STATE = 13	/* la transaccion no esta en un estado que admita esto (ya confirmada, vencida, ya revertida...) */
};

/* Operaciones.  2..7 coinciden con SOTABI_OP_* (include/sotabi/proto.h): UN solo numero para cada cosa.  9..16 son las
 * operaciones CONTROL de sotabi, las que MUTAN al honeypot: este canal es de solo lectura y no las tiene. */
enum mgmt_op {
	MGMT_OP_PING = 0,
	MGMT_OP_HEALTH = 1,
	MGMT_OP_SESSIONS = 2,
	MGMT_OP_PROCESSES = 3,
	MGMT_OP_OVERLAY = 4,
	MGMT_OP_ANOMALY = 5,
	MGMT_OP_TRACE = 6,
	MGMT_OP_WAL = 7,
	MGMT_OP_STOS = 32,
	MGMT_OP_CHAIN = 33,		/* el functor de lucAs de cada sotbox vivo */
	MGMT_OP_CHAIN_DAVE = 34		/* la cadena de engaño de daVE: por caja viva y el acumulado desde el arranque */
};
#define MGMT_OP_IS_SOTABI_CONTROL(op)	((op) >= 9u && (op) <= 16u)

/* Fase 6.  CFG_GET/CFG_HISTORY LEEN (llegan con el badge de solo lectura); CFG_PREPARE/COMMIT/ROLLBACK/REVERT ESCRIBEN y solo los atiende orch si
 * mgmtd tiene la capacidad de escritura (otro badge, que existe unicamente si el despliegue la pidio: docs/management-plane.md §11). */
enum mgmt_cfg_op {
	MGMT_OP_CFG_GET = 40,
	MGMT_OP_CFG_HISTORY = 41,
	MGMT_OP_CFG_TXN = 42,
	MGMT_OP_CFG_PREPARE = 48,
	MGMT_OP_CFG_COMMIT = 49,
	MGMT_OP_CFG_ROLLBACK = 50,
	MGMT_OP_CFG_REVERT = 51
};
#define MGMT_OP_IS_WRITE(op)	((op) >= 48u && (op) <= 63u)

/* ── CRC32C (Castagnoli) ───────────────────────────────────────────────────────────────────────────────────────── */

uint32_t mgmt_crc32c(const uint8_t *p, size_t n);

/* ── trama ─────────────────────────────────────────────────────────────────────────────────────────────────────── */

/* Receptor en streaming, byte a byte.  `mgmt_rx_t` es grande (8 KiB): va estatico, no en la pila. */
typedef struct {
	uint8_t buf[MGMT_FRAME_MAX];	/* los bytes del candidato a trama, cabecera incluida */
	size_t len;			/* bytes acumulados en buf */
	int consumed;			/* la trama entregada se descarta en el PROXIMO byte (el llamador la esta leyendo) */
	uint32_t bad_frames;		/* tramas descartadas: LEN fuera de rango o CRC malo */
	uint32_t resyncs;		/* veces que se volvio a buscar SYNC dentro de lo ya recibido */
	uint32_t junk_bytes;		/* bytes descartados antes de un SYNC */
} mgmt_rx_t;

void mgmt_rx_init(mgmt_rx_t *rx);

/* Alimenta UN byte.  Devuelve 1 cuando hay una trama VALIDA completa: `*payload`/`*plen` apuntan dentro de rx->buf y valen
 * hasta el proximo `mgmt_rx_byte`.  Devuelve 0 en cualquier otro caso. */
int mgmt_rx_byte(mgmt_rx_t *rx, uint8_t b, const uint8_t **payload, size_t *plen);

/* Arma una trama en `out`.  Devuelve su largo, o 0 si no entra o el payload supera MGMT_PAYLOAD_MAX. */
size_t mgmt_frame_build(uint8_t *out, size_t cap, const uint8_t *payload, size_t n);

/* ── CBOR canonico ─────────────────────────────────────────────────────────────────────────────────────────────── */

/* Valida que [p, p+n) sea EXACTAMENTE UN valor CBOR canonico dentro de los limites.  0 = valido; <0 = error. */
int mgmt_cbor_validate(const uint8_t *p, size_t n);

/* Escritor.  Nunca escribe fuera de `buf`: al desbordar marca `overflow` y sigue contando.  Canonico por construccion
 * salvo el ORDEN de las claves de un mapa, que es responsabilidad de quien arma el mapa (claves enteras crecientes). */
typedef struct {
	uint8_t *buf;
	size_t cap;
	size_t len;
	int overflow;
} mgmt_cw_t;

void mgmt_cw_init(mgmt_cw_t *w, uint8_t *buf, size_t cap);
void mgmt_cw_uint(mgmt_cw_t *w, uint64_t v);
void mgmt_cw_nint(mgmt_cw_t *w, uint64_t v);		/* escribe el entero -1 - v */
void mgmt_cw_text(mgmt_cw_t *w, const char *s, size_t n);
void mgmt_cw_cstr(mgmt_cw_t *w, const char *s);
void mgmt_cw_bytes(mgmt_cw_t *w, const uint8_t *p, size_t n);
void mgmt_cw_array(mgmt_cw_t *w, size_t count);
void mgmt_cw_map(mgmt_cw_t *w, size_t count);
void mgmt_cw_bool(mgmt_cw_t *w, int v);
void mgmt_cw_null(mgmt_cw_t *w);
/* Agrega bytes YA codificados (p. ej. un body que se esta reenviando).  El llamador responde de que sean un valor valido. */
void mgmt_cw_raw(mgmt_cw_t *w, const uint8_t *p, size_t n);

/* Lector de un valor ya validado.  Un valor se representa como el tramo de bytes que lo codifica. */
typedef struct {
	const uint8_t *p;
	size_t n;
} mgmt_span_t;

enum mgmt_cb_kind { MGMT_CB_UINT, MGMT_CB_NINT, MGMT_CB_BYTES, MGMT_CB_TEXT, MGMT_CB_ARRAY, MGMT_CB_MAP, MGMT_CB_FALSE, MGMT_CB_TRUE, MGMT_CB_NULL };

/* Tipo y argumento (valor del entero, largo de la cadena, o cantidad de elementos) de un valor, y su payload si es cadena. */
int mgmt_span_kind(mgmt_span_t v, enum mgmt_cb_kind *kind, uint64_t *arg, mgmt_span_t *payload);
/* Busca la clave entera `key` en un MAPA validado.  1 si esta (`*val` = su valor), 0 si no, <0 si `m` no es un mapa. */
int mgmt_map_get(mgmt_span_t m, uint64_t key, mgmt_span_t *val);
int mgmt_get_uint(mgmt_span_t v, uint64_t *out);
int mgmt_get_text(mgmt_span_t v, const char **s, size_t *n);
/* Iterador de arreglos validados: devuelve el i-esimo elemento (0 = ok). */
int mgmt_array_at(mgmt_span_t a, size_t idx, mgmt_span_t *elem);

/* ── mensaje ───────────────────────────────────────────────────────────────────────────────────────────────────── */

typedef struct {
	uint64_t ver;
	uint64_t type;
	uint64_t id;
	uint64_t op;
	uint64_t status;
	int has_op, has_status, has_body;
	mgmt_span_t body;	/* el valor CBOR de la clave 5, si hay */
} mgmt_msg_t;

/* Parsea un PAYLOAD de trama.  Exige un mapa canonico con las claves obligatorias de su tipo y NINGUNA otra.
 * 0 = ok; <0 = no es un mensaje valido (el llamador contesta MGMT_E_BADMSG o descarta). */
int mgmt_msg_parse(const uint8_t *payload, size_t n, mgmt_msg_t *m);

/* `ver` es la version del protocolo en uso (la negociada; MGMT_PROTO_VER mientras haya una sola).  El parser acepta cualquier
 * version 1..65535 -- decidir si se atiende es del despachador, tras la negociacion -- asi que el constructor tiene que
 * poder reproducir lo que el parser acepta: el fuzzer encontro que no podia (siempre escribia 1).
 *
 * Escribe la cabecera de un mensaje y deja `w` listo para que se escriba el BODY (un solo valor CBOR) a continuacion si
 * `has_body`.  `op` solo va en REQ y RSP; `status` solo en RSP y ERR. */
void mgmt_msg_begin(mgmt_cw_t *w, uint64_t ver, enum mgmt_type type, uint64_t id, uint32_t op, uint32_t status, int has_body);

#endif /* MGMT_MGMT_H */
