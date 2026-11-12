/*
 * mgmt_core.c -- trama, CBOR canonico y mensajes del canal de control.  C puro: ver include/mgmt/mgmt.h.
 *
 * Este archivo lee bytes del otro lado de una frontera de confianza, asi que cada funcion que los interpreta esta
 * acotada: nada escribe ni lee fuera de los tramos que recibe, ninguna cuenta puede desbordar, y todo lo que no es EXACTAMENTE
 * la codificacion canonica se rechaza.  Rechazar lo no canonico no es pedanteria: si cada valor tiene una sola
 * codificacion, un fuzzer puede comprobar «si parsea, re-codificar da los mismos bytes», que atrapa de un golpe una
 * clase entera de bugs de parsers (los que aceptan dos formas de lo mismo).
 */
#include <mgmt/mgmt.h>

/* ── CRC32C ────────────────────────────────────────────────────────────────────────────────────────────────────── */

uint32_t mgmt_crc32c(const uint8_t *p, size_t n)
{
	uint32_t c = 0xFFFFFFFFu;

	while (n--) {
		c ^= *p++;
		for (int k = 0; k < 8; k++)
			c = (c >> 1) ^ (0x82F63B78u & (0u - (c & 1u)));
	}
	return ~c;
}

static uint32_t be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* ── trama ─────────────────────────────────────────────────────────────────────────────────────────────────────── */

void mgmt_rx_init(mgmt_rx_t *rx)
{
	rx->len = 0;
	rx->consumed = 0;
	rx->bad_frames = 0;
	rx->resyncs = 0;
	rx->junk_bytes = 0;
}

/* Evalua el candidato en buf[0..len).  1 = trama valida completa; 0 = falta; -1 = no empieza con SYNC (basura);
 * -2 = empieza con SYNC pero es invalida (LEN fuera de rango o CRC malo). */
static int rx_eval(const mgmt_rx_t *rx, size_t *plen)
{
	uint32_t l;
	size_t total;

	if (rx->len < 1)
		return 0;
	if (rx->buf[0] != MGMT_SYNC0)
		return -1;
	if (rx->len < 2)
		return 0;
	if (rx->buf[1] != MGMT_SYNC1)
		return -1;
	if (rx->len < 4)
		return 0;
	l = (uint32_t)rx->buf[2] << 8 | rx->buf[3];
	if (l > MGMT_PAYLOAD_MAX)
		return -2;
	total = 4 + (size_t)l + 4;
	if (rx->len < total)
		return 0;
	if (be32(rx->buf + 4 + l) != mgmt_crc32c(rx->buf + 2, 2 + (size_t)l))
		return -2;
	*plen = l;
	return 1;
}

int mgmt_rx_byte(mgmt_rx_t *rx, uint8_t b, const uint8_t **payload, size_t *plen)
{
	if (rx->consumed) {	/* la trama anterior ya se entrego: se descarta ahora, no antes, porque el llamador la esta leyendo */
		rx->len = 0;
		rx->consumed = 0;
	}
	rx->buf[rx->len++] = b;	/* nunca desborda: rx_eval descarta o completa antes de que len llegue a MGMT_FRAME_MAX */
	for (;;) {
		size_t pl = 0, i, drop;
		int r = rx_eval(rx, &pl);

		if (r == 1) {
			rx->consumed = 1;
			*payload = rx->buf + 4;
			*plen = pl;
			return 1;
		}
		if (r == 0)
			return 0;
		if (r == -2)
			rx->bad_frames++;
		/* Candidato descartado: se tira SU primer byte y se salta hasta el proximo SYNC0 dentro de lo ya recibido, por
		 * si una trama de verdad empezaba adentro de la corrupta.  Cada vuelta saca al menos un byte, asi que termina. */
		for (drop = 1; drop < rx->len && rx->buf[drop] != MGMT_SYNC0; drop++)
			;
		if (r == -1)
			rx->junk_bytes += (uint32_t)drop;
		else
			rx->resyncs++;
		for (i = drop; i < rx->len; i++)
			rx->buf[i - drop] = rx->buf[i];
		rx->len -= drop;
		if (rx->len == 0)
			return 0;
	}
}

size_t mgmt_frame_build(uint8_t *out, size_t cap, const uint8_t *payload, size_t n)
{
	uint32_t crc;
	size_t i;

	if (n > MGMT_PAYLOAD_MAX || cap < n + 8)
		return 0;
	out[0] = MGMT_SYNC0;
	out[1] = MGMT_SYNC1;
	out[2] = (uint8_t)(n >> 8);
	out[3] = (uint8_t)n;
	for (i = 0; i < n; i++)
		out[4 + i] = payload[i];
	crc = mgmt_crc32c(out + 2, 2 + n);
	out[4 + n] = (uint8_t)(crc >> 24);
	out[5 + n] = (uint8_t)(crc >> 16);
	out[6 + n] = (uint8_t)(crc >> 8);
	out[7 + n] = (uint8_t)crc;
	return n + 8;
}

/* ── UTF-8 estricto (RFC 3629) ─────────────────────────────────────────────────────────────────────────────────── */

/* Largo de la secuencia bien formada que empieza en s[i] (1..4), o 0 si no lo es.  Rechaza continuadores sueltos, largos
 * no minimales (C0, C1, E0 80..9F, F0 80..8F), sustitutos (U+D800..DFFF) y todo lo que pase de U+10FFFF. */
static size_t u8_seq(const uint8_t *s, size_t i, size_t n)
{
	uint8_t c = s[i];
	size_t need, k;
	uint32_t cp;

	if (c < 0x80)
		return 1;
	if (c >= 0xC2 && c <= 0xDF) {
		need = 2;
		cp = c & 0x1Fu;
	} else if (c >= 0xE0 && c <= 0xEF) {
		need = 3;
		cp = c & 0x0Fu;
	} else if (c >= 0xF0 && c <= 0xF4) {
		need = 4;
		cp = c & 0x07u;
	} else {
		return 0;
	}
	if (n - i < need)
		return 0;
	for (k = 1; k < need; k++) {
		if ((s[i + k] & 0xC0u) != 0x80u)
			return 0;
		cp = (cp << 6) | (s[i + k] & 0x3Fu);
	}
	if (need == 3 && (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)))
		return 0;
	if (need == 4 && (cp < 0x10000u || cp > 0x10FFFFu))
		return 0;
	return need;
}

static int utf8_valid(const uint8_t *s, size_t n)
{
	size_t i = 0;

	while (i < n) {
		size_t l = u8_seq(s, i, n);

		if (!l)
			return 0;
		i += l;
	}
	return 1;
}

/* ── CBOR: lector que valida ───────────────────────────────────────────────────────────────────────────────────── */

typedef struct {
	const uint8_t *p;
	size_t n;
	size_t i;
	unsigned items;
} rd_t;

/* Lee una cabecera.  Rechaza todo lo que no esta en el subconjunto: longitudes indefinidas (ai=31), reservados (28..30),
 * enteros no minimales, tags (mayor 6) y todo el mayor 7 salvo false/true/null (sin floats, sin undefined, sin simples). */
static int rd_head(rd_t *r, unsigned *major, uint64_t *arg)
{
	uint8_t b;
	unsigned ai, nb, k;
	uint64_t v;

	if (r->i >= r->n)
		return -1;
	b = r->p[r->i++];
	ai = b & 0x1Fu;
	*major = b >> 5;
	if (*major == 6)
		return -1;
	if (*major == 7) {
		if (ai < 20 || ai > 22)
			return -1;
		*arg = ai;
		return 0;
	}
	if (ai < 24) {
		*arg = ai;
		return 0;
	}
	if (ai > 27)
		return -1;
	nb = 1u << (ai - 24);	/* 24 -> 1, 25 -> 2, 26 -> 4, 27 -> 8 */
	if (r->n - r->i < nb)
		return -1;
	v = 0;
	for (k = 0; k < nb; k++)
		v = (v << 8) | r->p[r->i++];
	if ((ai == 24 && v < 24) || (ai == 25 && v < 0x100u) || (ai == 26 && v < 0x10000u) ||
	    (ai == 27 && v < 0x100000000ull))
		return -1;	/* no minimal: tiene otra codificacion mas corta */
	*arg = v;
	return 0;
}

static int rd_value(rd_t *r, int depth)
{
	unsigned major;
	uint64_t arg, k, last = 0;

	if (depth > MGMT_CBOR_DEPTH_MAX || ++r->items > MGMT_CBOR_ITEMS_MAX)
		return -1;
	if (rd_head(r, &major, &arg) < 0)
		return -1;
	switch (major) {
	case 0:
	case 1:
	case 7:
		return 0;
	case 2:
	case 3:
		if (arg > MGMT_CBOR_STR_MAX || r->n - r->i < arg)
			return -1;
		if (major == 3 && !utf8_valid(r->p + r->i, (size_t)arg))
			return -1;
		r->i += (size_t)arg;
		return 0;
	case 4:
		if (arg > MGMT_CBOR_COUNT_MAX)
			return -1;
		for (k = 0; k < arg; k++)
			if (rd_value(r, depth + 1) < 0)
				return -1;
		return 0;
	case 5:
		if (arg > MGMT_CBOR_COUNT_MAX)
			return -1;
		for (k = 0; k < arg; k++) {
			unsigned km;
			uint64_t key;

			if (++r->items > MGMT_CBOR_ITEMS_MAX)
				return -1;
			if (rd_head(r, &km, &key) < 0 || km != 0)
				return -1;	/* las claves son enteros sin signo */
			if (k > 0 && key <= last)
				return -1;	/* estrictamente crecientes: ordenadas Y sin repetir */
			last = key;
			if (rd_value(r, depth + 1) < 0)
				return -1;
		}
		return 0;
	}
	return -1;
}

int mgmt_cbor_validate(const uint8_t *p, size_t n)
{
	rd_t r = { p, n, 0, 0 };

	if (rd_value(&r, 0) < 0)
		return -1;
	return r.i == n ? 0 : -2;	/* bytes sobrantes */
}

/* ── CBOR: navegacion sobre valores ya validados (pero igual acotada) ───────────────────────────────────────────── */

int mgmt_span_kind(mgmt_span_t v, enum mgmt_cb_kind *kind, uint64_t *arg, mgmt_span_t *payload)
{
	rd_t r = { v.p, v.n, 0, 0 };
	unsigned major;
	uint64_t a;

	if (rd_head(&r, &major, &a) < 0)
		return -1;
	*arg = a;
	if (payload) {
		payload->p = 0;
		payload->n = 0;
	}
	switch (major) {
	case 0: *kind = MGMT_CB_UINT; break;
	case 1: *kind = MGMT_CB_NINT; break;
	case 2:
	case 3:
		if (a > MGMT_CBOR_STR_MAX || r.n - r.i < a)
			return -1;
		*kind = major == 2 ? MGMT_CB_BYTES : MGMT_CB_TEXT;
		if (payload) {
			payload->p = r.p + r.i;
			payload->n = (size_t)a;
		}
		break;
	case 4: *kind = MGMT_CB_ARRAY; break;
	case 5: *kind = MGMT_CB_MAP; break;
	case 7: *kind = a == 20 ? MGMT_CB_FALSE : a == 21 ? MGMT_CB_TRUE : MGMT_CB_NULL; break;
	default: return -1;
	}
	return 0;
}

int mgmt_map_get(mgmt_span_t m, uint64_t key, mgmt_span_t *val)
{
	rd_t r = { m.p, m.n, 0, 0 };
	unsigned major;
	uint64_t count, k;

	if (rd_head(&r, &major, &count) < 0 || major != 5 || count > MGMT_CBOR_COUNT_MAX)
		return -1;
	for (k = 0; k < count; k++) {
		unsigned km;
		uint64_t kk;
		size_t start;

		if (rd_head(&r, &km, &kk) < 0 || km != 0)
			return -1;
		start = r.i;
		if (rd_value(&r, 1) < 0)
			return -1;
		if (kk == key) {
			val->p = r.p + start;
			val->n = r.i - start;
			return 1;
		}
		if (kk > key)
			return 0;	/* ordenadas: ya se paso */
	}
	return 0;
}

int mgmt_get_uint(mgmt_span_t v, uint64_t *out)
{
	enum mgmt_cb_kind kind;
	mgmt_span_t pl;

	if (mgmt_span_kind(v, &kind, out, &pl) < 0 || kind != MGMT_CB_UINT)
		return -1;
	return 0;
}

int mgmt_get_text(mgmt_span_t v, const char **s, size_t *n)
{
	enum mgmt_cb_kind kind;
	uint64_t a;
	mgmt_span_t pl;

	if (mgmt_span_kind(v, &kind, &a, &pl) < 0 || kind != MGMT_CB_TEXT)
		return -1;
	*s = (const char *)pl.p;
	*n = pl.n;
	return 0;
}

int mgmt_array_at(mgmt_span_t a, size_t idx, mgmt_span_t *elem)
{
	rd_t r = { a.p, a.n, 0, 0 };
	unsigned major;
	uint64_t count, k;

	if (rd_head(&r, &major, &count) < 0 || major != 4 || count > MGMT_CBOR_COUNT_MAX || idx >= count)
		return -1;
	for (k = 0; k <= idx; k++) {
		size_t start = r.i;

		if (rd_value(&r, 1) < 0)
			return -1;
		if (k == idx) {
			elem->p = r.p + start;
			elem->n = r.i - start;
			return 0;
		}
	}
	return -1;
}

/* ── CBOR: escritor ────────────────────────────────────────────────────────────────────────────────────────────── */

void mgmt_cw_init(mgmt_cw_t *w, uint8_t *buf, size_t cap)
{
	w->buf = buf;
	w->cap = cap;
	w->len = 0;
	w->overflow = 0;
}

static void cw_byte(mgmt_cw_t *w, uint8_t b)
{
	if (w->len < w->cap)
		w->buf[w->len] = b;
	else
		w->overflow = 1;
	w->len++;
}

/* Cabecera en su forma mas corta -- que es la unica que el lector acepta. */
static void cw_head(mgmt_cw_t *w, unsigned major, uint64_t v)
{
	uint8_t m = (uint8_t)(major << 5);
	int nb, k;

	if (v < 24) {
		cw_byte(w, m | (uint8_t)v);
		return;
	}
	nb = v < 0x100u ? 1 : v < 0x10000u ? 2 : v < 0x100000000ull ? 4 : 8;
	cw_byte(w, m | (uint8_t)(24 + (nb == 1 ? 0 : nb == 2 ? 1 : nb == 4 ? 2 : 3)));
	for (k = nb - 1; k >= 0; k--)
		cw_byte(w, (uint8_t)(v >> (8 * k)));
}

void mgmt_cw_uint(mgmt_cw_t *w, uint64_t v) { cw_head(w, 0, v); }
void mgmt_cw_nint(mgmt_cw_t *w, uint64_t v) { cw_head(w, 1, v); }
void mgmt_cw_array(mgmt_cw_t *w, size_t count) { cw_head(w, 4, count); }
void mgmt_cw_map(mgmt_cw_t *w, size_t count) { cw_head(w, 5, count); }
void mgmt_cw_bool(mgmt_cw_t *w, int v) { cw_byte(w, v ? 0xF5 : 0xF4); }
void mgmt_cw_null(mgmt_cw_t *w) { cw_byte(w, 0xF6); }

void mgmt_cw_raw(mgmt_cw_t *w, const uint8_t *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		cw_byte(w, p[i]);
}

void mgmt_cw_bytes(mgmt_cw_t *w, const uint8_t *p, size_t n)
{
	size_t i;

	if (n > MGMT_CBOR_STR_MAX) {
		w->overflow = 1;	/* el lector lo rechazaria: mejor fallar aca que mandar un mensaje que no se puede leer */
		return;
	}
	cw_head(w, 2, n);
	for (i = 0; i < n; i++)
		cw_byte(w, p[i]);
}

/* Texto.  Lo que se escribe es SIEMPRE UTF-8 valido, sea cual sea la entrada: los nombres de proceso, de archivo y de
 * sesion los elige el atacante, y un solo byte invalido haria que el decodificador estricto del otro lado rechace la
 * respuesta ENTERA -- o sea que un nombre hostil dejaria ciega la vista del operador.  Cada secuencia mal formada se
 * reemplaza por U+FFFD; los controles C0 (salvo tab y salto de linea), DEL y los C1 por '?'; y se trunca en un limite de
 * caracter al llegar a MGMT_CBOR_STR_MAX.  Es lossy a proposito: se pierde el valor del byte, no la respuesta. */
void mgmt_cw_text(mgmt_cw_t *w, const char *s, size_t n)
{
	const uint8_t *u = (const uint8_t *)s;
	size_t i, outn = 0, cut = n;

	/* pasada 1: largo de la salida y hasta donde se llega sin pasar el tope */
	for (i = 0; i < n;) {
		size_t l = u8_seq(u, i, n), o;

		if (!l) {
			o = 3;
			l = 1;
		} else if (l == 1) {
			o = 1;
		} else if (l == 2 && u[i] == 0xC2 && u[i + 1] >= 0x80 && u[i + 1] <= 0x9F) {
			o = 1;	/* U+0080..U+009F (C1): '?' */
		} else {
			o = l;
		}
		if (outn + o > MGMT_CBOR_STR_MAX) {
			cut = i;
			break;
		}
		outn += o;
		i += l;
	}
	cw_head(w, 3, outn);
	/* pasada 2: escribir lo mismo que se conto */
	for (i = 0; i < cut;) {
		size_t l = u8_seq(u, i, n), k;

		if (!l) {
			cw_byte(w, 0xEF); cw_byte(w, 0xBF); cw_byte(w, 0xBD);
			i += 1;
		} else if (l == 1) {
			uint8_t c = u[i];

			cw_byte(w, (c < 0x20 && c != '\t' && c != '\n') || c == 0x7F ? '?' : c);
			i += 1;
		} else if (l == 2 && u[i] == 0xC2 && u[i + 1] >= 0x80 && u[i + 1] <= 0x9F) {
			cw_byte(w, '?');
			i += 2;
		} else {
			for (k = 0; k < l; k++)
				cw_byte(w, u[i + k]);
			i += l;
		}
	}
}

void mgmt_cw_cstr(mgmt_cw_t *w, const char *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	mgmt_cw_text(w, s, n);
}

/* ── mensaje ───────────────────────────────────────────────────────────────────────────────────────────────────── */

void mgmt_msg_begin(mgmt_cw_t *w, uint64_t ver, enum mgmt_type type, uint64_t id, uint32_t op, uint32_t status, int has_body)
{
	int has_op = type == MGMT_T_REQ || type == MGMT_T_RSP;
	int has_st = type == MGMT_T_RSP || type == MGMT_T_ERR;

	mgmt_cw_map(w, 3 + (size_t)has_op + (size_t)has_st + (size_t)(has_body != 0));
	mgmt_cw_uint(w, MGMT_K_VER);
	mgmt_cw_uint(w, ver);
	mgmt_cw_uint(w, MGMT_K_TYPE);
	mgmt_cw_uint(w, type);
	mgmt_cw_uint(w, MGMT_K_ID);
	mgmt_cw_uint(w, id);
	if (has_op) {
		mgmt_cw_uint(w, MGMT_K_OP);
		mgmt_cw_uint(w, op);
	}
	if (has_st) {
		mgmt_cw_uint(w, MGMT_K_STATUS);
		mgmt_cw_uint(w, status);
	}
	if (has_body)
		mgmt_cw_uint(w, MGMT_K_BODY);	/* el llamador escribe a continuacion el valor del body */
}

int mgmt_msg_parse(const uint8_t *payload, size_t n, mgmt_msg_t *m)
{
	mgmt_span_t top = { payload, n }, v;
	uint64_t *dst[5];
	uint64_t k, count;
	unsigned seen = 0, major;
	rd_t r;

	m->ver = m->type = m->id = m->op = m->status = 0;
	m->has_op = m->has_status = m->has_body = 0;
	m->body.p = 0;
	m->body.n = 0;
	if (mgmt_cbor_validate(payload, n) < 0)
		return -1;
	/* No hay claves desconocidas: se recorre el mapa entero y cualquier clave fuera de 0..5 lo invalida. */
	r.p = payload; r.n = n; r.i = 0; r.items = 0;
	if (rd_head(&r, &major, &count) < 0 || major != 5)
		return -2;
	for (k = 0; k < count; k++) {
		unsigned km;
		uint64_t key;

		if (rd_head(&r, &km, &key) < 0)
			return -1;
		if (key > MGMT_K_BODY)
			return -3;
		if (rd_value(&r, 1) < 0)
			return -1;
		seen |= 1u << key;
	}
	dst[MGMT_K_VER] = &m->ver;
	dst[MGMT_K_TYPE] = &m->type;
	dst[MGMT_K_ID] = &m->id;
	dst[MGMT_K_OP] = &m->op;
	dst[MGMT_K_STATUS] = &m->status;
	for (k = 0; k <= MGMT_K_STATUS; k++) {
		if (!(seen & (1u << k)))
			continue;
		if (mgmt_map_get(top, k, &v) != 1 || mgmt_get_uint(v, dst[k]) < 0)
			return -4;	/* ver, type, id, op y status son enteros */
	}
	if (seen & (1u << MGMT_K_BODY)) {
		if (mgmt_map_get(top, MGMT_K_BODY, &m->body) != 1)
			return -4;
		m->has_body = 1;
	}
	m->has_op = !!(seen & (1u << MGMT_K_OP));
	m->has_status = !!(seen & (1u << MGMT_K_STATUS));
	if (!(seen & (1u << MGMT_K_VER)) || !(seen & (1u << MGMT_K_TYPE)) || !(seen & (1u << MGMT_K_ID)))
		return -5;
	if (m->ver < 1 || m->ver > 0xFFFF || m->op > 0xFFFF || m->status > 0xFFFF)
		return -5;
	/* La forma de cada tipo: las claves obligatorias, las opcionales, y NINGUNA mas. */
	switch (m->type) {
	case MGMT_T_HELLO:
	case MGMT_T_HELLO_ACK:
		return (m->has_body && !m->has_op && !m->has_status) ? 0 : -6;
	case MGMT_T_REQ:
		return (m->has_op && !m->has_status) ? 0 : -6;
	case MGMT_T_RSP:
		return (m->has_op && m->has_status) ? 0 : -6;
	case MGMT_T_ERR:
		return (!m->has_op && m->has_status) ? 0 : -6;
	}
	return -7;
}
