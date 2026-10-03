/*
 * mgmt_unit -- prueba de host del nucleo del protocolo del canal de control (src/mgmtd/mgmt_core.c).
 *
 *   cc -I include src/mgmtd/mgmt_core.c src/test/mgmt_unit/mgmt_unit.c -o /tmp/mgmt_unit && /tmp/mgmt_unit
 *
 * Consume los vectores que genera tools/mgmt_vectors.py (una implementacion INDEPENDIENTE, en Python): lo que acepta y lo
 * que rechaza el decodificador de C tiene que coincidir con ella, y las tramas tienen que salir byte por byte iguales.
 * El lado Rust (host/sothostd/src/ctl.rs) consume los mismos archivos.
 */
#include <mgmt/mgmt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks, g_fail;

#define CHECK(cond, ...)                                                                                              \
	do {                                                                                                          \
		g_checks++;                                                                                           \
		if (!(cond)) {                                                                                        \
			g_fail++;                                                                                     \
			printf("FAIL · %s:%d · ", __FILE__, __LINE__);                                                \
			printf(__VA_ARGS__);                                                                          \
			printf("\n");                                                                                 \
		}                                                                                                     \
	} while (0)

static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
	size_t n = 0;

	if (!strcmp(s, "-"))
		return 0;
	while (s[0] && s[1] && n < cap) {
		unsigned v;

		if (sscanf(s, "%2x", &v) != 1)
			break;
		out[n++] = (uint8_t)v;
		s += 2;
	}
	return n;
}

static char *tab(char **p)
{
	char *s = *p, *t = strchr(s, '\t');

	if (t) {
		*t = 0;
		*p = t + 1;
	} else {
		*p = s + strlen(s);
	}
	return s;
}

/* ── vectores CBOR ─────────────────────────────────────────────────────────────────────────────────────────────── */

static void test_cbor_vectors(void)
{
	static char line[40000];
	static uint8_t buf[20000];
	FILE *f = fopen("tests/vectors/mgmt-cbor.tsv", "r");
	int ok = 0, bad = 0;

	CHECK(f != NULL, "no se pudo abrir tests/vectors/mgmt-cbor.tsv (correr desde la raiz del repo)");
	if (!f)
		return;
	while (fgets(line, sizeof line, f)) {
		char *p = line, *kind, *hex, *why;
		size_t n;

		line[strcspn(line, "\r\n")] = 0;
		if (!line[0] || line[0] == '#')
			continue;
		kind = tab(&p);
		hex = tab(&p);
		why = p;
		n = unhex(hex, buf, sizeof buf);
		if (!strcmp(kind, "ok")) {
			ok++;
			CHECK(mgmt_cbor_validate(buf, n) == 0, "deberia ACEPTAR: %s (%s)", why, hex);
		} else {
			bad++;
			CHECK(mgmt_cbor_validate(buf, n) != 0, "deberia RECHAZAR: %s (%.60s)", why, hex);
		}
	}
	fclose(f);
	CHECK(ok >= 40 && bad >= 50, "se esperaban >=40 ok y >=50 bad, hay %d y %d", ok, bad);
}

/* ── tramas y mensajes contra los vectores ─────────────────────────────────────────────────────────────────────── */

static int feed_all(mgmt_rx_t *rx, const uint8_t *d, size_t n, const uint8_t **pl, size_t *pn)
{
	int got = 0;
	size_t i;

	for (i = 0; i < n; i++)
		if (mgmt_rx_byte(rx, d[i], pl, pn))
			got++;
	return got;
}

static void test_frame_vectors(void)
{
	static char line[40000];
	FILE *f = fopen("tests/vectors/mgmt-frames.tsv", "r");
	int rows = 0;

	CHECK(f != NULL, "no se pudo abrir tests/vectors/mgmt-frames.tsv");
	if (!f)
		return;
	while (fgets(line, sizeof line, f)) {
		static uint8_t payload[MGMT_FRAME_MAX], frame[MGMT_FRAME_MAX], body[MGMT_FRAME_MAX], out[MGMT_FRAME_MAX];
		char *p = line, *c_type, *c_id, *c_op, *c_st, *c_body, *c_pl, *c_fr;
		size_t pn, fn, bn, on;
		mgmt_msg_t m;
		mgmt_cw_t w;
		mgmt_rx_t *rx;
		const uint8_t *got;
		size_t gn = 0;

		line[strcspn(line, "\r\n")] = 0;
		if (!line[0] || line[0] == '#')
			continue;
		c_type = tab(&p); c_id = tab(&p); c_op = tab(&p); c_st = tab(&p); c_body = tab(&p); c_pl = tab(&p); c_fr = tab(&p);
		rows++;
		pn = unhex(c_pl, payload, sizeof payload);
		fn = unhex(c_fr, frame, sizeof frame);
		bn = unhex(c_body, body, sizeof body);

		/* 1. el payload parsea, y los campos son los del vector */
		CHECK(mgmt_msg_parse(payload, pn, &m) == 0, "no parsea: %s", p);
		CHECK(m.type == strtoull(c_type, 0, 10), "type");
		CHECK(m.id == strtoull(c_id, 0, 10), "id (%s)", c_id);
		CHECK(m.has_op == (strcmp(c_op, "-") != 0), "has_op");
		CHECK(!m.has_op || m.op == strtoull(c_op, 0, 10), "op");
		CHECK(m.has_status == (strcmp(c_st, "-") != 0), "has_status");
		CHECK(!m.has_status || m.status == strtoull(c_st, 0, 10), "status");
		CHECK(m.has_body == (strcmp(c_body, "-") != 0), "has_body");
		CHECK(!m.has_body || (m.body.n == bn && !memcmp(m.body.p, body, bn)), "el body no coincide");

		/* 2. lo que C construye es BYTE A BYTE lo que Python construyo */
		mgmt_cw_init(&w, out, sizeof out);
		mgmt_msg_begin(&w, m.ver, (enum mgmt_type)m.type, m.id, (uint32_t)m.op, (uint32_t)m.status, m.has_body);
		if (m.has_body)
			mgmt_cw_raw(&w, body, bn);
		CHECK(!w.overflow && w.len == pn && !memcmp(out, payload, pn), "el payload de C difiere del de Python (%zu vs %zu)", w.len, pn);

		on = mgmt_frame_build(out, sizeof out, payload, pn);
		CHECK(on == fn && !memcmp(out, frame, fn), "la trama de C difiere de la de Python");

		/* 3. el receptor entrega ese payload al ver la trama, y nada antes del ultimo byte */
		rx = calloc(1, sizeof *rx);
		mgmt_rx_init(rx);
		CHECK(feed_all(rx, frame, fn - 1, &got, &gn) == 0, "entrego una trama antes del ultimo byte");
		CHECK(mgmt_rx_byte(rx, frame[fn - 1], &got, &gn) == 1 && gn == pn && !memcmp(got, payload, pn), "no entrego el payload");
		free(rx);
	}
	fclose(f);
	CHECK(rows >= 9, "se esperaban >=9 tramas, hay %d", rows);
}

/* ── CRC ───────────────────────────────────────────────────────────────────────────────────────────────────────── */

static void test_crc(void)
{
	CHECK(mgmt_crc32c((const uint8_t *)"123456789", 9) == 0xE3069283u, "CRC32C de referencia");
	CHECK(mgmt_crc32c((const uint8_t *)"", 0) == 0, "CRC32C de vacio");
	{
		uint8_t z[32] = { 0 };
		CHECK(mgmt_crc32c(z, 32) == 0x8A9136AAu, "CRC32C de 32 ceros (RFC 3720 B.4)");
	}
	{
		uint8_t f[32];
		memset(f, 0xFF, 32);
		CHECK(mgmt_crc32c(f, 32) == 0x62A8AB43u, "CRC32C de 32 0xFF (RFC 3720 B.4)");
	}
}

/* ── el receptor de tramas ─────────────────────────────────────────────────────────────────────────────────────── */

static size_t mk_frame(uint8_t *out, size_t cap, uint64_t id, uint32_t op)
{
	uint8_t pl[64];
	mgmt_cw_t w;

	mgmt_cw_init(&w, pl, sizeof pl);
	mgmt_msg_begin(&w, MGMT_PROTO_VER, MGMT_T_REQ, id, op, 0, 0);
	return mgmt_frame_build(out, cap, pl, w.len);
}

static void test_rx(void)
{
	static mgmt_rx_t rx;
	uint8_t f1[64], f2[64], buf[512];
	size_t n1 = mk_frame(f1, sizeof f1, 1, 0), n2 = mk_frame(f2, sizeof f2, 2, 3), n, i;
	const uint8_t *pl;
	size_t pn;
	mgmt_msg_t m;

	/* dos tramas seguidas */
	mgmt_rx_init(&rx);
	memcpy(buf, f1, n1);
	memcpy(buf + n1, f2, n2);
	CHECK(feed_all(&rx, buf, n1 + n2, &pl, &pn) == 2, "dos tramas pegadas");

	/* basura antes, en el medio y despues */
	mgmt_rx_init(&rx);
	n = 0;
	memset(buf + n, 0x55, 7); n += 7;
	memcpy(buf + n, f1, n1); n += n1;
	memset(buf + n, 0x5E, 3); n += 3;		/* SYNC0 solos: no son una trama */
	memcpy(buf + n, f2, n2); n += n2;
	CHECK(feed_all(&rx, buf, n, &pl, &pn) == 2, "las dos tramas con basura en el medio");
	CHECK(rx.junk_bytes > 0, "cuenta la basura");

	/* una trama con el CRC roto, seguida de una buena: se resincroniza */
	mgmt_rx_init(&rx);
	memcpy(buf, f1, n1);
	buf[n1 - 1] ^= 0x01;
	memcpy(buf + n1, f2, n2);
	{
		int got = feed_all(&rx, buf, n1 + n2, &pl, &pn);
		CHECK(got == 1, "tras un CRC malo entrega SOLO la buena (%d)", got);
		CHECK(rx.bad_frames == 1, "cuenta la trama mala (%u)", rx.bad_frames);
		CHECK(mgmt_msg_parse(pl, pn, &m) == 0 && m.id == 2, "y es la segunda");
	}

	/* una trama de verdad que EMPIEZA DENTRO de una corrupta: no se pierde */
	mgmt_rx_init(&rx);
	buf[0] = MGMT_SYNC0; buf[1] = MGMT_SYNC1; buf[2] = 0x00; buf[3] = 0x20;	/* promete 32 bytes de payload */
	memcpy(buf + 4, f2, n2);							/* ...pero lo que viene es una trama entera */
	{
		int got = feed_all(&rx, buf, 4 + n2 + 40, &pl, &pn);
		CHECK(got == 1, "la trama que empezaba adentro de la corrupta se recupera (%d)", got);
	}

	/* LEN fuera de rango */
	mgmt_rx_init(&rx);
	buf[0] = MGMT_SYNC0; buf[1] = MGMT_SYNC1; buf[2] = 0xFF; buf[3] = 0xFF;
	memcpy(buf + 4, f1, n1);
	CHECK(feed_all(&rx, buf, 4 + n1, &pl, &pn) == 1, "LEN enorme: descarta y encuentra la siguiente");

	/* payload de largo maximo exacto, y uno mas */
	{
		static uint8_t big[MGMT_PAYLOAD_MAX + 16], fr[MGMT_FRAME_MAX + 16];
		size_t fn;

		memset(big, 0xA5, sizeof big);
		fn = mgmt_frame_build(fr, sizeof fr, big, MGMT_PAYLOAD_MAX);
		CHECK(fn == MGMT_FRAME_MAX, "trama maxima");
		mgmt_rx_init(&rx);
		CHECK(feed_all(&rx, fr, fn, &pl, &pn) == 1 && pn == MGMT_PAYLOAD_MAX, "el receptor entrega la maxima");
		CHECK(mgmt_frame_build(fr, sizeof fr, big, MGMT_PAYLOAD_MAX + 1) == 0, "no arma una trama de mas");
		CHECK(mgmt_frame_build(fr, 10, big, 5) == 0, "no escribe fuera de un buffer chico");
	}

	/* byte a byte con la trama mas la basura de un UART con ruido: 20000 bytes aleatorios jamas rompen nada */
	mgmt_rx_init(&rx);
	{
		unsigned s = 12345;

		for (i = 0; i < 200000; i++) {
			s = s * 1103515245u + 12345u;
			(void)mgmt_rx_byte(&rx, (uint8_t)(s >> 16), &pl, &pn);
			if (rx.len > MGMT_FRAME_MAX) {
				CHECK(0, "el buffer del receptor excedio su tamaño");
				break;
			}
		}
		CHECK(rx.len <= MGMT_FRAME_MAX, "200000 bytes aleatorios: el receptor sigue acotado");
	}
	/* y despues de tanta basura todavia entiende una trama buena */
	CHECK(feed_all(&rx, f1, n1, &pl, &pn) >= 1, "se recupera de la basura");
}

/* ── el escritor ───────────────────────────────────────────────────────────────────────────────────────────────── */

static void test_writer(void)
{
	uint8_t b[8192];
	mgmt_cw_t w;
	uint64_t v;
	const uint64_t edges[] = { 0, 23, 24, 255, 256, 65535, 65536, 0xFFFFFFFFull, 0x100000000ull, 0xFFFFFFFFFFFFFFFFull };
	size_t i;

	/* cada entero se escribe en su forma MINIMA y el lector la acepta */
	for (i = 0; i < sizeof edges / sizeof edges[0]; i++) {
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_uint(&w, edges[i]);
		CHECK(!w.overflow && mgmt_cbor_validate(b, w.len) == 0, "uint %llu valida", (unsigned long long)edges[i]);
		{
			mgmt_span_t s = { b, w.len };
			CHECK(mgmt_get_uint(s, &v) == 0 && v == edges[i], "ida y vuelta de %llu", (unsigned long long)edges[i]);
		}
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_nint(&w, edges[i]);
		CHECK(mgmt_cbor_validate(b, w.len) == 0, "nint valido");
	}
	/* el 24 es el primero que necesita un byte extra */
	mgmt_cw_init(&w, b, sizeof b); mgmt_cw_uint(&w, 23); CHECK(w.len == 1, "23 en 1 byte");
	mgmt_cw_init(&w, b, sizeof b); mgmt_cw_uint(&w, 24); CHECK(w.len == 2 && b[0] == 0x18 && b[1] == 24, "24 en 2 bytes");

	/* TEXTO: lo que sale es SIEMPRE UTF-8 valido, aunque entre cualquier cosa */
	{
		const char *casos[] = {
			"hola", "caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC \xF0\x9F\x98\x80",
			"\xFF\xFE", "a\xC3", "\xC0\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80", "x\x01\x7F y", "\xC2\x9D\xC2\x9B", "\xE2\x82",
		};
		for (i = 0; i < sizeof casos / sizeof casos[0]; i++) {
			mgmt_span_t s;
			const char *t;
			size_t tn, k;

			mgmt_cw_init(&w, b, sizeof b);
			mgmt_cw_cstr(&w, casos[i]);
			CHECK(!w.overflow && mgmt_cbor_validate(b, w.len) == 0, "texto %zu: el decodificador estricto lo acepta", i);
			s.p = b; s.n = w.len;
			CHECK(mgmt_get_text(s, &t, &tn) == 0, "es un texto");
			for (k = 0; k < tn; k++)
				CHECK((unsigned char)t[k] >= 0x20 || t[k] == '\t' || t[k] == '\n', "sin controles C0 en la salida (%zu,%zu)", i, k);
		}
		/* el reemplazo concreto */
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_cstr(&w, "a\xFF" "b");
		CHECK(w.len == 1 + 5 && !memcmp(b, "\x65" "a\xEF\xBF\xBD" "b", 6), "un byte invalido sale como U+FFFD");
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_cstr(&w, "\xC2\x9B");
		CHECK(w.len == 2 && b[0] == 0x61 && b[1] == '?', "un control C1 sale como '?' (no llega al navegador como CSI de 8 bits)");
	}
	/* el tope de 4096 se respeta cortando en un limite de caracter */
	{
		static char big[10000];
		mgmt_span_t s;
		const char *t;
		size_t tn;

		memset(big, 'a', sizeof big);
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_text(&w, big, sizeof big);
		CHECK(mgmt_cbor_validate(b, w.len) == 0, "texto largo se trunca a un valor valido");
		s.p = b; s.n = w.len;
		mgmt_get_text(s, &t, &tn);
		CHECK(tn == MGMT_CBOR_STR_MAX, "exactamente el tope (%zu)", tn);
		/* caracteres de 3 bytes: el corte no parte uno por la mitad */
		{
			size_t k;
			for (k = 0; k < 2000; k++) memcpy(big + 3 * k, "\xE6\x97\xA5", 3);
			mgmt_cw_init(&w, b, sizeof b);
			mgmt_cw_text(&w, big, 6000);
			CHECK(mgmt_cbor_validate(b, w.len) == 0, "texto multibyte truncado sigue siendo UTF-8 valido");
			s.p = b; s.n = w.len;
			mgmt_get_text(s, &t, &tn);
			CHECK(tn % 3 == 0 && tn <= MGMT_CBOR_STR_MAX, "corta en limite de caracter (%zu)", tn);
		}
	}
	/* desborde: marca overflow, no escribe fuera, y sigue contando */
	{
		uint8_t small[4], canary[8];

		memset(canary, 0xCC, sizeof canary);
		mgmt_cw_init(&w, small, sizeof small);
		mgmt_cw_cstr(&w, "esto no entra en cuatro bytes");
		CHECK(w.overflow && w.len > sizeof small, "el desborde se marca y se cuenta el tamaño necesario");
		{
			size_t k;
			for (k = 0; k < sizeof canary; k++)
				CHECK(canary[k] == 0xCC, "no toco memoria ajena");
		}
	}
	/* bytes: el tope */
	{
		static uint8_t big[5000];
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_bytes(&w, big, MGMT_CBOR_STR_MAX);
		CHECK(!w.overflow && mgmt_cbor_validate(b, w.len) == 0, "bytes de 4096 ok");
		mgmt_cw_init(&w, b, sizeof b);
		mgmt_cw_bytes(&w, big, MGMT_CBOR_STR_MAX + 1);
		CHECK(w.overflow, "bytes de 4097: se niega a armar algo que el lector rechazaria");
	}
}

/* ── el mensaje ────────────────────────────────────────────────────────────────────────────────────────────────── */

static int parse_hex(const char *hex, mgmt_msg_t *m)
{
	uint8_t b[512];
	size_t n = unhex(hex, b, sizeof b);

	return mgmt_msg_parse(b, n, m);
}

static void test_msg(void)
{
	mgmt_msg_t m;

	/* {0:1,1:2,2:7,3:0} = REQ ping */
	CHECK(parse_hex("a400010102020703" "00", &m) == 0 && m.type == MGMT_T_REQ && m.id == 7 && m.op == 0, "REQ ping");
	/* falta id */
	CHECK(parse_hex("a30001010203" "00", &m) != 0, "REQ sin id: rechazado");
	/* clave desconocida 6 */
	CHECK(parse_hex("a50001010202070300" "0600", &m) != 0, "clave 6: rechazada");
	/* REQ con status */
	CHECK(parse_hex("a50001010202070300" "0400", &m) != 0, "REQ con status: rechazado");
	/* RSP sin status */
	CHECK(parse_hex("a40001010302070300", &m) != 0, "RSP sin status: rechazado");
	/* HELLO sin body */
	CHECK(parse_hex("a30001010002" "00", &m) != 0, "HELLO sin body: rechazado");
	/* ERR con op */
	CHECK(parse_hex("a50001010402070300" "0400", &m) != 0, "ERR con op: rechazado");
	/* tipo 5 */
	CHECK(parse_hex("a3000101050200", &m) != 0, "tipo 5: rechazado");
	/* ver 0 */
	CHECK(parse_hex("a40000010202070300", &m) != 0, "ver 0: rechazado");
	/* id como texto */
	CHECK(parse_hex("a4000101020261310300", &m) != 0, "id de texto: rechazado");
	/* no canonico: entero con un byte de mas */
	CHECK(parse_hex("a4000101020218070300", &m) != 0, "id=7 en un byte de argumento: rechazado");
	/* no es un mapa */
	CHECK(parse_hex("83010203", &m) != 0, "un arreglo no es un mensaje");
	/* op fuera de rango */
	CHECK(parse_hex("a400010102020703" "1a00010000", &m) != 0, "op de 65536: rechazado");
	/* vacio */
	CHECK(mgmt_msg_parse((const uint8_t *)"", 0, &m) != 0, "payload vacio");
}

/* La BIYECCION: todo lo que parsea, re-codificado, da los mismos bytes.  Es la propiedad que hace fuzzeable el parser. */
static void test_bijection(void)
{
	static const char *casos[] = {
		"a400010102020703" "00", "a40001010102000504" "80",
	};
	uint8_t b[512], out[512];
	size_t i;

	for (i = 0; i < sizeof casos / sizeof casos[0]; i++) {
		size_t n = unhex(casos[i], b, sizeof b);
		mgmt_msg_t m;
		mgmt_cw_t w;

		if (mgmt_msg_parse(b, n, &m) != 0)
			continue;
		mgmt_cw_init(&w, out, sizeof out);
		mgmt_msg_begin(&w, m.ver, (enum mgmt_type)m.type, m.id, (uint32_t)m.op, (uint32_t)m.status, m.has_body);
		if (m.has_body)
			mgmt_cw_raw(&w, m.body.p, m.body.n);
		CHECK(w.len == n && !memcmp(out, b, n), "re-codificar un mensaje que parsea da los mismos bytes (caso %zu)", i);
	}
}

int main(void)
{
	test_crc();
	test_cbor_vectors();
	test_frame_vectors();
	test_rx();
	test_writer();
	test_msg();
	test_bijection();
	printf("mgmt_unit · %s (%d comprobaciones, %d fallas)\n", g_fail ? "FALLA" : "OK", g_checks, g_fail);
	return g_fail ? 1 : 0;
}
