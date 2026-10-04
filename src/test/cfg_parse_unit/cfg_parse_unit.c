/*
 * cfg_parse_unit -- src/mgmtd/cfg_parse.c: de CBOR a las palabras del cable.  Lo que se prueba es la FORMA que se acepta (y que todo lo demas se rechaza SIN dejar basura en la salida):
 * un campo desconocido, un tipo equivocado, 0 o mas de CW_MAX_ITEMS cambios, flags con bits que no existen.  El fuzzer (fuzz_cfg_parse.c) cubre el resto.
 *
 *   clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/mgmtd \
 *       src/mgmtd/mgmt_core.c src/mgmtd/cfg_parse.c src/test/cfg_parse_unit/cfg_parse_unit.c -o /tmp/cfg_parse_unit
 */
#include <stdio.h>
#include <string.h>
#include "cfg_parse.h"

static int g_n, g_fail;
#define CHECK(c) do { ++g_n; if (!(c)) { ++g_fail; printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

static uint8_t g_buf[512];
static mgmt_cw_t g_w;
static void begin(void) { mgmt_cw_init(&g_w, g_buf, sizeof g_buf); }
static mgmt_span_t done(void)
{
	mgmt_span_t s = { g_buf, g_w.len };
	/* lo que llega a cfg_parse ya paso por la validacion canonica (mgmt_msg_parse): la prueba tambien lo exige, para no probar entradas que nunca llegan */
	if (mgmt_cbor_validate(g_buf, g_w.len) != 0) { printf("FAIL el caso de prueba no es CBOR canonico\n"); ++g_fail; }
	return s;
}
static void kv(uint64_t k, uint64_t v) { mgmt_cw_uint(&g_w, k); mgmt_cw_uint(&g_w, v); }

/* un item {0 param, 1 key, 2 value, 3 expect?} */
static void item(uint64_t param, int has_key, uint64_t key, uint64_t value, int has_exp, uint64_t exp)
{
	mgmt_cw_map(&g_w, 2 + (has_key ? 1 : 0) + (has_exp ? 1 : 0));
	kv(0, param);
	if (has_key) kv(1, key);
	kv(2, value);
	if (has_exp) kv(3, exp);
}

static void prepare_head(int has_flags, uint64_t flags, int has_ttl, uint64_t ttl, uint64_t n)
{
	mgmt_cw_map(&g_w, 1 + (has_flags ? 1 : 0) + (has_ttl ? 1 : 0));
	if (has_flags) kv(0, flags);
	if (has_ttl) kv(1, ttl);
	mgmt_cw_uint(&g_w, 2);
	mgmt_cw_array(&g_w, n);
}

int main(void)
{
	cfg_words_t o;
	mgmt_span_t s;

	puts("== cfg_parse_prepare: lo valido ==");
	begin(); prepare_head(1, 1, 1, 2000, 2); item(1, 0, 0, 3, 0, 0); item(2, 1, 7, 9, 1, 4); s = done();
	CHECK(cfg_parse_prepare(s, &o) == 0);
	CHECK(o.len == CW_PREP_ITEMS + 2 * CW_PREP_ITEM_WORDS);
	CHECK(o.w[CW_PREP_FLAGS] == 1 && o.w[CW_PREP_TTL] == 2000 && o.w[CW_PREP_N] == 2);
	CHECK(o.w[3] == 1 && o.w[4] == 0 && o.w[5] == 3 && o.w[6] == 0 && o.w[7] == 0);			/* item 0: sin key ni expect */
	CHECK(o.w[8] == 2 && o.w[9] == 7 && o.w[10] == 9 && o.w[11] == 1 && o.w[12] == 4);			/* item 1: con key y expect */

	begin(); prepare_head(0, 0, 0, 0, 1); item(5, 0, 0, 0, 0, 0); s = done();				/* sin flags ni ttl: 0 y 0 */
	CHECK(cfg_parse_prepare(s, &o) == 0 && o.w[CW_PREP_FLAGS] == 0 && o.w[CW_PREP_TTL] == 0 && o.len == CW_PREP_ITEMS + CW_PREP_ITEM_WORDS);

	begin(); prepare_head(0, 0, 0, 0, CW_MAX_ITEMS);							/* el maximo exacto */
	for (unsigned i = 0; i < CW_MAX_ITEMS; ++i) item(i, 0, 0, i, 0, 0);
	s = done();
	CHECK(cfg_parse_prepare(s, &o) == 0 && o.w[CW_PREP_N] == CW_MAX_ITEMS && o.len == CFG_PARSE_MAX_WORDS);

	begin(); prepare_head(0, 0, 0, 0, 1); item(1, 0, 0, UINT64_MAX, 1, UINT64_MAX); s = done();		/* 64 bits completos */
	CHECK(cfg_parse_prepare(s, &o) == 0 && o.w[5] == UINT64_MAX && o.w[7] == UINT64_MAX);

	puts("== cfg_parse_prepare: lo que se rechaza (y la salida queda vacia) ==");
	begin(); prepare_head(0, 0, 0, 0, 0); s = done();							/* cero cambios */
	o.len = 99; CHECK(cfg_parse_prepare(s, &o) != 0 && o.len == 0);

	begin(); prepare_head(0, 0, 0, 0, CW_MAX_ITEMS + 1);							/* uno de mas */
	for (unsigned i = 0; i < CW_MAX_ITEMS + 1; ++i) item(i, 0, 0, 0, 0, 0);
	s = done(); CHECK(cfg_parse_prepare(s, &o) != 0 && o.len == 0);

	begin(); prepare_head(1, 2, 0, 0, 1); item(1, 0, 0, 0, 0, 0); s = done();				/* flags con un bit que no existe */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); mgmt_cw_map(&g_w, 2); mgmt_cw_uint(&g_w, 2); mgmt_cw_array(&g_w, 1); item(1, 0, 0, 0, 0, 0); kv(3, 1); s = done();	/* clave 3 desconocida arriba */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); mgmt_cw_map(&g_w, 1); kv(0, 0); s = done();							/* falta la lista de cambios */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); mgmt_cw_map(&g_w, 1); mgmt_cw_uint(&g_w, 2); mgmt_cw_uint(&g_w, 5); s = done();		/* los cambios no son una lista */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); prepare_head(0, 0, 0, 0, 1); mgmt_cw_map(&g_w, 3); kv(0, 1); kv(2, 1); kv(4, 1); s = done();	/* clave 4 desconocida en un item */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); prepare_head(0, 0, 0, 0, 1); mgmt_cw_map(&g_w, 1); kv(2, 1); s = done();			/* item sin param */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); prepare_head(0, 0, 0, 0, 1); mgmt_cw_map(&g_w, 1); kv(0, 1); s = done();			/* item sin value */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); prepare_head(0, 0, 0, 0, 1); mgmt_cw_uint(&g_w, 7); s = done();				/* item que no es un mapa */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); prepare_head(0, 0, 0, 0, 1); mgmt_cw_map(&g_w, 2); kv(0, 1); mgmt_cw_uint(&g_w, 2); mgmt_cw_cstr(&g_w, "x"); s = done();	/* value de texto */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); prepare_head(0, 0, 0, 0, 1); mgmt_cw_map(&g_w, 2); kv(0, 1); mgmt_cw_uint(&g_w, 2); mgmt_cw_nint(&g_w, 0); s = done();	/* value negativo */
	CHECK(cfg_parse_prepare(s, &o) != 0);

	begin(); mgmt_cw_uint(&g_w, 3); s = done();								/* el cuerpo no es un mapa */
	CHECK(cfg_parse_prepare(s, &o) != 0);
	begin(); mgmt_cw_array(&g_w, 0); s = done();
	CHECK(cfg_parse_prepare(s, &o) != 0);

	puts("== cfg_parse_id ==");
	begin(); mgmt_cw_map(&g_w, 1); kv(0, 42); s = done();
	CHECK(cfg_parse_id(s, &o) == 0 && o.len == 1 && o.w[0] == 42);
	begin(); mgmt_cw_map(&g_w, 1); kv(0, UINT64_MAX); s = done();
	CHECK(cfg_parse_id(s, &o) == 0 && o.w[0] == UINT64_MAX);
	begin(); mgmt_cw_map(&g_w, 0); s = done();
	o.len = 5; CHECK(cfg_parse_id(s, &o) != 0 && o.len == 0);						/* falta el id */
	begin(); mgmt_cw_map(&g_w, 2); kv(0, 1); kv(1, 1); s = done();						/* un campo de mas */
	CHECK(cfg_parse_id(s, &o) != 0);
	begin(); mgmt_cw_map(&g_w, 1); kv(1, 1); s = done();							/* otra clave en lugar del id */
	CHECK(cfg_parse_id(s, &o) != 0);
	begin(); mgmt_cw_map(&g_w, 1); mgmt_cw_uint(&g_w, 0); mgmt_cw_cstr(&g_w, "7"); s = done();		/* id de texto */
	CHECK(cfg_parse_id(s, &o) != 0);
	begin(); mgmt_cw_uint(&g_w, 0); s = done();
	CHECK(cfg_parse_id(s, &o) != 0);

	printf("%d comprobaciones, %d fallos\n", g_n, g_fail);
	return g_fail ? 1 : 0;
}
