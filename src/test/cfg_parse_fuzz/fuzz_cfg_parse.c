/*
 * fuzz_cfg_parse -- objetivo de libFuzzer para src/mgmtd/cfg_parse.c: bytes que manda el HOST, interpretados dentro del guest.
 *
 *   clang -std=c11 -fsanitize=fuzzer,address,undefined -Iinclude -Isrc/mgmtd src/mgmtd/mgmt_core.c src/mgmtd/cfg_parse.c src/test/cfg_parse_fuzz/fuzz_cfg_parse.c -o /tmp/fuzz_cfg_parse
 *
 * Como en mgmtd, el parser solo ve CBOR que ya paso `mgmt_cbor_validate`.  Invariantes (una rota termina en __builtin_trap):
 *   1. ACOTADO: una salida aceptada trae 1 palabra (id) o 3 + 5n con 1 <= n <= CW_MAX_ITEMS; una rechazada trae 0 palabras.  Nunca se escribe mas alla de CFG_PARSE_MAX_WORDS (ASan lo ve).
 *   2. IDEMPOTENTE: lo aceptado se vuelve a codificar en su forma COMPLETA (todas las claves) y reparsear da EXACTAMENTE las mismas palabras.  Atrapa un parser que acepta algo que
 *      luego no sabe expresar (o que lee un campo distinto del que escribe).
 *   3. NO HAY SEGUNDA LECTURA: si un cuerpo es aceptado como PREPARE no puede serlo tambien como id (los dos esperan formas incompatibles: lista de cambios vs. un solo campo).
 */
#include <string.h>
#include "cfg_parse.h"

static void die(void) { __builtin_trap(); }

static int same(const cfg_words_t *a, const cfg_words_t *b)
{
	return a->len == b->len && memcmp(a->w, b->w, a->len * sizeof a->w[0]) == 0;
}

static void kv(mgmt_cw_t *w, uint64_t k, uint64_t v) { mgmt_cw_uint(w, k); mgmt_cw_uint(w, v); }

static void check_prepare(const uint8_t *p, size_t n, int *accepted)
{
	cfg_words_t a, b;
	uint8_t buf[1024];
	mgmt_cw_t w;
	mgmt_span_t body = { p, n };
	memset(&a, 0xAB, sizeof a);
	a.len = 77;
	if (cfg_parse_prepare(body, &a) != 0) {
		if (a.len != 0) die();
		return;
	}
	*accepted = 1;
	const uint64_t items = a.w[CW_PREP_N];
	if (items < 1 || items > CW_MAX_ITEMS) die();
	if (a.len != CW_PREP_ITEMS + items * CW_PREP_ITEM_WORDS) die();
	if (a.w[CW_PREP_FLAGS] > 1) die();

	mgmt_cw_init(&w, buf, sizeof buf);
	mgmt_cw_map(&w, 3);
	kv(&w, 0, a.w[CW_PREP_FLAGS]);
	kv(&w, 1, a.w[CW_PREP_TTL]);
	mgmt_cw_uint(&w, 2);
	mgmt_cw_array(&w, items);
	for (uint64_t i = 0; i < items; ++i) {
		const uint64_t *it = &a.w[CW_PREP_ITEMS + i * CW_PREP_ITEM_WORDS];
		mgmt_cw_map(&w, it[3] ? 4 : 3);
		kv(&w, 0, it[0]);
		kv(&w, 1, it[1]);
		kv(&w, 2, it[2]);
		if (it[3]) kv(&w, 3, it[4]);
	}
	if (w.overflow) die();
	mgmt_span_t again = { buf, w.len };
	if (mgmt_cbor_validate(buf, w.len) != 0) die();
	if (cfg_parse_prepare(again, &b) != 0 || !same(&a, &b)) die();
}

static void check_id(const uint8_t *p, size_t n, int *accepted)
{
	cfg_words_t a, b;
	uint8_t buf[32];
	mgmt_cw_t w;
	mgmt_span_t body = { p, n };
	a.len = 77;
	if (cfg_parse_id(body, &a) != 0) {
		if (a.len != 0) die();
		return;
	}
	*accepted = 1;
	if (a.len != 1) die();
	mgmt_cw_init(&w, buf, sizeof buf);
	mgmt_cw_map(&w, 1);
	kv(&w, 0, a.w[0]);
	if (w.overflow) die();
	mgmt_span_t again = { buf, w.len };
	if (cfg_parse_id(again, &b) != 0 || !same(&a, &b)) die();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > 4096 || mgmt_cbor_validate(data, size) != 0) return 0;
	int prep = 0, id = 0;
	check_prepare(data, size, &prep);
	check_id(data, size, &id);
	if (prep && id) die();
	return 0;
}
