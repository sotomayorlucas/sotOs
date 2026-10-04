/* cfg_parse.c -- ver cfg_parse.h.
 *
 * Mutantes (-DMUT_*): tools/mgmt-fuzz-gate.sh los compila uno por uno y exige que la prueba unitaria o el fuzzer NO pasen.  Sin ellos "pasa" no distingue un parser
 * correcto de uno que no mira nada.
 *   MUT_UNKNOWN_KEYS   acepta claves que no entiende       MUT_NO_MAX_ITEMS   no acota la cantidad de cambios (desborda la salida)
 *   MUT_FLAGS_ANY      acepta bits de flags que no existen   MUT_KEEP_ON_FAIL   deja palabras en la salida cuando rechaza
 *   MUT_EMPTY_OK       acepta una lista vacia de cambios
 */
#include "cfg_parse.h"

/* Lee un mapa `b` cuyas claves son un subconjunto de {0..max-1} y exige que NO traiga ninguna otra.  `v[k]` = el valor de la clave k, `has[k]` = si estaba. */
static int map_keys(mgmt_span_t b, unsigned max, mgmt_span_t *v, int *has)
{
	enum mgmt_cb_kind kind;
	uint64_t arg = 0;
	mgmt_span_t pl;
	unsigned found = 0;
	if (mgmt_span_kind(b, &kind, &arg, &pl) != 0 || kind != MGMT_CB_MAP) return -1;
	for (unsigned k = 0; k < max; ++k) {
		has[k] = mgmt_map_get(b, k, &v[k]) == 1;
		found += has[k] ? 1u : 0u;
	}
#ifdef MUT_UNKNOWN_KEYS
	return 0;
#endif
	return arg == found ? 0 : -1;
}

int cfg_parse_prepare(mgmt_span_t body, cfg_words_t *out)
{
	mgmt_span_t v[3];
	int has[3];
	uint64_t flags = 0, ttl = 0, n = 0;
	enum mgmt_cb_kind kind;
	mgmt_span_t pl;
#ifndef MUT_KEEP_ON_FAIL
	out->len = 0;
#endif
	if (map_keys(body, 3, v, has) != 0 || !has[2]) return -1;
#ifdef MUT_FLAGS_ANY
	if (has[0] && mgmt_get_uint(v[0], &flags) != 0) return -1;
#else
	if (has[0] && (mgmt_get_uint(v[0], &flags) != 0 || flags > 1)) return -1;
#endif		/* hoy solo existe el bit `force` */
	if (has[1] && mgmt_get_uint(v[1], &ttl) != 0) return -1;
	if (mgmt_span_kind(v[2], &kind, &n, &pl) != 0 || kind != MGMT_CB_ARRAY) return -1;
#ifndef MUT_EMPTY_OK
	if (n == 0) return -1;
#endif
#ifndef MUT_NO_MAX_ITEMS
	if (n > CW_MAX_ITEMS) return -1;
#endif
	out->w[CW_PREP_FLAGS] = flags;
	out->w[CW_PREP_TTL] = ttl;
	out->w[CW_PREP_N] = n;
	for (unsigned i = 0; i < n; ++i) {
		mgmt_span_t el, f[4];
		int h[4];
		uint64_t param = 0, key = 0, value = 0, expect = 0;
		if (mgmt_array_at(v[2], i, &el) != 0 || map_keys(el, 4, f, h) != 0) return -1;
		if (!h[0] || !h[2] || mgmt_get_uint(f[0], &param) != 0 || mgmt_get_uint(f[2], &value) != 0) return -1;
		if (h[1] && mgmt_get_uint(f[1], &key) != 0) return -1;
		if (h[3] && mgmt_get_uint(f[3], &expect) != 0) return -1;
		const unsigned b = CW_PREP_ITEMS + i * CW_PREP_ITEM_WORDS;
		out->w[b + 0] = param;
		out->w[b + 1] = key;
		out->w[b + 2] = value;
		out->w[b + 3] = h[3] ? 1u : 0u;
		out->w[b + 4] = expect;
	}
	out->len = CW_PREP_ITEMS + (unsigned)n * CW_PREP_ITEM_WORDS;
	return 0;
}

int cfg_parse_id(mgmt_span_t body, cfg_words_t *out)
{
	mgmt_span_t v[1];
	int has[1];
	uint64_t id = 0;
	out->len = 0;
	if (map_keys(body, 1, v, has) != 0 || !has[0] || mgmt_get_uint(v[0], &id) != 0) return -1;
	out->w[0] = id;
	out->len = 1;
	return 0;
}
