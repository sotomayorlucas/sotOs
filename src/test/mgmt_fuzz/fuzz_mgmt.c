/*
 * fuzz_mgmt -- objetivo de libFuzzer para el nucleo del protocolo del canal de control (src/mgmtd/mgmt_core.c).
 *
 *   clang -fsanitize=fuzzer,address,undefined -Iinclude src/mgmtd/mgmt_core.c src/test/mgmt_fuzz/fuzz_mgmt.c -o /tmp/fuzz_mgmt
 *   /tmp/fuzz_mgmt -max_total_time=60 corpus/        (tools/mgmt-fuzz-gate.sh lo arma y lo corre)
 *
 * No busca solo cuelgues y desbordes (eso lo hacen ASan y UBSan): comprueba INVARIANTES.  Una invariante rota termina en
 * __builtin_trap(), que libFuzzer reporta como hallazgo con la entrada minima que la rompe.
 *
 *   1. BIYECCION: si un payload parsea como mensaje, re-codificarlo da EXACTAMENTE los mismos bytes.  Es la propiedad que
 *      atrapa los parsers que aceptan dos formas de lo mismo.
 *   2. IDA Y VUELTA DE TRAMAS: cualquier payload de hasta MGMT_PAYLOAD_MAX, enmarcado y alimentado byte a byte, sale
 *      identico y UNA sola vez.
 *   3. EL RECEPTOR ES ACOTADO: con cualquier basura, su buffer nunca pasa de MGMT_FRAME_MAX, y toda trama que entrega tiene
 *      el CRC bien y un largo en rango.
 *   4. EL ESCRITOR DE TEXTO NUNCA FABRICA ALGO QUE EL LECTOR RECHACE: lo que sale de mgmt_cw_text, para CUALQUIER entrada,
 *      pasa la validacion estricta.
 *   5. LA NAVEGACION NO SE SALE DEL TRAMO: ningun span que devuelvan los helpers cae fuera del payload.
 */
#include <mgmt/mgmt.h>
#include <string.h>

static void die(void) { __builtin_trap(); }

static int inside(const uint8_t *base, size_t n, mgmt_span_t s)
{
	return s.n == 0 || (s.p >= base && s.p + s.n <= base + n);
}

static void check_payload(const uint8_t *p, size_t n)
{
	mgmt_msg_t m;
	uint8_t out[MGMT_PAYLOAD_MAX + 64];
	mgmt_cw_t w;
	mgmt_span_t top = { p, n }, v;
	uint64_t k;

	if (mgmt_cbor_validate(p, n) == 0) {
		/* navegar un valor valido no se sale del tramo */
		for (k = 0; k < 9; k++) {
			if (mgmt_map_get(top, k, &v) == 1) {
				enum mgmt_cb_kind kind;
				uint64_t a;
				mgmt_span_t pl, el;

				if (!inside(p, n, v))
					die();
				if (mgmt_span_kind(v, &kind, &a, &pl) == 0 && !inside(p, n, pl))
					die();
				if (mgmt_array_at(v, 0, &el) == 0 && !inside(p, n, el))
					die();
			}
		}
	}
	if (mgmt_msg_parse(p, n, &m) == 0) {
		if (!inside(p, n, m.body))
			die();
		mgmt_cw_init(&w, out, sizeof out);
		mgmt_msg_begin(&w, m.ver, (enum mgmt_type)m.type, m.id, (uint32_t)m.op, (uint32_t)m.status, m.has_body);
		if (m.has_body)
			mgmt_cw_raw(&w, m.body.p, m.body.n);
		if (w.overflow || w.len != n || memcmp(out, p, n) != 0)
			die();		/* 1. dos codificaciones de lo mismo */
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static mgmt_rx_t rx;
	static uint8_t fr[MGMT_FRAME_MAX + 16];
	const uint8_t *pl;
	size_t pn, i, fn, plen;

	/* A. los bytes tal cual, como CBOR y como mensaje */
	check_payload(data, size);

	/* B. los bytes tal cual, como flujo del UART */
	mgmt_rx_init(&rx);
	for (i = 0; i < size; i++) {
		if (mgmt_rx_byte(&rx, data[i], &pl, &pn)) {
			if (pn > MGMT_PAYLOAD_MAX)
				die();					/* 3 */
			if (mgmt_crc32c(pl - 2, 2 + pn) != ((uint32_t)pl[pn] << 24 | (uint32_t)pl[pn + 1] << 16 | (uint32_t)pl[pn + 2] << 8 | pl[pn + 3]))
				die();					/* 3: entrego algo con el CRC mal */
			check_payload(pl, pn);
		}
		if (rx.len > MGMT_FRAME_MAX)
			die();						/* 3 */
	}

	/* C. ida y vuelta: los bytes como PAYLOAD de una trama */
	plen = size > MGMT_PAYLOAD_MAX ? MGMT_PAYLOAD_MAX : size;
	fn = mgmt_frame_build(fr, sizeof fr, data, plen);
	if (fn != plen + 8)
		die();
	mgmt_rx_init(&rx);
	{
		int got = 0;

		for (i = 0; i < fn; i++)
			if (mgmt_rx_byte(&rx, fr[i], &pl, &pn)) {
				got++;
				if (pn != plen || memcmp(pl, data, plen) != 0)
					die();				/* 2 */
			}
		if (got != 1)
			die();						/* 2: tiene que salir UNA vez */
	}

	/* D. el escritor de texto, con la entrada como texto crudo */
	{
		static uint8_t tb[3 * 4096 + 64];
		mgmt_cw_t w;

		mgmt_cw_init(&w, tb, sizeof tb);
		mgmt_cw_text(&w, (const char *)data, size);
		if (w.overflow || mgmt_cbor_validate(tb, w.len) != 0)
			die();						/* 4 */
	}
	return 0;
}
