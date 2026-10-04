/*
 * sto_unit -- el plano de DATOS del servidor STO (v4), probado en el host, sin VM.
 *
 * Compila src/sto/registry.c tal cual (C puro, sin malloc) y lo ejercita por la misma API que usa ipc.c.  Dos clases de prueba:
 *
 *   dirigidas   cada una guarda una propiedad que, si alguien la «arregla» sin saberlo, rompe la configuracion del engano sin avisar:
 *               todo-o-nada al instalar, read-your-writes, la validacion OCC no cambio, deshacer = restaurar la imagen anterior SOLO si nadie
 *               escribio despues, deshacer EN ORDEN (la version vuelve), dueno, anillo del historial, y que un deshacer entra al commit_log.
 *   aleatoria   N pasos de operaciones al azar (begin/put/get/commit/rollback/undo, 3 transacciones concurrentes, 2 duenos) contra un MODELO DE
 *               REFERENCIA escrito aparte y a lo bruto (arreglos sin anillo ni memset); tienen que coincidir en cada respuesta y en el almacen.
 *
 * Los MUTANTES (-DMUT_*, ver registry.c) reintroducen un defecto cada uno: este programa tiene que fallar con TODOS.
 * Modelo formal del mismo plano de datos: formal/tla/STOData.tla.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../../sto/registry.h"

static int g_fail, g_pass;
#define CHECK(cond, ...) do { if (cond) { g_pass++; } else { g_fail++; printf("FAIL · "); printf(__VA_ARGS__); printf("   [%s:%d]\n", __FILE__, __LINE__); } } while (0)

static sto_registry_t R;

static sto_transaction_t *begin(uint64_t badge) { return sto_registry_begin(&R, badge); }
static int put1(sto_transaction_t *t, uint64_t obj, uint64_t v) { return sto_registry_put(&R, t, obj, 1, &v); }
static int commit(sto_transaction_t *t, uint64_t *seq) { return sto_registry_commit_checked(&R, t, seq); }
static uint64_t cur_val(uint64_t obj, int *exists) { const sto_obj_t *o = sto_registry_obj(&R, obj); *exists = o != NULL; return o ? o->w[0] : 0; }
static uint64_t cur_ver(uint64_t obj) { const sto_obj_t *o = sto_registry_obj(&R, obj); return o ? o->version : 0; }
static size_t live_count(void) { size_t n = 0; for (size_t i = 0; i < STO_MAX_OBJECTS; ++i) n += R.objects[i].live ? 1u : 0u; return n; }

#define BADGE_A 0xB001u
#define BADGE_B 0xB002u

static void test_atomic_install_and_rollback(void)
{
	int ex; uint64_t seq = 0;
	sto_registry_init(&R);
	sto_transaction_t *t = begin(BADGE_A);
	CHECK(put1(t, 10, 111) == STO_OK && put1(t, 11, 222) == STO_OK, "put de dos objetos");
	CHECK(sto_registry_obj(&R, 10) == NULL, "una escritura en etapa NO es visible en el almacen antes del commit");
	CHECK(commit(t, &seq) == STO_OK && seq == 1, "commit con contenido da commit_seq 1 (dio %llu)", (unsigned long long)seq);
	CHECK(cur_val(10, &ex) == 111 && ex && cur_val(11, &ex) == 222 && ex, "los dos objetos quedaron instalados");
	CHECK(cur_ver(10) == 1 && cur_ver(11) == 1, "ambos con la version del commit (%llu, %llu)", (unsigned long long)cur_ver(10), (unsigned long long)cur_ver(11));
	CHECK(R.hist_count == 1, "el commit con contenido dejo UNA entrada de historial (%zu)", R.hist_count);
	t = begin(BADGE_A);
	put1(t, 10, 999); put1(t, 12, 5);
	sto_registry_abort(&R, t);
	CHECK(cur_val(10, &ex) == 111 && cur_val(12, &ex) == 0 && !ex, "un rollback no instala ni crea nada");
	CHECK(R.hist_count == 1 && R.commit_seq == 1, "un rollback no deja historial ni consume commit_seq");
	t = begin(BADGE_A);
	sto_registry_add_read(&R, t, 77); sto_registry_add_write(&R, t, 78);
	CHECK(commit(t, &seq) == STO_OK && seq == 0, "una tx v3 confirma con commit_seq 0");
	CHECK(R.hist_count == 1 && R.commit_seq == 1 && sto_registry_obj(&R, 78) == NULL, "una tx v3 no deja rastro en el almacen ni en el historial");
}

static void test_before_image(void)
{
	/* lo que hace posible deshacer: la imagen anterior queda en el historial */
	uint64_t seq;
	sto_registry_init(&R);
	sto_transaction_t *t = begin(BADGE_A); put1(t, 5, 50); commit(t, &seq);
	t = begin(BADGE_A); put1(t, 5, 51); put1(t, 6, 60); commit(t, &seq);
	const sto_hist_t *h = sto_registry_hist_nth(&R, 0);
	CHECK(h && h->nobj == 2 && h->objs[0].obj_id == 5 && h->objs[0].had_before && h->objs[0].bw[0] == 50 && h->objs[0].aw[0] == 51 && h->objs[0].bver == 1,
	      "el historial guarda la imagen anterior (valor Y version) y la posterior de un objeto que existia");
	CHECK(h && h->objs[1].obj_id == 6 && !h->objs[1].had_before && h->objs[1].has_after && h->objs[1].aw[0] == 60, "y que el otro objeto NO existia antes");
}

static void test_read_your_writes(void)
{
	sto_obj_view_t v; uint64_t seq;
	sto_registry_init(&R);
	sto_transaction_t *t0 = begin(BADGE_A); put1(t0, 1, 7); commit(t0, &seq);
	sto_transaction_t *t = begin(BADGE_A);
	CHECK(sto_registry_get(&R, t, 1, &v) == STO_OK && v.exists && v.w[0] == 7 && v.version == 1, "get ve lo confirmado");
	put1(t, 1, 8);
	CHECK(sto_registry_get(&R, t, 1, &v) == STO_OK && v.exists && v.w[0] == 8 && v.version == 1, "get ve LO SUYO tras escribir (la version sigue siendo la confirmada)");
	sto_transaction_t *u = begin(BADGE_B);
	CHECK(sto_registry_get(&R, u, 1, &v) == STO_OK && v.w[0] == 7, "otra tx NO ve lo que esta en etapa");
	CHECK(sto_registry_get(&R, u, 99, &v) == STO_OK && !v.exists && v.version == 0, "un objeto que no existe se informa como tal");
	sto_registry_abort(&R, t); sto_registry_abort(&R, u);
}

static void test_quota(void)
{
	uint64_t seq;
	sto_registry_init(&R);
	sto_transaction_t *t = begin(BADGE_A);
	for (unsigned i = 0; i < STO_MAX_VAL_PER_TX; ++i) CHECK(put1(t, 100 + i, i) == STO_OK, "put %u dentro del tope", i);
	CHECK(put1(t, 999, 1) == STO_QUOTA, "el objeto %u con contenido de una tx da STO_QUOTA", STO_MAX_VAL_PER_TX + 1);
	CHECK(put1(t, 100, 42) == STO_OK, "reescribir un objeto ya en etapa NO cuenta como uno nuevo");
	uint64_t w5[5] = {1, 2, 3, 4, 5};
	CHECK(sto_registry_put(&R, t, 100, 5, w5) == STO_PROTOCOL && sto_registry_put(&R, t, 100, 0, w5) == STO_PROTOCOL, "n fuera de 1..%d es STO_PROTOCOL", STO_OBJ_WORDS);
	CHECK(commit(t, &seq) == STO_OK, "commit de %u objetos", STO_MAX_VAL_PER_TX);
	/* llenar el almacen hasta dejar 3 lugares, y probar TODO-O-NADA con una tx que necesita 5 */
	uint64_t base = 1000;
	while (live_count() < STO_MAX_OBJECTS - 3) {
		size_t need = STO_MAX_OBJECTS - 3 - live_count();
		if (need > STO_MAX_VAL_PER_TX) need = STO_MAX_VAL_PER_TX;
		t = begin(BADGE_A);
		for (size_t i = 0; i < need; ++i) put1(t, base++, 1);
		CHECK(commit(t, &seq) == STO_OK, "llenar el almacen");
	}
	const size_t live0 = live_count(), hist0 = R.hist_count; const uint64_t seq0 = R.commit_seq;
	CHECK(live0 == STO_MAX_OBJECTS - 3, "el almacen esta a 3 lugares del tope (%zu)", live0);
	t = begin(BADGE_A);
	for (unsigned i = 0; i < 5; ++i) put1(t, base + i, 7);
	CHECK(sto_registry_commit_checked(&R, t, &seq) == STO_QUOTA, "5 objetos nuevos con 3 lugares: STO_QUOTA");
	CHECK(live_count() == live0 && R.hist_count == hist0 && R.commit_seq == seq0, "TODO O NADA: el commit que no entra no instala NI UN objeto, ni historial, ni commit_seq");
	CHECK(sto_registry_find(&R, t->tx_id, BADGE_A) == t, "la tx sigue ACTIVA tras STO_QUOTA (el cliente la puede revertir)");
	sto_registry_abort(&R, t);
	t = begin(BADGE_A);
	for (unsigned i = 0; i < 3; ++i) put1(t, base + i, 7);
	CHECK(commit(t, &seq) == STO_OK && live_count() == STO_MAX_OBJECTS, "3 objetos nuevos con 3 lugares entran");
}

static void test_occ_unchanged(void)
{
	uint64_t seq; sto_obj_view_t v;
	sto_registry_init(&R);
	sto_transaction_t *a = begin(BADGE_A), *b = begin(BADGE_B);
	sto_registry_add_read(&R, a, 5);                         /* lectura v3: solo rastreo */
	put1(b, 5, 1);
	CHECK(commit(b, &seq) == STO_OK, "b confirma");
	CHECK(commit(a, &seq) == STO_CONFLICT, "a leyo 5, b lo escribio y confirmo antes: STO_CONFLICT (la validacion OCC de v3 no cambio)");
	CHECK(sto_registry_find(&R, a->tx_id, BADGE_A) == NULL, "el conflicto ABORTA la tx");
	a = begin(BADGE_A); b = begin(BADGE_B);
	sto_registry_get(&R, a, 5, &v);                          /* lectura v4: tambien entra al read set */
	put1(b, 5, 2); commit(b, &seq);
	CHECK(commit(a, &seq) == STO_CONFLICT, "un GET (v4) tambien se valida contra el commit_log");
	a = begin(BADGE_A); b = begin(BADGE_B);
	put1(a, 20, 1); put1(b, 21, 1);
	CHECK(commit(a, &seq) == STO_OK && commit(b, &seq) == STO_OK, "dos tx sobre objetos DISTINTOS confirman las dos");
}

static void test_undo_in_order_and_conflict(void)
{
	uint64_t s1, s2, s3, un; int ex;
	sto_registry_init(&R);
	sto_transaction_t *t1 = begin(BADGE_A); put1(t1, 1, 10); commit(t1, &s1); const uint64_t id1 = t1->tx_id;
	sto_transaction_t *t2 = begin(BADGE_A); put1(t2, 1, 20); commit(t2, &s2); const uint64_t id2 = t2->tx_id;
	sto_transaction_t *t3 = begin(BADGE_A); put1(t3, 1, 30); commit(t3, &s3); const uint64_t id3 = t3->tx_id;
	CHECK(cur_val(1, &ex) == 30 && cur_ver(1) == 3, "estado inicial: valor 30 en version 3");
	/* deshacer una intermedia con otra encima: CONFLICT y NO se toca nada */
	CHECK(sto_registry_undo(&R, BADGE_A, id2, &un) == STO_UNDO_CONFLICT, "deshacer la tx 2 con la 3 encima: STO_UNDO_CONFLICT");
	CHECK(cur_val(1, &ex) == 30 && cur_ver(1) == 3 && R.hist_count == 3, "...y no se toco nada (valor, version, historial)");
	/* deshacer la ultima restaura valor Y version */
	CHECK(sto_registry_undo(&R, BADGE_A, id3, &un) == STO_OK, "deshacer la tx 3 (la ultima)");
	CHECK(cur_val(1, &ex) == 20 && cur_ver(1) == s2, "el valor vuelve a 20 y la VERSION vuelve a la de la tx 2 (%llu)", (unsigned long long)cur_ver(1));
	/* ... y por eso se puede seguir deshaciendo EN ORDEN */
	CHECK(sto_registry_undo(&R, BADGE_A, id2, &un) == STO_OK && cur_val(1, &ex) == 10 && cur_ver(1) == s1, "deshacer EN ORDEN: la tx 2 vuelve a ser deshacible");
	CHECK(sto_registry_undo(&R, BADGE_A, id1, &un) == STO_OK && sto_registry_obj(&R, 1) == NULL, "la tx 1 CREO el objeto: deshacerla lo borra");
	CHECK(R.hist_count == 6, "tres commits y tres deshacer: 6 entradas (%zu)", R.hist_count);
}

static void test_undo_all_or_nothing(void)
{
	uint64_t s, un; int ex;
	sto_registry_init(&R);
	sto_transaction_t *t = begin(BADGE_A); put1(t, 1, 11); put1(t, 2, 22); commit(t, &s); const uint64_t id = t->tx_id;
	t = begin(BADGE_B); put1(t, 2, 99); commit(t, &s);                 /* alguien pisa SOLO el segundo objeto */
	CHECK(sto_registry_undo(&R, BADGE_A, id, &un) == STO_UNDO_CONFLICT, "un objeto cambio: el deshacer entero es STO_UNDO_CONFLICT");
	CHECK(cur_val(1, &ex) == 11 && ex && cur_val(2, &ex) == 99, "TODO O NADA: el primer objeto tampoco se restauro");
}

static void test_undo_rules(void)
{
	uint64_t s, un;
	sto_registry_init(&R);
	sto_transaction_t *t = begin(BADGE_A); put1(t, 1, 1); commit(t, &s); const uint64_t id = t->tx_id;
	CHECK(sto_registry_undo(&R, BADGE_B, id, &un) == STO_INVALID_TX, "otro dueno no puede deshacer una tx ajena");
	CHECK(sto_registry_undo(&R, BADGE_A, 424242, &un) == STO_NOT_UNDOABLE, "una tx que no esta en el historial no se deshace");
	CHECK(sto_registry_undo(&R, BADGE_A, id, &un) == STO_OK, "el dueno la deshace");
	CHECK(sto_registry_undo(&R, BADGE_A, id, &un) == STO_NOT_UNDOABLE, "deshacerla DOS veces no se puede");
	const sto_hist_t *h = sto_registry_hist_nth(&R, 0);
	CHECK(h && h->is_undo && h->link == id, "la entrada mas nueva es el deshacer y apunta a la tx deshecha");
	CHECK(sto_registry_undo(&R, BADGE_A, h->tx_id, &un) == STO_NOT_UNDOABLE, "un deshacer no se deshace (se confirma otra tx)");
	const sto_hist_t *orig = sto_registry_hist_find(&R, id);
	CHECK(orig && orig->undone && orig->link == h->tx_id, "la original queda marcada como deshecha, con el vinculo al deshacer");
}

static void test_history_ring(void)
{
	uint64_t s, un, first_id = 0, last_id = 0;
	sto_registry_init(&R);
	for (unsigned i = 1; i <= STO_MAX_HISTORY + 8; ++i) {
		sto_transaction_t *t = begin(BADGE_A);
		put1(t, 1, i);
		if (i == 1) first_id = t->tx_id;
		last_id = t->tx_id;
		commit(t, &s);
	}
	CHECK(R.hist_count == STO_MAX_HISTORY, "el historial es un anillo de %d (%zu)", STO_MAX_HISTORY, R.hist_count);
	CHECK(sto_registry_hist_find(&R, first_id) == NULL && sto_registry_undo(&R, BADGE_A, first_id, &un) == STO_NOT_UNDOABLE,
	      "la tx mas vieja se OLVIDO: deshacerla es STO_NOT_UNDOABLE, no un resultado silenciosamente equivocado");
	CHECK(sto_registry_undo(&R, BADGE_A, last_id, &un) == STO_OK, "la mas nueva se sigue pudiendo deshacer");
	const sto_hist_t *h0 = sto_registry_hist_nth(&R, 0), *h1 = sto_registry_hist_nth(&R, 1);
	CHECK(h0 && h1 && h0->seq > h1->seq, "hist_nth(0) es la mas nueva");
}

static void test_undo_enters_commit_log(void)
{
	uint64_t s, un;
	sto_registry_init(&R);
	sto_transaction_t *x = begin(BADGE_A); put1(x, 1, 5); commit(x, &s); const uint64_t xid = x->tx_id;
	sto_transaction_t *r = begin(BADGE_B);                    /* un lector activo */
	sto_obj_view_t v; sto_registry_get(&R, r, 1, &v);
	CHECK(sto_registry_undo(&R, BADGE_A, xid, &un) == STO_OK, "deshacer mientras hay un lector activo");
	put1(r, 2, 1);
	CHECK(commit(r, &s) == STO_CONFLICT, "el lector que vio el objeto antes del deshacer CONFLICTUA: un deshacer es una escritura mas para el OCC");
}

/* ───────────────────────── modelo de referencia (a lo bruto) y prueba aleatoria ───────────────────────── */

#define NOBJ 6
#define MAXT 3
#define MHIST 32
typedef struct { int live; uint64_t ver, val; } M_obj;
typedef struct { uint64_t obj; int had_before; uint64_t bver, bval; int has_after; uint64_t aval; } M_ho;
typedef struct { uint64_t tx_id, seq, owner; int undone, is_undo; uint64_t link; int nobj; M_ho objs[STO_MAX_VAL_PER_TX]; } M_hist;
typedef struct { int active; uint64_t badge, id; int ns; uint64_t sobj[STO_MAX_VAL_PER_TX], sval[STO_MAX_VAL_PER_TX]; int nr; uint64_t robj[64]; } M_tx;
typedef struct {
	M_obj st[NOBJ + 1]; M_tx tx[MAXT]; uint64_t next_id, seq;
	int nlog; int lognw[STO_MAX_COMMIT_LOG]; uint64_t logws[STO_MAX_COMMIT_LOG][STO_MAX_VAL_PER_TX];
	M_hist h[MHIST + 1]; int nh;
} Model;

static void m_gc(Model *m) { int a = 0; for (int i = 0; i < MAXT; ++i) a += m->tx[i].active; if (!a) m->nlog = 0; }
static void m_hpush(Model *m, const M_hist *e)
{
	if (m->nh == MHIST) { memmove(&m->h[0], &m->h[1], (size_t)(MHIST - 1) * sizeof m->h[0]); m->nh--; }
	m->h[m->nh++] = *e;
}
static M_hist *m_hfind(Model *m, uint64_t id) { for (int i = 0; i < m->nh; ++i) if (m->h[i].tx_id == id) return &m->h[i]; return NULL; }

static int m_commit(Model *m, int s, uint64_t *seqout)
{
	M_tx *t = &m->tx[s];
	*seqout = 0;
	for (int l = 0; l < m->nlog; ++l)
		for (int w = 0; w < m->lognw[l]; ++w)
			for (int r = 0; r < t->nr; ++r)
				if (m->logws[l][w] == t->robj[r]) { t->active = 0; m_gc(m); return STO_CONFLICT; }
	if (m->nlog >= STO_MAX_COMMIT_LOG) return STO_QUOTA;
	m->lognw[m->nlog] = t->ns;
	for (int i = 0; i < t->ns; ++i) m->logws[m->nlog][i] = t->sobj[i];
	m->nlog++;
	if (t->ns) {
		const uint64_t seq = ++m->seq;
		M_hist e; memset(&e, 0, sizeof e);
		e.tx_id = t->id; e.seq = seq; e.owner = t->badge; e.nobj = t->ns;
		for (int i = 0; i < t->ns; ++i) {
			M_obj *o = &m->st[t->sobj[i]];
			e.objs[i].obj = t->sobj[i]; e.objs[i].had_before = o->live; e.objs[i].bver = o->ver; e.objs[i].bval = o->val;
			e.objs[i].has_after = 1; e.objs[i].aval = t->sval[i];
			o->live = 1; o->ver = seq; o->val = t->sval[i];
		}
		m_hpush(m, &e);
		*seqout = seq;
	}
	t->active = 0; m_gc(m);
	return STO_OK;
}

static int m_undo(Model *m, uint64_t badge, uint64_t target, uint64_t *seqout)
{
	*seqout = 0;
	M_hist *f = m_hfind(m, target);
	if (!f) return STO_NOT_UNDOABLE;
	if (f->owner != badge) return STO_INVALID_TX;
	if (f->undone || f->is_undo) return STO_NOT_UNDOABLE;
	for (int i = 0; i < f->nobj; ++i) {
		M_obj *o = &m->st[f->objs[i].obj];
		if (!o->live || o->ver != f->seq) return STO_UNDO_CONFLICT;
	}
	if (m->nlog >= STO_MAX_COMMIT_LOG) return STO_QUOTA;
	M_hist t = *f;
	const uint64_t seq = ++m->seq;
	M_hist u; memset(&u, 0, sizeof u);
	u.tx_id = m->next_id++; u.seq = seq; u.owner = badge; u.is_undo = 1; u.link = t.tx_id; u.nobj = t.nobj;
	m->lognw[m->nlog] = t.nobj;
	for (int i = 0; i < t.nobj; ++i) {
		M_obj *o = &m->st[t.objs[i].obj];
		u.objs[i].obj = t.objs[i].obj; u.objs[i].had_before = 1; u.objs[i].bver = t.seq; u.objs[i].bval = t.objs[i].aval;
		u.objs[i].has_after = t.objs[i].had_before; u.objs[i].aval = t.objs[i].bval;
		if (t.objs[i].had_before) { o->live = 1; o->ver = t.objs[i].bver; o->val = t.objs[i].bval; }
		else { o->live = 0; o->ver = 0; o->val = 0; }
		m->logws[m->nlog][i] = t.objs[i].obj;
	}
	m->nlog++;
	m_hpush(m, &u);
	M_hist *orig = m_hfind(m, t.tx_id);
	if (orig) { orig->undone = 1; orig->link = u.tx_id; }
	*seqout = seq;
	m_gc(m);
	return STO_OK;
}

static uint64_t g_rng;
static uint32_t rnd(void) { g_rng = g_rng * 6364136223846793005ULL + 1442695040888963407ULL; return (uint32_t)(g_rng >> 33); }

static void compare_state(Model *m, int step, uint64_t seed)
{
	for (uint64_t o = 1; o <= NOBJ; ++o) {
		const sto_obj_t *r = sto_registry_obj(&R, o);
		const M_obj *x = &m->st[o];
		const int same = (r != NULL) == (x->live != 0) && (!r || (r->version == x->ver && r->w[0] == x->val));
		CHECK(same, "seed %llu paso %d: objeto %llu difiere (real %s v%llu=%llu · modelo %s v%llu=%llu)", (unsigned long long)seed, step, (unsigned long long)o,
		      r ? "vive" : "no", r ? (unsigned long long)r->version : 0, r ? (unsigned long long)r->w[0] : 0, x->live ? "vive" : "no", (unsigned long long)x->ver, (unsigned long long)x->val);
	}
	CHECK(R.commit_seq == m->seq && R.hist_count == (size_t)m->nh && R.next_tx_id == m->next_id, "seed %llu paso %d: contadores (seq %llu/%llu · hist %zu/%d · next_id %llu/%llu)",
	      (unsigned long long)seed, step, (unsigned long long)R.commit_seq, (unsigned long long)m->seq, R.hist_count, m->nh, (unsigned long long)R.next_tx_id, (unsigned long long)m->next_id);
	for (int k = 0; k < m->nh; ++k) {
		const sto_hist_t *h = sto_registry_hist_nth(&R, (size_t)k);
		const M_hist *x = &m->h[m->nh - 1 - k];
		CHECK(h && h->tx_id == x->tx_id && h->seq == x->seq && h->undone == (x->undone != 0) && h->is_undo == (x->is_undo != 0) && h->link == x->link && h->nobj == (size_t)x->nobj,
		      "seed %llu paso %d: entrada %d del historial difiere", (unsigned long long)seed, step, k);
	}
}

static void random_run(uint64_t seed, int steps)
{
	Model m; memset(&m, 0, sizeof m); m.next_id = 1;
	sto_transaction_t *rt[MAXT] = {0};
	sto_registry_init(&R);
	g_rng = seed * 0x9E3779B97F4A7C15ULL + 1;
	for (int step = 0; step < steps; ++step) {
		const int s = (int)(rnd() % MAXT);
		const unsigned op = rnd() % 100;
		const uint64_t obj = 1 + rnd() % NOBJ;
		const uint64_t badge = (rnd() & 1) ? BADGE_A : BADGE_B;
		M_tx *t = &m.tx[s];
		if (!t->active) {
			if (op < 70) {
				rt[s] = begin(badge);
				memset(t, 0, sizeof *t); t->active = 1; t->badge = badge; t->id = m.next_id++;
				CHECK(rt[s] && rt[s]->tx_id == t->id, "seed %llu paso %d: begin da el mismo id", (unsigned long long)seed, step);
			} else {
				const uint64_t target = m.nh && (rnd() % 4) ? m.h[rnd() % (unsigned)m.nh].tx_id : 1 + rnd() % 40;
				uint64_t rs = 0, ms = 0;
				const int rr = sto_registry_undo(&R, badge, target, &rs), mr = m_undo(&m, badge, target, &ms);
				CHECK(rr == mr && rs == ms, "seed %llu paso %d: undo(%llu) real %d/%llu modelo %d/%llu", (unsigned long long)seed, step, (unsigned long long)target, rr, (unsigned long long)rs, mr, (unsigned long long)ms);
			}
		} else if (op < 30) {                                    /* put */
			const uint64_t val = rnd() % 5;
			const int rr = put1(rt[s], obj, val);
			int mr = STO_OK, found = -1;
			for (int i = 0; i < t->ns; ++i) if (t->sobj[i] == obj) found = i;
			if (found >= 0) t->sval[found] = val;
			else if (t->ns >= STO_MAX_VAL_PER_TX) mr = STO_QUOTA;
			else { t->sobj[t->ns] = obj; t->sval[t->ns] = val; t->ns++; }
			CHECK(rr == mr, "seed %llu paso %d: put real %d modelo %d", (unsigned long long)seed, step, rr, mr);
		} else if (op < 50) {                                    /* get */
			sto_obj_view_t v; const int rr = sto_registry_get(&R, rt[s], obj, &v);
			int known = 0; for (int i = 0; i < t->nr; ++i) if (t->robj[i] == obj) known = 1;
			if (!known) t->robj[t->nr++] = obj;
			int ex = m.st[obj].live, ver = (int)m.st[obj].ver; uint64_t val = m.st[obj].val;
			for (int i = 0; i < t->ns; ++i) if (t->sobj[i] == obj) { ex = 1; val = t->sval[i]; }
			CHECK(rr == STO_OK && v.exists == (ex != 0) && v.version == (uint64_t)ver && (!ex || v.w[0] == val), "seed %llu paso %d: get difiere", (unsigned long long)seed, step);
		} else if (op < 75) {                                    /* commit */
			uint64_t rs = 0, ms = 0;
			const int rr = commit(rt[s], &rs), mr = m_commit(&m, s, &ms);
			CHECK(rr == mr && rs == ms, "seed %llu paso %d: commit real %d/%llu modelo %d/%llu", (unsigned long long)seed, step, rr, (unsigned long long)rs, mr, (unsigned long long)ms);
			if (mr == STO_QUOTA) { sto_registry_abort(&R, rt[s]); t->active = 0; m_gc(&m); }     /* el cliente real revierte tras STO_QUOTA */
		} else if (op < 90) {                                    /* rollback */
			sto_registry_abort(&R, rt[s]); t->active = 0; m_gc(&m);
		} else {                                                 /* undo con el tx abierto: el OCC de los demas lo ve */
			const uint64_t target = m.nh ? m.h[rnd() % (unsigned)m.nh].tx_id : 1;
			uint64_t rs = 0, ms = 0;
			const int rr = sto_registry_undo(&R, t->badge, target, &rs), mr = m_undo(&m, t->badge, target, &ms);
			CHECK(rr == mr && rs == ms, "seed %llu paso %d: undo(%llu) real %d modelo %d", (unsigned long long)seed, step, (unsigned long long)target, rr, mr);
		}
		compare_state(&m, step, seed);
		if (g_fail > 30) return;
	}
}

int main(void)
{
	test_atomic_install_and_rollback();
	test_before_image();
	test_read_your_writes();
	test_quota();
	test_occ_unchanged();
	test_undo_in_order_and_conflict();
	test_undo_all_or_nothing();
	test_undo_rules();
	test_history_ring();
	test_undo_enters_commit_log();
	for (uint64_t seed = 1; seed <= 40; ++seed) random_run(seed, 1500);
	printf("sto_unit: %d comprobaciones · %d fallas\n", g_pass + g_fail, g_fail);
	return g_fail ? 1 : 0;
}
