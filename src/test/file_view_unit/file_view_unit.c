/* Unidad de anfitrion · leyes 2 y 3 del ADR 0013: quien se encuentra con quien (src/lucas/file_view.c, el real).
 *
 * Mundos al azar de ocho cajas: sesiones SSH, arboles de procesos sin sesion, la de confianza del operador;
 * unas caen y arrastran a su arbol.  En cada uno se reparten puntas de canales y puertos que escuchan, y se
 * compara cada respuesta con la definicion, escrita aca de otra manera:
 *   · una sesion se encuentra solo consigo misma; un caido, con los suyos y con lo que la verdad ya le mostro;
 *   · de lo que dice un caido no le llega nada a nadie que no comparta su vista;
 *   · al caer uno cae su arbol entero, y nadie mas.
 *
 * -DMUT_VIEWS_MEET, -DMUT_SESSION_SEES_TRUTH, -DMUT_LOCAL_SOCKET_LEAKS, -DMUT_BEYOND_NOTHING y -DMUT_VIEW_ALONE
 * tienen que caer. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lucas/file_view.h>
#include <lucas/functor.h>
#include "../../lucas/state.h"

enum { BOXES = 8, FDS = 3, CHANS = 4, PORTS = 3, WORLDS = 40000 };
static lucas_state_t box[BOXES];
static unsigned long checks, worlds, outside, met;

static void need(int ok, const char *what)
{
    ++checks;
    if (ok) return;
    fprintf(stderr, "[file-view] FAIL · %s · mundo %lu\n", what, worlds);
    exit(1);
}

/* --- lo que file_view.c pide al resto --- */
lucas_state_t *sotbox_get_slot(int i) { return i >= 0 && i < BOXES ? &box[i] : NULL; }
uint32_t lucas_testimony_group(const lucas_state_t *st)
{
    return st->cow_session ? st->cow_session : st->testimony_root ? LUCAS_COW_GROUP | st->testimony_root : 0;
}
void lucas_cow_reap(uint32_t s) { (void)s; }
void lucas_sotfs_session_reap(uint32_t s) { (void)s; }
void lucas_symlink_reap(uint32_t s) { (void)s; }
void testimony_forget(uint32_t s) { (void)s; }

static uint32_t seed = 20261230;
static uint32_t any(uint32_t n) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed % n; }

static const lucas_functor_t in_truth = {0}, silenced = {.writes_silenced = true}, isolated = {.is_isolated = true};

/* La definicion, dicha con sesiones y arboles, sin numeros de vista. */
static int same_world(const lucas_state_t *a, const lucas_state_t *b)
{
    if (a->cow_session || b->cow_session) return a->cow_session == b->cow_session;
    const int fell_a = a->cow_group != 0, fell_b = b->cow_group != 0;
    return fell_a == fell_b && (!fell_a || a->testimony_root == b->testimony_root);
}

static void table(void)
{
    enum { A = 5, B = 6 };
    const uint32_t G = LUCAS_COW_GROUP | 3, H = LUCAS_COW_GROUP | 4;
    static const struct { int mine, made, sees; const char *what; } T[] = {
        {0, 0, 1, "la verdad se ve"},          {0, 1, 0, "la verdad encuentra a una sesion"},
        {0, 3, 0, "la verdad encuentra a un caido"}, {1, 1, 1, "una sesion no se encuentra"},
        {1, 2, 0, "una sesion encuentra a otra"},    {1, 0, 0, "una sesion encuentra a la verdad"},
        {1, 3, 0, "una sesion encuentra a un caido"}, {3, 3, 1, "un caido no encuentra a los suyos"},
        {3, 0, 1, "a un caido le desaparece lo que ya habia visto"},
        {3, 4, 0, "un caido encuentra a otro"},      {3, 1, 0, "un caido encuentra a una sesion"},
    };
    const uint32_t v[] = {0, A, B, G, H};
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); ++i)
        need((lucas_view_sees(v[T[i].mine], v[T[i].made]) != 0) == T[i].sees, T[i].what);
}

static void build(void)
{
    memset(box, 0, sizeof(box));
    for (int i = 0; i < BOXES; ++i) {
        lucas_state_t *b = &box[i];
        b->slot_index = i;
        b->functor = &in_truth;
        b->trusted = any(6) == 0;
        b->testimony_root = 1 + any(3);
        if (!b->trusted && any(3) == 0) { b->cow_session = 5 + any(2); b->functor = &isolated; }
        b->exited = any(8) == 0;
        for (int f = 0; f < FDS; ++f) {
            b->fds[f].kind = any(4) ? LUCAS_FD_SOCKET : LUCAS_FD_INVALID;
            if (any(3) == 0) b->fds[f].unix_listener_idx1 = 1 + (int)any(PORTS);
            else { b->fds[f].unix_chan_idx1 = 1 + (int)any(CHANS); b->fds[f].unix_server_end = (uint8_t)any(2); }
        }
    }
}

static void fall(void)
{
    lucas_state_t *st = &box[any(BOXES)];
    if (st->trusted || st->cow_session) return;
    lucas_state_t before[BOXES];
    memcpy(before, box, sizeof(box));
    const int had = st->cow_group != 0;
    lucas_file_view_split(st);
    st->functor = any(2) ? &silenced : &isolated;
    for (int i = 0; i < BOXES && !had; ++i) {
        const int mine = !box[i].trusted && !box[i].cow_session && box[i].testimony_root == st->testimony_root;
        need(mine ? box[i].cow_group == (LUCAS_COW_GROUP | st->testimony_root) : box[i].cow_group == before[i].cow_group,
             mine ? "al caer uno, alguien de su arbol queda en la verdad" : "al caer uno, cae alguien de afuera");
    }
}

static void judge(void)
{
    for (int i = 0; i < BOXES; ++i) {
        const lucas_state_t *st = &box[i];
        const int fell = !st->cow_session && st->functor != &in_truth;
        need((lucas_fell(st) != 0) == fell, "quien cayo");
        for (int c = 1; c <= CHANS; ++c)
            for (int end = 0; end < 2; ++end) {
                int out = 0;
                for (int k = 0; k < BOXES && fell; ++k)
                    for (int f = 0; f < FDS; ++f)
                        if (!box[k].exited && box[k].fds[f].kind == LUCAS_FD_SOCKET && box[k].fds[f].unix_chan_idx1 == c &&
                            box[k].fds[f].unix_server_end == end && !same_world(st, &box[k])) out = 1;
                outside += (unsigned long)out;
                need((lucas_says_outside(st, c, end, 0) != 0) == out, "lo que dice un caido por un canal");
            }
        for (int l = 1; l <= PORTS; ++l) {
            int out = 0;
            for (int k = 0; k < BOXES && fell; ++k)
                for (int f = 0; f < FDS; ++f)
                    if (!box[k].exited && box[k].fds[f].kind == LUCAS_FD_SOCKET && box[k].fds[f].unix_listener_idx1 == l &&
                        !same_world(st, &box[k])) out = 1;
            need((lucas_says_outside(st, 0, 0, l) != 0) == out, "a quien le llega la conexion de un caido");
        }
        for (int k = 0; k < BOXES; ++k) {
            /* un puerto que `k` abre ahora: ¿lo encuentra `st`? */
            const int sees = same_world(st, &box[k]) || (!st->cow_session && st->cow_group && !box[k].cow_session && !box[k].cow_group);
            met += (unsigned long)sees;
            need((lucas_view_sees(lucas_file_view(st), lucas_file_view(&box[k])) != 0) == sees, "quien encuentra a quien");
            if (k != i && lucas_file_view(st))
                need((lucas_beyond_view(st, &box[k]) != 0) == !same_world(st, &box[k]), "a quien puede tocar");
        }
    }
}

int main(void)
{
    table();
    for (worlds = 1; worlds <= WORLDS; ++worlds) {
        build();
        judge();
        for (uint32_t n = any(4); n > 0; --n) { fall(); judge(); }
    }
    if (outside < 1000 || met < 1000) { fprintf(stderr, "[file-view] FAIL · los mundos no llegan a los casos\n"); return 1; }
    printf("[file-view] OK · %lu mundos, %lu comprobaciones, %lu puntas de afuera\n", worlds - 1, checks, outside);
    return 0;
}
