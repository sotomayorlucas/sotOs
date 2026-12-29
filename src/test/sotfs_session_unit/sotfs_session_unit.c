/* Host unit · per-session sotfs-upper ownership map: tag an inode to a session,
 * visibility gates the operator (session 0) to base only, reap-iteration walks
 * a session's owned inodes, clear frees the session's ownership. */
#include <assert.h>
#include <stdio.h>
#include "lucas/sotfs_session.h"
#include "lucas/cow_overlay.h"

static void test_ownership_and_visibility(void) {
    lucas_sotfs_session_init();
    /* unowned inode → base (owner 0), visible to everyone incl. operator */
    assert(lucas_sotfs_session_owner(5) == 0);
    assert(lucas_sotfs_session_visible(5, 0) == 1);   /* operator sees base */
    assert(lucas_sotfs_session_visible(5, 7) == 1);   /* session sees base */
    /* tag inode 5 to session 7 */
    lucas_sotfs_session_tag(5, 7);
    assert(lucas_sotfs_session_owner(5) == 7);
    assert(lucas_sotfs_session_visible(5, 7) == 1);   /* owner sees its own */
    assert(lucas_sotfs_session_visible(5, 9) == 0);   /* other session: hidden */
    assert(lucas_sotfs_session_visible(5, 0) == 0);   /* operator: hidden (base only) */
}

static void test_reap_iteration_and_clear(void) {
    lucas_sotfs_session_init();
    lucas_sotfs_session_tag(3, 7);
    lucas_sotfs_session_tag(8, 7);
    lucas_sotfs_session_tag(4, 9);   /* a different session */
    /* iteration returns session 7's owned inodes in ascending order */
    int id = 0;
    id = lucas_sotfs_session_next_owned(7, id); assert(id == 3);
    id = lucas_sotfs_session_next_owned(7, id); assert(id == 8);
    id = lucas_sotfs_session_next_owned(7, id); assert(id == 0);  /* done */
    /* clear session 7 leaves session 9 untouched */
    lucas_sotfs_session_clear(7);
    assert(lucas_sotfs_session_owner(3) == 0);
    assert(lucas_sotfs_session_owner(8) == 0);
    assert(lucas_sotfs_session_owner(4) == 9);
    assert(lucas_sotfs_session_next_owned(9, 0) == 4);
}

/* Borrar un archivo de la base: deja de existir para la sesion y para nadie mas. */
static void test_hide_base(void) {
    lucas_sotfs_session_init();
    assert(lucas_sotfs_session_hide(5, 7) == 0);
    assert(lucas_sotfs_session_hide(5, 7) == 0);         /* idempotente · no gasta otro lugar */
    assert(lucas_sotfs_session_visible(5, 7) == 0);
    assert(lucas_sotfs_session_visible(5, 9) == 1);      /* la otra sesion lo sigue viendo */
    assert(lucas_sotfs_session_visible(5, 0) == 1);      /* y el operador tambien */
    assert(lucas_sotfs_session_visible(6, 7) == 1);
    assert(lucas_sotfs_session_unhide(5, 7) == 1);
    assert(lucas_sotfs_session_unhide(5, 7) == 0);
    assert(lucas_sotfs_session_visible(5, 7) == 1);
    /* el operador no borra por aca, y la tabla llena se dice */
    assert(lucas_sotfs_session_hide(5, 0) == -28);
    for (int i = 1; i <= LUCAS_SOTFS_SESS_HIDDEN; i++) assert(lucas_sotfs_session_hide(i, 7) == 0);
    assert(lucas_sotfs_session_hide(LUCAS_SOTFS_SESS_HIDDEN + 1, 7) == -28);
    assert(lucas_sotfs_session_visible(LUCAS_SOTFS_SESS_HIDDEN + 1, 7) == 1);
    /* al terminar la sesion se devuelve todo: el numero de sesion se reusa */
    lucas_sotfs_session_clear(7);
    assert(lucas_sotfs_session_visible(1, 7) == 1);
    assert(lucas_sotfs_session_hide(1, 9) == 0);
}

/* chmod de un archivo de la base: vale para esa vista y para nadie mas (S-017). */
static void test_mode_per_view(void) {
    lucas_sotfs_session_init();
    assert(lucas_sotfs_session_mode(5, 7) == -1);
    assert(lucas_sotfs_session_chmod(5, 7, 0100600) == 0);      /* solo los bits de permiso */
    assert(lucas_sotfs_session_mode(5, 7) == 0600);
    assert(lucas_sotfs_session_chmod(5, 7, 0) == 0);            /* 0 es un permiso, no «nada» */
    assert(lucas_sotfs_session_mode(5, 7) == 0);
    assert(lucas_sotfs_session_mode(5, 9) == -1 && lucas_sotfs_session_mode(5, 0) == -1);
    assert(lucas_sotfs_session_mode(6, 7) == -1);
    assert(lucas_sotfs_session_chmod(5, 0, 0600) == -28);       /* la verdad no pasa por aca */
    /* un inodo reusado es otro archivo */
    lucas_sotfs_session_fresh(5);
    assert(lucas_sotfs_session_mode(5, 7) == -1);
    /* se termina la vista, y el numero de sesion se reusa */
    assert(lucas_sotfs_session_chmod(5, 7, 0600) == 0);
    lucas_sotfs_session_clear(7);
    assert(lucas_sotfs_session_mode(5, 7) == -1);
    /* un grupo sin sesion se queda sin lugar el, no las sesiones; lleno, cambiar uno propio anda */
    const uint32_t g = LUCAS_COW_GROUP | 3;
    int n = 0;
    while (n < 1000 && lucas_sotfs_session_chmod(n + 1, g, 0600) == 0) n++;
    assert(n == LUCAS_SOTFS_SESS_MODES - LUCAS_SOTFS_SESS_MODES_RESERVED);
    assert(lucas_sotfs_session_chmod(1, g, 0644) == 0 && lucas_sotfs_session_mode(1, g) == 0644);
    assert(lucas_sotfs_session_chmod(1, 7, 0640) == 0 && lucas_sotfs_session_mode(1, g) == 0644);
}

static void test_bounds(void) {
    lucas_sotfs_session_init();
    /* out-of-range inode ids return base and never write out of bounds */
    assert(lucas_sotfs_session_owner(0)    == 0);
    assert(lucas_sotfs_session_owner(1025) == 0);
    lucas_sotfs_session_tag(0, 7);     /* must not write g_owner[-1] */
    lucas_sotfs_session_tag(1025, 7);  /* must not write g_owner[1024] */
    assert(lucas_sotfs_session_owner(0)    == 0);
    assert(lucas_sotfs_session_owner(1025) == 0);
    /* visible() delegates to owner() → same bounds path */
    assert(lucas_sotfs_session_visible(0, 7) == 1);  /* out-of-range → owner 0 → base-visible */
}

static void test_capacity_cap(void) {
    lucas_sotfs_session_init();
    /* charge under the cap succeeds and accumulates */
    assert(lucas_sotfs_session_charge(7, 10u*1024*1024) == 0);
    assert(lucas_sotfs_session_bytes(7) == 10u*1024*1024);
    assert(lucas_sotfs_session_charge(7, 20u*1024*1024) == 0);
    assert(lucas_sotfs_session_bytes(7) == 30u*1024*1024);
    /* a charge that would exceed the cap is rejected (-ENOSPC) and does NOT add.
     * (cap-relative so it stays a real over-cap test as the cap grows) */
    assert(lucas_sotfs_session_charge(7, (LUCAS_SOTFS_SESS_CAP_BYTES - 30u*1024*1024) + 1) == -28);
    assert(lucas_sotfs_session_bytes(7) == 30u*1024*1024);
    /* a different session has its own independent budget */
    assert(lucas_sotfs_session_charge(9, 30u*1024*1024) == 0);
    assert(lucas_sotfs_session_bytes(9) == 30u*1024*1024);
    /* uncharge frees budget back */
    lucas_sotfs_session_uncharge(7, 30u*1024*1024);
    assert(lucas_sotfs_session_bytes(7) == 0);
    /* clear resets accounting for the session */
    lucas_sotfs_session_clear(9);
    assert(lucas_sotfs_session_bytes(9) == 0);

    /* exact-cap boundary: fill a fresh session to EXACTLY the cap → succeeds
     * (the check is strict `>`); one more byte → rejected, bytes unchanged. */
    assert(lucas_sotfs_session_charge(11, LUCAS_SOTFS_SESS_CAP_BYTES) == 0);
    assert(lucas_sotfs_session_bytes(11) == LUCAS_SOTFS_SESS_CAP_BYTES);
    assert(lucas_sotfs_session_charge(11, 1) == -28);
    assert(lucas_sotfs_session_bytes(11) == LUCAS_SOTFS_SESS_CAP_BYTES);

    /* absolute apt-arc case: a 64 MiB charge must FIT — it's well over the old
     * 32 MiB cap but under the 192 MiB one (apt index/cache needs ~100+ MB).
     * This is the case that FAILS under the old cap and PASSES under 192 MiB. */
    assert(lucas_sotfs_session_charge(12, 64u*1024*1024) == 0);
    assert(lucas_sotfs_session_bytes(12) == 64u*1024*1024);

    /* table-full path: 16 distinct non-zero sessions fill all slots (session 0
     * is exempt), then a 17th distinct session has no slot → -28 (anti-DoS). */
    lucas_sotfs_session_init();
    for (uint32_t s = 1; s <= LUCAS_SOTFS_SESS_MAX; s++)
        assert(lucas_sotfs_session_charge(s, 1) == 0);
    assert(lucas_sotfs_session_charge(LUCAS_SOTFS_SESS_MAX + 1, 1) == -28);
}

/* El grafo reusa los numeros: lo que una sesion creo o borro con ese numero no pasa al archivo nuevo. */
static void test_fresh_inode(void) {
    lucas_sotfs_session_init();
    lucas_sotfs_session_tag(20, 7);
    assert(lucas_sotfs_session_visible(20, 0) == 0);
    assert(lucas_sotfs_session_hide(21, 7) == 0 && lucas_sotfs_session_hide(21, 9) == 0);
    assert(lucas_sotfs_session_hide(22, 7) == 0);
    lucas_sotfs_session_fresh(20);
    lucas_sotfs_session_fresh(21);
    assert(lucas_sotfs_session_owner(20) == 0 && lucas_sotfs_session_visible(20, 0) == 1);
    assert(lucas_sotfs_session_next_owned(7, 0) == 0);        /* el reap de la 7 ya no se lo lleva */
    assert(lucas_sotfs_session_visible(21, 7) == 1 && lucas_sotfs_session_visible(21, 9) == 1);
    assert(lucas_sotfs_session_visible(22, 7) == 0);          /* los demas quedan como estaban */
    lucas_sotfs_session_fresh(0);
    lucas_sotfs_session_fresh(LUCAS_SOTFS_SESS_MAX_INODES + 1);
}

int main(void) {
    test_fresh_inode();
    test_ownership_and_visibility();
    test_reap_iteration_and_clear();
    test_bounds();
    test_hide_base();
    test_mode_per_view();
    test_capacity_cap();
    printf("[sotfs-session-unit] MAP/VISIBILITY/REAP PASS\n");
    return 0;
}
