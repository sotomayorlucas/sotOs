/* Host unit · per-session persona context (M3): set/get key the persona by
 * cow_session independently, session 0 is ignored, overwrite reuses the slot,
 * clear isolates one session, the table is bounded (anti-DoS), and the default
 * persona is the canonical Alpine identity. */
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include "lucas/persona_session.h"
#include <lucas/distro_identity.h>

static void test_set_get_per_session(void) {
    lucas_persona_session_init();
    lucas_persona_t a = { .profile = 0, .tier = 2 };
    strcpy(a.name, "alpine-edge"); strcpy(a.host, "prod-db-01");
    lucas_persona_t b = { .profile = 1, .tier = 0 };
    strcpy(b.name, "ubuntu-srv");  strcpy(b.host, "web-07");
    assert(lucas_persona_session_set(7, &a) == 0);
    assert(lucas_persona_session_set(9, &b) == 0);

    lucas_persona_t o;
    assert(lucas_persona_session_get(7, &o) == 1);
    assert(o.profile == 0 && o.tier == 2);
    assert(strcmp(o.name, "alpine-edge") == 0 && strcmp(o.host, "prod-db-01") == 0);
    /* session 9 is INDEPENDENT — different persona, not the global mask */
    assert(lucas_persona_session_get(9, &o) == 1);
    assert(o.profile == 1 && strcmp(o.host, "web-07") == 0);
    /* an unknown session has no persona */
    assert(lucas_persona_session_get(5, &o) == 0);
}

static void test_session0_ignored(void) {
    lucas_persona_session_init();
    lucas_persona_t a = { .profile = 0, .tier = 2 };
    assert(lucas_persona_session_set(0, &a) == 0);   /* ignored, not an error */
    lucas_persona_t o;
    assert(lucas_persona_session_get(0, &o) == 0);   /* session 0 = operator, no ctx */
}

/* El usuario con que entro la sesion: root@ (0/0) al crearla; el pivot lateral
 * lo cambia y lo devuelve; cambiar la persona (el pivot y su vuelta llaman a
 * set) no lo toca; una sesion sin persona no tiene login que cambiar. */
static void test_login_user(void) {
    lucas_persona_session_init();
    lucas_persona_t a = { .profile = 0, .tier = 2 }, d = { .profile = 1, .tier = 2 };
    assert(lucas_persona_session_set(7, &a) == 0);
    assert(lucas_persona_session_uid(7) == 0 && lucas_persona_session_gid(7) == 0);
    assert(lucas_persona_session_set(7, &d) == 0);           /* ssh deploy@10.0.4.12 */
    lucas_persona_session_set_login(7, 1000, 1000);
    assert(lucas_persona_session_uid(7) == 1000 && lucas_persona_session_gid(7) == 1000);
    assert(lucas_persona_session_set(9, &a) == 0);            /* otra sesion: root@ */
    assert(lucas_persona_session_uid(9) == 0);
    assert(lucas_persona_session_set(7, &a) == 0);            /* exit: la persona vuelve... */
    assert(lucas_persona_session_uid(7) == 1000);             /* ...y el login lo devuelve quien la restaura */
    lucas_persona_session_set_login(7, 0, 0);
    assert(lucas_persona_session_uid(7) == 0);
    lucas_persona_session_set_login(5, 1000, 1000);           /* sin persona: no-op */
    assert(lucas_persona_session_uid(5) == 0);
    {   /* los grupos: los del login, y root@ otra vez los borra */
        lucas_persona_session_set_login(7, 1000, 1000);
        const uint32_t g[] = { 1000, 27, 998, 100 };
        lucas_persona_session_set_groups(7, g, 4);
        uint32_t out[LUCAS_PERSONA_LOGIN_GROUPS];
        assert(lucas_persona_session_groups(7, out, LUCAS_PERSONA_LOGIN_GROUPS) == 4);
        assert(out[0] == 1000 && out[1] == 27 && out[3] == 100);
        assert(lucas_persona_session_groups(7, out, 2) == 2);        /* respeta cap */
        lucas_persona_session_set_login(7, 0, 0);
        assert(lucas_persona_session_groups(7, out, LUCAS_PERSONA_LOGIN_GROUPS) == 0);
    }
    lucas_persona_session_clear(7);                           /* el slot reusado nace root@ */
    lucas_persona_session_set_login(9, 34, 34);
    lucas_persona_session_clear(9);
    assert(lucas_persona_session_set(11, &a) == 0);
    assert(lucas_persona_session_uid(11) == 0);
}

static void test_overwrite_reuses_slot(void) {
    lucas_persona_session_init();
    lucas_persona_t a  = { .profile = 0, .tier = 2 }; strcpy(a.name,  "alpine-edge");
    lucas_persona_t a2 = { .profile = 0, .tier = 1 }; strcpy(a2.name, "alpine-lts");
    assert(lucas_persona_session_set(7, &a)  == 0);
    assert(lucas_persona_session_set(7, &a2) == 0);  /* overwrite same session */
    lucas_persona_t o;
    assert(lucas_persona_session_get(7, &o) == 1);
    assert(o.tier == 1 && strcmp(o.name, "alpine-lts") == 0);
    /* overwrite must NOT have consumed a second slot: fill the rest + 1 over */
    for (uint32_t s = 1; s <= LUCAS_PERSONA_SESS_MAX; s++)
        if (s != 7) (void)lucas_persona_session_set(s, &a);
    /* 16 slots used (1..16 incl. the reused 7) → a 17th distinct session fails */
    assert(lucas_persona_session_set(LUCAS_PERSONA_SESS_MAX + 1, &a) == -28);
}

static void test_clear_isolates(void) {
    lucas_persona_session_init();
    lucas_persona_t a = { .profile = 0 };
    lucas_persona_session_set(7, &a);
    lucas_persona_session_set(9, &a);
    lucas_persona_session_clear(7);
    lucas_persona_t o;
    assert(lucas_persona_session_get(7, &o) == 0);   /* reaped */
    assert(lucas_persona_session_get(9, &o) == 1);   /* sibling untouched */
    lucas_persona_session_clear(0);                  /* no-op, must not crash */
    assert(lucas_persona_session_get(9, &o) == 1);
}

static void test_table_full(void) {
    lucas_persona_session_init();
    lucas_persona_t a = { .profile = 0 };
    for (uint32_t s = 1; s <= LUCAS_PERSONA_SESS_MAX; s++)
        assert(lucas_persona_session_set(s, &a) == 0);
    assert(lucas_persona_session_set(LUCAS_PERSONA_SESS_MAX + 1, &a) == -28);
    /* an existing session can still be overwritten even when full */
    assert(lucas_persona_session_set(1, &a) == 0);
}

static void test_default_is_canonical_alpine(void) {
    lucas_persona_t d;
    lucas_persona_default(&d);
    assert(d.profile == 0 && d.tier == 2);
    assert(strcmp(d.name, "alpine-edge") == 0);
    assert(strcmp(d.host, "prod-db-01")  == 0);
}

static void test_for_profile_two_personas(void) {
    lucas_persona_t a, u, x;
    lucas_persona_for_profile(LUCAS_PERSONA_ALPINE, &a);
    lucas_persona_for_profile(LUCAS_PERSONA_DEBIAN, &u);
    /* the two personas are DISTINCT, each internally coherent */
    assert(a.profile == LUCAS_PERSONA_ALPINE && strcmp(a.host, "prod-db-01") == 0);
    assert(u.profile == LUCAS_PERSONA_DEBIAN && strcmp(u.host, "debian-app-01") == 0);
    assert(strcmp(a.name, u.name) != 0 && strcmp(a.host, u.host) != 0);
    /* an unknown profile falls back to Alpine (the canonical) */
    /* ── LA HISTORIA COMPLETA VIENE EN EL MISMO REGISTRO ─────────────────
     *
     * Antes el struct llevaba solo nombre y hostname, y el kernel de cada
     * distro estaba escrito aparte en `handlers_proc.c`.  Dos sitios que
     * tenian que estar de acuerdo sin que nada los obligara — y el dia que
     * uno se olvide, una sesion dice Debian por `uname -r` y Alpine por
     * `/etc/os-release`, que es la contradiccion que un analista necesita.
     *
     * Se comprueban los CAMPOS, no solo que esten: una version redondeada
     * («3.20» donde va «3.20.10») es una huella, porque ningun Alpine real
     * escribe eso en `/etc/alpine-release`. */
    assert(strcmp(a.os_id, "alpine") == 0);
    assert(strcmp(a.os_version, "3.20.10") == 0);
    assert(strcmp(a.kernel_release, "6.6.30-0-lts") == 0);
    assert(strcmp(a.libc, "musl") == 0 && strcmp(a.pkg, "apk") == 0);

    assert(strcmp(u.os_id, "debian") == 0);
    assert(strcmp(u.kernel_release, "6.12.43+deb13-amd64") == 0);
    assert(strcmp(u.libc, "glibc") == 0 && strcmp(u.pkg, "apt") == 0);

    /* Y LAS DOS HISTORIAS DIVERGEN EN TODOS LOS EJES · que dos distros
     * compartan un campo de identidad es justamente lo que delata que la
     * persona es una mascara y no una maquina. */
    assert(strcmp(a.host, u.host) != 0);
    assert(strcmp(a.os_id, u.os_id) != 0);
    assert(strcmp(a.kernel_release, u.kernel_release) != 0);
    assert(strcmp(a.libc, u.libc) != 0);
    assert(strcmp(a.pkg, u.pkg) != 0);

    /* EL CATALOGO SE PUEDE RECORRER SIN SABER QUE HAY · quien liste las
     * distros —el operador, `sotctl`, el selector— no tiene que conocerlas,
     * o agregar una seria tocarlo a el tambien. */
    assert(lucas_persona_count() >= 2);
    for (int i = 0; i < lucas_persona_count(); ++i) {
        const lucas_persona_t *p = lucas_persona_at(i);
        assert(p && p->host[0] && p->os_id[0] && p->kernel_release[0]);
        assert(p->libc[0] && p->pkg[0]);
    }
    assert(lucas_persona_at(-1) == 0);
    assert(lucas_persona_at(lucas_persona_count()) == 0);

    lucas_persona_for_profile(99, &x);
    assert(x.profile == LUCAS_PERSONA_ALPINE && strcmp(x.host, "prod-db-01") == 0);
}

int main(void) {
    test_set_get_per_session();
    test_session0_ignored();
    test_login_user();
    test_overwrite_reuses_slot();
    test_clear_isolates();
    test_table_full();
    test_default_is_canonical_alpine();
    test_for_profile_two_personas();
    /* ── EL BANNER SE COMPONE, Y TIENE QUE DAR EXACTAMENTE EL DE LA DISTRO ──
     *
     * Esta es la asercion que cierra el agujero: si alguien cambia
     * `kernel_release` en el catalogo y se olvida de `/proc/version`, ya no hay
     * nada que olvidar —el banner sale de ese campo— pero si alguien toca el
     * FORMATO (una parentesis, un espacio, el "\n" final) esto lo atrapa
     * comparando contra la cadena de la distro real, byte a byte. */
    {
        char b[LUCAS_PERSONA_BANNER_MAX];
        lucas_persona_t pa, pd;
        lucas_persona_for_profile(LUCAS_PERSONA_ALPINE, &pa);
        lucas_persona_for_profile(LUCAS_PERSONA_DEBIAN, &pd);

        assert(lucas_persona_banner(&pa, b, sizeof b) > 0);
        assert(strcmp(b, LUCAS_ALPINE_BANNER) == 0);
        assert(lucas_persona_banner(&pd, b, sizeof b) > 0);
        assert(strcmp(b, LUCAS_DEBIAN_BANNER) == 0);

        /* uname -r y uname -v son PEDAZOS del banner · no se pueden separar */
        lucas_persona_banner(&pa, b, sizeof b);
        assert(strstr(b, pa.kernel_release) != NULL);
        assert(strstr(b, pa.kernel_version) != NULL);

        /* Un buffer que no alcanza devuelve 0 · media verdad seria peor que
         * ninguna: un `/proc/version` truncado es un tell de una linea. */
        char tiny[8];
        assert(lucas_persona_banner(&pa, tiny, sizeof tiny) == 0);
        assert(lucas_persona_banner(&pa, b, 0) == 0);

        /* Toda distro del catalogo tiene las cuatro piezas · agregar una fila
         * sin builder/cc dejaria su /proc/version vacio, y eso se nota. */
        for (int i = 0; i < lucas_persona_count(); ++i) {
            const lucas_persona_t *q = lucas_persona_at(i);
            assert(lucas_persona_banner(q, b, sizeof b) > 0);
            /* y ninguna pieza puede haber quedado TRUNCADA por el ancho del
             * campo · el builder de Fedora es `mockbuild@` + 32 hex y entraba
             * justo fuera de los 40 que habia.  Un banner con el builder
             * cortado a la mitad es un tell peor que no tener banner. */
            assert(strstr(b, q->kernel_builder) != NULL);
            assert(strstr(b, q->kernel_cc)      != NULL);
        }

        /* FEDORA · la fila que probo que el refactor sirvio.  El banner sale
         * de las cuatro piezas que se extrajeron del `vmlinuz` oficial, no de
         * una cadena escrita a mano en otro archivo. */
        lucas_persona_t pf;
        lucas_persona_for_profile(LUCAS_PERSONA_FEDORA, &pf);
        assert(pf.profile == LUCAS_PERSONA_FEDORA);
        assert(strcmp(pf.os_id, "fedora") == 0);
        assert(strcmp(pf.pkg,   "dnf")    == 0);
        assert(strcmp(pf.libc,  "glibc")  == 0);
        assert(lucas_persona_banner(&pf, b, sizeof b) > 0);
        assert(strcmp(b, LUCAS_FEDORA_BANNER) == 0);

        /* Las tres distros tienen que DIVERGIR en el kernel · si dos filas
         * comparten release, una de las dos se copio y no se edito. */
        assert(strcmp(pa.kernel_release, pd.kernel_release) != 0);
        assert(strcmp(pa.kernel_release, pf.kernel_release) != 0);
        assert(strcmp(pd.kernel_release, pf.kernel_release) != 0);
        assert(strcmp(pa.host, pd.host) != 0 && strcmp(pa.host, pf.host) != 0 &&
               strcmp(pd.host, pf.host) != 0);
    }

    printf("persona_session_unit: OK\n");
    return 0;
}
