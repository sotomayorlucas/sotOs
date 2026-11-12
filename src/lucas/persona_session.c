/* Per-session persona context (M3) — the g_profile→per-session seam.
 *
 * A side-table mapping cow_session → persona identity (profile/tier/name/host).
 * The SSH spawn stamps each new session's persona here; truth-core renders the
 * operator view from it and the attacker read path migrates onto it over time.
 *
 * Like sotfs_session.c / cow_overlay.c this is a freestanding static-pool module
 * (no malloc, no seL4/vfs deps) so it host-unit-tests with plain `cc`.
 */
#include <lucas/persona_identity.h>   /* SOTOS_PERSONA_HOSTNAME · per-installation decoy name */
#include "lucas/persona_session.h"
#include <lucas/distro_identity.h>

typedef struct {
    uint32_t        session;
    uint8_t         used;
    lucas_persona_t p;
    uint32_t        login_uid, login_gid;   /* 0/0 = root@ · ver lucas_persona_session_set_login */
    uint32_t        login_groups[LUCAS_PERSONA_LOGIN_GROUPS];
    uint8_t         n_login_groups;
} persona_slot_t;

static persona_slot_t g_tab[LUCAS_PERSONA_SESS_MAX];

static int slot_find(uint32_t session)
{
    for (int i = 0; i < LUCAS_PERSONA_SESS_MAX; i++)
        if (g_tab[i].used && g_tab[i].session == session) return i;
    return -1;
}

void lucas_persona_session_init(void)
{
    for (int i = 0; i < LUCAS_PERSONA_SESS_MAX; i++) g_tab[i].used = 0;
}

int lucas_persona_session_set(uint32_t session, const lucas_persona_t *p)
{
    if (session == 0 || !p) return 0;          /* session 0 = operator · no ctx */
    int i = slot_find(session);
    if (i < 0) {
        for (int k = 0; k < LUCAS_PERSONA_SESS_MAX; k++)
            if (!g_tab[k].used) {
                i = k; g_tab[k].used = 1; g_tab[k].session = session;
                g_tab[k].login_uid = 0; g_tab[k].login_gid = 0; g_tab[k].n_login_groups = 0;
                break;
            }
        if (i < 0) return -28;                 /* -ENOSPC · table full (anti-DoS) */
    }
    g_tab[i].p = *p;
    return 0;
}

int lucas_persona_session_get(uint32_t session, lucas_persona_t *out)
{
    int i = slot_find(session);
    if (i < 0) return 0;
    if (out) *out = g_tab[i].p;
    return 1;
}

void lucas_persona_session_clear(uint32_t session)
{
    if (session == 0) return;
    int i = slot_find(session);
    if (i >= 0) g_tab[i].used = 0;
}

/* CON QUE USUARIO ENTRO LA SESION.  La sesion señuelo entra como root@ y el
 * invitado ve uid 0.  El pivot lateral cambiaba hostname, kernel y /etc al
 * vecino pero dejaba el uid: `ssh deploy@10.0.4.12` aterrizaba en
 * `uid=0(root)` con prompt `#` -- un login como deploy que da root es una
 * señal que se ve en la primera linea.  El usuario sigue al login igual que el
 * resto de la identidad, y vuelve a root cuando el pivot se deshace. */
void lucas_persona_session_set_login(uint32_t session, uint32_t uid, uint32_t gid)
{
    int i = slot_find(session);
    if (i < 0) return;
    g_tab[i].login_uid = uid;
    g_tab[i].login_gid = gid;
    if (uid == 0) g_tab[i].n_login_groups = 0;   /* root@ otra vez: sin lista propia */
}

void lucas_persona_session_set_groups(uint32_t session, const uint32_t *groups, int n)
{
    int i = slot_find(session);
    if (i < 0 || n < 0) return;
    if (n > LUCAS_PERSONA_LOGIN_GROUPS) n = LUCAS_PERSONA_LOGIN_GROUPS;
    for (int k = 0; k < n; k++) g_tab[i].login_groups[k] = groups[k];
    g_tab[i].n_login_groups = (uint8_t)n;
}

int lucas_persona_session_groups(uint32_t session, uint32_t *out, int cap)
{
    int i = slot_find(session);
    if (i < 0) return 0;
    int n = g_tab[i].n_login_groups < cap ? g_tab[i].n_login_groups : cap;
    for (int k = 0; k < n; k++) out[k] = g_tab[i].login_groups[k];
    return n;
}

uint32_t lucas_persona_session_uid(uint32_t session)
{
    int i = slot_find(session);
    return i < 0 ? 0 : g_tab[i].login_uid;
}

uint32_t lucas_persona_session_gid(uint32_t session)
{
    int i = slot_find(session);
    return i < 0 ? 0 : g_tab[i].login_gid;
}

/* ── EL CATALOGO DE DISTROS ───────────────────────────────────────────────
 *
 * Una fila por distro, y la fila ES la distro.  Antes esto era un `if
 * (profile == DEBIAN) … else …` aqui y OTRO igual en `handlers_proc.c` con
 * las cadenas del kernel escritas inline: dos sitios que tenian que estar de
 * acuerdo sin que nada los obligara.
 *
 * Los valores no se inventan.  Salen de la maquina de verdad —
 * `tools/fidelity/fidelity-diff.sh` los compara contra el contenedor real de
 * cada distro— y por eso estan escritos completos, con el punto y la revision:
 * `3.20.10` y no `3.20`, `6.6.30-0-lts` y no `6.6`.  Una version redondeada es
 * una huella: ningun Alpine dice `3.20` a secas en `/etc/alpine-release`.
 *
 * AGREGAR UNA DISTRO ES AGREGAR UNA FILA.  Lo que hace falta ademas es su
 * tabla de archivos en `backends_static.c` —que es contenido, no identidad— y
 * los binarios de su userland; pero QUIEN ES no se toca en ningun otro sitio.
 */
/* No es const por UNA razon: la persona diseñada (fw_cfg, ver lucas_persona_set_host) le cambia el nombre de maquina a la fila de su
 * distro al arrancar, antes de cualquier sesion.  Nada mas la escribe. */
static lucas_persona_t g_distros[] = {
    { LUCAS_PERSONA_ALPINE, 2, LUCAS_PERSONA_FAM_LINUX, "alpine-edge", SOTOS_PERSONA_HOSTNAME,
      "alpine", "Alpine Linux", "3.20.10",
      LUCAS_ALPINE_KREL,
      LUCAS_ALPINE_KVER,
      LUCAS_ALPINE_KBUILDER,
      LUCAS_ALPINE_KCC,
      "musl", "apk", "apk apk.static",
      "/bin/ash",  "\\h:\\w\\$ ",
      "/etc/alpine-release /etc/apk /lib/apk /sbin/apk /etc/crontabs /etc/periodic /etc/ssl/cert.pem",
      "build-3-20-x86-64.alpinelinux.org" },

    { LUCAS_PERSONA_DEBIAN, 2, LUCAS_PERSONA_FAM_LINUX, "debian-trixie", "debian-app-01",
      "debian", "Debian GNU/Linux", "13",
      LUCAS_DEBIAN_KREL,
      LUCAS_DEBIAN_KVER,
      LUCAS_DEBIAN_KBUILDER,
      LUCAS_DEBIAN_KCC,
      "glibc", "apt", "apt apt-get apt-cache dpkg dpkg-deb dpkg-split",
      "/bin/bash", "\\u@\\h:\\w\\$ ",
      /* `/etc/ssl/certs/ca-certificates.crt` y NO `/etc/ssl/certs`.
       *
       * Estaba el DIRECTORIO, como si fuera firma de Debian, y no lo es:
       * existe en las tres (en Leap es un enlace a /var/lib/ca-certificates/pem,
       * en Fedora a /etc/pki/tls/certs).  Lo que es de Debian es el ARCHIVO de
       * adentro.
       *
       * La regla de ocultamiento le escondia a openSUSE su propio CApath, y
       * como su OPENSSLDIR es /etc/ssl, curl llamaba
       * SSL_CTX_load_verify_locations(CAfile, CApath) con un CApath que no
       * existia · la llamada fallaba entera y no cargaba NINGUNO de los dos:
       *
       *     curl: (60) SSL certificate problem: unable to get local issuer certificate
       *
       * con el bundle de 217769 bytes ahi al lado.  Eso es lo que tuvo trabado
       * el HTTPS de openSUSE dos sesiones.  Fedora no lo sufria porque su
       * OPENSSLDIR es /etc/pki/tls y su CApath nunca pasaba por aca.
       *
       * Una regla de fidelidad escrita con una premisa equivocada rompe mas que
       * la que no se escribio: aquella se nota, esta esconde. */
      "/etc/debian_version /var/lib/dpkg /etc/apt /var/spool/cron/crontabs /etc/ssl/certs/ca-certificates.crt",
      "x86-conova-01.debian.org" },

    { LUCAS_PERSONA_FEDORA, 2, LUCAS_PERSONA_FAM_LINUX, "fedora-42", "rhel-web-01",
      "fedora", "Fedora Linux", "42",
      LUCAS_FEDORA_KREL,
      LUCAS_FEDORA_KVER,
      LUCAS_FEDORA_KBUILDER,
      LUCAS_FEDORA_KCC,
      "glibc", "dnf", "dnf dnf5 yum rpm rpm2cpio",
      "/bin/bash", "[\\u@\\h \\W]\\$ ",
      "/etc/redhat-release /etc/fedora-release /var/lib/rpm /etc/dnf /etc/yum.repos.d /var/spool/cron/root /etc/pki",
      "buildvm-x86-23.iad2.fedoraproject.org" },

    { LUCAS_PERSONA_SUSE, 2, LUCAS_PERSONA_FAM_LINUX, "suse-leap", "suse-ci-01",
      "opensuse-leap", "openSUSE Leap", "15.6",
      LUCAS_SUSE_KREL,
      LUCAS_SUSE_KVER,
      LUCAS_SUSE_KBUILDER,
      LUCAS_SUSE_KCC,
      /* zypper sobre rpm · comparte el formato de paquete con Fedora pero NO
       * el gestor, que es justo lo que este arco necesitaba probar: `rpm` es de
       * las dos familias y no se puede ocultar a ninguna. */
      "glibc", "zypper", "zypper zypp-refresh rpm rpm2cpio",
      "/bin/bash", "\\u@\\h:\\w> ",
      "/etc/zypp /var/lib/zypp /var/lib/rpm /etc/products.d /var/spool/cron/tabs /etc/ssl/ca-bundle.pem /etc/ssl/cert.pem /var/lib/ca-certificates",
      "sheep86" },
};

/* El banner, armado igual que `init/version.c` del kernel.  Sin snprintf: este
 * modulo es freestanding a proposito (se compila con `cc` suelto para el test
 * del host) y una copia acotada a mano no arrastra <stdio.h>. */
int lucas_persona_banner(const lucas_persona_t *p, char *out, int cap)
{
    if (!p || !out || cap <= 0) return 0;
    if (!p->kernel_release[0] || !p->kernel_version[0] ||
        !p->kernel_builder[0] || !p->kernel_cc[0]) return 0;

    const char *parts[] = { "Linux version ", p->kernel_release, " (",
                            p->kernel_builder, ") (", p->kernel_cc, ") ",
                            p->kernel_version, "\n" };
    int n = 0;
    for (unsigned i = 0; i < sizeof(parts)/sizeof(parts[0]); ++i)
        for (const char *c = parts[i]; *c; ++c) {
            if (n >= cap - 1) { out[n] = 0; return 0; }  /* no cabe · 0, no verdad a medias */
            out[n++] = *c;
        }
    out[n] = 0;
    return n;
}

/* Sin <string.h>: este modulo es freestanding a proposito (se compila suelto
 * con `cc` para el test del host y se enlaza dentro del sotshell). */
static int p_streq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}
static int p_prefix(const char *full, const char *pre)
{
    while (*pre) { if (*full != *pre) return 0; ++full; ++pre; }
    return 1;
}

/* ── BUSCAR UNA PERSONA POR NOMBRE ───────────────────────────────────────────
 *
 * Coincidencia exacta primero (`os_id` o nombre de operador), y si no hay,
 * prefijo — pero un prefijo que le calce a DOS personas devuelve -2 en vez de
 * elegir una.  Adivinar cual queria el operador es como se cambia la identidad
 * de un box por un tipeo, que es justo lo que este arco vino a sacar. */
int lucas_persona_pkg_owns(const lucas_persona_t *p, const char *bin)
{
    if (!p || !bin || !bin[0]) return 0;
    const char *s = p->pkg_bins;
    while (*s) {
        while (*s == ' ') ++s;
        if (!*s) break;
        const char *w = s;
        while (*s && *s != ' ') ++s;
        /* palabra entera · [w, s) contra bin */
        const char *b = bin;
        const char *q = w;
        while (q < s && *b && *q == *b) { ++q; ++b; }
        if (q == s && *b == 0) return 1;
    }
    return 0;
}

/* Ver el campo `layout` en el encabezado.  Coincide la firma entera o algo
 * DEBAJO de ella: `/etc/apk` le calza a `/etc/apk/repositories` pero no a
 * `/etc/apkfoo`, que seria otra cosa con el mismo prefijo de letras. */
int lucas_persona_layout_owns(const lucas_persona_t *p, const char *path)
{
    if (!p || !path || !path[0]) return 0;
    const char *s = p->layout;
    while (*s) {
        while (*s == ' ') ++s;
        if (!*s) break;
        const char *w = s;
        while (*s && *s != ' ') ++s;
        const char *a = path, *q = w;
        while (q < s && *a && *q == *a) { ++q; ++a; }
        if (q == s && (*a == 0 || *a == '/')) return 1;   /* la firma, o debajo */
    }
    return 0;
}

int lucas_persona_find(const char *name)
{
    if (!name || !name[0]) return -1;
    int n = lucas_persona_count();

    for (int i = 0; i < n; ++i) {
        const lucas_persona_t *p = &g_distros[i];
        if (p_streq(p->os_id, name) || p_streq(p->name, name)) return i;
    }
    int hit = -1;
    for (int i = 0; i < n; ++i) {
        const lucas_persona_t *p = &g_distros[i];
        if (p_prefix(p->os_id, name) || p_prefix(p->name, name)) {
            if (hit >= 0) return -2;          /* ambiguo · no se adivina */
            hit = i;
        }
    }
    return hit;
}

/* EL NOMBRE DE MAQUINA DE UNA DISTRO, DESDE LA PERSONA DISEÑADA · uname, /proc/sys/kernel/hostname, el prompt y el canario leen el
 * nombre de la fila; la persona lo trae por fw_cfg.  Se copia el VIEJO en `old` para que la capa de archivos lo reemplace donde lo
 * diga (backends_static.c, lucas_static_overlay_install).  Devuelve 0 si la fila existe. */
int lucas_persona_set_host(int idx, const char *host, char *old, int old_cap)
{
    if (idx < 0 || idx >= lucas_persona_count() || !host || !host[0]) return -1;
    int k = 0; while (host[k]) ++k;
    if (k >= (int)sizeof g_distros[idx].host) return -2;          /* no entra: se rechaza, no se corta (un nombre cortado es otro) */
    if (old && old_cap > 0) { int j = 0; for (; g_distros[idx].host[j] && j < old_cap - 1; ++j) old[j] = g_distros[idx].host[j]; old[j] = 0; }
    for (int j = 0; j <= k; ++j) g_distros[idx].host[j] = host[j];
    return 0;
}

int lucas_persona_count(void)
{ return (int)(sizeof(g_distros) / sizeof(g_distros[0])); }

const lucas_persona_t *lucas_persona_at(int i)
{ return (i >= 0 && i < lucas_persona_count()) ? &g_distros[i] : 0; }

void lucas_persona_for_profile(uint8_t profile, lucas_persona_t *out)
{
    if (!out) return;
    for (int i = 0; i < lucas_persona_count(); ++i) {
        if (g_distros[i].profile != profile) continue;
        *out = g_distros[i];
        return;
    }
    /* UN PERFIL QUE NO EXISTE CAE EN LA PRIMERA, y eso es deliberado: la
     * alternativa —devolver una persona vacia— haria que la sesion conteste
     * un `uname` sin nodename y un `/etc/os-release` sin ID, que es una
     * huella mucho mas grande que llevar la identidad equivocada. */
    *out = g_distros[0];
}

void lucas_persona_default(lucas_persona_t *out)
{
    lucas_persona_for_profile(LUCAS_PERSONA_ALPINE, out);
}
