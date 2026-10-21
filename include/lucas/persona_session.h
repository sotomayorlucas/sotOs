#ifndef LUCAS_PERSONA_SESSION_H
#define LUCAS_PERSONA_SESSION_H
#include <stdint.h>

/*
 * Per-session persona context (M3) — the g_profile→per-session seam.
 *
 * Today the attacker-visible persona is a GLOBAL mask (g_profile + the Tier-2
 * canary table): every concurrent SSH session wears the same identity.  This
 * module is the structural seam that makes the persona a PER-SESSION fact keyed
 * by cow_session, so multi-persona coexistence becomes possible (Alpine is the
 * canonical persona today; a future FULL persona keys off the same table — ONE
 * story per session).  truth-core renders the operator's view from this record;
 * the attacker read path migrates onto it incrementally.
 *
 * Freestanding static-pool module (mirrors sotfs_session.c): no malloc, no
 * seL4/vfs deps — so it compiles standalone with `cc` for the host unit test.
 * The profile is a plain uint8_t (NOT lucas_profile_t) to keep it dep-free; the
 * values match lucas_profile_t (0 = ALPINE, 1 = DEBIAN, 2 = FEDORA).
 */
#define LUCAS_PERSONA_SESS_MAX   16   /* concurrent sessions (== sotfs sess max) */
#define LUCAS_PERSONA_NAME_MAX   16   /* operator persona label */
#define LUCAS_PERSONA_HOST_MAX   24   /* attacker-visible nodename */
/* El nombre del CONSTRUCTOR de paquetes es mucho mas largo que un nodename:
 * «buildvm-x86-23.iad2.fedoraproject.org» son 37 caracteres.  Compartir el
 * tope de 24 truncaba las cadenas en silencio —el compilador lo avisaba y yo
 * no lo vi— y `rpm -qi` habria mostrado un Build Host cortado a la mitad, que
 * es peor que no mostrarlo. */
#define LUCAS_PERSONA_BUILDHOST_MAX 48
#define LUCAS_PERSONA_ID_MAX     16   /* os-release ID= · "alpine", "debian"  */
#define LUCAS_PERSONA_OSNAME_MAX 32   /* os-release NAME= · "Alpine Linux"    */
#define LUCAS_PERSONA_VER_MAX    24   /* os-release VERSION_ID= · "3.20.10"   */
#define LUCAS_PERSONA_KREL_MAX   40   /* uname -r · "6.6.30-0-lts"            */
#define LUCAS_PERSONA_KVER_MAX   80   /* uname -v · SUSE agrega el hash del commit */
#define LUCAS_PERSONA_KBLD_MAX   48   /* quien compilo · Fedora usa mockbuild@<32 hex> */
#define LUCAS_PERSONA_KCC_MAX   128   /* con que · SUSE mete la version de ld entera */
#define LUCAS_PERSONA_BANNER_MAX 256  /* el banner compuesto · /proc/version  */
#define LUCAS_PERSONA_TOOL_MAX    8   /* "musl"/"glibc" · "apk"/"apt"/"dnf"   */
#define LUCAS_PERSONA_PKGBIN_MAX 64   /* los binarios del gestor, separados por espacio */
#define LUCAS_PERSONA_SHELL_MAX  16   /* $SHELL · "/bin/ash" · "/bin/bash"    */
#define LUCAS_PERSONA_PS1_MAX    32   /* el prompt · lo que el atacante VE    */

/* ── LA HISTORIA DE UNA DISTRO, EN UN SOLO REGISTRO ───────────────────────
 *
 * Antes este struct llevaba solo el nombre y el hostname, y EL RESTO de lo
 * que una distro dice de si misma estaba repartido: la version del kernel en
 * `handlers_proc.c` (un `if (profile == DEBIAN)` con las cadenas inline), el
 * `/etc/os-release` en `backends_static.c`, el hostname otra vez en su tabla
 * de archivos.
 *
 * Eso no es un problema de estilo.  Agregar una distro obligaba a tocar cada
 * uno de esos sitios, y el dia que se olvide uno, una sesion contesta Fedora
 * por `uname` y Alpine por `/etc/os-release` — que es EXACTAMENTE la
 * incoherencia que `persona-coherence-gate` existe para atrapar, escrita por
 * nosotros mismos.
 *
 * Ahora la historia es UN dato.  Cada sitio que la cuenta la LEE de aqui, y
 * agregar una distro es una fila.
 *
 * Los campos son de tamaño fijo a proposito: este modulo es freestanding —
 * sin malloc, sin seL4, sin vfs— para poder probarlo en el host con `cc`, y
 * un puntero a una cadena de otro sitio volveria a repartir el hecho. */
/* LA FAMILIA DE SISTEMA · una persona no tiene por que ser Linux.
 *
 * Esta aqui desde ahora, con las tres constantes, porque el arco de Windows y
 * macOS ya esta pedido y porque el costo de NO tenerla se conoce: todo este
 * trabajo fue sacar booleanos de dos valores que decidian sobre hechos de
 * tres.  Un `es_linux` implicito —que es lo que hay hoy, en forma de codigo que
 * da por sentado `uname`, `/proc` y una libc— es el mismo defecto esperando.
 *
 * Hoy las tres filas son LINUX y nada mas lee este campo todavia.  Lo que
 * compra es que el dia que entre una fila WINDOWS, los caminos que asumen
 * Linux se puedan preguntar en voz alta en vez de contestar que si. */
#define LUCAS_PERSONA_FAM_LINUX    0
#define LUCAS_PERSONA_FAM_WINDOWS  1
#define LUCAS_PERSONA_FAM_MACOS    2
#define LUCAS_PERSONA_LAYOUT_MAX   224

typedef struct {
    uint8_t profile;                      /* lucas_profile_t (0=alpine,1=debian,2=fedora) */
    uint8_t tier;                         /* containment tier (2 = the canary surface) */
    uint8_t family;                       /* LUCAS_PERSONA_FAM_* · linux hoy */
    char    name[LUCAS_PERSONA_NAME_MAX]; /* operator label, e.g. "alpine-edge" */
    char    host[LUCAS_PERSONA_HOST_MAX]; /* attacker-visible nodename, e.g. "prod-db-01" */

    /* Lo que la distro dice de si misma · `/etc/os-release`. */
    char    os_id[LUCAS_PERSONA_ID_MAX];       /* ID=        · "alpine"       */
    char    os_name[LUCAS_PERSONA_OSNAME_MAX]; /* NAME=      · "Alpine Linux" */
    char    os_version[LUCAS_PERSONA_VER_MAX]; /* VERSION_ID= · "3.20.10"     */

    /* Lo que el kernel dice · `uname -r` y `uname -v`, que TIENEN que
     * coincidir con `/proc/version` y `/proc/sys/kernel/osrelease`.  Tres sitios
     * que leen el mismo campo no se pueden contradecir. */
    char    kernel_release[LUCAS_PERSONA_KREL_MAX];
    char    kernel_version[LUCAS_PERSONA_KVER_MAX];

    /* Las otras dos piezas del `linux_banner` · quien lo compilo y con que.
     * Estan aqui y no como una cadena de `/proc/version` ya armada porque un
     * kernel tampoco guarda el banner: lo CONCATENA.  Mientras las cuatro
     * piezas vivan juntas, `uname -r`, `uname -v` y `/proc/version` no se
     * pueden contradecir — no por disciplina, por construccion. */
    char    kernel_builder[LUCAS_PERSONA_KBLD_MAX];
    char    kernel_cc[LUCAS_PERSONA_KCC_MAX];

    /* Con que esta construida y con que se instala · no son cosmeticos: la
     * libc decide que binarios corren, y el gestor de paquetes es por donde
     * un atacante trae lo que le falta. */
    char    libc[LUCAS_PERSONA_TOOL_MAX];  /* "musl" · "glibc"        */
    char    pkg[LUCAS_PERSONA_TOOL_MAX];   /* "apk" · "apt" · "dnf"   */

    /* LOS BINARIOS DE ESE GESTOR, separados por espacios · "apt apt-get dpkg".
     *
     * Estan en la FILA y no en una tabla dentro del codigo que oculta, porque
     * esa tabla ya se escribio a mano una vez —M_APK/M_APT/M_DNF— y el dia que
     * entre openSUSE con `zypper` no la encuentra, deja `mine` en NULL y no
     * oculta NADA: el box nuevo mostraria apk, apt, dpkg y rpm a la vez.  Un
     * caso que el codigo no reconoce y contesta que si es el mismo defecto que
     * este arco lleva sacando en todos lados.
     *
     * Sirven para dos cosas a la vez: los de UNA persona se muestran, y los de
     * las OTRAS del catalogo se ocultan — sin que nadie tenga que enumerar las
     * familias en ningun lado. */
    char    pkg_bins[LUCAS_PERSONA_PKGBIN_MAX];

    /* EL PROMPT ES LO QUE EL ATACANTE VE EN CADA LINEA · y las tres distros
     * traen uno distinto de fabrica: Alpine `\h:\w\$ ` (su /etc/profile),
     * Debian `\u@\h:\w\$ ` (el ~/.bashrc de skel), Fedora `[\u@\h \W]\$ `
     * (su /etc/bashrc).  Servir el de Alpine en una Fedora se nota antes que
     * cualquier archivo, porque esta en pantalla todo el tiempo.
     *
     * Sin esto bash usa su propio default `\s-\v\$ ` → `bash-5.2#`, que no
     * es el de NINGUNA distro: un box que ningun administrador configuro. */
    char    shell[LUCAS_PERSONA_SHELL_MAX];
    char    ps1[LUCAS_PERSONA_PS1_MAX];

    /* LAS RUTAS QUE SOLO ESTA DISTRO TIENE, separadas por espacios.
     *
     * Mismo motivo que `pkg_bins`, y el mismo defecto evitado.  El tier 2 —la
     * superficie que ve el atacante— sirve UNA sola tabla de archivos para las
     * cuatro personas, y esa tabla tiene forma de Alpine.  Asi que un box que
     * dice ser «Fedora Linux 42» servia, a la vez:
     *
     *     /etc/alpine-release        (lo dice todo en una linea)
     *     /etc/apk/repositories      · /lib/apk/db/installed
     *     /etc/crontabs/root         · /etc/periodic/{15min,hourly,daily,...}
     *
     * Un `ls /etc` alcanza.  No hace falta ni mirar el kernel, que es lo unico
     * que la propuesta acepta que sea fachada.
     *
     * Con esto la tabla del canario puede tener la UNION de las cuatro
     * disposiciones y cada sesion ve solo la suya: lo que pertenece a otra
     * persona del catalogo y no a la mia, no existe.  Una ruta puede ser de
     * varias (`/var/lib/rpm` es de Fedora y de openSUSE) · se lista en las dos.
     *
     * Agregar una distro es agregar una fila, como con los gestores. */
    char    layout[LUCAS_PERSONA_LAYOUT_MAX];

    /* QUIEN CONSTRUYO LOS PAQUETES · lo que `rpm -qi` llama «Build Host».
     *
     * Mismo tipo de hecho que `kernel_builder`, y por eso vive al lado.  El
     * facade de rpm contestaba `buildvm-x86-23.iad2.fedoraproject.org` para
     * TODAS las personas, asi que la caja openSUSE decia que sus paquetes los
     * compilo Fedora.  Una fila mas por distro; nadie tiene que enumerar las
     * familias en el codigo que lo imprime. */
    char    pkg_buildhost[LUCAS_PERSONA_BUILDHOST_MAX];
} lucas_persona_t;

/* Cuantas distros conoce lucAs, y como recorrerlas.  Quien quiera LISTARLAS
 * —el operador, `sotctl`, el selector round-robin— no tiene que saber cuales
 * son ni cuantas: si lo supiera, agregar una seria tocarlo a el tambien. */
/* 1 si `path` cae dentro de una de las rutas firma de `p` (la firma, o algo
 * debajo de ella).  Ver el campo `layout`. */
int  lucas_persona_layout_owns(const lucas_persona_t *p, const char *path);

int  lucas_persona_count(void);
/* La persona diseñada (fw_cfg) le pone su nombre de maquina a la fila de su distro · 0 si entro, -2 si no cabe. */
int  lucas_persona_set_host(int idx, const char *host, char *old, int old_cap);
const lucas_persona_t *lucas_persona_at(int i);

/* Resuelve un NOMBRE a un indice del catalogo · devuelve -1 si no hay ninguna,
 * o -2 si el nombre es ambiguo (dos personas empiezan igual).
 *
 * Acepta el `os_id` ("fedora"), el nombre de operador ("fedora-42") o un
 * prefijo sin ambiguedad ("fed").  Existe para que el operador escriba el
 * nombre de la distro y no un numero, y sobre todo para que AGREGAR UNA FILA
 * la haga elegible sin tocar ningun parser: el selector del sotshell hacia
 * `*a == 'a' ? 0 : *a == 'd' ? 1 : auto`, asi que Fedora no era elegible y
 * Windows tampoco lo iba a ser. */
int  lucas_persona_find(const char *name);

/* 1 si `bin` (un nombre de archivo suelto, sin directorio) es uno de los
 * binarios del gestor de `p`.  Compara palabras enteras: con una subcadena se
 * ocultaria `/usr/bin/adapter` por llevar "apt" adentro. */
int  lucas_persona_pkg_owns(const lucas_persona_t *p, const char *bin);

void lucas_persona_session_init(void);

/* Register/overwrite `session`'s persona (session 0 is ignored → returns 0).
 * Returns 0 on success, or -28 (-ENOSPC) when the table is full and `session`
 * is new (anti-DoS · an existing session can always be overwritten). */
int  lucas_persona_session_set(uint32_t session, const lucas_persona_t *p);

/* Look up `session`'s persona into *out.  Returns 1 if found, 0 otherwise. */
int  lucas_persona_session_get(uint32_t session, lucas_persona_t *out);

/* Reap a session's persona context (SSH disconnect).  No-op for session 0. */
void lucas_persona_session_clear(uint32_t session);

/* The user the session is logged in as · uid/gid 0 (root@) unless a lateral
 * pivot landed it on a neighbour as another user (deploy@10.0.4.12 → 1000).
 * set_login is a no-op for a session with no persona; get returns 0 for one. */
void     lucas_persona_session_set_login(uint32_t session, uint32_t uid, uint32_t gid);
uint32_t lucas_persona_session_uid(uint32_t session);
uint32_t lucas_persona_session_gid(uint32_t session);
/* ...and its group list as initgroups(3) builds it: the primary group, then
 * the supplementary ones in /etc/group order.  Up to LUCAS_PERSONA_LOGIN_GROUPS;
 * get returns how many it wrote (0 for root@ or a session with no persona). */
#define LUCAS_PERSONA_LOGIN_GROUPS 8
void lucas_persona_session_set_groups(uint32_t session, const uint32_t *groups, int n);
int  lucas_persona_session_groups(uint32_t session, uint32_t *out, int cap);

/* The canonical persona (Alpine).  The SINGLE definition the SSH spawn stamps
 * onto each new session — "what Alpine looks like" lives in ONE place. */
void lucas_persona_default(lucas_persona_t *out);

/* Persona profiles (mirror lucas_profile_t · kept as plain ints here). */
#define LUCAS_PERSONA_ALPINE   0
#define LUCAS_PERSONA_DEBIAN   1
#define LUCAS_PERSONA_FEDORA   2
#define LUCAS_PERSONA_SUSE     3

/* The canonical persona for a profile — Alpine (prod-db-01, musl) or Ubuntu
 * (a coherent glibc box).  The round-robin SSH spawn stamps the chosen one.
 * Unknown profiles fall back to Alpine.  host MUST match that persona's
 * /etc/hostname so `uname -n` stays coherent. */
void lucas_persona_for_profile(uint8_t profile, lucas_persona_t *out);

/* Arma el `linux_banner` de `p` en `out` (que es lo que sirve `/proc/version`,
 * y con un sello de tiempo delante, la primera linea de `dmesg`).  Devuelve el
 * largo escrito, o 0 si falta alguna de las cuatro piezas.  El formato es el
 * de `init/version.c` del kernel, "\n" final incluido.
 *
 * Existe como FUNCION y no como una cadena guardada porque asi el banner no
 * puede quedarse viejo: cambiar `kernel_release` cambia `/proc/version` en el
 * mismo momento.  Habia tres banners escritos a mano en el arbol y los tres
 * decian cosas distintas. */
int lucas_persona_banner(const lucas_persona_t *p, char *out, int cap);

#endif /* LUCAS_PERSONA_SESSION_H */
