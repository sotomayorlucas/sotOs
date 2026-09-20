/*
 * daVE · prueba de host del REGISTRO · Hito 4.
 *
 * Lo que se ataca:
 *
 *   · LA RUTA RELATIVA · casi nadie abre una ruta entera de una vez, va
 *     bajando con RootDirectory.  Un modelo que solo entienda absolutas
 *     contesta NOT_FOUND a la mitad del mundo real;
 *   · LA DISPOSICION · «la cree» contra «ya estaba» es el mecanismo con el
 *     que una muestra sabe si ya se instalo en esta maquina;
 *   · MAYUSCULAS · el registro NO las distingue, y tratarlo como si lo
 *     hiciera deja una persistencia escondida detras de un `\run` en
 *     minusculas;
 *   · las TRES respuestas de una consulta que no cabe · SUCCESS,
 *     BUFFER_OVERFLOW y BUFFER_TOO_SMALL dicen cosas distintas;
 *   · borrar una clave CON HIJAS no borra un arbol entero;
 *   · los handles son CAPACIDADES · uno abierto para leer no escribe;
 *   · LA PERSISTENCIA SE CUENTA · escribir en una clave de arranque
 *     automatico no es una escritura mas.
 */
#include "../../../dave/nt/io.h"
#include "../../../dave/reg/store.h"
#include "../../../dave/nt/object.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define GBASE 0x10000u
#define GSIZE 8192u
static uint8_t gm[GSIZE];
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_handle_table_t HT;
static dave_reg_t          REG;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

#define PH   ((uint64_t)GBASE + 0x10)
#define PD   ((uint64_t)GBASE + 0x18)   /* Disposition */
#define PRL  ((uint64_t)GBASE + 0x20)
/* Los huecos son GRANDES a proposito.  La primera version los puso justos y
 * una ruta larga —la de `…\CurrentVersion\Run`, 62 caracteres, 124 bytes en
 * UTF-16— se comia el OBJECT_ATTRIBUTES de al lado.  El sintoma fue que la
 * deteccion de persistencia no detectaba nada, o sea en el sitio mas lejano
 * posible de la causa. */
#define UNI  ((uint64_t)GBASE + 0x40)   /* UNICODE_STRING del nombre */
#define WSTR ((uint64_t)GBASE + 0x60)   /* sus caracteres · hasta 0x1E0 */
#define OA   ((uint64_t)GBASE + 0x200)  /* OBJECT_ATTRIBUTES */
#define UNI2 ((uint64_t)GBASE + 0x240)  /* segunda UNICODE_STRING */
#define WST2 ((uint64_t)GBASE + 0x260)
#define BUF  ((uint64_t)GBASE + 0x400)
#define DATA ((uint64_t)GBASE + 0x700)

static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static void put32(uint64_t at, uint32_t v){ memcpy(gm + (at-GBASE), &v, 4); }
__attribute__((unused)) static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }

/* Arma una UNICODE_STRING en `us` con los caracteres en `ws`. */
static void mk_us(uint64_t us, uint64_t ws, const char *s)
{
    uint16_t n = 0;
    for (; s[n]; ++n) {
        uint16_t w = (uint8_t)s[n];
        memcpy(gm + (ws - GBASE) + n * 2, &w, 2);
    }
    uint16_t len = (uint16_t)(n * 2), maxl = (uint16_t)(len + 2);
    memcpy(gm + (us - GBASE), &len, 2);
    memcpy(gm + (us - GBASE) + 2, &maxl, 2);
    put64(us + 8, ws);
}
/* La misma, con un LARGO EXPLICITO · para nombres que llevan un NUL adentro.
 *
 * Un nombre de objeto de NT es una UNICODE_STRING: lleva su `Length` y puede
 * contener un NUL.  Sin esta variante no hay forma de escribir la prueba —
 * `mk_us` para en el terminador, que es exactamente el error que se esta
 * probando, y el test lo repetiria en vez de cazarlo. */
static void mk_us_n(uint64_t us, uint64_t ws, const char *s, uint16_t nchars)
{
    for (uint16_t i = 0; i < nchars; ++i) {
        uint16_t w = (uint8_t)s[i];
        memcpy(gm + (ws - GBASE) + i * 2, &w, 2);
    }
    uint16_t len = (uint16_t)(nchars * 2), maxl = (uint16_t)(len + 2);
    memcpy(gm + (us - GBASE), &len, 2);
    memcpy(gm + (us - GBASE) + 2, &maxl, 2);
    put64(us + 8, ws);
}

/* OBJECT_ATTRIBUTES: Length(0) RootDirectory(8) ObjectName(16) Attributes(24) */
static void mk_oa(uint64_t oa, uint64_t root, uint64_t us)
{
    memset(gm + (oa - GBASE), 0, 48);
    put32(oa, 48);
    put64(oa + 8, root);
    put64(oa + 16, us);
}

static void reset(void)
{
    memset(gm, 0xEE, sizeof(gm));
    dave_ht_init(&HT); dave_reg_init(&REG); dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.reg = &REG; C.prov = &PROV;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3;
    dave_nt_stats_reset();
}

static uint32_t ntN(const char *name, const uint64_t *a)
{ uint64_t out = 0; return dave_nt_dispatch(&C, dave_nt_by_name(name)->id,
                                            (uint64_t *)a, &out); }

#define KEY_ALL  0xF003Fu
#define KEY_READ 0x20019u

#define S_OK             0x00000000u
#define S_NOT_FOUND      0xC0000034u
#define S_ACCESS_DENIED  0xC0000022u
#define S_TYPE_MISMATCH  0xC0000024u
#define S_CANNOT_DELETE  0xC0000121u
#define S_NO_MORE        0x8000001Au
#define S_OVERFLOW       0x80000005u
#define S_TOO_SMALL      0xC0000023u

/* Crea una clave por ruta absoluta · devuelve el handle. */
static uint32_t mk_key(const char *path, uint32_t access, uint32_t *disp)
{
    mk_us(UNI, WSTR, path);
    mk_oa(OA, 0, UNI);
    put32(PD, 0xDEADBEEF);
    uint64_t a[7] = { PH, access, OA, 0, 0, 0, PD };
    uint32_t st = ntN("NtCreateKey", a);
    if (disp) *disp = get32(PD);
    return st == S_OK ? get32(PH) : 0;
}

int main(void)
{
    printf("dave_reg_unit\n");
    chk(dave_reg_register() == 13, "se registran las 13 Nt* del registro");

    grp("1 · normalizar · el registro NO distingue mayusculas");
    {
        char out[128];
        dave_reg_normalize("\\Registry\\Machine\\SOFTWARE", out, sizeof(out));
        chk(!strcmp(out, "\\registry\\machine\\software"), "se pliega a minusculas");
        dave_reg_normalize("\\Registry\\\\Machine\\", out, sizeof(out));
        chk(!strcmp(out, "\\registry\\machine"),
            "las barras repetidas colapsan y la final se va · `\\Run\\\\foo` y "
            "`\\Run\\foo` son LA MISMA clave, y tratarlas distinto deja una "
            "persistencia escondida detras de una barra de mas");
    }

    grp("2 · la DISPOSICION · «la cree» contra «ya estaba»");
    {
        reset();
        uint32_t d1 = 0, d2 = 0;
        chk(mk_key("\\registry", KEY_ALL, &d1) != 0, "se crea la raiz");
        chk(d1 == DAVE_REG_CREATED_NEW_KEY, "la primera vez: CREATED_NEW_KEY");
        chk(mk_key("\\registry", KEY_ALL, &d2) != 0, "y se vuelve a abrir");
        chk(d2 == DAVE_REG_OPENED_EXISTING_KEY,
            "la segunda: OPENED_EXISTING_KEY · es el mecanismo con el que una "
            "muestra sabe si ya se instalo, y decir siempre «la cree» se lo "
            "oculta");

        /* Y con distinto uso de mayusculas es LA MISMA. */
        uint32_t d3 = 0;
        mk_key("\\REGISTRY", KEY_ALL, &d3);
        chk(d3 == DAVE_REG_OPENED_EXISTING_KEY,
            "`\\REGISTRY` es la misma que `\\registry`");
    }

    grp("3 · el PADRE tiene que existir");
    {
        reset();
        mk_key("\\registry", KEY_ALL, 0);
        uint32_t d = 0;
        chk(mk_key("\\registry\\machine\\software", KEY_ALL, &d) == 0,
            "una clave sin padre NO se crea · crear rutas intermedias «por "
            "comodidad» haria que una ruta mal escrita produzca un arbol que "
            "nadie pidio");
        mk_key("\\registry\\machine", KEY_ALL, 0);
        chk(mk_key("\\registry\\machine\\software", KEY_ALL, &d) != 0,
            "con el padre puesto, si");
    }

    grp("4 · RUTA RELATIVA · la forma normal de usarlo");
    {
        reset();
        uint32_t hroot = mk_key("\\registry", KEY_ALL, 0);
        mk_key("\\registry\\machine", KEY_ALL, 0);

        /* Abrir "machine" relativo al handle de "\registry". */
        mk_us(UNI, WSTR, "machine");
        mk_oa(OA, hroot, UNI);
        uint64_t a[3] = { PH, KEY_ALL, OA };
        chk(ntN("NtOpenKey", a) == S_OK,
            "se abre relativo a un handle · sin esto el segundo paso de cada "
            "recorrido real falla");
        uint32_t hm = get32(PH);
        chk(hm != 0 && hm != hroot, "y es otro handle");

        /* Nombre vacio sobre una raiz = la raiz misma. */
        mk_us(UNI, WSTR, "");
        mk_oa(OA, hroot, UNI);
        chk(ntN("NtOpenKey", a) == S_OK, "nombre vacio sobre una raiz la abre a ella");

        /* Y una raiz que NO es una clave se rechaza. */
        dave_handle_t hev = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 0x555, 3, 0, &hev);
        mk_us(UNI, WSTR, "machine");
        mk_oa(OA, hev, UNI);
        chk(ntN("NtOpenKey", a) == DAVE_STATUS_INVALID_HANDLE,
            "un handle de EVENTO no sirve de raiz");
    }

    grp("5 · valores · las TRES respuestas de un buffer que no alcanza");
    {
        reset();
        uint32_t h = mk_key("\\registry", KEY_ALL, 0);
        uint8_t val[8] = { 1,2,3,4,5,6,7,8 };
        memcpy(gm + (DATA - GBASE), val, 8);
        mk_us(UNI2, WST2, "prueba");
        { uint64_t a[6] = { h, UNI2, 0, DAVE_REG_BINARY, DATA, 8 };
          chk(ntN("NtSetValueKey", a) == S_OK, "se escribe un valor"); }

        /* KeyValuePartialInformation · 12 de cabecera + 8 de datos. */
        { uint64_t a[6] = { h, UNI2, 2, BUF, 20, PRL };
          chk(ntN("NtQueryValueKey", a) == S_OK, "y se lee entero");
          chk(get32(BUF + 4) == DAVE_REG_BINARY, "con su tipo");
          chk(get32(BUF + 8) == 8, "y su largo");
          chk(gm[BUF - GBASE + 12] == 1 && gm[BUF - GBASE + 19] == 8,
              "y los datos justo detras de los 12 de cabecera");
          chk(get32(PRL) == 20, "ResultLength = lo que hace falta"); }

        /* Cabe la cabecera pero no todo → OVERFLOW, y lo que cabe SE ESCRIBE. */
        memset(gm + (BUF - GBASE), 0xEE, 32);
        { uint64_t a[6] = { h, UNI2, 2, BUF, 14, PRL };
          chk(ntN("NtQueryValueKey", a) == S_OVERFLOW,
              "cabe la cabecera pero no todo: BUFFER_OVERFLOW");
          chk(get32(BUF + 8) == 8,
              "y lo que cabe SE ESCRIBE · con OVERFLOW el que llama sabe que "
              "lo leido vale hasta donde llego");
          chk(get32(PRL) == 20, "y el largo que hace falta tambien"); }

        /* No cabe ni la cabecera → TOO_SMALL, y NO se escribe nada. */
        memset(gm + (BUF - GBASE), 0xEE, 32);
        { uint64_t a[6] = { h, UNI2, 2, BUF, 4, PRL };
          chk(ntN("NtQueryValueKey", a) == S_TOO_SMALL,
              "no cabe ni la cabecera: BUFFER_TOO_SMALL · es OTRA respuesta, "
              "no la misma con otro nombre");
          chk(gm[BUF - GBASE] == 0xEE,
              "y NO se escribe nada · media cabecera es basura que el "
              "programa cree descartada");
          chk(get32(PRL) == 20, "el largo viene igual · es la mitad util"); }

        /* Un valor que no existe. */
        mk_us(UNI, WSTR, "no-esta");
        { uint64_t a[6] = { h, UNI, 2, BUF, 64, PRL };
          chk(ntN("NtQueryValueKey", a) == S_NOT_FOUND, "un valor que no esta"); }
    }

    grp("6 · los handles son CAPACIDADES, tambien aqui");
    {
        reset();
        mk_key("\\registry", KEY_ALL, 0);
        mk_us(UNI, WSTR, "\\registry");
        mk_oa(OA, 0, UNI);
        uint64_t ao[3] = { PH, KEY_READ, OA };
        chk(ntN("NtOpenKey", ao) == S_OK, "se abre SOLO para leer");
        uint32_t hr = get32(PH);

        uint8_t val[4] = { 9,9,9,9 };
        memcpy(gm + (DATA - GBASE), val, 4);
        mk_us(UNI2, WST2, "x");
        { uint64_t a[6] = { hr, UNI2, 0, DAVE_REG_DWORD, DATA, 4 };
          chk(ntN("NtSetValueKey", a) == S_ACCESS_DENIED,
              "y NO escribe · sin esto el modelo de capacidades tiene un "
              "agujero con forma de registro"); }
    }

    grp("7 · borrar una clave CON HIJAS no borra un arbol");
    {
        reset();
        uint32_t hroot = mk_key("\\registry", KEY_ALL, 0);
        mk_key("\\registry\\machine", KEY_ALL, 0);
        { uint64_t a[1] = { hroot };
          chk(ntN("NtDeleteKey", a) == S_CANNOT_DELETE,
              "con hijas: CANNOT_DELETE · borrar en cascada haria desaparecer "
              "un arbol entero por una llamada que el programa creia acotada"); }
        uint32_t hm = mk_key("\\registry\\machine", KEY_ALL, 0);
        { uint64_t a[1] = { hm };
          chk(ntN("NtDeleteKey", a) == S_OK, "la hoja si se borra"); }
        { uint64_t a[1] = { hroot };
          chk(ntN("NtDeleteKey", a) == S_OK, "y ahora la raiz tambien"); }
    }

    grp("8 · enumerar · un nivel, y el NOMBRE HOJA");
    {
        reset();
        uint32_t hroot = mk_key("\\registry", KEY_ALL, 0);
        mk_key("\\registry\\machine", KEY_ALL, 0);
        mk_key("\\registry\\user", KEY_ALL, 0);
        mk_key("\\registry\\machine\\software", KEY_ALL, 0);   /* NIETA */

        { uint64_t a[6] = { hroot, 0, 0, BUF, 128, PRL };
          chk(ntN("NtEnumerateKey", a) == S_OK, "la primera hija");
          uint32_t nl = get32(BUF + 12);
          chk(nl == 7 * 2, "«machine» son 7 caracteres · 14 bytes");
          chk(gm[BUF - GBASE + 16] == 'm' && gm[BUF - GBASE + 17] == 0,
              "y es el NOMBRE HOJA en UTF-16, no la ruta · devolver la ruta "
              "hace que quien la concatene construya `\\registry\\registry\\…`"); }
        { uint64_t a[6] = { hroot, 1, 0, BUF, 128, PRL };
          chk(ntN("NtEnumerateKey", a) == S_OK, "la segunda"); }
        { uint64_t a[6] = { hroot, 2, 0, BUF, 128, PRL };
          chk(ntN("NtEnumerateKey", a) == S_NO_MORE,
              "y NO hay tercera · la nieta no cuenta, la enumeracion es de UN "
              "nivel · devolver nietos haria que un recorrido recursivo las "
              "visite dos veces"); }
    }

    grp("9 · NtQueryKey · las cuentas");
    {
        reset();
        uint32_t h = mk_key("\\registry", KEY_ALL, 0);
        mk_key("\\registry\\a", KEY_ALL, 0);
        mk_key("\\registry\\bb", KEY_ALL, 0);
        uint8_t v[4] = { 1,2,3,4 };
        memcpy(gm + (DATA - GBASE), v, 4);
        mk_us(UNI2, WST2, "uno");
        { uint64_t a[6] = { h, UNI2, 0, DAVE_REG_DWORD, DATA, 4 };
          ntN("NtSetValueKey", a); }

        uint64_t a[5] = { h, 2, BUF, 64, PRL };   /* KeyFullInformation */
        chk(ntN("NtQueryKey", a) == S_OK, "consulta completa");
        chk(get32(BUF + 20) == 2, "dos subclaves");
        chk(get32(BUF + 24) == 2 * 2, "MaxNameLen = «bb» en bytes");
        chk(get32(BUF + 32) == 1, "un valor");
        chk(get32(BUF + 36) == 3 * 2, "MaxValueNameLen = «uno» en bytes");
        chk(get32(BUF + 40) == 4, "MaxValueDataLen");
    }

    grp("10 · LA PERSISTENCIA se cuenta aparte");
    {
        reset();
        mk_key("\\registry", KEY_ALL, 0);
        mk_key("\\registry\\machine", KEY_ALL, 0);
        mk_key("\\registry\\machine\\software", KEY_ALL, 0);
        mk_key("\\registry\\machine\\software\\microsoft", KEY_ALL, 0);
        mk_key("\\registry\\machine\\software\\microsoft\\windows", KEY_ALL, 0);
        mk_key("\\registry\\machine\\software\\microsoft\\windows\\currentversion", KEY_ALL, 0);
        uint32_t hrun = mk_key(
            "\\registry\\machine\\software\\microsoft\\windows\\currentversion\\run",
            KEY_ALL, 0);
        chk(hrun != 0, "existe la clave Run");
        chk(REG.n_persistence == 0, "crearla no es persistencia · todavia no dice nada");

        uint8_t path[8] = { 'C',0,':',0,'\\',0,'x',0 };
        memcpy(gm + (DATA - GBASE), path, 8);
        mk_us(UNI2, WST2, "maligno");
        { uint64_t a[6] = { hrun, UNI2, 0, DAVE_REG_SZ, DATA, 8 };
          chk(ntN("NtSetValueKey", a) == S_OK, "se escribe el valor"); }
        chk(REG.n_persistence == 1,
            "ESO SI · escribir en una clave de arranque automatico es, en un "
            "solo acto, «esto va a volver a arrancar cuando reinicien»");

        /* Y en una clave corriente no. */
        uint32_t hm = mk_key("\\registry\\machine", KEY_ALL, 0);
        { uint64_t a[6] = { hm, UNI2, 0, DAVE_REG_SZ, DATA, 8 };
          ntN("NtSetValueKey", a); }
        chk(REG.n_persistence == 1, "una escritura corriente no suma");

        /* En MAYUSCULAS tambien cuenta · es el agujero clasico. */
        uint32_t hrun2 = mk_key(
            "\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            KEY_ALL, 0);
        { uint64_t a[6] = { hrun2, UNI2, 0, DAVE_REG_SZ, DATA, 8 };
          ntN("NtSetValueKey", a); }
        chk(REG.n_persistence == 2,
            "y con otra capitalizacion TAMBIEN · es el agujero clasico");
    }

    grp("11 · UN NUL EN EL NOMBRE · tres claves que colapsaban en una");
    {
        /* Un nombre de objeto de NT es una UNICODE_STRING: lleva su `Length`
         * y PUEDE contener un NUL.  Para NT estas son TRES claves distintas:
         *
         *     \registry\machine\soft          (18 chars)
         *     \registry\machine\soft\0        (19 · el NUL cuenta)
         *     \registry\machine\so\0ft        (19 · el NUL en medio)
         *
         * Mientras la ruta fue una cadena de C, las tres eran la MISMA.  Y no
         * fallaba: `NtOpenKey` de la segunda devolvia la primera, con exito.
         *
         * Para un sistema cuyo producto es la visibilidad eso es un agujero
         * con intencion: una muestra le esconde una clave a daVE poniendole
         * un NUL al nombre, y daVE informa el contenido de OTRA.  El almacen
         * de objetos ya llevaba su `name_stored` por esta razon; que el
         * registro no lo llevara era el mismo hecho resuelto dos veces, y una
         * de las dos mal. */
        reset();
        (void)mk_key("\\registry", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine", KEY_ALL, NULL);

        static const char A[] = "\\registry\\machine\\soft";
        static const char B[] = "\\registry\\machine\\soft\0";
        static const char D[] = "\\registry\\machine\\so\0ft";
        const uint16_t NA = 24, NB = 25, ND = 25;

        uint32_t d = 0;
        uint64_t a[7];

        /* A · la normal. */
        mk_us_n(UNI, WSTR, A, NA); mk_oa(OA, 0, UNI);
        a[0]=PH; a[1]=KEY_ALL; a[2]=OA; a[3]=0; a[4]=0; a[5]=0; a[6]=PD;
        chk(ntN("NtCreateKey", a) == S_OK, "se crea la clave sin NUL");
        d = get32(PD);
        chk(d == 1, "y es NUEVA");
        uint32_t hA = get32(PH);

        /* B · la misma mas un NUL al final · TIENE que ser otra. */
        mk_us_n(UNI, WSTR, B, NB); mk_oa(OA, 0, UNI);
        a[0]=PH; a[2]=OA; a[6]=PD;
        chk(ntN("NtCreateKey", a) == S_OK, "se crea la que termina en NUL");
        chk(get32(PD) == 1,
            "y tambien es NUEVA · si el NUL se tirara, esta llamada ABRIRIA "
            "la anterior y diria «ya existia», que es una respuesta correcta "
            "sobre otra clave");
        uint32_t hB = get32(PH);
        chk(hA != hB, "son dos handles distintos");

        /* D · el NUL EN MEDIO · la tercera. */
        mk_us_n(UNI, WSTR, D, ND); mk_oa(OA, 0, UNI);
        a[0]=PH; a[2]=OA; a[6]=PD;
        chk(ntN("NtCreateKey", a) == S_OK, "y la que lo lleva en medio");
        chk(get32(PD) == 1, "tercera clave, tambien nueva");

        /* Y ABRIR cada una tiene que dar la SUYA · es la mitad que importa:
         * crear tres y despues confundirlas al abrir seria el mismo agujero
         * un paso mas adelante. */
        uint64_t o[3];
        mk_us_n(UNI, WSTR, A, NA); mk_oa(OA, 0, UNI);
        o[0]=PH; o[1]=KEY_ALL; o[2]=OA;
        chk(ntN("NtOpenKey", o) == S_OK, "se abre la primera");
        uint32_t oA = get32(PH);

        mk_us_n(UNI, WSTR, B, NB); mk_oa(OA, 0, UNI);
        o[0]=PH; o[2]=OA;
        chk(ntN("NtOpenKey", o) == S_OK, "se abre la segunda");
        uint32_t oB = get32(PH);

        /* El NOMBRE que cada handle reporta es el que le corresponde · es la
         * comprobacion que cierra el circulo, porque un almacen que guarda
         * bien pero informa mal deja el mismo agujero del otro lado. */
        /* `NtQueryObject` la registra `object.c`, no `reg.c` · y ESE es el
         * punto del cierre: el nombre de una clave lo informa el Object
         * Manager, que tiene que ir a buscarlo al almacen del REGISTRO.
         * Tres almacenes con ids propias y un solo `obj_id` en el handle. */
        dave_object_register();
        uint64_t q[5] = { oA, 1u /* ObjectNameInformation */, BUF, 512, PRL };
        chk(ntN("NtQueryObject", q) == S_OK, "y NtQueryObject contesta");
        chk(get32(PRL) == 16 + (uint32_t)NA * 2 + 2,
            "el largo del nombre de la primera es el SUYO");
        q[0] = oB;
        chk(ntN("NtQueryObject", q) == S_OK, "y de la segunda tambien");
        chk(get32(PRL) == 16 + (uint32_t)NB * 2 + 2,
            "…con DOS bytes mas · el NUL es parte del nombre, no su final");
    }

    grp("W64 · LA VISTA DE 32 BITS · `Wow6432Node` no es un alias, es OTRA clave");
    {
        /* En WoW64 un proceso de 32 bits que escribe en
         * `\Software\Microsoft\Windows\CurrentVersion\Run` NO escribe ahi: el
         * sistema lo manda a `\Software\Wow6432Node\Microsoft\...`.
         *
         * Importa para lo que daVE cuenta: una muestra de 32 bits que se
         * instala deja su rastro en OTRA clave, y un sistema que solo mira la
         * de 64 no ve la persistencia. */
        #define W64K DAVE_KEY_WOW64_64KEY
        #define W32K DAVE_KEY_WOW64_32KEY
        reset();
        (void)mk_key("\\registry", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine\\software", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine\\software\\wow6432node", KEY_ALL, NULL);

        /* Desde 64 bits · la clave nativa. */
        C.is32 = 0;
        uint32_t d = 0;
        uint32_t h64 = mk_key("\\registry\\machine\\software\\app", KEY_ALL, &d);
        chk(h64 != 0 && d == 1, "un proceso de 64 crea `\\software\\app`");

        /* Desde 32 bits · la MISMA ruta cae en otra clave, y por eso es NUEVA.
         * Si fuera un alias, la disposicion diria «ya existia». */
        C.is32 = 1;
        d = 0;
        uint32_t h32 = mk_key("\\registry\\machine\\software\\app", KEY_ALL, &d);
        chk(h32 != 0, "y uno de 32 abre la MISMA ruta");
        chk(d == 1,
            "y le sale NUEVA · no es un alias: es otra clave.  Si dijera «ya "
            "existia», las dos vistas serian la misma y la persistencia de una "
            "muestra de 32 bits se contaria en la clave equivocada");

        /* Y se ve desde el otro lado por su nombre completo. */
        C.is32 = 0;
        d = 0;
        uint32_t hw = mk_key("\\registry\\machine\\software\\wow6432node\\app",
                             KEY_ALL, &d);
        chk(hw != 0 && d == 2,
            "la que creo el de 32 SE VE desde 64 por su nombre completo, y "
            "dice «ya existia» · es una vista, no un compartimento");

        /* LAS BANDERAS GANAN SOBRE EL ANCHO · un instalador de 64 que quiere
         * escribir la clave de 32 lo pide explicitamente. */
        C.is32 = 0;
        d = 0;
        uint32_t hf = mk_key("\\registry\\machine\\software\\solo32",
                             KEY_ALL | W32K, &d);
        chk(hf != 0 && d == 1, "un proceso de 64 con KEY_WOW64_32KEY crea");
        d = 0;
        (void)mk_key("\\registry\\machine\\software\\wow6432node\\solo32",
                     KEY_ALL, &d);
        chk(d == 2, "…y cayo en la vista de 32, no en la nativa");

        C.is32 = 1;
        d = 0;
        (void)mk_key("\\registry\\machine\\software\\solo64", KEY_ALL | W64K, &d);
        chk(d == 1, "y uno de 32 con KEY_WOW64_64KEY crea");
        d = 0;
        C.is32 = 0;
        (void)mk_key("\\registry\\machine\\software\\solo64", KEY_ALL, &d);
        chk(d == 2,
            "…en la NATIVA · decidirlo solo con `is32` le daria la vista "
            "equivocada justo a quien sabe lo que esta pidiendo");

        /* NO SE REDIRIGE DOS VECES · aplicar la traduccion sobre una ruta que
         * ya la tiene es el modo tipico de fallar de esto. */
        C.is32 = 1;
        d = 0;
        (void)mk_key("\\registry\\machine\\software\\wow6432node\\app",
                     KEY_ALL, &d);
        chk(d == 2,
            "una ruta que YA lleva `wow6432node` no se redirige otra vez · "
            "`wow6432node\\wow6432node` no existe");

        /* …NI A CUALQUIER NIVEL · `wow6432node` puede estar mas abajo.
         *
         * `\Software\Classes\Wow6432Node` YA ES la vista de 32 bits — en
         * Windows `\Software\Wow6432Node\Classes` es un enlace a ella.
         * Mirar solo el componente que sigue a `\software` dejaba pasar esta,
         * y la traduccion producia
         * `\Software\Wow6432Node\Classes\Wow6432Node`, que no existe.
         *
         * Lo cobro el oraculo de la peor forma: reg.c:2000 abria esa clave,
         * recibia OBJECT_NAME_NOT_FOUND, y seguia usando como cota de un
         * bucle de enumeracion un `SubKeys` que nunca se escribio.  Basura de
         * pila.  Setecientas setenta mil lineas y la maquina muerta por
         * tiempo agotado — una clave que falta se convirtio en un bucle
         * infinito tres llamadas despues. */
        C.is32 = 0;
        (void)mk_key("\\registry\\machine\\software\\classes", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine\\software\\classes\\wow6432node",
                     KEY_ALL, NULL);
        C.is32 = 1;
        d = 0;
        (void)mk_key("\\registry\\machine\\software\\classes\\wow6432node",
                     KEY_ALL, &d);
        chk(d == 2,
            "`classes\\wow6432node` desde 32 abre LA QUE HAY · el componente "
            "puede estar a cualquier nivel, no solo justo despues de "
            "`\\software`");

        /* `Classes` TIENE SU PROPIO PUNTO DE INSERCION.
         *
         * La vista de 32 de `\Software\Classes` es
         * `\Software\Classes\Wow6432Node`, no
         * `\Software\Wow6432Node\Classes`.  Un solo punto de insercion para
         * todo `\Software` parte esa rama en dos arboles distintos, y medio
         * `test_redirection` mide sobre claves que no existen. */
        C.is32 = 0;
        (void)mk_key("\\registry\\machine\\software\\classes\\app", KEY_ALL, NULL);
        C.is32 = 1;
        d = 0;
        (void)mk_key("\\registry\\machine\\software\\classes\\app", KEY_ALL, &d);
        chk(d == 1, "`classes\\app` desde 32 es OTRA clave");
        C.is32 = 0;
        d = 0;
        (void)mk_key("\\registry\\machine\\software\\classes\\wow6432node\\app",
                     KEY_ALL, &d);
        chk(d == 2,
            "…y esta bajo `classes\\wow6432node`, NO bajo "
            "`wow6432node\\classes` · el punto de insercion es `Classes`");

        /* Y FUERA DE `software` NO SE REDIRIGE NADA · `\Registry\User` es la
         * misma para los dos anchos, e inventarle una vista seria una que
         * Windows no tiene. */
        (void)mk_key("\\registry\\user", KEY_ALL, NULL);
        C.is32 = 1;
        d = 0;
        (void)mk_key("\\registry\\user\\cfg", KEY_ALL, &d);
        chk(d == 1, "se crea una clave bajo `\\registry\\user` desde 32");
        C.is32 = 0;
        d = 0;
        (void)mk_key("\\registry\\user\\cfg", KEY_ALL, &d);
        chk(d == 2, "y desde 64 es LA MISMA · fuera de `software` no hay vistas");
        C.is32 = 0;
    }

    grp("LIC · `NtQueryLicenseValue` · lo que se mide es QUE NO SE TOCA");
    {
        reset();
        (void)mk_key("\\registry", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine\\system", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine\\system\\currentcontrolset", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine\\system\\currentcontrolset\\control",
                     KEY_ALL, NULL);
        uint32_t hk = mk_key("\\registry\\machine\\system\\currentcontrolset"
                             "\\control\\productoptions", KEY_ALL, NULL);
        chk(hk != 0, "existe la clave de licencias");

        /* Un valor conocido · "EMPTY" en UTF-16, como en una maquina real. */
        mk_us(UNI2, WST2, "Kernel-MUI-Language-Allowed");
        { static const uint8_t EMPTY[] = { 'E',0,'M',0,'P',0,'T',0,'Y',0,0,0 };
          memcpy(gm + (DATA - GBASE), EMPTY, sizeof(EMPTY));
          uint64_t a[6] = { hk, UNI2, 0, DAVE_REG_SZ, DATA, sizeof(EMPTY) };
          chk(ntN("NtSetValueKey", a) == S_OK, "y el valor de licencia"); }

        /* EL ORDEN DE LAS VALIDACIONES ES LO QUE SE MIDE · `type` y el largo
         * quedan como estaban en TODOS los caminos de error. */
        #define TYP  ((uint64_t)GBASE + 0x900)
        #define RLEN ((uint64_t)GBASE + 0x908)
        put32(TYP, 0xDEAD); put32(RLEN, 0xBEEF);
        { uint64_t a[5] = { 0, TYP, DATA, 64, RLEN };
          chk(ntN("NtQueryLicenseValue", a) == 0xC000000Du,
              "sin nombre es INVALID_PARAMETER"); }
        chk(get32(TYP) == 0xDEAD && get32(RLEN) == 0xBEEF,
            "…y NO toco ni el tipo ni el largo · un llamador los inicializa "
            "en basura y mira uno de los dos despues");

        { uint64_t a[5] = { UNI2, TYP, DATA, 64, 0 };
          chk(ntN("NtQueryLicenseValue", a) == 0xC000000Du,
              "sin donde devolver el largo, tambien"); }
        chk(get32(TYP) == 0xDEAD, "…y el tipo sigue intacto");

        mk_us(UNI, WSTR, "No-Existe");
        { uint64_t a[5] = { UNI, TYP, DATA, 64, RLEN };
          chk(ntN("NtQueryLicenseValue", a) == 0xC0000034u,
              "un nombre que no esta es OBJECT_NAME_NOT_FOUND"); }
        chk(get32(TYP) == 0xDEAD && get32(RLEN) == 0xBEEF,
            "…y tampoco los toca · si un camino de error los escribiera, la "
            "basura del llamador se volveria un dato creible");

        /* Con el buffer chico · el TIPO Y EL LARGO SI se informan, que es
         * como el llamador sabe cuanto pedir en la segunda vuelta. */
        put32(TYP, 0xDEAD); put32(RLEN, 0);
        { uint64_t a[5] = { UNI2, TYP, DATA, 0, RLEN };
          chk(ntN("NtQueryLicenseValue", a) == 0xC0000023u,
              "buffer de cero es BUFFER_TOO_SMALL"); }
        chk(get32(TYP) == DAVE_REG_SZ && get32(RLEN) == 12,
            "…pero el tipo y el largo SI salen · es lo unico que hace util al "
            "error");

        put32(TYP, 0xDEAD); put32(RLEN, 0);
        memset(gm + (DATA - GBASE), 0x11, 16);
        { uint64_t a[5] = { UNI2, TYP, DATA, 64, RLEN };
          chk(ntN("NtQueryLicenseValue", a) == S_OK, "y con sitio, sale"); }
        chk(get32(RLEN) == 12 && gm[DATA - GBASE] == 'E',
            "con el dato de verdad");
    }

    grp("VN · UN NOMBRE DE VALOR QUE NO ENTRA NO SE RECORTA");
    {
        reset();
        (void)mk_key("\\registry", KEY_ALL, NULL);
        (void)mk_key("\\registry\\machine", KEY_ALL, NULL);
        uint32_t hk = mk_key("\\registry\\machine\\vn", KEY_ALL, NULL);
        chk(hk != 0, "hay una clave");

        /* Un nombre MAS LARGO que el tope · recortarlo haria que dos nombres
         * distintos colapsen en uno, y el segundo se llevaria puesto al
         * primero sin que nada lo diga. */
        { char largo[DAVE_REG_NAME_MAX + 8];
          for (size_t i = 0; i < sizeof(largo) - 1; ++i) largo[i] = 'a';
          largo[sizeof(largo) - 1] = 0;
          mk_us(UNI2, WST2, largo); }
        { uint64_t a[6] = { hk, UNI2, 0, DAVE_REG_DWORD, DATA, 4 };
          chk(ntN("NtSetValueKey", a) == 0xC000000Du,
              "escribirlo es INVALID_PARAMETER · no un exito que recorta"); }
        { uint64_t a[6] = { hk, UNI2, 2 /*Partial*/, BUF, 64, PRL };
          chk(ntN("NtQueryValueKey", a) == 0xC0000034u,
              "y leerlo es OBJECT_NAME_NOT_FOUND · un nombre que no se puede "
              "escribir tampoco puede estar guardado"); }
        { uint64_t a[2] = { hk, UNI2 };
          chk(ntN("NtDeleteValueKey", a) == 0xC0000034u, "y borrarlo, igual"); }

        /* `KeyCachedInformation` mide CUARENTA · empieza con un
         * LARGE_INTEGER, asi que `sizeof` redondea los 36 bytes de campos. */
        { uint64_t a[5] = { hk, 4 /*KeyCachedInformation*/, BUF, 40, PRL };
          chk(ntN("NtQueryKey", a) == 0, "`KeyCachedInformation` contesta"); }
        chk(get32(PRL) == 40,
            "y mide 40, no 36 · el llamador reserva `sizeof` y con 36 cree "
            "que le faltan cuatro");

        /* `NtOpenKeyEx` · la misma con opciones, y una opcion que no se
         * conoce NO se ignora. */
        mk_us(UNI, WSTR, "\\registry\\machine\\vn");
        mk_oa(OA, 0, UNI);
        { uint64_t a[4] = { PH, KEY_ALL, OA, 0 };
          chk(ntN("NtOpenKeyEx", a) == 0, "`NtOpenKeyEx` sin opciones abre"); }
        { uint64_t a[4] = { PH, KEY_ALL, OA, 8 };
          chk(ntN("NtOpenKeyEx", a) == 0,
              "y con `REG_OPTION_OPEN_LINK` tambien · sin enlaces de registro "
              "las dos formas dan la MISMA clave, y eso es la verdad"); }
        { uint64_t a[4] = { PH, KEY_ALL, OA, 0x40 };
          chk(ntN("NtOpenKeyEx", a) == 0xC0000002u,
              "pero una opcion DESCONOCIDA se dice · ignorarla seria abrir "
              "algo distinto de lo que se pidio"); }
    }


    /* ENLACES DE REGISTRO · una clave que en realidad es un desvio.
     *
     * Importa porque es persistencia que no se ve donde esta: una muestra
     * pone el `Run` de verdad en un sitio cualquiera y deja un enlace en el
     * sitio de siempre.  Quien lea el modelo y no siga el enlace ve una
     * clave vacia; quien lo siga y no sepa distinguir la clave de su desvio
     * no encuentra nunca el `SymbolicLinkValue` que dice adonde apunta. */
    {
        grp("enlaces de registro");
        reset();

        (void)mk_key("\\registry", KEY_ALL, 0);
        (void)mk_key("\\registry\\machine", KEY_ALL, 0);
        uint32_t hdst = mk_key("\\registry\\machine\\destino", KEY_ALL, 0);
        chk(hdst != 0, "la clave DESTINO se crea");
        { mk_us(UNI2, WST2, "v");
          put32(DATA, 0x55);
          uint64_t a[6] = { hdst, UNI2, 0, DAVE_REG_DWORD, DATA, 4 };
          chk(ntN("NtSetValueKey", a) == S_OK, "y lleva un valor dentro"); }

        /* El enlace se pide al CREAR, con `REG_OPTION_CREATE_LINK`. */
        mk_us(UNI, WSTR, "\\registry\\machine\\enlace");
        mk_oa(OA, 0, UNI);
        uint32_t henl;
        { uint64_t a[7] = { PH, KEY_ALL, OA, 0, 0, 2 /*CREATE_LINK*/, PD };
          chk(ntN("NtCreateKey", a) == S_OK, "`REG_OPTION_CREATE_LINK` crea");
          henl = get32(PH); }

        /* Dentro de un enlace NO cabe nada que no sea su destino · dejar
         * escribir otra cosa seria guardar datos en un sitio que, para todo
         * el que lo abra normalmente, no existe. */
        { mk_us(UNI2, WST2, "otro");
          uint64_t a[6] = { henl, UNI2, 0, DAVE_REG_DWORD, DATA, 4 };
          chk(ntN("NtSetValueKey", a) == S_ACCESS_DENIED,
              "otro valor en la clave de enlace es ACCESS_DENIED"); }
        { mk_us(UNI2, WST2, "SymbolicLinkValue");
          uint64_t a[6] = { henl, UNI2, 0, DAVE_REG_SZ, DATA, 4 };
          chk(ntN("NtSetValueKey", a) == S_ACCESS_DENIED,
              "y el destino con tipo REG_SZ tambien · solo REG_LINK, porque "
              "el tipo es lo unico que separa un destino de una cadena"); }

        /* El destino va en UTF-16, como todo nombre de NT. */
        { const char *t = "\\registry\\machine\\destino";
          size_t n = strlen(t);
          for (size_t i = 0; i < n; ++i) {
              gm[(DATA - GBASE) + i*2] = (uint8_t)t[i];
              gm[(DATA - GBASE) + i*2 + 1] = 0;
          }
          mk_us(UNI2, WST2, "SymbolicLinkValue");
          uint64_t a[6] = { henl, UNI2, 0, DAVE_REG_LINK, DATA,
                            (uint64_t)(n * 2) };
          chk(ntN("NtSetValueKey", a) == S_OK, "con REG_LINK, el destino entra"); }

        /* Abrir el enlace NORMALMENTE llega al destino. */
        mk_us(UNI, WSTR, "\\registry\\machine\\enlace");
        mk_oa(OA, 0, UNI);
        { uint64_t a[3] = { PH, KEY_ALL, OA };
          chk(ntN("NtOpenKey", a) == S_OK, "abrir el enlace anda"); }
        { uint32_t h = get32(PH);
          mk_us(UNI2, WST2, "v");
          uint64_t a[6] = { h, UNI2, 2 /*Partial*/, BUF, 64, PRL };
          chk(ntN("NtQueryValueKey", a) == S_OK &&
              get32(BUF + 12) == 0x55,
              "y lo que se ve dentro es lo del DESTINO · el enlace se siguio"); }

        /* `OBJ_OPENLINK` en los OBJECT_ATTRIBUTES abre el enlace EN SI. */
        mk_oa(OA, 0, UNI);
        put32(OA + 24, 0x100 /*OBJ_OPENLINK*/);
        { uint64_t a[3] = { PH, KEY_ALL, OA };
          chk(ntN("NtOpenKey", a) == S_OK, "con `OBJ_OPENLINK` tambien abre"); }
        { uint32_t h = get32(PH);
          mk_us(UNI2, WST2, "SymbolicLinkValue");
          uint64_t a[6] = { h, UNI2, 2 /*Partial*/, BUF, 256, PRL };
          chk(ntN("NtQueryValueKey", a) == S_OK && get32(BUF + 4) == DAVE_REG_LINK,
              "y ahi SI esta el `SymbolicLinkValue` · sin esto no hay forma "
              "de saber adonde apunta un enlace"); }
        { uint32_t h = get32(PH);
          mk_us(UNI2, WST2, "v");
          uint64_t a[6] = { h, UNI2, 2 /*Partial*/, BUF, 64, PRL };
          chk(ntN("NtQueryValueKey", a) == S_NOT_FOUND,
              "y NO esta el valor del destino · son dos claves distintas"); }

        /* `NtOpenKeyEx` con `REG_OPTION_OPEN_LINK` dice lo mismo por la otra
         * puerta · si una anduviera y la otra no, un programa que use la que
         * no abriria la clave equivocada creyendo que ve el enlace. */
        mk_oa(OA, 0, UNI);
        { uint64_t a[4] = { PH, KEY_ALL, OA, 8 /*OPEN_LINK*/ };
          chk(ntN("NtOpenKeyEx", a) == S_OK, "`NtOpenKeyEx` con OPEN_LINK abre"); }
        { uint32_t h = get32(PH);
          mk_us(UNI2, WST2, "SymbolicLinkValue");
          uint64_t a[6] = { h, UNI2, 2 /*Partial*/, BUF, 256, PRL };
          chk(ntN("NtQueryValueKey", a) == S_OK,
              "y llega a la MISMA clave que `OBJ_OPENLINK`"); }

        /* Un enlace COLGADO no es un exito que devuelve una clave vacia. */
        mk_us(UNI, WSTR, "\\registry\\machine\\colgado");
        mk_oa(OA, 0, UNI);
        { uint64_t a[7] = { PH, KEY_ALL, OA, 0, 0, 2 /*CREATE_LINK*/, PD };
          chk(ntN("NtCreateKey", a) == S_OK, "el enlace colgado se crea"); }
        { const char *t = "\\registry\\machine\\no-existe";
          size_t n = strlen(t);
          for (size_t i = 0; i < n; ++i) {
              gm[(DATA - GBASE) + i*2] = (uint8_t)t[i];
              gm[(DATA - GBASE) + i*2 + 1] = 0;
          }
          mk_us(UNI2, WST2, "SymbolicLinkValue");
          uint64_t a[6] = { get32(PH), UNI2, 0, DAVE_REG_LINK, DATA,
                            (uint64_t)(n * 2) };
          chk(ntN("NtSetValueKey", a) == S_OK, "y apunta a la nada"); }
        mk_oa(OA, 0, UNI);
        { uint64_t a[3] = { PH, KEY_ALL, OA };
          chk(ntN("NtOpenKey", a) == S_NOT_FOUND,
              "seguirlo da OBJECT_NAME_NOT_FOUND · devolver la clave de "
              "enlace vacia haria creer que el destino existe y esta vacio"); }
    }


    /* RENOMBRAR UNA CLAVE · y lo que arrastra.
     *
     * Es una forma barata de esconder persistencia: renombrar `Run` deja el
     * contenido donde estaba pero bajo otro nombre, y un analisis que solo
     * mire la CREACION de claves no ve nada pasar. */
    {
        grp("renombrar una clave · solo el ultimo componente");
        reset();
        (void)mk_key("\\registry", KEY_ALL, 0);
        (void)mk_key("\\registry\\machine", KEY_ALL, 0);
        uint32_t hp = mk_key("\\registry\\machine\\padre", KEY_ALL, 0);
        chk(hp != 0, "hay un padre");
        uint32_t hk = mk_key("\\registry\\machine\\padre\\viejo", KEY_ALL, 0);
        chk(hk != 0, "y una clave a renombrar");
        (void)mk_key("\\registry\\machine\\padre\\viejo\\nieta", KEY_ALL, 0);
        { mk_us(UNI2, WST2, "v"); put32(DATA, 7);
          uint64_t a[6] = { hk, UNI2, 0, DAVE_REG_DWORD, DATA, 4 };
          chk(ntN("NtSetValueKey", a) == S_OK, "con un valor dentro"); }

        /* LOS PUNTEROS SE MIRAN ANTES QUE EL HANDLE · el oraculo pasa el
         * mismo handle invalido con y sin nombre y espera codigos
         * distintos. */
        { uint64_t a[2] = { 0, 0 };
          chk(ntN("NtRenameKey", a) == 0xC0000005u /*ACCESS_VIOLATION*/,
              "sin nombre es ACCESS_VIOLATION, aunque el handle tampoco "
              "sirva"); }
        mk_us(UNI, WSTR, "nuevo");
        { uint64_t a[2] = { 0, UNI };
          chk(ntN("NtRenameKey", a) == 0xC0000008u,
              "y con nombre bueno, recien ahi se ve que el handle no sirve"); }
        { mk_us_n(UNI2, WST2, "", 0);
          uint64_t a[2] = { hk, UNI2 };
          chk(ntN("NtRenameKey", a) == 0xC000000Du,
              "un nombre de largo CERO es INVALID_PARAMETER · existe pero no "
              "dice nada"); }

        /* PIDE BORRAR **Y** ESCRIBIR · renombrar borra un nombre y crea
         * otro.  Un handle de solo lectura con DELETE no alcanza. */
        mk_us(UNI, WSTR, "\\registry\\machine\\padre\\viejo");
        mk_oa(OA, 0, UNI);
        { uint64_t a[3] = { PH, 0x20019u /*KEY_READ*/ | 0x10000u /*DELETE*/, OA };
          chk(ntN("NtOpenKey", a) == S_OK, "se abre con KEY_READ|DELETE"); }
        { mk_us(UNI2, WST2, "nuevo");
          uint64_t a[2] = { get32(PH), UNI2 };
          chk(ntN("NtRenameKey", a) == S_ACCESS_DENIED,
              "y NO puede renombrar · tiene el borrado pero no la escritura"); }

        /* AL MISMO NOMBRE TAMPOCO · el destino esta ocupado por el origen. */
        { mk_us(UNI2, WST2, "VIEJO");
          uint64_t a[2] = { hk, UNI2 };
          chk(ntN("NtRenameKey", a) == S_CANNOT_DELETE,
              "renombrarla a SU PROPIO nombre es CANNOT_DELETE · y la caja no "
              "importa, el registro no la distingue"); }

        /* Y AHORA SI. */
        { mk_us(UNI2, WST2, "nuevo");
          uint64_t a[2] = { hk, UNI2 };
          chk(ntN("NtRenameKey", a) == S_OK, "con un nombre libre, anda"); }

        /* SE QUEDA DONDE ESTABA · solo cambia la hoja.  Un rename que
         * aceptara una ruta entera MOVERIA la clave de padre, y NT no hace
         * eso. */
        mk_us(UNI, WSTR, "\\registry\\machine\\padre\\nuevo");
        mk_oa(OA, 0, UNI);
        { uint64_t a[3] = { PH, KEY_ALL, OA };
          chk(ntN("NtOpenKey", a) == S_OK,
              "esta bajo el MISMO padre, con el nombre nuevo"); }
        { uint32_t h = get32(PH);
          mk_us(UNI2, WST2, "v");
          uint64_t a[6] = { h, UNI2, 2 /*Partial*/, BUF, 64, PRL };
          chk(ntN("NtQueryValueKey", a) == S_OK && get32(BUF + 12) == 7,
              "y con su valor · renombrar no vacia nada"); }
        mk_us(UNI, WSTR, "\\registry\\machine\\padre\\viejo");
        mk_oa(OA, 0, UNI);
        { uint64_t a[3] = { PH, KEY_ALL, OA };
          chk(ntN("NtOpenKey", a) == S_NOT_FOUND,
              "y el nombre viejo ya no esta"); }

        /* Y ARRASTRA A LA DESCENDENCIA · la ruta completa vive en cada clave,
         * asi que renombrar la de arriba y no las de abajo deja hijas
         * colgando de un padre que ya no existe. */
        mk_us(UNI, WSTR, "\\registry\\machine\\padre\\nuevo\\nieta");
        mk_oa(OA, 0, UNI);
        { uint64_t a[3] = { PH, KEY_ALL, OA };
          chk(ntN("NtOpenKey", a) == S_OK,
              "la nieta se movio con ella · si no, seguiria resolviendo por "
              "su nombre viejo y desapareceria de la enumeracion del nuevo"); }

        /* UN NOMBRE OCUPADO NO SE PISA. */
        (void)mk_key("\\registry\\machine\\padre\\ocupado", KEY_ALL, 0);
        { mk_us(UNI2, WST2, "ocupado");
          uint64_t a[2] = { hk, UNI2 };
          chk(ntN("NtRenameKey", a) == 0xC0000035u /*NAME_COLLISION*/,
              "renombrar ENCIMA de otra es OBJECT_NAME_COLLISION"); }
    }

    printf("dave_reg_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
