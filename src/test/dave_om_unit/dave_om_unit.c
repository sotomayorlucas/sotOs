/*
 * daVE · el ESPACIO DE NOMBRES · prueba de host.
 *
 * Lo que se ataca aqui es UN orden.  La escalera de validacion de
 * `dave/nt/om.c` tiene doce peldaños y el oraculo mide cada uno por separado;
 * lo que NO es evidente —y es lo que esta prueba existe para fijar— es que el
 * orden entre ellos tambien es observable:
 *
 *   · la alineacion se mira ANTES que la paridad del largo.  Al reves, un
 *     Buffer desalineado con Length impar contesta OBJECT_NAME_INVALID en vez
 *     de DATATYPE_MISALIGNMENT — y las dos son «el nombre esta mal», asi que
 *     ninguna prueba que solo compruebe «falla» lo nota;
 *   · el largo se mira ANTES que la raiz.  Al reves, un nombre imposible con
 *     una raiz invalida contesta INVALID_HANDLE, que culpa al handle de un
 *     error que no es suyo;
 *   · andar la ruta va ANTES que mirar la hoja.  Por eso un separador final
 *     sobre un padre que no existe da PATH_NOT_FOUND y no NAME_INVALID.
 *
 * Y una propiedad que no es de orden sino de identidad: el nombre se guarda
 * TRUNCADO, y dos nombres largos distintos NO pueden colapsar al mismo
 * objeto.  Si colapsan, una muestra encuentra un mutex que no es el suyo.
 */
#include "../../../dave/nt/object.h"
#include "../../../dave/fs/store.h"
#include "../../../dave/nt/io.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }
static void chkst(uint32_t got, uint32_t want, const char *w)
{ if (got != want) { printf("    FALLA · %s · esperaba %08x, dio %08x\n", w, want, got); fails++; } }

/* ── memoria simulada · con un agujero DE VERDAD ──────────────────────────
 *
 * El agujero no es decorado: sin una direccion que falle al leerla, todos los
 * casos de ACCESS_VIOLATION de la escalera serian inalcanzables y la prueba
 * verde no diria nada sobre ellos. */
#define GBASE 0x300000u
#define GSIZE 262144u
static uint8_t gm[GSIZE];
#define BAD_ADDR 0xdeadbee0ull
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_handle_table_t HT;
static dave_nt_objstore_t  OS;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

static dave_fs_t FS;
static void reset(void)
{
    memset(gm, 0, sizeof(gm));
    dave_ht_init(&HT);
    dave_objs_init(&OS);
    dave_fs_init(&FS); dave_fs_seed_harness(&FS);
    dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    /* El almacen de ARCHIVOS tambien · los dispositivos se abren con
     * `NtOpenFile`, que es del otro lado de la casa.  Sin el, el grupo de
     * dispositivos mediria un INVALID_PARAMETER del arnes y no del modelo. */
    C.ht = &HT; C.objs = &OS; C.fs = &FS; C.prov = &PROV;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 7; C.tid = 3;
}

#define OA_AT   ((uint64_t)GBASE + 0x100)
#define US_AT   ((uint64_t)GBASE + 0x200)
#define NAME_AT ((uint64_t)GBASE + 0x400)
#define HOUT    ((uint64_t)GBASE + 0x80)

/* El directorio base de LA SESION · el nombre se ARMA desde DAVE_SESSION_ID,
 * no se escribe con el digito puesto.  Escribirlo a mano seria un tercer
 * registro del mismo hecho (PEB, semilla del namespace, prueba) y ya se pago
 * una vez que dos de ellos se separaran. */
static const char *base_dir(void)
{
    static char b[64];
    unsigned v = DAVE_SESSION_ID;
    char d[12]; int nd = 0;
    do { d[nd++] = (char)('0' + v % 10); v /= 10; } while (v && nd < 12);
    size_t o = 0;
    const char *pfx = "\\Sessions\\";
    while (pfx[o]) { b[o] = pfx[o]; o++; }
    while (nd--) b[o++] = d[nd];
    const char *sfx = "\\BaseNamedObjects";
    for (size_t i = 0; sfx[i]; ++i) b[o++] = sfx[i];
    b[o] = 0;
    return b;
}

/* Un OBJECT_ATTRIBUTES armado pieza a pieza · cada parametro es uno de los
 * peldaños, para poder romper UNO sin tocar los demas. */
static uint64_t mk_oa_raw(uint32_t oalen, uint64_t root, uint64_t usptr,
                          uint16_t len, uint16_t maxlen, uint64_t buf,
                          uint32_t attrs)
{
    memset(gm + (OA_AT - GBASE), 0, 48);
    memcpy(gm + (OA_AT - GBASE) + 0,  &oalen, 4);
    memcpy(gm + (OA_AT - GBASE) + 8,  &root,  8);
    memcpy(gm + (OA_AT - GBASE) + 16, &usptr, 8);
    memcpy(gm + (OA_AT - GBASE) + 24, &attrs, 4);
    if (usptr == US_AT) {
        memcpy(gm + (US_AT - GBASE) + 0, &len,    2);
        memcpy(gm + (US_AT - GBASE) + 2, &maxlen, 2);
        memcpy(gm + (US_AT - GBASE) + 8, &buf,    8);
    }
    return OA_AT;
}

/* El caso normal · nombre ASCII en NAME_AT, todo bien armado. */
static uint64_t mk_oa(const char *name, uint64_t root)
{
    size_t n = name ? strlen(name) : 0;
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(unsigned char)name[i];
        memcpy(gm + (NAME_AT - GBASE) + i * 2, &wc, 2);
    }
    if (!name) return mk_oa_raw(48, root, 0, 0, 0, 0, 0);
    return mk_oa_raw(48, root, US_AT, (uint16_t)(n*2), (uint16_t)(n*2+2),
                     NAME_AT, 0);
}

/* Igual, pero con `OBJ_CASE_INSENSITIVE` (0x40 · winternl.h:3383) puesto —
 * la bandera que kernel32 manda SIEMPRE.  `mk_oa` sola (Attributes=0) es la
 * llamada NT DIRECTA, sin kernel32 en el medio, y esa es sensible a
 * mayusculas por DEFECTO en NT de verdad: es lo que el oraculo de Wine
 * comprueba en `test_case_sensitive` (om.c:99) y lo que destapo que
 * `dave_objs_*` plegaba SIEMPRE sin mirar esta bandera. */
static uint64_t mk_oa_ci(const char *name, uint64_t root)
{
    size_t n = name ? strlen(name) : 0;
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(unsigned char)name[i];
        memcpy(gm + (NAME_AT - GBASE) + i * 2, &wc, 2);
    }
    if (!name) return mk_oa_raw(48, root, 0, 0, 0, 0, 0x40);
    return mk_oa_raw(48, root, US_AT, (uint16_t)(n*2), (uint16_t)(n*2+2),
                     NAME_AT, 0x40);
}

static uint32_t create(uint64_t oa, dave_obj_type_t t)
{
    uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, oa, 0 };
    return dave_om_create(&C, a, t, "NtCreateEvent", NULL);
}
static uint32_t open_(uint64_t oa, dave_obj_type_t t)
{
    uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, oa, 0 };
    return dave_om_open(&C, a, t, NULL);
}
static dave_handle_t hout(void)
{ dave_handle_t h; memcpy(&h, gm + (HOUT - GBASE), 4); return h; }

#define S_OK      0x00000000u
#define S_EXISTS  0x40000000u
#define S_INVPARM 0xC000000Du
#define S_AV      0xC0000005u
#define S_MISALIGN 0x80000002u
#define S_NAMEINV 0xC0000033u
#define S_NOTFOUND 0xC0000034u
#define S_PATHNF  0xC000003Au
#define S_SYNTAX  0xC000003Bu
#define S_MISMATCH 0xC0000024u
#define S_COLLIDE 0xC0000035u
#define S_BADHANDLE 0xC0000008u

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("dave_om_unit\n");
    reset();
    chk(dave_om_register() == 28, "se registran las 28 Nt* del espacio de nombres");

    grp("1 · el namespace EXISTE antes de que corra nada");
    {
        reset();
        chk(OS.n_seed >= 12, "se siembran los directorios y enlaces de NT");
        chk(dave_objs_n_created(&OS) == 0,
            "y NO cuentan como objetos del programa · `n_live` sigue "
            "significando ranuras ocupadas y nada mas");
        dave_nt_obj_t *d = dave_objs_open(&OS, DAVE_OBJ_DIRECTORY,
                                          base_dir());
        chk(d != NULL, "\\Sessions\\<id>\\BaseNamedObjects esta · get_base_dir() "
                       "del oraculo falla la corrida ENTERA si no");
        dave_nt_obj_t *l = dave_objs_open(&OS, DAVE_OBJ_SYMLINK,
                                          "\\BaseNamedObjects\\Local");
        chk(l && strcmp(l->sym_target, base_dir()) == 0,
            "y \\BaseNamedObjects\\Local apunta a el");
    }

    grp("2 · LA ESCALERA · cada peldaño da SU codigo, no «falla»");
    {
        reset();
        /* 1 · sin atributos */
        chkst(create(0, DAVE_OBJ_EVENT), S_OK, "crear sin atributos es anonimo");
        chkst(open_(0, DAVE_OBJ_EVENT), S_INVPARM, "pero ABRIR sin atributos no");

        /* 2 · Length declarado */
        chkst(create(mk_oa_raw(0, 0, 0, 0, 0, 0, 0), DAVE_OBJ_EVENT), S_INVPARM,
              "Length=0 en el OBJECT_ATTRIBUTES es INVALID_PARAMETER");
        chkst(create(mk_oa_raw(47, 0, 0, 0, 0, 0, 0), DAVE_OBJ_EVENT), S_INVPARM,
              "47 tambien · NT compara con sizeof exacto");
        chkst(create(mk_oa_raw(96, 0, 0, 0, 0, 0, 0), DAVE_OBJ_EVENT), S_INVPARM,
              "y 96 · pasarse tampoco vale");

        /* 3 · ObjectName NULL */
        chkst(create(mk_oa_raw(48, 0, 0, 0,0,0, 0), DAVE_OBJ_EVENT), S_OK,
              "ObjectName NULL sin raiz · crear es anonimo");
        chkst(open_(mk_oa_raw(48, 0, 0, 0,0,0, 0), DAVE_OBJ_EVENT), S_SYNTAX,
              "…pero abrir es PATH_SYNTAX_BAD, no NAME_NOT_FOUND · no hay "
              "ruta que andar, que es distinto de andarla y no encontrar nada");
        chkst(create(mk_oa_raw(48, 0xdeadbeef, 0, 0,0,0, 0), DAVE_OBJ_EVENT),
              S_NAMEINV, "ObjectName NULL CON raiz es NAME_INVALID");

        /* 4 · la UNICODE_STRING ilegible */
        chkst(create(mk_oa_raw(48, 0, BAD_ADDR, 0,0,0, 0), DAVE_OBJ_EVENT), S_AV,
              "un ObjectName que no se puede leer es ACCESS_VIOLATION");
    }

    grp("3 · EL ORDEN entre alineacion y largo · es lo que se mide");
    {
        reset();
        /* Desalineado Y con largo impar · el oraculo espera MISALIGNMENT. */
        chkst(create(mk_oa_raw(48, 0, US_AT, 3, 8, NAME_AT + 1, 0), DAVE_OBJ_EVENT),
              S_MISALIGN,
              "Buffer impar + Length impar → DATATYPE_MISALIGNMENT · si la "
              "paridad se mirara primero saldria NAME_INVALID, y las dos "
              "pasan por «el nombre esta mal»");
        /* Alineado, largo impar. */
        chkst(create(mk_oa_raw(48, 0, US_AT, 3, 8, NAME_AT, 0), DAVE_OBJ_EVENT),
              S_NAMEINV, "alineado y con Length impar SI es NAME_INVALID");
        /* El tope. */
        chkst(create(mk_oa_raw(48, 0, US_AT, 0xFFFE, 0xFFFE, NAME_AT, 0),
                     DAVE_OBJ_EVENT), S_NAMEINV,
              "65534 pasa del tope de NT (0xFFFC) · NAME_INVALID");
        /* Buffer ilegible, alineado, largo par. */
        chkst(create(mk_oa_raw(48, 0, US_AT, 2, 4, BAD_ADDR, 0), DAVE_OBJ_EVENT),
              S_AV, "un Buffer alineado pero ilegible es ACCESS_VIOLATION");
    }

    grp("4 · absoluto vs relativo · la MISMA regla en los dos sentidos");
    {
        reset();
        chkst(create(mk_oa("BaseNamedObjects", 0), DAVE_OBJ_EVENT), S_SYNTAX,
              "sin raiz, un nombre relativo es PATH_SYNTAX_BAD");
        chkst(create(mk_oa("\\BaseNamedObjects\\uno", 0), DAVE_OBJ_EVENT), S_OK,
              "sin raiz, uno absoluto vale");
        /* El oraculo lo fija (om.c:1171): dos separadores al principio son
         * NAME_INVALID, NO syntax-bad.  La diferencia importa porque
         * syntax-bad significa «no hay ruta que andar» —lo que contesta un
         * nombre relativo sin raiz— y aqui la ruta SI empieza bien: lo que
         * esta mal es el nombre.  Escribi la expectativa al reves y el
         * oraculo me corrigio. */
        chkst(create(mk_oa("\\\\BaseNamedObjects", 0), DAVE_OBJ_EVENT), S_NAMEINV,
              "dos separadores al principio son NAME_INVALID, no SYNTAX_BAD");
        chkst(create(mk_oa("\\BaseNamedObjects\\\\dos", 0), DAVE_OBJ_EVENT),
              S_NAMEINV, "dos separadores en medio es NAME_INVALID");
    }

    grp("5 · ANDAR LA RUTA va antes que mirar la hoja");
    {
        reset();
        chkst(create(mk_oa("\\BaseNamedObjects\\", 0), DAVE_OBJ_EVENT), S_NAMEINV,
              "separador final sobre un padre QUE EXISTE es NAME_INVALID");
        chkst(create(mk_oa("\\BaseNamedObjects\\noexiste\\", 0), DAVE_OBJ_EVENT),
              S_PATHNF,
              "…pero si el padre NO existe gana PATH_NOT_FOUND · NT anda la "
              "ruta primero, y el oraculo mide los dos casos seguidos");
        chkst(create(mk_oa("\\NoHayTalDir\\hoja", 0), DAVE_OBJ_EVENT), S_PATHNF,
              "crear bajo un directorio que no existe es PATH_NOT_FOUND");
        chkst(open_(mk_oa("\\BaseNamedObjects\\nada", 0), DAVE_OBJ_EVENT),
              S_NOTFOUND,
              "y con el padre bien, lo que falta es el NOMBRE · NAME_NOT_FOUND");
    }

    grp("6 · la RAIZ tiene que ser un directorio · y un symlink NO lo es");
    {
        reset();
        uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa(base_dir(), 0), 0 };
        chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK,
              "se abre el directorio base");
        dave_handle_t dir = hout();

        chkst(create(mk_oa("bajo_el_dir", dir), DAVE_OBJ_EVENT), S_OK,
              "y un nombre relativo BAJO el vale");
        chkst(create(mk_oa("\\absoluto", dir), DAVE_OBJ_EVENT), S_SYNTAX,
              "pero uno absoluto con raiz es PATH_SYNTAX_BAD · la misma regla");

        /* El nombre guardado es la RUTA COMPLETA, no la hoja. */
        char want[128]; size_t wl = 0;
        for (const char *q = base_dir(); *q; ++q) want[wl++] = *q;
        for (const char *q = "\\bajo_el_dir"; *q; ++q) want[wl++] = *q;
        want[wl] = 0;
        dave_nt_obj_t *o = dave_objs_open(&OS, DAVE_OBJ_EVENT, want);
        chk(o != NULL, "y el objeto se llama por su RUTA COMPLETA · guardar "
                       "solo la hoja fundiria dos directorios distintos");

        /* La raiz symlink. */
        uint64_t b[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\BaseNamedObjects\\Local", 0), 0 };
        chkst(dave_om_open(&C, b, DAVE_OBJ_SYMLINK, NULL), S_OK,
              "se abre el enlace \\BaseNamedObjects\\Local");
        dave_handle_t lnk = hout();
        chkst(create(mk_oa("loquesea", lnk), DAVE_OBJ_EVENT), S_MISMATCH,
              "con un ENLACE de raiz, CUALQUIER tipo da OBJECT_TYPE_MISMATCH · "
              "el oraculo lo mide sobre los catorce tipos");
    }

    grp("7 · nombre VACIO con raiz · el objeto ES la raiz");
    {
        reset();
        uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\BaseNamedObjects", 0), 0 };
        chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK, "abre el dir");
        dave_handle_t dir = hout();

        uint64_t vacio = mk_oa_raw(48, dir, US_AT, 0, 2, NAME_AT, 0);
        chkst(open_(vacio, DAVE_OBJ_DIRECTORY), S_OK,
              "abrir con nombre vacio sobre un directorio devuelve OTRO handle "
              "al mismo directorio");
        chkst(open_(vacio, DAVE_OBJ_EVENT), S_MISMATCH,
              "…y pedirlo como evento es TYPE_MISMATCH, no NAME_NOT_FOUND · "
              "hay algo ahi, y es de otra clase");
    }

    grp("8 · un nombre ocupado POR OTRO TIPO no se puede crear encima");
    {
        reset();
        chkst(create(mk_oa("\\BaseNamedObjects\\x", 0), DAVE_OBJ_EVENT), S_OK,
              "un evento");
        chkst(create(mk_oa("\\BaseNamedObjects\\x", 0), DAVE_OBJ_MUTANT),
              S_COLLIDE,
              "y un mutant con el mismo nombre es NAME_COLLISION · sin esto, "
              "el segundo borraria al primero del namespace por debajo");
        chkst(create(mk_oa("\\BaseNamedObjects\\x", 0), DAVE_OBJ_EVENT), S_EXISTS,
              "del MISMO tipo es OBJECT_NAME_EXISTS · el bit que lee la muestra");
        chkst(open_(mk_oa("\\BaseNamedObjects\\x", 0), DAVE_OBJ_MUTANT),
              S_MISMATCH, "y abrirlo como mutant es TYPE_MISMATCH");
    }

    grp("9 · EL TRUNCADO NO PUEDE FUNDIR IDENTIDADES");
    {
        reset();
        /* Dos nombres de 300 caracteres que comparten los primeros 200.  El
         * almacen guarda 127: sin largo ni hash serian el MISMO objeto. */
        char a[512], b[512];
        memset(a, 'a', sizeof(a)); memset(b, 'a', sizeof(b));
        a[0] = b[0] = '\\';
        memcpy(a + 1, "BaseNamedObjects\\", 17);
        memcpy(b + 1, "BaseNamedObjects\\", 17);
        a[299] = 'Z'; a[300] = 0;
        b[299] = 'W'; b[300] = 0;

        chkst(create(mk_oa(a, 0), DAVE_OBJ_EVENT), S_OK, "el primero se crea");
        uint32_t st = create(mk_oa(b, 0), DAVE_OBJ_EVENT);
        chkst(st, S_OK,
              "y el segundo TAMBIEN se crea · si el truncado los fundiera "
              "saldria OBJECT_NAME_EXISTS, y una muestra creeria que ya hay "
              "otra copia suya corriendo");
        chk(dave_objs_n_created(&OS) == 2, "son DOS objetos");

        /* Y dos nombres iguales de verdad SI colapsan · si no, la prueba de
         * arriba pasaria tambien con un hash que no colisiona nunca porque
         * fuera el obj_id. */
        chkst(create(mk_oa(a, 0), DAVE_OBJ_EVENT), S_EXISTS,
              "y el MISMO nombre largo si encuentra el suyo");
        chk(dave_objs_n_created(&OS) == 2, "siguen siendo dos");
    }

    grp("10 · el namespace es PERMANENTE · un NtClose no lo borra");
    {
        reset();
        uint32_t seed = OS.n_seed;
        uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\BaseNamedObjects", 0), 0 };
        chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK, "abre");
        dave_handle_t h = hout();
        const dave_handle_entry_t *e = dave_ht_lookup(&HT, h);
        uint64_t id = e->obj_id;
        dave_objs_release(&OS, id);
        dave_objs_release(&OS, id);
        dave_objs_release(&OS, id);
        chk(dave_objs_by_id(&OS, id) != NULL,
            "\\BaseNamedObjects sigue ahi despues de soltarlo tres veces · sin "
            "esto el primer NtClose del oraculo se lleva el namespace entero y "
            "todo lo que viene despues falla por una razon que no es la suya");
        chk(OS.n_seed == seed, "y la cuenta de sembrados no se mueve");
    }

    grp("11 · un handle de raiz que no existe · culpa al handle, no al nombre");
    {
        reset();
        chkst(create(mk_oa("hoja", 0xdeadbeef), DAVE_OBJ_EVENT), S_BADHANDLE,
              "raiz invalida con nombre bien formado es INVALID_HANDLE");
        chkst(create(mk_oa_raw(48, 0xdeadbeef, US_AT, 67, 70, NAME_AT, 0),
                     DAVE_OBJ_EVENT), S_NAMEINV,
              "…pero con el nombre MAL gana el nombre · el largo se mira "
              "antes que la raiz, y al reves se culparia al handle de un "
              "error que no es suyo");
    }

    grp("12 · LOS ENLACES SE SIGUEN EN MEDIO · y NO al final");
    {
        reset();
        /* El de en medio.  `\\??` es un enlace a `\\GLOBAL??`, asi que el
         * objeto llamado `\\??\\GLOBALROOT` y el llamado
         * `\\GLOBAL??\\GLOBALROOT` son EL MISMO. */
        uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\??\\GLOBALROOT", 0), 0 };
        chkst(dave_om_open(&C, a, DAVE_OBJ_SYMLINK, NULL), S_OK,
              "\\??\\GLOBALROOT se abre · el enlace del CAMINO se siguio");
        const dave_handle_entry_t *e1 = dave_ht_lookup(&HT, hout());
        uint64_t b_id;
        {
            uint64_t b[4] = { HOUT, DAVE_GENERIC_ALL,
                              mk_oa("\\GLOBAL??\\GLOBALROOT", 0), 0 };
            chkst(dave_om_open(&C, b, DAVE_OBJ_SYMLINK, NULL), S_OK,
                  "y por su nombre resuelto tambien");
            b_id = dave_ht_lookup(&HT, hout())->obj_id;
        }
        chk(e1 && e1->obj_id == b_id,
            "y son EL MISMO objeto · si el enlace no se siguiera serian dos, "
            "y `NtCompareObjects` mentiria sobre la identidad");

        /* El del final NO se sigue · si se siguiera, abrir
         * \\??\\GLOBALROOT devolveria el directorio raiz y pedirlo como
         * enlace daria TYPE_MISMATCH. */
        uint64_t d[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\??\\GLOBALROOT", 0), 0 };
        chkst(dave_om_open(&C, d, DAVE_OBJ_DIRECTORY, NULL), S_MISMATCH,
              "y pedirlo como DIRECTORIO es TYPE_MISMATCH · la hoja NO se "
              "sigue, que es para lo que existe NtOpenSymbolicLinkObject");

        /* Anidado · converge en vez de perderse. */
        uint64_t n[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\??\\GLOBALROOT\\??\\GLOBALROOT", 0), 0 };
        chkst(dave_om_open(&C, n, DAVE_OBJ_SYMLINK, NULL), S_OK,
              "anidado dos veces converge · el oraculo lo prueba hasta tres");

        /* Y un bucle NO cuelga · es la razon del tope. */
        chkst(create(mk_oa("\\GLOBAL??\\bucle_a", 0), DAVE_OBJ_DIRECTORY), S_OK,
              "(preparacion) un directorio cualquiera");
        {
            dave_nt_obj_t *x = dave_objs_open(&OS, DAVE_OBJ_SYMLINK, "\\??");
            chk(x != NULL, "(preparacion) \\?? es un enlace");
            /* Se apunta a si mismo · el resolvedor tiene que RENDIRSE, no
             * girar para siempre.  Un cuelgue aqui se diagnostica rio abajo
             * como «el sandbox no arranca». */
            memcpy(x->sym_target, "\\??", 4);
        }
        uint64_t l[4] = { HOUT, DAVE_GENERIC_ALL,
                          mk_oa("\\??\\loquesea\\hoja", 0), 0 };
        chkst(dave_om_open(&C, l, DAVE_OBJ_EVENT, NULL), S_PATHNF,
              "un enlace que se apunta a si mismo se rinde con PATH_NOT_FOUND "
              "en vez de colgarse");
    }

    grp("13 · ENUMERAR un directorio · y lo que NO se toca cuando falla");
    {
        reset();
        dave_om_register();
        chkst(create(mk_oa("\\BaseNamedObjects\\d", 0), DAVE_OBJ_DIRECTORY), S_OK,
              "un directorio");
        dave_handle_t dh = hout();
        chkst(create(mk_oa("\\BaseNamedObjects\\d\\uno", 0), DAVE_OBJ_MUTANT), S_OK, "un hijo");
        chkst(create(mk_oa("\\BaseNamedObjects\\d\\dos", 0), DAVE_OBJ_EVENT), S_OK, "otro hijo");
        chkst(create(mk_oa("\\BaseNamedObjects\\d\\sub", 0), DAVE_OBJ_DIRECTORY), S_OK, "un subdir");
        chkst(create(mk_oa("\\BaseNamedObjects\\d\\sub\\nieto", 0), DAVE_OBJ_EVENT), S_OK,
              "y un NIETO, que NO tiene que salir");

        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t CTX = (uint64_t)GBASE + 0x900;
        uint64_t RL  = (uint64_t)GBASE + 0x908;
        uint32_t dead = 0xdeadbeefu;

        /* Un handle invalido NO toca Context ni ReturnLength.  Esto no es
         * cosmetica: el oraculo los deja en 0xdeadbeef y despues usa
         * ReturnLength como indice.  Escribirlos aqui hizo que el programa
         * leyera buffer[0x6f56df77] y se llevara la corrida entera. */
        memcpy(gm + (CTX - GBASE), &dead, 4);
        memcpy(gm + (RL  - GBASE), &dead, 4);
        {
            uint64_t a[7] = { 0, BUF, 4096, 1, 1, CTX, RL };
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  S_BADHANDLE, "handle nulo es INVALID_HANDLE");
        }
        { uint32_t v; memcpy(&v, gm + (CTX-GBASE), 4);
          chk(v == 0xdeadbeefu, "…y Context sigue intacto"); }
        { uint32_t v; memcpy(&v, gm + (RL-GBASE), 4);
          chk(v == 0xdeadbeefu, "…y ReturnLength tambien"); }

        /* Context NULL es ACCESS_VIOLATION, y tampoco toca ReturnLength. */
        {
            uint64_t a[7] = { dh, BUF, 4096, 1, 1, 0, RL };
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  S_AV, "Context NULL es ACCESS_VIOLATION");
        }
        { uint32_t v; memcpy(&v, gm + (RL-GBASE), 4);
          chk(v == 0xdeadbeefu, "…y ReturnLength sigue intacto"); }

        /* Un buffer de CERO devuelve el tamaño exacto · no se puede saber a
         * mitad de escribir, por eso la cuenta va en una pasada aparte. */
        uint32_t need1 = 0;
        {
            uint64_t a[7] = { dh, BUF, 0, 1, 1, CTX, RL };
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  0xC0000023u, "con Length=0 es BUFFER_TOO_SMALL");
            memcpy(&need1, gm + (RL-GBASE), 4);
            chk(need1 > 64, "…y ReturnLength dice cuanto hace falta");
        }

        /* La enumeracion de verdad · TODAS las entradas de una vez. */
        {
            uint32_t z = 0; memcpy(gm + (CTX-GBASE), &z, 4);
            memset(gm + (BUF - GBASE), 0xCC, 1024);
            uint64_t a[7] = { dh, BUF, 1024, 0, 1, CTX, RL };
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  S_OK, "enumerar entero");
            uint32_t ctxv; memcpy(&ctxv, gm + (CTX-GBASE), 4);
            chk(ctxv == 3, "salen TRES hijos · el nieto NO, y el directorio "
                           "tampoco se enumera a si mismo");
            /* El terminador es una entrada A CERO detras de la ultima · sin
             * el, el llamante no sabe donde parar y sigue leyendo basura. */
            uint8_t *term = gm + (BUF - GBASE) + 3 * 32;
            int allz = 1;
            for (int k = 0; k < 32; ++k) if (term[k]) allz = 0;
            chk(allz, "y detras va una entrada A CERO como terminador");
            /* El primer nombre · Length en bytes, MaximumLength con el NUL. */
            uint16_t l0, m0; memcpy(&l0, gm + (BUF-GBASE), 2);
            memcpy(&m0, gm + (BUF-GBASE) + 2, 2);
            chk(m0 == l0 + 2, "MaximumLength = Length + el NUL · el oraculo lo "
                              "comprueba campo a campo");
        }

        /* Una sola entrada por vez · el Context avanza de uno en uno. */
        {
            uint32_t z = 0; memcpy(gm + (CTX-GBASE), &z, 4);
            uint64_t a[7] = { dh, BUF, 1024, 1, 0, CTX, RL };
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  S_OK, "una sola");
            uint32_t v; memcpy(&v, gm + (CTX-GBASE), 4);
            chk(v == 1, "Context = 1");
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  S_OK, "la segunda");
            memcpy(&v, gm + (CTX-GBASE), 4);
            chk(v == 2, "Context = 2");
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  S_OK, "la tercera");
            chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryDirectoryObject")->id, a, NULL),
                  0x8000001Au, "y la cuarta es NO_MORE_ENTRIES");
            uint32_t r; memcpy(&r, gm + (RL-GBASE), 4);
            chk(r == 32, "…devolviendo el tamaño del TERMINADOR, no cero · "
                         "la entrada a cero se escribe igual");
        }
    }

    grp("14 · «no cabe» tiene DOS respuestas · y la diferencia es el modo");
    {
        reset();
        dave_om_register();
        chkst(create(mk_oa("\\BaseNamedObjects\\e", 0), DAVE_OBJ_DIRECTORY), S_OK, "dir");
        dave_handle_t dh = hout();
        chkst(create(mk_oa("\\BaseNamedObjects\\e\\aa", 0), DAVE_OBJ_MUTANT), S_OK, "hijo 1");
        chkst(create(mk_oa("\\BaseNamedObjects\\e\\bb", 0), DAVE_OBJ_MUTANT), S_OK, "hijo 2");

        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t CTX = (uint64_t)GBASE + 0x900;
        uint64_t RL  = (uint64_t)GBASE + 0x908;
        uint16_t qid = dave_nt_by_name("NtQueryDirectoryObject")->id;
        uint32_t dead = 0xdeadbeefu, v;

        /* Cuanto hace falta para las dos. */
        uint32_t whole;
        { uint64_t a[7] = { dh, BUF, 1024, 0, 1, CTX, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "las dos caben");
          memcpy(&whole, gm + (RL-GBASE), 4); }

        /* MULTIPLE y no cabe todo → MORE_ENTRIES, que es EXITO. */
        memcpy(gm + (CTX-GBASE), &dead, 4);
        { uint64_t a[7] = { dh, BUF, whole - 1, 0, 1, CTX, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), 0x00000105u,
                "con una sola de las dos cabiendo es MORE_ENTRIES, NO "
                "BUFFER_TOO_SMALL · enumerar por trozos es lo normal");
          memcpy(&v, gm + (CTX-GBASE), 4);
          chk(v == 1, "y Context queda en la siguiente");
          uint32_t sz; memcpy(&sz, gm + (RL-GBASE), 4);
          chk(sz > 0 && sz < whole, "y el tamaño es el USADO, no el que "
                                    "haria falta"); }

        /* Ni una entera · sigue siendo MORE_ENTRIES con Context en 0. */
        memcpy(gm + (CTX-GBASE), &dead, 4);
        { uint64_t a[7] = { dh, BUF, 32, 0, 1, CTX, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), 0x00000105u,
                "con sitio solo para el terminador tambien es MORE_ENTRIES");
          memcpy(&v, gm + (CTX-GBASE), 4);
          chk(v == 0, "y Context no avanzo");
          uint32_t sz; memcpy(&sz, gm + (RL-GBASE), 4);
          chk(sz == 32, "y el tamaño es el del terminador"); }

        /* UNA SOLA y no cabe → BUFFER_TOO_SMALL, y Context INTACTO.  Es la
         * otra mitad: el mismo buffer, el mismo directorio, otra respuesta. */
        memcpy(gm + (CTX-GBASE), &dead, 4);
        { uint64_t a[7] = { dh, BUF, 0, 1, 1, CTX, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), 0xC0000023u,
                "en modo UNA SOLA, que no quepa SI es BUFFER_TOO_SMALL");
          memcpy(&v, gm + (CTX-GBASE), 4);
          chk(v == 0xdeadbeefu, "y ahi Context NO se toca"); }
    }

    grp("15 · ObjectTypeInformation · el MAPEO GENERICO sale de UNA sola tabla");
    {
        reset();
        dave_object_register();
        chkst(create(mk_oa("\\BaseNamedObjects\\t1", 0), DAVE_OBJ_MUTANT), S_OK, "un mutant");
        dave_handle_t h1 = hout();
        chkst(create(mk_oa("\\BaseNamedObjects\\t2", 0), DAVE_OBJ_MUTANT), S_OK, "y otro");

        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t RL  = (uint64_t)GBASE + 0x908;
        uint16_t qid = dave_nt_by_name("NtQueryObject")->id;

        /* Con buffer corto · el largo VIENE con el error, que es lo unico que
         * permite al llamante reservar bien a la segunda. */
        { uint64_t a[5] = { h1, 2, BUF, 8, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), 0xC0000004u,
                "un buffer corto es INFO_LENGTH_MISMATCH");
          uint32_t r; memcpy(&r, gm + (RL-GBASE), 4);
          chk(r > 0x68, "y el largo necesario viene igual"); }

        { uint64_t a[5] = { h1, 2, BUF, 1024, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "la estructura entera");
          uint8_t *b = gm + (BUF - GBASE);
          uint16_t l, m; memcpy(&l, b, 2); memcpy(&m, b + 2, 2);
          chk(l == 12 && m == 14, "TypeName mide \"Mutant\" en UTF-16 con su NUL");
          uint64_t sp; memcpy(&sp, b + 8, 8);
          chk(sp == BUF + 0x68, "y el texto va DETRAS de la estructura");
          uint32_t total, hw; memcpy(&total, b + 0x10, 4); memcpy(&hw, b + 0x28, 4);
          chk(total == 2, "hay DOS mutants vivos");
          chk(total <= hw, "y Total <= HighWater · el oraculo lo exige");
          /* EL PUNTO: lo que se reporta es lo que la tabla de handles VA A
           * conceder.  Una segunda tabla diria que GENERIC_ALL da un derecho
           * que el handle luego no tiene. */
          uint32_t ga; memcpy(&ga, b + 0x50, 4);
          const dave_genmap_t *gm2 = dave_ht_genmap(DAVE_OBJ_MUTANT);
          chk(gm2 && ga == gm2->all,
              "GenericAll es EXACTAMENTE la fila de la tabla generada · la "
              "MISMA que expand_generic aplica al abrir");
          chk(ga == (dave_ht_expand_generic(DAVE_OBJ_MUTANT, DAVE_GENERIC_ALL)
                     & ~DAVE_GENERIC_ANY),
              "y lo que expand_generic concede coincide · si se separaran, "
              "esta llamada diria que GENERIC_ALL da un derecho que el "
              "handle luego no tiene");
          uint32_t valid; memcpy(&valid, b + 0x54, 4);
          chk(valid == gm2->valid && (valid & ga) == ga,
              "ValidAccessMask es la del tipo, no la union de los cuatro · "
              "Key, Section, Token y KeyedEvent llevan SYNCHRONIZE en la "
              "valida sin llevarlo en ningun generico");
        }

        /* El PICO sobrevive a la destruccion · si HighWater se derivara del
         * vivo, cerrar uno lo bajaria y dejaria de ser un pico. */
        {
            const dave_handle_entry_t *e = dave_ht_lookup(&HT, h1);
            dave_objs_release(&OS, e->obj_id);
            uint64_t a[5] = { hout(), 2, BUF, 1024, RL };
            chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "tras cerrar uno");
            uint8_t *b = gm + (BUF - GBASE);
            uint32_t total, hw; memcpy(&total, b + 0x10, 4); memcpy(&hw, b + 0x28, 4);
            chk(total == 1, "queda uno vivo");
            chk(hw == 2, "pero el PICO sigue diciendo dos · un pico que baja "
                         "no es un pico, y mil secciones creadas y cerradas "
                         "no se parecen a una");
        }
    }

    grp("16 · un objeto del namespace de ARCHIVOS no puede ser anonimo");
    {
        reset();
        dave_om_register();
        uint16_t pid = dave_nt_by_name("NtCreateNamedPipeFile")->id;
        uint64_t IOSB = (uint64_t)GBASE + 0x980;
        /* El layout de NtCreateNamedPipeFile: handle, access, attrs, iosb, … */
        uint64_t a[14] = { HOUT, DAVE_GENERIC_ALL, 0, IOSB };

        /* Sin atributos · para un EVENTO esto es «anonimo» y vale; para una
         * tuberia no hay objeto posible. */
        chkst(dave_nt_dispatch(&C, pid, a, NULL), S_INVPARM,
              "sin atributos, crear una tuberia es INVALID_PARAMETER · y el "
              "mismo caso sobre un evento es un exito anonimo");
        chkst(create(0, DAVE_OBJ_EVENT), S_OK, "(el evento anonimo sigue valiendo)");

        /* ObjectName NULL sin raiz · PATH_SYNTAX_BAD, no SUCCESS. */
        a[2] = mk_oa_raw(48, 0, 0, 0,0,0, 0);
        chkst(dave_nt_dispatch(&C, pid, a, NULL), S_SYNTAX,
              "ObjectName NULL sin raiz es PATH_SYNTAX_BAD");

        /* Con nombre bueno · se crea, y queda EN el namespace. */
        a[2] = mk_oa("\\Device\\NamedPipe\\lateral", 0);
        chkst(dave_nt_dispatch(&C, pid, a, NULL), S_OK, "con nombre se crea");
        const char *PN = "\\Device\\NamedPipe\\lateral";
        size_t PL = strlen(PN);
        dave_nt_obj_t *o = dave_objs_open_any(&OS, PN, (uint32_t)PL, (uint32_t)PL,
                                              dave_objs_name_hash(PN, PL));
        chk(o != NULL, "y queda EN el namespace · `\\\\.\\pipe\\<algo>` es como "
                       "una muestra habla con su segunda etapa, y el nombre es "
                       "tan buena firma como la de un mutex");
        chk(o && strcmp(dave_obj_type_name(o->type), "File") == 0,
            "NT la presenta como tipo \"File\"");
        /* Y el IO_STATUS_BLOCK dice que se CREO. */
        uint64_t info; memcpy(&info, gm + (IOSB - GBASE) + 8, 8);
        chk(info == 2, "el IO_STATUS_BLOCK dice FILE_CREATED · dejarlo sin "
                       "tocar le devuelve al programa la basura que traia");

        /* La SEGUNDA instancia del mismo nombre es SUCCESS, no NAME_EXISTS ·
         * una tuberia admite varias, que es como un servidor atiende a mas de
         * un cliente. */
        chkst(dave_nt_dispatch(&C, pid, a, NULL), S_OK,
              "la segunda instancia tambien es SUCCESS, no OBJECT_NAME_EXISTS");
        memcpy(&info, gm + (IOSB - GBASE) + 8, 8);
        chk(info == 1, "…pero el IO_STATUS_BLOCK dice FILE_OPENED");

        /* Bajo un directorio que NO existe · PATH_NOT_FOUND. */
        a[2] = mk_oa("\\Device\\NoHayTal\\x", 0);
        chkst(dave_nt_dispatch(&C, pid, a, NULL), S_PATHNF,
              "y bajo un directorio que no existe, PATH_NOT_FOUND");
    }

    grp("17 · ObjectBasicInformation y ObjectTypesInformation");
    {
        reset();
        dave_object_register();
        uint16_t qid = dave_nt_by_name("NtQueryObject")->id;
        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t RL  = (uint64_t)GBASE + 0x908;

        /* Un handle con OBJ_INHERIT · el atributo tiene que SOBREVIVIR. */
        uint64_t oa = mk_oa_raw(48, 0, US_AT, 0, 0, NAME_AT, 0x2u /* OBJ_INHERIT */);
        chkst(create(oa, DAVE_OBJ_EVENT), S_OK, "un evento heredable anonimo");
        dave_handle_t h = hout();
        { uint64_t a[5] = { h, 0, BUF, 0x38, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "ObjectBasicInformation");
          uint32_t at, ga, hc;
          memcpy(&at, gm + (BUF-GBASE) + 0, 4);
          memcpy(&ga, gm + (BUF-GBASE) + 4, 4);
          memcpy(&hc, gm + (BUF-GBASE) + 8, 4);
          chk(at == 0x2u, "OBJ_INHERIT sobrevive al handle · tirarlo hacia que "
                          "un handle heredable dijera que no lo era, y la "
                          "herencia es como un hijo recibe un handle sin pedirlo");
          chk(ga == dave_ht_lookup(&HT, h)->access,
              "GrantedAccess es la mascara YA EXPANDIDA, no la que se pidio");
          chk(hc == 1, "y lo nombra un solo handle"); }

        /* OBJ_PERMANENT se DERIVA del objeto · un segundo handle al mismo
         * objeto tiene que decir lo mismo aunque no pasara el bit. */
        {
            const dave_handle_entry_t *e = dave_ht_lookup(&HT, h);
            dave_nt_obj_t *o = dave_objs_by_id(&OS, e->obj_id);
            o->permanent = 1;
            uint64_t a[5] = { h, 0, BUF, 0x38, RL };
            chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "otra vez");
            uint32_t at; memcpy(&at, gm + (BUF-GBASE), 4);
            chk(at & 0x10u, "OBJ_PERMANENT sale del OBJETO · copiarlo al abrir "
                            "lo dejaria congelado, y NtMakeTemporaryObject lo "
                            "cambia despues");
        }

        /* ObjectTypesInformation · SIN handle, y con el alineado a 8. */
        { uint64_t a[5] = { 0, 3, BUF, 16, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), 0xC0000004u,
                "con buffer corto, INFO_LENGTH_MISMATCH · y NO INVALID_HANDLE "
                "por el handle nulo: esta clase es del sistema, no de un objeto");
          uint32_t need; memcpy(&need, gm + (RL-GBASE), 4);
          chk(need > 0x68 * 10, "y dice cuanto hace falta para todos");

          uint64_t b[5] = { 0, 3, BUF, 8192, RL };
          chkst(dave_nt_dispatch(&C, qid, b, NULL), S_OK, "y con sitio, sale");
          uint32_t n; memcpy(&n, gm + (BUF-GBASE), 4);
          chk(n >= 18, "salen todos los tipos de la tabla generada");
          /* El recorrido del llamante · align_ptr(Buffer + MaximumLength). */
          uint64_t at = BUF + 8;
          int okalign = 1;
          for (uint32_t i = 0; i < n && okalign; ++i) {
              uint16_t ml; memcpy(&ml, gm + (at - GBASE) + 2, 2);
              uint64_t sb; memcpy(&sb, gm + (at - GBASE) + 8, 8);
              if (sb != at + 0x68) okalign = 0;
              at = (sb + ml + 7u) & ~7ull;
              if (at & 7u) okalign = 0;
          }
          chk(okalign, "y cada entrada cae ALINEADA A 8 detras del nombre de "
                       "la anterior · pegadas, el llamante lee la segunda a "
                       "mitad de la primera"); }
    }

    grp("18 · un NUL EN MEDIO del nombre es parte del nombre");
    {
        reset();
        /* El oraculo lo hace a proposito (om.c:2863): crea `…\\x` y
         * `…\\x\\0` —el segundo con Length dos bytes mas— y exige que sean
         * DOS objetos.  Con `strlen` los dos miden lo mismo y colapsan. */
        const char *N = "\\BaseNamedObjects\\x";
        size_t n = strlen(N);
        for (size_t i = 0; i < n; ++i) {
            uint16_t wc = (uint16_t)(unsigned char)N[i];
            memcpy(gm + (NAME_AT - GBASE) + i * 2, &wc, 2);
        }
        { uint16_t z = 0; memcpy(gm + (NAME_AT - GBASE) + n * 2, &z, 2); }

        uint64_t sin_nul = mk_oa_raw(48, 0, US_AT, (uint16_t)(n*2),
                                     (uint16_t)(n*2+2), NAME_AT, 0);
        chkst(create(sin_nul, DAVE_OBJ_EVENT), S_OK, "el primero se crea");
        uint64_t con_nul = mk_oa_raw(48, 0, US_AT, (uint16_t)(n*2+2),
                                     (uint16_t)(n*2+4), NAME_AT, 0);
        chkst(create(con_nul, DAVE_OBJ_EVENT), S_OK,
              "y el que lleva el NUL DENTRO tambien · si colapsaran saldria "
              "OBJECT_NAME_EXISTS, y una muestra creeria que ya hay otra copia");
        chk(dave_objs_n_created(&OS) == 2, "son DOS objetos");
        chkst(open_(con_nul, DAVE_OBJ_EVENT), S_OK, "y cada uno se abre");
        chkst(open_(sin_nul, DAVE_OBJ_EVENT), S_OK, "por su nombre exacto");

        /* Y el largo que reporta NtQueryObject es el de VERDAD. */
        dave_object_register();
        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t RL  = (uint64_t)GBASE + 0x908;
        uint16_t qid = dave_nt_by_name("NtQueryObject")->id;
        chkst(open_(con_nul, DAVE_OBJ_EVENT), S_OK, "(abre el del NUL)");
        uint64_t a[5] = { hout(), 1, BUF, 1024, RL };
        chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "ObjectNameInformation");
        uint16_t l; memcpy(&l, gm + (BUF-GBASE), 2);
        chk(l == (uint16_t)(n*2 + 2),
            "el largo reportado INCLUYE el NUL de en medio · con strlen "
            "saldria dos bytes corto, que es la asercion om.c:2867");
    }

    grp("19 · EL PUERTO DE COMPLETADO · FIFO, y el APC tiene prioridad");
    {
        reset();
        dave_om_register();
        uint16_t set_id = dave_nt_by_name("NtSetIoCompletion")->id;
        uint16_t rem_id = dave_nt_by_name("NtRemoveIoCompletion")->id;
        uint16_t remx   = dave_nt_by_name("NtRemoveIoCompletionEx")->id;
        uint16_t qry_id = dave_nt_by_name("NtQueryIoCompletion")->id;
        uint64_t OUT = (uint64_t)GBASE + 0x1000;

        chkst(create(0, DAVE_OBJ_COMPLETION), S_OK, "un puerto anonimo");
        dave_handle_t p = hout();

        /* Vacio · TIMEOUT, no exito con basura. */
        { uint64_t a[5] = { p, OUT, OUT+8, OUT+16, 0 };
          chkst(dave_nt_dispatch(&C, rem_id, a, NULL), 0x00000102u,
                "de un puerto vacio se saca TIMEOUT · un exito con ceros le "
                "diria al programa que llego un trabajo que nunca existio"); }

        /* Tres avisos · y salen EN ORDEN. */
        for (uint64_t k = 1; k <= 3; ++k) {
            uint64_t a[5] = { p, 0x100 + k, 0x200 + k, k, 0x300 + k };
            chkst(dave_nt_dispatch(&C, set_id, a, NULL), S_OK, "encola");
        }
        { uint64_t a[5] = { p, 0, OUT, 4, OUT + 8 };
          chkst(dave_nt_dispatch(&C, qry_id, a, NULL), S_OK, "y se puede contar");
          uint32_t d; memcpy(&d, gm + (OUT-GBASE), 4);
          chk(d == 3, "hay TRES esperando · es el numero con el que un "
                      "analisis ve cuanto encolo una muestra sin sacarlo");
          uint32_t rl; memcpy(&rl, gm + (OUT-GBASE) + 8, 4);
          chk(rl == 4, "y ReturnLength son cuatro bytes"); }

        for (uint64_t k = 1; k <= 3; ++k) {
            uint64_t a[5] = { p, OUT, OUT+8, OUT+16, 0 };
            chkst(dave_nt_dispatch(&C, rem_id, a, NULL), S_OK, "saca");
            uint64_t key, val, st2, inf;
            memcpy(&key, gm + (OUT-GBASE), 8);
            memcpy(&val, gm + (OUT-GBASE) + 8, 8);
            memcpy(&st2, gm + (OUT-GBASE) + 16, 8);
            memcpy(&inf, gm + (OUT-GBASE) + 24, 8);
            if (key != 0x100 + k || val != 0x200 + k || st2 != k || inf != 0x300 + k) {
                printf("    FALLA · el aviso %llu salio cambiado\n",
                       (unsigned long long)k);
                fails++;
            }
        }
        chk(1, "y salen EN EL ORDEN EN QUE ENTRARON · el FIFO es del contrato: "
               "un thread pool que los reciba al reves procesa el trabajo en "
               "un orden que el programa no pidio");

        /* NtSetIoCompletionEx · la misma cola, con un objeto de RESERVA, y el contrato de los dos handles tal como lo midio file.c
         * (test_set_io_completion_ex): NULL es INVALID_HANDLE, el pseudo-handle -1 y un objeto de otro tipo son TYPE_MISMATCH. */
        {
            uint16_t setx = dave_nt_by_name("NtSetIoCompletionEx")->id;
            uint16_t resv = dave_nt_by_name("NtAllocateReserveObject")->id;
            uint64_t r1[3] = { HOUT, 0, 1 /*IoCompletion*/ };
            chkst(dave_nt_dispatch(&C, resv, r1, NULL), S_OK, "una reserva de puerto");
            dave_handle_t rioc = hout();
            uint64_t r2[3] = { HOUT, 0, 0 /*UserApc*/ };
            chkst(dave_nt_dispatch(&C, resv, r2, NULL), S_OK, "y una de APC");
            dave_handle_t rapc = hout();
            { uint64_t a[6] = { 0, rioc, 0x11, 0x22, 0xC0000010u, 0x33 };
              chkst(dave_nt_dispatch(&C, setx, a, NULL), 0xC0000008u, "puerto NULL: INVALID_HANDLE"); }
            { uint64_t a[6] = { ~0ull, rioc, 0x11, 0x22, 0xC0000010u, 0x33 };
              chkst(dave_nt_dispatch(&C, setx, a, NULL), 0xC0000024u, "puerto = pseudo-handle -1: TYPE_MISMATCH"); }
            { uint64_t a[6] = { p, 0, 0x11, 0x22, 0xC0000010u, 0x33 };
              chkst(dave_nt_dispatch(&C, setx, a, NULL), 0xC0000008u, "reserva NULL: INVALID_HANDLE"); }
            { uint64_t a[6] = { p, ~0ull, 0x11, 0x22, 0xC0000010u, 0x33 };
              chkst(dave_nt_dispatch(&C, setx, a, NULL), 0xC0000024u, "reserva = -1: TYPE_MISMATCH"); }
            { uint64_t a[6] = { p, rapc, 0x11, 0x22, 0xC0000010u, 0x33 };
              chkst(dave_nt_dispatch(&C, setx, a, NULL), 0xC0000024u, "una reserva de APC no sirve: TYPE_MISMATCH"); }
            { uint64_t a[6] = { p, rioc, 0x11, 0x22, 0xC0000010u, 0x33 };
              chkst(dave_nt_dispatch(&C, setx, a, NULL), S_OK, "con la reserva de puerto, encola"); }
            { uint64_t a[5] = { p, OUT, OUT+8, OUT+16, 0 };
              chkst(dave_nt_dispatch(&C, rem_id, a, NULL), S_OK, "y sale");
              uint64_t key, val, st2, inf;
              memcpy(&key, gm + (OUT-GBASE), 8); memcpy(&val, gm + (OUT-GBASE) + 8, 8);
              memcpy(&st2, gm + (OUT-GBASE) + 16, 8); memcpy(&inf, gm + (OUT-GBASE) + 24, 8);
              chk(key == 0x11 && val == 0x22 && (uint32_t)st2 == 0xC0000010u && inf == 0x33, "con clave, valor, estado e informacion tal cual"); }
        }

        /* Varios de una vez. */
        for (uint64_t k = 0; k < 2; ++k) {
            uint64_t a[5] = { p, 7 + k, 8 + k, 0, 9 + k };
            dave_nt_dispatch(&C, set_id, a, NULL);
        }
        { uint64_t a[6] = { p, OUT, 4, OUT + 256, 0, 0 };
          chkst(dave_nt_dispatch(&C, remx, a, NULL), S_OK, "y de a varios");
          uint32_t n; memcpy(&n, gm + (OUT-GBASE) + 256, 4);
          chk(n == 2, "salieron los DOS que habia, no los cuatro que caben");
          uint64_t k0; memcpy(&k0, gm + (OUT-GBASE), 8);
          uint64_t k1; memcpy(&k1, gm + (OUT-GBASE) + 32, 8);
          chk(k0 == 7 && k1 == 8,
              "cada uno en su entrada de 32 bytes · si midiera 24, la segunda "
              "caeria a mitad de la primera"); }
    }

    grp("20 · CON OBJ_CASE_INSENSITIVE LOS NOMBRES NO DISTINGUEN MAYUSCULAS · pero se GUARDAN como vienen");
    {
        reset();
        /* Una muestra que pase por kernel32 (que SIEMPRE manda
         * OBJ_CASE_INSENSITIVE) crea su mutex y mira si YA EXISTIA para saber
         * si hay otra copia suya corriendo.  Con la comparacion sensible a
         * mayusculas Y la bandera puesta, la segunda copia tendria que
         * encontrar la primera igual — `mk_oa_ci` es esa llamada.
         *
         * SIN la bandera (NT directo, `mk_oa` a secas) el default de NT es
         * sensible: `MiMutex` y `mimutex` son DOS objetos.  Eso lo prueba el
         * oraculo de Wine (om.c:99, `test_case_sensitive`), no este test. */
        uint64_t A = mk_oa_ci("\\BaseNamedObjects\\MiMutex", 0);
        chkst(create(A, DAVE_OBJ_MUTANT), S_OK, "se crea `MiMutex`");
        uint64_t B = mk_oa_ci("\\BaseNamedObjects\\mimutex", 0);
        chkst(create(B, DAVE_OBJ_MUTANT), S_EXISTS,
              "y `mimutex` dice YA EXISTIA · es el MISMO objeto");
        chk(dave_objs_n_created(&OS) == 1, "y el almacen tiene uno solo");
        chkst(open_(B, DAVE_OBJ_MUTANT), S_OK, "se abre por la otra caja");

        /* PERO EL NOMBRE SE GUARDA COMO VINO · `NtQueryObject` lo devuelve y
         * Windows conserva la forma de quien lo creo.  Plegarlo al guardar
         * haria que un programa vea su propio nombre cambiado. */
        dave_object_register();
        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t RL  = (uint64_t)GBASE + 0x908;
        uint16_t qid = dave_nt_by_name("NtQueryObject")->id;
        uint64_t a[5] = { hout(), 1, BUF, 1024, RL };
        chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "ObjectNameInformation");
        uint64_t sp; memcpy(&sp, gm + (BUF - GBASE) + 8, 8);
        uint16_t w; memcpy(&w, gm + (sp - GBASE) + 18 * 2, 2);
        chk(w == (uint16_t)'M',
            "y devuelve `MiMutex` con su M mayuscula · no la forma plegada "
            "con la que se comparo");
    }

    grp("22 · UN OPEN QUE FALLA DEJA EL HANDLE EN CERO");
    {
        reset();
        /* El oraculo pone `0xdeadbeef` en la variable a proposito (om.c:820)
         * · un llamador que mire el handle en vez del NTSTATUS usaria eso. */
        { uint32_t poison = 0xDEADBEEFu;
          memcpy(gm + (HOUT - GBASE), &poison, 4); }
        chkst(open_(mk_oa("\\BaseNamedObjects\\no-esta", 0), DAVE_OBJ_EVENT),
              0xC0000034u, "abrir lo que no existe falla");
        chk(hout() == 0,
            "y el handle queda en CERO · no con lo que habia");

        /* Y si el puntero de salida es malo se descubre AQUI, antes de crear
         * nada · un objeto creado y despues no entregable seria una fuga sin
         * nombre. */
        { uint64_t a[4] = { (uint64_t)GBASE - 0x1000, DAVE_GENERIC_ALL,
                            mk_oa("\\BaseNamedObjects\\x", 0), 0 };
          chkst(dave_om_create(&C, a, DAVE_OBJ_EVENT, "NtCreateEvent", NULL),
                0xC0000005u,
                "con un puntero de salida malo, ACCESS_VIOLATION"); }
        chk(dave_objs_n_created(&OS) == 0,
            "…y NO se creo ningun objeto · fallar despues de crear deja una "
            "fuga que nadie puede cerrar");
    }

    grp("21 · LOS PSEUDO-HANDLES · no estan en la tabla y son validos igual");
    {
        reset();
        dave_object_register();
        uint64_t BUF = (uint64_t)GBASE + 0x1000;
        uint64_t RL  = (uint64_t)GBASE + 0x908;
        uint16_t qid = dave_nt_by_name("NtQueryObject")->id;

        /* `GetCurrentProcess()` es la constante -1 · no hay entrada, no hay
         * generacion y no hay acceso que comprobar.  Cualquier camino que
         * empiece por `dave_ht_lookup` lo rechaza, y ese rechazo no se parece
         * a un error de diseño: la llamada es legitima. */
        { uint64_t a[5] = { 0xFFFFFFFFFFFFFFFFull, 2 /*Type*/, BUF, 1024, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK,
                "`NtQueryObject(GetCurrentProcess(), Type)` contesta"); }
        { uint64_t sp; memcpy(&sp, gm + (BUF - GBASE) + 8, 8);
          uint16_t w; memcpy(&w, gm + (sp - GBASE), 2);
          chk(w == (uint16_t)'P', "y dice `Process`"); }

        { uint64_t a[5] = { 0xFFFFFFFFFFFFFFFEull, 2, BUF, 1024, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK,
                "y `GetCurrentThread()` tambien"); }
        { uint64_t sp; memcpy(&sp, gm + (BUF - GBASE) + 8, 8);
          uint16_t w; memcpy(&w, gm + (sp - GBASE), 2);
          chk(w == (uint16_t)'T', "diciendo `Thread`"); }

        /* Y NO TIENEN NOMBRE · el oraculo espera la cadena vacia, que en el
         * contrato es la UNICODE_STRING sola con `Buffer` en NULL. */
        { uint64_t a[5] = { 0xFFFFFFFFFFFFFFFFull, 1 /*Name*/, BUF, 1024, RL };
          chkst(dave_nt_dispatch(&C, qid, a, NULL), S_OK, "y se les pide el nombre"); }
        { uint32_t l; memcpy(&l, gm + (RL - GBASE), 4);
          chk(l == 16, "que son DIECISEIS bytes · la estructura sola");
          uint64_t sp; memcpy(&sp, gm + (BUF - GBASE) + 8, 8);
          chk(sp == 0, "con el puntero en NULL · un proceso no tiene nombre"); }
    }

    grp("23 · UN OBJETO PERMANENTE NECESITA UN PRIVILEGIO QUE NO HAY");
    {
        reset();
        /* `OBJ_PERMANENT` hace que el objeto sobreviva al cierre del ultimo
         * handle — o sea, que nadie pueda quitarlo del espacio de nombres.
         * Darlo por bueno dejaria que una muestra plante un objeto que el
         * sandbox no puede limpiar, y que el analisis de la caja SIGUIENTE lo
         * encuentre sin saber de donde salio. */
        uint64_t oa = mk_oa_raw(48, 0, US_AT, 0, 0, 0, 0x10 /*OBJ_PERMANENT*/);
        chkst(create(oa, DAVE_OBJ_EVENT), 0xC0000061u,
              "crear con OBJ_PERMANENT es PRIVILEGE_NOT_HELD");
        chk(dave_objs_n_created(&OS) == 0,
            "…y NO se creo · fallar despues de crear dejaria justo el objeto "
            "que la regla existe para impedir");

        /* Y marcarlo DESPUES pide el mismo privilegio · si una puerta lo
         * exigiera y la otra no, bastaria crear y despues marcar. */
        chkst(create(mk_oa("\\BaseNamedObjects\\ev", 0), DAVE_OBJ_EVENT), S_OK,
              "un evento normal si se crea");
        { uint64_t a[1] = { hout() };
          chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtMakePermanentObject")->id,
                                 a, NULL), 0xC0000061u,
                "y `NtMakePermanentObject` sobre el, tambien PRIVILEGE_NOT_HELD"); }
    }


    grp("los DISPOSITIVOS · una barra final, y uno sin modelo de E/S");
    {
        reset();
        dave_om_register();
        dave_file_register();

        uint64_t IOSB = (uint64_t)GBASE + 0x980;
        uint16_t oid = dave_nt_by_name("NtOpenFile")->id;
        /* NtOpenFile(handle, access, attrs, iosb, share, options) · SEIS
         * argumentos, y las opciones son el SEXTO.  `NtCreateFile` las lleva
         * en el noveno; escribirlas en el sitio del otro es el error que este
         * grupo comprueba que el modelo no comete. */
        uint64_t a[6] = { HOUT, DAVE_GENERIC_ALL, 0, IOSB, 0, 0 };

        /* UNA BARRA FINAL NO ES UN ERROR CUANDO SE ABRE UN ARCHIVO · es como
         * se nombra un directorio o un dispositivo.  Para el gestor de
         * objetos el mismo nombre SI es invalido, y las dos cosas son
         * ciertas a la vez: son dos preguntas distintas. */
        a[2] = mk_oa("\\??\\PIPE\\", 0);
        chkst(dave_nt_dispatch(&C, oid, a, NULL), S_OK,
              "`\\\\??\\\\PIPE\\\\` abre el dispositivo · la barra final nombra al "
              "dispositivo, no lo invalida");
        chkst(create(mk_oa("\\??\\PIPE\\", 0), DAVE_OBJ_EVENT), S_NAMEINV,
              "pero crear un EVENTO con ese nombre sigue siendo NAME_INVALID · "
              "para el gestor de objetos la hoja esta vacia");

        /* EL MODO SE GUARDA · un dispositivo abierto sincrono tiene que
         * decirlo, igual que un archivo.  Es la diferencia entre «la E/S
         * avanza el puntero» y no. */
        a[2] = mk_oa("\\??\\PIPE\\", 0);
        a[5] = 0x10u /*FILE_SYNCHRONOUS_IO_ALERT*/;
        chkst(dave_nt_dispatch(&C, oid, a, NULL), S_OK, "y otra vez, sincrono");
        { dave_handle_t h = hout();
          uint64_t q[5] = { h, IOSB, (uint64_t)GBASE + 0xA00, 8,
                            16 /*FileModeInformation*/ };
          chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryInformationFile")->id,
                                 q, NULL), S_OK,
                "`FileModeInformation` contesta sobre un dispositivo");
          uint32_t mode; memcpy(&mode, gm + ((GBASE + 0xA00) - GBASE), 4);
          chk(mode == 0x10u,
              "y dice el modo con el que se abrio · olvidarlo le diria al "
              "programa que su handle es asincrono cuando lo abrio sincrono"); }
        a[5] = 0;

        /* EL GESTOR DE PUNTOS DE MONTAJE · existe, se abre, y su E/S NO esta
         * modelada.  Las dos mitades importan: si no existiera, el programa
         * veria una maquina sin discos; si su escritura contestara «listo»,
         * veria una operacion que no ocurrio. */
        a[2] = mk_oa("\\??\\MountPointManager", 0);
        chkst(dave_nt_dispatch(&C, oid, a, NULL), S_OK,
              "`\\\\??\\\\MountPointManager` existe y se abre");
        { dave_handle_t h = hout();
          uint64_t w[9] = { h, 0, 0, 0, IOSB, (uint64_t)GBASE + 0xA00, 4, 0, 0 };
          chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtWriteFile")->id, w, NULL),
                0xC0000002u,
                "pero escribirle es NOT_IMPLEMENTED · es lo CONTRARIO del "
                "dispositivo nulo: aquel se traga lo que le escriban porque "
                "eso ES su modelo, y este no tiene ninguno");
          uint64_t rd[9] = { h, 0, 0, 0, IOSB, (uint64_t)GBASE + 0xA00, 4, 0, 0 };
          chkst(dave_nt_dispatch(&C, dave_nt_by_name("NtReadFile")->id, rd, NULL),
                0xC0000002u, "y leerlo tambien"); }
    }


    grp("el ENLACE DE LA HOJA se sigue · y quien pide lo contrario lo pide");
    {
        reset();
        dave_om_register();

        /* `\BaseNamedObjects\Session\<id>` es un ENLACE al directorio de la
         * sesion.  Abrirlo COMO DIRECTORIO tiene que funcionar: la regla «la
         * hoja no se sigue» es de `NtOpenSymbolicLinkObject`, que existe
         * justamente para abrir el enlace mismo.  Estirarla a todo hacia que
         * dos nombres de la MISMA carpeta fueran dos carpetas — y el sintoma
         * es el de siempre: un objeto creado por un nombre que no aparece
         * por el otro. */
        char sess[128]; size_t sl = 0;
        for (const char *q = "\\BaseNamedObjects\\Session\\0"; *q; ++q)
            sess[sl++] = *q;
        sess[sl] = 0;
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa(sess, 0), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK,
                "abrir el enlace COMO DIRECTORIO sigue la hoja"); }

        /* Un objeto creado bajo UN nombre aparece bajo EL OTRO. */
        chkst(create(mk_oa("\\Sessions\\0\\BaseNamedObjects\\m", 0),
                     DAVE_OBJ_MUTANT), S_OK, "se crea un mutant por un camino");
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa(sess, 0), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK, "(se reabre el dir)"); }
        dave_handle_t dh = hout();
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa("m", dh), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_MUTANT, NULL), S_OK,
                "y se encuentra por el OTRO · son la misma carpeta"); }

        /* Y SI PIDEN EL ENLACE, SE DA EL ENLACE · las dos formas. */
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa(sess, 0), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_SYMLINK, NULL), S_OK,
                "`NtOpenSymbolicLinkObject` abre el ENLACE, no su destino"); }
        { uint64_t oa = mk_oa(sess, 0);
          uint32_t at = 0x100u /*OBJ_OPENLINK*/;
          memcpy(gm + (oa - GBASE) + 24, &at, 4);
          uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, oa, 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_MISMATCH,
                "y con `OBJ_OPENLINK` tampoco se sigue · el objeto de ahi es "
                "un enlace y no un directorio"); }
    }

    grp("NOMBRE VACIO · al CREAR es anonimo, al ABRIR es la raiz");
    {
        reset();
        dave_om_register();

        /* AL CREAR, un nombre vacio quiere decir ANONIMO, y entonces la raiz
         * NO SE MIRA SIQUIERA: una raiz sirve para resolver un nombre
         * relativo, y aqui no hay nombre que resolver.  daVE validaba el
         * handle primero y rechazaba por una raiz que no iba a usar. */
        { uint64_t oa = mk_oa("", 0xDEADBEEF);
          uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, oa, 0 };
          chkst(dave_om_create(&C, a, DAVE_OBJ_MUTANT, "NtCreateMutant", NULL),
                S_OK,
                "crear con nombre vacio y una raiz BASURA es exito · el "
                "objeto es anonimo y la raiz no se usa"); }

        /* AL ABRIR, en cambio, el objeto ES la raiz · y la raiz tiene que
         * ser un DIRECTORIO, que es la misma regla que ya se aplica cuando
         * hay nombre.  Aplicarla en un sitio y no en el otro es como una
         * regla se parte en dos. */
        chkst(create(mk_oa("\\BaseNamedObjects\\otro", 0), DAVE_OBJ_MUTANT),
              S_OK, "hay un mutant con nombre");
        dave_handle_t hm = hout();
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa("", hm), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_MUTANT, NULL), S_MISMATCH,
                "abrir con nombre vacio bajo un MUTANT es TYPE_MISMATCH · ahi "
                "no puede ir un mutant, aunque el tipo que se pide coincida"); }
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL,
                            mk_oa("\\BaseNamedObjects", 0), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK,
                "(se abre un directorio de verdad)"); }
        /* El handle del directorio se guarda ANTES · un open que falla deja
         * el handle de salida en CERO, asi que releerlo despues del fallo
         * daria una raiz nula y otro codigo. */
        dave_handle_t hd = hout();
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa("", hd), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_MUTANT, NULL), S_MISMATCH,
                "y bajo un DIRECTORIO tambien, si lo que se pide no es un "
                "directorio · el objeto es la raiz, y la raiz es un dir"); }
        { uint64_t a[4] = { HOUT, DAVE_GENERIC_ALL, mk_oa("", hd), 0 };
          chkst(dave_om_open(&C, a, DAVE_OBJ_DIRECTORY, NULL), S_OK,
                "pidiendo DIRECTORY, si"); }
    }

    printf("dave_om_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
