/*
 * daVE · archivos y DETECCION SOBRE EL GRAFO · el criterio global del goal.
 *
 * Dos cosas se prueban aqui, y la segunda es la que importa:
 *
 *   1 · las Nt* de archivos hacen lo que NT hace (disposiciones, lectura,
 *       sobreescritura, renombrado, borrado, enumeracion);
 *   2 · el grafo de procedencia DETECTA SOLO el patron de cifrado masivo,
 *       sin que nadie le diga que busque y sin conocer la muestra.
 *
 * Y lo que se ataca del detector es que NO marque cosas normales: un log que
 * escribe mil veces el mismo archivo, un instalador que crea archivos que
 * nunca leyo, y actividad repartida en el tiempo.  Un detector que marca todo
 * es tan inutil como uno que no marca nada, y mas caro.
 */
#include "../../../dave/fs/store.h"
#include "../../../dave/nt/io.h"
#include "../../../dave/nt/object.h"
#include "../../../dave/nt/except.h"
#include "../../../dave/telemetry/detect.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define GBASE 0x60000u
#define GSIZE 16384u
static uint8_t gm[GSIZE];
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_handle_table_t HT;
static dave_fs_t           FS;
static dave_console_t      CON;
static dave_prov_t         PROV;
/* El almacen de OBJETOS y el estado de EXCEPCIONES · los necesitan las dos
 * formas de avisar que una E/S termino (el evento y la APC), que son la mitad
 * de la E/S superpuesta y viven cada una en su casa. */
static dave_nt_objstore_t  OBJS;
static dave_exc_t          EXC;
static dave_io_ctx_t       C;

static void reset(uint32_t pid)
{
    memset(gm, 0, sizeof(gm));
    dave_ht_init(&HT); dave_fs_init(&FS); dave_fs_seed_harness(&FS); dave_prov_init(&PROV);
    dave_objs_init(&OBJS); dave_exc_init(&EXC);
    memset(&CON, 0, sizeof(CON)); CON.obj_id = 0xC0DE;
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.fs = &FS; C.con = &CON; C.prov = &PROV;
    C.objs = &OBJS; C.exc = &EXC;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = pid; C.tid = pid;
}

/* OBJECT_ATTRIBUTES con nombre · layout verificado (winternl.h:213 y :70). */
#define OA   ((uint64_t)GBASE + 0x100)
#define US   ((uint64_t)GBASE + 0x180)
#define NM   ((uint64_t)GBASE + 0x200)
#define HOUT ((uint64_t)GBASE + 0x300)
#define IOSB ((uint64_t)GBASE + 0x310)
#define BUF  ((uint64_t)GBASE + 0x400)
/* Un segundo buffer, lejos del primero · FileAllInformation escribe 104 bytes
 * mas el nombre, y compartir `BUF` con la escritura haria que la prueba
 * midiera sobre lo que ella misma acaba de poner. */
#define BUF2 ((uint64_t)GBASE + 0x1800)
#define TMO  ((uint64_t)GBASE + 0x1880)   /* un LARGE_INTEGER de timeout */
#define OFF  ((uint64_t)GBASE + 0x380)
#define REN  ((uint64_t)GBASE + 0x800)
#define DIR  ((uint64_t)GBASE + 0x1000)

/* Los nombres sin barra inicial son los de la CARPETA del arnes · `a.txt` es `\\??\\C:\\sotOs\\a.txt`.  NT no resuelve nombres a pelo (los rechaza con
 * OBJECT_PATH_SYNTAX_BAD, y eso lo prueba el grupo NM), asi que la comodidad vive aqui, en la prueba, y no en el sistema. */
#define HARNESS_PFX "\\??\\C:\\sotOs\\"
static uint64_t mk_oa_raw(const char *path);
static uint64_t mk_oa(const char *path)
{
    if (path[0] == '\\') return mk_oa_raw(path);
    char full[256];
    snprintf(full, sizeof(full), HARNESS_PFX "%s", path);
    return mk_oa_raw(full);
}
static uint64_t mk_oa_raw(const char *path)
{
    size_t n = strlen(path);
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(unsigned char)path[i];
        memcpy(gm + (NM - GBASE) + i * 2, &wc, 2);
    }
    uint16_t len = (uint16_t)(n * 2), ml = (uint16_t)(n * 2 + 2);
    uint64_t buf = NM, us = US;
    memcpy(gm + (US - GBASE), &len, 2);
    memcpy(gm + (US - GBASE) + 2, &ml, 2);
    memcpy(gm + (US - GBASE) + 8, &buf, 8);
    memset(gm + (OA - GBASE), 0, 48);
    memcpy(gm + (OA - GBASE) + 16, &us, 8);
    return OA;
}
static dave_handle_t hout(void)
{ dave_handle_t h; memcpy(&h, gm + (HOUT - GBASE), 4); return h; }
static uint64_t iosb_info(void)
{ uint64_t v; memcpy(&v, gm + (IOSB - GBASE) + 8, 8); return v; }
static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static void put32(uint64_t at, uint32_t v){ memcpy(gm + (at-GBASE), &v, 4); }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }

#define ALL (DAVE_STANDARD_RIGHTS_ALL | 0xFFu)
/* Los directorios que el arnes siembra (`C:\sotOs` y `C:\temp`) cuentan como vivos: las cuentas de abajo son SEED + lo que crea cada grupo. */
#define SEED 2u

static uint32_t call(const char *name, const uint64_t *a)
{
    uint64_t out = 0;
    return dave_nt_dispatch(&C, dave_nt_by_name(name)->id, (uint64_t *)a, &out);
}
/* SINCRONO POR OMISION · es lo que hace `CreateFile` de kernel32 cuando no le
 * pasan `FILE_FLAG_OVERLAPPED`, o sea lo que usa casi todo programa.
 *
 * Importa para este arnes: un handle SIN `FILE_SYNCHRONOUS_IO_*` es
 * ASINCRONO, y un handle asincrono no tiene puntero de archivo — pedirle una
 * lectura «desde donde quedo» (ByteOffset NULL o -2) es INVALID_PARAMETER.
 * Los grupos de abajo prueban justamente el puntero, asi que abrir sin esta
 * opcion los haria medir otra cosa. */
#define O_SYNC 0x20u   /* FILE_SYNCHRONOUS_IO_NONALERT */
/* Y COMPARTIENDO TODO por omision · `ShareAccess` 0 quiere decir EXCLUSIVO, y
 * un archivo abierto en exclusiva no se puede volver a abrir.  Los grupos de
 * abajo abren el mismo archivo dos veces a proposito para probar otras cosas;
 * dejarlos en exclusivo los haria medir la comparticion sin querer.  Hay un
 * grupo dedicado a eso, y usa su propia apertura. */
#define O_SHARE_ALL 0x7u   /* READ | WRITE | DELETE */

static uint32_t open_file(const char *path, uint32_t disp, dave_handle_t *h)
{
    uint64_t a[11] = { HOUT, ALL, mk_oa(path), IOSB, 0, 0, O_SHARE_ALL, disp,
                       O_SYNC, 0, 0 };
    uint32_t st = call("NtCreateFile", a);
    if (h) *h = hout();
    return st;
}
/* La misma, con CreateOptions · es el argumento 9 (indice 8). */
static uint32_t open_opts(const char *path, uint32_t disp, uint32_t opts,
                          dave_handle_t *h)
{
    /* Se agrega el sincrono SOLO si el llamador no pidio ya uno · un grupo
     * que pide ALERT a proposito no quiere ADEMAS el NONALERT: le quedaria un
     * modo que no es ninguno de los dos. */
    if (!(opts & 0x30u)) opts |= O_SYNC;
    uint64_t a[11] = { HOUT, ALL, mk_oa(path), IOSB, 0, 0, O_SHARE_ALL, disp,
                       opts, 0, 0 };
    uint32_t st = call("NtCreateFile", a);
    if (h) *h = hout();
    return st;
}
static uint32_t rd(dave_handle_t h, uint64_t off, uint32_t len)
{
    put64(OFF, off);
    uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, len, OFF, 0 };
    return call("NtReadFile", a);
}
static uint32_t wr(dave_handle_t h, uint64_t off, uint32_t len)
{
    put64(OFF, off);
    uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, len, OFF, 0 };
    return call("NtWriteFile", a);
}
/* El nombre de destino de FILE_RENAME/LINK_INFORMATION en BUF2 · con el prefijo de la carpeta del arnes (ver HARNESS_PFX). */
static void ren_name(const char *bare)
{
    char full[256];
    snprintf(full, sizeof(full), HARNESS_PFX "%s", bare);
    size_t n = strlen(full);
    put32(BUF2 + 16, (uint32_t)(n * 2));
    for (size_t i = 0; i < n; ++i) { uint16_t w = (uint16_t)(unsigned char)full[i]; memcpy(gm + (BUF2 - GBASE) + 20 + i * 2, &w, 2); }
}
static uint32_t rename_to(dave_handle_t h, const char *bare)
{
    char newname[256];
    if (bare[0] == '\\') snprintf(newname, sizeof(newname), "%s", bare);
    else snprintf(newname, sizeof(newname), HARNESS_PFX "%s", bare);
    size_t n = strlen(newname);
    memset(gm + (REN - GBASE), 0, 20);
    uint32_t nl = (uint32_t)(n * 2);
    memcpy(gm + (REN - GBASE) + 16, &nl, 4);
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(unsigned char)newname[i];
        memcpy(gm + (REN - GBASE) + 20 + i * 2, &wc, 2);
    }
    uint64_t a[5] = { h, IOSB, REN, 20 + n * 2, 10 /*FileRenameInformation*/ };
    return call("NtSetInformationFile", a);
}

int main(void)
{
    grp("9 · NtQueryInformationFile · TRES respuestas distintas, no una");
    {
        reset(9);
        dave_file_register();
        uint16_t qid = dave_nt_by_name("NtQueryInformationFile")->id;

        /* Un handle que NO es archivo · TYPE_MISMATCH, no NOT_IMPLEMENTED.
         *
         * La diferencia no es cosmetica: un programa que recibe TYPE_MISMATCH
         * sabe que se equivoco de handle; uno que recibe NOT_IMPLEMENTED
         * concluye que el sistema no soporta la llamada y toma otro camino. */
        dave_handle_t ev = 0;
        chk(dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 77, 0x1F0003u, 0, &ev)
                == DAVE_STATUS_SUCCESS, "(preparacion) un handle de evento");
        { uint64_t a[5] = { ev, IOSB, BUF, 256, 8 /* FileAccessInformation */ };
          uint64_t o = 0;
          chk(dave_nt_dispatch(&C, qid, a, &o) == DAVE_STATUS_OBJECT_TYPE_MISMATCH,
              "clase VALIDA sobre un handle que no es archivo es "
              "OBJECT_TYPE_MISMATCH"); }
        { uint64_t a[5] = { ev, IOSB, BUF, 256, 0xdeadbeefu };
          uint64_t o = 0;
          uint32_t st = dave_nt_dispatch(&C, qid, a, &o);
          chk(st == DAVE_STATUS_INVALID_INFO_CLASS,
              "clase INVALIDA es INVALID_INFO_CLASS · tres respuestas: mal "
              "handle, mal tipo, mala clase, y ninguna es la misma"); }
        { uint64_t a[5] = { 0x1234, IOSB, BUF, 256, 8 };
          uint64_t o = 0;
          chk(dave_nt_dispatch(&C, qid, a, &o) == DAVE_STATUS_INVALID_HANDLE,
              "y un handle que no existe es INVALID_HANDLE"); }
    }

    printf("dave_fs_unit\n");
    chk(dave_file_register() == 12, "se registran las 12 Nt* de archivos");
    /* `NtOpenFile` era un stub declarado · el oraculo abria con el y recibia
     * NOT_IMPLEMENTED, asi que las quince vueltas de `test_file_mode`
     * fallaban tres veces cada una sobre un handle basura. */
    chk(dave_io_register() == 5, "y las de E/S, que comparten NtWriteFile (y NtDuplicateObject, NtDeviceIoControlFile)");

    grp("1 · disposiciones · cada una hace lo que NT hace");
    {
        reset(7);
        /* el almacen tiene RUTAS: crear en `C:\docs` exige que `C:\docs` exista (y NT distingue «falta el archivo» de «falta la carpeta») */
        dave_fs_file_t *docs = dave_fs_create(&FS, "C:\\docs", NULL); docs->is_dir = 1;
        uint32_t base_live = FS.n_live;
        dave_handle_t h = 0;
        chk(open_file("\\??\\C:\\nada\\a.txt", 2 /*FILE_CREATE*/, &h) == 0xC000003Au /*OBJECT_PATH_NOT_FOUND*/,
            "crear en una carpeta que no existe es OBJECT_PATH_NOT_FOUND, no OBJECT_NAME_NOT_FOUND ni un archivo creado en el aire");
        chk(open_file("\\??\\C:\\nada\\a.txt", 1 /*FILE_OPEN*/, &h) == 0xC000003Au,
            "y abrirlo tambien: lo que falta es un directorio del camino");
        chk(open_file("\\??\\C:\\docs\\a.txt", 1 /*FILE_OPEN*/, &h)
                == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "FILE_OPEN de algo que no existe · NO lo crea");
        chk(open_file("\\??\\C:\\docs\\a.txt", 2 /*FILE_CREATE*/, &h) == 0,
            "FILE_CREATE lo crea");
        chk(iosb_info() == 2 /*FILE_CREATED*/, "y el IOSB dice FILE_CREATED");
        chk(open_file("\\??\\C:\\docs\\a.txt", 2, &h)
                == 0xC0000035u /*OBJECT_NAME_COLLISION*/,
            "un segundo FILE_CREATE choca · pisarlo en silencio haria "
            "desaparecer un archivo sin que ningun evento lo diga");
        chk(open_file("\\??\\C:\\docs\\a.txt", 3 /*FILE_OPEN_IF*/, &h) == 0,
            "FILE_OPEN_IF lo abre");
        chk(iosb_info() == 1 /*FILE_OPENED*/, "y dice FILE_OPENED");
        chk(FS.n_live == base_live + 1, "un solo archivo · `\\??\\C:\\docs\\a.txt` es siempre el mismo nombre");
        chk(dave_fs_check(&FS), "el almacen es coherente");
    }

    grp("2 · leer, sobreescribir, y el tamaño");
    {
        reset(7);
        dave_handle_t h = 0;
        open_file("a.txt", 2, &h);
        memcpy(gm + (BUF - GBASE), "hola mundo", 10);
        chk(wr(h, 0, 10) == 0, "escribe 10 bytes");
        chk(iosb_info() == 10, "el IOSB dice cuantos");
        memset(gm + (BUF - GBASE), 0, 64);
        chk(rd(h, 0, 64) == 0, "lee");
        chk(iosb_info() == 10, "y solo salen los 10 que hay");
        chk(memcmp(gm + (BUF - GBASE), "hola mundo", 10) == 0, "con el contenido");
        chk(rd(h, 10, 8) == 0xC0000011u /*END_OF_FILE*/,
            "leer pasado el final dice END_OF_FILE, no cero bytes con exito");
        /* Sobreescribir en el sitio · lo que hace un cifrador. */
        memcpy(gm + (BUF - GBASE), "XXXXXXXXXX", 10);
        chk(wr(h, 0, 10) == 0, "sobreescribe");
        memset(gm + (BUF - GBASE), 0, 64);
        rd(h, 0, 64);
        chk(memcmp(gm + (BUF - GBASE), "XXXXXXXXXX", 10) == 0, "el contenido cambio");
        /* Escribir mas de lo que cabe escribe lo que cabe y LO DICE · un write
         * que informa haber escrito mas deja al programa creyendo que su
         * archivo esta completo, y el dato se pierde sin que nadie lo sepa. */
        chk(wr(h, DAVE_FS_MAX_BYTES - 4, 64) == 0, "escribe cerca del tope");
        chk(iosb_info() == 4,
            "y el IOSB dice 4, no 64 · lo que de verdad entro");
        chk(dave_fs_check(&FS), "coherente");
    }

    grp("3 · renombrar NO cambia la identidad del objeto");
    {
        reset(7);
        dave_handle_t h = 0;
        open_file("a.txt", 2, &h);
        uint64_t id_antes = dave_ht_lookup(&HT, h)->obj_id;
        chk(rename_to(h, "a.txt.cifrado") == 0, "renombra");
        chk(dave_fs_open(&FS, "C:\\sotOs\\a.txt") == NULL, "el nombre viejo ya no resuelve");
        dave_fs_file_t *f = dave_fs_open(&FS, "C:\\sotOs\\a.txt.cifrado");
        chk(f != NULL, "el nuevo si");
        chk(f && f->obj_id == id_antes,
            "y es EL MISMO objeto · si la identidad fuera el nombre, el grafo "
            "leeria un rename como «murio uno y nacio otro» y perderia la "
            "arista que delata al ransomware");
        /* Renombrar a su PROPIO nombre es exito (file.c:2224-2228, medido); sobre OTRO que existe, choca. */
        chk(rename_to(h, "a.txt.cifrado") == 0, "renombrar a su propio nombre es exito");
        open_file("ocupado.txt", 2, NULL);
        chk(rename_to(h, "ocupado.txt") == 0xC0000035u,
            "renombrar sobre un nombre que ya existe choca");
    }

    grp("4 · borrar deja LAPIDA");
    {
        reset(7);
        dave_handle_t h = 0;
        open_file("a.txt", 2, &h);
        uint64_t id = dave_ht_lookup(&HT, h)->obj_id;
        gm[(BUF - GBASE)] = 1;
        uint64_t a[5] = { h, IOSB, BUF, 1, 13 /*FileDispositionInformation*/ };
        chk(call("NtSetInformationFile", a) == 0, "lo MARCA para borrar");

        /* MARCAR NO ES BORRAR · el archivo sigue mientras haya un handle
         * abierto, y el nombre sigue ocupado.  Lo que cambia es que ya no se
         * puede volver a abrir: `STATUS_DELETE_PENDING`, que NO es «no
         * existe» — el que recibe NOT_FOUND se va a crearlo y choca. */
        chk(FS.n_live == SEED + 1 && FS.n_deleted == 0,
            "y NO desaparece todavia · hay un handle abierto sobre el");
        { dave_handle_t h2 = 0;
          chk(open_file("a.txt", 1 /*FILE_OPEN*/, &h2) == 0xC0000056u,
              "abrirlo ahora es DELETE_PENDING · el nombre sigue ocupado "
              "pero el objeto se esta yendo"); }

        /* Y AL CERRAR EL ULTIMO HANDLE, SI. */
        { uint64_t cl[1] = { h };
          chk(call("NtClose", cl) == 0, "se cierra el ultimo handle"); }
        chk(FS.n_deleted == 1 && FS.n_live == SEED,
            "y AHORA desaparece · asi es como un instalador se borra a si "
            "mismo, con el archivo todavia en uso");
        chk(open_file("a.txt", 1 /*FILE_OPEN*/, &h)
                == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "y abrirlo dice que no existe · no lo recrea");
        /* LA LAPIDA · el id sigue resolviendo, con el nombre.  Es lo que el
         * grafo necesita para poder decir QUE archivo desaparecio: sin esto,
         * un evento de borrado apunta a un id que ya no resuelve y el informe
         * dice «se borro algo». */
        dave_fs_file_t *t = dave_fs_by_id(&FS, id);
        chk(t != NULL, "el id del borrado SIGUE resolviendo");
        chk(t && strcmp(t->name, "C:\\sotOs\\a.txt") == 0, "y conserva su nombre");
        chk(t && t->deleted, "marcado como borrado");
        chk(t && t->size == 0, "y sin contenido");
        chk(dave_fs_check(&FS), "coherente");
    }

    grp("5 · enumerar · el cursor es del HANDLE, no del almacen");
    {
        reset(7);
        dave_handle_t h1 = 0, h2 = 0;
        open_file("a.txt", 2, NULL);
        open_file("b.txt", 2, NULL);
        open_file("c.txt", 2, NULL);
        /* Dos handles al MISMO directorio · se enumera un directorio de verdad (`C:\sotOs`) y lo que se prueba es que no se pisen. */
        chk(open_opts("\\??\\C:\\sotOs", 1 /*FILE_OPEN*/, 0x1 /*FILE_DIRECTORY_FILE*/, &h1) == 0, "(preparacion) el primer handle al directorio");
        chk(open_opts("\\??\\C:\\sotOs", 1, 0x1, &h2) == 0, "(preparacion) el segundo");
        uint64_t a1[11] = { h1, 0,0,0, IOSB, DIR, 256, 1 /*FileDirectoryInformation*/, 1 /*una entrada por llamada*/, 0, 0 };
        uint64_t a2[11] = { h2, 0,0,0, IOSB, DIR, 256, 1, 1, 0, 0 };
        uint32_t nl;
        chk(call("NtQueryDirectoryFile", a1) == 0, "el primer handle enumera");
        memcpy(&nl, gm + (DIR - GBASE) + 60, 4);
        chk(nl == 2 && gm[(DIR - GBASE) + 64] == '.', "y NTFS empieza por `.`: FileNameLength en BYTES (1 char = 2 B)");
        chk(call("NtQueryDirectoryFile", a1) == 0, "sigue con `..`");
        memcpy(&nl, gm + (DIR - GBASE) + 60, 4);
        chk(nl == 4 && gm[(DIR - GBASE) + 64] == '.' && gm[(DIR - GBASE) + 66] == '.', "dos puntos");
        chk(call("NtQueryDirectoryFile", a1) == 0, "y despues los archivos, en orden");
        memcpy(&nl, gm + (DIR - GBASE) + 60, 4);
        chk(nl == 10 && gm[(DIR - GBASE) + 64] == 'a', "'a.txt' son 5 chars = 10 B, y el nombre esta en UTF-16 detras");
        chk(call("NtQueryDirectoryFile", a1) == 0, "sigue con el siguiente");
        chk(gm[(DIR - GBASE) + 64] == 'b', "que es 'b.txt'");
        chk(call("NtQueryDirectoryFile", a2) == 0, "el OTRO handle empieza de cero");
        chk(gm[(DIR - GBASE) + 64] == '.', "y da `.` · un cursor compartido se habria comido esa entrada");
        while (call("NtQueryDirectoryFile", a1) == 0) { }
        a1[10] = 0;
        chk(call("NtQueryDirectoryFile", a1) == 0x80000006u /*NO_MORE_FILES*/,
            "al final, NO_MORE_FILES");
    }

    grp("DUP · NtDuplicateObject · otra entrada para el MISMO objeto");
    {
        reset(7);
        dave_handle_t h = 0, h2 = 0;
        chk(open_file("a.txt", 2, &h) == 0, "(preparacion) un archivo");
        const uint64_t SELF = ~0ull;
        { uint64_t a[7] = { SELF, h, SELF, HOUT, 0, 0, 2 /*DUPLICATE_SAME_ACCESS*/ };
          chk(call("NtDuplicateObject", a) == 0, "duplicar con SAME_ACCESS");
          h2 = hout(); }
        const dave_handle_entry_t *e1 = dave_ht_lookup(&HT, h), *e2 = dave_ht_lookup(&HT, h2);
        chk(h2 && h2 != h && e2, "da un handle NUEVO");
        chk(e2 && e1 && e2->obj_id == e1->obj_id, "al MISMO objeto");
        chk(e2 && e1 && e2->access == e1->access, "con los mismos derechos (SAME_ACCESS ignora DesiredAccess)");
        dave_handle_t h3 = 0;
        { uint64_t a[7] = { SELF, h, SELF, HOUT, DAVE_FILE_READ_DATA, 0, 0 };
          chk(call("NtDuplicateObject", a) == 0, "duplicar pidiendo MENOS derechos");
          h3 = hout(); }
        { const dave_handle_entry_t *e3 = dave_ht_lookup(&HT, h3);
          chk(e3 && (e3->access & DAVE_FILE_READ_DATA) && !(e3->access & DAVE_FILE_WRITE_DATA),
              "la copia lee y NO escribe · nunca mas que el origen"); }
        { uint64_t a[7] = { SELF, h, SELF, HOUT, 0, 0, 0 };
          chk(call("NtDuplicateObject", a) == 0, "y con DesiredAccess 0 y sin SAME_ACCESS");
          const dave_handle_entry_t *e4 = dave_ht_lookup(&HT, hout());
          chk(e4 && e4->access == 0, "no tiene NINGUN derecho · un cero ahi no quiere decir «los mismos»"); }

        chk(dave_ht_count_obj(&HT, DAVE_OBJ_FILE, e1->obj_id) == 4, "cuatro handles al mismo archivo");
        { uint64_t a[7] = { SELF, h, SELF, HOUT, 0, 0, 1 | 2 /*CLOSE_SOURCE | SAME_ACCESS*/ };
          chk(call("NtDuplicateObject", a) == 0, "con CLOSE_SOURCE");
          chk(dave_ht_lookup(&HT, h) == NULL, "el origen YA no esta");
          chk(dave_ht_lookup(&HT, hout()) != NULL, "y la copia si"); }

        { uint64_t a[7] = { 0x1234, h2, SELF, HOUT, 0, 0, 2 };
          chk(call("NtDuplicateObject", a) == 0xC0000008u, "un proceso de origen que no es el propio: INVALID_HANDLE"); }
        { uint64_t a[7] = { SELF, h2, 0x1234, HOUT, 0, 0, 2 };
          chk(call("NtDuplicateObject", a) == 0xC0000008u, "y un proceso de destino que no es el propio, tambien"); }
        { uint64_t a[7] = { SELF, 0xDEADu, SELF, HOUT, 0, 0, 2 };
          chk(call("NtDuplicateObject", a) == 0xC0000008u, "un handle de origen que no existe"); }
        { uint64_t a[7] = { SELF, h2, 0, 0, 0, 0, 0 };
          chk(call("NtDuplicateObject", a) == 0xC000000Du, "sin destino y sin CLOSE_SOURCE no hay nada que hacer: INVALID_PARAMETER"); }
        { uint64_t a[7] = { SELF, h2, 0, 0, 0, 0, 1 };
          chk(call("NtDuplicateObject", a) == 0 && dave_ht_lookup(&HT, h2) == NULL, "sin destino y con CLOSE_SOURCE solo cierra"); }

        /* El LISTADO de un directorio sigue en la copia · es del objeto-archivo, no del nombre del handle.  Es lo que hace directory.c:
         * enumera una vez, duplica, CIERRA el original y sigue con la copia. */
        dave_handle_t d1 = 0;
        open_file("x1.txt", 2, NULL); open_file("x2.txt", 2, NULL);
        chk(open_opts("\\??\\C:\\sotOs", 1, 0x1, &d1) == 0, "(preparacion) un directorio");
        uint64_t q[11] = { d1, 0,0,0, IOSB, DIR, 256, 1, 1, 0, 0 };
        chk(call("NtQueryDirectoryFile", q) == 0 && gm[(DIR - GBASE) + 64] == '.' && get32(DIR + 60) == 2, "se lee `.`");
        dave_handle_t d2 = 0;
        { uint64_t a[7] = { SELF, d1, SELF, HOUT, 0, 0, 1 | 2 };
          chk(call("NtDuplicateObject", a) == 0, "se duplica cerrando el original");
          d2 = hout(); }
        uint64_t q2[11] = { d2, 0,0,0, IOSB, DIR, 256, 1, 1, 0, 0 };
        chk(call("NtQueryDirectoryFile", q2) == 0 && get32(DIR + 60) == 4, "y la copia sigue en `..`, no vuelve a `.`");
    }

    grp("6 · EL CRITERIO GLOBAL · el grafo detecta el cifrado masivo SOLO");
    {
        reset(7);
        dave_prov_install(&PROV, 7, 7);
        /* Seis archivos con contenido. */
        for (int i = 0; i < 6; ++i) {
            char nm[16]; snprintf(nm, sizeof(nm), "doc%d.txt", i);
            dave_handle_t h = 0;
            open_file(nm, 2, &h);
            memcpy(gm + (BUF - GBASE), "contenido original", 18);
            wr(h, 0, 18);
        }
        /* Y ahora el ciclo del ransomware: abrir, leer, sobreescribir,
         * renombrar.  Nadie le dice al detector que esto es lo que busca. */
        for (int i = 0; i < 6; ++i) {
            char nm[16], cf[24];
            snprintf(nm, sizeof(nm), "doc%d.txt", i);
            snprintf(cf, sizeof(cf), "doc%d.txt.lock", i);
            dave_handle_t h = 0;
            if (open_file(nm, 1, &h) != 0) continue;
            rd(h, 0, 64);
            for (int k = 0; k < 18; ++k) gm[(BUF - GBASE) + k] ^= 0x5A;
            wr(h, 0, 18);
            rename_to(h, cf);
        }
        dave_prov_install(NULL, 0, 0);

        dave_detect_t d;
        int hit = dave_detect_mass_encrypt(&PROV, 0, 5, &d);
        char line[256];
        dave_detect_render(&d, line, sizeof(line));
        printf("      %s\n", line);
        chk(hit, "DETECTADO · sin que nadie le dijera que buscar");
        chk(d.pid == 7, "y con el sujeto correcto");
        chk(d.n_read_then_written == 6,
            "seis objetos leidos Y DESPUES sobreescritos");
        chk(d.n_renamed == 6, "los seis renombrados");
        chk(d.graph_complete, "sobre un grafo completo");
    }

    grp("7 · lo que NO tiene que marcar · un detector que marca todo es inutil");
    {
        /* Un LOG · mil escrituras sobre UN archivo. */
        reset(8);
        dave_prov_install(&PROV, 8, 8);
        dave_handle_t h = 0;
        open_file("app.log", 2, &h);
        memcpy(gm + (BUF - GBASE), "linea", 5);
        for (int i = 0; i < 40; ++i) { rd(h, 0, 5); wr(h, 0, 5); }
        dave_prov_install(NULL, 0, 0);
        dave_detect_t d;
        chk(!dave_detect_mass_encrypt(&PROV, 0, 5, &d),
            "un log que reescribe el MISMO archivo 40 veces NO se marca · "
            "contar eventos en vez de objetos distintos lo habria marcado");
        chk(d.n_read_then_written == 1, "es un solo objeto");
    }
    {
        /* Un INSTALADOR · crea diez archivos que nunca leyo. */
        reset(9);
        dave_prov_install(&PROV, 9, 9);
        for (int i = 0; i < 10; ++i) {
            char nm[16]; snprintf(nm, sizeof(nm), "lib%d.dll", i);
            dave_handle_t h = 0;
            open_file(nm, 2, &h);
            memcpy(gm + (BUF - GBASE), "binario", 7);
            wr(h, 0, 7);
        }
        dave_prov_install(NULL, 0, 0);
        dave_detect_t d;
        chk(!dave_detect_mass_encrypt(&PROV, 0, 5, &d),
            "un instalador que ESCRIBE sin LEER no se marca · cifrar en el "
            "sitio obliga a leer primero, y ese orden es la firma");
        chk(d.n_read_then_written == 0, "ningun objeto leido-y-sobreescrito");
    }
    {
        /* La misma actividad, pero REPARTIDA · fuera de la ventana. */
        reset(10);
        dave_prov_install(&PROV, 10, 10);
        for (int i = 0; i < 6; ++i) {
            char nm[16]; snprintf(nm, sizeof(nm), "f%d.txt", i);
            dave_handle_t h = 0;
            open_file(nm, 2, &h);
            memcpy(gm + (BUF - GBASE), "x", 1);
            wr(h, 0, 1);
            rd(h, 0, 1);
            wr(h, 0, 1);
            /* Ruido entre medio · separa los seq */
            for (int k = 0; k < 20; ++k) rd(h, 0, 1);
        }
        dave_prov_install(NULL, 0, 0);
        dave_detect_t d;
        chk(!dave_detect_mass_encrypt(&PROV, 20, 5, &d),
            "con una ventana estrecha, actividad repartida NO se marca");
        chk(dave_detect_mass_encrypt(&PROV, 0, 5, &d),
            "y sin ventana, el patron sigue ahi · la ventana es lo que "
            "distingue una rafaga de uso normal");
    }

    grp("8 · un grafo INCOMPLETO no puede sostener un «no hay nada»");
    {
        reset(11);
        dave_prov_install(&PROV, 11, 11);
        /* Se desborda el anillo a proposito. */
        dave_handle_t h = 0;
        open_file("z.txt", 2, &h);
        memcpy(gm + (BUF - GBASE), "x", 1);
        for (int i = 0; i < DAVE_PROV_RING + 50; ++i) wr(h, 0, 1);
        dave_prov_install(NULL, 0, 0);
        dave_detect_t d;
        (void)dave_detect_mass_encrypt(&PROV, 0, 5, &d);
        chk(PROV.dropped_events > 0, "el anillo descarto");
        chk(!d.graph_complete,
            "y el resultado lo DICE · fundir «no paso» con «no lo vi» "
            "convierte una perdida de telemetria en una afirmacion de inocencia");
        chk(d.dropped == PROV.dropped_events, "con el numero exacto");
        char line[256];
        dave_detect_render(&d, line, sizeof(line));
        chk(strstr(line, "INCOMPLETO") != NULL, "y la linea del operador tambien");
    }

    {
        size_t cov[4];
        dave_nt_coverage(cov);
        printf("      cobertura · sin soporte=%zu stub=%zu parcial=%zu impl=%zu\n",
               cov[0], cov[1], cov[2], cov[3]);
    }
    grp("D · UN DIRECTORIO NO ES UN ARCHIVO VACIO");
    {
        /* NT distingue las dos cosas y las DOS direcciones son observables:
         *
         *   pedir un directorio y encontrar un archivo  → NOT_A_DIRECTORY
         *   pedir un archivo y encontrar un directorio  → FILE_IS_A_DIRECTORY
         *
         * Sin el bit, las dos llamadas tienen exito y el programa sigue con
         * un handle que no es de lo que pidio: la lectura siguiente devuelve
         * cero y el sintoma aparece dos pasos mas adelante.
         *
         * Y no hay `NtCreateDirectory`: en NT un directorio se crea con
         * `NtCreateFile` mas `FILE_DIRECTORY_FILE`.  Es la misma llamada, y
         * eso es justo lo que hace que el bit importe. */
        #define O_DIR    0x00000001u
        #define O_NODIR  0x00000040u
        #define S_NOT_A_DIR   0xC0000103u
        #define S_IS_A_DIR    0xC00000BAu
        reset(0);

        dave_handle_t hd = 0, hf = 0;
        chk(open_opts("\\??\\C:\\carpeta", 2 /*FILE_CREATE*/, O_DIR, &hd)
                == 0, "se crea un DIRECTORIO con FILE_DIRECTORY_FILE");
        chk(open_opts("\\??\\C:\\dato.txt", 2 /*FILE_CREATE*/, O_NODIR, &hf)
                == 0, "y un ARCHIVO con FILE_NON_DIRECTORY_FILE");

        /* Las dos direcciones del error · dos NTSTATUS distintos porque son
         * dos hechos distintos, y el programa los distingue. */
        chk(open_opts("\\??\\C:\\dato.txt", 1 /*FILE_OPEN*/, O_DIR, NULL)
                == S_NOT_A_DIR,
            "abrir el ARCHIVO pidiendo un directorio: NOT_A_DIRECTORY");
        chk(open_opts("\\??\\C:\\carpeta", 1 /*FILE_OPEN*/, O_NODIR, NULL)
                == S_IS_A_DIR,
            "abrir el DIRECTORIO pidiendo un archivo: FILE_IS_A_DIRECTORY · "
            "no el mismo error que el anterior");

        /* Y sin pedir nada, las dos se abren · las opciones son un FILTRO,
         * no una obligacion.  Tratarlas como obligatorias rechazaria la
         * llamada mas comun de todas, que es abrir sin especificar. */
        chk(open_opts("\\??\\C:\\carpeta", 1 /*FILE_OPEN*/, 0, NULL) == 0,
            "sin opciones, el directorio se abre");
        chk(open_opts("\\??\\C:\\dato.txt", 1 /*FILE_OPEN*/, 0, NULL) == 0,
            "y el archivo tambien");

        /* LOS DOS BITS JUNTOS SON UNA CONTRADICCION · «solo si es un
         * directorio» y «solo si NO lo es» no pueden ser las dos.  NT lo
         * rechaza en vez de elegir uno; elegir seria contestar una pregunta
         * que nadie hizo. */
        chk(open_opts("\\??\\C:\\dato.txt", 1 /*FILE_OPEN*/,
                      O_DIR | O_NODIR, NULL) == DAVE_STATUS_INVALID_PARAMETER,
            "los DOS bits juntos: INVALID_PARAMETER, y antes de mirar si el "
            "archivo existe siquiera");
        chk(open_opts("\\??\\C:\\no-existe", 1 /*FILE_OPEN*/,
                      O_DIR | O_NODIR, NULL) == DAVE_STATUS_INVALID_PARAMETER,
            "…tambien sobre un nombre que no existe · la contradiccion es del "
            "PEDIDO, no del archivo, y contestar NOT_FOUND ahi mandaria a "
            "buscar el problema al sitio equivocado");
    }

    grp("A · FileAllInformation · nueve estructuras pegadas, y el largo en tres tramos");
    {
        /* Su tamanio NO es la suma de los `need` de las clases sueltas: los
         * desplazamientos estan MEDIDOS compilando la definicion de
         * winternl.h.
         *
         *   Basic 0 · Standard 40 · Internal 64 · Ea 72 · Access 76 ·
         *   Position 80 · Mode 88 · Alignment 92 · Name 96   →  104 bytes
         *
         * `Ea` y `Access` quedan PEGADOS en 72 y 76 porque los dos son un
         * solo ULONG.  «Alinear todo a ocho» da 120 y corre el nombre 16
         * bytes — un informe perfectamente formado sobre los campos
         * equivocados. */
        #define C_ALL 18u
        #define S_OVERFLOW_ 0x80000005u
        reset(0);

        dave_handle_t h = 0;
        chk(open_opts("\\??\\C:\\ocho.txt", 2 /*FILE_CREATE*/, 0, &h) == 0,
            "hay un archivo abierto");
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 4, 0, 0 };
          chk(call("NtWriteFile", a) == 0, "y con ocho bytes adentro"); }

        /* Tramo 1 · menos de la cabecera · no se escribe NADA. */
        put64(BUF2, 0xAAAAAAAAAAAAAAAAull);
        { uint64_t a[5] = { h, IOSB, BUF2, 103, C_ALL };
          chk(call("NtQueryInformationFile", a) == DAVE_STATUS_INFO_LENGTH_MISMATCH,
              "103 bytes: INFO_LENGTH_MISMATCH · uno menos que la cabecera"); }
        chk(get64(BUF2) == 0xAAAAAAAAAAAAAAAAull,
            "y el buffer queda INTACTO · escribir media estructura y devolver "
            "error deja al llamador con basura que el cree descartada");

        /* Tramo 2 · la cabecera justa · BUFFER_OVERFLOW, pero CON datos. */
        { uint64_t a[5] = { h, IOSB, BUF2, 104, C_ALL };
          chk(call("NtQueryInformationFile", a) == S_OVERFLOW_,
              "104 bytes: BUFFER_OVERFLOW · la cabecera entra, el nombre no"); }
        chk(get32(BUF2 + 96) == 9 * 2,
            "…y `FileNameLength` (`\\ocho.txt`: la ruta SIN la unidad, como la informa NT) trae el largo COMPLETO igual · es como el "
            "llamador sabe cuanto pedir en la segunda vuelta");
        chk(get64(BUF2 + 40) == 4 && get64(BUF2 + 48) == 4,
            "AllocationSize y EndOfFile en 40 y 48 · los bytes que hay");
        chk(get32(BUF2 + 56) == 1, "NumberOfLinks en 56");
        /* ARCHIVE, NO NORMAL · esta asercion pedia lo que NO hace Windows.
         *
         * `NtCreateFile` le pone FILE_ATTRIBUTE_ARCHIVE a todo lo que crea o
         * sobreescribe — el oraculo lo comprueba en sus diecinueve filas
         * (file.c:4795-4813).  NORMAL solo aparece cuando NO hay ningun otro
         * atributo, y despues de crear siempre hay uno. */
        chk(get32(BUF2 + 32) == 0x20u,
            "FileAttributes en 32 (el ULONG que sigue a las cuatro fechas; el +36 anterior era el relleno) · ARCHIVE, que es lo que pone el crear");

        /* Tramo 3 · con sitio para el nombre · SUCCESS. */
        { uint64_t a[5] = { h, IOSB, BUF2, 104 + 9 * 2, C_ALL };
          chk(call("NtQueryInformationFile", a) == 0,
              "104 + el nombre: SUCCESS"); }
        chk(get32(BUF2 + 96) == 9 * 2, "con su largo");
        { uint16_t w = 0; memcpy(&w, gm + (BUF2 + 100 - GBASE), 2);
          chk(w == (uint16_t)'\\', "y el nombre empieza en +100, no en +104 · "
              "`FileName` sigue a un ULONG, no a la estructura"); }

        /* Y un DIRECTORIO se distingue en el mismo informe · el bit sale del
         * mismo sitio que la comprobacion de `NtCreateFile`, asi que no
         * pueden discrepar. */
        dave_handle_t hd = 0;
        chk(open_opts("\\??\\C:\\carp", 2 /*FILE_CREATE*/, 0x1u, &hd) == 0,
            "y hay un directorio");
        { uint64_t a[5] = { hd, IOSB, BUF2, 104 + 5 * 2, C_ALL };
          chk(call("NtQueryInformationFile", a) == 0, "que tambien se consulta"); }
        chk(get32(BUF2 + 32) == (0x10u | 0x20u),
            "FileAttributes dice DIRECTORY · y ARCHIVE, que lo pone el crear");
        chk((gm[BUF2 + 61 - GBASE] & 1) == 1,
            "y `StandardInformation.Directory` tambien · un programa que "
            "recorre un arbol usa ESE campo para saber en cual bajar");
    }

    grp("AT · LOS ATRIBUTOS · lo primero que limpia un ransomware");
    {
        /* `FILE_ATTRIBUTE_READONLY` es lo PRIMERO que limpia un ransomware
         * antes de cifrar, y `HIDDEN|SYSTEM` es como una muestra esconde lo
         * que deja.  Un sistema que no los modela no puede ver ninguno de los
         * dos gestos.
         *
         * Era el hueco mas grande de `file.c`: 154 aserciones con
         * «SetFileAttribute failed with 120» — una sola funcion. */
        #define C_BASIC 4u
        #define A_RO    0x01u
        #define A_HID   0x02u
        #define A_DIR   0x10u
        #define A_NORM  0x80u
        reset(0);
        dave_handle_t h = 0;
        chk(open_opts("\\??\\C:\\doc.txt", 2 /*FILE_CREATE*/, 0, &h) == 0,
            "hay un archivo");

        /* Sin tocar nada · ARCHIVE, que es lo que pone el crear.  La
         * asercion decia NORMAL y estaba MAL: NORMAL es lo que contesta un
         * archivo SIN ningun atributo, y despues de crear siempre hay uno. */
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          chk(call("NtQueryInformationFile", a) == 0, "se consulta"); }
        chk(get32(BUF2 + 32) == 0x20u,
            "recien creado dice ARCHIVE · lo pone el crear, no el llamador");

        /* Y NORMAL se pide EXPLICITAMENTE · sigue siendo un valor que va y
         * vuelve, no un relleno.  Con el crear poniendo ARCHIVE, el respaldo
         * «si no hay ninguno, NORMAL» ya no se alcanza desde la superficie
         * NT, y esta dicho aqui para que nadie lo lea como cobertura. */
        memset(gm + (BUF2 - GBASE), 0, 40);
        put32(BUF2 + 32, A_NORM);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          chk(call("NtSetInformationFile", a) == 0, "se pone NORMAL"); }
        memset(gm + (BUF2 - GBASE), 0, 40);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          chk(call("NtQueryInformationFile", a) == 0, "y se relee"); }
        chk(get32(BUF2 + 32) == A_NORM, "sale NORMAL · ida y vuelta");

        /* Ponerlos. */
        memset(gm + (BUF2 - GBASE), 0, 40);
        put32(BUF2 + 32, A_RO | A_HID);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          chk(call("NtSetInformationFile", a) == 0, "se ponen READONLY|HIDDEN"); }
        memset(gm + (BUF2 - GBASE), 0, 40);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          chk(call("NtQueryInformationFile", a) == 0, "y se releen"); }
        chk(get32(BUF2 + 32) == (A_RO | A_HID), "salen los dos");

        /* UN CERO SIGNIFICA «NO LOS CAMBIES» · no «ponlos todos en cero».
         * Tratarlo como un valor mas le borraria los atributos a cualquiera
         * que solo queria tocar las fechas. */
        memset(gm + (BUF2 - GBASE), 0, 40);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          chk(call("NtSetInformationFile", a) == 0, "con cero no falla"); }
        memset(gm + (BUF2 - GBASE), 0, 40);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          (void)call("NtQueryInformationFile", a); }
        chk(get32(BUF2 + 32) == (A_RO | A_HID),
            "y los atributos SIGUEN · un cero significa «no los cambies»");

        /* EL BIT DE DIRECTORIO NO SE ACEPTA DE AFUERA · lo decide
         * `NtCreateFile` y vive en `is_dir`.  Dejar que una llamada lo ponga
         * haria que un archivo se anuncie como carpeta y que la comprobacion
         * de tipo diga lo contrario — un solo hecho en dos sitios. */
        memset(gm + (BUF2 - GBASE), 0, 40);
        put32(BUF2 + 32, A_DIR | A_RO);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          (void)call("NtSetInformationFile", a); }
        memset(gm + (BUF2 - GBASE), 0, 40);
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_BASIC };
          (void)call("NtQueryInformationFile", a); }
        chk((get32(BUF2 + 32) & A_DIR) == 0,
            "el bit de DIRECTORIO se descarta · un archivo no se vuelve "
            "carpeta porque alguien lo pida");

        /* …y en un directorio de verdad SI sale, derivado de `is_dir`. */
        dave_handle_t hd = 0;
        chk(open_opts("\\??\\C:\\carp2", 2 /*FILE_CREATE*/, 0x1u, &hd) == 0,
            "hay un directorio");
        memset(gm + (BUF2 - GBASE), 0, 40);
        { uint64_t a[5] = { hd, IOSB, BUF2, 40, C_BASIC };
          (void)call("NtQueryInformationFile", a); }
        chk((get32(BUF2 + 32) & A_DIR) != 0,
            "y ahi SI sale · DERIVADO de `is_dir`, no guardado aparte");
    }

    grp("RC · SE RECICLA LA LAPIDA MAS VIEJA · un almacen lleno de muertos");
    {
        /* Las lapidas se quedan con la ranura, y con treinta y dos el almacen
         * se llenaba de muertos: el oraculo crea decenas de temporales y
         * media `file.c` fallaba con «failed to create temp file» sobre un
         * almacen sin ni un archivo vivo de mas. */
        reset(0);
        char nm[32];
        int creados = 0;
        /* El handle con el que se CREO t0 se guarda · un archivo marcado para
         * borrar desaparece cuando se va el ULTIMO handle, y el de la
         * creacion cuenta igual que cualquier otro. */
        dave_handle_t h_t0 = 0;
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
            snprintf(nm, sizeof(nm), "\\??\\C:\\t%d", i);
            dave_handle_t hh = 0;
            if (open_file(nm, 2 /*FILE_CREATE*/, &hh) != 0) break;
            if (i == 0) h_t0 = hh;
            creados++;
        }
        chk(creados == DAVE_FS_MAX_FILES - (int)SEED, "el almacen se llena (menos los directorios del arnes)");

        snprintf(nm, sizeof(nm), "\\??\\C:\\uno-mas");
        { dave_handle_t hh = 0;
          chk(open_file(nm, 2 /*FILE_CREATE*/, &hh) != 0,
              "y uno mas NO entra · no hay muertos que reciclar"); }

        /* Se borra uno · queda su lapida. */
        dave_handle_t hd = 0;
        chk(open_file("\\??\\C:\\t0", 1 /*FILE_OPEN*/, &hd) == 0, "se abre t0");
        { uint8_t one = 1; memcpy(gm + (BUF - GBASE), &one, 1); }
        { uint64_t a[5] = { hd, IOSB, BUF, 1, 13 /*Disposition*/ };
          chk(call("NtSetInformationFile", a) == 0, "y se MARCA"); }
        /* Marcar no libera la ranura · el archivo sigue hasta que se cierre
         * el ultimo handle, y su nombre y su sitio siguen ocupados. */
        { dave_handle_t hh = 0;
          chk(open_file(nm, 2 /*FILE_CREATE*/, &hh) != 0,
              "y el nuevo TODAVIA no entra · marcado no es borrado, y la "
              "ranura sigue ocupada"); }
        { uint64_t cl[1] = { hd };
          chk(call("NtClose", cl) == 0, "se cierra un handle de t0"); }
        { dave_handle_t hh = 0;
          chk(open_file(nm, 2 /*FILE_CREATE*/, &hh) != 0,
              "y sigue sin entrar · todavia queda el handle de la creacion"); }
        { uint64_t cl[1] = { h_t0 };
          chk(call("NtClose", cl) == 0, "se cierra el ULTIMO"); }

        { dave_handle_t hh = 0;
          chk(open_file(nm, 2 /*FILE_CREATE*/, &hh) == 0,
              "AHORA el nuevo entra · se reciclo la lapida"); }

        /* Y EL HANDLE VIEJO DEJA DE RESOLVER · es lo que hace que reciclar
         * sea seguro y no suerte: el id lleva la GENERACION de la ranura. */
        { uint64_t a[5] = { hd, IOSB, BUF2, 40, 4 /*Basic*/ };
          chk(call("NtQueryInformationFile", a) != 0,
              "y el handle del muerto ya no resuelve · sin la generacion, "
              "escribiria sobre el archivo NUEVO"); }
    }

    grp("OF · `NtOpenFile` · la SEGUNDA puerta, y el MODO es del handle");
    {
        #define C_MODE  16u
        #define O_SYNC_NONALERT  0x00000020u
        #define O_SEQ            0x00000004u
        #define O_DELETE_ON_CLOSE 0x00001000u
        reset(0);
        dave_handle_t h = 0;
        /* El primero pide ALERT y el segundo NONALERT · los dos son
         * sincronos, pero NO son el mismo modo, que es lo que este grupo
         * comprueba.  Abrir uno de los dos sin ninguna opcion lo haria
         * ASINCRONO, y un handle asincrono no tiene puntero: la mitad de las
         * lecturas de mas abajo dejarian de tener sentido. */
        chk(open_opts("\\??\\C:\\m.txt", 2 /*FILE_CREATE*/,
                      0x10u /*FILE_SYNCHRONOUS_IO_ALERT*/, &h) == 0,
            "hay un archivo");

        /* NtOpenFile(handle, acceso, oa, iosb, share, opts) · SEIS. */
        dave_handle_t h2 = 0;
        { uint64_t a[6] = { HOUT, ALL, mk_oa("\\??\\C:\\m.txt"), IOSB, O_SHARE_ALL,
                            O_SYNC_NONALERT };
          chk(call("NtOpenFile", a) == 0,
              "`NtOpenFile` abre · era un stub DECLARADO, y media file.c "
              "entra por aca");
          h2 = hout(); }

        { uint64_t a[5] = { h2, IOSB, BUF2, 4, C_MODE };
          chk(call("NtQueryInformationFile", a) == 0, "y se consulta el modo"); }
        chk(get32(BUF2) == O_SYNC_NONALERT,
            "el modo sale del handle que lo pidio · no cuatro ceros");

        /* EL OTRO HANDLE AL MISMO ARCHIVO INFORMA LO SUYO · es la razon de
         * que el modo viva en la entrada de la tabla y no en el almacen. */
        { uint64_t a[5] = { h, IOSB, BUF2, 4, C_MODE };
          chk(call("NtQueryInformationFile", a) == 0, "el primero tambien"); }
        chk(get32(BUF2) == 0x10u,
            "y dice el SUYO · dos handles al mismo archivo NO comparten modo");

        /* Y no todas las opciones son modo. */
        dave_handle_t h3 = 0;
        { uint64_t a[6] = { HOUT, ALL, mk_oa("\\??\\C:\\m.txt"), IOSB, O_SHARE_ALL,
                            O_DELETE_ON_CLOSE | O_SEQ };
          chk(call("NtOpenFile", a) == 0, "se abre con DELETE_ON_CLOSE|SEQ");
          h3 = hout(); }
        { uint64_t a[5] = { h3, IOSB, BUF2, 4, C_MODE };
          (void)call("NtQueryInformationFile", a); }
        chk(get32(BUF2) == O_SEQ,
            "solo SEQUENTIAL_ONLY es modo · DELETE_ON_CLOSE no se informa");

        /* Abrir lo que no hay NO lo crea · la disposicion es FIJA. */
        { uint64_t a[6] = { HOUT, ALL, mk_oa("\\??\\C:\\no.txt"), IOSB, O_SHARE_ALL, 0 };
          chk(call("NtOpenFile", a) == 0xC0000034u,
              "y abrir lo que no existe NO lo crea"); }
    }

    grp("RO · UN READONLY NO SE SOBREESCRIBE · y el crear pone ARCHIVE");
    {
        reset(0);
        dave_handle_t h = 0;
        /* Crear con READONLY · sale ARCHIVE|READONLY, los dos. */
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0x01u /*READONLY*/, O_SHARE_ALL, 2 /*CREATE*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "se crea pidiendo READONLY");
          h = hout(); }
        { uint64_t a[5] = { h, IOSB, BUF2, 40, 4 /*Basic*/ };
          (void)call("NtQueryInformationFile", a); }
        chk(get32(BUF2 + 32) == 0x21u,
            "salen ARCHIVE|READONLY · el ARCHIVE lo pone el sistema, "
            "no el llamador");

        /* SOBREESCRIBIRLO SE RECHAZA · y no despues de truncar. */
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0, O_SHARE_ALL, 4 /*OVERWRITE*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000022u,
              "FILE_OVERWRITE sobre un READONLY es ACCESS_DENIED"); }
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0, O_SHARE_ALL, 0 /*SUPERSEDE*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000022u,
              "y FILE_SUPERSEDE tambien"); }

        /* ABRIRLO NO · abrir no escribe, y los atributos del open se IGNORAN.  Pero abrirlo PARA ESCRIBIR si es ACCESS_DENIED, y pedir
         * DELETE_ON_CLOSE es CANNOT_DELETE (file.c:5853-5879, medido): un READONLY se defiende al abrir, no al escribir. */
        { uint64_t a[11] = { HOUT, 0x00120089u /*FILE_GENERIC_READ*/, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0x02u /*HIDDEN*/, O_SHARE_ALL, 1 /*OPEN*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "abrirlo si se puede"); }
        { uint64_t a[11] = { HOUT, 0x00120116u /*FILE_GENERIC_WRITE*/, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0, O_SHARE_ALL, 1 /*OPEN*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000022u, "pero NO para escribir: ACCESS_DENIED"); }
        { uint64_t a[11] = { HOUT, 0x00010000u /*DELETE*/, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0, O_SHARE_ALL, 1 /*OPEN*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "con DELETE a secas si entra"); }
        { uint64_t a[11] = { HOUT, 0x00010000u /*DELETE*/, mk_oa("\\??\\C:\\ro.txt"), IOSB, 0,
                             0, O_SHARE_ALL, 1 /*OPEN*/, 0x1000u /*DELETE_ON_CLOSE*/, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000121u, "y con DELETE_ON_CLOSE es CANNOT_DELETE: la promesa no se puede cumplir"); }
        { uint64_t a[5] = { h, IOSB, BUF2, 40, 4 };
          (void)call("NtQueryInformationFile", a); }
        chk(get32(BUF2 + 32) == 0x21u,
            "y el open NO le puso HIDDEN · los atributos de un open se ignoran");

        /* UNA BARRA FINAL AFIRMA QUE ES UN DIRECTORIO. */
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\dir1\\"), IOSB, 0,
                             0, O_SHARE_ALL, 2 /*CREATE*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000033u,
              "crear `dir1\\` como archivo es OBJECT_NAME_INVALID · no "
              "«no existe», que mandaria a crearlo"); }
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\dir1\\"), IOSB, 0,
                             0, O_SHARE_ALL, 2, 0x1u /*DIRECTORY_FILE*/, 0, 0 };
          chk(call("NtCreateFile", a) == 0,
              "y con FILE_DIRECTORY_FILE si · el nombre y las opciones "
              "coinciden"); }
    }

    grp("FP · EL PUNTERO DE ARCHIVO · sin el, dos lecturas dan lo mismo");
    {
        #define C_POS  14u
        #define C_EOF  20u
        reset(0);
        dave_handle_t h = 0;
        chk(open_opts("\\??\\C:\\p.txt", 2 /*FILE_CREATE*/, 0, &h) == 0,
            "hay un archivo");

        /* Tres escrituras SIN `ByteOffset` · se encadenan, no se pisan. */
        memcpy(gm + (BUF - GBASE), "AAA", 3);
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 3, 0 /*NULL*/, 0 };
          chk(call("NtWriteFile", a) == 0, "escribe AAA"); }
        memcpy(gm + (BUF - GBASE), "BBB", 3);
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 3, 0, 0 };
          chk(call("NtWriteFile", a) == 0, "escribe BBB"); }

        { uint64_t a[5] = { h, IOSB, BUF2, 24, 5 /*Standard*/ };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2 + 8) == 6,
            "el archivo mide SEIS · sin puntero, la segunda escritura pisaba "
            "la primera y median tres");

        { uint64_t a[5] = { h, IOSB, BUF2, 8, C_POS };
          chk(call("NtQueryInformationFile", a) == 0, "y se consulta el puntero"); }
        chk(get64(BUF2) == 6, "que quedo en 6 · era NOT_IMPLEMENTED");

        /* Volver al principio y leer DOS VECES · la segunda continua. */
        put64(BUF2, 0);
        { uint64_t a[5] = { h, IOSB, BUF2, 8, C_POS };
          chk(call("NtSetInformationFile", a) == 0, "se vuelve al principio"); }
        memset(gm + (BUF - GBASE), 0, 8);
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 3, 0, 0 };
          chk(call("NtReadFile", a) == 0, "lee tres"); }
        chk(memcmp(gm + (BUF - GBASE), "AAA", 3) == 0, "y trae AAA");
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 3, 0, 0 };
          chk(call("NtReadFile", a) == 0, "lee tres mas"); }
        chk(memcmp(gm + (BUF - GBASE), "BBB", 3) == 0,
            "y trae BBB · NO AAA otra vez, que es lo que pasaba antes");

        /* En el final · END_OF_FILE, y el puntero NO se mueve. */
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 3, 0, 0 };
          chk(call("NtReadFile", a) == 0xC0000011u, "en el final, END_OF_FILE"); }
        { uint64_t a[5] = { h, IOSB, BUF2, 8, C_POS };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2) == 6,
            "y el puntero sigue en 6 · una lectura fallida no lo corre");

        /* DOS HANDLES, DOS PUNTEROS · la razon de que viva en el handle. */
        dave_handle_t h2 = 0;
        { uint64_t a[6] = { HOUT, ALL, mk_oa("\\??\\C:\\p.txt"), IOSB, O_SHARE_ALL,
                            O_SYNC };
          chk(call("NtOpenFile", a) == 0, "se abre otra vez");
          h2 = hout(); }
        { uint64_t a[5] = { h2, IOSB, BUF2, 8, C_POS };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2) == 0,
            "el segundo handle empieza en CERO · dos lectores no se comen los "
            "bytes el uno al otro");

        /* `SetEndOfFile` · recorta DONDE ESTA el puntero. */
        put64(BUF2, 4);
        { uint64_t a[5] = { h2, IOSB, BUF2, 8, C_EOF };
          chk(call("NtSetInformationFile", a) == 0, "se corta en 4"); }
        { uint64_t a[5] = { h2, IOSB, BUF2, 24, 5 };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2 + 8) == 4, "y el archivo mide 4");

        /* Y EXTENDER RELLENA CON CEROS · un `size` mayor que los bytes
         * validos dejaria ver lo que quedo de otro archivo en la ranura. */
        put64(BUF2, 8);
        { uint64_t a[5] = { h2, IOSB, BUF2, 8, C_EOF };
          chk(call("NtSetInformationFile", a) == 0, "se extiende a 8"); }
        put64(BUF2, 0);
        { uint64_t a[5] = { h2, IOSB, BUF2, 8, C_POS };
          (void)call("NtSetInformationFile", a); }
        memset(gm + (BUF - GBASE), 0xCC, 8);
        { uint64_t a[9] = { h2, 0, 0, 0, IOSB, BUF, 8, 0, 0 };
          chk(call("NtReadFile", a) == 0, "se lee entero"); }
        chk(memcmp(gm + (BUF - GBASE), "AAAB\0\0\0\0", 8) == 0,
            "y los cuatro bytes nuevos son CEROS, no basura");

        /* ── `-1` VALE PARA ESCRIBIR Y NO PARA LEER ─────────────────────
         *
         * `FILE_WRITE_TO_END_OF_FILE` solo significa algo cuando se escribe.
         * Leer al final es leer cero bytes, que no es una operacion util sino
         * una peticion sin sentido, y NT la rechaza.  La diferencia entre los
         * dos bucles del oraculo es de una sola linea (file.c:5025 salta el
         * -1 y el -2; file.c:5179 salta SOLO el -2). */
        put64(BUF2 + 56, 0xFFFFFFFFFFFFFFFFull);
        { uint64_t a[9] = { h2, 0, 0, 0, IOSB, BUF, 4, BUF2 + 56, 0 };
          chk(call("NtReadFile", a) == 0xC000000Du,
              "leer con `-1` es INVALID_PARAMETER"); }
        { uint64_t a[9] = { h2, 0, 0, 0, IOSB, BUF, 4, BUF2 + 56, 0 };
          chk(call("NtWriteFile", a) == 0,
              "…y escribir con `-1` funciona · es «al final»"); }

        /* Un puntero NEGATIVO se rechaza · dejarlo entraria como un numero
         * gigante que despues se lee como «mas alla del final». */
        put64(BUF2, 0xFFFFFFFFFFFFFFFFull);
        { uint64_t a[5] = { h2, IOSB, BUF2, 8, C_POS };
          chk(call("NtSetInformationFile", a) == 0xC000000Du,
              "un puntero negativo es INVALID_PARAMETER"); }
    }

    grp("BIG · LA RANURA GRANDE · un modulo truncado es peor que ninguno");
    {
        reset(0);
        dave_fs_file_t *a = dave_fs_create(&FS, "C:\\sotOs\\ntdll.dll", NULL);
        chk(a != 0, "hay un archivo");
        chk(dave_fs_cap(a) == DAVE_FS_MAX_BYTES,
            "y arranca con la capacidad de siempre · no crece por accidente");
        chk(dave_fs_want_big(&FS, a) == 1, "pide el area grande y la tiene");
        chk(dave_fs_cap(a) == DAVE_FS_BIG_BYTES, "y ahora le entra un modulo");

        /* Escribir mas alla de los 8 KiB de antes AHORA entra. */
        static uint8_t blob[DAVE_FS_MAX_BYTES + 4096];
        for (size_t i = 0; i < sizeof(blob); ++i) blob[i] = (uint8_t)(i * 7);
        chk(dave_fs_write(a, 0, blob, sizeof(blob)) == sizeof(blob),
            "entra entero · con la ranura chica se habria guardado a medias, "
            "y un modulo a medias pasa la comprobacion de cabecera y despues "
            "no tiene el codigo");
        static uint8_t back[sizeof(blob)];
        chk(dave_fs_read(a, 0, back, sizeof(back)) == sizeof(back) &&
            memcmp(back, blob, sizeof(blob)) == 0, "y sale igual");

        /* UNA SOLA · el segundo que la pide SE ENTERA. */
        dave_fs_file_t *b2 = dave_fs_create(&FS, "C:\\sotOs\\otro.dll", NULL);
        chk(b2 != 0 && dave_fs_want_big(&FS, b2) == 0,
            "el segundo NO la consigue · y lo dice · darsela a medias en "
            "silencio seria la peor de las dos respuestas");
        chk(dave_fs_cap(b2) == DAVE_FS_MAX_BYTES, "y se queda con la de siempre");

        /* Y VUELVE AL MORIR · si el muerto se la queda, la ranura reciclada
         * se la lleva puesta y nadie mas puede pedirla. */
        dave_fs_delete(&FS, a);
        chk(dave_fs_want_big(&FS, b2) == 1,
            "al borrarse el dueño, el area vuelve al almacen");
        chk(dave_fs_check(&FS), "y el invariante se sostiene");
    }

    grp("RN · RENOMBRAR ENCIMA · tres respuestas, no una");
    {
        #define C_REN 10u
        reset(0);
        dave_handle_t ha = 0, hb = 0;
        chk(open_opts("\\??\\C:\\sotOs\\a.txt", 2 /*FILE_CREATE*/, 0, &ha) == 0, "hay `a.txt`");
        chk(open_opts("\\??\\C:\\sotOs\\b.txt", 2 /*FILE_CREATE*/, 0, &hb) == 0, "y `b.txt`");

        /* FILE_RENAME_INFORMATION · Replace(1) pad(7) Root(8) Len(4)@16
         * Name@20, en UTF-16. */
        memset(gm + (BUF2 - GBASE), 0, 64);
        ren_name("b.txt");

        /* 1 · SIN reemplazar · COLISION, y el IOSB no se toca. */
        gm[BUF2 - GBASE] = 0;
        memset(gm + (IOSB - GBASE), 0xDD, 16);
        { uint64_t a[5] = { ha, IOSB, BUF2, 30, C_REN };
          chk(call("NtSetInformationFile", a) == 0xC0000035u,
              "sin reemplazar, el destino que existe es COLLISION"); }
        chk((uint8_t)gm[IOSB - GBASE] == 0xDD,
            "…y el IOSB sigue intacto · escribirlo convierte «no ocurrio» en "
            "«ocurrio y no movio nada»");

        /* 2 · REEMPLAZANDO, pero el destino esta ABIERTO · ACCESS_DENIED. */
        gm[BUF2 - GBASE] = 1;
        { uint64_t a[5] = { ha, IOSB, BUF2, 30, C_REN };
          chk(call("NtSetInformationFile", a) == 0xC0000022u,
              "reemplazando sobre un destino ABIERTO es ACCESS_DENIED · no "
              "«ya hay uno»: hay uno y esta OCUPADO"); }

        /* 3 · se cierra el destino y AHORA si. */
        { uint64_t a[1] = { hb };
          (void)call("NtClose", a); }
        { uint64_t a[5] = { ha, IOSB, BUF2, 30, C_REN };
          chk(call("NtSetInformationFile", a) == 0,
              "cerrado el destino, el renombrado funciona"); }
        chk(dave_fs_open(&FS, "C:\\sotOs\\a.txt") == 0, "`a.txt` ya no esta");
        { dave_fs_file_t *g = dave_fs_open(&FS, "C:\\sotOs\\b.txt");
          chk(g != 0, "y `b.txt` si");
          chk(g->obj_id != 0, "con id propio"); }
        chk(FS.n_deleted >= 1,
            "y el destino pisado SE CUENTA como borrado · el grafo tiene que "
            "poder decir cuantos archivos del usuario dejaron de existir");

        /* ── REEMPLAZAR SOLO FUNCIONA ENTRE ARCHIVOS LLANOS ─────────────
         *
         * Un directorio de cualquiera de los dos lados, o un destino de solo
         * lectura, es ACCESS_DENIED aunque se pida reemplazar.  Los tres dan
         * el MISMO codigo a proposito: desde fuera son la misma respuesta. */
        { dave_fs_file_t *d = dave_fs_create(&FS, "C:\\sotOs\\carp", NULL);
          if (d) d->is_dir = 1; }
        memset(gm + (BUF2 - GBASE), 0, 64);
        gm[BUF2 - GBASE] = 1;
        ren_name("carp");
        dave_handle_t hr = 0;
        chk(open_opts("\\??\\C:\\r.txt", 2, 0, &hr) == 0, "hay `r.txt`");
        { uint64_t a[5] = { hr, IOSB, BUF2, 30, C_REN };
          chk(call("NtSetInformationFile", a) == 0xC0000022u,
              "renombrar un archivo ENCIMA de un directorio es ACCESS_DENIED "
              "· no se pisa un arbol con un archivo"); }

        /* Y un destino de SOLO LECTURA da el mismo codigo que da
         * `FILE_OVERWRITE` sobre el · una sola respuesta por dos caminos. */
        { dave_fs_file_t *d = dave_fs_create(&FS, "C:\\sotOs\\ro2.txt", NULL);
          if (d) d->attrs = 0x21u; }
        memset(gm + (BUF2 - GBASE), 0, 64);
        gm[BUF2 - GBASE] = 1;
        ren_name("ro2.txt");
        { uint64_t a[5] = { hr, IOSB, BUF2, 34, C_REN };
          chk(call("NtSetInformationFile", a) == 0xC0000022u,
              "y encima de un READONLY tambien"); }

        /* La version `Ex` es la MISMA estructura · mismo cuerpo.
         *
         * Se cierra `ha` primero: quedo apuntando al `b.txt` recien
         * renombrado, y con el abierto la regla de arriba diria
         * ACCESS_DENIED — que es lo correcto, y por eso hay que cerrarlo para
         * medir OTRA cosa. */
        { uint64_t a[1] = { ha };
          (void)call("NtClose", a); }
        dave_handle_t hc = 0;
        chk(open_opts("\\??\\C:\\c.txt", 2, 0, &hc) == 0, "hay `c.txt`");
        /* El nombre se vuelve a armar · el bloque de arriba dejo `ro2.txt`
         * en el buffer, y medir con un nombre que no es el que se cree estar
         * midiendo es como se firma un resultado equivocado. */
        memset(gm + (BUF2 - GBASE), 0, 64);
        ren_name("b.txt");
        gm[BUF2 - GBASE] = 1;
        { uint64_t a[5] = { hc, IOSB, BUF2, 30, 65 /*RenameInformationEx*/ };
          chk(call("NtSetInformationFile", a) == 0,
              "`FileRenameInformationEx` hace lo mismo · el primer campo pasa "
              "de BOOLEAN a ULONG de banderas y el bit 0 sigue siendo el "
              "mismo"); }
    }

    grp("LN · ENLAZAR NO ES COPIAR · un archivo, varios nombres, UN id");
    {
        #define C_LINK 11u
        reset(0);
        dave_handle_t h = 0;
        chk(open_opts("\\??\\C:\\sotOs\\orig.txt", 2 /*FILE_CREATE*/, 0, &h) == 0,
            "hay `orig.txt`");
        memcpy(gm + (BUF - GBASE), "HOLA", 4);
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 4, 0, 0 };
          chk(call("NtWriteFile", a) == 0, "con contenido"); }

        /* FILE_LINK_INFORMATION · la MISMA forma que el renombrado. */
        memset(gm + (BUF2 - GBASE), 0, 64);
        ren_name("copia.txt");
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_LINK };
          chk(call("NtSetInformationFile", a) == 0, "se enlaza a `copia.txt`"); }

        /* EL VIEJO NOMBRE SE QUEDA · eso es lo que lo distingue del
         * renombrado, y es toda la diferencia. */
        dave_fs_file_t *a1 = dave_fs_open(&FS, "C:\\sotOs\\orig.txt");
        dave_fs_file_t *a2 = dave_fs_open(&FS, "C:\\sotOs\\copia.txt");
        chk(a1 != 0, "`orig.txt` SIGUE · enlazar no es renombrar");
        chk(a2 != 0, "y `copia.txt` tambien");
        chk(a1 == a2,
            "y son EL MISMO archivo · mismo id, no una copia · asi el grafo "
            "ve las dos escrituras sobre un solo nodo");
        chk(dave_fs_links(&FS, a1) == 2, "con DOS nombres");

        /* Escribir por el nombre nuevo SE VE por el viejo · es lo que hace
         * peligrosa la tecnica de enlazar-y-cifrar. */
        dave_handle_t h2 = 0;
        { uint64_t a[6] = { HOUT, ALL, mk_oa("\\??\\C:\\sotOs\\copia.txt"), IOSB, O_SHARE_ALL, 0 };
          chk(call("NtOpenFile", a) == 0, "se abre por el nombre nuevo");
          h2 = hout(); }
        memcpy(gm + (BUF - GBASE), "XXXX", 4);
        { uint64_t off = 0; put64(BUF2 + 48, off);
          uint64_t a[9] = { h2, 0, 0, 0, IOSB, BUF, 4, BUF2 + 48, 0 };
          chk(call("NtWriteFile", a) == 0, "y se escribe por ahi"); }
        { uint8_t back[4];
          chk(dave_fs_read(a1, 0, back, 4) == 4 &&
              memcmp(back, "XXXX", 4) == 0,
              "el cambio SE VE por el nombre original · un analisis que mire "
              "solo ese nombre veria un archivo que nadie toco"); }

        /* `NumberOfLinks` lo INFORMA · un uno fijo diria que no hay enlaces
         * justo cuando los hay. */
        { uint64_t a[5] = { h, IOSB, BUF2, 24, 5 /*Standard*/ };
          (void)call("NtQueryInformationFile", a); }
        chk(get32(BUF2 + 16) == 2, "y `FileStandardInformation` dice DOS");

        /* Un nombre que ya existe no se puede enlazar sin reemplazar. */
        memset(gm + (BUF2 - GBASE), 0, 64);
        ren_name("copia.txt");
        { uint64_t a[5] = { h, IOSB, BUF2, 40, C_LINK };
          chk(call("NtSetInformationFile", a) == 0xC0000035u,
              "y enlazar sobre un nombre tomado es COLLISION"); }
    }

    grp("DV · UN DIRECTORIO NO SE SOBREESCRIBE · NI SE LEE");
    {
        reset(0);
        dave_handle_t hd = 0;
        chk(open_opts("\\??\\C:\\carp", 2 /*FILE_CREATE*/, 0x1u, &hd) == 0,
            "hay un directorio");

        /* Pedir «truncar» CON `FILE_DIRECTORY_FILE` es una peticion que se
         * contradice a si misma · INVALID_PARAMETER, antes de mirar nada. */
        chk(open_opts("\\??\\C:\\carp", 0 /*SUPERSEDE*/, 0x1u, 0) == 0xC000000Du,
            "SUPERSEDE con FILE_DIRECTORY_FILE es INVALID_PARAMETER");
        chk(open_opts("\\??\\C:\\carp", 4 /*OVERWRITE*/, 0x1u, 0) == 0xC000000Du,
            "OVERWRITE tambien");
        chk(open_opts("\\??\\C:\\carp", 5 /*OVERWRITE_IF*/, 0x1u, 0) == 0xC000000Du,
            "y OVERWRITE_IF");

        /* Sin la bandera, la peticion tiene sentido · lo que pasa es que el
         * nombre esta ocupado por otra cosa.  Otro error, otro codigo. */
        chk(open_opts("\\??\\C:\\carp", 0, 0, 0) == 0xC0000035u,
            "sin la bandera es COLLISION · el nombre esta ocupado por un "
            "directorio, que es distinto de una peticion contradictoria");
        chk(open_opts("\\??\\C:\\carp", 4, 0, 0) == 0xC0000035u, "idem");

        /* Y ABRIRLO SIGUE FUNCIONANDO · lo prohibido es truncarlo. */
        chk(open_opts("\\??\\C:\\carp", 1 /*OPEN*/, 0, 0) == 0,
            "abrirlo sin truncar SI se puede");

        /* LEERLO NO ES LEER CERO BYTES · es una operacion que no atiende. */
        { uint64_t a[9] = { hd, 0, 0, 0, IOSB, BUF, 16, 0, 0 };
          chk(call("NtReadFile", a) == 0xC0000010u,
              "leer un directorio es INVALID_DEVICE_REQUEST · un END_OF_FILE "
              "le diria al llamador que la carpeta esta vacia"); }
        { uint64_t a[9] = { hd, 0, 0, 0, IOSB, BUF, 4, 0, 0 };
          chk(call("NtWriteFile", a) == 0xC0000010u, "y escribirlo tambien"); }

        /* ── LOS CARACTERES QUE UN NOMBRE NO PUEDE LLEVAR ────────────────
         *
         * `?` y `*` son COMODINES · aceptarlos como texto literal deja en el
         * almacen un archivo que ningun sistema real podria tener. */
        chk(open_opts("\\??\\C:\\ar?chivo", 2, 0, 0) == 0xC0000033u,
            "un `?` en el nombre es OBJECT_NAME_INVALID");
        chk(open_opts("\\??\\C:\\a|b", 2, 0, 0) == 0xC0000033u, "y un `|`");
        chk(open_opts("\\??\\C:\\a*b", 2, 0, 0) == 0xC0000033u, "y un `*`");
        chk(dave_fs_open(&FS, "C:\\sotOs\\ar?chivo") == 0,
            "y ninguno llego al almacen · «no es un nombre» no es «no existe»");
    }

    grp("AP · SOLO AGREGAR · y dos razones distintas para no borrar");
    {
        reset(0);
        dave_handle_t h = 0;
        chk(open_opts("\\??\\C:\\log.txt", 2 /*FILE_CREATE*/, 0, &h) == 0,
            "hay un archivo");
        memcpy(gm + (BUF - GBASE), "AB", 2);
        { uint64_t a[9] = { h, 0, 0, 0, IOSB, BUF, 2, 0, 0 };
          chk(call("NtWriteFile", a) == 0, "con dos bytes"); }

        /* ── UN HANDLE DE SOLO AGREGAR NO PUEDE PISAR NADA ───────────────
         *
         * `FILE_APPEND_DATA` sin `FILE_WRITE_DATA` es el `O_APPEND` de
         * POSIX: el desplazamiento SE IGNORA.  Es la propiedad entera del
         * permiso, y la que hace que un registro abierto asi sea a prueba de
         * manipulacion. */
        dave_handle_t ha = 0;
        { uint64_t a[11] = { HOUT, 0x00000004u /*FILE_APPEND_DATA*/,
                             mk_oa("\\??\\C:\\log.txt"), IOSB, 0, 0, O_SHARE_ALL,
                             1 /*FILE_OPEN*/, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "se abre solo para AGREGAR");
          ha = hout(); }
        put64(BUF2, 0);                       /* desplazamiento CERO */
        memcpy(gm + (BUF - GBASE), "CD", 2);
        { uint64_t a[9] = { ha, 0, 0, 0, IOSB, BUF, 2, BUF2, 0 };
          chk(call("NtWriteFile", a) == 0, "y se escribe en el offset CERO"); }
        { dave_fs_file_t *f = dave_fs_open(&FS, "C:\\log.txt");
          chk(f && f->size == 4,
              "el archivo mide CUATRO · el desplazamiento se ignoro y fue al "
              "final · con el permiso honrado al reves, una muestra reescribe "
              "el registro que el permiso existe para proteger");
          uint8_t b[4];
          chk(dave_fs_read(f, 0, b, 4) == 4 && memcmp(b, "ABCD", 4) == 0,
              "y lo de antes SIGUE ahi"); }

        /* ── DOS RAZONES DISTINTAS PARA NO BORRAR ────────────────────────*/
        #define C_DISP 13u
        gm[BUF2 - GBASE] = 1;
        { uint64_t a[5] = { ha, IOSB, BUF2, 1, C_DISP };
          chk(call("NtSetInformationFile", a) == 0xC0000022u,
              "sin permiso DELETE en el handle es ACCESS_DENIED · reabrir "
              "pidiendolo arregla ESTE caso"); }

        dave_handle_t hd = 0;
        { uint64_t a[11] = { HOUT, 0x00010000u /*DELETE*/,
                             mk_oa("\\??\\C:\\log.txt"), IOSB, 0, 0, O_SHARE_ALL,
                             1, 0, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "se reabre con DELETE");
          hd = hout(); }
        { dave_fs_file_t *f = dave_fs_open(&FS, "C:\\log.txt");
          if (f) f->attrs |= 0x01u; }        /* READONLY */
        gm[BUF2 - GBASE] = 1;
        { uint64_t a[5] = { hd, IOSB, BUF2, 1, C_DISP };
          chk(call("NtSetInformationFile", a) == 0xC0000121u,
              "y un archivo de SOLO LECTURA es CANNOT_DELETE · que NO se "
              "arregla reabriendo: el problema es del archivo, no del handle"); }
        chk(dave_fs_open(&FS, "C:\\log.txt") != 0, "y sigue ahi");
    }

    grp("CI · LOS NOMBRES NO DISTINGUEN MAYUSCULAS · y se guardan como vienen");
    {
        reset(0);
        dave_handle_t h = 0;
        chk(open_opts("\\??\\C:\\sotOs\\Documento.txt", 2 /*FILE_CREATE*/, 0, &h) == 0,
            "se crea `Documento.txt`");
        /* Crear el mismo nombre en otra caja es COLISION · si fueran dos
         * archivos, una muestra que escribe `documento.txt` donde ya hay un
         * `Documento.txt` dejaria el original INTACTO, y el analisis
         * informaria un archivo cifrado de menos. */
        chk(open_opts("\\??\\C:\\sotOs\\documento.txt", 2, 0, 0) == 0xC0000035u,
            "`documento.txt` en minuscula es COLISION · es el MISMO archivo");
        chk(open_opts("\\??\\C:\\sotOs\\DOCUMENTO.TXT", 1 /*FILE_OPEN*/, 0, 0) == 0,
            "y en mayusculas se ABRE");
        { dave_fs_file_t *f = dave_fs_open(&FS, "C:\\sotOs\\dOcUmEnTo.TxT");
          chk(f != 0, "el almacen lo encuentra con cualquier caja");
          chk(strcmp(f->name, "C:\\sotOs\\Documento.txt") == 0,
              "…pero lo GUARDA como lo escribieron · plegarlo al guardar haria "
              "que el programa vea su propio nombre cambiado"); }
        chk(dave_fs_check(&FS),
            "y el invariante compara con EL MISMO criterio · si distinguiera "
            "mayusculas daria por buenos dos archivos que la busqueda "
            "considera uno");

        /* Enlazar un archivo a su PROPIO nombre · con reemplazo es un no-op
         * con exito, sin reemplazo es colision. */
        memset(gm + (BUF2 - GBASE), 0, 64);
        ren_name("DOCUMENTO.txt");
        gm[BUF2 - GBASE] = 0;
        { uint64_t a[5] = { h, IOSB, BUF2, 46, 11 /*Link*/ };
          chk(call("NtSetInformationFile", a) == 0xC0000035u,
              "enlazarlo a su propio nombre sin reemplazar es COLLISION"); }
        gm[BUF2 - GBASE] = 1;
        { uint64_t a[5] = { h, IOSB, BUF2, 46, 11 };
          chk(call("NtSetInformationFile", a) == 0,
              "…y CON reemplazar tiene exito · no hay nada que borrar ni nada "
              "que mover"); }
        chk(dave_fs_open(&FS, "C:\\sotOs\\Documento.txt") != 0, "y el archivo sigue");
    }


    /* UN HANDLE ASINCRONO NO TIENE PUNTERO.
     *
     * Es la unica diferencia real entre abrir con `FILE_SYNCHRONOUS_IO_*` y
     * sin el, y se paga en tres sitios distintos.  Un handle abierto con
     * `FILE_FLAG_OVERLAPPED` —que es como abre cualquier programa que quiera
     * E/S superpuesta— NO lleva posicion: la lleva cada operacion. */
    {
        grp("el handle ASINCRONO · sin puntero, y el IOSB no se toca");
        reset(0);

        dave_handle_t ha = 0;
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\a.bin"), IOSB,
                             0, 0, O_SHARE_ALL, 2 /*FILE_CREATE*/,
                             0 /*sin sincrono*/, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "se crea un handle ASINCRONO");
          ha = hout(); }

        memcpy(gm + (BUF - GBASE), "0123456789", 10);

        /* PEDIR «DESDE DONDE QUEDE» SE CONTRADICE · no hay donde.  Ni con
         * ByteOffset NULL ni con -2. */
        { uint64_t a[9] = { ha, 0, 0, 0, IOSB, BUF, 4, 0 /*NULL*/, 0 };
          put64(IOSB, 0xDEADull); put64(IOSB + 8, 0xBEEFull);
          chk(call("NtWriteFile", a) == 0xC000000Du,
              "escribir sin ByteOffset es INVALID_PARAMETER");
          chk(get64(IOSB) == 0xDEADull && get64(IOSB + 8) == 0xBEEFull,
              "y el IOSB queda COMO ESTABA · es una validacion de "
              "parametros, no una E/S que fallo: escribirlo le diria al "
              "programa que hubo una operacion"); }
        chk(wr(ha, 0xFFFFFFFFFFFFFFFEull /*-2*/, 4) == 0xC000000Du,
            "y con -2 tambien · las dos formas quieren decir lo mismo");
        { uint64_t a[9] = { ha, 0, 0, 0, IOSB, BUF, 4, 0 /*NULL*/, 0 };
          chk(call("NtReadFile", a) == 0xC000000Du, "leer, igual"); }
        chk(rd(ha, 0xFFFFFFFFFFFFFFFEull, 4) == 0xC000000Du, "y con -2, igual");

        /* CON DESPLAZAMIENTO EXPLICITO SI · y el puntero NO se mueve. */
        chk(wr(ha, 0, 10) == 0, "con desplazamiento explicito se escribe");
        { uint64_t a[5] = { ha, IOSB, BUF2, 8, 14 /*FilePositionInformation*/ };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2) == 0,
            "y el puntero sigue en CERO · en un handle asincrono no hay "
            "posicion que llevar, y moverla haria que la siguiente lectura "
            "«desde donde quedo» —que ni siquiera se puede pedir— mintiera");

        /* `-1` ESCRIBE AL FINAL Y TAMPOCO MUEVE NADA. */
        chk(wr(ha, 0xFFFFFFFFFFFFFFFFull /*-1*/, 4) == 0,
            "`-1` escribe al final");
        { uint64_t a[5] = { ha, IOSB, BUF2, 8, 14 };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2) == 0, "y el puntero sigue en cero");
        { uint64_t a[5] = { ha, IOSB, BUF2, 24, 5 /*FileStandard*/ };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2 + 8) == 14, "pero el archivo crecio a 14");

        /* EL FIN DE ARCHIVO EN UN ASINCRONO NO TOCA EL IOSB. */
        put64(IOSB, 0xDEADull); put64(IOSB + 8, 0xBEEFull);
        chk(rd(ha, 14, 4) == 0xC0000011u, "leer pasado el final es END_OF_FILE");
        chk(get64(IOSB) == 0xDEADull && get64(IOSB + 8) == 0xBEEFull,
            "y el IOSB sigue intacto · en un asincrono el bloque lo llena la "
            "FINALIZACION de la E/S, y una peticion que no llego a empezar no "
            "tiene finalizacion");

        /* EN UNO SINCRONO, LO CONTRARIO EN LOS TRES PUNTOS. */
        dave_handle_t hs = 0;
        chk(open_file("\\??\\C:\\a.bin", 1 /*FILE_OPEN*/, &hs) == 0,
            "el mismo archivo, abierto SINCRONO");
        chk(rd(hs, 0, 4) == 0, "lee desde el principio");
        { uint64_t a[5] = { hs, IOSB, BUF2, 8, 14 };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2) == 4,
            "y el puntero SI avanzo · aunque el desplazamiento fuera "
            "explicito: en el sincrono el sistema lleva la posicion por el "
            "llamador, y eso es lo que lo hace sincrono");
        { uint64_t a[9] = { hs, 0, 0, 0, IOSB, BUF, 4, 0 /*NULL*/, 0 };
          chk(call("NtReadFile", a) == 0,
              "y SI puede omitir el desplazamiento"); }
        put64(IOSB, 0xDEADull); put64(IOSB + 8, 0xBEEFull);
        chk(rd(hs, 14, 4) == 0xC0000011u, "en el final, END_OF_FILE");
        chk(get64(IOSB) == 0xC0000011u && get64(IOSB + 8) == 0,
            "y aqui el IOSB SI se llena · la operacion termino en este mismo "
            "sitio, y su resultado es ese");
    }


    /* LAS DOS FORMAS DE AVISAR QUE UNA E/S TERMINO.
     *
     * `NtReadFile` y `NtWriteFile` reciben, ademas del IOSB, un EVENTO que se
     * señala y una APC que se encola.  Las dos son la forma normal de hacer
     * E/S superpuesta, y las dos eran stubs declarados: daVE contestaba
     * NOT_IMPLEMENTED a la mitad de `read_file_test`. */
    {
        grp("el aviso de fin de E/S · el evento y la APC");
        /* Un pid/tid que NO es cero · una APC se encola PARA UN HILO, y el
         * cero no nombra a ninguno. */
        reset(7);
        (void)dave_sync_register();

        dave_handle_t h = 0;
        chk(open_file("\\??\\C:\\av.bin", 2 /*FILE_CREATE*/, &h) == 0, "un archivo");

        /* Un evento de NOTIFICACION, apagado. */
        uint64_t ev[5] = { HOUT, 0x1F0003u /*EVENT_ALL_ACCESS*/, 0, 0, 0 };
        chk(call("NtCreateEvent", ev) == 0, "y un evento apagado · con SYNCHRONIZE, que es el derecho que hace falta para esperarlo");
        dave_handle_t he = hout();

        memcpy(gm + (BUF - GBASE), "hola", 4);
        put64(OFF, 0);
        { uint64_t a[9] = { h, he, 0x140001000ull /*ApcRoutine*/,
                            0xC0FFEEull /*ApcContext*/, IOSB, BUF, 4, OFF, 0 };
          chk(call("NtWriteFile", a) == 0, "se escribe con evento y APC"); }

        /* EL EVENTO QUEDA SEÑALADO · un sondeo lo ve sin esperar. */
        put64(TMO, 0);
        { uint64_t a[3] = { he, 0, TMO };
          chk(call("NtWaitForSingleObject", a) == 0,
              "el evento quedo SEÑALADO · es como el programa se entera de "
              "que la E/S termino, y no señalarlo lo deja esperando para "
              "siempre"); }

        /* LA APC NO CORRIO TODAVIA · se entrega en la proxima espera
         * ALERTABLE, no al terminar la E/S.  El orden importa y el oraculo lo
         * mide en el mismo punto (file.c:661-664). */
        { uint64_t a[2] = { 0, TMO };
          chk(call("NtDelayExecution", a) == 0,
              "una espera NO alertable no entrega nada"); }
        { uint64_t a[2] = { 1 /*Alertable*/, TMO };
          chk(call("NtDelayExecution", a) == 0x000000C0u /*STATUS_USER_APC*/,
              "y una ALERTABLE la entrega · `STATUS_USER_APC` no es un error, "
              "es «tu espera se interrumpio porque habia una APC»"); }
        chk(C.apc_pending == 1 && C.pending_apc.routine == 0x140001000ull,
            "con la rutina que se pidio");
        chk(C.pending_apc.arg1 == 0xC0FFEEull && C.pending_apc.arg2 == IOSB,
            "y sus dos argumentos · el prototipo es (ApcContext, IOSB, res), "
            "asi que pasarle otra cosa en el segundo haria que el manejador "
            "lea el resultado de una direccion cualquiera");
        { uint64_t a[2] = { 1, TMO };
          chk(call("NtDelayExecution", a) == 0,
              "y una sola vez · la cola se vacio"); }

        /* UN EVENTO QUE NO ES UN EVENTO CANCELA LA E/S · no se hace y se
         * calla.  El archivo tiene que quedar como estaba. */
        { uint64_t a[5] = { h, IOSB, BUF2, 24, 5 /*FileStandard*/ };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2 + 8) == 4, "el archivo mide 4");
        put64(OFF, 4);
        { uint64_t a[9] = { h, h /*no es un evento*/, 0, 0, IOSB, BUF, 4, OFF, 0 };
          chk(call("NtWriteFile", a) == 0xC0000024u /*TYPE_MISMATCH*/,
              "un `Event` que no es un evento es OBJECT_TYPE_MISMATCH"); }
        { uint64_t a[9] = { h, 0x9999 /*no existe*/, 0, 0, IOSB, BUF, 4, OFF, 0 };
          chk(call("NtWriteFile", a) == 0xC0000008u,
              "y uno que no existe, INVALID_HANDLE"); }
        { uint64_t a[5] = { h, IOSB, BUF2, 24, 5 };
          (void)call("NtQueryInformationFile", a); }
        chk(get64(BUF2 + 8) == 4,
            "y el archivo SIGUE midiendo 4 · escribir y despues callarse el "
            "aviso seria peor que no escribir: el programa espera un evento "
            "que nadie va a señalar");
    }


    /* EL CONTRATO DE COMPARTICION · la mitad de `NtCreateFile` que daVE no
     * modelaba.
     *
     * El que abre declara DOS cosas: lo que QUIERE hacer (`DesiredAccess`) y
     * lo que le DEJA hacer a los demas (`ShareAccess`).  NT rechaza toda
     * apertura posterior que contradiga a cualquiera de las dos partes, EN
     * LAS DOS DIRECCIONES.
     *
     * Sin esto, un archivo abierto en exclusiva —el truco de siempre para que
     * nadie, ni el analisis, lo toque— se dejaba abrir igual. */
    {
        grp("compartir · un contrato de dos partes, y simetrico");
        reset(7);

        /* Una apertura que abre en EXCLUSIVA. */
        dave_handle_t hx = 0;
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\ex.bin"), IOSB, 0, 0,
                             0 /*ShareAccess CERO*/, 2 /*FILE_CREATE*/,
                             O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "se crea en EXCLUSIVA");
          hx = hout(); }
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\ex.bin"), IOSB, 0, 0,
                             O_SHARE_ALL, 1 /*FILE_OPEN*/, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000043u /*SHARING_VIOLATION*/,
              "y el segundo NO entra aunque comparta TODO · el contrato es de "
              "dos partes y la primera no comparte nada"); }
        { uint64_t cl[1] = { hx };
          chk(call("NtClose", cl) == 0, "se cierra el exclusivo"); }

        /* COMPARTIENDO SOLO LECTURA · otra lectura entra, una escritura no. */
        reset(7);
        { uint64_t a[11] = { HOUT, 0x0001u /*FILE_READ_DATA*/,
                             mk_oa("\\??\\C:\\rd.bin"), IOSB, 0, 0,
                             0x1u /*FILE_SHARE_READ*/, 2, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "uno abre para LEER, compartiendo lectura"); }
        { uint64_t a[11] = { HOUT, 0x0001u, mk_oa("\\??\\C:\\rd.bin"), IOSB, 0, 0,
                             0x1u, 1 /*FILE_OPEN*/, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "otra LECTURA entra"); }
        { uint64_t a[11] = { HOUT, 0x0002u /*FILE_WRITE_DATA*/,
                             mk_oa("\\??\\C:\\rd.bin"), IOSB, 0, 0,
                             0x7u, 1, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000043u,
              "pero una ESCRITURA no · el primero no comparte escritura"); }

        /* LA OTRA DIRECCION · el que ya esta quiere escribir, y el que llega
         * no le deja.  Mirar una sola direccion deja pasar justo este caso. */
        reset(7);
        { uint64_t a[11] = { HOUT, 0x0002u /*FILE_WRITE_DATA*/,
                             mk_oa("\\??\\C:\\wr.bin"), IOSB, 0, 0,
                             0x7u /*comparte TODO*/, 2, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0,
              "uno abre para ESCRIBIR y comparte todo"); }
        { uint64_t a[11] = { HOUT, 0x0001u /*solo leer*/,
                             mk_oa("\\??\\C:\\wr.bin"), IOSB, 0, 0,
                             0x1u /*solo comparte lectura*/, 1, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000043u,
              "y el que llega NO entra aunque el primero comparta todo · lo "
              "que el primero QUIERE hacer es escribir, y el segundo no se lo "
              "permite");}

        /* `FILE_DELETE_ON_CLOSE` NO ES LA DISPOSICION · el archivo se sigue
         * pudiendo abrir mientras tanto. */
        reset(7);
        dave_handle_t hd = 0;
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\doc.bin"), IOSB, 0, 0,
                             O_SHARE_ALL, 2, O_SYNC | 0x1000u, 0, 0 };
          chk(call("NtCreateFile", a) == 0, "se crea con DELETE_ON_CLOSE");
          hd = hout(); }
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\doc.bin"), IOSB, 0, 0,
                             O_SHARE_ALL, 1, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0,
              "y SE PUEDE volver a abrir · no es una marca en el archivo, es "
              "una promesa de ese handle"); }
        dave_handle_t hd2 = hout();
        { uint64_t cl[1] = { hd };
          chk(call("NtClose", cl) == 0, "se cierra el que prometio"); }
        chk(FS.n_live == SEED + 1,
            "y el archivo SIGUE · queda el otro handle, y el borrado es del "
            "ULTIMO");
        { uint64_t cl[1] = { hd2 };
          chk(call("NtClose", cl) == 0, "se cierra el ultimo"); }
        chk(FS.n_live == SEED && FS.n_deleted == 1, "y AHORA desaparece");
    }

    grp("DOC · la muestra de cifrado abre sus documentos por ruta de NT, como lo hace ella");
    {
        reset(0);
        dave_fs_file_t *doc = dave_fs_create(&FS, "C:\\Users\\Mariana\\Documents\\doc0.txt", NULL);
        chk(doc != NULL, "(preparacion) un documento sembrado (en el arbol `Documents` existe)");
        /* Exactamente lo que arma ransom.exe: acceso amplio, SIN compartir, FILE_OPEN y CreateOptions 0 (handle asincrono). */
        uint64_t a[11] = { HOUT, 0x001F01FFu, mk_oa("\\??\\C:\\Users\\Mariana\\Documents\\doc0.txt"), IOSB, 0, 0, 0, 1, 0, 0, 0 };
        uint32_t st = call("NtCreateFile", a);
        chk(st == 0, "abre el documento (estado real en la linea siguiente)");
        if (st) fprintf(stderr, "DOC st=%08x\n", st);
    }

    grp("LAT · nombres con letras de Latin-1 · un byte por caracter, y las mayusculas de NTFS");
    {
        reset(0);
        dave_handle_t h = 0;
        chk(open_file("\xe9" "a.tmp", 2, &h) == 0, "se crea `éa.tmp` (U+00E9)");
        chk(open_file("\xc9" "A.TMP", 1, NULL) == 0, "y se abre como `ÉA.TMP` · las mayusculas de NTFS llegan a Latin-1, no solo a ASCII");
        chk(open_file("\xc9" "b.tmp", 2, NULL) == 0, "`Éb.tmp` es OTRO archivo");
        chk(open_file("\xe9" "a.tmp", 2, NULL) == 0xC0000035u, "y crear `éa.tmp` otra vez choca");
        /* Una letra FUERA de Latin-1 no se puede guardar · se rechaza, NO se sustituye por `?` (que ademas es un comodin). */
        { uint64_t oa = mk_oa("zz.tmp");
          uint16_t cyr = 0x0416;                       /* Ж */
          memcpy(gm + (NM - GBASE) + 2 * 2 * 0 + (strlen(HARNESS_PFX) * 2), &cyr, 2);
          uint64_t a[11] = { HOUT, ALL, oa, IOSB, 0, 0, O_SHARE_ALL, 2, O_SYNC, 0, 0 };
          chk(call("NtCreateFile", a) == 0xC0000033u, "una letra de otro alfabeto es OBJECT_NAME_INVALID: el almacen no guarda Unicode entero (esta dicho)"); }
        /* El orden de un directorio · `é` y `É` van DESPUES de `z` (su mayuscula, 0xC9, es mayor que `Z`), como en NTFS. */
        dave_handle_t d = 0;
        chk(open_file("zz.txt", 2, NULL) == 0 && open_opts("\\??\\C:\\sotOs", 1, 0x1, &d) == 0, "(preparacion) otro archivo y el directorio");
        uint64_t q[11] = { d, 0,0,0, IOSB, DIR, 4096, 12 /*FileNamesInformation*/, 0, 0, 0 };
        chk(call("NtQueryDirectoryFile", q) == 0, "se lista");
        { char order[400] = ""; uint32_t off = 0;
          for (;;) {
              uint32_t nl = get32(DIR + off + 8), nx = get32(DIR + off);
              for (uint32_t k = 0; k < nl / 2; ++k) { uint16_t w; memcpy(&w, gm + (DIR - GBASE) + off + 12 + k * 2, 2); size_t l = strlen(order); order[l] = (char)(w & 0xFF) ? (char)(w & 0xFF) : '?'; order[l + 1] = 0; }
              strcat(order, "|");
              if (!nx) break;
              off += nx;
          }
          chk(strcmp(order, ".|..|zz.txt|\xe9" "a.tmp|\xc9" "b.tmp|") == 0, "orden: `.`, `..`, `zz.txt` y despues `éa.tmp` y `Éb.tmp` (no antes de `z`)"); }
    }

    grp("W8 · lo que midio file.c en esta tanda · NtDeleteFile, desmarcar, EA, FSCTL, la raiz-archivo, buffers malos y las APC");
    {
        reset(7);                                  /* un tid distinto de cero: las APC se encolan PARA UN HILO */
        (void)dave_sync_register();
        /* NtDeleteFile · un directorio vacio se borra; uno con algo adentro contesta exito y NO borra (medido, file.c:613-630). */
        dave_handle_t hd = 0;
        chk(open_opts("\\??\\C:\\sotOs\\vacio", 2, 0x1, &hd) == 0, "(preparacion) un directorio vacio");
        { uint64_t cl[1] = { hd }; (void)call("NtClose", cl); }
        { uint64_t a[1] = { mk_oa("\\??\\C:\\sotOs\\vacio") };
          chk(call("NtDeleteFile", a) == 0, "NtDeleteFile borra un directorio vacio"); }
        chk(dave_fs_open(&FS, "C:\\sotOs\\vacio") == NULL, "y ya no esta");
        chk(open_opts("\\??\\C:\\sotOs\\lleno", 2, 0x1, &hd) == 0 && open_file("lleno\\x.txt", 2, NULL) == 0, "(preparacion) uno con un archivo adentro");
        { uint64_t cl[1] = { hd }; (void)call("NtClose", cl); }
        { uint64_t a[1] = { mk_oa("\\??\\C:\\sotOs\\lleno") };
          chk(call("NtDeleteFile", a) == 0, "sobre uno con contenido contesta EXITO (medido)"); }
        chk(dave_fs_open(&FS, "C:\\sotOs\\lleno") != NULL && dave_fs_open(&FS, "C:\\sotOs\\lleno\\x.txt") != NULL, "y no borra nada");
        dave_handle_t hf = 0;
        chk(open_file("del.txt", 2, &hf) == 0, "(preparacion) un archivo abierto SIN compartir");
        { uint64_t a[11] = { HOUT, ALL, mk_oa("\\??\\C:\\sotOs\\del.txt"), IOSB, 0, 0, 0 /*sin compartir*/, 1, O_SYNC, 0, 0 };
          { uint64_t cl[1] = { hf }; (void)call("NtClose", cl); }
          chk(call("NtCreateFile", a) == 0, "(preparacion) reabierto en exclusiva"); hf = hout(); }
        { uint64_t a[1] = { mk_oa("\\??\\C:\\sotOs\\del.txt") };
          chk(call("NtDeleteFile", a) == 0xC0000043u, "con otro handle que no comparte el borrado: SHARING_VIOLATION"); }
        { uint64_t cl[1] = { hf }; (void)call("NtClose", cl); }
        { uint64_t a[1] = { mk_oa("\\??\\C:\\sotOs\\del.txt") };
          chk(call("NtDeleteFile", a) == 0 && dave_fs_open(&FS, "C:\\sotOs\\del.txt") == NULL, "cerrado, se borra"); }
        { uint64_t a[1] = { mk_oa("\\??\\C:\\sotOs\\del.txt") };
          chk(call("NtDeleteFile", a) == 0xC0000034u, "y otra vez es NAME_NOT_FOUND"); }
        { uint64_t a[1] = { mk_oa("\\??\\C:\\Windows\\win.ini") };
          chk(call("NtDeleteFile", a) == 0xC0000022u, "un archivo del arbol de Windows es ACCESS_DENIED"); }

        /* Desmarcar · DoDeleteFile = FALSE quita la marca que puso otro handle (file.c:3786-3800). */
        dave_handle_t h1 = 0, h2 = 0;
        chk(open_file("m.txt", 2, &h1) == 0 && open_file("m.txt", 1, &h2) == 0, "(preparacion) dos handles");
        gm[(BUF - GBASE)] = 1;
        { uint64_t a[5] = { h1, IOSB, BUF, 1, 13 }; chk(call("NtSetInformationFile", a) == 0, "se marca por el primero"); }
        { uint64_t q[5] = { h2, IOSB, BUF2, 24, 5 }; (void)call("NtQueryInformationFile", q);
          chk(gm[BUF2 - GBASE + 20] == 1, "y el segundo lo ve marcado (la marca es del archivo)"); }
        gm[(BUF - GBASE)] = 0;
        { uint64_t a[5] = { h2, IOSB, BUF, 1, 13 }; chk(call("NtSetInformationFile", a) == 0, "se desmarca por el segundo"); }
        { uint64_t q[5] = { h1, IOSB, BUF2, 24, 5 }; (void)call("NtQueryInformationFile", q);
          chk(gm[BUF2 - GBASE + 20] == 0, "y el primero lo ve sin marca"); }
        { uint64_t cl[1] = { h1 }; (void)call("NtClose", cl); cl[0] = h2; (void)call("NtClose", cl); }
        chk(dave_fs_open(&FS, "C:\\sotOs\\m.txt") != NULL, "al cerrar los dos, el archivo SIGUE");

        /* Un archivo MAPEADO no se borra · mientras viva una seccion respaldada por el, CANNOT_DELETE (file.c:3697-3745). */
        { dave_handle_t hm = 0;
          chk(open_file("map.txt", 2, &hm) == 0, "(preparacion) un archivo");
          uint64_t fid = dave_ht_lookup(&HT, hm)->obj_id;
          int ex = 0;
          dave_nt_obj_t *sec = dave_objs_create(&OBJS, DAVE_OBJ_SECTION, NULL, &ex);
          chk(sec != NULL, "(preparacion) una seccion respaldada por el");
          if (sec) sec->sec_file_id = fid;
          gm[(BUF - GBASE)] = 1;
          { uint64_t a[5] = { hm, IOSB, BUF, 1, 13 }; chk(call("NtSetInformationFile", a) == 0xC0000121u, "marcarlo para borrar es CANNOT_DELETE"); }
          { uint64_t a[1] = { mk_oa("\\??\\C:\\sotOs\\map.txt") }; chk(call("NtDeleteFile", a) == 0xC0000121u, "y NtDeleteFile tambien"); }
          if (sec) dave_objs_destroy(&OBJS, sec->obj_id);
          { uint64_t a[5] = { hm, IOSB, BUF, 1, 13 }; chk(call("NtSetInformationFile", a) == 0, "muerta la seccion, se marca"); }
          { uint64_t cl[1] = { hm }; (void)call("NtClose", cl); } }

        /* NtQueryEaFile · tres respuestas (file.c:5752-5798). */
        chk(open_file("ea.txt", 2, &hf) == 0, "(preparacion) un archivo");
        memset(gm + (IOSB - GBASE), 0xDD, 16);
        { uint64_t a[9] = { ~0ull, IOSB, BUF2, 64, 1, 0, 0, 0, 0 }; chk(call("NtQueryEaFile", a) == 0xC0000024u, "EA sobre el pseudo-handle -1: TYPE_MISMATCH"); }
        { uint64_t a[9] = { 0xDEADu, IOSB, BUF2, 64, 1, 0, 0, 0, 0 }; chk(call("NtQueryEaFile", a) == 0xC0000008u, "sobre uno que no existe: INVALID_HANDLE"); }
        { uint64_t a[9] = { hf, IOSB, 0, 0, 1, 0, 0, 0, 0 }; chk(call("NtQueryEaFile", a) == 0xC0000052u, "sobre un archivo: NO_EAS_ON_FILE"); }
        chk((uint8_t)gm[IOSB - GBASE] == 0xDD, "y el IOSB no se toca");

        /* NtFsControlFile · sobre un archivo (file.c:5655-5667 y 5965-5978). */
        { uint64_t ev[5] = { HOUT, 0x1F0003u, 0, 0, 0 }; (void)call("NtCreateEvent", ev); }
        dave_handle_t he = hout();
        { uint64_t a[1] = { he }; (void)call("NtSetEvent", a); }
        memset(gm + (IOSB - GBASE), 0x55, 16);
        { uint64_t a[10] = { hf, he, 0, 0, IOSB, 0xDEADBEEFu, 0, 0, 0, 0 };
          chk(call("NtFsControlFile", a) == 0xC0000010u, "un codigo desconocido es INVALID_DEVICE_REQUEST"); }
        chk((uint8_t)gm[IOSB - GBASE] == 0x55, "sin tocar el IOSB");
        put64(TMO, 0);
        { uint64_t a[3] = { he, 0, TMO }; chk(call("NtWaitForSingleObject", a) == 0x102u, "y el evento quedo APAGADO: la peticion arranco"); }
        { uint64_t a[10] = { hf, 0xDEADu, 0, 0, IOSB, 0xDEADBEEFu, 0, 0, 0, 0 };
          chk(call("NtFsControlFile", a) == 0xC0000008u, "un evento que no existe: INVALID_HANDLE"); }
        { uint64_t a[10] = { hf, 0, 0, 0, IOSB, 0x900A8u /*GET_REPARSE_POINT*/, 0, 0, 0, 0 };
          chk(call("NtFsControlFile", a) == 0xC00000E8u, "GET_REPARSE_POINT sin buffer: INVALID_USER_BUFFER"); }
        { uint64_t a[10] = { hf, 0, 0, 0, IOSB, 0x900A8u, 0, 0, BUF2, 1 };
          chk(call("NtFsControlFile", a) == 0xC0000275u, "y con buffer: NOT_A_REPARSE_POINT"); }

        /* La raiz que es un ARCHIVO · nombre vacio = volver a abrirlo; con nombre, PATH_NOT_FOUND (file.c:538-548). */
        { uint64_t oa = mk_oa_raw(""); put64(oa + 8, (uint64_t)hf);
          uint64_t a[6] = { HOUT, 0x00120089u, oa, IOSB, O_SHARE_ALL, O_SYNC };
          chk(call("NtOpenFile", a) == 0, "raiz = archivo y nombre vacio: se reabre");
          const dave_handle_entry_t *e1 = dave_ht_lookup(&HT, hf), *e2 = dave_ht_lookup(&HT, hout());
          chk(e1 && e2 && e1->obj_id == e2->obj_id && e1 != e2, "el MISMO archivo por otro handle"); }
        { uint64_t oa = mk_oa_raw("foo"); put64(oa + 8, (uint64_t)hf);
          uint64_t a[6] = { HOUT, 0x00120089u, oa, IOSB, O_SHARE_ALL, O_SYNC };
          chk(call("NtOpenFile", a) == 0xC000003Au, "raiz = archivo y un nombre: OBJECT_PATH_NOT_FOUND"); }

        /* Buffers malos · leer a NULL es ACCESS_VIOLATION sin tocar el IOSB; escribir desde NULL es INVALID_USER_BUFFER y APAGA el evento. */
        memcpy(gm + (BUF - GBASE), "datos", 5);
        put64(OFF, 0);
        { uint64_t a[9] = { hf, 0, 0, 0, IOSB, BUF, 5, OFF, 0 }; chk(call("NtWriteFile", a) == 0, "(preparacion) cinco bytes"); }
        memset(gm + (IOSB - GBASE), 0xDD, 16);
        { uint64_t a[9] = { hf, 0, 0, 0, IOSB, 0, 5, OFF, 0 }; chk(call("NtReadFile", a) == 0xC0000005u, "leer a NULL: ACCESS_VIOLATION"); }
        { uint64_t a[9] = { hf, 0, 0, 0, IOSB, 0xDEAD0000ull, 5, OFF, 0 }; chk(call("NtReadFile", a) == 0xC0000005u, "y a una direccion sin mapear, tambien"); }
        chk((uint8_t)gm[IOSB - GBASE] == 0xDD, "sin tocar el IOSB");
        { uint64_t a[1] = { he }; (void)call("NtSetEvent", a); }
        { uint64_t a[9] = { hf, he, 0, 0, IOSB, 0, 5, OFF, 0 }; chk(call("NtWriteFile", a) == 0xC00000E8u, "escribir desde NULL: INVALID_USER_BUFFER"); }
        { uint64_t a[3] = { he, 0, TMO }; chk(call("NtWaitForSingleObject", a) == 0x102u, "y el evento se apago al arrancar la peticion"); }

        /* Las APC · una escritura las encola; una lectura sincrona que termina en el acto, no; un fin de archivo, tampoco (file.c:700-750). */
        { uint64_t a[9] = { hf, 0, 0x140001000ull, 0x11ull, IOSB, BUF, 5, OFF, 0 }; chk(call("NtWriteFile", a) == 0, "escritura con APC"); }
        { uint64_t a[2] = { 1, TMO }; chk(call("NtDelayExecution", a) == 0xC0u, "la espera alertable la entrega"); C.apc_pending = 0; }
        { uint64_t a[9] = { hf, 0, 0x140001000ull, 0x22ull, IOSB, BUF2, 5, OFF, 0 }; chk(call("NtReadFile", a) == 0, "lectura sincrona con APC"); }
        { uint64_t a[2] = { 1, TMO }; chk(call("NtDelayExecution", a) == 0, "y NO hay APC que entregar (camino rapido)"); }
        put64(OFF, 100);
        { uint64_t a[9] = { hf, 0, 0x140001000ull, 0x33ull, IOSB, BUF2, 5, OFF, 0 }; chk(call("NtReadFile", a) == 0xC0000011u, "lectura pasado el final"); }
        { uint64_t a[2] = { 1, TMO }; chk(call("NtDelayExecution", a) == 0, "tampoco encola APC"); }
    }

    grp("VOL · NtQueryVolumeInformationFile · cuanto disco dice tener esta maquina");
    {
        reset(0);
        dave_handle_t hf = 0;
        chk(open_file("vol.bin", 2, &hf) == 0, "(preparacion) un archivo del volumen");
        uint64_t q[5];
        #define VQ(cls, len) (q[0] = hf, q[1] = IOSB, q[2] = BUF2, q[3] = (len), q[4] = (cls), call("NtQueryVolumeInformationFile", q))
        memset(gm + (BUF2 - GBASE), 0, 256);
        chk(VQ(3, 24) == 0, "FileFsSizeInformation");
        uint64_t tot = get64(BUF2), av = get64(BUF2 + 8);
        chk(get32(BUF2 + 16) == 8 && get32(BUF2 + 20) == 512, "512 bytes por sector × 8 sectores por cluster (4 KiB, NTFS) · es lo que mide la suite de Wine");
        chk(tot * 4096 >= 400ull * 1024 * 1024 * 1024, "un disco de verdad: mas de 400 GiB en C: (una caja de analisis tiene 20-60)");
        chk(av > 0 && av < tot, "con espacio libre, y menos que el total");
        chk(iosb_info() == 24, "Information = lo que se escribio");
        memset(gm + (BUF2 - GBASE), 0, 256);
        chk(VQ(7, 32) == 0, "FileFsFullSizeInformation");
        chk(get64(BUF2) == tot, "el total es EL MISMO de las dos clases · dos respuestas al mismo hecho");
        chk(get64(BUF2 + 8) > 0 && get64(BUF2 + 16) == get64(BUF2 + 8), "sin cuotas el libre de quien llama y el real coinciden");
        chk(get32(BUF2 + 24) == 8 && get32(BUF2 + 28) == 512, "y la misma geometria");

        /* LO QUE LA MUESTRA ESCRIBE BAJA EL LIBRE · medir antes y despues tiene que dar una diferencia. */
        { dave_fs_file_t *big = dave_fs_open(&FS, "C:\\sotOs\\vol.bin");
          chk(big != NULL, "(preparacion) el archivo esta en el almacen");
          memset(gm + (BUF - GBASE), 0x41, 4096);
          chk(wr(hf, 0, 4096) == 0, "se escribe un cluster");
          memset(gm + (BUF2 - GBASE), 0, 256);
          chk(VQ(3, 24) == 0 && get64(BUF2 + 8) == av - 1, "y el libre baja EXACTO un cluster"); }

        memset(gm + (BUF2 - GBASE), 0xCC, 256);
        chk(VQ(1, 64) == 0, "FileFsVolumeInformation");
        chk(get32(BUF2 + 8) != 0, "con numero de serie");
        chk(gm[BUF2 - GBASE + 16] == 1, "y SupportsObjects en 1 (NTFS)");
        chk(get32(BUF2 + 12) == 0 && iosb_info() == 18, "sin etiqueta, y Information = el offset del nombre + su largo (18 + 0)");
        { uint64_t ct = get64(BUF2); chk(ct != 0, "con fecha de creacion del volumen"); }

        memset(gm + (BUF2 - GBASE), 0, 256);
        chk(VQ(5, 64) == 0, "FileFsAttributeInformation");
        chk(get32(BUF2) != 0 && get32(BUF2 + 4) == 255 && get32(BUF2 + 8) == 8, "atributos, 255 de componente y un nombre de 4 caracteres");
        { uint16_t w[4]; memcpy(w, gm + (BUF2 - GBASE) + 12, 8);
          chk(w[0] == 'N' && w[1] == 'T' && w[2] == 'F' && w[3] == 'S', "que es NTFS"); }
        chk(VQ(5, 14) == 0x80000005u && iosb_info() == 14, "con sitio para la cabecera pero no para el nombre: BUFFER_OVERFLOW y lo que cabe");
        chk(VQ(5, 8) == DAVE_STATUS_INFO_LENGTH_MISMATCH, "y menos que la cabecera: INFO_LENGTH_MISMATCH");

        memset(gm + (BUF2 - GBASE), 0, 256);
        chk(VQ(4, 8) == 0 && get32(BUF2) == 7, "FileFsDeviceInformation · un disco (FILE_DEVICE_DISK)");
        chk(VQ(11, 28) == 0 && get32(BUF2) == 512, "FileFsSectorSizeInformation · 512 logicos");
        chk(VQ(8, 64) == 0 && VQ(6, 48) == 0, "ObjectId y Control tambien");
        chk(VQ(2, 64) == DAVE_STATUS_INVALID_INFO_CLASS, "la clase de ETIQUETA solo se escribe: INVALID_INFO_CLASS");
        chk(VQ(99, 64) == DAVE_STATUS_INVALID_INFO_CLASS, "y una clase que no existe, tambien");
        { uint64_t b[5] = { 0x1234, IOSB, BUF2, 64, 3 };
          chk(call("NtQueryVolumeInformationFile", b) == 0xC0000008u, "un handle que no existe es INVALID_HANDLE"); }
        { dave_handle_t ev = 0;
          chk(dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 77, 0x1F0003u, 0, &ev) == 0, "(preparacion) un evento");
          uint64_t b[5] = { ev, IOSB, BUF2, 64, 3 };
          chk(call("NtQueryVolumeInformationFile", b) == 0xC0000024u, "y uno que no es archivo, OBJECT_TYPE_MISMATCH"); }
        #undef VQ
    }

#ifdef NT_NAMES_TABLE
#include NT_NAMES_TABLE
    grp("NM · la tabla de nombres de NT que MIDIO Windows (path.c: test_nt_names)");
    {
        /* Sesenta y un nombres, con y sin directorio raiz, y lo que Windows contesta a cada uno.  Es un oraculo: no hay nada que opinar, solo que
         * coincidir.  Abre la raiz (si la hay) y despues el nombre relativo a ella con FILE_NON_DIRECTORY_FILE, como la suite. */
        reset(0);
        unsigned bad = 0, total = (unsigned)(sizeof(NT_NAMES) / sizeof(NT_NAMES[0]));
        for (unsigned i = 0; i < total; ++i) {
            dave_handle_t hroot = 0, h = 0;
            uint32_t st = 0;
            if (NT_NAMES[i].root) {
                uint64_t oa = mk_oa_raw(NT_NAMES[i].root);
                uint64_t a[6] = { HOUT, 0x00100001u /*SYNCHRONIZE|FILE_LIST_DIRECTORY*/, oa, IOSB, 1 /*FILE_SHARE_READ*/,
                                  0x20u | 0x4000u | 0x1u /*SYNC_NONALERT|BACKUP_INTENT|DIRECTORY_FILE*/ };
                st = call("NtOpenFile", a); hroot = hout();
            }
            if (!st && NT_NAMES[i].name) {
                uint64_t oa = mk_oa_raw(NT_NAMES[i].name);
                put64(oa + 8, (uint64_t)hroot);
                uint64_t a[6] = { HOUT, 0x00120089u /*FILE_GENERIC_READ*/, oa, IOSB, 1, 0x20u | 0x40u /*SYNC_NONALERT|NON_DIRECTORY_FILE*/ };
                st = call("NtOpenFile", a); h = hout();
            }
            if (hroot && NT_NAMES[i].root) { uint64_t cl[1] = { hroot }; (void)call("NtClose", cl); }
            if (h) { uint64_t cl[1] = { h }; (void)call("NtClose", cl); }
            int ok = st == NT_NAMES[i].expect || (NT_NAMES[i].broken != 0xFFFFFFFFu && st == NT_NAMES[i].broken);
            if (!ok) {
                ++bad;
                char m[400];
                snprintf(m, sizeof(m), "fila %u · `%s` + `%s` · esperaba %08x, dio %08x", i, NT_NAMES[i].root ? NT_NAMES[i].root : "(null)",
                         NT_NAMES[i].name ? NT_NAMES[i].name : "(null)", (unsigned)NT_NAMES[i].expect, (unsigned)st);
                chk(0, m);
            }
        }
        chk(bad == 0, "las sesenta y una filas coinciden con Windows");
        /* Y la ruta de DISPOSITIVO · la que daVE informa en ProcessImageFileName y NtQueryObject tiene que poder volver a abrirse. */
        { dave_handle_t h = 0;
          uint64_t a[6] = { HOUT, 0x00120089u, mk_oa_raw("\\Device\\HarddiskVolume1\\Windows\\System32\\kernel32.dll"), IOSB, 1, 0x20u | 0x40u };
          chk(call("NtOpenFile", a) == 0, "`\\Device\\HarddiskVolume1\\...` abre el mismo archivo que `\\??\\C:\\...`");
          h = hout();
          uint64_t q[5] = { h, IOSB, BUF2, 64, 9 /*FileNameInformation*/ };
          (void)call("NtQueryInformationFile", q);
          chk(get32(BUF2) == 2 * strlen("\\Windows\\System32\\kernel32.dll"), "y su nombre es la ruta SIN unidad, con el caso del arbol");
          uint64_t cl[1] = { h }; (void)call("NtClose", cl); }
        { uint64_t a[6] = { HOUT, 0x00120089u, mk_oa_raw("C:\\Windows\\System32\\kernel32.dll"), IOSB, 1, 0x20u | 0x40u };
          chk(call("NtOpenFile", a) == 0xC000003Bu, "una ruta DOS pasada a NtOpenFile es OBJECT_PATH_SYNTAX_BAD, no un archivo"); }
        { uint64_t a[6] = { HOUT, 0x00120089u, mk_oa_raw("kernel32.dll"), IOSB, 1, 0x20u | 0x40u };
          chk(call("NtOpenFile", a) == 0xC000003Bu, "y un nombre a pelo, tambien"); }
        printf("      %u filas · %u diferencias\n", total, bad);
    }
#endif

    printf("dave_fs_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
