/*
 * daVE · prueba de host de las SECCIONES · Hito 4.
 *
 * LA PROPIEDAD QUE IMPORTA
 *
 * Dos vistas de la misma seccion ven LOS MISMOS BYTES.  Un modelo donde cada
 * vista tiene memoria propia contesta «exito» a todo y no falla ni una
 * asercion de las que miran codigos de error — y deja de funcionar exactamente
 * en el patron que daVE existe para observar: mapear una seccion dos veces y
 * escribir por una para que la otra lo vea.
 *
 * Por eso el respaldo falso de aqui ALIASA DE VERDAD: `g_read`/`g_write`
 * consultan la tabla de vistas y redirigen a los bytes de la seccion, que es
 * lo que hace una MMU.  Un respaldo que solo contara llamadas dejaria pasar
 * justo el defecto que se quiere impedir.
 */
#include "../../../dave/nt/io.h"
#include "../../../dave/nt/object.h"
#include "../../../dave/vm/vad.h"
#include "../../../dave/fs/store.h"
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

/* ── el respaldo falso · paginas POR SECCION, y vistas que aliasan ────────*/
#define SB_MAX_SEC   4
#define SB_MAX_VIEW  8
#define SB_BYTES     (64u * 1024u)
static struct { uint64_t id; uint8_t b[SB_BYTES]; } sb_sec[SB_MAX_SEC];
static struct { uint64_t id, off, base, len; } sb_view[SB_MAX_VIEW];
static uint32_t sb_maps, sb_unmaps, sb_frees, sb_refuse;

static int sb_slot(uint64_t id, int make)
{
    for (int i = 0; i < SB_MAX_SEC; ++i) if (sb_sec[i].id == id) return i;
    if (!make) return -1;
    for (int i = 0; i < SB_MAX_SEC; ++i)
        if (!sb_sec[i].id) { sb_sec[i].id = id; memset(sb_sec[i].b, 0, SB_BYTES); return i; }
    return -1;
}
static int sb_map(void *u, uint64_t id, uint64_t off, uint64_t base,
                  uint64_t n_pages, int prot)
{
    (void)u; (void)prot;
    if (sb_refuse) return -1;
    if (sb_slot(id, 1) < 0) return -1;
    for (int i = 0; i < SB_MAX_VIEW; ++i)
        if (!sb_view[i].id) {
            sb_view[i].id = id; sb_view[i].off = off;
            sb_view[i].base = base; sb_view[i].len = n_pages * 4096;
            sb_maps++; return 0;
        }
    return -1;
}
static int sb_unmap(void *u, uint64_t id, uint64_t base, uint64_t n_pages)
{
    (void)u; (void)n_pages;
    for (int i = 0; i < SB_MAX_VIEW; ++i)
        if (sb_view[i].id == id && sb_view[i].base == base) {
            memset(&sb_view[i], 0, sizeof(sb_view[i])); sb_unmaps++; return 0;
        }
    return -1;
}
static int sb_free(void *u, uint64_t id)
{
    (void)u;
    int k = sb_slot(id, 0);
    if (k >= 0) { memset(&sb_sec[k], 0, sizeof(sb_sec[k])); sb_frees++; }
    return 0;
}
/* Que byte de la seccion es la direccion `a`, si cae en una vista. */
static uint8_t *sb_xlate(uint64_t a, size_t n)
{
    for (int i = 0; i < SB_MAX_VIEW; ++i) {
        if (!sb_view[i].id) continue;
        if (a < sb_view[i].base || a + n > sb_view[i].base + sb_view[i].len) continue;
        int k = sb_slot(sb_view[i].id, 0);
        if (k < 0) return 0;
        return sb_sec[k].b + sb_view[i].off + (a - sb_view[i].base);
    }
    return 0;
}
static void sb_reset(void)
{
    memset(sb_sec, 0, sizeof(sb_sec)); memset(sb_view, 0, sizeof(sb_view));
    sb_maps = sb_unmaps = sb_frees = sb_refuse = 0;
}

static int g_read(void *u, uint64_t a, void *d, size_t n)
{
    (void)u;
    uint8_t *p = sb_xlate(a, n);
    if (p) { memcpy(d, p, n); return 0; }
    if (a < GBASE || a + n > GBASE + GSIZE) return -1;
    memcpy(d, gm + (a - GBASE), n); return 0;
}
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{
    (void)u;
    uint8_t *p = sb_xlate(a, n);
    if (p) { memcpy(p, s, n); return 0; }
    if (a < GBASE || a + n > GBASE + GSIZE) return -1;
    memcpy(gm + (a - GBASE), s, n); return 0;
}

static dave_handle_table_t HT;
static dave_nt_objstore_t  OBJS;
static dave_vm_t           VM;
static dave_fs_t           FS;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

#define VLO 0x00100000ull
#define VHI 0x40000000ull

#define PH   ((uint64_t)GBASE + 0x10)
#define PB   ((uint64_t)GBASE + 0x20)
#define PS   ((uint64_t)GBASE + 0x30)
#define POF  ((uint64_t)GBASE + 0x40)
#define PSZ  ((uint64_t)GBASE + 0x50)
#define PRL  ((uint64_t)GBASE + 0x60)
#define BUF  ((uint64_t)GBASE + 0x100)

static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }

static void reset(void)
{
    memset(gm, 0xEE, sizeof(gm));
    sb_reset();
    dave_ht_init(&HT); dave_objs_init(&OBJS); dave_vm_init(&VM, VLO, VHI);
    dave_fs_init(&FS); dave_fs_seed_harness(&FS); dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.objs = &OBJS; C.vm = &VM; C.fs = &FS; C.prov = &PROV;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3; C.self_process_id = 0x9001;
    C.vmback.sec_map = sb_map; C.vmback.sec_unmap = sb_unmap;
    C.vmback.sec_free = sb_free;
    dave_nt_stats_reset();
}

static uint32_t ntN(const char *name, const uint64_t *a)
{ uint64_t out = 0; return dave_nt_dispatch(&C, dave_nt_by_name(name)->id,
                                            (uint64_t *)a, &out); }

#define SELF 0xFFFFFFFFFFFFFFFFull
#define RW   DAVE_PAGE_READWRITE

#define S_OK             0x00000000u
#define S_INVALID_HANDLE 0xC0000008u
#define S_TYPE_MISMATCH  0xC0000024u
#define S_BAD_PROT       0xC0000045u
#define S_BAD_PARAM_4    0xC00000F2u
#define S_VIEW_SIZE      0xC000001Fu
#define S_NOT_MAPPED     0xC0000019u
#define S_ALIGNMENT      0xC0000220u
#define S_LEN_MISMATCH   0xC0000004u
#define S_NO_MEMORY      0xC0000017u
#define SEC_COMMIT       0x08000000u

static uint32_t mk_section(uint64_t size, uint32_t prot, uint32_t *st_out)
{
    put64(PSZ, size);
    uint64_t a[7] = { PH, 0xF001F, 0, PSZ, prot, SEC_COMMIT, 0 };
    uint32_t st = ntN("NtCreateSection", a);
    if (st_out) *st_out = st;
    return st == S_OK ? get32(PH) : 0;
}
static uint32_t map_view(uint32_t h, uint64_t *base_io, uint64_t *size_io,
                         uint64_t off, uint32_t prot)
{
    put64(PB, *base_io); put64(PS, *size_io); put64(POF, off);
    uint64_t a[10] = { h, SELF, PB, 0, 0, POF, PS, 1, 0, prot };
    uint32_t st = ntN("NtMapViewOfSection", a);
    *base_io = get64(PB); *size_io = get64(PS);
    return st;
}

int main(void)
{
    printf("dave_section_unit\n");
    chk(dave_section_register() == 7, "se registran las 7 Nt* de secciones");

    grp("1 · crear · lo que se rechaza, y con QUE motivo");
    {
        reset();
        uint32_t st = 0;
        put64(PSZ, 0x2000);
        { uint64_t a[7] = { PH, 0xF001F, 0, PSZ, 0x999, SEC_COMMIT, 0 };
          chk(ntN("NtCreateSection", a) == S_BAD_PROT,
              "una proteccion invalida dice INVALID_PAGE_PROTECTION y no un "
              "INVALID_PARAMETER generico · si no, el programa busca el error "
              "en el argumento equivocado"); }
        { uint64_t a[7] = { PH, 0xF001F, 0, 0, RW, SEC_COMMIT, 0 };
          chk(ntN("NtCreateSection", a) == S_BAD_PARAM_4,
              "sin archivo y sin MaximumSize: INVALID_PARAMETER_4 · NT dice "
              "QUE argumento"); }
        { uint64_t a[7] = { PH, 0xF001F, 0, PSZ, RW, 0x2000, 0 };
          chk(ntN("NtCreateSection", a) != S_OK,
              "un AllocationAttributes desconocido se rechaza · aceptarlo "
              "seria inventar una semantica"); }
        chk(mk_section(0x2000, RW, &st) != 0 && st == S_OK, "y una valida sale");
    }

    grp("2 · DOS VISTAS VEN LOS MISMOS BYTES · la propiedad que importa");
    {
        reset();
        uint32_t h = mk_section(0x4000, RW, 0);
        chk(h != 0, "seccion de 16 KiB");

        uint64_t b1 = 0, s1 = 0;
        chk(map_view(h, &b1, &s1, 0, RW) == S_OK, "primera vista");
        chk(b1 != 0 && s1 == 0x4000, "con su base y su tamaño");

        uint64_t b2 = 0, s2 = 0;
        chk(map_view(h, &b2, &s2, 0, RW) == S_OK, "segunda vista");
        chk(b2 != 0 && b2 != b1, "en OTRA direccion · dos vistas, no una");

        uint8_t w[8] = { 'd','a','V','E','!',0,0,0 };
        chk(C.mem.write(C.mem.user, b1 + 0x100, w, 8) == 0, "se escribe en la 1a");
        uint8_t r[8] = { 0 };
        chk(C.mem.read(C.mem.user, b2 + 0x100, r, 8) == 0, "se lee en la 2a");
        chk(memcmp(r, w, 8) == 0,
            "Y SALE LO MISMO · si cada vista tuviera memoria propia, esto "
            "leeria ceros y ninguna asercion de codigos de error lo notaria");

        uint64_t b3 = 0, s3 = 0x1000;
        chk(map_view(h, &b3, &s3, 0, RW) == S_OK, "tercera vista");
        uint8_t r3[8] = { 0 };
        C.mem.read(C.mem.user, b3 + 0x100, r3, 8);
        chk(memcmp(r3, w, 8) == 0, "y una vista PARCIAL ve lo mismo en su sitio");
        chk(sb_maps == 3, "tres mapeos pedidos al respaldo");
    }

    grp("3 · el OFFSET va a granularidad de ASIGNACION, no de pagina");
    {
        reset();
        uint32_t h = mk_section(0x40000, RW, 0);
        uint64_t b = 0, s = 0x1000;
        chk(map_view(h, &b, &s, 0x1000, RW) == S_ALIGNMENT,
            "un offset de pagina se rechaza con MAPPED_ALIGNMENT · aceptarlo "
            "«porque funciona» es como se pierde la distincion de 64 KiB");
        b = 0; s = 0x1000;
        chk(map_view(h, &b, &s, DAVE_VM_GRANULARITY, RW) == S_OK,
            "y uno de 64 KiB entra");
        /* Y ve los bytes DE ESE offset, no los del principio. */
        uint8_t w[4] = { 1,2,3,4 };
        C.mem.write(C.mem.user, b, w, 4);
        uint64_t b0 = 0, s0 = 0;
        map_view(h, &b0, &s0, 0, RW);
        uint8_t r[4] = { 0 };
        C.mem.read(C.mem.user, b0, r, 4);
        chk(memcmp(r, w, 4) != 0,
            "el byte 0 de la seccion NO es el byte 0x10000 · el offset tiene "
            "que llegar al respaldo y no quedarse en el modelo");
        uint8_t r2[4] = { 0 };
        C.mem.read(C.mem.user, b0 + DAVE_VM_GRANULARITY, r2, 4);
        chk(memcmp(r2, w, 4) == 0, "y ahi si esta");
    }

    grp("4 · una vista no puede salirse de la seccion");
    {
        reset();
        uint32_t h = mk_section(0x2000, RW, 0);
        uint64_t b = 0, s = 0x4000;
        chk(map_view(h, &b, &s, 0, RW) == S_VIEW_SIZE,
            "pedir mas de lo que hay: INVALID_VIEW_SIZE");
        b = 0; s = 0;
        chk(map_view(h, &b, &s, 0x10000, RW) == S_VIEW_SIZE,
            "y un offset mas alla del final tambien");
        b = 0; s = 0;
        chk(map_view(h, &b, &s, 0, RW) == S_OK && s == 0x2000,
            "ViewSize 0 significa «el resto» · devolverlo en 0 dejaria al "
            "programa sin saber cuanto mapeo");
    }

    grp("5 · desmapear · desde CUALQUIER direccion de la vista");
    {
        reset();
        uint32_t h = mk_section(0x4000, RW, 0);
        uint64_t b = 0, s = 0;
        map_view(h, &b, &s, 0, RW);
        { uint64_t a[2] = { SELF, VLO + 0x800000 };
          chk(ntN("NtUnmapViewOfSection", a) == S_NOT_MAPPED,
              "una direccion que no es vista de nada: NOT_MAPPED_VIEW"); }
        /* DESDE EL MEDIO SI VALE, y sin alinear.
         *
         * Esta asercion decia lo contrario, escrita por mi razonando que
         * desmapear desde el medio dejaria media vista viva.  El oraculo la
         * desmintio: info.c:2874 llama con base+0x1050 y espera SUCCESS.  NT
         * busca el VAD que contiene la direccion y suelta la vista ENTERA,
         * asi que no hay media vista — la premisa era falsa, no el
         * razonamiento. */
        { uint64_t a[2] = { SELF, b + 0x1050 };
          chk(ntN("NtUnmapViewOfSection", a) == S_OK,
              "desde el medio y sin alinear SI vale · info.c:2874"); }
        chk(sb_unmaps == 1, "y el respaldo se entera");
        chk(dave_vm_check(&VM), "el modelo sigue siendo una particion");
        { dave_vm_query_t q;
          dave_vm_query(&VM, b, &q);
          chk(q.state == DAVE_MEM_FREE, "y el rango volvio a estar LIBRE"); }
        { uint64_t a[2] = { SELF, b };
          chk(ntN("NtUnmapViewOfSection", a) == S_NOT_MAPPED,
              "desmapear dos veces no dice que si"); }
    }

    grp("6 · el handle se comprueba, y el PROCESO tambien");
    {
        reset();
        uint32_t h = mk_section(0x2000, RW, 0);
        dave_handle_t hev = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 0x555, 3, 0, &hev);
        put64(PB, 0); put64(PS, 0); put64(POF, 0);
        { uint64_t a[10] = { hev, SELF, PB, 0, 0, POF, PS, 1, 0, RW };
          chk(ntN("NtMapViewOfSection", a) == S_TYPE_MISMATCH,
              "un handle de EVENTO no es una seccion · sin comprobar el tipo "
              "saldria una seccion de tamaño basura"); }
        { uint64_t a[10] = { h, 0, PB, 0, 0, POF, PS, 1, 0, RW };
          chk(ntN("NtMapViewOfSection", a) == S_INVALID_HANDLE,
              "handle de proceso 0: INVALID_HANDLE · el oraculo llama asi a "
              "proposito (virtual.c:1413)"); }
    }

    grp("7 · si el respaldo dice que no, el modelo no se queda la vista");
    {
        reset();
        uint32_t h = mk_section(0x2000, RW, 0);
        int n0 = VM.n;
        sb_refuse = 1;
        uint64_t b = 0, s = 0;
        chk(map_view(h, &b, &s, 0, RW) == S_NO_MEMORY, "la vista falla");
        chk(VM.n == n0, "y el modelo quedo COMO ESTABA · una vista sin paginas "
            "detras se desmapearia despues contra nada");
        chk(dave_vm_check(&VM), "sigue siendo una particion");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, h);
          dave_nt_obj_t *o = dave_objs_by_id(&OBJS, e->obj_id);
          chk(o && o->sec_views == 0,
              "y la seccion no cuenta una vista que no existe"); }
    }

    grp("8 · NtQuerySection dice el tamaño REDONDEADO, no el pedido");
    {
        reset();
        uint32_t h = mk_section(0x1001, RW, 0);
        uint64_t a[5] = { h, 0, BUF, 24, PRL };
        chk(ntN("NtQuerySection", a) == S_OK, "consulta basica");
        chk(get64(BUF + 16) == 0x2000,
            "8192 y no 4097 · una seccion se redondea a pagina, y decir el "
            "tamaño pedido haria que el programa mapee menos de lo que hay");
        chk(get32(BUF + 8) == SEC_COMMIT, "y los atributos");
        chk(get64(PRL) == 24, "ReturnLength · 24 en x64, con los 4 de relleno "
            "antes de Size · sin ellos el tamaño se lee a caballo");
        uint64_t a2[5] = { h, 0, BUF, 16, PRL };
        chk(ntN("NtQuerySection", a2) == S_LEN_MISMATCH, "un buffer corto falla");
        chk(get64(PRL) == 24, "y trae el largo");
    }

    grp("9 · extender · y lo que NO es extender");
    {
        reset();
        uint32_t h = mk_section(0x2000, RW, 0);
        put64(PSZ, 0x4000);
        { uint64_t a[2] = { h, PSZ };
          chk(ntN("NtExtendSection", a) == S_OK, "se extiende");
          chk(get64(PSZ) == 0x4000, "y devuelve el nuevo tamaño"); }
        put64(PSZ, 0x1000);
        { uint64_t a[2] = { h, PSZ };
          chk(ntN("NtExtendSection", a) == S_OK, "encoger no falla…");
          chk(get64(PSZ) == 0x4000,
              "…pero NO encoge · recortar por debajo de vistas ya mapeadas "
              "dejaria punteros vivos apuntando fuera"); }
    }

    grp("10 · la forma de la muestra se CUENTA");
    {
        reset();
        uint32_t h = mk_section(0x4000, RW, 0);
        uint64_t b1 = 0, s1 = 0, b2 = 0, s2 = 0;
        map_view(h, &b1, &s1, 0, RW);
        chk(C.n_sec_multiview == 0, "una vista no es dos ventanas");
        map_view(h, &b2, &s2, 0, RW);
        chk(C.n_sec_multiview == 1,
            "DOS VISTAS VIVAS A LA VEZ se cuenta · es el paso que distingue "
            "«uso memoria compartida» de la forma de una inyeccion");

        /* Y VIVAS quiere decir vivas.  Mapear, desmapear y volver a mapear es
         * UNA ventana tres veces, no dos a la vez — y es lo que hace un
         * programa corriente que reusa una seccion.  Sin descontar al
         * desmapear, la señal de inyeccion se dispara con eso: un falso
         * positivo, que en un detector es peor que un hueco porque se
         * aprende a ignorarlo. */
        { uint64_t a[2] = { SELF, b2 };
          chk(ntN("NtUnmapViewOfSection", a) == S_OK, "se suelta la segunda"); }
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, h);
          dave_nt_obj_t *o = dave_objs_by_id(&OBJS, e->obj_id);
          chk(o && o->sec_views == 1, "queda UNA vista viva"); }
        uint64_t b4 = 0, s4 = 0;
        map_view(h, &b4, &s4, 0, RW);
        chk(C.n_sec_multiview == 2, "volver a mapear vuelve a ser dos");
        { uint64_t a[2] = { SELF, b4 };  ntN("NtUnmapViewOfSection", a); }
        { uint64_t a[2] = { SELF, b1 };  ntN("NtUnmapViewOfSection", a); }
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, h);
          dave_nt_obj_t *o = dave_objs_by_id(&OBJS, e->obj_id);
          chk(o && o->sec_views == 0,
              "y al soltarlas todas la cuenta vuelve a CERO · si no, una "
              "seccion reusada dispara la señal de inyeccion sola"); }
    }

    grp("EX · NtMapViewOfSectionEx · lo que se puede validar con honestidad");
    {
        /* `MEM_ADDRESS_REQUIREMENTS` llega DENTRO de un
         * `MEM_EXTENDED_PARAMETER` de 16 bytes: un qword con el tipo en los 8
         * bits bajos, y un qword de union que aqui lleva el PUNTERO a la
         * estructura de 24.
         *
         * Las reglas salen del oraculo, que las fija una por una: */
        #define EXP  ((uint64_t)GBASE + 0x900)   /* MEM_EXTENDED_PARAMETER */
        #define REQ  ((uint64_t)GBASE + 0x920)   /* MEM_ADDRESS_REQUIREMENTS */
        #define S_INVP_ DAVE_STATUS_INVALID_PARAMETER
        reset();
        uint16_t id = dave_nt_by_name("NtMapViewOfSectionEx")->id;
        uint64_t out = 0;

        uint32_t hs = mk_section(0x2000, DAVE_PAGE_READWRITE, NULL);
        chk(hs != 0, "hay una seccion");

        put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
        #define MAPEX(n) ({ uint64_t a_[9] = { hs, SELF, PB, POF, PS, 0, \
                                               DAVE_PAGE_READWRITE, EXP, (n) }; \
                            dave_nt_dispatch(&C, id, a_, &out); })

        /* SIN parametros extendidos ES la otra llamada · delega. */
        chk(MAPEX(0) == 0, "sin extendidos, mapea igual que NtMapViewOfSection");

        /* `Alignment` TIENE QUE SER CERO · el oraculo recorre las sesenta y
         * cuatro potencias de dos y espera INVALID_PARAMETER en TODAS.  Para
         * una vista de seccion la alineacion no se pide por aqui. */
        put64(EXP, 1);            /* tipo = AddressRequirements */
        put64(EXP + 8, REQ);
        for (int sh = 0; sh < 24; ++sh) {
            put64(REQ, 0); put64(REQ + 8, 0);
            put64(REQ + 16, 1ull << sh);
            put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
            if (MAPEX(1) != S_INVP_) {
                chk(0, "alguna potencia de dos en `Alignment` NO se rechazo");
                break;
            }
            if (sh == 23) chk(1, "las 24 potencias de dos en `Alignment` se "
                                 "rechazan · para una vista de seccion la "
                                 "alineacion no se pide por aqui");
        }

        /* `HighestEndingAddress` es el ULTIMO BYTE UTILIZABLE · tiene que ser
         * `n*PAGINA - 1`.  Confundirlo con «el primero que sobra» corre el
         * limite una pagina entera. */
        put64(REQ + 16, 0);
        put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
        put64(REQ + 8, 0x20001000ull + 1);
        chk(MAPEX(1) == S_INVP_, "`0x20001000+1` se rechaza · no es n*PAGINA-1");
        put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
        put64(REQ + 8, 0x20001000ull - 2);
        chk(MAPEX(1) == S_INVP_, "y `-2` tampoco");
        put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
        put64(REQ + 8, 0x20000800ull - 1);
        chk(MAPEX(1) == S_INVP_, "ni media pagina");
        put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
        put64(REQ + 8, 0x00007FFFFFFEFFFFull + 0x1000);
        chk(MAPEX(1) == S_INVP_,
            "ni una direccion por encima del maximo de usuario");

        /* Y UN RANGO VALIDO QUE DE VERDAD ACOTA · daVE COLOCA la vista dentro
         * de [LowestStartingAddress, HighestEndingAddress].  Devolver una
         * direccion FUERA del rango seria peor que fallar: el programa pidio
         * un limite precisamente porque le importa. */
        put64(PB, 0); put64(PS, 0x1000); put64(POF, 0);
        put64(REQ + 8, 0x20001000ull - 1);
        chk(MAPEX(1) == DAVE_STATUS_SUCCESS,
            "un rango valido que acota se coloca dentro del rango");
        chk(get64(PB) + get64(PS) <= 0x20001000ull,
            "la vista no se sale del HighestEndingAddress");
    }

    printf("dave_section_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
