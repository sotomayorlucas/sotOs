/*
 * daVE · prueba de host de la memoria virtual NT · Hito 2.
 *
 * Lo que se ataca:
 *
 *   · RESERVAR y COMPROMETER son dos hechos distintos · fundirlos hace que
 *     VirtualQuery mienta, y un programa que lee MEM_COMMIT donde hay
 *     MEM_RESERVE escribe y se lleva una violacion donde no la esperaba;
 *   · el modelo es una PARTICION · dos regiones que se solapan hacen que la
 *     segunda decida el estado de la primera en silencio;
 *   · MEM_RELEASE exige base exacta y tamaño 0 · aceptar otra cosa deja media
 *     reserva viva con el programa creyendo que la solto entera;
 *   · un hueco se reporta con su TAMAÑO · devolver 0 deja en bucle a quien
 *     recorre el espacio con VirtualQuery;
 *   · W→X se cuenta · es literalmente el final de un unpacker, y el momento
 *     mas informativo de la corrida;
 *   · una llamada sobre OTRO proceso dice NOT_IMPLEMENTED · decir que si sin
 *     escribir nada haria que el analisis reporte una inyeccion que no ocurrio.
 */
#include "../../../dave/vm/vad.h"
#include "../../../dave/nt/io.h"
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
static dave_vm_t           VM;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

#define VLO 0x00100000ull
#define VHI 0x80000000ull

static void reset(void)
{
    memset(gm, 0, sizeof(gm));
    dave_ht_init(&HT);
    dave_vm_init(&VM, VLO, VHI);
    dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.vm = &VM; C.prov = &PROV;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3; C.self_process_id = 0x9001;
    dave_nt_stats_reset();
}

#define PB   ((uint64_t)GBASE + 0x100)   /* *BaseAddress */
#define PS   ((uint64_t)GBASE + 0x110)   /* *RegionSize  */
#define POLD ((uint64_t)GBASE + 0x120)   /* *OldProtect  */
#define MBI  ((uint64_t)GBASE + 0x200)   /* MEMORY_BASIC_INFORMATION */
#define PRL  ((uint64_t)GBASE + 0x300)

static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }

/* ── EL RESPALDO FALSO, QUE LLEVA LA CUENTA PAGINA A PAGINA ──────────────
 *
 * No existia ningun test que tocara `vmback`, y por eso el agujero vivio
 * tanto: NtAllocateVirtualMemory llamaba a `commit` y NtFreeVirtualMemory no
 * llamaba a nada.  El modelo contestaba bien SIEMPRE —decia «libre», y lo
 * estaba— mientras por debajo los frames se quedaban puestos.  El sintoma
 * aparecia a media suite de conformidad, con el cspace agotado y una
 * asercion dentro de vspace.c matando al servidor raiz.
 *
 * Un contador de llamadas no lo habria pillado: una llamada a `decommit` con
 * el rango equivocado cuenta igual que la correcta.  Asi que esto lleva un
 * BITMAP por pagina, que es el hecho que importa — que no quede ninguna
 * puesta al final. */
#define VB_LO   VLO
#define VB_PGS  4096
static uint8_t  vb_page[VB_PGS];      /* 1 = comprometida ahora mismo */
static uint32_t vb_commits, vb_decommits, vb_double_free, vb_out_of_range;

static int vb_idx(uint64_t base, uint64_t n, uint64_t *i0)
{
    if (base < VB_LO) return 0;
    uint64_t i = (base - VB_LO) >> 12;
    if (i + n > VB_PGS) return 0;
    *i0 = i; return 1;
}
static int vb_commit(void *u, uint64_t base, uint64_t n, int prot)
{
    (void)u; (void)prot;
    uint64_t i0;
    if (!vb_idx(base, n, &i0)) { vb_out_of_range++; return -1; }
    for (uint64_t k = 0; k < n; ++k) vb_page[i0 + k] = 1;
    vb_commits++;
    return 0;
}
static int vb_decommit(void *u, uint64_t base, uint64_t n)
{
    (void)u;
    uint64_t i0;
    if (!vb_idx(base, n, &i0)) { vb_out_of_range++; return -1; }
    for (uint64_t k = 0; k < n; ++k) vb_page[i0 + k] = 0;
    vb_decommits++;
    return 0;
}
/* Un respaldo que SIEMPRE dice que no · es el caso del presupuesto agotado. */
static uint32_t vb_refusals;
static int vb_refuse(void *u, uint64_t base, uint64_t n, int prot)
{ (void)u; (void)base; (void)n; (void)prot; vb_refusals++; return -1; }

static int vb_live(void)
{ int n = 0; for (int i = 0; i < VB_PGS; ++i) n += vb_page[i]; return n; }
static void vb_reset(void)
{
    memset(vb_page, 0, sizeof(vb_page));
    vb_commits = vb_decommits = vb_double_free = vb_out_of_range = 0;
    C.vmback.commit = vb_commit;
    C.vmback.decommit = vb_decommit;
    C.vmback.user = 0;
}

static uint32_t nt(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
                   uint64_t a3, uint64_t a4, uint64_t a5)
{
    uint64_t a[6] = { a0, a1, a2, a3, a4, a5 };
    uint64_t out = 0;
    return dave_nt_dispatch(&C, dave_nt_by_name(name)->id, a, &out);
}

/* «Yo mismo» es (HANDLE)-1, NO el cero · el cero era permisividad de daVE y
 * el oraculo la refuto de la peor manera: `NtFreeVirtualMemory(NULL, …)`
 * devolvia EXITO y liberaba de verdad.  Ver el comentario de `is_self`. */
#define SELF DAVE_CURRENT_PROCESS_H
#define DAVE_CURRENT_PROCESS_H ((uint64_t)0xFFFFFFFFFFFFFFFFull)
#define RW   DAVE_PAGE_READWRITE
#define RX   DAVE_PAGE_EXECUTE_READ
#define RWX  DAVE_PAGE_EXECUTE_READWRITE

int main(void)
{
    printf("dave_vmem_unit\n");
    chk(dave_vmem_register() == 14, "se registran las 14 Nt* de memoria");

    grp("1 · RESERVAR NO ES COMPROMETER");
    {
        reset();
        put64(PB, 0); put64(PS, 0x20000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW) == 0,
            "reserva 128 KiB");
        uint64_t b = get64(PB);
        chk(b != 0 && (b % DAVE_VM_GRANULARITY) == 0,
            "la base viene alineada a 64 KiB · granularidad de reserva, no de pagina");
        chk(dave_vm_check(&VM), "el modelo sigue siendo una particion");

        chk(nt("NtQueryVirtualMemory", SELF, b, 0, MBI, 48, PRL) == 0, "consulta");
        chk(get64(MBI) == b, "BaseAddress");
        chk(get64(MBI + 8) == b, "AllocationBase");
        chk(get32(MBI + 32) == DAVE_MEM_RESERVE,
            "State = MEM_RESERVE · NO comprometida");
        chk(get32(MBI + 36) == 0,
            "Protect = 0 · una reserva sin respaldo no tiene proteccion");
        chk(get64(MBI + 24) == 0x20000, "RegionSize");
        chk(get64(PRL) == 48, "ReturnLength = sizeof(MEMORY_BASIC_INFORMATION)");

        /* Y ahora se compromete la MITAD. */
        put64(PB, b); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_COMMIT, RW) == 0,
            "compromete la primera mitad");
        chk(dave_vm_check(&VM), "sigue siendo particion");
        chk(nt("NtQueryVirtualMemory", SELF, b, 0, MBI, 48, PRL) == 0, "consulta");
        chk(get32(MBI + 32) == DAVE_MEM_COMMIT, "la primera mitad esta comprometida");
        chk(get64(MBI + 24) == 0x10000, "y la region llega SOLO hasta ahi");
        chk(nt("NtQueryVirtualMemory", SELF, b + 0x10000, 0, MBI, 48, PRL) == 0,
            "consulta la segunda mitad");
        chk(get32(MBI + 32) == DAVE_MEM_RESERVE, "que sigue solo reservada");
        chk(get64(MBI + 8) == b, "pero con la MISMA AllocationBase · es una reserva");
    }

    grp("2 · un hueco se reporta con su TAMAÑO");
    {
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW);
        uint64_t b = get64(PB);
        chk(nt("NtQueryVirtualMemory", SELF, b + 0x10000, 0, MBI, 48, PRL) == 0,
            "consulta despues de la reserva");
        chk(get32(MBI + 32) == DAVE_MEM_FREE, "MEM_FREE");
        chk(get64(MBI + 24) > 0,
            "y con tamaño > 0 · devolver 0 deja en bucle a quien recorre el "
            "espacio, y eso no se parece en nada a su causa");
        chk(get64(MBI + 24) == VHI - (b + 0x10000), "el hueco llega hasta el final");
        chk(get32(MBI + 36) == DAVE_PAGE_NOACCESS, "y sin acceso");
    }

    grp("3 · MEM_RELEASE exige base exacta y tamaño 0");
    {
        reset();
        put64(PB, 0); put64(PS, 0x20000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        uint64_t b = get64(PB);

        put64(PB, b + 0x1000); put64(PS, 0);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0)
                == DAVE_STATUS_FREE_VM_NOT_AT_BASE,
            "desde el medio no · STATUS_FREE_VM_NOT_AT_BASE");
        /* La asercion que habia aqui —«con tamaño no-cero tampoco»— decia lo
         * CONTRARIO de lo que NT hace, y el oraculo la refuto.  Se mudo al
         * grupo PR, sobre una reserva propia: probarla aqui soltaria una
         * pagina de `b` y las aserciones de abajo miden sobre `b` entero. */

        put64(PB, b); put64(PS, 0);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0) == 0,
            "base exacta y tamaño 0");
        chk(get64(PS) == 0x20000, "y devuelve cuanto libero");
        chk(nt("NtQueryVirtualMemory", SELF, b, 0, MBI, 48, PRL) == 0, "consulta");
        chk(get32(MBI + 32) == DAVE_MEM_FREE, "el espacio quedo libre");
        chk(dave_vm_check(&VM), "particion intacta");
    }
    {
        /* DECOMMIT vuelve a RESERVE · el espacio de direcciones NO se libera. */
        reset();
        put64(PB, 0); put64(PS, 0x20000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        uint64_t b = get64(PB);
        put64(PB, b); put64(PS, 0x1000);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_DECOMMIT, 0, 0) == 0,
            "descompromete una pagina");
        nt("NtQueryVirtualMemory", SELF, b, 0, MBI, 48, PRL);
        chk(get32(MBI + 32) == DAVE_MEM_RESERVE,
            "vuelve a MEM_RESERVE · el espacio SIGUE reservado");
        chk(get32(MBI + 36) == 0, "y pierde la proteccion");
        nt("NtQueryVirtualMemory", SELF, b + 0x1000, 0, MBI, 48, PRL);
        chk(get32(MBI + 32) == DAVE_MEM_COMMIT, "el resto sigue comprometido");
        put64(PB, b); put64(PS, 0);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS,
               DAVE_MEM_RELEASE | DAVE_MEM_DECOMMIT, 0, 0)
                == DAVE_STATUS_INVALID_PARAMETER,
            "y pedir los dos a la vez se rechaza · son operaciones distintas");
    }

    grp("4 · W → X · LA FIRMA DEL UNPACKER");
    {
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        uint64_t b = get64(PB);
        chk(VM.n_wx_transition == 0, "reservar RW no es una transicion");

        put64(PB, b); put64(PS, 0x1000);
        chk(nt("NtProtectVirtualMemory", SELF, PB, PS, RX, POLD, 0) == 0,
            "cambia una pagina a R-X");
        chk(get32(POLD) == RW, "OldProtect = la que habia");
        chk(VM.n_wx_transition == 1,
            "y la transicion W→X queda CONTADA · el final de un unpacker");
        chk(dave_vm_check(&VM), "particion intacta tras partir la region");

        /* Volver a RW no cuenta como W→X. */
        put64(PB, b); put64(PS, 0x1000);
        nt("NtProtectVirtualMemory", SELF, PB, PS, RW, POLD, 0);
        chk(get32(POLD) == RX, "OldProtect de vuelta");
        chk(VM.n_wx_transition == 1, "X→W no es la señal · la señal es al reves");

        /* OldProtect es el de la PRIMERA pagina, aunque el rango tenga varias
         * protecciones distintas · es lo que devuelve NT, y devolver la ultima
         * haria que un programa que restaura la proteccion la restaure mal. */
        put64(PB, b); put64(PS, 0x1000);
        nt("NtProtectVirtualMemory", SELF, PB, PS, RX, POLD, 0);
        chk(get32(POLD) == RW, "la pagina 0 era RW");
        put64(PB, b); put64(PS, 0x2000);       /* ahora las dos: RX y RW */
        chk(nt("NtProtectVirtualMemory", SELF, PB, PS, RW, POLD, 0) == 0,
            "protege un rango con DOS protecciones distintas");
        chk(get32(POLD) == RX,
            "y devuelve la de la PRIMERA pagina · la ultima era RW, y devolver "
            "esa haria que el programa restaure la proteccion equivocada");

        /* Y el grafo lo vio como un evento propio. */
        dave_prov_install(&PROV, 3, 3);
        put64(PB, b); put64(PS, 0x1000);
        nt("NtProtectVirtualMemory", SELF, PB, PS, RWX, POLD, 0);
        dave_prov_event_t evs[64];
        size_t n = dave_prov_drain(&PROV, evs, 64);
        int wx = 0;
        for (size_t i = 0; i < n; ++i)
            if (evs[i].pred == DAVE_PRED_DECEIVED &&
                evs[i].objkind == DAVE_OBJK_ADDRESS) wx++;
        chk(wx >= 1, "el grafo tiene un evento propio para la transicion");
        dave_prov_install(NULL, 0, 0);
    }
    {
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RWX);
        chk(VM.n_rwx_alloc == 1, "pedir RWX de entrada tambien se cuenta");
    }

    grp("5 · protecciones invalidas y rangos sin comprometer");
    {
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE,
               DAVE_PAGE_READWRITE | DAVE_PAGE_EXECUTE)
                == DAVE_STATUS_INVALID_PAGE_PROTECTION,
            "dos protecciones excluyentes a la vez");
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, 0)
                == DAVE_STATUS_INVALID_PAGE_PROTECTION,
            "y cero tampoco vale · NT tiene PAGE_NOACCESS, no 'sin proteccion'");
        chk(dave_vm_prot_valid(DAVE_PAGE_READWRITE | DAVE_PAGE_GUARD),
            "pero un modificador SI se puede combinar");

        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW);
        uint64_t b = get64(PB);
        put64(PB, b); put64(PS, 0x1000);
        chk(nt("NtProtectVirtualMemory", SELF, PB, PS, RX, POLD, 0)
                == DAVE_STATUS_NOT_COMMITTED,
            "proteger lo reservado-y-no-comprometido falla");
        chk(VM.n_wx_transition == 0,
            "y NO cuenta una transicion que no ocurrio");
        put64(PB, VLO - 0x10000); put64(PS, 0x1000);
        chk(nt("NtProtectVirtualMemory", SELF, PB, PS, RX, POLD, 0)
                == DAVE_STATUS_MEMORY_NOT_ALLOCATED,
            "y sobre memoria que no existe, MEMORY_NOT_ALLOCATED");
    }
    {
        /* Una reserva encima de otra choca · si no, la segunda decidiria el
         * estado de la primera en silencio. */
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW);
        uint64_t b = get64(PB);
        put64(PB, b); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW)
                == DAVE_STATUS_CONFLICTING_ADDRESSES,
            "STATUS_CONFLICTING_ADDRESSES");
        chk(dave_vm_check(&VM), "y el modelo no se toco");
    }

    grp("6 · dos reservas seguidas no comparten bloque de 64 KiB");
    {
        reset();
        uint64_t b[4];
        for (int i = 0; i < 4; ++i) {
            put64(PB, 0); put64(PS, 0x1000);   /* una pagina cada una */
            chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
                   DAVE_MEM_RESERVE, RW) == 0, "reserva");
            b[i] = get64(PB);
        }
        int distinct = 1, aligned = 1;
        for (int i = 0; i < 4; ++i) {
            if (b[i] % DAVE_VM_GRANULARITY) aligned = 0;
            for (int j = i + 1; j < 4; ++j)
                if (b[i] == b[j] ||
                    (b[i] / DAVE_VM_GRANULARITY) == (b[j] / DAVE_VM_GRANULARITY))
                    distinct = 0;
        }
        chk(aligned, "todas alineadas a la granularidad");
        chk(distinct,
            "y en bloques DISTINTOS · compartir bloque haria que liberar una "
            "toque la otra");
        chk(dave_vm_check(&VM), "particion intacta");
    }

    grp("7 · leer y escribir memoria · y lo que NO se hace sobre otro proceso");
    {
        reset();
        /* Se copia dentro del espacio simulado · el modelo de VM no controla
         * la memoria real, esto es el camino de transferencia. */
        memset(gm + 0x400, 0x5A, 64);
        put64(PB, 0);
        uint64_t dst = GBASE + 0x500;
        uint64_t a[5] = { SELF, dst, GBASE + 0x400, 64, PRL };
        uint64_t out = 0;
        chk(dave_nt_dispatch(&C, dave_nt_by_name("NtWriteVirtualMemory")->id,
                             a, &out) == 0, "escribe 64 bytes");
        chk(get64(PRL) == 64, "y dice cuantos");
        int same = 1;
        for (int i = 0; i < 64; ++i) if (gm[0x500 + i] != 0x5A) same = 0;
        chk(same, "los bytes llegaron");

        /* Un destino fuera del espacio · copia parcial, y se DICE. */
        uint64_t a2[5] = { SELF, GBASE + GSIZE - 16, GBASE + 0x400, 64, PRL };
        chk(dave_nt_dispatch(&C, dave_nt_by_name("NtWriteVirtualMemory")->id,
                             a2, &out) == DAVE_STATUS_PARTIAL_COPY,
            "una copia que no cabe devuelve STATUS_PARTIAL_COPY");
        chk(get64(PRL) < 64,
            "y el conteo dice hasta donde llego · decir 64 siempre haria que "
            "el programa lea basura creyendo que esta completa");
    }
    {
        reset();
        /* OTRO proceso · la inyeccion clasica. */
        dave_handle_t ph = 0;
        dave_ht_create(&HT, DAVE_OBJ_PROCESS, 1, 0x7777, DAVE_STANDARD_RIGHTS_ALL,
                       0, &ph);
        put64(PB, 0); put64(PS, 0x1000);
        chk(nt("NtAllocateVirtualMemory", ph, PB, 0, PS,
               DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RWX)
                == DAVE_STATUS_NOT_IMPLEMENTED,
            "reservar en OTRO proceso dice NOT_IMPLEMENTED");
        uint64_t a[5] = { ph, GBASE + 0x500, GBASE + 0x400, 16, PRL };
        uint64_t out = 0;
        chk(dave_nt_dispatch(&C, dave_nt_by_name("NtWriteVirtualMemory")->id,
                             a, &out) == DAVE_STATUS_NOT_IMPLEMENTED,
            "y escribir en el, tambien");
        chk(C.n_cross_process == 2,
            "las dos quedan CONTADAS · decir que si sin escribir nada haria "
            "que el analisis reporte una inyeccion que nunca ocurrio");
        chk(VM.n == 0, "y el modelo de memoria no se toco");
    }

    grp("7b · ZeroBits · la direccion tiene que entrar donde el programa pidio");
    {
        /* Semantica tomada del oraculo (virtual.c:139):
         *     ok(((UINT_PTR)addr >> (32 - zero_bits)) == 0, ...) */
        reset();
        for (uint64_t zb = 1; zb <= 8; ++zb) {
            uint64_t b = 0, sz = 0x1000;
            uint32_t st = dave_vm_alloc(&VM, &b, &sz, zb,
                                        DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
            if (st == DAVE_STATUS_NO_MEMORY) continue;   /* respuesta valida */
            chk(st == 0, "reserva con zero_bits");
            chk((b >> (32 - zb)) == 0,
                "y la direccion entra en (32 - zero_bits) bits");
        }
        uint64_t b = 0, sz = 0x1000;
        { uint32_t s = dave_vm_alloc(&VM, &b, &sz, 21, DAVE_MEM_RESERVE, RW);
          chk(s == DAVE_STATUS_NO_MEMORY || s == DAVE_STATUS_INVALID_PARAMETER,
              "con 21 bits en cero no queda nada · NO_MEMORY (o INVALID_PARAMETER "
              "si ya no cabe ni una pagina), no una direccion que no cumple"); }
        chk(dave_vm_check(&VM), "particion intacta");
    }

    grp("7c · lo que ya esta mapeado por fuera SE REGISTRA");
    {
        /* Sin esto, VirtualQuery sobre la propia imagen del proceso devuelve
         * MEM_FREE · no hay proceso real donde eso pase, asi que es una huella
         * enorme.  Y ademas una reserva del sistema podria elegir una
         * direccion que ya esta ocupada. */
        reset();
        /* Dentro del rango que administra ESTE modelo (VLO..VHI) · registrar
         * fuera de el es CONFLICTING_ADDRESSES, que se prueba aparte. */
        uint64_t IMG = 0x40000000ull;
        chk(dave_vm_register(&VM, IMG, 0x3000, RX, DAVE_MEM_IMAGE) == 0,
            "se registra la imagen");
        chk(dave_vm_check(&VM), "particion intacta");
        dave_vm_query_t q;
        chk(dave_vm_query(&VM, IMG + 0x100, &q) == 0, "se consulta");
        chk(q.state == DAVE_MEM_COMMIT, "y sale COMPROMETIDA, no libre");
        chk(q.type == DAVE_MEM_IMAGE, "y de tipo IMAGE");
        chk(q.alloc_base == IMG, "con la AllocationBase correcta");
        chk(dave_vm_register(&VM, IMG + 0x1000, 0x1000, RW, DAVE_MEM_PRIVATE)
                == DAVE_STATUS_CONFLICTING_ADDRESSES,
            "y registrar encima de algo ya registrado choca");
        /* Y una reserva automatica NO puede caer ahi. */
        for (int i = 0; i < 8; ++i) {
            uint64_t b = 0, sz = 0x10000;
            if (dave_vm_alloc(&VM, &b, &sz, 0, DAVE_MEM_RESERVE, RW) != 0) break;
            chk(!(b < IMG + 0x3000 && IMG < b + sz),
                "ninguna reserva automatica pisa la imagen registrada");
        }
    }

    grp("8 · el invariante tiene dientes");
    {
        reset();
        put64(PB, 0); put64(PS, 0x20000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW);
        put64(PB, 0); put64(PS, 0x20000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS, DAVE_MEM_RESERVE, RW);
        chk(VM.n >= 2, "dos regiones");
        chk(dave_vm_check(&VM), "el modelo bueno pasa");

        dave_vm_t q = VM;
        q.r[1].base = q.r[0].base;              /* solape */
        chk(!dave_vm_check(&q), "detecta un SOLAPE");
        q = VM; q.r[0].size = 0;
        chk(!dave_vm_check(&q), "detecta una region vacia");
        q = VM; q.r[0].base += 0x800;           /* desalineada */
        chk(!dave_vm_check(&q), "detecta una base sin alinear a pagina");
        q = VM; q.r[0].protect = DAVE_PAGE_READWRITE;  /* reservada CON proteccion */
        chk(!dave_vm_check(&q),
            "detecta una reserva con proteccion · diria que una pagina sin "
            "respaldo es legible");
        q = VM; q.r[0].state = DAVE_MEM_COMMIT;
        chk(!dave_vm_check(&q),
            "y una comprometida con proteccion invalida");
    }

    grp("R · EL RESPALDO SE DEVUELVE · lo que agotaba el cspace");
    {
        /* R1 · un ciclo completo no deja nada puesto. */
        reset(); vb_reset();
        put64(PB, 0); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
               DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW) == 0, "compromete 64 KiB");
        uint64_t b = get64(PB);
        chk(vb_commits == 1 && vb_live() == 16,
            "el respaldo puso las 16 paginas");

        /* MEM_RELEASE va con tamaño 0 · lo exige el grupo 3.  Es justo el
         * caso interesante: el rango a desmapear NO viene en los argumentos,
         * hay que tomarlo del que `dave_vm_free` reporta de vuelta. */
        put64(PB, b); put64(PS, 0);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0) == 0,
            "y se libera");
        chk(vb_decommits >= 1, "el respaldo SE ENTERA · esta era la llamada que "
            "no existia, y el modelo no notaba la diferencia");
        chk(vb_live() == 0,
            "no queda NI UNA pagina puesta · cada una que sobra es un cslot "
            "que no vuelve, y 8192 de esos matan al servidor raiz");
        chk(vb_out_of_range == 0, "y ningun rango cayo fuera · desmapear de mas "
            "seria peor que no desmapear");

        /* R2 · el bucle que agotaba el cspace · muchas vueltas, cero fuga.
         * Con el defecto puesto esto llega a 1600 paginas vivas. */
        reset(); vb_reset();
        for (int i = 0; i < 100; ++i) {
            put64(PB, 0); put64(PS, 0x10000);
            if (nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
                   DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW) != 0) break;
            uint64_t bb = get64(PB);
            put64(PB, bb); put64(PS, 0);
            nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0);
        }
        chk(vb_commits == 100, "100 vueltas de pedir y soltar");
        chk(vb_live() == 0, "y al final el respaldo esta VACIO · el modelo decia "
            "que si aun cuando por debajo no quedaba nada libre");

        /* R3 · un DECOMMIT parcial devuelve solo su parte.  El backend de
         * sotKernel buscaba una reserva con base EXACTA y, si no coincidia, se iba
         * sin hacer nada y sin decirlo — asi que este es el caso que en la
         * maquina de verdad no devolvia un solo frame. */
        reset(); vb_reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        uint64_t b2 = get64(PB);
        chk(vb_live() == 16, "16 puestas");
        put64(PB, b2 + 0x2000); put64(PS, 0x2000);   /* dos paginas de enmedio */
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_DECOMMIT, 0, 0) == 0,
            "se descompromete un trozo de ENMEDIO");
        chk(vb_live() == 14,
            "y bajan exactamente 2 · ni 0 (la fuga) ni 16 (desmapear de mas)");

        /* R4 · una llamada que el modelo RECHAZA no toca el respaldo.
         * Al reves seria peor que la fuga: frames quitados debajo de un rango
         * que el modelo sigue dando por comprometido. */
        reset(); vb_reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        uint64_t b3 = get64(PB);
        uint32_t d0 = vb_decommits;
        /* Con TAMAÑO, y no con 0: un rechazo con tamaño 0 deja el rango a
         * desmapear vacio, asi que el test pasaria aunque la llamada al
         * respaldo se hiciera igual.  Lo dijo la prueba de mutacion — el
         * mutante «descompromete aunque el modelo rechace» sobrevivia. */
        /* ── Y ESTA TAMBIEN · el rechazo que ya no lo es ─────────────────
         *
         * Pedia que `MEM_RELEASE` con base a media reserva y tamaño se
         * rechazara.  Con la liberacion parcial implementada eso es una
         * operacion VALIDA, asi que lo que hay que comprobar es lo otro: que
         * el respaldo se entere.  Un trozo soltado en el modelo y con los
         * frames puestos es la separacion de siempre, solo que del lado que
         * agota cslots sin fallar nunca.
         *
         * Se pide un rango QUE NO ENTRA, que sigue siendo un rechazo, y sobre
         * el se comprueba que el respaldo no se toco. */
        put64(PB, b3 + 0x1000); put64(PS, 0x40000);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0) != 0,
            "un trozo que NO entra en la reserva se rechaza");
        chk(vb_decommits == d0 && vb_live() == 16,
            "y el respaldo NO se toco · quitar frames bajo un rango que el "
            "modelo da por vivo es peor que dejarlos puestos");

        /* Y uno que SI entra se suelta, y el respaldo se entera. */
        put64(PB, b3 + 0x1000); put64(PS, 0x2000);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0) == 0,
            "uno que si entra se suelta");
        chk(vb_decommits > d0,
            "y el respaldo SI se toco · el modelo y el vspace contandose lo "
            "mismo, que es lo unico que impide el agotamiento silencioso");

        /* R5 · el rango que `dave_vm_free` reporta viene SIEMPRE alineado a
         * pagina.  Se fija aqui porque de ello depende que el redondeo de
         * vmem.c no tenga nada que redondear: el mutante que lo cambia por
         * redondeo a la baja sobrevive, y sobrevive CON RAZON.  Si algun dia
         * esta asercion cae, ese redondeo pasa a importar. */
        reset(); vb_reset();
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        uint64_t b4 = get64(PB);
        put64(PB, b4 + 0x1000); put64(PS, 0x800);   /* tamaño a media pagina */
        nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_DECOMMIT, 0, 0);
        chk((get64(PB) & 0xFFF) == 0 && (get64(PS) & 0xFFF) == 0,
            "base y tamaño devueltos alineados a pagina · el modelo redondea "
            "antes, asi que el respaldo nunca ve un rango a medias");
        C.vmback.commit = 0; C.vmback.decommit = 0;
    }

    grp("R6 · si el RESPALDO dice que no, el modelo no se queda la region");
    {
        /* Ocho reintentos, ocho regiones comprometidas en el VAD sin una sola
         * pagina detras.  El programa recibe el fallo y VirtualQuery le sigue
         * diciendo que esos trozos son suyos — memoria que no puede usar y
         * que tampoco puede liberar, porque nunca supo que existia. */
        reset(); vb_reset();
        C.vmback.commit = vb_refuse;
        int n0 = VM.n;
        put64(PB, 0); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
               DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW)
            == DAVE_STATUS_INSUFFICIENT_RESOURCES,
            "la peticion falla · el respaldo no tenia con que");
        chk(vb_refusals >= 1, "y el respaldo llego a verla");
        chk(VM.n == n0,
            "el modelo quedo COMO ESTABA · ni una region comprometida sin "
            "paginas detras");
        chk(dave_vm_check(&VM), "y sigue siendo una particion");

        /* Con dientes: que el hueco siga LIBRE de verdad, no solo que el
         * numero de regiones cuadre.  Una region fantasma de las de antes
         * hace que esta consulta conteste MEM_COMMIT. */
        reset(); vb_reset();
        C.vmback.commit = vb_refuse;
        put64(PB, 0); put64(PS, 0x10000);
        nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
           DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW);
        chk(nt("NtQueryVirtualMemory", SELF, VLO + 0x10000, 0, MBI, 48, PRL) == 0,
            "se puede consultar la zona");
        chk(get32(MBI + 32) == DAVE_MEM_FREE,
            "y dice LIBRE · con la region fantasma decia comprometida");
        C.vmback.commit = 0; C.vmback.decommit = 0;
    }

    grp("M · MemoryMappedFilenameInformation · atribuir una direccion a su modulo");
    {
        /* Es lo que hace falta para decir a QUE modulo cae una direccion.
         * Suelta dice poco; con el modulo dice todo — un hilo que arranca
         * fuera de todos ellos es la firma de una inyeccion. */
        reset();
        C.mod[0].base = VLO; C.mod[0].size = 0x10000; C.mod[0].name = "prueba.exe";
        C.n_mod = 1;

        /* Una direccion DENTRO del modulo, no su base · el oraculo consulta
         * `module + 1234` (info.c:3062). */
        chk(nt("NtQueryVirtualMemory", SELF, VLO + 1234, 2, MBI, 4096, PRL) == 0,
            "una direccion de enmedio del modulo contesta");
        chk(get64(MBI + 8) == MBI + 16,
            "Buffer apunta justo detras de la UNICODE_STRING");
        { uint16_t len = (uint16_t)get32(MBI), maxl = (uint16_t)(get32(MBI) >> 16);
          chk(len != 0 && maxl == len + 2,
              "MaximumLength = Length + el NUL · el oraculo lo comprueba");
          chk(get64(PRL) == 16u + maxl,
              "ReturnLength = la estructura + MaximumLength"); }

        /* Y son OCHO bytes · NtQueryVirtualMemory declara SIZE_T*, al reves
         * que las Nt*Query*Information.  Aqui escribir 4 dejaria la mitad
         * alta con lo que hubiera. */
        put64(PRL, 0xAAAAAAAAAAAAAAAAull);
        nt("NtQueryVirtualMemory", SELF, VLO, 2, MBI, 4096, PRL);
        chk((get64(PRL) >> 32) == 0,
            "los 8 bytes se escriben enteros · SIZE_T*, no PULONG");

        /* Si no cabe: BUFFER_OVERFLOW, y la estructura SIN TOCAR. */
        reset();
        C.mod[0].base = VLO; C.mod[0].size = 0x10000; C.mod[0].name = "prueba.exe";
        C.n_mod = 1;
        memset(gm + (MBI - GBASE), 0xCC, 64);
        chk(nt("NtQueryVirtualMemory", SELF, VLO, 2, MBI, 16 + 16, PRL)
            == 0x80000005u,
            "no cabe: BUFFER_OVERFLOW · no INFO_LENGTH_MISMATCH · son errores "
            "distintos porque dicen cosas distintas");
        chk((uint16_t)get32(MBI) == 0xCCCC,
            "y la estructura queda SIN TOCAR · el test comprueba que su veneno "
            "siga ahi");
        chk(get64(PRL) > 16, "pero el largo SI viene");

        /* Una direccion sin modulo no es un error de largo. */
        chk(nt("NtQueryVirtualMemory", SELF, VLO + 0x900000, 2, MBI, 4096, PRL)
            == 0xC0000141u,
            "sin modulo ahi: INVALID_ADDRESS · decir que el buffer esta mal "
            "mandaria al programa a reintentar con uno mas grande para siempre");
    }

    {
        size_t cov[4];
        dave_nt_coverage(cov);
        printf("      cobertura · sin soporte=%zu stub=%zu parcial=%zu impl=%zu\n",
               cov[0], cov[1], cov[2], cov[3]);
    }
    grp("EX · NtAllocateVirtualMemoryEx · la MISMA llamada, otro marco");
    {
        /* Contra `NtAllocateVirtualMemory` se fue `ZeroBits` (el argumento 3)
         * y llegaron `ExtendedParameters` y `ParameterCount` al final.  Sin
         * parametros extendidos ES la otra llamada, y delegar no es un atajo:
         * es reconocer que son la misma operacion.  Dos implementaciones
         * serian dos registros del mismo hecho.
         *
         * Lo encontro el oraculo de la peor manera: devolvia NOT_IMPLEMENTED,
         * el test se quedaba con el puntero de la reserva ANTERIOR —que
         * acababa de liberar— y el `memset` de la linea siguiente faultaba
         * sobre memoria ya devuelta.  `virtual.c` moria ahi. */
        reset();
        uint64_t out = 0;
        uint16_t id = dave_nt_by_name("NtAllocateVirtualMemoryEx")->id;

        /* handle NULL · INVALID_HANDLE, y ANTES de mirar los extendidos ·
         * «ese proceso no existe» y «eso no lo se hacer» son dos respuestas
         * sobre dos preguntas distintas. */
        { uint64_t a[7] = { 0, PB, PS, DAVE_MEM_RESERVE | DAVE_MEM_COMMIT,
                            RW, 0, 0 };
          chk(dave_nt_dispatch(&C, id, a, &out) == DAVE_STATUS_INVALID_HANDLE,
              "con handle NULL: INVALID_HANDLE"); }

        /* Sin extendidos · reserva y confirma, igual que la otra. */
        put64(PB, 0); put64(PS, 0x2000);
        { uint64_t a[7] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RWX, 0, 0 };
          uint32_t s_ = dave_nt_dispatch(&C, id, a, &out);
          printf("      (RWX st=0x%08x)\n", s_);
          chk(s_ == 0,
              "sin parametros extendidos: reserva y confirma"); }
        chk(get64(PB) != 0, "y devuelve una base");

        /* CON extendidos que NO se modelan · NOT_IMPLEMENTED.
         *
         * Sirven para pedir un nodo NUMA, una particion de memoria o banderas
         * de atributo.  Atender la llamada IGNORANDOLOS devolveria memoria
         * que no cumple lo que el programa pidio, y el programa seguiria
         * creyendo que si — la definicion del stub silencioso.
         *
         * El RANGO OBLIGATORIO si se modela ahora (ver `dave_vm_alloc_in`), y
         * tiene su propio grupo mas abajo.  Aqui se pasa el tipo 0, que no es
         * ninguno. */
        /* CON un tipo que NO es ninguno (0) · INVALID_PARAMETER, no «no lo se».
         *
         * Un tipo invalido es un parametro mal formado, y el oraculo lo mide
         * (virtual.c:729).  Los tipos que SI existen pero no se modelan (NUMA,
         * particion) siguen dando NOT_IMPLEMENTED — eso es «no lo se hacer»,
         * que es otra respuesta. */
        put64(PB, 0); put64(PS, 0x2000);
        { uint64_t a[7] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW, PB, 1 };
          chk(dave_nt_dispatch(&C, id, a, &out) == DAVE_STATUS_INVALID_PARAMETER,
              "con un tipo invalido (0): INVALID_PARAMETER, no un exito"); }
    }

    grp("PH · PLACEHOLDERS · reservar ahora, ocupar despues");
    {
        /* Es como los asignadores modernos piden espacio de direcciones: se
         * aparta un bloque con `MEM_RESERVE_PLACEHOLDER`, se va ocupando con
         * `MEM_REPLACE_PLACEHOLDER`, y se devuelve a hueco con
         * `MEM_PRESERVE_PLACEHOLDER`.
         *
         * NO es «reservado» a secas, y por eso hace falta el bit: sobre una
         * reserva NORMAL, reemplazar tiene que fallar.  Sin distinguirlas
         * daVE dejaria ocupar cualquier reserva ajena — justo la confusion
         * que el mecanismo existe para evitar. */
        #define PH_RES  DAVE_MEM_RESERVE_PLACEHOLDER
        #define PH_REP  DAVE_MEM_REPLACE_PLACEHOLDER
        #define PH_PRE  DAVE_MEM_PRESERVE_PLACEHOLDER
        #define NOACC   DAVE_PAGE_NOACCESS
        #define S_CONFL DAVE_STATUS_CONFLICTING_ADDRESSES
        #define S_INVP  DAVE_STATUS_INVALID_PARAMETER
        reset();
        uint16_t id = dave_nt_by_name("NtAllocateVirtualMemoryEx")->id;
        uint64_t out = 0;
        #define EXALLOC(ty, pr) ({ uint64_t a_[7] = { DAVE_CURRENT_PROCESS, PB, PS, \
                                                      (ty), (pr), 0, 0 }; \
                                   dave_nt_dispatch(&C, id, a_, &out); })

        /* UN PLACEHOLDER NACE SIN ACCESO · pedirlo con otra proteccion es
         * pedir dos cosas a la vez. */
        put64(PB, 0); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE | PH_RES, RW) == S_INVP,
            "un placeholder con PAGE_READWRITE: INVALID_PARAMETER · es un "
            "hueco apartado, no memoria");

        put64(PB, 0); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE | PH_RES, NOACC) == 0,
            "con PAGE_NOACCESS: se crea");
        uint64_t ph = get64(PB);
        chk(ph != 0, "y devuelve su direccion");

        /* Se VE como una reserva normal · el bit es estado del modelo, no del
         * ABI: `VirtualQuery` dice lo que Windows dice. */
        { uint64_t a[6] = { DAVE_CURRENT_PROCESS, ph, 0, MBI, 48, PRL };
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryVirtualMemory")->id,
                               a, &out) == 0, "se consulta"); }
        chk(get32(MBI + 16) == NOACC,
            "AllocationProtect = PAGE_NOACCESS");
        chk(get32(MBI + 32) == DAVE_MEM_RESERVE,
            "State = MEM_RESERVE · un placeholder NO se anuncia como tal, "
            "porque Windows tampoco lo hace");

        /* REEMPLAZARLO · coincidencia EXACTA. */
        put64(PB, ph); put64(PS, 0x1000);
        chk(EXALLOC(DAVE_MEM_RESERVE | PH_REP, RW) == S_CONFL,
            "reemplazar MEDIA region: CONFLICTING_ADDRESSES · partirla pide "
            "`MEM_SPLIT_PLACEHOLDER`, que es otra operacion");

        put64(PB, ph); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE | DAVE_MEM_COMMIT | PH_REP, RW) == 0,
            "reemplazarla ENTERA: se ocupa");
        { uint64_t a[6] = { DAVE_CURRENT_PROCESS, ph, 0, MBI, 48, PRL };
          (void)dave_nt_dispatch(&C, dave_nt_by_name("NtQueryVirtualMemory")->id,
                                 a, &out); }
        chk(get32(MBI + 32) == DAVE_MEM_COMMIT, "y ahora esta COMPROMETIDA");
        chk(get32(MBI + 36) == RW, "con la proteccion que se pidio");

        /* SOBRE UNA RESERVA NORMAL, REEMPLAZAR FALLA · es el punto del bit. */
        put64(PB, 0); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE, RW) == 0, "hay una reserva NORMAL");
        uint64_t nor = get64(PB);
        put64(PB, nor); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE | PH_REP, RW) == S_CONFL,
            "reemplazarla: CONFLICTING_ADDRESSES · sin el bit, daVE dejaria "
            "ocupar cualquier reserva ajena");

        /* LAS DOS BANDERAS EXIGEN `MEM_RESERVE` · sin el son una
         * contradiccion, y NT lo dice en vez de elegir. */
        put64(PB, 0); put64(PS, 0x10000);
        chk(EXALLOC(PH_REP, RW) == S_INVP,
            "REPLACE sin RESERVE: INVALID_PARAMETER");
        chk(EXALLOC(DAVE_MEM_COMMIT | PH_REP, RW) == S_INVP,
            "y COMMIT|REPLACE tampoco alcanza");

        /* LIBERAR PRESERVANDO · vuelve a hueco, y el `size` SI cuenta.
         * Un MEM_RELEASE normal exige tamaño CERO porque suelta la reserva
         * entera; este dice QUE PARTE vuelve a ser hueco.  Dos reglas de
         * tamaño opuestas bajo la misma bandera. */
        put64(PB, ph); put64(PS, 0x10000);
        { uint64_t a[4] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RELEASE | PH_PRE };
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtFreeVirtualMemory")->id,
                               a, &out) == 0,
              "se libera preservando el hueco"); }
        { uint64_t a[6] = { DAVE_CURRENT_PROCESS, ph, 0, MBI, 48, PRL };
          (void)dave_nt_dispatch(&C, dave_nt_by_name("NtQueryVirtualMemory")->id,
                                 a, &out); }
        chk(get32(MBI + 32) == DAVE_MEM_RESERVE,
            "y vuelve a estar solo RESERVADA · el sitio NO se devolvio");
        chk(get32(MBI + 16) == NOACC,
            "y sin acceso otra vez · es un hueco, como al principio");

        /* Y se puede volver a ocupar · que es para lo que existe todo esto. */
        put64(PB, ph); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE | DAVE_MEM_COMMIT | PH_REP, RX) == 0,
            "y se vuelve a ocupar, con OTRA proteccion");

        /* CARVE · `MEM_RELEASE|PRESERVE` sobre un HUECO libre aparta un
         * placeholder NUEVO (virtual.c:562) · el inverso del COALESCE. */
        put64(PB, 0); put64(PS, 0x10000);
        chk(EXALLOC(DAVE_MEM_RESERVE, RW) == 0, "una reserva normal para el carve");
        uint64_t car = get64(PB);
        put64(PB, car); put64(PS, 0x10000);
        { uint64_t a[4] = { DAVE_CURRENT_PROCESS, PB, PS, DAVE_MEM_RELEASE };
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtFreeVirtualMemory")->id,
                               a, &out) == 0,
              "se libera entera · queda un hueco"); }
        put64(PB, car); put64(PS, 0x4000);
        { uint64_t a[4] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RELEASE | PH_PRE };
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtFreeVirtualMemory")->id,
                               a, &out) == 0,
              "PRESERVE sobre el hueco aparta un placeholder (carve)"); }
        chk(get64(PB) == car, "la base no se movio");
        chk(get64(PS) == 0x4000, "y el tamaño es el pedido");
        { uint64_t a[6] = { DAVE_CURRENT_PROCESS, car, 0, MBI, 48, PRL };
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryVirtualMemory")->id,
                               a, &out) == 0, "se consulta"); }
        chk(get32(MBI + 32) == DAVE_MEM_RESERVE,
            "el hueco quedo RESERVADO · es un placeholder");
        chk(get32(MBI + 16) == NOACC, "y sin acceso · hueco apartado, no memoria");
    }

    grp("PR · MEM_RELEASE CON TAMAÑO · suelta un TROZO, no la reserva");
    {
        /* ── UNA ASERCION DE ESTE ARCHIVO DECIA LO CONTRARIO ──────────────
         *
         * Afirmaba que `MEM_RELEASE` con tamaño distinto de cero se rechaza
         * «porque dejaria media reserva viva».  El razonamiento era
         * defendible y el hecho es otro: con tamaño, NT suelta ESE TROZO.
         * Son dos operaciones bajo una bandera y el tamaño las distingue.
         *
         * Lo dijo `virtual.c:2233` — `base+0x1001` con `0xfff` devuelve EXITO
         * y despues comprueba que salieron `base+0x1000` y `0x1000`.  Mientras
         * daVE lo rechazaba, un programa que suelta parte de su espacio se
         * encontraba con que no puede, y seguia creyendo que esa parte era
         * suya. */
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
               DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW) == 0, "una reserva de 64 KiB");
        uint64_t b = get64(PB);

        /* EL ORDEN ES EL DEL ORACULO · el caso que NO entra va PRIMERO,
         * sobre la reserva intacta.  Probarlo despues del que si entra mide
         * otra cosa: la pagina ya no esta, y la respuesta pasa a ser
         * MEMORY_NOT_ALLOCATED — correcta, pero sobre otra pregunta. */
        put64(PB, b + 0x1001); put64(PS, 0xffff);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0)
                == DAVE_STATUS_UNABLE_TO_FREE_VM,
            "un trozo que se pasa de la reserva: UNABLE_TO_FREE_VM · "
            "`base+0x1001` con `0xffff` sube a `0x10000` desde `base+0x1000`, "
            "o sea un byte mas alla del final");
        chk(get64(PB) == b + 0x1001 && get64(PS) == 0xffff,
            "y los argumentos del llamador quedan COMO ESTABAN · escribir el "
            "rango redondeado sobre un fallo haria que el programa crea que "
            "solto algo");

        /* EL REDONDEO ES ASIMETRICO · la base BAJA a pagina y el tamaño SUBE. */
        put64(PB, b + 0x1001); put64(PS, 0xfff);
        chk(nt("NtFreeVirtualMemory", SELF, PB, PS, DAVE_MEM_RELEASE, 0, 0) == 0,
            "soltar `base+0x1001` de `0xfff`: EXITO");
        chk(get64(PB) == b + 0x1000, "la base BAJO a pagina");
        chk(get64(PS) == 0x1000, "y el tamaño SUBIO a pagina");

        chk(nt("NtQueryVirtualMemory", SELF, b + 0x1000, 0, MBI, 48, PRL) == 0,
            "se consulta el trozo");
        chk(get32(MBI + 32) == DAVE_MEM_FREE, "quedo LIBRE");
        chk(nt("NtQueryVirtualMemory", SELF, b + 0x2000, 0, MBI, 48, PRL) == 0,
            "y la pagina de al lado");
        chk(get32(MBI + 32) == DAVE_MEM_COMMIT,
            "sigue comprometida · se solto un trozo, no la reserva");
    }

    grp("H0 · EL CERO NO ES «YO MISMO» · y aqui no cuesta un informe, cuesta memoria");
    {
        /* daVE aceptaba el ProcessHandle NULL como «yo mismo».  Era
         * permisividad, y el oraculo la refuto de la peor manera:
         *
         *     NtFreeVirtualMemory(NULL, &addr1, &size, MEM_RELEASE)
         *         → esperaba INVALID_HANDLE · daVE devolvia 00000000
         *
         * O sea que LIBERABA DE VERDAD.  El programa creia que la llamada
         * habia fallado —porque en Windows falla— y seguia usando un puntero
         * que daVE acababa de soltar.  Sesenta lineas de `virtual.c` midiendo
         * sobre memoria que ya no existia.
         *
         * Es el mismo defecto que `info.c` ya pago del otro lado.  Alla
         * producia una respuesta equivocada; aca destruye. */
        reset();
        put64(PB, 0); put64(PS, 0x10000);
        chk(nt("NtAllocateVirtualMemory", SELF, PB, 0, PS,
               DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, RW) == 0, "hay una reserva");
        uint64_t b = get64(PB);

        put64(PB, b); put64(PS, 0);
        chk(nt("NtFreeVirtualMemory", 0 /*NULL*/, PB, PS, DAVE_MEM_RELEASE, 0, 0)
                != 0, "liberar con handle NULL NO devuelve exito");
        chk(nt("NtQueryVirtualMemory", SELF, b, 0, MBI, 48, PRL) == 0, "consulta");
        chk(get32(MBI + 32) != DAVE_MEM_FREE,
            "y LA MEMORIA SIGUE AHI · es lo unico que importa de este grupo: "
            "el estado tiene que sobrevivir a la llamada que fallo");

        /* Y reservar con handle NULL tampoco · la misma regla en el otro
         * sentido, para que no quede arreglada solo donde dolio. */
        put64(PB, 0); put64(PS, 0x1000);
        chk(nt("NtAllocateVirtualMemory", 0 /*NULL*/, PB, 0, PS,
               DAVE_MEM_RESERVE, RW) != 0,
            "y reservar con handle NULL tampoco");
    }

    grp("AR · LA VENTANA DE DIRECCIONES · se honra, no se rechaza");
    {
        reset();
        uint16_t id = dave_nt_by_name("NtAllocateVirtualMemoryEx")->id;
        uint64_t out = 0;

        /* `MEM_EXTENDED_PARAMETER` · tipo(8) valor(8).  El valor es el
         * PUNTERO a `MEM_ADDRESS_REQUIREMENTS` = { lo, hi, alineacion }. */
        #define EXT ((uint64_t)GBASE + 0x800)
        #define REQ ((uint64_t)GBASE + 0x820)
        put64(EXT + 0, 1 /*MemExtendedParameterAddressRequirements*/);
        put64(EXT + 8, REQ);

        /* `hi` es el ULTIMO BYTE UTILIZABLE · un `n*PAGINA` se rechaza y un
         * `n*PAGINA - 1` se acepta.  Confundirlos corre el limite una pagina
         * entera. */
        put64(REQ + 0, 0);
        put64(REQ + 8, 0x30000000ull);        /* multiplo de pagina · MAL */
        put64(REQ + 16, 0);
        put64(PB, 0); put64(PS, 0x1000);
        { uint64_t a[7] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RESERVE, RW, EXT, 1 };
          chk(dave_nt_dispatch(&C, id, a, &out) == 0xC000000Du,
              "un tope que NO termina en `...FFF` es INVALID_PARAMETER"); }

        put64(REQ + 8, 0x30000000ull - 1);    /* el ultimo byte · BIEN */
        put64(PB, 0); put64(PS, 0x1000);
        { uint64_t a[7] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RESERVE, RW, EXT, 1 };
          chk(dave_nt_dispatch(&C, id, a, &out) == 0,
              "y con el tope correcto, se reserva"); }
        { uint64_t b = get64(PB);
          chk(b != 0 && b + 0x1000 <= 0x30000000ull,
              "…y la direccion CAE DENTRO de la ventana · devolver una fuera "
              "seria peor que fallar: el programa pidio un limite justo "
              "porque le importa"); }

        /* Un rango MAS CHICO que lo pedido es una peticion que se contradice
         * a si misma · otra cosa que «no hay hueco». */
        put64(REQ + 0, 0x40000000ull);
        put64(REQ + 8, 0x40001000ull - 1);    /* una sola pagina de ventana */
        put64(PB, 0); put64(PS, 0x10000);     /* y se piden dieciseis */
        { uint64_t a[7] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RESERVE, RW, EXT, 1 };
          chk(dave_nt_dispatch(&C, id, a, &out) == 0xC000000Du,
              "un rango mas chico que lo pedido es INVALID_PARAMETER · no "
              "«no hay hueco»: quien reintente con otro rango tiene que saber "
              "si vale la pena"); }

        /* Y un tipo de parametro que no se modela NO se salta en silencio. */
        put64(EXT + 0, 2 /*MemExtendedParameterNumaNode*/);
        put64(PB, 0); put64(PS, 0x1000);
        { uint64_t a[7] = { DAVE_CURRENT_PROCESS, PB, PS,
                            DAVE_MEM_RESERVE, RW, EXT, 1 };
          chk(dave_nt_dispatch(&C, id, a, &out) == DAVE_STATUS_NOT_IMPLEMENTED,
              "un parametro extendido que NO se modela se DICE · seguir "
              "adelante devolveria memoria que no cumple lo pedido"); }
    }


    grp("UNA IMAGEN SON MUCHAS REGIONES · y la asignacion es una sola");
    {
        reset();
        /* Un modulo mapeado tiene una seccion por proteccion —cabeceras de
         * solo lectura, codigo ejecutable, datos escribibles— y TODAS
         * pertenecen a la misma asignacion.  `VirtualQuery` cuenta las dos
         * cosas por separado:
         *
         *   AllocationBase / AllocationProtect · de la IMAGEN entera
         *   BaseAddress    / Protect           · de ESTA pagina
         *
         * Registrarla como UNA region con EXECUTE_READ en todo decia dos
         * mentiras a la vez: que las cabeceras son ejecutables y que el
         * modulo se mapeo con una proteccion que ningun cargador usa.  La
         * primera es la cara: un analisis que busque paginas ejecutables
         * inesperadas —la señal de un desempacado— las encuentra todas, o sea
         * ninguna. */
        const uint64_t IB = VLO + 0x10000;
        chk(dave_vm_register_run(&VM, IB, DAVE_PAGE_EXECUTE_WRITECOPY,
                                 IB, 0x1000, DAVE_PAGE_READONLY,
                                 DAVE_MEM_IMAGE) == 0, "las cabeceras");
        chk(dave_vm_register_run(&VM, IB, DAVE_PAGE_EXECUTE_WRITECOPY,
                                 IB + 0x1000, 0x2000, DAVE_PAGE_EXECUTE_READ,
                                 DAVE_MEM_IMAGE) == 0, "el codigo");
        chk(dave_vm_register_run(&VM, IB, DAVE_PAGE_EXECUTE_WRITECOPY,
                                 IB + 0x3000, 0x1000, DAVE_PAGE_READWRITE,
                                 DAVE_MEM_IMAGE) == 0, "los datos");

        dave_vm_query_t q;
        chk(dave_vm_query(&VM, IB, &q) == 0 && q.protect == DAVE_PAGE_READONLY,
            "las cabeceras son de SOLO LECTURA");
        chk(q.alloc_base == IB && q.alloc_protect == DAVE_PAGE_EXECUTE_WRITECOPY,
            "y su asignacion es la imagen, con la proteccion del cargador");
        chk(q.size == 0x1000,
            "y la region NO se pego con la de al lado · tienen protecciones "
            "distintas, y pegarlas devolveria una sola con la de una de las "
            "dos");

        chk(dave_vm_query(&VM, IB + 0x1000, &q) == 0 &&
            q.protect == DAVE_PAGE_EXECUTE_READ, "el codigo es EJECUTABLE");
        chk(q.alloc_base == IB,
            "pero su asignacion sigue siendo la MISMA imagen · es lo que "
            "permite decir «esta pagina ejecutable pertenece a tal modulo» en "
            "vez de «hay codigo suelto aca»");
        chk(q.size == 0x2000, "y mide las dos paginas de la seccion");

        chk(dave_vm_query(&VM, IB + 0x3000, &q) == 0 &&
            q.protect == DAVE_PAGE_READWRITE, "los datos son ESCRIBIBLES");
        chk(q.alloc_base == IB && q.type == DAVE_MEM_IMAGE,
            "y tambien son de la imagen · no memoria privada suelta");
    }

    printf("dave_vmem_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
