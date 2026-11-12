/*
 * daVE · prueba de host de los objetos de sincronizacion · Hito 2.
 *
 * Lo que se ataca son las propiedades que, rotas, NO fallan aqui: fallan
 * dentro del programa invitado, mucho despues, con forma de "se cuelga a
 * veces".
 *
 *   · un WaitAll que no se puede satisfacer no puede consumir NADA · si
 *     consume tres de cinco, esas tres adquisiciones no vuelven y el proceso
 *     queda esperando un estado que el mismo destruyo;
 *   · el estado señalado de un semaforo o un mutant se DERIVA · una segunda
 *     copia se separa de la primera y el objeto empieza a mentir sobre si;
 *   · un mutex con nombre que ya existe devuelve el MISMO objeto · es como una
 *     muestra sabe que ya hay otra copia suya en la maquina, y crear dos la
 *     haria duplicarse, mostrando un comportamiento que en una maquina real no
 *     ocurre;
 *   · un mutant cuyo dueño murio queda ABANDONADO, no bloqueado para siempre.
 */
#include "../../../dave/nt/object.h"
#include "../../../dave/nt/io.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

/* ── memoria simulada ─────────────────────────────────────────────────────*/
#define GBASE 0x300000u
#define GSIZE 8192u
static uint8_t gm[GSIZE];
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_handle_table_t HT;
static dave_nt_objstore_t  OS;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

static void reset(uint64_t tid)
{
    memset(gm, 0, sizeof(gm));
    dave_ht_init(&HT);
    dave_objs_init(&OS);
    dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.objs = &OS; C.prov = &PROV;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 5; C.tid = (uint32_t)tid;
    dave_nt_stats_reset();
}

/* Fabrica un OBJECT_ATTRIBUTES con nombre en `gm`.  Layout verificado contra
 * um/winternl.h: OBJECT_ATTRIBUTES.ObjectName en +16, UNICODE_STRING.Buffer
 * en +8, Length en BYTES. */
#define OA_AT   ((uint64_t)GBASE + 0x100)
#define US_AT   ((uint64_t)GBASE + 0x200)
#define NAME_AT ((uint64_t)GBASE + 0x300)
static uint64_t mk_oa(const char *name)
{
    if (!name) return 0;
    size_t n = strlen(name);
    /* ENVENENADO DESPUES DEL NOMBRE.  Con ceros, leer de mas es invisible: los
     * caracteres sobrantes son NUL y el nombre "sigue coincidiendo".  Es el
     * mismo agujero que el relleno a cero de FileAlignment abrio en la prueba
     * del parser · aqui destapa confundir `Length` (en BYTES) con caracteres. */
    for (size_t i = 0; i < 64; ++i) {
        uint16_t x = 'X';
        memcpy(gm + (NAME_AT - GBASE) + (n + i) * 2, &x, 2);
    }
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(unsigned char)name[i];
        memcpy(gm + (NAME_AT - GBASE) + i * 2, &wc, 2);
    }
    uint16_t len = (uint16_t)(n * 2), maxl = (uint16_t)(n * 2 + 2);
    uint64_t buf = NAME_AT;
    memcpy(gm + (US_AT - GBASE) + 0, &len, 2);
    memcpy(gm + (US_AT - GBASE) + 2, &maxl, 2);
    memcpy(gm + (US_AT - GBASE) + 8, &buf, 8);
    uint64_t us = US_AT;
    memset(gm + (OA_AT - GBASE), 0, 48);
    /* `Length` = sizeof(OBJECT_ATTRIBUTES) · NT LO COMPRUEBA y un valor
     * distinto es INVALID_PARAMETER.  Este arnes lo dejaba en cero y pasaba,
     * porque el lector de daVE tampoco lo miraba: DOS sitios de acuerdo en
     * ignorar la misma regla, que es como un arnes deja de ser oraculo.  Lo
     * destapo om.c del oraculo de Wine, que recorre los 97 valores. */
    uint32_t oalen = 48;
    memcpy(gm + (OA_AT - GBASE) + 0, &oalen, 4);
    memcpy(gm + (OA_AT - GBASE) + 16, &us, 8);
    return OA_AT;
}

#define HOUT ((uint64_t)GBASE + 0x400)
#define PREV ((uint64_t)GBASE + 0x420)

#define BUF  ((uint64_t)GBASE + 0x4A0)   /* donde cae la estructura */

static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }
#define TMO  ((uint64_t)GBASE + 0x440)
#define HARR ((uint64_t)GBASE + 0x460)

static uint32_t call(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4)
{
    uint64_t a[5] = { a0, a1, a2, a3, a4 };
    uint64_t out = 0;
    return dave_nt_dispatch(&C, dave_nt_by_name(name)->id, a, &out);
}
static dave_handle_t hout(void)
{ dave_handle_t h; memcpy(&h, gm + (HOUT - GBASE), 4); return h; }
static int32_t prev(void)
{ int32_t v; memcpy(&v, gm + (PREV - GBASE), 4); return v; }
static void set_timeout(int64_t v)
{ memcpy(gm + (TMO - GBASE), &v, 8); }
static void set_harr(int i, dave_handle_t h)
{ uint64_t v = h; memcpy(gm + (HARR - GBASE) + i * 8, &v, 8); }

#define ALL_ACCESS  (DAVE_STANDARD_RIGHTS_ALL | 0x3u)
#define WAIT_ALL 0
#define WAIT_ANY 1

int main(void)
{
    printf("dave_sync_unit\n");
    chk(dave_sync_register() == 27, "se registran las 27 Nt* de sincronizacion (24 + NtSetTimer, NtCancelTimer, NtQueryTimer)");

    grp("1 · eventos · manual y automatico son cosas distintas");
    {
        reset(11);
        /* EventType 0 = NotificationEvent (manual) · decodificado de
         * CreateEventW en KernelBase.dll, no escrito de memoria. */
        chk(call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 0, 0) == 0, "crea manual");
        dave_handle_t man = hout();
        chk(call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 0) == 0, "crea automatico");
        dave_handle_t aut = hout();

        chk(call("NtSetEvent", man, PREV, 0, 0, 0) == 0, "señala el manual");
        chk(prev() == 0, "y devuelve el estado ANTERIOR");
        chk(call("NtSetEvent", man, PREV, 0, 0, 0) == 0, "lo señala otra vez");
        chk(prev() == 1, "el anterior ya era 1");

        set_timeout(0);
        chk(call("NtWaitForSingleObject", man, 0, TMO, 0, 0) == 0, "el wait pasa");
        chk(call("NtWaitForSingleObject", man, 0, TMO, 0, 0) == 0,
            "y VUELVE a pasar · un evento manual no se consume");

        chk(call("NtSetEvent", aut, PREV, 0, 0, 0) == 0, "señala el automatico");
        chk(call("NtWaitForSingleObject", aut, 0, TMO, 0, 0) == 0, "el wait pasa");
        chk(call("NtWaitForSingleObject", aut, 0, TMO, 0, 0)
                == DAVE_STATUS_TIMEOUT,
            "y NO vuelve a pasar · el automatico se consume");
    }

    grp("2 · EL PATRON DEL RANSOMWARE · un mutex con nombre que ya existe");
    {
        reset(11);
        uint64_t oa = mk_oa("\\BaseNamedObjects\\SotOsRansomLock");
        chk(call("NtCreateMutant", HOUT, ALL_ACCESS, oa, 0, 0) == 0,
            "la primera copia lo crea");
        dave_handle_t h1 = hout();
        uint32_t st = call("NtCreateMutant", HOUT, ALL_ACCESS, oa, 0, 0);
        dave_handle_t h2 = hout();
        chk(st == DAVE_STATUS_OBJECT_NAME_EXISTS,
            "la segunda recibe OBJECT_NAME_EXISTS · el bit 0x40000000 es EXITO "
            "con informacion, y es lo que la muestra lee");
        /* El nombre DECODIFICADO, comparado contra el original.  Sin esto,
         * una decodificacion consistentemente equivocada —leer `Length` como
         * caracteres en vez de bytes— produce el mismo nombre erroneo las dos
         * veces y "coinciden entre si": la prueba pasaria mientras el objeto
         * se llama otra cosa. */
        chk(strcmp(OS.o[OS.n_seed].name, "\\BaseNamedObjects\\SotOsRansomLock") == 0,
            "y el nombre se decodifico EXACTO desde UTF-16 · `Length` va en "
            "bytes, no en caracteres");
        chk(h1 != h2, "son handles distintos");
        const dave_handle_entry_t *e1 = dave_ht_lookup(&HT, h1);
        const dave_handle_entry_t *e2 = dave_ht_lookup(&HT, h2);
        chk(e1 && e2 && e1->obj_id == e2->obj_id,
            "pero el MISMO objeto · crear dos haria que la muestra se duplique");
        chk(dave_objs_n_created(&OS) == 1, "y solo hay un objeto vivo");

        /* Abrir por nombre encuentra el mismo. */
        chk(call("NtOpenMutant", HOUT, ALL_ACCESS, oa, 0, 0) == 0, "se abre por nombre");
        chk(dave_ht_lookup(&HT, hout())->obj_id == e1->obj_id, "y es el mismo objeto");

        uint64_t otro = mk_oa("\\BaseNamedObjects\\OtroNombre");
        chk(call("NtOpenMutant", HOUT, ALL_ACCESS, otro, 0, 0)
                == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "un nombre que no existe NO se crea al abrirlo");
    }

    grp("3 · mutants · dueño, recursion y abandono");
    {
        reset(11);
        chk(call("NtCreateMutant", HOUT, ALL_ACCESS, 0, 1, 0) == 0,
            "crea con InitialOwner");
        dave_handle_t m = hout();
        set_timeout(0);
        chk(call("NtWaitForSingleObject", m, 0, TMO, 0, 0) == 0,
            "el dueño puede volver a tomarlo · lock RECURSIVO");
        chk(call("NtReleaseMutant", m, PREV, 0, 0, 0) == 0, "suelta una vez");
        chk(prev() == 2, "la recursion anterior era 2");
        chk(call("NtReleaseMutant", m, PREV, 0, 0, 0) == 0, "suelta la otra");

        chk(call("NtReleaseMutant", m, PREV, 0, 0, 0)
                == DAVE_STATUS_MUTANT_NOT_OWNED,
            "soltarlo sin tenerlo falla · si no, el mutex deja de proteger nada");

        /* Otro hilo lo toma y muere. */
        C.tid = 22;
        chk(call("NtWaitForSingleObject", m, 0, TMO, 0, 0) == 0, "otro hilo lo toma");
        chk(dave_objs_abandon_by_tid(&OS, 22) == 1, "ese hilo muere");
        C.tid = 11;
        uint32_t st = call("NtWaitForSingleObject", m, 0, TMO, 0, 0);
        chk(st == DAVE_STATUS_ABANDONED_WAIT_0,
            "el siguiente lo consigue ABANDONADO · no bloqueado para siempre");
        chk(OS.n_abandoned == 1, "y queda contado · algo murio con el estado a medias");
        chk(call("NtReleaseMutant", m, PREV, 0, 0, 0) == 0,
            "y despues de conseguirlo, es suyo");
    }

    grp("4 · semaforos · el limite se respeta o no se suma nada");
    {
        reset(11);
        chk(call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 0, 2) == 0, "crea 0/2");
        dave_handle_t s = hout();
        set_timeout(0);
        chk(call("NtWaitForSingleObject", s, 0, TMO, 0, 0) == DAVE_STATUS_TIMEOUT,
            "con cuenta 0 no esta señalado");
        chk(call("NtReleaseSemaphore", s, 2, PREV, 0, 0) == 0, "libera 2");
        chk(prev() == 0, "la cuenta anterior era 0");
        chk(call("NtReleaseSemaphore", s, 1, PREV, 0, 0)
                == DAVE_STATUS_SEMAPHORE_LIMIT_EXCEEDED,
            "una mas se pasa del limite");
        chk(call("NtWaitForSingleObject", s, 0, TMO, 0, 0) == 0, "consume una");
        chk(call("NtWaitForSingleObject", s, 0, TMO, 0, 0) == 0, "consume la otra");
        chk(call("NtWaitForSingleObject", s, 0, TMO, 0, 0) == DAVE_STATUS_TIMEOUT,
            "y se acabo · sumar 'hasta el tope' habria dejado una de mas");
        chk(call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 3, 2)
                == DAVE_STATUS_INVALID_PARAMETER,
            "una cuenta inicial mayor que el limite no crea un objeto imposible");
        chk(call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 0, 0)
                == DAVE_STATUS_INVALID_PARAMETER, "ni un limite de cero");
    }

    grp("5 · TODO O NADA · un WaitAll que no se satisface no consume NADA");
    {
        reset(11);
        call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 1, 4); dave_handle_t s1 = hout();
        call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 1, 4); dave_handle_t s2 = hout();
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 0);     dave_handle_t ev = hout();
        set_harr(0, s1); set_harr(1, s2); set_harr(2, ev);
        set_timeout(0);

        uint32_t st = call("NtWaitForMultipleObjects", 3, HARR, WAIT_ALL, 0, TMO);
        chk(st == DAVE_STATUS_TIMEOUT, "no se satisface · el evento no esta señalado");

        /* Y ahora la propiedad: los dos semaforos SIGUEN en 1. */
        chk(call("NtWaitForSingleObject", s1, 0, TMO, 0, 0) == 0,
            "el primer semaforo conserva su cuenta");
        chk(call("NtWaitForSingleObject", s2, 0, TMO, 0, 0) == 0,
            "y el segundo tambien · consumirlos habria dejado al proceso "
            "esperando un estado que el mismo destruyo");
    }
    {
        /* Y cuando SI se satisface, los adquiere todos. */
        reset(11);
        call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 1, 4); dave_handle_t s1 = hout();
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);     dave_handle_t ev = hout();
        set_harr(0, s1); set_harr(1, ev);
        set_timeout(0);
        chk(call("NtWaitForMultipleObjects", 2, HARR, WAIT_ALL, 0, TMO) == 0,
            "WaitAll se satisface");
        chk(call("NtWaitForSingleObject", s1, 0, TMO, 0, 0) == DAVE_STATUS_TIMEOUT,
            "el semaforo SI se consumio");
        chk(call("NtWaitForSingleObject", ev, 0, TMO, 0, 0) == DAVE_STATUS_TIMEOUT,
            "y el evento automatico tambien");
    }

    grp("6 · WaitAny · devuelve el INDICE, y solo consume ese");
    {
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 0); dave_handle_t e0 = hout();
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 0); dave_handle_t e1 = hout();
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1); dave_handle_t e2 = hout();
        set_harr(0, e0); set_harr(1, e1); set_harr(2, e2);
        set_timeout(0);
        chk(call("NtWaitForMultipleObjects", 3, HARR, WAIT_ANY, 0, TMO) == 2,
            "STATUS_WAIT_0 + 2 · el indice del que estaba señalado");
        chk(call("NtWaitForMultipleObjects", 3, HARR, WAIT_ANY, 0, TMO)
                == DAVE_STATUS_TIMEOUT, "y ya no queda ninguno");
        (void)e0; (void)e1;
    }
    {
        /* WAIT_ALL=0 y WAIT_ANY=1 · decodificado de WaitForMultipleObjectsEx.
         * Un WaitType fuera de rango NO se interpreta como uno de los dos. */
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1); set_harr(0, hout());
        set_timeout(0);
        chk(call("NtWaitForMultipleObjects", 1, HARR, 7, 0, TMO)
                == DAVE_STATUS_INVALID_PARAMETER, "un WaitType inventado se rechaza");
        chk(call("NtWaitForMultipleObjects", 0, HARR, WAIT_ANY, 0, TMO)
                == DAVE_STATUS_INVALID_PARAMETER, "y contar cero objetos tambien");
        chk(call("NtWaitForMultipleObjects", DAVE_NT_WAIT_MAX + 1, HARR,
                 WAIT_ANY, 0, TMO) == DAVE_STATUS_INVALID_PARAMETER,
            "y pasarse de MAXIMUM_WAIT_OBJECTS · 64");
    }

    grp("7 · HANDLES = CAPABILITIES, tambien aqui");
    {
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        dave_handle_t full = hout();
        dave_handle_t ro = 0;
        /* Un duplicado SIN SYNCHRONIZE no puede esperar sobre el objeto. */
        chk(dave_ht_duplicate(&HT, full, &HT, DAVE_READ_CONTROL, 0, 0, &ro) == 0,
            "duplica sin SYNCHRONIZE");
        set_timeout(0);
        chk(call("NtWaitForSingleObject", ro, 0, TMO, 0, 0)
                == DAVE_STATUS_ACCESS_DENIED,
            "y no puede esperar · SYNCHRONIZE es un derecho, no un detalle");
        chk(call("NtWaitForSingleObject", full, 0, TMO, 0, 0) == 0,
            "el original si");
        chk(call("NtSetEvent", ro, PREV, 0, 0, 0) == DAVE_STATUS_ACCESS_DENIED,
            "ni señalarlo · le falta EVENT_MODIFY_STATE");
        chk(dave_ht_inv_no_escalation(&HT), "el invariante de no-escalacion aguanta");
    }
    {
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        dave_handle_t ev = hout();
        chk(call("NtSetEvent", 0x999, PREV, 0, 0, 0) == DAVE_STATUS_INVALID_HANDLE,
            "un handle inexistente");
        call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 1, 2);
        chk(call("NtSetEvent", hout(), PREV, 0, 0, 0)
                == DAVE_STATUS_OBJECT_TYPE_MISMATCH,
            "un semaforo no es un evento · y el NTSTATUS lo distingue");
        (void)ev;
    }

    grp("8 · SONDEAR NO ES ESPERAR · y bloquear es del bucle de faults");
    {
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 0);
        dave_handle_t ev = hout();
        set_timeout(0);
        chk(call("NtWaitForSingleObject", ev, 0, TMO, 0, 0) == DAVE_STATUS_TIMEOUT,
            "timeout 0 contesta en el acto");
        chk(OS.n_poll_miss == 1,
            "y se CUENTA · sondear en bucle es evasion por temporizacion");
        chk(call("NtWaitForSingleObject", ev, 0, 0, 0, 0) == DAVE_STATUS_PENDING,
            "sin timeout (infinito) devuelve PENDING · lo parkea el bucle");
        set_timeout(-10000000);   /* 1 s relativo · 100 ns por unidad */
        chk(call("NtWaitForSingleObject", ev, 0, TMO, 0, 0) == DAVE_STATUS_PENDING,
            "un timeout relativo tambien · negativo = relativo, de KernelBase");
        chk(OS.n_poll_miss == 1, "y esos dos NO cuentan como sondeo");
    }
    {
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        dave_handle_t ev = hout();
        set_timeout(0);
        chk(call("NtWaitForSingleObject", ev, 1, TMO, 0, 0) == 0,
            "un wait ALERTABLE funciona");
        chk(C.n_alertable_ignored == 1,
            "pero se cuenta que no habia APCs que entregar · Hito 3");
    }

    grp("9 · el estado señalado se DERIVA · no hay una segunda copia");
    {
        reset(11);
        call("NtCreateSemaphore", HOUT, ALL_ACCESS, 0, 1, 4);
        const dave_handle_entry_t *e = dave_ht_lookup(&HT, hout());
        dave_nt_obj_t *o = dave_objs_by_id(&OS, e->obj_id);
        chk(o && dave_obj_signaled_for(o, 11), "señalado con cuenta 1");
        o->count = 0;
        chk(!dave_obj_signaled_for(o, 11),
            "y deja de estarlo con solo tocar la cuenta · ninguna bandera aparte");
        o->signaled = 1;   /* el campo existe para EVENT · no debe afectar aqui */
        chk(!dave_obj_signaled_for(o, 11),
            "la bandera de evento NO manda sobre un semaforo · si mandara, "
            "serian dos registros del mismo hecho");
    }
    {
        reset(11);
        call("NtCreateMutant", HOUT, ALL_ACCESS, 0, 0, 0);
        const dave_handle_entry_t *e = dave_ht_lookup(&HT, hout());
        dave_nt_obj_t *o = dave_objs_by_id(&OS, e->obj_id);
        chk(dave_obj_signaled_for(o, 11), "un mutant libre esta señalado");
        o->owner_tid = 99;
        chk(!dave_obj_signaled_for(o, 11), "tomado por otro, no");
        chk(dave_obj_signaled_for(o, 99), "pero SI para su dueño · lock recursivo");
    }

    grp("10 · un obj_id de una ranura reusada no resuelve");
    {
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        const dave_handle_entry_t *e = dave_ht_lookup(&HT, hout());
        uint64_t viejo = e->obj_id;
        chk(dave_objs_by_id(&OS, viejo) != NULL, "resuelve mientras vive");
        dave_objs_destroy(&OS, viejo);
        chk(dave_objs_by_id(&OS, viejo) == NULL, "no resuelve despues de morir");
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        const dave_handle_entry_t *e2 = dave_ht_lookup(&HT, hout());
        chk(e2->obj_id != viejo, "el objeto nuevo tiene OTRO id aunque reuse la ranura");
        chk(dave_objs_by_id(&OS, viejo) == NULL,
            "y el id viejo sigue sin resolver · resolverlo lo haria apuntar a "
            "un objeto que no es");
    }
    {
        /* La propiedad, fijada SIN pasar por el camino de busqueda.
         *
         * Hace falta asi: una implementacion que quite la generacion del id
         * rompe tambien dave_objs_by_id, y las dos roturas se tapan entre si
         * —el destroy deja de encontrar el objeto, la ranura no se reusa, y
         * el test pasa por accidente.  Liberar la ranura a mano separa las dos
         * cosas y deja la afirmacion sobre lo unico que importa: DOS OBJETOS
         * DISTINTOS NUNCA COMPARTEN obj_id. */
        reset(11);
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        uint64_t idA = OS.o[0].obj_id;
        memset(&OS.o[0], 0, sizeof(OS.o[0]));      /* la ranura queda libre */
        OS.n_live = 0;
        call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 1, 1);
        uint64_t idB = OS.o[0].obj_id;
        chk(idA != 0 && idB != 0, "los dos ids son validos");
        chk(idA != idB,
            "y DISTINTOS aunque ocupen la misma ranura · si coincidieran, una "
            "referencia vieja resolveria a un objeto que no es");
    }

    grp("11 · el grafo ve la creacion y el hecho de que YA EXISTIA");
    {
        reset(11);
        dave_prov_install(&PROV, 5, 11);
        uint64_t oa = mk_oa("\\BaseNamedObjects\\Lock");
        call("NtCreateMutant", HOUT, ALL_ACCESS, oa, 0, 0);
        call("NtCreateMutant", HOUT, ALL_ACCESS, oa, 0, 0);
        dave_prov_event_t evs[64];
        size_t n = dave_prov_drain(&PROV, evs, 64);
        int creates = 0, existed = 0;
        for (size_t i = 0; i < n; ++i)
            if (evs[i].pred == DAVE_PRED_CREATE) {
                creates++;
                if (evs[i].extra == 1) existed++;
            }
        chk(creates == 2, "dos eventos de creacion");
        chk(existed == 1, "y uno dice que el objeto YA ESTABA · la señal que "
                          "distingue la primera copia de la segunda");
        dave_prov_install(NULL, 0, 0);
    }

    {
        size_t cov[4];
        dave_nt_coverage(cov);
        printf("      cobertura · sin soporte=%zu stub=%zu parcial=%zu impl=%zu\n",
               cov[0], cov[1], cov[2], cov[3]);
    }

    /* EL PARK · UNA ESPERA QUE DE VERDAD ESPERA.
     *
     * Antes, una espera que no se podia satisfacer devolvia `STATUS_PENDING`
     * al programa.  Eso es una mentira con forma de codigo de retorno: el
     * programa sigue como si el objeto se hubiera señalado y todo lo que mida
     * despues lo mide sobre un objeto que nadie solto.
     *
     * Ahora el modelo DESCRIBE la espera —en que, quien, hasta cuando— y la
     * caja para el hilo.  Lo que se prueba aqui es la descripcion y la
     * reevaluacion; parar un TCB es de la caja y se prueba en el porton. */
    {
        grp("el park · describir la espera y volver a mirarla");
        reset(11);

        chk(call("NtCreateEvent", HOUT, ALL_ACCESS, 0,
                 0 /*NotificationEvent*/, 0) == 0, "un evento manual, apagado");
        dave_handle_t he = hout();

        /* Sin timeout (NULL) · espera INFINITA. */
        chk(call("NtWaitForSingleObject", he, 0, 0, 0, 0) == 0x00000103u,
            "esperar lo que esta apagado da PENDING · la caja lo lee como "
            "«parkealo», no el programa como «listo»");
        chk(C.park_req.active == 1, "y el modelo deja DICHO que hay que parkear");
        chk(C.park_req.n == 1 && C.park_req.wait_all == 0,
            "con un objeto y WaitAny");
        chk(C.park_req.has_deadline == 0,
            "y sin vencimiento · NULL es para siempre, no «ya»");

        /* Todavia no se puede satisfacer. */
        uint32_t st = 0xEE;
        chk(dave_nt_park_ready(&C, 11, C.park_req.n, C.park_req.wait_all,
                               C.park_req.obj_ids, C.park_req.nt_id, &st) == 0,
            "volver a mirarlo mientras sigue apagado NO despierta a nadie");

        /* Alguien lo prende · ahora si. */
        C.park_req.active = 0;
        chk(call("NtSetEvent", he, 0, 0, 0, 0) == 0, "se prende");
        chk(dave_nt_park_ready(&C, 11, 1, 0, C.park_req.obj_ids,
                               C.park_req.nt_id, &st) == 1 && st == 0,
            "y ahora la espera se satisface con SUCCESS");

        /* EL OBJETO SE FUE MIENTRAS ESPERABA · no es un exito, y sobre todo
         * no es quedarse parkeado para siempre: a ese hilo no lo despierta
         * nadie nunca. */
        { uint64_t fantasma[1] = { 0xDEADBEEFull };
          chk(dave_nt_park_ready(&C, 11, 1, 0, fantasma, 0, &st) == 1 &&
              st == 0xC0000008u,
              "un objeto que ya no esta despierta con INVALID_HANDLE"); }

        /* UN WaitAll NO SE SATISFACE A MEDIAS · y por eso el park lo guarda
         * como lo que es y no como N esperas de una. */
        reset(11);
        chk(call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 0, 1) == 0, "evento A, PRENDIDO");
        dave_handle_t a = hout();
        chk(call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 0, 0) == 0, "evento B, apagado");
        dave_handle_t b = hout();
        set_harr(0, a); set_harr(1, b);
        chk(call("NtWaitForMultipleObjects", 2, HARR, WAIT_ALL, 0, 0) == 0x00000103u,
            "esperarlos a los DOS da PENDING");
        chk(C.park_req.n == 2 && C.park_req.wait_all == 1,
            "y el park guarda los dos y el WaitAll");
        chk(dave_nt_park_ready(&C, 11, 2, 1, C.park_req.obj_ids,
                               C.park_req.nt_id, &st) == 0,
            "con uno solo prendido no se despierta · consumir el que esta "
            "listo y seguir esperando el otro es perderlo");
        C.park_req.active = 0;
        chk(call("NtSetEvent", b, 0, 0, 0, 0) == 0, "se prende el segundo");
        chk(dave_nt_park_ready(&C, 11, 2, 1, C.park_req.obj_ids,
                               C.park_req.nt_id, &st) == 1 && st == 0,
            "y recien ahi despierta");

        /* EL VENCIMIENTO TIENE DOS FORMAS · negativo es relativo en 100 ns,
         * positivo es una fecha absoluta.  Leer uno como el otro deja la
         * espera vencida en el pasado y vuelve enseguida. */
        reset(11);
        C.boot_time_100ns = 1000000; C.uptime_100ns = 500;
        chk(call("NtCreateEvent", HOUT, ALL_ACCESS, 0, 0, 0) == 0, "otro evento apagado");
        dave_handle_t h2 = hout();
        set_timeout(-2000);
        chk(call("NtWaitForSingleObject", h2, 0, TMO, 0, 0) == 0x00000103u,
            "con timeout relativo tambien parkea · no es un sondeo");
        chk(C.park_req.has_deadline == 1 && C.park_req.deadline == 500 + 2000,
            "y el vencimiento es AHORA + 2000 · relativo quiere decir "
            "relativo al reloj del modelo");
        C.park_req.active = 0;
        set_timeout((int64_t)(1000000 + 500 + 7000));
        chk(call("NtWaitForSingleObject", h2, 0, TMO, 0, 0) == 0x00000103u,
            "y con uno absoluto, igual");
        chk(C.park_req.has_deadline == 1 && C.park_req.deadline == 500 + 7000,
            "pero la cuenta es otra · una FECHA se mide desde el epoch, y "
            "tratarla como relativa la mandaria al futuro lejano");
        C.park_req.active = 0;
        set_timeout(0);
        chk(call("NtWaitForSingleObject", h2, 0, TMO, 0, 0) == 0x00000102u,
            "y el CERO sigue siendo un sondeo · TIMEOUT en el acto");
        chk(C.park_req.active == 0, "sin parkear a nadie");
    }


    /* LOS EVENTOS CON CLAVE · UNA CITA, NO UNA SEÑAL.
     *
     * Es lo que hay debajo de una seccion critica de Windows cuando hay
     * contencion: dos hilos llegan con la misma clave por lados opuestos y se
     * liberan entre si.  Sin modelo, cualquier programa con dos hilos y un
     * lock se cuelga o —peor— sigue creyendo que el lock es suyo. */
    {
        grp("eventos con clave · la cita de dos hilos");
        reset(11);

        /* El evento con clave se CREA en el gestor de objetos (es un objeto
         * con nombre como cualquier otro) y se USA aqui · las dos mitades
         * tienen que estar registradas o la prueba mediria sobre un stub. */
        chk(dave_om_register() > 0, "el gestor de objetos tambien registra");
        { uint32_t rc = call("NtCreateKeyedEvent", HOUT, ALL_ACCESS, 0, 0, 0);
          if (rc) printf("      DBG create=%08x\n", rc);
          chk(rc == 0, "se crea un evento con clave"); }
        dave_handle_t ke = hout();

        /* Un `WaitForSingleObject` a secas sobre el handle vuelve EN EL ACTO.
         * Suena raro y es lo que hace NT: el objeto en si no tiene estado que
         * esperar, la espera de verdad es la que lleva clave. */
        set_timeout(0);
        chk(call("NtWaitForSingleObject", ke, 0, TMO, 0, 0) == 0,
            "una espera normal sobre el handle vuelve en el acto · el estado "
            "que se espera es el de la CITA, no el del objeto");

        /* LA CLAVE VA ALINEADA · NT usa el bit de abajo, y el codigo es
         * distinto del de un handle malo.  El orden importa: se mira la clave
         * ANTES que el handle. */
        set_timeout(-100000);
        chk(call("NtWaitForKeyedEvent", ke, 255, 0, TMO, 0) == 0xC00000EFu,
            "una clave IMPAR es INVALID_PARAMETER_1");
        chk(call("NtReleaseKeyedEvent", ke, 255, 0, TMO, 0) == 0xC00000EFu,
            "del lado que suelta, igual");
        chk(call("NtWaitForKeyedEvent", 0xDEADBEEFu, 9, 0, TMO, 0) == 0xC00000EFu,
            "y con un handle MALO y clave impar gana la clave · se mira "
            "primero, y el oraculo separa los dos codigos");
        chk(call("NtWaitForKeyedEvent", 0xDEADBEEFu, 8, 0, TMO, 0) == 0xC0000008u,
            "con la clave bien, recien ahi se ve que el handle no sirve");

        /* SIN NADIE DEL OTRO LADO, UN SONDEO SE RINDE · y no deja cita
         * puesta: si la dejara, el proximo que suelte se citaria con un hilo
         * que ya se fue. */
        set_timeout(0);
        chk(call("NtWaitForKeyedEvent", ke, 254, 0, TMO, 0) == DAVE_STATUS_TIMEOUT,
            "un sondeo sin par da TIMEOUT");
        chk(call("NtReleaseKeyedEvent", ke, 254, 0, TMO, 0) == DAVE_STATUS_TIMEOUT,
            "y del otro lado tambien · el sondeo anterior no dejo rastro");

        /* LA CITA · uno espera y se parkea, el otro llega y los libera. */
        C.park_req.active = 0;
        chk(call("NtWaitForKeyedEvent", ke, 0x1234, 0, 0, 0) == DAVE_STATUS_PENDING,
            "esperar sin timeout parkea");
        chk(C.park_req.active == 1 && C.park_req.n == 1,
            "y deja dicho en que evento");
        uint64_t ids[1] = { C.park_req.obj_ids[0] };
        uint32_t st = 0xEE;
        chk(dave_nt_park_ready(&C, 11, 1, 0, ids, 0, &st) == 0,
            "mirarlo otra vez no lo despierta · no llego nadie");

        /* OTRO HILO, OTRA CLAVE · no es su par. */
        C.tid = 22;
        C.park_req.active = 0;
        set_timeout(0);
        chk(call("NtReleaseKeyedEvent", ke, 0x9998, 0, TMO, 0) == DAVE_STATUS_TIMEOUT,
            "soltar con OTRA clave no lo despierta · la clave es la cita");
        chk(dave_nt_park_ready(&C, 11, 1, 0, ids, 0, &st) == 0, "sigue dormido");

        /* Y LA CLAVE BUENA. */
        chk(call("NtReleaseKeyedEvent", ke, 0x1234, 0, TMO, 0) == 0,
            "soltar con la clave buena tiene exito EN EL ACTO · su par ya "
            "estaba esperando");
        chk(dave_nt_park_ready(&C, 11, 1, 0, ids, 0, &st) == 1 && st == 0,
            "y el que dormia despierta con SUCCESS");
        chk(dave_nt_park_ready(&C, 11, 1, 0, ids, 0, &st) == 0,
            "una sola vez · la cita se consume, no se queda puesta");

        /* DOS DEL MISMO LADO NO SE CITAN · dos esperas con la misma clave se
         * siguen esperando.  Casarlas seria inventar una cita que nadie
         * pidio, y el programa seguiria con un lock que no tomo. */
        reset(11);
        chk(call("NtCreateKeyedEvent", HOUT, ALL_ACCESS, 0, 0, 0) == 0, "otro evento");
        ke = hout();
        chk(call("NtWaitForKeyedEvent", ke, 0x20, 0, 0, 0) == DAVE_STATUS_PENDING,
            "el primero espera");
        uint64_t ids2[1] = { C.park_req.obj_ids[0] };
        C.tid = 22; C.park_req.active = 0;
        chk(call("NtWaitForKeyedEvent", ke, 0x20, 0, 0, 0) == DAVE_STATUS_PENDING,
            "el segundo TAMBIEN espera, con la misma clave");
        chk(dave_nt_park_ready(&C, 11, 1, 0, ids2, 0, &st) == 0 &&
            dave_nt_park_ready(&C, 22, 1, 0, ids2, 0, &st) == 0,
            "y ninguno de los dos despierta al otro");

        /* LOS DERECHOS · esperar necesita WAIT, soltar necesita WAKE.  Un
         * handle que solo puede soltar no puede esperar, y al reves. */
        reset(11);
        chk(call("NtCreateKeyedEvent", HOUT, 0x0001u /*KEYEDEVENT_WAIT*/, 0, 0, 0) == 0,
            "un handle que SOLO puede esperar");
        ke = hout();
        set_timeout(0);
        chk(call("NtWaitForKeyedEvent", ke, 8, 0, TMO, 0) == DAVE_STATUS_TIMEOUT,
            "espera (y se rinde, que es otra cosa)");
        chk(call("NtReleaseKeyedEvent", ke, 8, 0, TMO, 0) == 0xC0000022u,
            "pero NO suelta · un handle es una capacidad tambien aqui");
    }


    /* `ReturnLength` ES UN `PULONG` · CUATRO BYTES, NO OCHO.
     *
     * Escribir de mas en memoria ajena no produce un error: produce OTRO
     * programa.  daVE escribia ocho, el oraculo declara `ULONG len;` en su
     * pila y le pasa `&len`, y los cuatro bytes de mas pisaban la variable de
     * al lado — que resulto ser el HANDLE del mutant.  El sintoma fue
     * `WaitForSingleObject` devolviendo WAIT_FAILED y las diez aserciones
     * siguientes contestando INVALID_HANDLE sobre un handle que se acababa de
     * usar bien.
     *
     * Es el defecto mas caro de la familia porque no se parece a nada: la
     * llamada que lo comete TIENE EXITO y el que se rompe es el de al lado. */
    {
        grp("`ReturnLength` mide CUATRO · escribir ocho pisa al vecino");
        reset(11);

        chk(call("NtCreateMutant", HOUT, ALL_ACCESS, 0, 1 /*InitialOwner*/, 0) == 0,
            "un mutant tomado");
        dave_handle_t hm = hout();

        /* El centinela va PEGADO al hueco del `ReturnLength` · si la
         * escritura se pasa, se ve aqui y en ningun otro lado. */
        put64(PREV, 0xA5A5A5A5A5A5A5A5ull);
        { uint64_t a[5] = { hm, 0 /*MutantBasicInformation*/, BUF, 16, PREV };
          uint64_t out = 0;
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryMutant")->id, a, &out) == 0,
              "`NtQueryMutant` contesta"); }
        chk(get32(PREV) == 8,
            "y `ReturnLength` dice 8 · el tamaño de MUTANT_BASIC_INFORMATION");
        chk(get32(PREV + 4) == 0xA5A5A5A5u,
            "y los CUATRO BYTES DE ARRIBA siguen intactos · ahi vive la "
            "variable de al lado del llamador");

        /* Y en el camino de error, igual · el largo se informa aunque el
         * buffer no se toque. */
        put64(PREV, 0xA5A5A5A5A5A5A5A5ull);
        { uint64_t a[5] = { hm, 0, BUF, 4 /*muy chico*/, PREV };
          uint64_t out = 0;
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtQueryMutant")->id, a, &out)
                  == 0xC0000004u,
              "con un buffer chico es INFO_LENGTH_MISMATCH"); }
        chk(get32(PREV) == 8, "y dice cuanto hace falta");
        chk(get32(PREV + 4) == 0xA5A5A5A5u, "sin pisar al vecino tampoco");

        /* De paso, lo que el mutant informa · `CurrentCount` es 1 cuando esta
         * LIBRE y baja de a uno con cada toma: tomarlo dos veces da -1, que es
         * como se ve un lock recursivo desde afuera. */
        { uint64_t a[5] = { hm, 0, BUF, 16, 0 };
          uint64_t out = 0;
          (void)dave_nt_dispatch(&C, dave_nt_by_name("NtQueryMutant")->id, a, &out); }
        chk((int32_t)get32(BUF) == 0, "tomado una vez, `CurrentCount` es 0");
        chk(gm[(BUF - GBASE) + 4] == 1, "y `OwnedByCaller` es TRUE");
        chk(gm[(BUF - GBASE) + 5] == 0, "y no esta abandonado");
    }

    printf("dave_sync_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
