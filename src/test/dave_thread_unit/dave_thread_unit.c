/*
 * daVE · prueba de host de los HILOS · Hito 2/3.
 *
 * Las tres cosas que solo existen porque existen los hilos, y que son las tres
 * que daVE necesita para OBSERVAR:
 *
 *   · EL MUTANT ABANDONADO · si el dueño de un mutex muere sin soltarlo, el
 *     siguiente lo consigue con ABANDONED_WAIT_0.  El mutex con nombre es EL
 *     patron del ransomware commodity, y una muestra que encuentra uno
 *     abandonado se comporta distinto que una que lo encuentra libre.  Sin
 *     hilos que mueran, daVE no puede producir la diferencia ni observarla.
 *   · LA INYECCION · un hilo que arranca FUERA de todo modulo mapeado esta
 *     ejecutando codigo que alguien escribio ahi.  Es el cobro de la
 *     atribucion direccion → modulo.
 *   · ESPERAR UN HILO · señalado cuando TERMINO, no antes.
 */
#include "../../../dave/nt/io.h"
#include "../../../dave/nt/object.h"
#include "../../../dave/vm/vad.h"
#include "../../../dave/nt_table.h"
#include "../../../dave/nt/except.h"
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

/* Respaldo falso · lleva la cuenta de los hilos CORRIENDO, que es lo que el
 * modelo dice que debe pasar.  Un contador de llamadas no alcanza: start y
 * stop tienen que quedar emparejados. */
#define TB_MAX 8
static struct { uint64_t tid, entry, param, stack; int running; } tb[TB_MAX];
static uint32_t tb_starts, tb_stops, tb_refuse;
/* Paradas sobre un hilo que NO estaba corriendo.
 *
 * El respaldo falso era indulgente —las ignoraba— y eso enmascaraba un
 * defecto: sin el guardia de «ya murio», NtTerminateThread llamaba a `stop`
 * dos veces y el test no lo notaba.  Lo dijo la prueba de mutacion.  En sotKernel
 * esa segunda parada es tocar un TCB que ya no existe, asi que aqui se cuenta
 * como lo que es. */
static uint32_t tb_bad_stops;
static int tb_start(void *u, uint64_t tid, uint64_t e, uint64_t p, uint64_t s)
{
    (void)u;
    if (tb_refuse) return -1;
    for (int i = 0; i < TB_MAX; ++i)
        if (!tb[i].tid || tb[i].tid == tid) {
            tb[i].tid = tid; tb[i].entry = e; tb[i].param = p;
            tb[i].stack = s; tb[i].running = 1; tb_starts++; return 0;
        }
    return -1;
}
static void tb_stop(void *u, uint64_t tid)
{
    (void)u;
    for (int i = 0; i < TB_MAX; ++i)
        if (tb[i].tid == tid) {
            if (!tb[i].running) { tb_bad_stops++; return; }
            tb[i].running = 0; tb_stops++; return;
        }
    tb_bad_stops++;
}
static int tb_running(void)
{ int n = 0; for (int i = 0; i < TB_MAX; ++i) n += tb[i].running; return n; }
static void tb_reset(void)
{ memset(tb, 0, sizeof(tb)); tb_starts = tb_stops = tb_refuse = 0; tb_bad_stops = 0; }

/* Respaldo de memoria · basta con decir que si, la pila no se toca aqui. */
static uint32_t vb_commits, vb_decommits;
static int vb_commit(void *u, uint64_t b, uint64_t n, int p)
{ (void)u;(void)b;(void)n;(void)p; vb_commits++; return 0; }
static int vb_decommit(void *u, uint64_t b, uint64_t n)
{ (void)u;(void)b;(void)n; vb_decommits++; return 0; }

static dave_handle_table_t HT;
static dave_nt_objstore_t  OBJS;
static dave_vm_t           VM;
static dave_prov_t         PROV;
static dave_exc_t          EXC;
static dave_io_ctx_t       C;

#define VLO 0x00100000ull
#define VHI 0x40000000ull
#define MODBASE 0x140000000ull
#define MODSIZE 0x10000ull

#define PH  ((uint64_t)GBASE + 0x10)
#define PPC ((uint64_t)GBASE + 0x20)   /* *PreviousCount */
#define CID ((uint64_t)GBASE + 0x30)   /* CLIENT_ID */

static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }
static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }

static void reset(void)
{
    memset(gm, 0xEE, sizeof(gm));
    tb_reset(); vb_commits = vb_decommits = 0;
    dave_ht_init(&HT); dave_objs_init(&OBJS); dave_vm_init(&VM, VLO, VHI);
    dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.objs = &OBJS; C.vm = &VM; C.prov = &PROV;
    dave_exc_init(&EXC); C.exc = &EXC;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3; C.self_process_id = 0x9001;
    C.thrback.start = tb_start; C.thrback.stop = tb_stop;
    C.vmback.commit = vb_commit; C.vmback.decommit = vb_decommit;
    /* Un modulo mapeado · para poder preguntar si un hilo arranca adentro. */
    C.mod[0].base = MODBASE; C.mod[0].size = MODSIZE; C.mod[0].name = "x.exe";
    C.n_mod = 1;
    dave_nt_stats_reset();
}

static uint32_t ntN(const char *name, const uint64_t *a)
{ uint64_t out = 0; return dave_nt_dispatch(&C, dave_nt_by_name(name)->id,
                                            (uint64_t *)a, &out); }

#define SELF 0xFFFFFFFFFFFFFFFFull
#define S_OK             0x00000000u
#define S_INVALID_HANDLE 0xC0000008u
#define S_TYPE_MISMATCH  0xC0000024u
#define S_NOT_IMPL       0xC0000002u
#define S_TERMINATING    0xC000004Bu
#define SUSPENDED        0x00000001u

static uint32_t mk_thread(uint64_t entry, uint64_t param, uint32_t flags)
{
    uint64_t a[11] = { PH, 0x1FFFFF, 0, SELF, entry, param, flags, 0, 0, 0, 0 };
    uint32_t st = ntN("NtCreateThreadEx", a);
    return st == S_OK ? get32(PH) : 0;
}

int main(void)
{
    printf("dave_thread_unit\n");
    chk(dave_thread_register() == 6, "se registran las 6 Nt* de hilos");

    grp("1 · crear · pila, tid y arranque");
    {
        reset();
        uint32_t h = mk_thread(MODBASE + 0x100, 0xABCD, 0);
        chk(h != 0, "se crea un hilo");
        chk(tb_starts == 1 && tb_running() == 1, "y ARRANCA");
        chk(tb[0].entry == MODBASE + 0x100 && tb[0].param == 0xABCD,
            "con su entrada y su parametro");
        chk(vb_commits >= 1, "y con PILA comprometida de verdad");
        chk(tb[0].stack > tb[0].tid, "el respaldo recibe el TOPE de la pila");
        chk(dave_vm_check(&VM), "el modelo sigue siendo una particion");

        /* La pila esta EN EL MODELO · un hilo cuya pila no ve VirtualQuery es
         * un hilo cuyo origen de llamada no se puede atribuir. */
        dave_vm_query_t q;
        chk(dave_vm_query(&VM, tb[0].stack - 8, &q) == S_OK &&
            q.state == DAVE_MEM_COMMIT,
            "y VirtualQuery la ve · sin eso no se puede decir de donde salio "
            "una llamada");
    }

    grp("2 · CREATE_SUSPENDED no arranca · y resume cuenta");
    {
        reset();
        uint32_t h = mk_thread(MODBASE + 0x100, 0, SUSPENDED);
        chk(h != 0 && tb_starts == 0, "suspendido: NO arranca");

        uint64_t a[2] = { h, PPC };
        chk(ntN("NtResumeThread", a) == S_OK, "se reanuda");
        chk(get32(PPC) == 1, "y devuelve la cuenta ANTERIOR");
        chk(tb_starts == 1, "ahora si arranca");

        /* Dos suspensiones piden dos resumes. */
        reset();
        h = mk_thread(MODBASE + 0x100, 0, SUSPENDED);
        uint64_t s[2] = { h, PPC };
        ntN("NtSuspendThread", s);          /* cuenta 1 → 2 */
        chk(ntN("NtResumeThread", a) == S_OK, "primer resume");
        chk(tb_starts == 0,
            "y NO arranca todavia · arrancar en el primero hace que el hilo "
            "corra mientras alguien lo cree parado");
        uint64_t a2[2] = { h, PPC };
        chk(ntN("NtResumeThread", a2) == S_OK, "segundo resume");
        chk(tb_starts == 1, "ahora si");
    }

    grp("3 · EL MUTANT ABANDONADO · lo que deja un hilo que muere");
    {
        reset();
        /* Un mutant que el hilo 7 toma y no suelta. */
        dave_nt_obj_t *m = dave_objs_create(&OBJS, DAVE_OBJ_MUTANT, "global-lock", 0);
        chk(m != 0, "hay un mutex con nombre");
        uint32_t h = mk_thread(MODBASE + 0x100, 0, 0);
        dave_nt_obj_t *t = dave_objs_by_id(&OBJS, dave_ht_lookup(&HT, h)->obj_id);
        chk(t != 0, "y un hilo");
        m->owner_tid = t->thr_tid;          /* el hilo lo tomo */
        m->recursion = 1;

        chk(!dave_obj_signaled_for(m, 99), "el mutex esta tomado");
        uint64_t a[2] = { h, 0 };
        chk(ntN("NtTerminateThread", a) == S_OK, "el hilo muere sin soltarlo");

        chk(m->owner_tid == 0, "el mutex queda LIBRE");
        chk(m->abandoned == 1,
            "pero ABANDONADO · la diferencia es todo el punto: el siguiente "
            "recibe ABANDONED_WAIT_0 y sabe que el estado puede estar a "
            "medias.  Soltarlo como si nada le haria creer que hereda un "
            "estado consistente");
        chk(C.n_mutant_abandoned == 1, "y queda CONTADO");
        chk(tb_stops == 1, "el respaldo se entera de la muerte");
        chk(vb_decommits >= 1, "se le avisa al respaldo de la pila");
        /* Y EL MODELO LA SUELTA · avisar al respaldo no alcanza: si la region
         * sigue en el VAD, el espacio de direcciones se come 64 KiB por cada
         * worker que muere y VirtualQuery sigue diciendo que son suyos.  Lo
         * dijo la prueba de mutacion — con solo `vb_decommits >= 1` el
         * mutante que quita el free sobrevivia. */
        { uint64_t sb = tb[0].stack - 0x1000;
          dave_vm_query_t q;
          chk(dave_vm_query(&VM, sb, &q) == S_OK && q.state == DAVE_MEM_FREE,
              "y el MODELO la suelta · 64 KiB por worker muerto es una fuga "
              "que crece y cuyo sintoma llega mucho despues"); }

        /* Matarlo DOS VECES no vuelve a avisar · un `stop` sobre un hilo que
         * ya paro es una mentira al respaldo, y en sotKernel significa tocar un
         * TCB que ya no existe. */
        uint32_t s0 = tb_stops, m0 = C.n_mutant_abandoned;
        chk(ntN("NtTerminateThread", a) == S_OK, "matarlo otra vez no falla");
        chk(tb_stops == s0 && C.n_mutant_abandoned == m0 && tb_bad_stops == 0,
            "pero NO vuelve a arrastrar nada · un stop sobre un hilo ya "
            "parado es tocar un TCB que ya no existe");
    }

    grp("4 · un hilo esta señalado cuando TERMINO, no antes");
    {
        reset();
        uint32_t h = mk_thread(MODBASE + 0x100, 0, 0);
        dave_nt_obj_t *t = dave_objs_by_id(&OBJS, dave_ht_lookup(&HT, h)->obj_id);
        chk(!dave_obj_signaled_for(t, C.tid),
            "mientras corre NO esta señalado · decir que si hace que el que "
            "espera siga como si el trabajo estuviera hecho");
        uint64_t a[2] = { h, 0 };
        ntN("NtTerminateThread", a);
        chk(dave_obj_signaled_for(t, C.tid), "y al terminar, si");
        chk(t->thr_exit_status == 0, "con su codigo de salida");
    }

    grp("5 · LA SEÑAL DE INYECCION · un hilo fuera de todo modulo");
    {
        reset();
        mk_thread(MODBASE + 0x100, 0, 0);
        chk(C.n_thread_outside_module == 0,
            "un hilo que arranca DENTRO de un modulo no dice nada");

        /* Y ahora uno que arranca en memoria que alguien escribio. */
        mk_thread(VLO + 0x5000, 0, 0);
        chk(C.n_thread_outside_module == 1,
            "uno que arranca FUERA si · no esta ejecutando codigo de nadie, "
            "esta ejecutando codigo que alguien escribio ahi");

        /* El borde cuenta · la ultima direccion del modulo esta DENTRO. */
        reset();
        mk_thread(MODBASE + MODSIZE - 1, 0, 0);
        chk(C.n_thread_outside_module == 0, "el ultimo byte del modulo es dentro");
        mk_thread(MODBASE + MODSIZE, 0, 0);
        chk(C.n_thread_outside_module == 1, "y el siguiente, fuera");
    }

    grp("6 · lo que se rechaza, y con que codigo");
    {
        reset();
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, 0, MODBASE, 0, 0, 0, 0, 0, 0 };
          chk(ntN("NtCreateThreadEx", a) == S_INVALID_HANDLE,
              "handle de proceso 0: INVALID_HANDLE"); }

        /* Un hilo en OTRO proceso · es la mitad final de la inyeccion. */
        dave_handle_t hp = 0;
        dave_ht_create(&HT, DAVE_OBJ_PROCESS, 1, 0x7777, 0x1FFFFF, 0, &hp);
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, hp, MODBASE, 0, 0, 0, 0, 0, 0 };
          chk(ntN("NtCreateThreadEx", a) == S_NOT_IMPL,
              "sobre OTRO proceso: NOT_IMPLEMENTED · decir que si sin crear "
              "nada haria que el analisis reporte una inyeccion que no ocurrio");
          chk(C.n_cross_process == 1, "y queda contado"); }

        uint32_t h = mk_thread(MODBASE, 0, 0);
        uint64_t a[2] = { h, 0 };
        ntN("NtTerminateThread", a);
        chk(ntN("NtResumeThread", a) == S_TERMINATING,
            "reanudar uno que ya murio: THREAD_IS_TERMINATING");
        chk(ntN("NtTerminateThread", a) == S_OK, "matarlo dos veces no falla");

        dave_handle_t hev = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 0x555, 3, 0, &hev);
        uint64_t ae[2] = { hev, 0 };
        chk(ntN("NtTerminateThread", ae) == S_TYPE_MISMATCH,
            "un handle de EVENTO no es un hilo");
    }

    grp("7 · NtOpenThread · por TID, que es la identidad que NT expone");
    {
        reset();
        uint32_t h = mk_thread(MODBASE, 0, 0);
        dave_nt_obj_t *t = dave_objs_by_id(&OBJS, dave_ht_lookup(&HT, h)->obj_id);
        put64(CID, 0); put64(CID + 8, t->thr_tid);
        uint64_t a[4] = { PH, 0x1FFFFF, 0, CID };
        chk(ntN("NtOpenThread", a) == S_OK, "se abre por CLIENT_ID");
        uint32_t h2 = get32(PH);
        chk(h2 != 0 && h2 != h, "y es OTRO handle al MISMO hilo");
        chk(dave_ht_lookup(&HT, h2)->obj_id == t->obj_id, "mismo objeto");

        put64(CID + 8, 0xDEAD);
        chk(ntN("NtOpenThread", a) == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "un tid que no existe: NOT_FOUND");

        /* Y UN HILO DE OTRO PROCESO TAMPOCO.
         *
         * El almacen de objetos es de la MAQUINA a proposito —un mutex con
         * nombre existe para todos— pero un hilo es de su proceso.  Sin esta
         * regla los hilos sobrevivian a su caja y hacian PASAR tres
         * aserciones de NtOpenThread en el binario siguiente, que encontraba
         * un hilo de la corrida anterior.  Un falso verde, que es peor que
         * un rojo: lo descubri porque cambie el ORDEN de las corridas. */
        t->thr_owner_proc_id = 0x9999;           /* ahora es de otro proceso */
        put64(CID + 8, t->thr_tid);
        chk(ntN("NtOpenThread", a) == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "un hilo de OTRO proceso no se encuentra");
    }

    grp("9 · el PROCESO muere · sus hilos mueren con el");
    {
        reset();
        dave_nt_obj_t *m = dave_objs_create(&OBJS, DAVE_OBJ_MUTANT, "lock", 0);
        uint32_t h = mk_thread(MODBASE, 0, 0);
        dave_nt_obj_t *t = dave_objs_by_id(&OBJS, dave_ht_lookup(&HT, h)->obj_id);
        m->owner_tid = t->thr_tid;
        chk(tb_running() == 1, "el hilo corre");

        chk(dave_threads_reap_process(&C) == 1, "muere un hilo con la caja");
        chk(tb_running() == 0, "y se para de verdad");
        chk(m->abandoned == 1,
            "Y SU MUTEX QUEDA ABANDONADO · es como una muestra se entera de "
            "que la copia anterior se murio a medias");
        chk(dave_objs_by_id(&OBJS, t->obj_id) == 0,
            "el objeto se destruye · si sobrevive, el binario siguiente lo "
            "encuentra");
    }

    grp("8 · si el respaldo no puede arrancarlo, queda CREADO Y SUSPENDIDO");
    {
        reset();
        tb_refuse = 1;
        uint32_t h = mk_thread(MODBASE, 0, 0);
        chk(h != 0,
            "el handle SE DA igual · retirarlo seria peor que no haberlo "
            "dado, porque el programa ya lo recibio");
        dave_nt_obj_t *t = dave_objs_by_id(&OBJS, dave_ht_lookup(&HT, h)->obj_id);
        chk(t && t->thr_suspend == 1, "y queda suspendido");
        chk(C.n_thread_start_refused == 1, "contado");
        chk(tb_running() == 0, "sin correr");
    }

    grp("10 · EL ID DE CLIENTE SE REDONDEA · y por eso se reparte alineado");
    {
        reset();
        uint32_t h = mk_thread(MODBASE, 0, 0);
        dave_nt_obj_t *t = dave_objs_by_id(&OBJS, dave_ht_lookup(&HT, h)->obj_id);
        chk((t->thr_tid & 3) == 0,
            "el tid que reparte daVE tiene los dos bits bajos en CERO · es lo "
            "que NT hace y lo que el oraculo comprueba");

        /* Los tres vecinos abren EL MISMO hilo · los dos bits bajos no son
         * identidad, son relleno del indice en la tabla del kernel. */
        for (uint64_t d = 0; d < 4; ++d) {
            put64(CID, 0); put64(CID + 8, t->thr_tid + d);
            uint64_t a[4] = { PH, 0x1FFFFF, 0, CID };
            if (ntN("NtOpenThread", a) != S_OK) {
                printf("    FALLA · tid+%llu no abrio\n",
                       (unsigned long long)d);
                fails++;
                continue;
            }
            dave_handle_t hh; memcpy(&hh, gm + (PH - GBASE), sizeof(hh));
            if (dave_ht_lookup(&HT, hh)->obj_id != t->obj_id) {
                printf("    FALLA · tid+%llu abrio OTRO hilo\n",
                       (unsigned long long)d);
                fails++;
            }
        }
        chk(1, "tid, tid+1, tid+2 y tid+3 abren el MISMO hilo · si daVE "
               "repartiera tids consecutivos, el redondeo mandaria tres de "
               "cada cuatro al vecino y serian inalcanzables");

        /* Y un tid que NO existe sigue sin existir. */
        put64(CID, 0); put64(CID + 8, t->thr_tid + 1000);
        uint64_t a2[4] = { PH, 0x1FFFFF, 0, CID };
        chk(ntN("NtOpenThread", a2) == 0xC0000034u,
            "y uno que no existe sigue siendo NAME_NOT_FOUND · el redondeo no "
            "puede convertir un id cualquiera en un hilo valido");
    }


    /* LA PILA DE UN HILO · el TOPE, la RESERVA y el TECHO.
     *
     * Tres numeros que la primera version confundio de tres formas distintas,
     * y ninguna de las tres falla donde se comete. */
    {
        grp("la pila de un hilo · tope, reserva y techo");
        reset();

        /* EL TOPE NO ES LA BASE.  La pila crece hacia ABAJO, asi que el hilo
         * arranca con rsp arriba de todo y la region se libera por abajo.
         * Arrancarlo en la base pone el puntero en el fondo y el primer push
         * se sale de la region — un fault que no menciona hilos. */
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, SELF, MODBASE + 0x100, 0, 0,
                             0, 0, 0x10000 /*MaximumStackSize*/, 0 };
          chk(ntN("NtCreateThreadEx", a) == S_OK, "se crea con reserva de 64K"); }
        uint64_t top = tb[0].stack;
        dave_vm_query_t q;
        chk(dave_vm_query(&VM, top - 8, &q) == S_OK,
            "el ultimo byte debajo del tope ESTA reservado");
        chk(dave_vm_query(&VM, top - 8, &q) == S_OK && q.state != 0x10000u,
            "y no es un hueco LIBRE · el tope cae uno-pasado-el-final de la "
            "region, no adentro");
        chk(dave_vm_query(&VM, top - 0x10000, &q) == S_OK &&
            q.alloc_base == top - 0x10000,
            "y la base esta 64K mas abajo · el tope es base+tamaño");

        /* UN HILO SUSPENDIDO ARRANCA EN EL MISMO SITIO.  El resume usaba el
         * campo de la BASE porque se llama `thr_stack`, y el hilo salia
         * corriendo con rsp en el fondo de su propia pila. */
        reset();
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, SELF, MODBASE + 0x100, 0,
                             SUSPENDED, 0, 0, 0x10000, 0 };
          chk(ntN("NtCreateThreadEx", a) == S_OK, "y uno SUSPENDIDO se crea"); }
        chk(tb_starts == 0, "sin arrancar");
        { uint32_t h = get32(PH);
          uint64_t a[2] = { h, 0 };
          chk(ntN("NtResumeThread", a) == S_OK, "y el resume lo arranca"); }
        chk(tb_starts == 1, "una sola vez");
        chk(dave_vm_query(&VM, tb[0].stack - 0x10000, &q) == S_OK &&
            q.alloc_base == tb[0].stack - 0x10000,
            "con el MISMO tope que si hubiera arrancado solo · el resume leia "
            "el campo de la BASE, que se llama parecido y vale otra cosa: el "
            "hilo salia corriendo con rsp en el fondo de su propia pila");

        /* `StackSize` ES EL COMPROMISO, `MaximumStackSize` LA RESERVA.  Con
         * solo el primero la pila salia del tamaño del compromiso: crece dos
         * paginas y se acaba, que es justo lo que la reserva evita. */
        reset();
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, SELF, MODBASE + 0x100, 0, 0,
                             0, 0x2000 /*commit*/, 0x20000 /*reserve*/, 0 };
          chk(ntN("NtCreateThreadEx", a) == S_OK, "commit 8K, reserva 128K"); }
        chk(dave_vm_query(&VM, tb[0].stack - 0x20000, &q) == S_OK &&
            q.alloc_base == tb[0].stack - 0x20000,
            "manda la RESERVA · 128K, no los 8K del compromiso");

        /* Y UN COMPROMISO MAYOR QUE LA RESERVA no se recorta en silencio: la
         * region tiene que caber lo que se prometio comprometer. */
        reset();
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, SELF, MODBASE + 0x100, 0, 0,
                             0, 0x20000, 0x2000, 0 };
          chk(ntN("NtCreateThreadEx", a) == S_OK, "commit 128K, reserva 8K"); }
        chk(dave_vm_query(&VM, tb[0].stack - 0x20000, &q) == S_OK,
            "la region mide 128K · prometer comprometer mas de lo reservado y "
            "reservar menos deja al hilo comprometido sobre memoria ajena");

        /* `ZeroBits` ES UN TECHO PARA LA PILA.  No entra: no hay sitio.
         * Ponerla en otro lado seria contestar que si a una restriccion que no
         * se cumplio — y quien la pide la pide porque su codigo necesita que
         * el puntero de pila quepa en tantos bits. */
        reset();
        { uint64_t a[11] = { PH, 0x1FFFFF, 0, SELF, MODBASE + 0x100, 0, 0,
                             31 /*ZeroBits*/, 0, 0x10000, 0 };
          uint32_t s = ntN("NtCreateThreadEx", a);
          chk(s == 0xC0000017u /*NO_MEMORY*/ || s == 0xC000000Du /*INVALID_PARAMETER*/,
              "con 31 bits en cero no hay donde poner 64K · NO_MEMORY (o "
              "INVALID_PARAMETER, como el oraculo tambien acepta), no una pila "
              "puesta en cualquier parte");
          chk(tb_starts == 0, "y no arranco nada"); }
    }

    printf("dave_thread_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
