/*
 * daVE · prueba de host de las EXCEPCIONES · Hito 3.
 *
 * Lo que se ataca:
 *
 *   · un fault con manejador NO mata la caja · fallar a proposito es una
 *     tecnica, no un accidente, y matar al proceso en el primer `int3`
 *     convierte el anti-debug mas viejo que hay en «el binario se rompio»;
 *   · el CONTEXT se arma con los offsets de Microsoft · el orden de los 16
 *     enteros no es el de x86, y confundirlo pone rsp donde va rbx: no falla,
 *     CORROMPE;
 *   · `first` significa AL PRINCIPIO · el que registra con first es
 *     justamente el que quiere ver las excepciones antes que nadie;
 *   · SIN manejador no se despacha · saltar a un despachador que no tiene a
 *     quien llamar pisa la pila antes de morir igual;
 *   · NtContinue vuelve a DONDE DIGA EL CONTEXTO, incluido un rip distinto ·
 *     eso ES la tecnica de ofuscacion, y daVE no la impide: la cuenta.
 */
#include "../../../dave/nt/except.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define GBASE 0x10000u
#define GSIZE 16384u
static uint8_t gm[GSIZE];
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_handle_table_t HT;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;
static dave_exc_t          EXC;
static dave_exc_regs_t     CONT;

#define SP_TOP  ((uint64_t)GBASE + GSIZE - 0x40)
#define DISPATCH 0x7FFE00020500ull

static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }

static void reset(void)
{
    memset(gm, 0xEE, sizeof(gm));
    dave_ht_init(&HT); dave_prov_init(&PROV); dave_exc_init(&EXC);
    memset(&CONT, 0, sizeof(CONT));
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.prov = &PROV; C.exc = &EXC; C.cont_regs = &CONT;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3;
    dave_nt_stats_reset();
}

static uint32_t ntN(const char *name, const uint64_t *a)
{ uint64_t out = 0; return dave_nt_dispatch(&C, dave_nt_by_name(name)->id,
                                            (uint64_t *)a, &out); }

/* Registros de entrada con valores DISTINTOS en cada uno · si el CONTEXT se
 * arma con el orden equivocado, dos campos se cruzan y se ve. */
static void mk_regs(dave_exc_regs_t *r)
{
    r->rax = 0x1111; r->rcx = 0x2222; r->rdx = 0x3333; r->rbx = 0x4444;
    r->rsp = SP_TOP; r->rbp = 0x6666; r->rsi = 0x7777; r->rdi = 0x8888;
    r->r8  = 0x9999; r->r9  = 0xAAAA; r->r10 = 0xBBBB; r->r11 = 0xCCCC;
    r->r12 = 0xDDDD; r->r13 = 0xEEEE; r->r14 = 0xFFFF; r->r15 = 0x1010;
    r->rip = 0x140001234; r->eflags = 0x202;
}

int main(void)
{
    printf("dave_except_unit\n");
    chk(dave_except_register() == 2, "se registran NtContinue y NtRaiseException");

    grp("1 · SIN manejador no se despacha");
    {
        reset();
        dave_exc_regs_t in, out;
        mk_regs(&in);
        chk(dave_exc_raise(&C, &EXC, DAVE_EXC_ACCESS_VIOLATION, 0x1234,
                           &in, DISPATCH, &out) == 0,
            "sin manejador devuelve 0 · saltar a un despachador que no tiene a "
            "quien llamar pisa la pila y muere igual, solo que mas tarde");
        chk(EXC.n_raised == 1, "pero la excepcion SE CUENTA · lo que pasa se "
            "registra aunque no se pueda hacer nada");
    }

    grp("2 · con manejador, se DESPACHA · y el CONTEXT lleva los offsets de MS");
    {
        reset();
        chk(dave_exc_add_veh(&EXC, 0, 0x140005000) != 0, "se registra un VEH");
        dave_exc_regs_t in, out;
        mk_regs(&in);
        chk(dave_exc_raise(&C, &EXC, DAVE_EXC_ACCESS_VIOLATION, 0xCAFE,
                           &in, DISPATCH, &out) == 1, "ahora si se despacha");

        chk(out.rip == DISPATCH, "el hilo reanuda EN el despachador");
        chk(out.rcx != 0 && out.rdx != 0,
            "con el registro en rcx y el contexto en rdx · es la firma de "
            "KiUserExceptionDispatcher");
        chk(out.rsp < in.rsp, "y la pila bajo");
        chk((out.rsp & 0xF) == 8,
            "rsp+8 multiplo de 16 · como si un `call` hubiera empujado el "
            "retorno · sin eso no falla el prologo, falla la primera SSE");

        /* EL EXCEPTION_RECORD */
        chk(get32(out.rcx + 0x00) == DAVE_EXC_ACCESS_VIOLATION, "el codigo");
        chk(get64(out.rcx + 0x10) == 0xCAFE, "la direccion, en +0x10");
        chk(get32(out.rcx + 0x18) == 2,
            "ACCESS_VIOLATION lleva DOS parametros · en cero le dice al "
            "manejador «lectura de la direccion 0» siempre");
        chk(get64(out.rcx + 0x28) == 0xCAFE,
            "y el segundo es la direccion · los 4 bytes de relleno tras "
            "NumberParameters son parte del contrato");

        /* EL CONTEXT · los 16 enteros desde +0x78, en el orden de Microsoft. */
        uint64_t k = out.rdx;
        chk(get32(k + 0x030) == DAVE_CONTEXT_FULL, "ContextFlags en +0x30");
        chk(get32(k + 0x044) == 0x202, "EFlags en +0x44");
        chk(get64(k + 0x078) == 0x1111, "Rax en +0x78");
        chk(get64(k + 0x090) == 0x4444, "Rbx en +0x90");
        chk(get64(k + 0x098) == SP_TOP,
            "Rsp en +0x98 · si el orden fuera el de x86, aqui estaria rbx y "
            "no fallaria nada: CORROMPERIA");
        chk(get64(k + 0x0B0) == 0x8888, "Rdi en +0xB0");
        chk(get64(k + 0x0F0) == 0x1010, "R15 en +0xF0");
        chk(get64(k + 0x0F8) == 0x140001234, "Rip en +0xF8");
    }

    grp("3 · `first` significa AL PRINCIPIO");
    {
        reset();
        dave_exc_add_veh(&EXC, 0, 0xAAA);
        dave_exc_add_veh(&EXC, 0, 0xBBB);
        chk(EXC.veh[0] == 0xAAA && EXC.veh[1] == 0xBBB, "sin first, en orden");
        dave_exc_add_veh(&EXC, 1, 0xCCC);
        chk(EXC.veh[0] == 0xCCC,
            "con first, ADELANTE · el que lo pide es justo el que quiere ver "
            "las excepciones antes que nadie");
        chk(EXC.veh[1] == 0xAAA && EXC.veh[2] == 0xBBB,
            "y los demas se corren, no se pisan");
        chk(dave_exc_remove_veh(&EXC, 0xAAA) == 1, "se quita el del medio");
        chk(EXC.veh[0] == 0xCCC && EXC.veh[1] == 0xBBB && EXC.n_veh == 2,
            "y la lista se cierra · dejar un hueco haria que el siguiente "
            "registro caiga en el medio de la cola");
        chk(dave_exc_remove_veh(&EXC, 0xAAA) == 0, "quitarlo dos veces no");
    }

    grp("4 · NtContinue vuelve A DONDE DIGA EL CONTEXTO");
    {
        reset();
        dave_exc_add_veh(&EXC, 0, 0x140005000);
        dave_exc_regs_t in, out;
        mk_regs(&in);
        dave_exc_raise(&C, &EXC, DAVE_EXC_BREAKPOINT, 0x140001234,
                       &in, DISPATCH, &out);
        chk(EXC.n_breakpoint == 1,
            "un int3 se cuenta APARTE · es el anti-debug mas viejo que hay");

        /* El manejador cambia el rip · eso ES la tecnica. */
        uint64_t k = out.rdx;
        { uint64_t nuevo = 0x140009999; memcpy(gm + (k + 0x0F8 - GBASE), &nuevo, 8); }
        uint64_t a[2] = { k, 0 };
        chk(ntN("NtContinue", a) == 0, "NtContinue acepta");
        chk(C.continue_requested == 1,
            "y SEÑALA que hay que reescribir los registros · un NtContinue no "
            "vuelve por el camino normal de una syscall");
        chk(CONT.rip == 0x140009999,
            "al rip que el manejador puso · daVE no lo impide, es justo la "
            "ofuscacion que hay que poder ver");
        chk(CONT.rax == 0x1111 && CONT.rsp == SP_TOP,
            "y el resto de los registros vuelve como estaba");
        chk(EXC.n_handled == 1,
            "queda contado · levantadas menos manejadas es la señal: un "
            "binario que provoca excepciones y las maneja TODAS esta haciendo "
            "algo a proposito");
    }

    grp("5 · NtRaiseException · la segunda oportunidad no es una oportunidad");
    {
        reset();
        uint32_t code = DAVE_EXC_ILLEGAL_INSTRUCTION;
        memcpy(gm + 0x100, &code, 4);
        uint64_t rec = GBASE + 0x100;

        uint64_t a1[3] = { rec, 0, 1 };      /* FirstChance = 1 */
        chk(ntN("NtRaiseException", a1) != 0,
            "con primera oportunidad todavia no se sabe que hacer");
        chk(C.exit_requested == 0, "y la caja sigue viva");

        uint64_t a0[3] = { rec, 0, 0 };      /* FirstChance = 0 */
        chk(ntN("NtRaiseException", a0) == 0, "sin ella, se acepta");
        chk(C.exit_requested == 1 && C.exit_status == code,
            "Y LA CAJA MUERE con el codigo · contestar exito haria que el "
            "despachador vuelva y siga ejecutando despues de una excepcion "
            "que nadie quiso");
    }

    grp("6 · el tope de manejadores");
    {
        reset();
        for (int i = 0; i < DAVE_VEH_MAX; ++i)
            chk(dave_exc_add_veh(&EXC, 0, 0x1000 + i) != 0, "entra");
        chk(dave_exc_add_veh(&EXC, 0, 0x9999) == 0,
            "y el siguiente se RECHAZA · aceptarlo en silencio dejaria un "
            "manejador que el programa cree registrado y nunca corre");
        chk(EXC.n_veh == DAVE_VEH_MAX, "sin pasarse");
    }

    grp("7 · APCs · se ENCOLAN, no se ejecutan · y son FIFO");
    {
        reset();
        chk(dave_apc_queue(&EXC, 7, 0x140005000, 1, 2, 3) == 1, "se encola uno");
        chk(dave_apc_queue(&EXC, 7, 0x140006000, 4, 5, 6) == 1, "y otro");
        chk(dave_apc_queue(&EXC, 9, 0x140007000, 0, 0, 0) == 1, "y uno de OTRO hilo");
        /* TRES del mismo hilo, no dos.
         *
         * Con dos, el mutante que cambia la cola a LIFO —«pongo el ultimo en
         * el hueco»— SOBREVIVE: mover el APC del hilo 9 al hueco no altera el
         * orden de los del 7.  Hace falta un tercero para que el que se mueve
         * sea uno de ellos.  Lo dijo la prueba de mutacion. */
        chk(dave_apc_queue(&EXC, 7, 0x140008000, 7, 8, 9) == 1, "y un tercero del 7");
        chk(EXC.n_apc == 4, "cuatro en la cola");

        dave_apc_t a;
        chk(dave_apc_take(&EXC, 7, &a) == 1 && a.routine == 0x140005000,
            "sale el PRIMERO del hilo 7 · FIFO");
        chk(a.arg1 == 1 && a.arg2 == 2 && a.arg3 == 3, "con sus tres argumentos");
        chk(dave_apc_take(&EXC, 7, &a) == 1 && a.routine == 0x140006000,
            "despues el segundo · cambiarlo por LIFO rompe al que encola dos "
            "contando con el orden: uno que prepara y otro que ejecuta");
        chk(dave_apc_take(&EXC, 7, &a) == 1 && a.routine == 0x140008000,
            "y el tercero AL FINAL · con LIFO habria salido antes");
        chk(dave_apc_take(&EXC, 7, &a) == 0, "y no hay mas para el 7");
        chk(dave_apc_take(&EXC, 9, &a) == 1 && a.routine == 0x140007000,
            "pero el del hilo 9 sigue ahi · un APC es DE SU HILO");
    }

    grp("8 · entregar un APC guarda el contexto de VUELTA");
    {
        reset();
        dave_exc_regs_t in, out;
        mk_regs(&in);
        dave_apc_t a = { 7, 0x140005000, 0xAA, 0xBB, 0xCC };
        chk(dave_apc_deliver(&C, &EXC, &a, &in, DISPATCH, &out) == 1, "se entrega");
        chk(out.rip == DISPATCH, "el hilo entra al despachador");
        chk(out.rcx == 0x140005000, "con la rutina en rcx");
        chk(out.rdx == 0xAA && out.r8 == 0xBB && out.r9 == 0xCC,
            "y los tres argumentos en rdx/r8/r9");
        chk(get64(out.rsp + 0x28) != 0,
            "el CONTEXT de vuelta va en el QUINTO hueco de la pila · que es "
            "donde el ABI de Windows pone el quinto argumento");

        /* Y ese contexto tiene que ser el de ANTES · un APC que no vuelve
         * convierte una interrupcion en un secuestro. */
        uint64_t k = get64(out.rsp + 0x28);
        chk(get64(k + 0x0F8) == in.rip, "el Rip guardado es el de antes");
        chk(get64(k + 0x098) == in.rsp, "y el Rsp tambien");
        chk(EXC.n_apc_delivered == 1, "queda contado");
    }

    printf("dave_except_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
