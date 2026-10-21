/*
 * daVE · prueba de host del decodificador de frames de syscall cruda.
 *
 * El camino que esto habilita es el que el goal pide: un binario que ejecuta
 * `syscall` con un numero en rax —para saltear los hooks de userland— tiene
 * que caer en la MISMA tabla Nt* que usa ntdll.
 *
 * Las dos formas de equivocarse aqui no fallan: producen argumentos con forma
 * de dato, y el analisis termina buscando el problema en otro modulo.
 *
 *   · leer rcx en vez de r10 da como primer argumento el RIP de retorno;
 *   · rellenar con ceros lo que no se pudo leer de la pila convierte una
 *     escritura de 4 KiB en un exito vacio.
 *
 * Por eso el test reconstruye un frame REAL —el de NtWriteFile, con los
 * offsets tomados de un sitio de llamada de ntdll— y comprueba que cada
 * argumento aparece donde el ABI dice.
 */
#include "../../../dave/nt/frame.h"
#include "../../../dave/nt_thunks.h"
#include "../../../dave/nt/io.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

/* Pila simulada · 0x30000..0x31000. */
#define SBASE 0x30000u
#define SSIZE 0x1000u
static uint8_t stk[SSIZE];
static uint64_t deny_from = ~0ull;
static int nreads;

static int st_read(void *u, uint64_t a, void *dst, size_t n)
{
    (void)u; nreads++;
    if (a < SBASE || a + n > SBASE + SSIZE) return -1;
    if (a + n > deny_from) return -1;
    memcpy(dst, stk + (a - SBASE), n);
    return 0;
}

static void poke(uint64_t addr, uint64_t v)
{ memcpy(stk + (addr - SBASE), &v, 8); }

/* ── grupo 8 · memoria y consola para el camino completo ──────────────────*/
#define E2E_BASE 0x400000u
#define E2E_SIZE 0x2000u
#define E2E_IOSB ((uint64_t)E2E_BASE)
#define E2E_BUF  ((uint64_t)E2E_BASE + 0x100)
static uint8_t e2e_mem[E2E_SIZE];
static char    e2e_sink[512];
static size_t  e2e_n;
static dave_handle_table_t HT;
static dave_console_t      CON;
static dave_prov_t         PROV;
static dave_io_ctx_t       CTX;

static int e2e_ok(uint64_t a, size_t n)
{ return a >= E2E_BASE && a + n <= E2E_BASE + E2E_SIZE; }
static int e2e_read(void *u, uint64_t a, void *dst, size_t n)
{ (void)u; if (!e2e_ok(a,n)) return -1; memcpy(dst, e2e_mem + (a-E2E_BASE), n); return 0; }
static int e2e_write(void *u, uint64_t a, const void *src, size_t n)
{ (void)u; if (!e2e_ok(a,n)) return -1; memcpy(e2e_mem + (a-E2E_BASE), src, n); return 0; }
static void e2e_out(void *u, const uint8_t *b, size_t n)
{ (void)u; if (e2e_n + n <= sizeof(e2e_sink)) { memcpy(e2e_sink + e2e_n, b, n); e2e_n += n; } }
static void e2e_poke(uint64_t a, uint64_t v)
{ memcpy(e2e_mem + (a - E2E_BASE), &v, 8); }

int main(void)
{
    printf("dave_frame_unit\n");
    dave_nt_mem_t mem; memset(&mem, 0, sizeof(mem));
    mem.read = st_read;

    uint64_t args[DAVE_NT_MAX_ARGS];

    grp("1 · el primer argumento sale de r10 · `syscall` pisa rcx");
    {
        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rax = 8;                 /* NtWriteFile en el build 26100 */
        f.r10 = 0xF11E;            /* el HANDLE de verdad */
        f.rcx = 0x7FF6A0001234;    /* el RIP de retorno que `syscall` dejo ahi */
        f.rdx = 0; f.r8 = 0; f.r9 = 0;
        chk(dave_nt_args_from_frame(&f, 4, &mem, args) == DAVE_FRAME_OK, "decodifica");
        chk(args[0] == 0xF11E, "arg1 = r10");
        chk(args[0] != f.rcx,
            "y NO es rcx · leer rcx daria un handle con pinta de puntero y "
            "INVALID_HANDLE apuntaria al modulo equivocado");
    }

    grp("2 · NtWriteFile completo · los nueve, con la pila donde el ABI dice");
    {
        /* Reconstruido del sitio de llamada 0x18001e840 de ntdll:
         *     mov %rax,0x20(%rsp)   arg5 IoStatusBlock
         *     mov %rdi,0x28(%rsp)   arg6 Buffer
         *     mov %r14d,0x30(%rsp)  arg7 Length
         *     mov %r13,0x38(%rsp)   arg8 ByteOffset
         *     mov %r13,0x40(%rsp)   arg9 Key
         * Dentro del callee, +8 por la direccion de retorno que empuja `call`. */
        memset(stk, 0xAA, sizeof(stk));   /* veneno · un hueco no leido se nota */
        deny_from = ~0ull;
        uint64_t rsp = SBASE + 0x100;
        poke(rsp + 0x28, 0x5150B10C);   /* IoStatusBlock */
        poke(rsp + 0x30, 0xB0FFE4);     /* Buffer */
        poke(rsp + 0x38, 4096);         /* Length */
        poke(rsp + 0x40, 0);            /* ByteOffset */
        poke(rsp + 0x48, 0);            /* Key */

        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rax = 8; f.rsp = rsp;
        f.r10 = 0xF11E;   /* FileHandle */
        f.rdx = 0;        /* Event */
        f.r8  = 0;        /* ApcRoutine */
        f.r9  = 0;        /* ApcContext */

        chk(dave_nt_args_from_frame(&f, 9, &mem, args) == DAVE_FRAME_OK,
            "decodifica los nueve");
        chk(args[0] == 0xF11E,      "arg1 FileHandle    · r10");
        chk(args[1] == 0,           "arg2 Event         · rdx");
        chk(args[2] == 0,           "arg3 ApcRoutine    · r8");
        chk(args[3] == 0,           "arg4 ApcContext    · r9");
        chk(args[4] == 0x5150B10C,  "arg5 IoStatusBlock · [rsp+0x28]");
        chk(args[5] == 0xB0FFE4,    "arg6 Buffer        · [rsp+0x30]");
        chk(args[6] == 4096,        "arg7 Length        · [rsp+0x38]");
        chk(args[7] == 0,           "arg8 ByteOffset    · [rsp+0x40]");
        chk(args[8] == 0,           "arg9 Key           · [rsp+0x48]");
        chk(args[9] == 0 && args[10] == 0 && args[11] == 0,
            "y lo que sobra queda en CERO · no restos de la llamada anterior");
    }

    grp("3 · los offsets son los del ABI, comprobados uno por uno");
    {
        chk(DAVE_FRAME_STACK_OFF(4) == 0x28, "el quinto en rsp+0x28");
        chk(DAVE_FRAME_STACK_OFF(5) == 0x30, "el sexto en rsp+0x30");
        chk(DAVE_FRAME_STACK_OFF(6) == 0x38, "el septimo");
        chk(DAVE_FRAME_STACK_OFF(11) == 0x60, "el duodecimo");
        /* Los cuatro primeros NO tienen hueco en la pila reservado para ellos
         * como argumentos: el shadow space existe, pero el ABI dice que los
         * valores viajan en registros.  Empezar en 0x20 seria leer el shadow
         * space del llamador, que en el momento del fault no tiene nada. */
        chk(DAVE_FRAME_STACK_OFF(4) != 0x20,
            "y no en rsp+0x20 · eso es el shadow space del llamador");
    }

    grp("4 · argc por debajo de cuatro no toca la pila");
    {
        nreads = 0;
        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.r10 = 1; f.rdx = 2; f.r8 = 3; f.r9 = 4;
        f.rsp = 0;    /* sin pila valida · y da igual */
        chk(dave_nt_args_from_frame(&f, 1, &mem, args) == DAVE_FRAME_OK, "argc=1");
        chk(args[0] == 1 && args[1] == 0, "solo el primero");
        chk(dave_nt_args_from_frame(&f, 4, &mem, args) == DAVE_FRAME_OK, "argc=4");
        chk(args[3] == 4, "los cuatro registros");
        chk(nreads == 0, "no se leyo la pila ni una vez");
        chk(dave_nt_args_from_frame(&f, 0, &mem, args) == DAVE_FRAME_OK,
            "argc=0 es valido · NtTestAlert no tiene argumentos");
    }

    grp("5 · NO SE RELLENA CON CEROS · si la pila no se lee, no hay despacho");
    {
        memset(stk, 0, sizeof(stk));
        uint64_t rsp = SBASE + 0x100;
        poke(rsp + 0x28, 0x1111);
        poke(rsp + 0x30, 0x2222);
        deny_from = rsp + 0x38;      /* el septimo ya no se puede leer */

        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rsp = rsp; f.r10 = 0xF11E;
        int rc = dave_nt_args_from_frame(&f, 9, &mem, args);
        chk(rc == DAVE_FRAME_E_STACK, "devuelve error, no exito parcial");
        int all_zero = 1;
        for (int i = 0; i < DAVE_NT_MAX_ARGS; ++i) if (args[i]) all_zero = 0;
        chk(all_zero,
            "y BORRA lo ya leido · devolver argumentos a medias invita a "
            "despachar con basura a quien ignore el codigo de error");
        deny_from = ~0ull;
    }

    grp("6 · una pila que no puede ser la de una llamada se rechaza antes de leerla");
    {
        nreads = 0;
        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.r10 = 1; f.rsp = 0;
        chk(dave_nt_args_from_frame(&f, 9, &mem, args) == DAVE_FRAME_E_RSP,
            "rsp nulo");
        f.rsp = SBASE + 0x101;
        chk(dave_nt_args_from_frame(&f, 9, &mem, args) == DAVE_FRAME_E_RSP,
            "rsp desalineado · ningun `call` deja rsp sin alinear a 8");
        chk(nreads == 0, "y no se intento leer");
        f.rsp = ~0ull - 8;
        chk(dave_nt_args_from_frame(&f, 9, &mem, args) == DAVE_FRAME_E_RSP,
            "rsp que desborda al sumarle el offset");
    }

    grp("7 · los limites de argc");
    {
        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rsp = SBASE + 0x100;
        memset(stk, 0, sizeof(stk));
        deny_from = ~0ull;
        chk(dave_nt_args_from_frame(&f, DAVE_NT_MAX_ARGS, &mem, args)
                == DAVE_FRAME_OK, "argc = DAVE_NT_MAX_ARGS entra");
        chk(dave_nt_args_from_frame(&f, DAVE_NT_MAX_ARGS + 1, &mem, args)
                == DAVE_FRAME_E_ARGC, "uno mas se rechaza · no se desborda out[]");
        chk(dave_nt_args_from_frame(&f, 9, NULL, args) == DAVE_FRAME_E_ARG,
            "sin acceso a memoria y con argc>4, se rechaza");
        chk(dave_nt_args_from_frame(NULL, 4, &mem, args) == DAVE_FRAME_E_ARG,
            "sin frame tampoco");
    }

    grp("8 · DE PUNTA A PUNTA · un `syscall` crudo imprime por la consola");
    {
        /* Esto es el camino que el goal pide entero, menos la capa de seL4:
         * un binario que hace `syscall` con rax=8 para saltear los hooks de
         * userland termina en la MISMA implementacion de NtWriteFile que
         * habria alcanzado llamando a ntdll. */
        dave_ht_init(&HT);
        dave_prov_init(&PROV);
        memset(&CON, 0, sizeof(CON));
        CON.out = e2e_out; CON.obj_id = 0x1001; CON.cap = 0xC0FFEE;
        memset(&CTX, 0, sizeof(CTX));
        CTX.ht = &HT; CTX.con = &CON; CTX.prov = &PROV;
        CTX.mem.read = e2e_read; CTX.mem.write = e2e_write;
        CTX.pid = 11; CTX.tid = 11;
        dave_io_register();
        e2e_n = 0;

        dave_handle_t h = 0;
        chk(dave_io_console_open(&CTX, DAVE_GENERIC_WRITE, &h)
                == DAVE_STATUS_SUCCESS, "la consola esta abierta");

        static const char msg[] = "daVE via syscall crudo\n";
        memcpy(e2e_mem + (E2E_BUF - E2E_BASE), msg, sizeof(msg) - 1);

        uint64_t rsp = E2E_BASE + 0x800;
        e2e_poke(rsp + 0x28, E2E_IOSB);          /* arg5 IoStatusBlock */
        e2e_poke(rsp + 0x30, E2E_BUF);           /* arg6 Buffer */
        e2e_poke(rsp + 0x38, sizeof(msg) - 1);   /* arg7 Length */
        e2e_poke(rsp + 0x40, 0);                 /* arg8 ByteOffset */
        e2e_poke(rsp + 0x48, 0);                 /* arg9 Key */

        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rax = 8;            /* NtWriteFile en el build 26100 · del ntdll real */
        f.r10 = h;            /* el HANDLE, en r10 y no en rcx */
        f.rcx = 0x7FF600001234;
        f.rsp = rsp; f.rip = 0x7FF600001230;

        uint64_t out = 0;
        chk(dave_nt_dispatch_frame(&CTX, 26100, &f, &CTX.mem, &out)
                == DAVE_STATUS_SUCCESS, "despacha y devuelve SUCCESS");
        chk(e2e_n == sizeof(msg) - 1 &&
            memcmp(e2e_sink, msg, sizeof(msg) - 1) == 0,
            "y el texto sale por la consola, exacto");

        uint64_t info = 0;
        memcpy(&info, e2e_mem + (E2E_IOSB - E2E_BASE) + 8, 8);
        chk(info == sizeof(msg) - 1, "IoStatusBlock.Information correcto");

        /* La misma llamada con el handle en rcx (como si se leyera el registro
         * equivocado) tiene que FALLAR · es la comprobacion de que arriba no
         * acerto por casualidad. */
        e2e_n = 0;
        f.r10 = f.rcx;
        chk(dave_nt_dispatch_frame(&CTX, 26100, &f, &CTX.mem, &out)
                == DAVE_STATUS_INVALID_HANDLE,
            "con el RIP de retorno como handle, falla · r10 no daba igual");
        chk(e2e_n == 0, "y no imprime nada");

        /* Un numero que existe en Windows y daVE no modela NO se despacha.  Era NtAccessCheck (0) hasta que 7f1290f6 le dio
         * modelo; los puertos LPC siguen sin el. */
        dave_nt_stats_reset();
        f.r10 = h; f.rax = 2;    /* NtAcceptConnectPort */
        chk(dave_nt_dispatch_frame(&CTX, 26100, &f, &CTX.mem, &out)
                == DAVE_NT_STATUS_INVALID_SYSCALL, "sin modelar → INVALID_SYSCALL");
        chk(dave_nt_stats()->unmodeled_raw == 1, "contado, y con su nombre");

        /* Un frame indecodificable no despacha · si despachara, NtWriteFile
         * correria con argumentos que el proceso nunca paso. */
        dave_nt_stats_reset();
        e2e_n = 0;
        f.rax = 8; f.rsp = 0;
        chk(dave_nt_dispatch_frame(&CTX, 26100, &f, &CTX.mem, &out)
                == DAVE_STATUS_ACCESS_VIOLATION, "frame invalido → ACCESS_VIOLATION");
        chk(dave_nt_stats()->bad_frame == 1, "contado aparte");
        chk(dave_nt_stats()->calls[DAVE_NT_IMPL] == 0,
            "y la Nt* NO llego a ejecutarse");
        chk(e2e_n == 0, "no imprimio nada");
    }

    grp("9 · EL IO_STATUS_BLOCK TIENE DOS TAMAÑOS · uno por ancho de llamador");
    {
        /* 32 bits: { NTSTATUS Status; ULONG     Information; }       ·  8
         * 64 bits: { union{NTSTATUS;PVOID}; ULONG_PTR Information; } · 16
         *
         * `Information` esta en +4 o en +8, y no es una eleccion: es el ABI.
         * Escribirle a un PE32 el layout de 64 le deja `Information` FUERA de
         * su estructura y ademas le pisa ocho bytes de su pila.  El programa
         * lee cero bytes transferidos de una escritura que si ocurrio — no
         * falla ahi, falla despues y en otro lado.
         *
         * Es la razon por la que WoW64 de verdad lleva una tabla de thunks
         * POR PARAMETRO y no una regla global: el ancho no se puede deducir
         * del valor, hay que saber QUE es el argumento. */
        e2e_n = 0;
        dave_handle_t h = 0;
        chk(dave_io_console_open(&CTX, DAVE_GENERIC_WRITE, &h)
                == DAVE_STATUS_SUCCESS, "la consola esta abierta");

        static const char m32[] = "32\n";
        memcpy(e2e_mem + (E2E_BUF - E2E_BASE), m32, sizeof(m32) - 1);

        /* Los NUEVE argumentos de NtWriteFile en la pila, de cuatro en
         * cuatro, y el puntero a ellos como lo dejaria `lea edx,[esp+4]`. */
        uint32_t ap = (uint32_t)(E2E_BASE + 0xA00);
        uint32_t a32[9] = { (uint32_t)h, 0, 0, 0, (uint32_t)E2E_IOSB,
                            (uint32_t)E2E_BUF, sizeof(m32) - 1, 0, 0 };
        for (int i = 0; i < 9; ++i)
            memcpy(e2e_mem + (ap - E2E_BASE) + i * 4, &a32[i], 4);

        /* Se ensucia el IOSB entero para que un cero no pueda pasar por
         * acierto: si el escritor no toca +4, la comprobacion lo ve. */
        memset(e2e_mem + (E2E_IOSB - E2E_BASE), 0xAA, 16);

        uint64_t out = 0;
        chk(dave_nt_dispatch_frame32(&CTX, 26100, 8, ap, &CTX.mem, &out)
                == DAVE_STATUS_SUCCESS, "un hilo de 32 bits escribe por la misma Nt*");

        uint32_t info32 = 0, tail = 0;
        memcpy(&info32, e2e_mem + (E2E_IOSB - E2E_BASE) + 4, 4);
        memcpy(&tail,   e2e_mem + (E2E_IOSB - E2E_BASE) + 8, 4);
        chk(info32 == sizeof(m32) - 1,
            "`Information` quedo en +4 · el layout de 32, que es el que el "
            "llamador reservo");
        chk(tail == 0xAAAAAAAAu,
            "y +8 quedo INTACTO · ahi ya no hay estructura: son ocho bytes de "
            "la pila del PE32, y escribirlos es pisar sus variables");

        /* Y el de 64 bits sigue saliendo de 16 · la correccion no se puede
         * pagar rompiendo el otro ancho, que es como se arreglan dos veces
         * las cosas que estaban bien. */
        memset(e2e_mem + (E2E_IOSB - E2E_BASE), 0xAA, 16);
        e2e_n = 0;
        uint64_t rsp = E2E_BASE + 0x800;
        e2e_poke(rsp + 0x28, E2E_IOSB);
        e2e_poke(rsp + 0x30, E2E_BUF);
        e2e_poke(rsp + 0x38, sizeof(m32) - 1);
        e2e_poke(rsp + 0x40, 0);
        e2e_poke(rsp + 0x48, 0);
        dave_nt_frame_t f64; memset(&f64, 0, sizeof(f64));
        f64.rax = 8; f64.r10 = h; f64.rsp = rsp; f64.rip = 0x7FF600001230;
        chk(dave_nt_dispatch_frame(&CTX, 26100, &f64, &CTX.mem, &out)
                == DAVE_STATUS_SUCCESS, "y uno de 64 tambien");
        uint64_t info64 = 0;
        memcpy(&info64, e2e_mem + (E2E_IOSB - E2E_BASE) + 8, 8);
        chk(info64 == sizeof(m32) - 1,
            "…con `Information` en +8 y de OCHO bytes · el mismo escritor, "
            "dos layouts, porque el dato depende de quien pregunta");
    }

    grp("10 · LA TABLA DE THUNKS · quien es un HANDLE lo dice el PROTOTIPO");
    {
        /* `0xFFFFFFFF` es TRES cosas a la vez: el pseudo-handle «yo mismo»,
         * un ACCESS_MASK perfectamente legal, y una direccion de la ultima
         * pagina del espacio de 32 bits.  La regla anterior miraba el VALOR,
         * asi que acertaba la primera y fallaba las otras dos en silencio. */

        /* EL ORDEN, PRIMERO · la fila `n` de nt_thunks.c tiene que ser el id
         * `n+1` de la tabla Nt*.  Es un acuerdo implicito entre dos archivos
         * generados en momentos distintos, o sea exactamente la clase de cosa
         * que se rompe sin que nadie se entere. */
        chk(dave_nt_thunks_check() == 0,
            "la tabla de thunks esta alineada con la tabla Nt* · si alguien "
            "reordena una y no regenera la otra, esto falla EN EL BUILD y no "
            "en una muestra de 32 bits que recibe el handle de otra funcion");

        /* Las mascaras salen de winternl.h · se comprueban las cuatro que
         * cubren las cuatro formas distintas de la firma. */
        int kn = 0;
        const dave_nt_entry_t *e;
        e = dave_nt_by_name("NtWriteFile");
        chk(e && dave_nt_thunk_hmask(e->id, &kn) == 0x0003u && kn,
            "NtWriteFile(HANDLE,HANDLE,…) · los DOS primeros, y ninguno mas · "
            "el quinto es PIO_STATUS_BLOCK, que es un PUNTERO a handle-nada");
        e = dave_nt_by_name("NtCreateEvent");
        chk(e && dave_nt_thunk_hmask(e->id, &kn) == 0x0000u && kn,
            "NtCreateEvent(PHANDLE,ACCESS_MASK,…) · NINGUNO · el primero es un "
            "puntero A un handle, que se ensancha con ceros como cualquier "
            "direccion");
        e = dave_nt_by_name("NtDuplicateObject");
        chk(e && dave_nt_thunk_hmask(e->id, &kn) == 0x0007u && kn,
            "NtDuplicateObject · los TRES primeros son HANDLE y el cuarto es "
            "PHANDLE · la funcion que el goal usa para reducir derechos es "
            "justo la que mezcla las dos formas");
        e = dave_nt_by_name("NtTerminateProcess");
        chk(e && dave_nt_thunk_hmask(e->id, &kn) == 0x0001u && kn,
            "NtTerminateProcess(HANDLE,LONG) · solo el primero");

        /* LO QUE NO SE SABE, SE DICE · WIN32K no vive en winternl.h. */
        e = dave_nt_by_name("NtUserShowWindow");
        chk(e && (dave_nt_thunk_hmask(e->id, &kn), kn == 0),
            "las NtUser* de WIN32K no tienen firma conocida · sus parametros "
            "SI incluyen handles (un HWND lo es), asi que una mascara de cero "
            "no seria «ninguna regla»: seria la regla EQUIVOCADA");

        /* Y AHORA EL ENSANCHADO, CON LOS TRES CASOS QUE LA REGLA VIEJA
         * CONFUNDIA · el mismo 0xFFFFFFFF en tres posiciones distintas. */
        memset(e2e_mem, 0, sizeof(e2e_mem));
        uint32_t ap = (uint32_t)(E2E_BASE + 0xC00);
        uint32_t raw[4] = { 0xFFFFFFFFu,   /* param 0 · HANDLE      → signo */
                            0xFFFFFFFFu,   /* param 1 · HANDLE      → signo */
                            0xFFFFFFFFu,   /* param 2 · APC routine → ceros */
                            0xFFFFFFFFu }; /* param 3 · PVOID       → ceros */
        for (int i = 0; i < 4; ++i)
            memcpy(e2e_mem + (ap - E2E_BASE) + i * 4, &raw[i], 4);

        uint64_t a[DAVE_NT_MAX_ARGS];
        e = dave_nt_by_name("NtWriteFile");
        int rc2 = dave_nt_args_from_stack32(ap, 4,
                        dave_nt_thunk_hmask(e->id, &kn), &CTX.mem, a);
        chk(rc2 == DAVE_FRAME_OK, "el marco se decodifica");
        chk(a[0] == 0xFFFFFFFFFFFFFFFFull && a[1] == 0xFFFFFFFFFFFFFFFFull,
            "los dos HANDLE salen con signo · «yo mismo» sigue siendo «yo "
            "mismo» del otro lado");
        chk(a[2] == 0x00000000FFFFFFFFull && a[3] == 0x00000000FFFFFFFFull,
            "y los dos PUNTEROS salen con CEROS · con signo quedarian en "
            "0xFFFFFFFFFFFFFFFF, y entonces la telemetria informaria una "
            "direccion que el programa nunca nombro · para un sistema cuyo "
            "producto es la procedencia, eso es peor que no contestar");

        /* Y el pseudo-handle del HILO · el otro de los dos, que la regla
         * vieja tambien reconocia por su valor. */
        uint32_t t2[2] = { 0xFFFFFFFEu, 0xFFFFFFFEu };
        memcpy(e2e_mem + (ap - E2E_BASE), &t2[0], 4);
        memcpy(e2e_mem + (ap - E2E_BASE) + 4, &t2[1], 4);
        rc2 = dave_nt_args_from_stack32(ap, 2,
                    dave_nt_thunk_hmask(dave_nt_by_name("NtWriteFile")->id, &kn),
                    &CTX.mem, a);
        chk(rc2 == DAVE_FRAME_OK && a[0] == 0xFFFFFFFFFFFFFFFEull,
            "NtCurrentThread() tambien · y por ser HANDLE, no por valer -2");
    }

    grp("11 · UN ULONG EN LA PILA TRAE BASURA EN LOS CUATRO BYTES DE ARRIBA");
    {
        /* El ABI de x64 le da OCHO bytes a cada argumento de la pila, pero el
         * llamador escribe SOLO los cuatro bajos de un `ULONG`.  Los cuatro
         * altos son lo que hubiera ahi.
         *
         * Comparar el qword entero contra una constante es preguntar por
         * basura.  Paso de verdad, y la traza de la caja lo dijo asi:
         *
         *     [TRAZA] allocEx a0=ffffffffffffffff a5=0 a6=100000000
         *
         * `ParameterCount` valia CERO y el hueco traia 0x100000000.  daVE
         * concluia «tiene parametros extendidos», contestaba NOT_IMPLEMENTED,
         * y el oraculo seguia usando un puntero que acababa de liberar.
         *
         * Es el MISMO hecho que el thunk de WoW64, visto desde el otro lado:
         * alla hay que ENSANCHAR de 32 a 64 sabiendo que es cada argumento, y
         * aca hay que ESTRECHAR por la misma razon.
         *
         * Se prueba sobre `NtWriteFile`, cuyo `Length` (el septimo, en la
         * pila) es un ULONG: con basura arriba tiene que escribir EXACTAMENTE
         * los mismos bytes. */
        e2e_n = 0;
        dave_handle_t h = 0;
        chk(dave_io_console_open(&CTX, DAVE_GENERIC_WRITE, &h)
                == DAVE_STATUS_SUCCESS, "la consola esta abierta");

        static const char msg[] = "basura arriba\n";
        const uint32_t LEN = (uint32_t)(sizeof(msg) - 1);
        memcpy(e2e_mem + (E2E_BUF - E2E_BASE), msg, LEN);

        uint64_t rsp = E2E_BASE + 0x800;
        e2e_poke(rsp + 0x28, E2E_IOSB);
        e2e_poke(rsp + 0x30, E2E_BUF);
        /* EL VENENO · los cuatro de arriba puestos, los cuatro de abajo con
         * el largo de verdad.  Es exactamente lo que deja un compilador que
         * escribe la mitad del hueco. */
        e2e_poke(rsp + 0x38, 0xDEADBEEF00000000ull | LEN);
        e2e_poke(rsp + 0x40, 0);
        e2e_poke(rsp + 0x48, 0);

        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rax = 8; f.r10 = h; f.rsp = rsp; f.rip = 0x7FF600001230;
        uint64_t out = 0;
        chk(dave_nt_dispatch_frame(&CTX, 26100, &f, &CTX.mem, &out)
                == DAVE_STATUS_SUCCESS, "la escritura se despacha igual");
        chk(e2e_n == LEN,
            "y sale EXACTAMENTE el largo de los cuatro bytes bajos · con el "
            "qword entero el largo seria 0xDEADBEEF0000000E, o sea 60 EiB");
        chk(memcmp(e2e_sink, msg, LEN) == 0, "y el texto es el que era");
    }

    printf("dave_frame_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
