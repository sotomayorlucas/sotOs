/*
 * daVE · Hito 1a · la prueba de aceptacion, del lado del host.
 *
 * El criterio del hito es «el cargador carga y el .exe imprime por un
 * NtWriteFile minimo».  Esto lo comprueba entero MENOS la capa de sotKernel:
 *
 *   PE real  →  parse  →  materializar  →  plan  →  mapear (backend falso)
 *            →  el frame que el propio codigo del PE deja en la pila
 *            →  despacho por numero de syscall del build 26100
 *            →  el texto sale por la consola.
 *
 * LO QUE ESTO ATA, Y QUE NINGUNA PRUEBA ANTERIOR ATABA
 *
 * El generador del PE (tools/dave-make-hello-pe.py) y el decodificador de
 * frames (dave/nt/frame.c) tienen que estar de acuerdo sobre DOS convenciones,
 * y cada uno las tiene escritas por su lado:
 *
 *   · el numero de syscall de NtWriteFile en el build que daVE dice ser;
 *   · donde caen los argumentos del quinto en adelante.
 *
 * Dos registros del mismo hecho es el defecto que este arbol viene pagando.
 * Aqui no se pueden separar: el test LEE los numeros del .exe generado y los
 * resuelve contra la tabla extraida del ntdll real, y arma la pila como la
 * arma el codigo del PE.  Si uno de los dos cambia, esto falla.
 */
#include "../../../dave/pe/pe.h"
#include "../../../dave/vm/mapper.h"
#include "../../../dave/nt/frame.h"
#include "../../../dave/nt/io.h"
#include "../../../dave/nt_syscalls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define BUILD 26100

/* ── el "vspace" de la caja · plano, con base ─────────────────────────────*/
#define VBASE 0x140000000ull
#define VSIZE 0x4000u
static uint8_t  vmem[VSIZE];
static uint8_t  vmapped[VSIZE / 4096];
static int      vprot[VSIZE / 4096];

/* La pila de la caja · en otra direccion, como en un proceso real. */
#define SBASE 0x200000ull
#define SSIZE 0x2000u
static uint8_t smem[SSIZE];

static int in_v(uint64_t a, size_t n) { return a >= VBASE && a + n <= VBASE + VSIZE; }
static int in_s(uint64_t a, size_t n) { return a >= SBASE && a + n <= SBASE + SSIZE; }

static int m_read(void *u, uint64_t a, void *d, size_t n)
{
    (void)u;
    if (in_v(a, n)) { memcpy(d, vmem + (a - VBASE), n); return 0; }
    if (in_s(a, n)) { memcpy(d, smem + (a - SBASE), n); return 0; }
    return -1;
}
static int m_write(void *u, uint64_t a, const void *s, size_t n)
{
    (void)u;
    if (in_v(a, n)) { memcpy(vmem + (a - VBASE), s, n); return 0; }
    if (in_s(a, n)) { memcpy(smem + (a - SBASE), s, n); return 0; }
    return -1;
}

static int be_map(void *u, uint64_t v, uint64_t n, int prot)
{
    (void)u;
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t pg = (v + i * 4096 - VBASE) / 4096;
        if (pg < VSIZE / 4096) { vmapped[pg] = 1; vprot[pg] = prot; }
    }
    return 0;
}
static int be_copy(void *u, uint64_t v, const void *s, uint64_t n)
{ (void)u; if (!in_v(v, (size_t)n)) return -1; memcpy(vmem + (v - VBASE), s, (size_t)n); return 0; }
static void be_unmap(void *u, uint64_t v, uint64_t n)
{ (void)u; (void)v; (void)n; }

static char   out_buf[512];
static size_t out_n;
static void con_out(void *u, const uint8_t *b, size_t n)
{ (void)u; if (out_n + n <= sizeof(out_buf)) { memcpy(out_buf + out_n, b, n); out_n += n; } }

static dave_handle_table_t HT;
static dave_console_t      CON;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

static void spoke(uint64_t a, uint64_t v) { memcpy(smem + (a - SBASE), &v, 8); }

/* Busca `4c 8b d1 b8 <imm32>` — el prologo de un stub de ntdll — a partir de
 * `from`.  Devuelve el numero de syscall o -1.  Leerlo del .exe y no
 * escribirlo aqui es lo que ata el generador con la tabla. */
static long find_stub_sysno(const uint8_t *img, size_t len, size_t *from)
{
    for (size_t i = *from; i + 8 < len; ++i)
        if (img[i] == 0x4C && img[i+1] == 0x8B && img[i+2] == 0xD1 &&
            img[i+3] == 0xB8) {
            uint32_t n;
            memcpy(&n, img + i + 4, 4);
            *from = i + 8;
            return (long)n;
        }
    return -1;
}

int main(void)
{
    printf("dave_hito1a\n");

    static uint8_t fb[8192];
    size_t flen = 0;
    {
        FILE *f = fopen("src/test/dave-pe/hello_syscall.exe", "rb");
        if (!f) {
            printf("    FALLA · no se pudo abrir el PE · "
                   "corre tools/dave-make-hello-pe.py\n");
            return 1;
        }
        flen = fread(fb, 1, sizeof(fb), f);
        fclose(f);
    }

    dave_pe_image_t img;
    dave_map_plan_t plan;

    grp("1 · el PE generado es un PE32+ valido y sin importaciones");
    {
        chk(dave_pe_parse(fb, flen, &img) == DAVE_PE_OK, "parsea");
        chk(img.image_base == VBASE, "ImageBase 0x140000000");
        chk(img.entry_rva == 0x1000, "entry en 0x1000");
        chk(img.n_sections == 1, "una sola seccion");
        chk(img.import_rva == 0,
            "SIN importaciones · no necesita ntdll, hace `syscall` directo");
        chk(img.subsystem == 3, "subsistema de consola");
    }

    grp("2 · se carga · plan, derechos y contenido");
    {
        static uint8_t image[VSIZE];
        memset(image, 0, sizeof(image));
        chk(dave_pe_layout(fb, flen, &img, image, sizeof(image),
                           img.image_base, NULL, NULL) == DAVE_PE_OK,
            "materializa");
        chk(dave_map_plan(&img, img.image_base, &plan) == DAVE_MAP_OK, "planifica");
        dave_map_backend_t be = { NULL, be_map, be_copy, be_unmap };
        memset(vmem, 0, sizeof(vmem));
        memset(vmapped, 0, sizeof(vmapped));
        chk(dave_map_apply(&plan, image, sizeof(image), &be, NULL) == DAVE_MAPPER_OK,
            "mapea");
        chk(dave_map_plan_prot_at(&plan, img.image_base + img.entry_rva)
                == (DAVE_PROT_READ | DAVE_PROT_EXEC),
            "el entry point esta en una pagina R-X");
        chk(vmem[0] == 'M' && vmem[1] == 'Z', "la firma MZ, en la base");
        /* El primer byte del entry es `sub rsp, 0x68` · si el cargador se
         * hubiera desplazado una pagina, esto seria otra cosa. */
        chk(vmem[0x1000] == 0x48 && vmem[0x1001] == 0x83 && vmem[0x1002] == 0xEC,
            "y en el entry point esta la primera instruccion del codigo");
    }

    grp("3 · los numeros de syscall del .exe son los del build que daVE dice ser");
    {
        size_t at = 0x1000;
        long a = find_stub_sysno(vmem, sizeof(vmem), &at);
        long b = find_stub_sysno(vmem, sizeof(vmem), &at);
        chk(a >= 0 && b >= 0, "hay dos stubs con la forma de ntdll");
        const char *na = a >= 0 ? dave_nt_raw_syscall_name(BUILD, (uint32_t)a) : NULL;
        const char *nb = b >= 0 ? dave_nt_raw_syscall_name(BUILD, (uint32_t)b) : NULL;
        chk(na && strcmp(na, "NtWriteFile") == 0,
            "el primero resuelve a NtWriteFile contra la tabla del ntdll real");
        chk(nb && strcmp(nb, "NtTerminateProcess") == 0,
            "y el segundo a NtTerminateProcess");
    }

    /* Donde quedo el mensaje dentro de la imagen · se BUSCA, no se calcula:
     * el test no tiene por que saber como el generador ordena la seccion. */
    uint64_t msg_va = 0; size_t msg_len = 0;
    for (size_t i = 0x1000; i + 5 < sizeof(vmem); ++i)
        if (memcmp(vmem + i, "daVE:", 5) == 0) {
            msg_va = VBASE + i;
            msg_len = strlen((const char *)vmem + i);
            break;
        }

    grp("4 · EL HITO · el .exe imprime");
    {
        chk(msg_va != 0, "el mensaje esta en la imagen cargada");
        dave_ht_init(&HT);
        dave_prov_init(&PROV);
        memset(&CON, 0, sizeof(CON));
        CON.out = con_out; CON.obj_id = 0x1001; CON.cap = 0xC0FFEE;
        memset(&C, 0, sizeof(C));
        C.ht = &HT; C.con = &CON; C.prov = &PROV;
        C.mem.read = m_read; C.mem.write = m_write;
        C.pid = 1; C.tid = 1; C.self_process_id = 0x9001;
        chk(dave_io_register() == 5, "se registran las cinco de E/S (con NtDeviceIoControlFile, la consola · K3)");
        chk(dave_proc_register() == 3, "y NtTerminateProcess + NtOpenProcess + NtCreateUserProcess");
        dave_prov_install(&PROV, 1, 1);

        /* La convencion de entrada del Hito 1a · daVE deja el HANDLE en rcx. */
        dave_handle_t h = 0;
        chk(dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h) == DAVE_STATUS_SUCCESS,
            "daVE abre la consola antes de arrancar la caja");

        /* La pila, como la deja el codigo del PE:
         *   sub rsp,0x68 · los argumentos 5..9 en [rsp+0x20..0x40] · call
         * El `call` empuja la direccion de retorno, asi que dentro del stub
         * rsp vale 8 menos y los argumentos quedan en +0x28..+0x48. */
        memset(smem, 0, sizeof(smem));
        uint64_t rsp_call = SBASE + 0x1000;      /* rsp tras el `sub` */
        uint64_t iosb     = rsp_call + 0x50;
        spoke(rsp_call + 0x20, iosb);            /* arg5 IoStatusBlock */
        spoke(rsp_call + 0x28, msg_va);          /* arg6 Buffer */
        spoke(rsp_call + 0x30, msg_len);         /* arg7 Length */
        spoke(rsp_call + 0x38, 0);               /* arg8 ByteOffset */
        spoke(rsp_call + 0x40, 0);               /* arg9 Key */
        uint64_t rsp_sys = rsp_call - 8;         /* el `call` empujo el retorno */
        spoke(rsp_sys, VBASE + 0x1042);          /* la direccion de retorno */

        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rax = 8;               /* el stub puso NtWriteFile en eax */
        f.r10 = h;               /* mov r10, rcx  ·  rcx traia el HANDLE */
        f.rcx = VBASE + 0x1042;  /* lo que `syscall` deja en rcx */
        f.rsp = rsp_sys;
        f.rip = VBASE + 0x1057;

        out_n = 0;
        uint64_t out = 0;
        chk(dave_nt_dispatch_frame(&C, BUILD, &f, &C.mem, &out)
                == DAVE_STATUS_SUCCESS, "NtWriteFile devuelve SUCCESS");
        chk(out_n == msg_len &&
            memcmp(out_buf, vmem + (msg_va - VBASE), msg_len) == 0,
            "y el texto del .exe sale por la consola, exacto");
        printf("      consola: %.*s", (int)out_n, out_buf);

        uint64_t info = 0;
        memcpy(&info, smem + (iosb - SBASE) + 8, 8);
        chk(info == msg_len, "IoStatusBlock.Information = bytes escritos");
    }

    grp("5 · y termina · NtTerminateProcess con handle nulo es «yo mismo»");
    {
        dave_nt_frame_t f; memset(&f, 0, sizeof(f));
        f.rax = 44;          /* NtTerminateProcess en 26100 */
        f.r10 = 0;           /* ProcessHandle = NULL */
        f.rdx = 0;           /* ExitStatus = 0 */
        f.rsp = SBASE + 0x800;
        uint64_t out = 0;
        chk(C.exit_requested == 0, "antes de llamar, la caja no esta saliendo");
        chk(dave_nt_dispatch_frame(&C, BUILD, &f, &C.mem, &out)
                == DAVE_STATUS_SUCCESS, "devuelve SUCCESS");
        chk(C.exit_requested == 1, "y queda marcada la intencion de terminar");
        chk(C.exit_status == 0, "con el codigo de salida");
        /* Quien desmonta la caja es el bucle de faults · el handler no mata. */
        f.rdx = 3;
        chk(dave_nt_dispatch_frame(&C, BUILD, &f, &C.mem, &out) == 0xC000010Au,
            "una segunda llamada dice PROCESS_IS_TERMINATING");
        chk(C.exit_status == 0,
            "y NO reescribe el codigo de salida · el primero es el que vale");
    }

    grp("6 · el grafo vio la corrida entera");
    {
        dave_prov_event_t evs[128];
        size_t n = dave_prov_drain(&PROV, evs, 128);
        int write = 0, term = 0, open_ = 0, calls = 0;
        for (size_t i = 0; i < n; ++i) {
            if (evs[i].pred == DAVE_PRED_WRITE  && evs[i].status == 0) write++;
            if (evs[i].pred == DAVE_PRED_OPEN)                         open_++;
            if (evs[i].pred == DAVE_PRED_CALL)                         calls++;
            if (evs[i].pred == DAVE_PRED_DELETE &&
                evs[i].objkind == DAVE_OBJK_PROCESS)                   term++;
        }
        chk(open_ >= 1, "la apertura de la consola");
        chk(write == 1, "la escritura");
        chk(term  == 1, "y la terminacion · como salio la muestra");
        chk(calls >= 2, "mas la entrada de cada Nt* · el piso que no falla nunca");
        chk(PROV.dropped_events == 0, "sin descartes · el grafo esta completo");
    }

    printf("dave_hito1a · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
