/*
 * daVE · prueba de host de la E/S minima · Hito 1a.
 *
 * Lo que se prueba no es «imprime», que seria trivial.  Es que el HANDLE se
 * comporte como una capability en el unico lugar donde todavia se puede
 * comprobar barato:
 *
 *   · sin FILE_WRITE_DATA no se escribe, y no se escribe NADA;
 *   · un handle cerrado no vuelve;
 *   · un duplicado con menos derechos no recupera los del origen;
 *   · lo que no esta implementado lo DICE, en vez de ignorarlo y seguir.
 *
 * Y una propiedad que es facil de romper sin que se note: una escritura que
 * falla a la mitad no deja media escritura hecha.  NT valida el buffer entero
 * antes de escribir; si daVE escribiera la primera mitad, un binario podria
 * medir la diferencia — y medir diferencias es exactamente lo que hace el
 * malware que daVE existe para analizar.
 */
#include "../../../dave/nt/io.h"
#include "../../../dave/nt_table.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

/* ── memoria simulada de la caja ──────────────────────────────────────────*/
#define GBASE  0x200000u
#define GSIZE  8192u
static uint8_t  gmem[GSIZE];
static uint64_t g_deny_from = ~0ull;   /* direccion a partir de la cual falla */

static int gm_ok(uint64_t a, size_t n)
{
    if (a < GBASE || a + n > GBASE + GSIZE) return 0;
    if (a + n > g_deny_from) return 0;
    return 1;
}
static int gm_read(void *u, uint64_t a, void *dst, size_t n)
{ (void)u; if (!gm_ok(a, n)) return -1; memcpy(dst, gmem + (a - GBASE), n); return 0; }
static int gm_write(void *u, uint64_t a, const void *src, size_t n)
{ (void)u; if (!gm_ok(a, n)) return -1; memcpy(gmem + (a - GBASE), src, n); return 0; }

/* ── consola simulada ─────────────────────────────────────────────────────*/
static char  sink[16384];
static size_t sink_n;
static void sink_out(void *u, const uint8_t *b, size_t n)
{ (void)u; if (sink_n + n <= sizeof(sink)) { memcpy(sink + sink_n, b, n); sink_n += n; } }

static dave_handle_table_t HT;
static dave_console_t      CON;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

static void reset_all(void)
{
    memset(gmem, 0, sizeof(gmem));
    g_deny_from = ~0ull;
    sink_n = 0;
    dave_ht_init(&HT);
    dave_prov_init(&PROV);
    memset(&CON, 0, sizeof(CON));
    CON.out = sink_out; CON.obj_id = 0x1001; CON.cap = 0xC0FFEE;
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.con = &CON; C.prov = &PROV;
    C.mem.read = gm_read; C.mem.write = gm_write;
    C.pid = 7; C.tid = 7;
    dave_nt_stats_reset();
}

/* IO_STATUS_BLOCK en 0x200000, buffer en 0x200100. */
#define IOSB  ((uint64_t)GBASE)
#define BUF   ((uint64_t)GBASE + 0x100)

static uint32_t iosb_status(void)
{ uint32_t v; memcpy(&v, gmem + 0, 4); return v; }
static uint64_t iosb_info(void)
{ uint64_t v; memcpy(&v, gmem + 8, 8); return v; }

static uint32_t wr(dave_handle_t h, uint64_t iosb, uint64_t buf, uint32_t len,
                   uint64_t ev, uint64_t apc)
{
    uint64_t a[9] = { h, ev, apc, 0, iosb, buf, len, 0, 0 };
    uint64_t out = 0;
    return dave_nt_dispatch(&C, dave_nt_by_name("NtWriteFile")->id, a, &out);
}

static size_t put(const char *s)
{ size_t n = strlen(s); memcpy(gmem + 0x100, s, n); return n; }

static int prov_find(uint8_t pred, uint16_t id, dave_prov_event_t *out)
{
    dave_prov_event_t evs[64];
    size_t n = dave_prov_drain(&PROV, evs, 64);
    for (size_t i = 0; i < n; ++i)
        if (evs[i].pred == pred && evs[i].nt_id == id) { *out = evs[i]; return 1; }
    return 0;
}

int main(void)
{
    printf("dave_io_unit\n");

    grp("1 · el registro mueve la cobertura · impl deja de ser 0");
    {
        size_t cov[4];
        dave_nt_coverage(cov);
        chk(cov[DAVE_NT_IMPL] == 0, "antes de registrar no hay ninguna implementada");
        int n = dave_io_register();
        chk(n == 5, "se registran cinco · NtWriteFile, NtFlushBuffersFile, NtClose, NtDuplicateObject, NtDeviceIoControlFile (la consola, K3)");
        dave_nt_coverage(cov);
        chk(cov[DAVE_NT_IMPL] == 5, "la cobertura lo DERIVA, no se declara");
        printf("      cobertura · sin soporte=%zu stub=%zu parcial=%zu impl=%zu\n",
               cov[0], cov[1], cov[2], cov[3]);
    }

    grp("2 · el .exe imprime · el criterio del Hito 1a");
    {
        reset_all();
        dave_handle_t h = 0;
        chk(dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h) == DAVE_STATUS_SUCCESS,
            "abre la consola");
        chk(h != DAVE_HANDLE_NULL, "el handle no es nulo");
        size_t n = put("Hola desde daVE\n");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_SUCCESS, "escribe");
        chk(sink_n == n && memcmp(sink, "Hola desde daVE\n", n) == 0,
            "los bytes llegan a la consola, exactos");
        chk(iosb_status() == DAVE_STATUS_SUCCESS, "IoStatusBlock.Status = SUCCESS");
        chk(iosb_info() == n, "IoStatusBlock.Information = bytes escritos");
        chk(CON.n_writes == 1 && CON.bytes_written == n, "el objeto lo contabiliza");
    }

    grp("3 · HANDLES = CAPABILITIES · sin el derecho no se escribe");
    {
        reset_all();
        dave_io_register();
        dave_handle_t h = 0;
        chk(dave_io_console_open(&C, DAVE_GENERIC_READ, &h) == DAVE_STATUS_SUCCESS,
            "abre solo de lectura");
        size_t n = put("no deberia salir");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_ACCESS_DENIED,
            "STATUS_ACCESS_DENIED");
        chk(sink_n == 0, "y no sale NI UN BYTE");
        chk(iosb_status() == 0 && iosb_info() == 0,
            "el IOSB no se toca cuando el fallo es de validacion");
    }
    {
        /* La cadena completa: duplicar recortando y volver a intentar. */
        reset_all(); dave_io_register();
        dave_handle_t h = 0, d = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        chk(dave_ht_duplicate(&HT, h, &HT, DAVE_FILE_READ_DATA, 0, 0, &d)
                == DAVE_STATUS_SUCCESS, "duplica pidiendo solo lectura");
        size_t n = put("tampoco");
        chk(wr(d, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_ACCESS_DENIED,
            "el duplicado recortado no puede escribir");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_SUCCESS,
            "y el original sigue pudiendo · el recorte fue del hijo");
        chk(dave_ht_inv_no_escalation(&HT), "el invariante de no-escalacion aguanta");
    }
    {
        /* Pedir MAS al duplicar no amplia, y queda contado. */
        reset_all(); dave_io_register();
        dave_handle_t h = 0, d = 0;
        dave_io_console_open(&C, DAVE_GENERIC_READ, &h);
        dave_ht_duplicate(&HT, h, &HT, DAVE_GENERIC_WRITE, 0, 0, &d);
        size_t n = put("x");
        chk(wr(d, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_ACCESS_DENIED,
            "pedir GENERIC_WRITE al duplicar no lo consigue");
        chk(HT.n_escalation_att == 1, "y el intento queda REGISTRADO");
    }

    grp("4 · handle invalido, tipo equivocado, handle cerrado");
    {
        reset_all(); dave_io_register();
        size_t n = put("x");
        chk(wr(0x999, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_INVALID_HANDLE,
            "un handle que no existe");
        chk(wr(0, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_INVALID_HANDLE,
            "el handle nulo");

        dave_handle_t ev = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 2, DAVE_EVENT_ALL_ACCESS, 0, &ev);
        chk(wr(ev, IOSB, BUF, (uint32_t)n, 0, 0)
                == DAVE_STATUS_OBJECT_TYPE_MISMATCH,
            "un evento no es un archivo · y el NTSTATUS lo distingue");
        chk(sink_n == 0, "nada de eso escribe");
    }
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        size_t n = put("uno\n");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_SUCCESS, "escribe");
        uint64_t a[1] = { h }; uint64_t o = 0;
        uint16_t cid = dave_nt_by_name("NtClose")->id;
        chk(dave_nt_dispatch(&C, cid, a, &o) == DAVE_STATUS_SUCCESS, "cierra");
        chk(dave_nt_dispatch(&C, cid, a, &o) == DAVE_STATUS_INVALID_HANDLE,
            "cerrar dos veces falla · un handle cerrado no vuelve");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_INVALID_HANDLE,
            "y escribir por el handle cerrado tampoco");
        chk(sink_n == 4, "solo salieron los bytes de la escritura valida");
    }

    grp("5 · UN AVISO QUE NO SE VA A PODER DAR CANCELA LA E/S");
    {
        /* `NtWriteFile` lleva DOS formas de avisar que la operacion termino:
         * un evento que se señala y una APC que se encola.  Las dos estan
         * implementadas, pero esta caja de prueba no tiene ni almacen de
         * objetos ni estado de excepciones, o sea que no puede darlas.
         *
         * Lo que se comprueba aqui es que eso CANCELA la escritura en vez de
         * hacerla y callarse.  Escribir y no avisar es el stub silencioso
         * exacto: el programa espera un evento que nadie va a señalar, y el
         * cuelgue aparece lejisimos de la llamada. */
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        size_t n = put("con evento");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0x1234, 0) == DAVE_STATUS_NOT_IMPLEMENTED,
            "sin almacen de objetos no hay evento que señalar · se dice");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0x5678) == DAVE_STATUS_NOT_IMPLEMENTED,
            "y sin estado de excepciones no hay APC que encolar");
        chk(sink_n == 0,
            "y en ninguno de los dos casos se escribe · seria exito a medias");
    }
    {
        /* NtFlushBuffersFile devuelve exito, pero NO es un stub: valida. */
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        uint16_t fid = dave_nt_by_name("NtFlushBuffersFile")->id;
        uint64_t a[2] = { h, IOSB }; uint64_t o = 0;
        chk(dave_nt_dispatch(&C, fid, a, &o) == DAVE_STATUS_SUCCESS,
            "vaciar una consola es exito · no hay nada que vaciar");
        chk(iosb_status() == 0 && iosb_info() == 0, "y escribe el IOSB");
        a[0] = 0x999;
        chk(dave_nt_dispatch(&C, fid, a, &o) == DAVE_STATUS_INVALID_HANDLE,
            "pero con un handle invalido FALLA · eso es lo que lo separa de un stub");
    }

    grp("6 · TODO O NADA · un buffer que se corta no deja media escritura");
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        memset(gmem + 0x100, 'A', 1024);
        /* La segunda mitad del buffer no se puede leer. */
        g_deny_from = BUF + 512;
        chk(wr(h, IOSB, BUF, 1024, 0, 0) == DAVE_STATUS_ACCESS_VIOLATION,
            "STATUS_ACCESS_VIOLATION");
        chk(sink_n == 0,
            "y NO salio la primera mitad · NT valida el buffer entero antes");
        chk(C.n_probe_faults == 1, "el sondeo fallido se cuenta");
        chk(CON.bytes_written == 0, "el objeto no contabiliza una escritura que no paso");
    }
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        chk(wr(h, 0, BUF, 1, 0, 0) == DAVE_STATUS_ACCESS_VIOLATION,
            "IoStatusBlock nulo");
        chk(wr(h, IOSB, 0, 1, 0, 0) == DAVE_STATUS_ACCESS_VIOLATION,
            "Buffer nulo con Length > 0");
        chk(sink_n == 0, "ninguno escribe");
    }

    grp("7 · los tamaños · cero, y mas de un trozo");
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        chk(wr(h, IOSB, BUF, 0, 0, 0) == DAVE_STATUS_SUCCESS,
            "escribir cero bytes es exito, no error");
        chk(sink_n == 0, "y no sale nada");
        chk(iosb_info() == 0, "Information = 0");
        chk(CON.n_writes == 1, "pero la operacion SI ocurrio · se cuenta");
    }
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        for (int i = 0; i < 1000; ++i) gmem[0x100 + i] = (uint8_t)(i & 0xFF);
        chk(wr(h, IOSB, BUF, 1000, 0, 0) == DAVE_STATUS_SUCCESS,
            "1000 bytes · mas de tres trozos de 256");
        chk(sink_n == 1000, "salen los 1000");
        int same = 1;
        for (int i = 0; i < 1000; ++i)
            if ((uint8_t)sink[i] != (uint8_t)(i & 0xFF)) { same = 0; break; }
        chk(same, "y en ORDEN · un troceado mal hecho se nota aca y en ningun otro lado");
        chk(iosb_info() == 1000, "Information = 1000");
    }

    grp("8 · el grafo ve el OBJETO y la CAP, no solo la llamada");
    {
        reset_all(); dave_io_register();
        dave_prov_install(&PROV, 7, 7);
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        size_t n = put("graph\n");
        chk(wr(h, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_SUCCESS, "escribe");

        dave_prov_event_t e;
        uint16_t wid = dave_nt_by_name("NtWriteFile")->id;
        chk(prov_find(DAVE_PRED_WRITE, wid, &e), "hay un evento de ESCRITURA");
        chk(e.object == h, "el objeto es el handle, no una adivinanza");
        chk(e.extra == n, "y dice cuantos bytes");
        uint64_t caps[4]; int trunc = 0;
        int nc = dave_prov_capset_get(&PROV, e.capset, caps, 4, &trunc);
        chk(nc == 1 && caps[0] == CON.cap,
            "y la cap involucrada se resuelve a la de la consola");

        chk(prov_find(DAVE_PRED_CALL, wid, &e),
            "y el despachador emitio ademas la ENTRADA · el flujo de control");
        dave_prov_install(NULL, 0, 0);
    }
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE, &h);
        uint64_t a[1] = { h }; uint64_t o = 0;
        dave_nt_dispatch(&C, dave_nt_by_name("NtClose")->id, a, &o);
        dave_prov_event_t e;
        chk(prov_find(DAVE_PRED_DELETE, dave_nt_by_name("NtClose")->id, &e),
            "cerrar emite su evento · sin el, el grafo muestra abierto lo que se solto");
        chk(e.object == h, "sobre el handle correcto");
    }

    grp("9 · el estado viene por parametro · dos cajas no comparten consola");
    {
        reset_all(); dave_io_register();
        static dave_handle_table_t ht2; static dave_console_t con2;
        dave_ht_init(&ht2);
        memset(&con2, 0, sizeof(con2));
        con2.obj_id = 0x2002; con2.cap = 0xBEEF;   /* sin sink · no imprime */

        dave_io_ctx_t c2; memset(&c2, 0, sizeof(c2));
        c2.ht = &ht2; c2.con = &con2; c2.mem = C.mem; c2.pid = 9; c2.tid = 9;

        dave_handle_t h1 = 0, h2 = 0;
        dave_io_console_open(&C,  DAVE_GENERIC_WRITE, &h1);
        dave_io_console_open(&c2, DAVE_GENERIC_WRITE, &h2);

        size_t n = put("caja uno\n");
        chk(wr(h1, IOSB, BUF, (uint32_t)n, 0, 0) == DAVE_STATUS_SUCCESS,
            "la caja 1 escribe");
        chk(sink_n == n, "y sale por SU consola");

        /* El handle de la caja 2 no vale en la caja 1: mismo VALOR, otra
         * tabla.  Si el estado fuera global esto escribiria. */
        uint64_t a[9] = { h2, 0, 0, 0, IOSB, BUF, n, 0, 0 };
        uint64_t o = 0;
        dave_nt_dispatch(&c2, dave_nt_by_name("NtWriteFile")->id, a, &o);
        chk(sink_n == n, "lo que escribe la caja 2 NO sale por la consola de la 1");
        chk(con2.bytes_written == n, "salio por la suya");
    }

    grp("10 · K3 · la consola es un DISPOSITIVO · GetConsoleMode, WriteConsoleW y la informacion de salida por IOCTL");
    {
        reset_all(); dave_io_register();
        dave_handle_t h = 0;
        dave_io_console_open(&C, DAVE_GENERIC_WRITE | DAVE_GENERIC_READ, &h);
        const uint16_t io = dave_nt_by_name("NtDeviceIoControlFile")->id;
        #define IOC(fn, acc) ((0x50u << 16) | ((uint32_t)(acc) << 14) | ((uint32_t)(fn) << 2))
        uint64_t o = 0;
        /* GET_MODE · 4 bytes, el modo de fabrica de una consola de salida */
        { uint64_t a[10] = { h, 0, 0, 0, IOSB, IOC(0, 1), 0, 0, BUF, 4 };
          chk(dave_nt_dispatch(&C, io, a, &o) == DAVE_STATUS_SUCCESS && iosb_info() == 4, "GET_MODE contesta 4 bytes");
          uint32_t m; memcpy(&m, gmem + 0x100, 4);
          chk(m == 3, "ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT"); }
        /* SET_MODE y se relee */
        { uint32_t m = 7; memcpy(gmem + 0x100, &m, 4);
          uint64_t a[10] = { h, 0, 0, 0, IOSB, IOC(1, 2), BUF, 4, 0, 0 };
          chk(dave_nt_dispatch(&C, io, a, &o) == DAVE_STATUS_SUCCESS, "SET_MODE se acepta");
          uint64_t b[10] = { h, 0, 0, 0, IOSB, IOC(0, 1), 0, 0, BUF + 0x40, 4 };
          dave_nt_dispatch(&C, io, b, &o); memcpy(&m, gmem + 0x140, 4);
          chk(m == 7, "y GET_MODE devuelve el que se puso"); }
        /* WRITE_CONSOLE · UTF-16 a la misma salida que NtWriteFile, en UTF-8 */
        { const uint16_t w[] = { 'h', 'o', 'l', 'a', ' ', 0x00F1, '\n' };
          memcpy(gmem + 0x100, w, sizeof(w)); sink_n = 0;
          uint64_t a[10] = { h, 0, 0, 0, IOSB, IOC(30, 2), BUF, sizeof(w), 0, 0 };
          chk(dave_nt_dispatch(&C, io, a, &o) == DAVE_STATUS_SUCCESS && iosb_status() == 0 && iosb_info() == sizeof(w),
              "WRITE_CONSOLE contesta los bytes que recibio");
          chk(sink_n == 8, "y salen 8 bytes de UTF-8 («ñ» son dos)"); }
        /* GET_OUTPUT_INFO · ancho y alto */
        { uint64_t a[10] = { h, 0, 0, 0, IOSB, IOC(34, 1), 0, 0, BUF, 100 };
          chk(dave_nt_dispatch(&C, io, a, &o) == DAVE_STATUS_SUCCESS && iosb_info() == 100, "GET_OUTPUT_INFO llena la estructura entera");
          int16_t wd; memcpy(&wd, gmem + 0x100 + 8, 2); chk(wd == 120, "120 columnas"); }
        /* IS_UNIX es de Wine · en Windows no existe */
        { uint64_t a[10] = { h, 0, 0, 0, IOSB, IOC(2, 0), 0, 0, 0, 0 };
          chk(dave_nt_dispatch(&C, io, a, &o) == 0xC0000010u, "IS_UNIX (de Wine) es INVALID_DEVICE_REQUEST, como en Windows"); }
        /* Otro handle no es la consola · sigue sin modelar */
        { dave_handle_t ev = 0; dave_ht_create(&HT, DAVE_OBJ_FILE, 0, 0x7777, DAVE_GENERIC_READ, 0, &ev);
          uint64_t a[10] = { ev, 0, 0, 0, IOSB, IOC(0, 1), 0, 0, BUF, 4 };
          chk(dave_nt_dispatch(&C, io, a, &o) == DAVE_STATUS_NOT_IMPLEMENTED, "un archivo que no es la consola sigue NOT_IMPLEMENTED"); }
        #undef IOC
    }

    printf("dave_io_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
