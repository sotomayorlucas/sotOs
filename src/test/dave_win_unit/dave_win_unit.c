/*
 * daVE · prueba de host de las VENTANAS · Hito 6.
 *
 * Lo que se ataca:
 *
 *   · las syscalls de WIN32K devuelven un VALOR, no un NTSTATUS · poner el
 *     status hace que crear una ventana conteste 0, que es «fallo» para el
 *     que llama, y el programa se va por su rama de error DESPUES de que la
 *     ventana se creo bien;
 *   · la clase tiene que estar REGISTRADA · es el error mas comun de un
 *     programa de Windows mal inicializado;
 *   · GetMessage devuelve 0 en WM_QUIT · ese cero es la condicion de salida
 *     del bucle de TODO programa de Windows, y devolver siempre 1 lo deja
 *     girando para siempre;
 *   · el MSG de x64 lleva 4 bytes de relleno tras `message` · sin ellos
 *     wParam se lee a caballo;
 *   · FindWindow sobre la clase de un depurador es una tecnica de evasion, y
 *     se CUENTA.
 */
#include "../../../dave/nt/win.h"
#include "../../../dave/nt/object.h"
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
static dave_prov_t         PROV;
static dave_win_t          WIN;
static dave_io_ctx_t       C;

#define UCLS ((uint64_t)GBASE + 0x40)
#define WSTR ((uint64_t)GBASE + 0x60)
#define UTIT ((uint64_t)GBASE + 0xA0)
#define WTIT ((uint64_t)GBASE + 0xC0)
#define WC   ((uint64_t)GBASE + 0x100)
#define MSGB ((uint64_t)GBASE + 0x200)
#define PS   ((uint64_t)GBASE + 0x280)

static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }

static void mk_us(uint64_t us, uint64_t ws, const char *s)
{
    uint16_t n = 0;
    for (; s[n]; ++n) { uint16_t w = (uint8_t)s[n];
                        memcpy(gm + (ws - GBASE) + n * 2, &w, 2); }
    uint16_t len = (uint16_t)(n * 2), maxl = (uint16_t)(len + 2);
    memcpy(gm + (us - GBASE), &len, 2);
    memcpy(gm + (us - GBASE) + 2, &maxl, 2);
    put64(us + 8, ws);
}

static dave_nt_objstore_t OBJS;

static void reset(void)
{
    memset(gm, 0xEE, sizeof(gm));
    dave_ht_init(&HT); dave_prov_init(&PROV); dave_win_init(&WIN);
    dave_objs_init(&OBJS);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.prov = &PROV; C.win = &WIN; C.objs = &OBJS;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3; C.wnd_bitmap = 0x7FFE10020000ull;
    dave_nt_stats_reset();
}

static uint64_t ntv(const char *name, const uint64_t *a, uint32_t *st_out)
{
    uint64_t out = 0;
    uint32_t st = dave_nt_dispatch(&C, dave_nt_by_name(name)->id,
                                   (uint64_t *)a, &out);
    if (st_out) *st_out = st;
    return out;
}

#define S_OK        0x00000000u
#define S_NOT_FOUND 0xC0000034u
#define S_EXISTS    0x40000000u

int main(void)
{
    printf("dave_win_unit\n");
    chk(dave_win_register() == 20, "se registran las 20 Nt* de ventanas");

    grp("1 · la clase tiene que estar REGISTRADA");
    {
        reset();
        mk_us(UCLS, WSTR, "daVEwnd");
        mk_us(UTIT, WTIT, "daVE");
        uint32_t st = 0;
        uint64_t cw[15] = { 0, UCLS, 0, UTIT, 0, 10, 20, 320, 240, 0,0,0,0,0,0 };
        chk(ntv("NtUserCreateWindowEx", cw, &st) == 0 && st == S_NOT_FOUND,
            "sin clase registrada NO hay ventana · crearla igual dejaria sin "
            "wndproc a la que recibe los mensajes");

        memset(gm + (WC - GBASE), 0, 80);
        { uint32_t sz = 80; memcpy(gm + (WC - GBASE), &sz, 4); }
        put64(WC + 8, 0x140009000);                 /* lpfnWndProc */
        uint64_t rc[7] = { WC, UCLS, 0,0,0,0,0 };
        chk(ntv("NtUserRegisterClassExWOW", rc, &st) != 0 && st == S_OK,
            "se registra y devuelve un ATOM");
        chk(ntv("NtUserRegisterClassExWOW", rc, &st) == 0 && st == S_EXISTS,
            "registrarla DOS VECES falla · decirle que si le esconde al "
            "programa un error de inicializacion doble");
    }

    grp("2 · crear · el HWND es el VALOR, no el NTSTATUS");
    {
        reset();
        mk_us(UCLS, WSTR, "daVEwnd");
        mk_us(UTIT, WTIT, "daVE");
        memset(gm + (WC - GBASE), 0, 80);
        put64(WC + 8, 0x140009000);
        uint64_t rc[7] = { WC, UCLS, 0,0,0,0,0 };
        ntv("NtUserRegisterClassExWOW", rc, 0);

        uint32_t st = 0;
        uint64_t cw[15] = { 0, UCLS, 0, UTIT, 0, 10, 20, 320, 240, 0,0,0,0,0,0 };
        uint64_t h = ntv("NtUserCreateWindowEx", cw, &st);
        chk(st == S_OK && h != 0, "la ventana se crea");
        chk(h > 0x10000,
            "y el HWND NO es 1 · en Windows son punteros del kernel, y "
            "arrancar en 1 invita a que alguien lo trate como indice");

        dave_wnd_t *w = dave_win_by_handle(&WIN, h);
        chk(w && w->w == 320 && w->h == 240, "con su rectangulo");
        chk(w && !strcmp(w->title, "daVE"), "y su titulo");
        chk(w && w->wndproc == 0x140009000, "y el wndproc DE SU CLASE");

        /* Y el segundo HWND no es consecutivo. */
        uint64_t h2 = ntv("NtUserCreateWindowEx", cw, &st);
        chk(h2 != 0 && h2 != h + 1,
            "dos HWND seguidos no son N y N+1 · un HWND consecutivo invita a "
            "tratarlo como indice");
    }

    grp("3 · el bucle de mensajes · y el CERO que lo termina");
    {
        reset();
        mk_us(UCLS, WSTR, "c"); mk_us(UTIT, WTIT, "t");
        memset(gm + (WC - GBASE), 0, 80);
        uint64_t rc[7] = { WC, UCLS, 0,0,0,0,0 };
        ntv("NtUserRegisterClassExWOW", rc, 0);
        uint64_t cw[15] = { 0, UCLS, 0, UTIT, 0, 0,0, 100, 100, 0,0,0,0,0,0 };
        uint64_t h = ntv("NtUserCreateWindowEx", cw, 0);

        uint64_t sw[2] = { h, 5 };
        chk(ntv("NtUserShowWindow", sw, 0) == 0, "ShowWindow devuelve el estado ANTERIOR");
        chk(dave_win_by_handle(&WIN, h)->visible, "y ahora es visible");

        uint64_t gm_[4] = { MSGB, 0, 0, 0 };
        uint32_t st = 0;
        chk(ntv("NtUserGetMessage", gm_, &st) == 1, "hay mensaje · WM_CREATE");
        chk(get64(MSGB) == h, "con su hwnd");
        chk(get32(MSGB + 8) == DAVE_WM_CREATE, "y su mensaje");
        chk(ntv("NtUserGetMessage", gm_, &st) == 1, "y otro · WM_PAINT");
        chk(get32(MSGB + 8) == DAVE_WM_PAINT, "WM_PAINT tras mostrarla");

        chk(ntv("NtUserGetMessage", gm_, &st) == 0,
            "y despues CERO · ese cero es la condicion de salida del bucle de "
            "TODO programa de Windows · devolver siempre 1 lo deja girando, y "
            "una caja que gira sin faultear no se puede desalojar");
        chk(get32(MSGB + 8) == DAVE_WM_QUIT, "con WM_QUIT");
    }

    grp("3b · PeekMessage y DispatchMessage · la otra mitad del bucle");
    {
        reset();
        mk_us(UCLS, WSTR, "c"); mk_us(UTIT, WTIT, "t");
        memset(gm + (WC - GBASE), 0, 80);
        uint64_t rc[7] = { WC, UCLS, 0,0,0,0,0 };
        ntv("NtUserRegisterClassExWOW", rc, 0);
        uint64_t cw[15] = { 0, UCLS, 0, UTIT, 0, 0,0, 1,1, 0,0,0, 0, 0, 0 };
        uint64_t h = ntv("NtUserCreateWindowEx", cw, 0);
        (void)h;

        /* PeekMessage con PM_REMOVE saca el mensaje. */
        uint64_t pm[5] = { MSGB, 0, 0, 0, 1 /*PM_REMOVE*/ };
        uint32_t st = 0;
        chk(ntv("NtUserPeekMessage", pm, &st) == 1,
            "PeekMessage encuentra el WM_CREATE");
        chk(get32(MSGB + 8) == DAVE_WM_CREATE, "con su mensaje");

        /* PeekMessage sin PM_REMOVE no lo saca. */
        uint64_t pm2[5] = { MSGB, 0, 0, 0, 0 };
        chk(ntv("NtUserPeekMessage", pm2, &st) == 1,
            "PeekMessage sin REMOVE sigue viendo el siguiente");
        chk(ntv("NtUserPeekMessage", pm2, &st) == 1,
            "y lo sigue viendo · no se saco");

        /* DispatchMessage devuelve 0 · daVE no llama al wndproc. */
        uint64_t dm[1] = { MSGB };
        chk(ntv("NtUserDispatchMessage", dm, &st) == 0,
            "DispatchMessage devuelve 0 · daVE no llama al wndproc");
    }

    grp("4 · el MSG de x64 lleva relleno tras `message`");
    {
        reset();
        mk_us(UCLS, WSTR, "c"); mk_us(UTIT, WTIT, "t");
        memset(gm + (WC - GBASE), 0, 80);
        uint64_t rc[7] = { WC, UCLS, 0,0,0,0,0 };
        ntv("NtUserRegisterClassExWOW", rc, 0);
        uint64_t cw[15] = { 0, UCLS, 0, UTIT, 0, 0,0,1,1, 0,0,0, 0xABCDEF, 0,0 };
        uint64_t h = ntv("NtUserCreateWindowEx", cw, 0);
        (void)h;
        uint64_t gm_[4] = { MSGB, 0, 0, 0 };
        ntv("NtUserGetMessage", gm_, 0);
        chk(get64(MSGB + 16) == 0,
            "wParam en +0x10 · si `message` no llevara los 4 de relleno, "
            "wParam se leeria a caballo");
        chk(get64(MSGB + 24) == 0xABCDEF,
            "y lParam en +0x18 con el CreateParams · es el puntero que un "
            "programa usa para encontrar SU estado desde el wndproc");
    }

    grp("5 · pintar · y el desbalance se CUENTA");
    {
        reset();
        mk_us(UCLS, WSTR, "c"); mk_us(UTIT, WTIT, "t");
        memset(gm + (WC - GBASE), 0, 80);
        uint64_t rc[7] = { WC, UCLS, 0,0,0,0,0 };
        ntv("NtUserRegisterClassExWOW", rc, 0);
        uint64_t cw[15] = { 0, UCLS, 0, UTIT, 0, 0,0,1,1, 0,0,0,0,0,0 };
        uint64_t h = ntv("NtUserCreateWindowEx", cw, 0);

        uint64_t bp[2] = { h, PS };
        chk(ntv("NtUserBeginPaint", bp, 0) == C.wnd_bitmap,
            "BeginPaint devuelve el bitmap como HDC · divergencia ANOTADA, y "
            "es lo minimo para que «pintar» signifique algo observable");
        chk(dave_win_by_handle(&WIN, h)->painting, "queda en pintura");
        uint64_t ep[2] = { h, PS };
        chk(ntv("NtUserEndPaint", ep, 0) == 1, "EndPaint");
        chk(WIN.n_painted_total == 1, "y se cuenta");
        chk(C.n_endpaint_unbalanced == 0, "balanceado");

        ntv("NtUserEndPaint", ep, 0);
        chk(C.n_endpaint_unbalanced == 1,
            "un EndPaint sin BeginPaint se CUENTA · suele venir con una rama "
            "de error mal escrita, y saberlo ayuda a leer la corrida");
    }

    grp("6 · FindWindow · la evasion que hay que poder ver");
    {
        reset();
        mk_us(UCLS, WSTR, "OLLYDBG");
        uint64_t fw[5] = { 0, 0, UCLS, 0, 0 };
        uint32_t st = 0;
        chk(ntv("NtUserFindWindowEx", fw, &st) == 0 && st == S_OK,
            "no hay ninguna · es la VERDAD, y que sea lo que la muestra "
            "quiere oir es una casualidad afortunada, no una mentira");
        chk(WIN.n_findwindow == 1,
            "pero SE CUENTA · buscar la ventana de un depurador por su clase "
            "es una tecnica, y contarla es lo que la hace visible");
    }

    grp("7 · destruir · y un handle que no existe");
    {
        reset();
        uint64_t dw[1] = { 0xDEAD };
        uint32_t st = 0;
        ntv("NtUserDestroyWindow", dw, &st);
        chk(st == DAVE_STATUS_INVALID_HANDLE,
            "un HWND que no existe: INVALID_HANDLE");
    }


    grp("LA ESTACION DE VENTANAS Y EL ESCRITORIO · el limite de la ENTRADA");
    {
        reset();
        dave_win_register();

        /* No son adornos: un proceso solo ve las ventanas de SU estacion y
         * SU escritorio.  Por eso crearse un escritorio propio es como una
         * muestra corre algo sin que aparezca en la pantalla del usuario. */
        uint32_t st = 0;
        uint64_t a[1] = { 0 };
        uint64_t h1 = ntv("NtUserGetProcessWindowStation", a, &st);
        chk(st == 0 && h1 != 0, "hay una estacion de ventanas");

        const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)h1);
        chk(e != NULL, "y el handle esta en la tabla · es una capacidad como "
                       "cualquier otra");
        chk(e && strcmp(dave_obj_type_name(e->type), "WindowStation") == 0,
            "de tipo \"WindowStation\" · es lo que `NtQueryObject` tiene que "
            "contestar, y un sistema al que le falte el tipo se detecta con "
            "una llamada");
        { dave_nt_obj_t *o = dave_objs_by_id(&OBJS, e->obj_id);
          chk(o && strstr(o->name, "windowstations") != NULL &&
              strstr(o->name, "winsta0") != NULL,
              "y su nombre es la RUTA COMPLETA bajo la sesion"); }

        /* PEDIRLA DOS VECES DA LA MISMA · dos objetos distintos harian que
         * dos handles del mismo proceso hablaran de estaciones distintas. */
        uint64_t h2 = ntv("NtUserGetProcessWindowStation", a, &st);
        chk(st == 0 && h2 != 0 && h2 != h1, "pedirla otra vez da OTRO handle");
        { const dave_handle_entry_t *e2 = dave_ht_lookup(&HT, (dave_handle_t)h2);
          chk(e2 && e2->obj_id == e->obj_id,
              "pero del MISMO objeto · la estacion es una sola"); }

        /* EL ESCRITORIO SE LLAMA `\Default`, A SECAS · NT no le pone la
         * estacion delante.  Ponersela seria «mejorarlo» hasta que deje de
         * coincidir con lo que contesta Windows. */
        uint64_t d[1] = { 3 /*tid*/ };
        uint64_t hd = ntv("NtUserGetThreadDesktop", d, &st);
        chk(st == 0 && hd != 0, "y hay un escritorio");
        { const dave_handle_entry_t *ed = dave_ht_lookup(&HT, (dave_handle_t)hd);
          chk(ed && strcmp(dave_obj_type_name(ed->type), "Desktop") == 0,
              "de tipo \"Desktop\"");
          dave_nt_obj_t *o = ed ? dave_objs_by_id(&OBJS, ed->obj_id) : 0;
          chk(o && strcmp(o->name, "\\Default") == 0,
              "y se llama `\\Default` a secas"); }
    }

    grp("8 · Create/Open/Close · el acceso decide el GrantedAccess");
    {
        reset();
        dave_win_register();
        uint32_t st = 0;

        /* ── Create con access=0 es ACCESS_DENIED · om.c:3731, 3752 ── */
        uint64_t cw[7] = { 0, 0, 0, 0, 0, 0, 0 };  /* access=0 */
        uint64_t hw = ntv("NtUserCreateWindowStation", cw, &st);
        chk(st == DAVE_STATUS_ACCESS_DENIED && hw == 0,
            "CreateWindowStation con access=0 → ACCESS_DENIED");

        /* ── Create con WINSTA_ALL_ACCESS funciona ── */
        uint64_t cw2[7] = { 0, 0x037F, 0, 0, 0, 0, 0 };  /* access=WINSTA_ALL_ACCESS */
        hw = ntv("NtUserCreateWindowStation", cw2, &st);
        chk(st == S_OK && hw != 0, "CreateWindowStation con WINSTA_ALL_ACCESS funciona");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)hw);
          chk(e && strcmp(dave_obj_type_name(e->type), "WindowStation") == 0,
              "y es una WindowStation"); }

        /* ── Open con WINSTA_ALL_ACCESS funciona ── */
        uint64_t ow[2] = { 0, 0x037F };
        uint64_t hw2 = ntv("NtUserOpenWindowStation", ow, &st);
        chk(st == S_OK && hw2 != 0, "OpenWindowStation con WINSTA_ALL_ACCESS funciona");

        /* ── Open con access=0 es ACCESS_DENIED · om.c:3742 ── */
        uint64_t ow0[2] = { 0, 0 };
        uint64_t hw3 = ntv("NtUserOpenWindowStation", ow0, &st);
        chk(st == DAVE_STATUS_ACCESS_DENIED && hw3 == 0,
            "OpenWindowStation con access=0 → ACCESS_DENIED");

        /* ── Close devuelve OK ── */
        uint64_t cl[1] = { hw2 };
        chk(ntv("NtUserCloseWindowStation", cl, &st) == S_OK,
            "CloseWindowStation funciona");

        /* ── CreateDesktop con access=0 → ACCESS_DENIED · om.c:3752 ── */
        uint64_t cd[6] = { 0, 0, 0, 0, 0, 0 };  /* default, access=0 */
        uint64_t hd = ntv("NtUserCreateDesktopEx", cd, &st);
        chk(st == DAVE_STATUS_ACCESS_DENIED && hd == 0,
            "CreateDesktopEx con access=0 → ACCESS_DENIED");

        /* ── CreateDesktop con DESKTOP_ALL_ACCESS funciona ── */
        uint64_t cd2[6] = { 0, 0, 0, 0, 0x01FF, 0 };
        hd = ntv("NtUserCreateDesktopEx", cd2, &st);
        chk(st == S_OK && hd != 0, "CreateDesktopEx con DESKTOP_ALL_ACCESS funciona");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)hd);
          chk(e && strcmp(dave_obj_type_name(e->type), "Desktop") == 0,
              "y es un Desktop"); }

        /* ── OpenDesktop con access=0 → GrantedAccess = DEFAULT · om.c:3759-3762 ── */
        uint64_t od[3] = { 0, 0, 0 };
        uint64_t hd2 = ntv("NtUserOpenDesktop", od, &st);
        chk(st == S_OK && hd2 != 0, "OpenDesktop con access=0 funciona");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)hd2);
          chk(e && e->access == 0x0081u /*DESKTOP_READOBJECTS|WRITEOBJECTS*/,
              "GrantedAccess = DESKTOP_READOBJECTS|WRITEOBJECTS (default)"); }

        /* ── OpenDesktop con DESKTOP_CREATEWINDOW → default|CREATEWINDOW ── */
        uint64_t od2[3] = { 0, 0, 0x0002 };
        uint64_t hd3 = ntv("NtUserOpenDesktop", od2, &st);
        chk(st == S_OK && hd3 != 0, "OpenDesktop con DESKTOP_CREATEWINDOW funciona");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)hd3);
          chk(e && e->access == 0x0083u /*0x0081|0x0002*/,
              "GrantedAccess = default|DESKTOP_CREATEWINDOW"); }

        /* ── OpenInputDesktop con access=0 → default ── */
        uint64_t oi[3] = { 0, 0, 0 };
        uint64_t hi = ntv("NtUserOpenInputDesktop", oi, &st);
        chk(st == S_OK && hi != 0, "OpenInputDesktop con access=0 funciona");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)hi);
          chk(e && e->access == 0x0081u,
              "GrantedAccess = default"); }

        /* ── OpenInputDesktop con DESKTOP_ENUMERATE → default|ENUMERATE ── */
        uint64_t oi2[3] = { 0, 0, 0x0040 };
        uint64_t hi2 = ntv("NtUserOpenInputDesktop", oi2, &st);
        chk(st == S_OK && hi2 != 0, "OpenInputDesktop con DESKTOP_ENUMERATE funciona");
        { const dave_handle_entry_t *e = dave_ht_lookup(&HT, (dave_handle_t)hi2);
          chk(e && e->access == 0x00C1u /*0x0081|0x0040*/,
              "GrantedAccess = default|DESKTOP_ENUMERATE"); }

        /* ── CloseDesktop funciona ── */
        uint64_t cld[1] = { hd2 };
        chk(ntv("NtUserCloseDesktop", cld, &st) == S_OK, "CloseDesktop funciona");
    }

    printf("dave_win_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
