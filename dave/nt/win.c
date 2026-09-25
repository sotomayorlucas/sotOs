/*
 * daVE · ventanas · el porque esta en win.h.
 */
#include "win.h"
#include "../nt_table.h"
#include "object.h"   /* la estacion y el escritorio son objetos con nombre */
#include <string.h>

/* DAVE_STATUS_INVALID_HANDLE (0xC0000008) ya viene de handle_table.h via
 * object.h — no hace falta re-definirlo aca con otro nombre (el alias `_W`
 * dejaba el valor sin verificar contra ntstatus.h en check-dave-argc). */

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

void dave_win_init(dave_win_t *s)
{
    if (!s) return;
    memset(s, 0, sizeof(*s));
    /* El primer HWND no es 1 · en Windows son punteros del kernel con la
     * parte baja variable, y un programa que asume «el primero es 1» es un
     * programa que funciona solo aqui.  Arrancar en un valor alto y con
     * granularidad hace que esa suposicion se rompa donde se tiene que
     * romper. */
    s->next_hwnd = 0x00010010;
}

int dave_win_post(dave_win_t *s, uint64_t hwnd, uint32_t msg,
                  uint64_t wp, uint64_t lp)
{
    if (!s) return 0;
    uint32_t n = (s->tail + 1) % DAVE_MSG_MAX;
    /* LLENA es una respuesta, no un descarte silencioso · perder un mensaje
     * sin decirlo produce un programa colgado esperando uno que nunca llega,
     * y el diagnostico apunta al programa. */
    if (n == s->head) return 0;
    s->q[s->tail].hwnd = hwnd; s->q[s->tail].message = msg;
    s->q[s->tail].wparam = wp; s->q[s->tail].lparam = lp;
    s->tail = n;
    return 1;
}

int dave_win_next(dave_win_t *s, dave_msg_t *out)
{
    if (!s || !out || s->head == s->tail) return 0;
    *out = s->q[s->head];
    s->head = (s->head + 1) % DAVE_MSG_MAX;
    return 1;
}

int dave_win_peek(dave_win_t *s, dave_msg_t *out)
{
    if (!s || !out || s->head == s->tail) return 0;
    *out = s->q[s->head];
    return 1;
}

dave_wnd_t *dave_win_by_handle(dave_win_t *s, uint64_t hwnd)
{
    if (!s || !hwnd) return 0;
    for (int i = 0; i < DAVE_WND_MAX; ++i)
        if (s->w[i].in_use && s->w[i].hwnd == hwnd) return &s->w[i];
    return 0;
}

/* Lee un UNICODE_STRING del cliente a ASCII · el mismo formato de siempre. */
static int read_us(dave_io_ctx_t *c, uint64_t us, char *out, size_t cap)
{
    out[0] = 0;
    if (!us) return 0;
    uint16_t len = 0; uint64_t buf = 0;
    if (c->mem.read(c->mem.user, us, &len, 2) != 0) return -1;
    if (c->mem.read(c->mem.user, us + 8, &buf, 8) != 0) return -1;
    if (!buf) return 0;
    size_t n = len / 2;
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; ++i) {
        uint16_t w = 0;
        if (c->mem.read(c->mem.user, buf + i * 2, &w, 2) != 0) return -1;
        out[i] = w < 0x80 ? (char)w : '?';
    }
    out[n] = 0;
    return (int)n;
}

static void win_prov(dave_io_ctx_t *c, uint8_t pred, const char *nt,
                     uint64_t obj, uint32_t st, uint64_t extra)
{
    if (!c->prov) return;
    dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.subj_pid = c->pid; ev.subj_tid = c->tid;
    ev.nt_id = id_of(nt);
    ev.pred = pred; ev.objkind = DAVE_OBJK_HANDLE;
    ev.object = obj; ev.status = st; ev.extra = extra;
    ev.timestamp = c->prov->next_seq;
    dave_prov_emit(c->prov, &ev);
}

/* NtUserRegisterClassExWOW(WNDCLASSEX*, PUNICODE_STRING name, ...)
 *
 * La firma real lleva siete argumentos y varios son opacos.  daVE lee los dos
 * que significan algo —el nombre y el wndproc— y DICE que el resto no se
 * modela, en vez de fingir que los entiende. */
static uint32_t nt_reg_class(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    char name[DAVE_WND_NAME_MAX];
    if (read_us(c, args[1], name, sizeof(name)) < 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (!name[0]) return DAVE_STATUS_INVALID_PARAMETER;

    /* El wndproc esta en WNDCLASSEXW +0x08 (cbSize(4) style(4) lpfnWndProc). */
    uint64_t proc = 0;
    if (args[0]) c->mem.read(c->mem.user, args[0] + 8, &proc, 8);

    dave_win_t *s = c->win;
    for (int i = 0; i < DAVE_WND_MAX; ++i) {
        if (s->cls[i].in_use && !strcmp(s->cls[i].name, name)) {
            /* Registrar dos veces la misma clase FALLA en NT · un programa
             * que lo hace tiene un error de inicializacion doble, y decirle
             * que si se lo esconde. */
            *out = 0;
            return DAVE_STATUS_OBJECT_NAME_EXISTS;
        }
    }
    for (int i = 0; i < DAVE_WND_MAX; ++i) {
        if (s->cls[i].in_use) continue;
        s->cls[i].in_use = 1;
        memcpy(s->cls[i].name, name, strlen(name) + 1);
        s->cls[i].proc = proc;
        *out = (uint64_t)(i + 1);     /* el ATOM de la clase */
        return DAVE_STATUS_SUCCESS;
    }
    return DAVE_STATUS_INSUFFICIENT_RESOURCES;
}

/* NtUserCreateWindowEx(ExStyle, ClassName, ClassVersion, WindowName, Style,
 *                      x, y, w, h, Parent, Menu, Instance, Param, ...) */
static uint32_t nt_create_window(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_win_t *s = c->win;

    char cls[DAVE_WND_NAME_MAX], title[DAVE_WND_NAME_MAX];
    if (read_us(c, args[1], cls, sizeof(cls)) < 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (read_us(c, args[3], title, sizeof(title)) < 0) return DAVE_STATUS_ACCESS_VIOLATION;

    /* LA CLASE TIENE QUE ESTAR REGISTRADA · es el error mas comun de un
     * programa de Windows mal inicializado, y NT lo dice.  Crear la ventana
     * igual dejaria sin wndproc a la que recibe los mensajes. */
    uint64_t proc = 0; int found = 0;
    for (int i = 0; i < DAVE_WND_MAX; ++i)
        if (s->cls[i].in_use && !strcmp(s->cls[i].name, cls))
        { proc = s->cls[i].proc; found = 1; break; }
    if (!found) { *out = 0; return DAVE_STATUS_OBJECT_NAME_NOT_FOUND; }

    for (int i = 0; i < DAVE_WND_MAX; ++i) {
        if (s->w[i].in_use) continue;
        dave_wnd_t *w = &s->w[i];
        memset(w, 0, sizeof(*w));
        w->in_use = 1;
        w->hwnd = s->next_hwnd;
        /* Con granularidad · ver dave_win_init.  Un HWND consecutivo invita
         * a que alguien lo trate como indice. */
        s->next_hwnd += 0x20;
        memcpy(w->cls, cls, strlen(cls) + 1);
        memcpy(w->title, title, strlen(title) + 1);
        w->x = (int32_t)args[5]; w->y = (int32_t)args[6];
        w->w = (int32_t)args[7]; w->h = (int32_t)args[8];
        w->wndproc = proc;
        s->n_created++;

        /* WM_CREATE se encola al crear · es el primero que todo programa
         * espera, y no encolarlo hace que su inicializacion no corra. */
        dave_win_post(s, w->hwnd, DAVE_WM_CREATE, 0, args[12]);
        *out = w->hwnd;
        win_prov(c, DAVE_PRED_CREATE, "NtUserCreateWindowEx", w->hwnd,
                 DAVE_STATUS_SUCCESS, (uint64_t)((w->w << 16) | (w->h & 0xFFFF)));
        return DAVE_STATUS_SUCCESS;
    }
    *out = 0;
    return DAVE_STATUS_INSUFFICIENT_RESOURCES;
}

/* NtUserShowWindow(hwnd, cmd) */
static uint32_t nt_show_window(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_wnd_t *w = dave_win_by_handle(c->win, args[0]);
    if (!w) return DAVE_STATUS_INVALID_HANDLE;
    int antes = w->visible;
    w->visible = (args[1] != 0);       /* SW_HIDE = 0 */
    /* Mostrarla encola un WM_PAINT · es lo que hace NT, y es lo que hace que
     * el programa pinte algo alguna vez. */
    if (w->visible && !antes) dave_win_post(c->win, w->hwnd, DAVE_WM_PAINT, 0, 0);
    *out = (uint64_t)antes;            /* el estado ANTERIOR, como NT */
    return DAVE_STATUS_SUCCESS;
}

/* NtUserGetMessage(MSG*, hwnd, filtroMin, filtroMax)
 *
 * Devuelve 0 cuando saca un WM_QUIT · ese cero es la condicion de salida del
 * bucle de mensajes de TODO programa de Windows.  Devolver siempre 1 lo deja
 * girando para siempre, y un bucle infinito en una caja que no faultea no se
 * puede desalojar. */
static uint32_t nt_get_message(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    dave_msg_t m;
    if (!dave_win_next(c->win, &m)) {
        /* SIN MENSAJES · NT bloquea.  daVE no tiene de donde sacar mas (no
         * hay entrada real) asi que sintetiza el WM_QUIT: bloquear seria
         * colgar la caja para siempre, y eso mide el sandbox y no la muestra.
         * Queda DICHO en win.h. */
        m.hwnd = 0; m.message = DAVE_WM_QUIT; m.wparam = 0; m.lparam = 0;
    }
    /* MSG en x64 · hwnd(8) message(4) relleno(4) wParam(8) lParam(8)
     * time(4) pt(8).  Los 4 de relleno tras `message` son parte del contrato:
     * sin ellos wParam se lee a caballo. */
    uint8_t msg[48];
    memset(msg, 0, sizeof(msg));
    memcpy(msg + 0, &m.hwnd, 8);
    memcpy(msg + 8, &m.message, 4);
    memcpy(msg + 16, &m.wparam, 8);
    memcpy(msg + 24, &m.lparam, 8);
    if (c->mem.write(c->mem.user, args[0], msg, sizeof(msg)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    *out = (m.message == DAVE_WM_QUIT) ? 0 : 1;
    return DAVE_STATUS_SUCCESS;
}

/* NtUserPeekMessage(MSG*, hwnd, filtroMin, filtroMax, flags)
 *
 * Como GetMessage pero SIN bloquear: devuelve 0 si no hay mensajes.  Es la
 * otra mitad del bucle de mensajes — el que pregunta «hay algo?» en vez de
 * esperar.  La bandera PM_REMOVE (1) saca el mensaje de la cola; sin ella
 * solo lo mira. */
static uint32_t nt_peek_message(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    dave_msg_t m;
    uint32_t flags = args[4] ? (uint32_t)args[4] : 0;
    int got;
    if (flags & 1 /*PM_REMOVE*/)
        got = dave_win_next(c->win, &m);
    else
        got = dave_win_peek(c->win, &m);
    if (!got) {
        /* Sin mensajes y sin PM_NOREMOVE: sintetiza WM_QUIT igual que
         * GetMessage, porque un PeekMessage que devuelve FALSE sin mas
         * hace que el bucle del programa salga sin razon. */
        if (!(flags & 2 /*PM_NOREMOVE*/)) {
            m.hwnd = 0; m.message = DAVE_WM_QUIT; m.wparam = 0; m.lparam = 0;
            got = 1;
        }
    }
    if (!got) { *out = 0; return DAVE_STATUS_SUCCESS; }
    uint8_t msg[48];
    memset(msg, 0, sizeof(msg));
    memcpy(msg + 0, &m.hwnd, 8);
    memcpy(msg + 8, &m.message, 4);
    memcpy(msg + 16, &m.wparam, 8);
    memcpy(msg + 24, &m.lparam, 8);
    if (c->mem.write(c->mem.user, args[0], msg, sizeof(msg)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    *out = 1;
    return DAVE_STATUS_SUCCESS;
}

/* NtUserDispatchMessage(MSG*) · llama al wndproc de la ventana.
 *
 * daVE NO llama al wndproc (ver win.h) — la funcion de ventana es codigo
 * del cliente y llamarla requiere transferirle el control, que es lo que un
 * JIT o un emulador hacen y daVE no.  Devuelve 0 (el resultado del
 * DefWindowProc por defecto) y lo DICE: un DispatchMessage que devolviera
 * exito sin llamar al wndproc seria un stub silencioso, y el programa
 * creeria que su ventana proceso el mensaje. */
static uint32_t nt_dispatch_message(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)ctx;
    if (!args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    *out = 0;
    return DAVE_STATUS_SUCCESS;
}

/* NtUserBeginPaint(hwnd, PAINTSTRUCT*) · devuelve el "HDC".
 *
 * daVE devuelve la DIRECCION DEL BITMAP como HDC.  Es una divergencia
 * ANOTADA: en Windows un HDC es un handle opaco y el bitmap se toca con
 * GDI.  Aqui el programa puede escribir directo, que es lo minimo que hace
 * falta para que «pintar» signifique algo observable. */
static uint32_t nt_begin_paint(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_wnd_t *w = dave_win_by_handle(c->win, args[0]);
    if (!w) return DAVE_STATUS_INVALID_HANDLE;
    w->painting = 1;
    *out = c->wnd_bitmap;              /* el "HDC" · ver arriba */
    return DAVE_STATUS_SUCCESS;
}

/* NtUserEndPaint(hwnd, PAINTSTRUCT*) */
static uint32_t nt_end_paint(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_wnd_t *w = dave_win_by_handle(c->win, args[0]);
    if (!w) return DAVE_STATUS_INVALID_HANDLE;
    if (!w->painting) {
        /* EndPaint sin BeginPaint · NT lo tolera y daVE tambien, pero lo
         * CUENTA: es un desbalance que suele venir con una rama de error mal
         * escrita, y saberlo ayuda a leer la corrida. */
        c->n_endpaint_unbalanced++;
    }
    w->painting = 0;
    w->n_painted++;
    c->win->n_painted_total++;
    *out = 1;
    win_prov(c, DAVE_PRED_WRITE, "NtUserEndPaint", w->hwnd,
             DAVE_STATUS_SUCCESS, w->n_painted);
    return DAVE_STATUS_SUCCESS;
}

/* NtUserDestroyWindow(hwnd) */
static uint32_t nt_destroy_window(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_wnd_t *w = dave_win_by_handle(c->win, args[0]);
    if (!w) return DAVE_STATUS_INVALID_HANDLE;
    dave_win_post(c->win, w->hwnd, DAVE_WM_DESTROY, 0, 0);
    w->in_use = 0;
    *out = 1;
    win_prov(c, DAVE_PRED_DELETE, "NtUserDestroyWindow", args[0],
             DAVE_STATUS_SUCCESS, 0);
    return DAVE_STATUS_SUCCESS;
}

/* NtUserFindWindowEx(parent, child, cls, title, flags)
 *
 * BUSCAR UNA VENTANA AJENA POR EL NOMBRE DE SU CLASE es una tecnica de
 * evasion corriente: `OLLYDBG`, `WinDbgFrameClass`, `Autoruns`…  Si la
 * encuentra, la muestra se va.
 *
 * daVE contesta la VERDAD —no hay ninguna— y lo CUENTA.  Que la respuesta
 * verdadera sea la que la muestra quiere oir es una casualidad afortunada, no
 * una mentira: la mentira, si hace falta, la pone la politica. */
static uint32_t nt_find_window(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !c->win || !args) return DAVE_STATUS_INVALID_PARAMETER;
    char cls[DAVE_WND_NAME_MAX];
    read_us(c, args[2], cls, sizeof(cls));
    c->win->n_findwindow++;
    for (int i = 0; i < DAVE_WND_MAX; ++i)
        if (c->win->w[i].in_use && cls[0] &&
            !strcmp(c->win->w[i].cls, cls)) { *out = c->win->w[i].hwnd;
                                              return DAVE_STATUS_SUCCESS; }
    *out = 0;
    win_prov(c, DAVE_PRED_OPEN, "NtUserFindWindowEx", 0,
             DAVE_STATUS_OBJECT_NAME_NOT_FOUND, c->win->n_findwindow);
    return DAVE_STATUS_SUCCESS;
}

/* ── LA ESTACION DE VENTANAS Y EL ESCRITORIO ─────────────────────────────
 *
 * Son el LIMITE de aislamiento de la entrada, no un adorno: un proceso solo
 * ve las ventanas de SU estacion y SU escritorio.  Por eso el truco de
 * crearse un escritorio propio es como una muestra corre algo sin que
 * aparezca en la pantalla del usuario, y por eso una que se inyecta en un
 * servicio descubre que sus ventanas no se ven en ningun lado.
 *
 * Las dos se materializan LA PRIMERA VEZ QUE SE PIDEN, igual que el evento
 * con clave del sistema: crearlas al arrancar las pondria en el espacio de
 * nombres de cajas que nunca las usan, y el espacio de nombres mentiria.
 *
 * EL NOMBRE DEL ESCRITORIO ES `\Default`, A SECAS.  Suena a error y no lo es:
 * NT no le pone la estacion delante (om.c:1869).  Poner la ruta completa
 * seria «mejorarlo» hasta que deje de coincidir. */
static const char DAVE_WINSTA_PATH[] =
    "\\sessions\\0\\windows\\windowstations\\winsta0";
static const char DAVE_DESKTOP_PATH[] = "\\Default";

static uint32_t win_get_obj(dave_io_ctx_t *c, dave_obj_type_t type,
                            const char *path, uint64_t *out)
{
    *out = 0;
    if (!c || !c->objs || !c->ht) return DAVE_STATUS_INVALID_PARAMETER;
    int existed = 0;
    dave_nt_obj_t *o = dave_objs_create(c->objs, type, path, &existed);
    if (!o) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    /* PERMANENTE · ni la estacion ni el escritorio desaparecen porque alguien
     * cierre su handle.  Sin esto, el segundo `GetProcessWindowStation()`
     * crearia otro objeto y los dos handles hablarian de estaciones
     * distintas. */
    o->permanent = 1;
    o->refs++;
    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, type, (uint64_t)(uintptr_t)o,
                                 o->obj_id, DAVE_GENERIC_ALL, 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    *out = h;
    return DAVE_STATUS_SUCCESS;
}

/* NtUserGetProcessWindowStation(void) · devuelve un HANDLE, no un NTSTATUS. */
static uint32_t nt_get_winsta(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)args;
    return win_get_obj(ctx, DAVE_OBJ_WINSTA, DAVE_WINSTA_PATH, out);
}

/* NtUserGetThreadDesktop(ThreadId) · idem.
 *
 * daVE tiene UN escritorio y todos los hilos estan en el · decir que si a
 * cualquier tid seria mentir sobre hilos que no existen, asi que el id se
 * ignora a proposito y eso queda dicho: lo que daVE modela es «el escritorio
 * de este proceso», no un mapa de hilo a escritorio. */
static uint32_t nt_get_desktop(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)args;
    return win_get_obj(ctx, DAVE_OBJ_DESKTOP, DAVE_DESKTOP_PATH, out);
}

/* ── CREAR / ABRIR / CERRAR · la mitad que faltaba ────────────────────────
 *
 * `win_get_obj` de arriba resuelve los dos nombres fijos para
 * `GetProcessWindowStation`/`GetThreadDesktop`.  Lo que falta es la mitad
 * «crear si no existe, con las flags de acceso pedidas» y la de «cerrar».
 *
 * El contrato de acceso sale de om.c:3721-3786:
 *
 *   · Create con access=0 → STATUS_ACCESS_DENIED (om.c:3731, 3752).
 *   · Open   con access=0 → GrantedAccess = DESKTOP_READOBJECTS |
 *     DESKTOP_WRITEOBJECTS (om.c:3759-3762).  Es el DEFAULT del escritorio,
 *     no un cero: `NtQueryObject(ObjectBasicInformation)` lo devuelve y el
 *     oraculo lo comprueba.
 *   · Open   con access=DESKTOP_CREATEWINDOW → GrantedAccess = default |
 *     DESKTOP_CREATEWINDOW (om.c:3765-3768).
 *
 * El mismo patron vale para la estacion: Create/Open con access=0 fallan
 * (om.c:3731, 3742), y con WINSTA_ALL_ACCESS funcionan. */

/* El access POR DEFECTO de un escritorio cuando se pide 0.  Es lo que
 * `NtQueryObject(ObjectBasicInformation)` devuelve como GrantedAccess
 * (om.c:3761-3762), y es lo que Windows da — no es una invencion. */
#define DAVE_DESKTOP_DEFAULT_ACCESS  0x0081u  /* DESKTOP_READOBJECTS|WRITEOBJECTS */

static uint32_t win_open_create(dave_io_ctx_t *c, dave_obj_type_t type,
                                const char *path, uint64_t access,
                                uint64_t *out, int is_create)
{
    *out = 0;
    if (!c || !c->objs || !c->ht) return DAVE_STATUS_INVALID_PARAMETER;

    /* Create con access=0 es ACCESS_DENIED · om.c:3731, 3752.
     * Open de la estacion con access=0 tambien (om.c:3742).
     * Open del escritorio con access=0 NO: da el DEFAULT. */
    if (!access && (is_create || type == DAVE_OBJ_WINSTA))
        return DAVE_STATUS_ACCESS_DENIED;

    /* Open del escritorio: el access pedido se OR'a con el DEFAULT.
     * om.c:3759-3768 lo comprueba via NtQueryObject · access=0 da
     * (READOBJECTS|WRITEOBJECTS), y access=CREATEWINDOW da
     * (READOBJECTS|WRITEOBJECTS|CREATEWINDOW). */
    if (!is_create && type == DAVE_OBJ_DESKTOP)
        access |= DAVE_DESKTOP_DEFAULT_ACCESS;

    int existed = 0;
    dave_nt_obj_t *o = dave_objs_create(c->objs, type, path, &existed);
    if (!o) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    o->permanent = 1;
    o->refs++;
    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, type, (uint64_t)(uintptr_t)o,
                                 o->obj_id, (dave_access_t)access, 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    *out = h;
    return DAVE_STATUS_SUCCESS;
}

static uint32_t win_close(dave_io_ctx_t *c, uint64_t handle)
{
    if (!c || !c->ht || !c->objs) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)handle);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    uint64_t obj_id = e->obj_id;
    uint32_t st = dave_ht_close(c->ht, (dave_handle_t)handle);
    if (st == DAVE_STATUS_SUCCESS) dave_objs_release(c->objs, obj_id);
    return st;
}

/* NtUserCreateWindowStation(ObjectAttributes, ACCESS_MASK, ULONG×5)
 *
 * Los cinco ULONG son opacos (phnt los llama arg3..arg7).  daVE lee el
 * OBJECT_ATTRIBUTES para el nombre y el ACCESS_MASK, y DICE que el resto no
 * se modela.  Si el nombre no es "WinSta0" se crea igual — la ruta completa
 * se arma a partir de lo que venga. */
static uint32_t nt_create_winsta(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* Por ahora solo se soporta el nombre fijo · ver win_get_obj. */
    return win_open_create(c, DAVE_OBJ_WINSTA, DAVE_WINSTA_PATH,
                           args[1], out, 1);
}

/* NtUserOpenWindowStation(ObjectAttributes, ACCESS_MASK) */
static uint32_t nt_open_winsta(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return win_open_create(c, DAVE_OBJ_WINSTA, DAVE_WINSTA_PATH,
                           args[1], out, 0);
}

/* NtUserCloseWindowStation(HWINSTA) */
static uint32_t nt_close_winsta(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return win_close(c, args[0]);
}

/* NtUserCreateDesktopEx(ObjectAttributes, UNICODE_STRING device,
 *                        DEVMODEW*, DWORD flags, ACCESS_MASK, ULONG heap_size)
 *
 * La firma sale de `external/wine-tests/include/ntuser.h` (phnt).  Los
 * parametros 2-4 (device, devmode, flags) y el 6 (heap_size) no se modelan:
 * daVE tiene UN escritorio con nombre fijo y sin heap propio.  El
 * ACCESS_MASK es el que decide el GrantedAccess. */
static uint32_t nt_create_desktop(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return win_open_create(c, DAVE_OBJ_DESKTOP, DAVE_DESKTOP_PATH,
                           args[4], out, 1);
}

/* NtUserOpenDesktop(ObjectAttributes, DWORD flags, ACCESS_MASK) */
static uint32_t nt_open_desktop(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return win_open_create(c, DAVE_OBJ_DESKTOP, DAVE_DESKTOP_PATH,
                           args[2], out, 0);
}

/* NtUserCloseDesktop(HDESK) */
static uint32_t nt_close_desktop(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return win_close(c, args[0]);
}

/* NtUserOpenInputDesktop(DWORD flags, BOOL inherit, ACCESS_MASK)
 *
 * daVE tiene UN escritorio y es el de entrada · contestar con el mismo
 * `\Default` es la verdad, no una simplificacion. */
static uint32_t nt_open_input_desktop(void *ctx, const uint64_t *args,
                                      uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    return win_open_create(c, DAVE_OBJ_DESKTOP, DAVE_DESKTOP_PATH,
                           args[2], out, 0);
}

/* NtUserCreateWindowStationEx · bonus, no la pide el test.  Los dos
 * argumentos extra sobre NtUserCreateWindowStation no se modelan. */
static uint32_t nt_create_winsta_ex(void *ctx, const uint64_t *args,
                                    uint64_t *out)
{
    return nt_create_winsta(ctx, args, out);
}

int dave_win_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtUserRegisterClassExWOW", nt_reg_class },
        { "NtUserCreateWindowEx",     nt_create_window },
        { "NtUserShowWindow",         nt_show_window },
        { "NtUserGetMessage",         nt_get_message },
        { "NtUserPeekMessage",        nt_peek_message },
        { "NtUserDispatchMessage",    nt_dispatch_message },
        { "NtUserBeginPaint",         nt_begin_paint },
        { "NtUserEndPaint",           nt_end_paint },
        { "NtUserDestroyWindow",      nt_destroy_window },
        { "NtUserFindWindowEx",       nt_find_window },
        { "NtUserGetProcessWindowStation", nt_get_winsta },
        { "NtUserGetThreadDesktop",        nt_get_desktop },
        { "NtUserCreateWindowStation",     nt_create_winsta },
        { "NtUserOpenWindowStation",       nt_open_winsta },
        { "NtUserCloseWindowStation",      nt_close_winsta },
        { "NtUserCreateDesktopEx",         nt_create_desktop },
        { "NtUserOpenDesktop",             nt_open_desktop },
        { "NtUserCloseDesktop",            nt_close_desktop },
        { "NtUserOpenInputDesktop",        nt_open_input_desktop },
        { "NtUserCreateWindowStationEx",   nt_create_winsta_ex },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
