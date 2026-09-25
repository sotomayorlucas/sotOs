/*
 * daVE · terminacion de proceso · Hito 1a
 *
 * `NtTerminateProcess(ProcessHandle, ExitStatus)` es la unica Nt* de la
 * familia que el Hito 1a necesita: sin ella, un .exe que termino de imprimir
 * no tiene forma de salir y la caja se queda girando.
 *
 * NULL SIGNIFICA "YO MISMO", Y NO ES UN CASO RARO
 *
 * Un ProcessHandle nulo quiere decir el proceso actual.  Es lo que hace
 * `ExitProcess` y es el 99% de los usos reales.  Tratarlo como handle invalido
 * dejaria al binario sin poder terminar — y el sintoma seria "la caja no sale",
 * que se diagnostica como un problema del bucle de faults.
 *
 * NO SE MATA AQUI
 *
 * El handler marca la intencion en el contexto y devuelve.  Quien desmonta la
 * caja es el bucle de faults, que es el unico que sabe como: soltar la reply
 * cap, revocar la arena, liberar la ranura.  Matar desde aqui dejaria una
 * llamada a medio contestar y una reply cap colgada — que es exactamente el
 * doble-free que el libro de caps de lucAs esta para impedir.
 */
#include "io.h"
#include "../nt_table.h"
#include <string.h>

#define DAVE_STATUS_PROCESS_IS_TERMINATING 0xC000010Au

static uint16_t id_of(const char *name)
{
    const dave_nt_entry_t *e = dave_nt_by_name(name);
    return e ? e->id : DAVE_NT_ID_NONE;
}

static uint32_t nt_terminate_process(void *ctx, const uint64_t *args,
                                     uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = (dave_io_ctx_t *)ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    const uint64_t h      = args[0];
    const uint32_t status = (uint32_t)args[1];

    /* Solo el proceso actual, y por los TRES caminos que NT reconoce:
     *
     *   · handle NULO · en esta llamada NO es invalido: NT lo define como
     *     «termina todos los hilos del proceso actual menos el que llama», que
     *     es lo que ExitProcess usa por dentro.  Es la excepcion a la regla de
     *     io.h, y por eso esta dicha aqui;
     *   · el PSEUDO-HANDLE -1 · la forma normal, la que emite cualquier
     *     compilador.  FALTABA: la comprobacion lo buscaba en la tabla de
     *     handles, no lo encontraba y contestaba INVALID_HANDLE.  El binario
     *     de 64 bits de esta casa pasa 0 y por eso nunca se vio; el primer
     *     PE32 de verdad paso -1 y la caja no termino nunca — el sintoma fue
     *     el timeout de QEMU, que no menciona a NtTerminateProcess;
     *   · un handle REAL a un objeto PROCESS de esta caja.
     *
     * Los tres los decide `dave_nt_process_self`, que es el MISMO lector que
     * usan las Query*Information.  Tenerlo aqui otra vez era el defecto de
     * siempre, y se noto en cuanto los dos caminos recibieron entradas
     * distintas.  Matar OTRO proceso se dice en vez de fingir que funciono. */
    if (h != 0) {
        int who = dave_nt_process_self(c, h);
        if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
        if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
        /* Terminar el HIJO (2) · comparte el vspace pero es un objeto de
         * proceso DISTINTO: se marca como terminado y el padre sigue vivo. */
        if (who == 2) { c->child_process_id = 0; return DAVE_STATUS_SUCCESS; }
    }

    /* Una segunda llamada no reescribe el codigo de salida · el proceso ya
     * esta terminando y el primer codigo es el que vale.  NT devuelve
     * STATUS_PROCESS_IS_TERMINATING. */
    if (c->exit_requested) return DAVE_STATUS_PROCESS_IS_TERMINATING;

    c->exit_requested = 1;
    c->exit_status    = status;

    /* El evento se emite ANTES de que la caja se desmonte · si se emitiera
     * despues no se emitiria nunca, y el grafo de procedencia terminaria en
     * una llamada sin resultado justo en el momento mas informativo: como
     * salio la muestra. */
    if (c->prov) {
        dave_prov_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.subj_pid  = c->pid;
        ev.subj_tid  = c->tid;
        ev.nt_id     = id_of("NtTerminateProcess");
        ev.pred      = DAVE_PRED_DELETE;
        ev.objkind   = DAVE_OBJK_PROCESS;
        ev.object    = c->self_process_id;
        ev.status    = DAVE_STATUS_SUCCESS;
        ev.extra     = status;
        ev.timestamp = c->prov->next_seq;
        dave_prov_emit(c->prov, &ev);
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtOpenProcess(Handle, Access, ObjectAttributes, ClientId)
 *
 * Abre un proceso POR SU ID.  daVE modela un proceso por caja, asi que la
 * unica respuesta honesta es: si el id es el propio, un handle; si es otro,
 * decirlo.
 *
 * EL ID DE CLIENTE SE REDONDEA HACIA ABAJO · los ids de NT van de cuatro en
 * cuatro y los dos bits bajos no son identidad.  `NtOpenProcess(pid + 1)`
 * abre EL MISMO proceso, y el oraculo lo comprueba con +1, +2 y +3
 * (info.c:683).  La misma regla que en NtOpenThread, y por el mismo hecho.
 *
 * Lo que NO hace queda dicho: un pid ajeno devuelve NOT_IMPLEMENTED y se
 * CUENTA.  Inventar un handle a un proceso que no existe haria que una
 * muestra creyera que puede inyectar en el — y el analisis veria una
 * inyeccion que nunca ocurrio. */
static uint32_t nt_open_process(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0] || !args[3]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t pid = 0;
    if (c->mem.read(c->mem.user, args[3], &pid, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (!pid) return DAVE_STATUS_INVALID_PARAMETER;
    pid &= ~(uint64_t)(DAVE_NT_ID_STRIDE - 1);

    if (pid != (uint64_t)c->pid) {
        c->n_cross_process++;
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_PROCESS, 0, c->self_process_id,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtCreateUserProcess(*ProcHandle, *ThrHandle, ProcAccess, ThrAccess,
 *                     ProcOA, ThrOA, Flags, Inherit, ProcParams,
 *                     *CreateInfo, AttrList)
 *
 * EL HIJO ES UN RELAUNCH · la suite de Wine se relanza a si misma con un token
 * de mas («sleep»/«debuggee») y el hijo se queda quieto.  daVE corre UN proceso
 * por caja, asi que el hijo NO tiene un vspace propio: COMPARTE el del padre
 * (verio.h, `child_process_id`).  Es una divergencia ANOTADA —lo que importa es
 * que el MAPEO de secciones y la LECTURA de memoria devuelven los MISMOS bytes,
 * que es lo que el oraculo mide— y la señal de inyeccion no se pierde. */
static uint32_t nt_create_user_process(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0] || !args[1] || !args[9]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t child_pid = c->self_process_id + DAVE_NT_ID_STRIDE;
    uint64_t child_tid = c->tid + DAVE_NT_ID_STRIDE;
    c->child_process_id = child_pid;
    /* El hijo nuevo arranca con SU vspace vacio · un segundo hijo no hereda
     * las vistas que el primero mapeo. */
    dave_io_child_reset(c);

    dave_handle_t hproc = 0, hthr = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_PROCESS, 0, child_pid,
                                 (dave_access_t)args[2], 0, &hproc);
    if (st != DAVE_STATUS_SUCCESS) return st;
    st = dave_ht_create(c->ht, DAVE_OBJ_THREAD, 0, child_tid,
                        (dave_access_t)args[3], 0, &hthr);
    if (st != DAVE_STATUS_SUCCESS) return st;

    if (c->mem.write(c->mem.user, args[0], &hproc, sizeof(hproc)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[1], &hthr, sizeof(hthr)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* PS_CREATE_INFO · State en +8 (PsCreateSuccess = 6) y el pid del hijo en
     * +48 (SuccessState.UserProcessParametersWow64) · winternl.h:4113-4169. */
    { uint32_t state = 6;
      if (c->mem.write(c->mem.user, args[9] + 8, &state, 4) != 0)
          return DAVE_STATUS_ACCESS_VIOLATION; }
    { uint32_t pid = (uint32_t)child_pid;
      if (c->mem.write(c->mem.user, args[9] + 48, &pid, 4) != 0)
          return DAVE_STATUS_ACCESS_VIOLATION; }

    return DAVE_STATUS_SUCCESS;
}

int dave_proc_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtTerminateProcess",  nt_terminate_process },
        { "NtOpenProcess",       nt_open_process },
        { "NtCreateUserProcess", nt_create_user_process },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
