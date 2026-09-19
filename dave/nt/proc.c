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

    /* Solo el proceso actual, y solo por el camino que NT reconoce: handle
     * nulo, o un handle a un objeto PROCESS de esta caja.  Matar OTRO proceso
     * es Hito 2 y necesita un modelo de procesos que todavia no existe; se
     * dice en vez de fingir que funciono. */
    if (h != 0) {
        const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        if (e->type != DAVE_OBJ_PROCESS) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        if (e->obj_id != c->self_process_id) return DAVE_STATUS_NOT_IMPLEMENTED;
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

int dave_proc_register(void)
{
    uint16_t id = id_of("NtTerminateProcess");
    if (id == DAVE_NT_ID_NONE) return 0;
    return dave_nt_register(id, nt_terminate_process) ? 1 : 0;
}
