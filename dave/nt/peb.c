/*
 * daVE · PEB y TEB · el porque y las fuentes estan en peb.h.
 */
#include "peb.h"
#include <string.h>

uint32_t dave_peb_write(dave_io_ctx_t *c, const dave_peb_t *p)
{
    if (!c || !p || !p->peb_base || !p->teb_base)
        return DAVE_STATUS_INVALID_PARAMETER;

    uint8_t peb[DAVE_PEB_SIZE];
    memset(peb, 0, sizeof(peb));
    peb[DAVE_PEB_BEING_DEBUGGED_OFF] = p->being_debugged;
    memcpy(peb + DAVE_PEB_NT_GLOBAL_FLAG_OFF, &p->nt_global_flag, 4);
    /* ImageBaseAddress esta en 0x10 en x64 · cae dentro de Reserved3[2] de
     * winternl.h, asi que la cabecera no lo nombra.  Se escribe porque un PE
     * que busca su propia imagen lo lee, y se anota como NO VERIFICADO. */
    memcpy(peb + 0x10, &p->image_base, 8);

    uint8_t teb[DAVE_TEB_SIZE];
    memset(teb, 0, sizeof(teb));
    /* El enlace · TEB(gs:0) + 0x60 → PEB.  Sin el, el PEB existe y no lo
     * encuentra nadie, y `IsDebuggerPresent` leeria de una direccion nula. */
    memcpy(teb + DAVE_TEB_PEB_OFF, &p->peb_base, 8);
    /* TEB.ClientId (pid, tid) en 0x40 · dentro de Reserved1[12] segun
     * winternl.h · NO VERIFICADO, pero un proceso que se pregunta su propio
     * pid sin syscall lo lee de ahi. */
    { uint64_t v = p->pid; memcpy(teb + 0x40, &v, 8); }
    { uint64_t v = p->tid; memcpy(teb + 0x48, &v, 8); }
    /* TEB.Self en 0x30 · la auto-referencia que usa todo el codigo que quiere
     * la direccion del TEB sin leer gs dos veces. */
    memcpy(teb + 0x30, &p->teb_base, 8);

    if (c->mem.write(c->mem.user, p->peb_base, peb, sizeof(peb)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, p->teb_base, teb, sizeof(teb)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}
