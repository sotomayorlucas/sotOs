/*
 * daVE · PEB y TEB · el porque y las fuentes estan en peb.h.
 */
#include "peb.h"
#include <string.h>

/* EL TEB · uno por HILO, y un solo escritor para todos.
 *
 * Los campos son los del NT_TIB de x64, que es lo primero de la estructura:
 *
 *   +0x00 ExceptionList   +0x08 StackBase   +0x10 StackLimit
 *   +0x30 Self            +0x40 ClientId    +0x60 ProcessEnvironmentBlock
 *
 * StackBase y StackLimit no se escribian.  Son los que lee el codigo que
 * quiere saber donde esta SU pila —desde un sondeo de desbordamiento hasta un
 * recorrido de marcos— y en cero hacen que ese codigo concluya que la pila
 * mide cero bytes.  Ojo con el sentido: en NT `StackBase` es el TOPE (la
 * direccion mas alta) y `StackLimit` el fondo, que es al reves de lo que el
 * nombre sugiere. */
uint32_t dave_teb_write(dave_io_ctx_t *c, uint64_t teb_base, uint64_t peb_base,
                        uint32_t pid, uint32_t tid,
                        uint64_t stack_base, uint64_t stack_limit)
{
    if (!c || !teb_base) return DAVE_STATUS_INVALID_PARAMETER;
    /* SOLO LA PRIMERA PAGINA VA EN LA PILA.
     *
     * El TEB mide DAVE_TEB_SIZE, pero todos los campos que daVE escribe caen
     * en los primeros 0x100 bytes; el resto es ceros.  Un buffer del tamaño
     * entero serian 8 KB de pila en el servidor raiz, que es donde una pila
     * que se pasa no da un error sino un cuelgue.  La cola se cera aparte. */
    uint8_t teb[0x1000];
    memset(teb, 0, sizeof(teb));
    memcpy(teb + 0x08, &stack_base, 8);
    memcpy(teb + 0x10, &stack_limit, 8);
    /* TEB.Self en 0x30 · la auto-referencia que usa todo el codigo que quiere
     * la direccion del TEB sin leer gs dos veces. */
    memcpy(teb + 0x30, &teb_base, 8);
    /* TEB.ClientId (pid, tid) en 0x40 · dentro de Reserved1[12] segun
     * winternl.h · NO VERIFICADO, pero un proceso que se pregunta su propio
     * pid sin syscall lo lee de ahi. */
    { uint64_t v = pid; memcpy(teb + 0x40, &v, 8); }
    { uint64_t v = tid; memcpy(teb + 0x48, &v, 8); }
    /* El enlace · TEB(gs:0) + 0x60 → PEB.  Sin el, el PEB existe y no lo
     * encuentra nadie, y `IsDebuggerPresent` leeria de una direccion nula. */
    memcpy(teb + DAVE_TEB_PEB_OFF, &peb_base, 8);
    if (c->mem.write(c->mem.user, teb_base, teb, sizeof(teb)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    /* La COLA · desde 0x1000 hasta DAVE_TEB_SIZE.  Ahi vive LastStatusValue
     * (+0x1250) y hay que dejarla EN CERO: un TEB reciclado con el status del
     * hilo anterior hace que `RtlGetLastNtStatus` conteste un error que nunca
     * ocurrio en este hilo. */
    for (uint64_t off = 0x1000; off < DAVE_TEB_SIZE; off += sizeof(teb)) {
        uint64_t n = DAVE_TEB_SIZE - off;
        if (n > sizeof(teb)) n = sizeof(teb);
        if (c->mem.write(c->mem.user, teb_base + off, teb, (size_t)n) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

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

    /* PEB.Ldr · sin el, GetModuleHandleA no tiene donde mirar. */
    memcpy(peb + DAVE_PEB_LDR_OFF, &p->ldr_base, 8);

    /* La SESION · el mismo numero que sembro el espacio de nombres.  No se
     * deja a cero por omision aunque el valor sea cero: escribirlo desde la
     * constante compartida es lo que impide que un dia alguien cambie el
     * namespace y el PEB siga diciendo otra cosa. */
    { uint32_t sid = DAVE_SESSION_ID;
      memcpy(peb + DAVE_PEB_SESSION_ID_OFF, &sid, 4); }

    if (c->mem.write(c->mem.user, p->peb_base, peb, sizeof(peb)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* El TEB por la MISMA funcion que los hilos nuevos · un segundo escritor
     * se separaria del primero, y separarse aqui significa que el hilo
     * principal y los demas tengan TEBs con campos distintos. */
    { uint32_t st = dave_teb_write(c, p->teb_base, p->peb_base, p->pid, p->tid,
                                   p->stack_base, p->stack_limit);
      if (st != DAVE_STATUS_SUCCESS) return st; }

    if (p->ldr_base) {
        uint32_t st = dave_peb_write_ldr(c, p);
        if (st != DAVE_STATUS_SUCCESS) return st;
    }
    return DAVE_STATUS_SUCCESS;
}

/* Escribe PEB_LDR_DATA y las entradas de modulo · la imagen principal y ntdll.
 *
 * La lista es CIRCULAR y DOBLE, como en NT: el ultimo apunta a la cabeza y la
 * cabeza al primero.  Un recorrido que espera volver al principio y no vuelve
 * no falla — se va a recorrer memoria hasta que algo reviente, y el sintoma no
 * se parece en nada a «la lista de modulos esta mal armada».  Por eso el lado
 * del arnes lleva ademas un tope de vueltas. */
uint32_t dave_peb_write_ldr(dave_io_ctx_t *c, const dave_peb_t *p)
{
    uint8_t ldr[0x40];
    memset(ldr, 0, sizeof(ldr));

    uint64_t e0 = p->ldr_base + 0x100;                 /* la imagen principal */
    uint64_t e1 = p->ldr_base + 0x100 + DAVE_LDRE_SIZE; /* ntdll */
    uint64_t head = p->ldr_base + DAVE_LDR_MODULE_LIST_OFF;
    uint64_t l0 = e0 + DAVE_LDRE_LINKS_OFF;
    uint64_t l1 = e1 + DAVE_LDRE_LINKS_OFF;

    memcpy(ldr + DAVE_LDR_MODULE_LIST_OFF + 0, &l0, 8);   /* Flink */
    memcpy(ldr + DAVE_LDR_MODULE_LIST_OFF + 8, &l1, 8);   /* Blink */
    if (c->mem.write(c->mem.user, p->ldr_base, ldr, sizeof(ldr)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* Los nombres, en UTF-16, detras de las dos entradas. */
    uint64_t nm0 = p->ldr_base + 0x100 + 2 * DAVE_LDRE_SIZE;
    uint64_t nm1 = nm0 + 0x80;
    /* LOS NOMBRES SON RUTAS COMPLETAS, y el de la imagen sale del MISMO
     * prefijo que `ProcessImageFileNameWin32` (io.h).  Decia
     * `C:\daVE\image.exe` — una TERCERA forma de escribir la ruta de la
     * propia imagen, distinta de las otras dos.  Un analista que cruce el PEB
     * con `QueryFullProcessImageName` veria dos programas. */
    static char N0buf[160];
    dave_nt_path_join(N0buf, sizeof(N0buf), DAVE_NT_WIN32_PREFIX,
                      c->image_name ? c->image_name : "sotos.exe");
    const char *N0 = N0buf;
    static const char *N1 = "C:\\windows\\system32\\ntdll.dll";

    struct { uint64_t at, base, links_next, links_prev, name_at; const char *name; }
    ent[2] = {
        { e0, p->image_base, l1, head, nm0, N0 },
        { e1, p->ntdll_base, head, l0, nm1, N1 },
    };

    for (int i = 0; i < 2; ++i) {
        uint8_t e[DAVE_LDRE_SIZE];
        memset(e, 0, sizeof(e));
        memcpy(e + DAVE_LDRE_LINKS_OFF + 0, &ent[i].links_next, 8);
        memcpy(e + DAVE_LDRE_LINKS_OFF + 8, &ent[i].links_prev, 8);
        memcpy(e + DAVE_LDRE_DLLBASE_OFF, &ent[i].base, 8);

        size_t n = strlen(ent[i].name);
        uint16_t blen = (uint16_t)(n * 2);
        uint16_t bmax = (uint16_t)(n * 2 + 2);
        /* Length en BYTES, no en caracteres · es el mismo error que costo una
         * mutacion entera en el lado de los objetos con nombre. */
        memcpy(e + DAVE_LDRE_FULLNAME_OFF + 0, &blen, 2);
        memcpy(e + DAVE_LDRE_FULLNAME_OFF + 2, &bmax, 2);
        memcpy(e + DAVE_LDRE_FULLNAME_OFF + 8, &ent[i].name_at, 8);

        /* ── `BaseDllName` · EL CAMPO CON EL QUE UNA MUESTRA COMPARA ──────
         *
         * Recorrer la lista del PEB es como un binario encuentra `ntdll` sin
         * importar nada, y compara contra el nombre CORTO.  daVE no escribia
         * este campo: quedaba en cero, asi que ninguna muestra real encontraba
         * un modulo.
         *
         * Su `Buffer` APUNTA DENTRO del de `FullDllName`, al ultimo
         * componente — que es lo que hace Windows y lo que evita tener el
         * nombre guardado dos veces.  Con dos copias, renombrar una dejaria la
         * otra, y el modulo se llamaria distinto segun por donde se mire. */
        size_t leaf = 0;
        for (size_t k = 0; k < n; ++k) if (ent[i].name[k] == '\\') leaf = k + 1;
        uint16_t slen = (uint16_t)((n - leaf) * 2);
        uint16_t smax = (uint16_t)((n - leaf) * 2 + 2);
        uint64_t sat  = ent[i].name_at + leaf * 2;
        memcpy(e + DAVE_LDRE_BASENAME_OFF + 0, &slen, 2);
        memcpy(e + DAVE_LDRE_BASENAME_OFF + 2, &smax, 2);
        memcpy(e + DAVE_LDRE_BASENAME_OFF + 8, &sat, 8);

        /* Y `SizeOfImage` · el campo que el largo del nombre estaba pisando.
         * Es un dato que daVE tiene, y un cero ahi hace que quien recorra la
         * lista crea que el modulo mide nada. */
        { uint32_t si = (ent[i].base == p->ntdll_base) ? p->ntdll_size
                                                       : p->image_size;
          memcpy(e + DAVE_LDRE_SIZEOFIMAGE_OFF, &si, 4); }
        if (c->mem.write(c->mem.user, ent[i].at, e, sizeof(e)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        for (size_t k = 0; k < n; ++k) {
            uint16_t wc = (uint16_t)(unsigned char)ent[i].name[k];
            if (c->mem.write(c->mem.user, ent[i].name_at + k * 2, &wc, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        uint16_t z = 0;
        if (c->mem.write(c->mem.user, ent[i].name_at + n * 2, &z, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* ── el TEB y el PEB de 32 bits · el porque esta en peb.h ─────────────────*/
uint32_t dave_peb32_write(dave_io_ctx_t *c, uint64_t teb32, uint64_t peb32,
                          uint32_t pid, uint32_t tid, uint64_t image_base,
                          uint64_t stack_base, uint64_t stack_limit,
                          uint8_t being_debugged, uint32_t wow64_transition)
{
    if (!c || !teb32 || !peb32) return DAVE_STATUS_INVALID_PARAMETER;
    /* NO CABEN ARRIBA DE 4 GiB · un puntero de 32 bits no llega, y truncarlo
     * en silencio dejaria al programa leyendo otra direccion.  Se dice. */
    if (teb32 >= 0x100000000ull || peb32 >= 0x100000000ull ||
        image_base >= 0x100000000ull)
        return DAVE_STATUS_INVALID_PARAMETER;

    uint8_t b[0x1000];

    /* El PEB32 primero · el TEB lo apunta y escribirlos al reves dejaria una
     * ventana en la que `fs:[0x30]` apunta a memoria sin poner. */
    memset(b, 0, DAVE_PEB32_SIZE);
    b[DAVE_PEB32_BEINGDEBUGGED_OFF] = being_debugged;
    { uint32_t v = (uint32_t)image_base;
      memcpy(b + DAVE_PEB32_IMAGEBASE_OFF, &v, 4); }
    { uint32_t v = DAVE_SESSION_ID;
      memcpy(b + DAVE_PEB32_SESSIONID_OFF, &v, 4); }
    if (c->mem.write(c->mem.user, peb32, b, DAVE_PEB32_SIZE) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    memset(b, 0, sizeof(b));
    /* NT_TIB32 · StackBase es el TOPE y StackLimit el fondo, igual que en 64
     * bits y igual de al reves de lo que los nombres sugieren. */
    { uint32_t v = (uint32_t)stack_base; memcpy(b + 0x04, &v, 4); }
    { uint32_t v = (uint32_t)stack_limit; memcpy(b + 0x08, &v, 4); }
    { uint32_t v = (uint32_t)teb32; memcpy(b + DAVE_TEB32_SELF_OFF, &v, 4); }
    { uint32_t v = pid; memcpy(b + DAVE_TEB32_CLIENTID_OFF, &v, 4); }
    { uint32_t v = tid; memcpy(b + DAVE_TEB32_CLIENTID_OFF + 4, &v, 4); }
    { uint32_t v = (uint32_t)peb32; memcpy(b + DAVE_TEB32_PEB_OFF, &v, 4); }
    /* WOW32Reserved · `fs:[0xC0]` · ver peb.h.  Va en el MISMO bloque que el
     * resto del TEB porque es parte del TEB, no un anexo: escribirlo despues
     * abriria una ventana en la que un hilo puede leer cero de una direccion
     * que ya deberia estar puesta. */
    { uint32_t v = wow64_transition;
      memcpy(b + DAVE_TEB32_WOW32RESERVED_OFF, &v, 4); }
    if (c->mem.write(c->mem.user, teb32, b, sizeof(b)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}
