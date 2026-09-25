/*
 * daVE · PEB y TEB · el porque y las fuentes estan en peb.h.
 */
#include "peb.h"
#include <persona/persona.h>   /* los hechos declarativos */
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
                        uint64_t stack_base, uint64_t stack_limit,
                        uint64_t dealloc_stack)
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
    /* `DeallocationStack` cae en la COLA (0x1478) y no en la primera pagina ·
     * se escribe APARTE y DESPUES, porque la cola se cero y lo borraria. */
    if (c->mem.write(c->mem.user, teb_base + DAVE_TEB_DEALLOC_STACK_OFF,
                     &dealloc_stack, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── EL BLOQUE DE PARAMETROS · Y EL ENTORNO ──────────────────────────────
 *
 * `PEB->ProcessParameters` estaba en CERO.  El offset llevaba tiempo escrito
 * en peb.h, pero nadie llenaba el bloque, asi que cualquiera que lo siguiera
 * —la linea de comandos, el directorio actual, los handles estandar, el
 * entorno— desreferenciaba un nulo.  Es por donde entra el arranque de la CRT
 * de cualquier PE de verdad.
 *
 * LA DISPOSICION · la estructura, despues las cadenas, despues el entorno.
 * Todo contiguo en las dos paginas de `params_base`, y los punteros son
 * ABSOLUTOS (bandera NORMALIZED): sin esa bandera, quien lea el bloque los
 * interpreta como desplazamientos y se va a cualquier lado.
 *
 * EL ENTORNO ES SUPERFICIE DE HUELLA, NO ADORNO.
 *
 * Una muestra mira `SystemRoot`, `NUMBER_OF_PROCESSORS`, `USERNAME` y
 * `COMPUTERNAME` para decidir si esta en una caja de analisis — un
 * `NUMBER_OF_PROCESSORS=1` y un `USERNAME=sandbox` la hacen irse sin ejecutar
 * nada.  Los valores de abajo son los de una maquina PLAUSIBLE y coinciden con
 * lo que ya contestan `GetSystemDirectoryW` del arnes y `NtQueryObject`: tener
 * el volumen escrito en dos sitios es como empiezan a discrepar.
 *
 * Y por eso pasan por `dave_nt_apply_hook`: este es el sitio donde una
 * politica de deception miente sobre el entorno, no un `if` desperdigado. */
/* Indice de la entrada que se completa en tiempo de ejecucion. */
#define DAVE_ENV_COMPUTERNAME_IDX 2

static const char *const DAVE_ENV[] = {
    "ALLUSERSPROFILE=C:\\ProgramData",
    "APPDATA=C:\\Users\\user\\AppData\\Roaming",
    /* EL NOMBRE DE LA MAQUINA NO SE ESCRIBE AQUI · sale de los hechos
     * declarativos (persona/persona.h), igual que en la otra proyeccion.  Dos
     * proyecciones con el nombre escrito adentro es el defecto exacto que esto
     * viene a impedir: contestan distinto y quien pregunta por las dos puertas
     * lo ve sin buscarlo.  La entrada se arma en dave_env_build(). */
    NULL,   /* COMPUTERNAME= · se completa desde la persona puesta */
    "ComSpec=C:\\windows\\system32\\cmd.exe",
    "HOMEDRIVE=C:",
    "HOMEPATH=\\Users\\user",
    "LOCALAPPDATA=C:\\Users\\user\\AppData\\Local",
    "NUMBER_OF_PROCESSORS=8",
    "OS=Windows_NT",
    "Path=C:\\windows\\system32;C:\\windows;C:\\windows\\System32\\Wbem",
    "PATHEXT=.COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC",
    "PROCESSOR_ARCHITECTURE=AMD64",
    "PROCESSOR_IDENTIFIER=Intel64 Family 6 Model 154 Stepping 3",
    "PROCESSOR_LEVEL=6",
    "ProgramData=C:\\ProgramData",
    "ProgramFiles=C:\\Program Files",
    "PUBLIC=C:\\Users\\Public",
    "SystemDrive=C:",
    "SystemRoot=C:\\windows",
    "TEMP=C:\\Users\\user\\AppData\\Local\\Temp",
    "TMP=C:\\Users\\user\\AppData\\Local\\Temp",
    "USERDOMAIN=DESKTOP-7QK2M1R",
    "USERNAME=user",
    "USERPROFILE=C:\\Users\\user",
    "windir=C:\\windows",
};

/* Escribe una cadena ASCII como UTF-16 en `at` y deja el UNICODE_STRING
 * correspondiente en `us` (Length sin el terminador, MaximumLength con el).
 * Devuelve cuantos bytes ocupo, o 0 si fallo. */
static uint32_t put_ustr(dave_io_ctx_t *c, uint64_t at, const char *s,
                         uint8_t *us)
{
    uint32_t n = 0;
    while (s[n]) ++n;
    for (uint32_t i = 0; i <= n; ++i) {
        uint16_t wc = (uint16_t)(uint8_t)s[i];
        if (c->mem.write(c->mem.user, at + i * 2, &wc, 2) != 0) return 0;
    }
    uint16_t len = (uint16_t)(n * 2), max = (uint16_t)(n * 2 + 2);
    memcpy(us + 0, &len, 2);
    memcpy(us + 2, &max, 2);
    memcpy(us + 8, &at, 8);
    return (n + 1) * 2;
}

uint32_t dave_peb_write_params(dave_io_ctx_t *c, const dave_peb_t *p)
{
    if (!c || !p || !p->params_base) return 0;

    uint8_t rupp[DAVE_RUPP_SIZE];
    memset(rupp, 0, sizeof(rupp));
    { uint32_t v = DAVE_RUPP_SIZE; memcpy(rupp + DAVE_RUPP_SIZE_OFF, &v, 4); }
    { uint32_t v = DAVE_RUPP_FLAG_NORMALIZED;
      memcpy(rupp + DAVE_RUPP_FLAGS_OFF, &v, 4); }

    uint64_t at = p->params_base + DAVE_RUPP_SIZE;

    /* El camino de la imagen · el MISMO que informa `NtQueryInformationProcess`
     * y por la misma constante.  Armarlo aqui otra vez daria dos rutas para un
     * solo archivo, y el programa que las compare no coincidiria consigo. */
    char img[256];
    /* EL NOMBRE SALE DEL CONTEXTO, NO DE UNA COPIA EN EL DESCRIPTOR.
     *
     * `c->image_name` es de donde lo toma `NtQueryInformationProcess`.  Tener
     * un segundo campo en `dave_peb_t` habria sido comodo y habria creado la
     * unica condicion que hace falta para que el PEB y las Nt* nombren
     * archivos distintos: dos sitios donde escribirlo. */
    { const char *nm = c->image_name ? c->image_name : "sotos.exe";
      size_t i = 0;
      const char *pre = DAVE_NT_WIN32_PREFIX;
      while (pre[i] && i < sizeof(img) - 1) { img[i] = pre[i]; ++i; }
      size_t j = 0;
      while (nm[j] && i < sizeof(img) - 1) img[i++] = nm[j++];
      img[i] = 0; }

    uint32_t n;
    n = put_ustr(c, at, img, rupp + DAVE_RUPP_IMAGEPATH_OFF);
    if (!n) return 0;
    uint64_t img_at = at;
    at += n;

    /* La LINEA DE COMANDOS lleva el camino ENTRECOMILLADO · es lo que hace el
     * cargador de Windows, y un `argv[0]` sin comillas se parte en el primer
     * espacio del camino.  Aca no hay espacios, pero la regla no depende de
     * que el caso de hoy no los tenga. */
    char cmd[260];
    { size_t i = 0; cmd[i++] = '"';
      for (size_t j = 0; img[j] && i < sizeof(cmd) - 2; ++j) cmd[i++] = img[j];
      cmd[i++] = '"'; cmd[i] = 0; }
    n = put_ustr(c, at, cmd, rupp + DAVE_RUPP_CMDLINE_OFF);
    if (!n) return 0;
    at += n;

    /* CurrentDirectory es el UNICO de estos campos que un programa MUTA
     * despues (SetCurrentDirectoryA) · los demas se escriben una vez y
     * quedan.  `put_ustr` le da a MaximumLength el tamaño EXACTO del valor
     * inicial (`DAVE_NT_WIN32_PREFIX`, 9 caracteres) — asi que cualquier
     * directorio mas largo que eso se truncaba en silencio: SetCurrentDirectoryA
     * respeta MaximumLength (correctamente) y escribia hasta ahi y paraba,
     * y "C:\windows\" salia "C:\windo".  Se ve de verdad: la suite de path.c
     * de Wine hace exactamente ese cambio de directorio y esa es la causa
     * raiz detras de buena parte de sus fallas.  El resto de los campos NO
     * necesita esto: nadie les vuelve a escribir. */
    {
        uint16_t maxres = DAVE_RUPP_CURDIR_RESERVE;
        n = put_ustr(c, at, DAVE_NT_WIN32_PREFIX, rupp + DAVE_RUPP_CURDIR_OFF);
        if (!n) return 0;
        memcpy(rupp + DAVE_RUPP_CURDIR_OFF + 2, &maxres, 2);
        at += DAVE_RUPP_CURDIR_RESERVE;
    }

    n = put_ustr(c, at, "C:\\windows\\system32", rupp + DAVE_RUPP_DLLPATH_OFF);
    if (!n) return 0;
    at += n;

    n = put_ustr(c, at, "Winsta0\\Default", rupp + DAVE_RUPP_DESKTOP_OFF);
    if (!n) return 0;
    at += n;

    /* El titulo de ventana ES el camino de la imagen · el bloque ya lo tiene
     * escrito, asi que se APUNTA en vez de copiarlo otra vez. */
    { uint16_t len = 0, max = 0;
      memcpy(&len, rupp + DAVE_RUPP_IMAGEPATH_OFF + 0, 2);
      memcpy(&max, rupp + DAVE_RUPP_IMAGEPATH_OFF + 2, 2);
      memcpy(rupp + DAVE_RUPP_WINDOWTITLE_OFF + 0, &len, 2);
      memcpy(rupp + DAVE_RUPP_WINDOWTITLE_OFF + 2, &max, 2);
      memcpy(rupp + DAVE_RUPP_WINDOWTITLE_OFF + 8, &img_at, 8); }

    /* ── EL ENTORNO · `NAME=VALOR\0` … `\0` ────────────────────────────── */
    uint64_t env_at = at;
    /* La entrada del nombre de maquina se arma AHORA, desde los hechos
     * declarativos, y no vive escrita en este archivo · ver arriba. */
    static char cname[160];
    {
        const Persona *pa = persona_active();
        const char *h = (pa && pa->hostname[0]) ? pa->hostname : 0;
        unsigned k = 0;
        const char *pre = "COMPUTERNAME=";
        while (pre[k] && k < sizeof cname - 1) { cname[k] = pre[k]; ++k; }
        if (h) { unsigned j = 0;
                 while (h[j] && k < sizeof cname - 1) {
                     char c2 = h[j++];
                     /* el nombre va en mayusculas, como lo presenta el sistema */
                     cname[k++] = (c2 >= 'a' && c2 <= 'z') ? (char)(c2 - 32) : c2;
                 } }
        cname[k] = 0;
    }
    for (size_t i = 0; i < sizeof(DAVE_ENV) / sizeof(DAVE_ENV[0]); ++i) {
        const char *e = (i == DAVE_ENV_COMPUTERNAME_IDX) ? cname : DAVE_ENV[i];
        if (!e) continue;
        uint32_t k = 0;
        while (e[k]) ++k;
        for (uint32_t j = 0; j <= k; ++j) {
            uint16_t wc = (uint16_t)(uint8_t)e[j];
            if (c->mem.write(c->mem.user, at + j * 2, &wc, 2) != 0) return 0;
        }
        at += (k + 1) * 2;
    }
    /* El cero DE MAS que cierra la lista · sin el, quien recorra el bloque
     * sigue leyendo lo que haya detras y lo toma por otra variable. */
    { uint16_t z = 0;
      if (c->mem.write(c->mem.user, at, &z, 2) != 0) return 0;
      at += 2; }

    memcpy(rupp + DAVE_RUPP_ENVIRONMENT_OFF, &env_at, 8);
    { uint64_t sz = at - env_at;
      memcpy(rupp + DAVE_RUPP_ENVSIZE_OFF, &sz, 8); }

    { uint32_t alloc = (uint32_t)(at - p->params_base);
      memcpy(rupp + DAVE_RUPP_ALLOC_SIZE_OFF, &alloc, 4); }

    if (c->mem.write(c->mem.user, p->params_base, rupp, sizeof(rupp)) != 0)
        return 0;
    return (uint32_t)(at - p->params_base);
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

    /* ProcessParameters · el bloque se escribe ANTES para que el puntero del
     * PEB no llegue a existir apuntando a memoria sin poner. */
    if (p->params_base) {
        if (!dave_peb_write_params(c, p)) return DAVE_STATUS_ACCESS_VIOLATION;
        memcpy(peb + DAVE_PEB_PROCESS_PARAMS_OFF, &p->params_base, 8);
    }

    /* La SESION · el mismo numero que sembro el espacio de nombres.  No se
     * deja a cero por omision aunque el valor sea cero: escribirlo desde la
     * constante compartida es lo que impide que un dia alguien cambie el
     * namespace y el PEB siga diciendo otra cosa. */
    { uint32_t sid = DAVE_SESSION_ID;
      memcpy(peb + DAVE_PEB_SESSION_ID_OFF, &sid, 4); }

    /* NumberOfProcessors @0xb8 (x64) · el MISMO numero que KUSER_SHARED_DATA
     * ActiveProcessorCount.  El oraculo los compara (virtual.c:1979), y dos
     * respuestas distintas sobre la misma maquina son la contradiccion exacta
     * que un anti-sandbox mira. */
    { uint32_t np = c->n_processors ? c->n_processors : 1;
      memcpy(peb + 0xb8, &np, 4); }

    if (c->mem.write(c->mem.user, p->peb_base, peb, sizeof(peb)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* El TEB por la MISMA funcion que los hilos nuevos · un segundo escritor
     * se separaria del primero, y separarse aqui significa que el hilo
     * principal y los demas tengan TEBs con campos distintos. */
    { uint32_t st = dave_teb_write(c, p->teb_base, p->peb_base, p->pid, p->tid,
                                   p->stack_base, p->stack_limit,
                                   p->stack_limit);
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
