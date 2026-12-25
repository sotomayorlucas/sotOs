/*
 * daVE · PEB y TEB · el porque y las fuentes estan en peb.h.
 */
#include "peb.h"
#include <persona/persona.h>   /* los hechos declarativos */
#include "dave_persona.h"
#include "../deception/hw_persona.h"   /* la firma de la CPU · la misma que SMBIOS */
#include <string.h>
#include <stdio.h>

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
    /* EN CERO DE VERDAD · este bucle escribia el MISMO buffer de la primera pagina (stack, Self, ids, PEB) sobre la cola, y
     * dejaba basura en teb+0x1008, +0x1030, +0x1060…  Nadie lo miraba hasta que una DLL de verdad uso la cola. */
    memset(teb, 0, sizeof(teb));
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
    /* `StaticUnicodeString` (+0x1258) · un UNICODE_STRING vacio con MaximumLength 0x20A sobre `StaticUnicodeBuffer[261]`
     * (+0x1268), como lo deja NT al crear el hilo.  kernelbase lo usa de buffer para pasar a ancho los nombres de archivo de
     * las APIs «A» (file_name_AtoW): sin el, GetModuleHandleA/LoadLibraryA/CreateFileA fallaban con ERROR_MOD_NOT_FOUND
     * (medido con winedetect.exe: GetModuleHandleA("kernel32.dll") daba NULL). */
    { uint8_t us[16] = { 0 }; uint16_t max = 0x20A; uint64_t buf = teb_base + DAVE_TEB_STATIC_UNICODE_BUF_OFF;
      memcpy(us + 2, &max, 2); memcpy(us + 8, &buf, 8);
      if (c->mem.write(c->mem.user, teb_base + DAVE_TEB_STATIC_UNICODE_OFF, us, sizeof(us)) != 0)
          return DAVE_STATUS_ACCESS_VIOLATION; }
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
/* LA IDENTIDAD NO SE ESCRIBE AQUI · `{h}` es el nombre de la maquina (en mayusculas, como lo presenta el sistema), `{u}` el usuario
 * de la persona Windows (dave/nt/dave_persona.h, persona/win-desk-01.toml), y `{n}` los procesadores que la caja presenta.  Estaban escritos a
 * mano —USERNAME=user, USERDOMAIN=DESKTOP-7QK2M1R, NUMBER_OF_PROCESSORS=8— mientras COMPUTERNAME salia de la persona: dos
 * nombres de maquina distintos en el mismo bloque, que es lo primero que cruza una muestra.  Se arman en dave_env_expand(). */
static const char *const DAVE_ENV[] = {
    "ALLUSERSPROFILE=C:\\ProgramData",
    "APPDATA=C:\\Users\\{u}\\AppData\\Roaming",
    "COMPUTERNAME={h}",
    "ComSpec=C:\\windows\\system32\\cmd.exe",
    "HOMEDRIVE=C:",
    "HOMEPATH=\\Users\\{u}",
    "LOCALAPPDATA=C:\\Users\\{u}\\AppData\\Local",
    "NUMBER_OF_PROCESSORS={n}",
    "OS=Windows_NT",
    "Path=C:\\windows\\system32;C:\\windows;C:\\windows\\System32\\Wbem",
    "PATHEXT=.COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC",
    "PROCESSOR_ARCHITECTURE=AMD64",
    "PROCESSOR_IDENTIFIER={p}",
    "PROCESSOR_LEVEL={l}",
    "PROCESSOR_REVISION={r}",
    "ProgramData=C:\\ProgramData",
    "ProgramFiles=C:\\Program Files",
    "PUBLIC=C:\\Users\\Public",
    "SystemDrive=C:",
    "SystemRoot=C:\\windows",
    "TEMP=C:\\Users\\{u}\\AppData\\Local\\Temp",
    "TMP=C:\\Users\\{u}\\AppData\\Local\\Temp",
    "USERDOMAIN={h}",
    "USERNAME={u}",
    "USERPROFILE=C:\\Users\\{u}",
    "windir=C:\\windows",
};

/* Una entrada de DAVE_ENV con la identidad de la persona puesta · devuelve el largo (sin el cero).  `{n}` NO sale de la persona: es
 * el MISMO numero que la caja presenta en el PEB (NumberOfProcessors) y en la pagina compartida (ActiveProcessorCount), y que el
 * oraculo compara entre si.  Escrito a mano decia 8 con la caja diciendo 1 por las otras dos puertas. */
static uint32_t dave_env_expand(const char *t, char *o, uint32_t cap, uint32_t nproc)
{
    const Persona *pa = dave_persona();
    const char *host = (pa && pa->hostname[0]) ? pa->hostname : "DESKTOP";
    const char *user = (pa && pa->user[0]) ? pa->user : "user";
    char ncpu[12]; { unsigned v = nproc ? nproc : 1u, n = 0; char r[12];
                     do { r[n++] = (char)('0' + v % 10); v /= 10; } while (v);
                     for (unsigned i = 0; i < n; ++i) ncpu[i] = r[n - 1 - i];
                     ncpu[n] = 0; }
    /* La CPU sale de la firma de hw_persona.h, la misma que SMBIOS y SystemCpuInformation · en el formato de Windows:
     * «Intel64 Family 6 Model 158 Stepping 13, GenuineIntel», nivel 6, revision 9e0d (modelo y stepping en hexadecimal). */
    char cpu_id[64], cpu_lvl[4], cpu_rev[8];
    snprintf(cpu_id, sizeof cpu_id, "Intel64 Family %u Model %u Stepping %u, GenuineIntel",
             (unsigned)DHW_CPU_FAMILY, (unsigned)DHW_CPU_MODEL, (unsigned)DHW_CPU_STEPPING);
    snprintf(cpu_lvl, sizeof cpu_lvl, "%u", (unsigned)DHW_CPU_FAMILY);
    snprintf(cpu_rev, sizeof cpu_rev, "%02x%02x", (unsigned)DHW_CPU_MODEL, (unsigned)DHW_CPU_STEPPING);
    uint32_t k = 0;
    for (; *t && k + 1 < cap; ++t) {
        if (t[0] == '{' && t[1] && t[2] == '}') {
            const char *v = t[1] == 'h' ? host : t[1] == 'u' ? user : t[1] == 'n' ? ncpu
                          : t[1] == 'p' ? cpu_id : t[1] == 'l' ? cpu_lvl : t[1] == 'r' ? cpu_rev : 0;
            if (v) {
                for (; *v && k + 1 < cap; ++v)   /* el nombre de la maquina va en mayusculas */
                    o[k++] = (t[1] == 'h' && *v >= 'a' && *v <= 'z') ? (char)(*v - 32) : *v;
                t += 2; continue;
            }
        }
        o[k++] = *t;
    }
    o[k] = 0;
    return k;
}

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

    /* EL ORDEN DE LAS CADENAS ESTA MEDIDO (env.c:518-535): el directorio actual primero (con su reserva de MAX_PATH), y despues
     * DllPath, ImagePathName, CommandLine, WindowTitle, Desktop, ShellInfo y RuntimeInfo CONTIGUAS, cada una con MaximumLength exacto
     * (su largo mas el cero), de modo que el buffer de cada una es el final de la anterior.  WindowTitle era un alias del buffer de
     * ImagePathName —el mismo texto, sin copia— y eso rompia la cadena: la suite recorre las ocho sumando MaximumLength y exige que cada
     * buffer este donde termina la anterior.  ShellInfo y RuntimeInfo no vienen: MaximumLength 0 y Buffer NULL, como en Windows. */
    {
        uint16_t maxres = DAVE_RUPP_CURDIR_RESERVE;
        uint32_t n0 = put_ustr(c, at, DAVE_NT_WIN32_PREFIX, rupp + DAVE_RUPP_CURDIR_OFF);
        if (!n0) return 0;
        memcpy(rupp + DAVE_RUPP_CURDIR_OFF + 2, &maxres, 2);
        at += DAVE_RUPP_CURDIR_RESERVE;
    }

    char img[256];
    dave_nt_image_path(c, 0, img, sizeof(img));

    uint32_t n;
    n = put_ustr(c, at, "C:\\windows\\system32", rupp + DAVE_RUPP_DLLPATH_OFF);
    if (!n) return 0;
    at += n;

    n = put_ustr(c, at, img, rupp + DAVE_RUPP_IMAGEPATH_OFF);
    if (!n) return 0;
    at += n;

    char cmd[260];
    { size_t i = 0; cmd[i++] = '"';
      for (size_t j = 0; img[j] && i < sizeof(cmd) - 2; ++j) cmd[i++] = img[j];
      cmd[i++] = '"'; cmd[i] = 0; }
    n = put_ustr(c, at, cmd, rupp + DAVE_RUPP_CMDLINE_OFF);
    if (!n) return 0;
    at += n;

    n = put_ustr(c, at, img, rupp + DAVE_RUPP_WINDOWTITLE_OFF);      /* el titulo es la imagen · su PROPIA copia */
    if (!n) return 0;
    at += n;

    n = put_ustr(c, at, "Winsta0\\Default", rupp + DAVE_RUPP_DESKTOP_OFF);
    if (!n) return 0;
    at += n;

    uint64_t env_at = at;
    for (size_t i = 0; i < sizeof(DAVE_ENV) / sizeof(DAVE_ENV[0]); ++i) {
        char e[256];
        uint32_t k = dave_env_expand(DAVE_ENV[i], e, sizeof e, c->n_processors);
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

    /* `Size` y `AllocationSize` son EL BLOQUE ENTERO (estructura + cadenas + entorno) MIENTRAS el bloque es este: en la primera
     * asignacion de su monton, ntdll lo ADOPTA (dn_params_adopt en ntdll_native.c): lo copia al monton, con el entorno en un bloque aparte,
     * y desde ahi `Size` es donde terminan las cadenas y el PEB apunta a la copia.  Este bloque sigue mapeado y valido.
     * La suite exige que el final del entorno sea
     * `params + Size` (env.c:535) y que los dos coincidan (env.c:518).  Solo la estructura (0x410) decia que el bloque terminaba antes de sus
     * propias cadenas. */
    { uint32_t alloc = (uint32_t)(at - p->params_base);
      memcpy(rupp + DAVE_RUPP_ALLOC_SIZE_OFF, &alloc, 4);
      memcpy(rupp + DAVE_RUPP_SIZE_OFF, &alloc, 4); }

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

    /* Las tablas NLS · ver peb.h.  0 deja el campo en NULL (lo que habia). */
    memcpy(peb + 0xA0, &p->ansi_cp_data, 8);
    memcpy(peb + 0xA8, &p->oem_cp_data, 8);
    memcpy(peb + 0xB0, &p->case_table_data, 8);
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
    /* Las entradas: la imagen principal, ntdll y despues cada DLL cargada (K1)
     * en orden de carga.  Las TRES listas (carga, memoria, inicializacion):
     * las dos primeras llevan todo en ese orden; la de inicializacion lleva
     * ntdll y las DLL —no la imagen principal, que no se inicializa como
     * modulo—, y es la que recorre LdrInitializeThunk para llamar a cada
     * DllMain.  Es exactamente lo que NT deja en el PEB de un proceso recien
     * arrancado, y lo que una muestra recorre para encontrar kernel32. */
    uint32_t n_dll = p->n_dll > DAVE_PEB_MAX_DLL ? DAVE_PEB_MAX_DLL : p->n_dll;
    uint32_t n = 2 + n_dll;
    uint8_t ldr[0x100];
    memset(ldr, 0, sizeof(ldr));
    { uint32_t len = DAVE_LDR_DATA_LEN; memcpy(ldr + 0, &len, 4); }
    ldr[4] = 1;                                           /* Initialized */

    uint64_t ent_at[2 + DAVE_PEB_MAX_DLL];
    for (uint32_t i = 0; i < n; ++i) ent_at[i] = p->ldr_base + 0x100 + (uint64_t)i * DAVE_LDRE_SIZE;
    uint64_t names_at = p->ldr_base + 0x100 + 16ull * DAVE_LDRE_SIZE;

    /* cabeceras de lista: carga y memoria con todo; inicializacion sin la imagen */
    uint64_t hl = p->ldr_base + DAVE_LDR_LOAD_LIST_OFF;
    uint64_t hm = p->ldr_base + DAVE_LDR_MODULE_LIST_OFF;
    uint64_t hi = p->ldr_base + DAVE_LDR_INIT_LIST_OFF;
    { uint64_t f = ent_at[0] + 0x00, bk = ent_at[n - 1] + 0x00;
      memcpy(ldr + DAVE_LDR_LOAD_LIST_OFF, &f, 8); memcpy(ldr + DAVE_LDR_LOAD_LIST_OFF + 8, &bk, 8); }
    { uint64_t f = ent_at[0] + 0x10, bk = ent_at[n - 1] + 0x10;
      memcpy(ldr + DAVE_LDR_MODULE_LIST_OFF, &f, 8); memcpy(ldr + DAVE_LDR_MODULE_LIST_OFF + 8, &bk, 8); }
    { uint64_t f = ent_at[1] + 0x20, bk = ent_at[n - 1] + 0x20;
      memcpy(ldr + DAVE_LDR_INIT_LIST_OFF, &f, 8); memcpy(ldr + DAVE_LDR_INIT_LIST_OFF + 8, &bk, 8); }
    if (c->mem.write(c->mem.user, p->ldr_base, ldr, sizeof(ldr)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    static char N0buf[160];
    dave_nt_image_path(c, 0, N0buf, sizeof(N0buf));

    for (uint32_t i = 0; i < n; ++i) {
        uint64_t base, entry; uint32_t size; char name[64];
        if (i == 0)      { base = p->image_base; entry = 0; size = p->image_size; strncpy(name, N0buf, sizeof(name) - 1); name[63] = 0; }
        else if (i == 1) { base = p->ntdll_base; entry = 0; size = p->ntdll_size; strcpy(name, "C:\\windows\\system32\\ntdll.dll"); }
        else { const char *dn = p->dll[i - 2].name ? p->dll[i - 2].name : "?.dll";
               base = p->dll[i - 2].base; entry = p->dll[i - 2].entry; size = p->dll[i - 2].size;
               snprintf(name, sizeof(name), "C:\\windows\\system32\\%s", dn); }
        size_t ln = strlen(name);
        if (ln * 2 + 2 > DAVE_LDR_NAME_SLOT) ln = (DAVE_LDR_NAME_SLOT - 2) / 2;
        uint64_t name_at = names_at + (uint64_t)i * DAVE_LDR_NAME_SLOT;

        uint8_t e[DAVE_LDRE_SIZE];
        memset(e, 0, sizeof(e));
        /* enlaces · carga y memoria: anterior/siguiente circular con la cabecera */
        { uint64_t nx = (i + 1 < n) ? ent_at[i + 1] + 0x00 : hl, pv = (i > 0) ? ent_at[i - 1] + 0x00 : hl;
          memcpy(e + 0x00, &nx, 8); memcpy(e + 0x08, &pv, 8); }
        { uint64_t nx = (i + 1 < n) ? ent_at[i + 1] + 0x10 : hm, pv = (i > 0) ? ent_at[i - 1] + 0x10 : hm;
          memcpy(e + 0x10, &nx, 8); memcpy(e + 0x18, &pv, 8); }
        if (i >= 1) {   /* inicializacion: desde ntdll */
            uint64_t nx = (i + 1 < n) ? ent_at[i + 1] + 0x20 : hi, pv = (i > 1) ? ent_at[i - 1] + 0x20 : hi;
            memcpy(e + 0x20, &nx, 8); memcpy(e + 0x28, &pv, 8); }
        memcpy(e + DAVE_LDRE_DLLBASE_OFF, &base, 8);
        memcpy(e + DAVE_LDRE_ENTRY_OFF, &entry, 8);
        memcpy(e + DAVE_LDRE_SIZEOFIMAGE_OFF, &size, 4);
        { uint16_t blen = (uint16_t)(ln * 2), bmax = (uint16_t)(ln * 2 + 2);
          memcpy(e + DAVE_LDRE_FULLNAME_OFF + 0, &blen, 2);
          memcpy(e + DAVE_LDRE_FULLNAME_OFF + 2, &bmax, 2);
          memcpy(e + DAVE_LDRE_FULLNAME_OFF + 8, &name_at, 8); }
        /* `BaseDllName` apunta DENTRO de `FullDllName`, al ultimo componente ·
         * como Windows, y asi el nombre esta una sola vez. */
        { size_t leaf = 0;
          for (size_t k = 0; k < ln; ++k) if (name[k] == '\\') leaf = k + 1;
          uint16_t slen = (uint16_t)((ln - leaf) * 2), smax = (uint16_t)((ln - leaf) * 2 + 2);
          uint64_t sat = name_at + leaf * 2;
          memcpy(e + DAVE_LDRE_BASENAME_OFF + 0, &slen, 2);
          memcpy(e + DAVE_LDRE_BASENAME_OFF + 2, &smax, 2);
          memcpy(e + DAVE_LDRE_BASENAME_OFF + 8, &sat, 8); }
        /* Flags · LDRP_IMAGE_DLL (0x4) en las DLL, LDRP_ENTRY_PROCESSED (0x4000)
         * en todo lo que ya paso por el cargador; LoadCount -1 en lo estatico. */
        { uint32_t fl = (i == 0) ? 0x4000u : 0x4004u; uint16_t lc = 0xFFFF;
          memcpy(e + DAVE_LDRE_FLAGS_OFF, &fl, 4); memcpy(e + DAVE_LDRE_LOADCOUNT_OFF, &lc, 2); }
        if (c->mem.write(c->mem.user, ent_at[i], e, sizeof(e)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        uint16_t w[DAVE_LDR_NAME_SLOT / 2];
        memset(w, 0, sizeof(w));
        for (size_t k = 0; k < ln; ++k) w[k] = (uint8_t)name[k];
        if (c->mem.write(c->mem.user, name_at, w, (ln + 1) * 2) != 0)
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
