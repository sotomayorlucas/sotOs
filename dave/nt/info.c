/*
 * daVE · Nt*Query*Information · Hito 2, y LA SUPERFICIE DEL HITO 5
 *
 * Estas son las funciones que un binario usa para preguntarle a la maquina
 * como es.  Un analista las llama «anti-VM» o «anti-debug»; desde aqui son
 * simplemente las preguntas, y la cadena de deception es la que decide las
 * respuestas.
 *
 * POR QUE ESTA CAPA NO MIENTE
 *
 * Aqui se contesta LA VERDAD de lo que daVE es.  La mentira la aplica el hook
 * F_n del despachador, por categoria (DAVE_HOOK_PROCINFO, DAVE_HOOK_SYSINFO,
 * DAVE_HOOK_TIMING), sobre el resultado.
 *
 * La separacion no es estetica: si cada Nt* decidiera su propia mentira,
 * «cambiar de politica» seria editar veinte funciones y la politica limpia y
 * la honey podrian contradecirse sin que nadie lo note.  Es la misma forma que
 * `truth_get_machine(st, ...)` tomo en lucAs — un unico punto de despacho, y
 * los renderers no se tocan.
 *
 * LAS CLASES SALEN DE um/winternl.h
 *
 *   ProcessBasicInformation = 0 · ProcessDebugPort = 7 ·
 *   ProcessWow64Information = 26 · SystemBasicInformation = 0 ·
 *   SystemTimeOfDayInformation = 3
 *
 * ProcessDebugObjectHandle (30) y ProcessDebugFlags (31) NO estan en esa
 * cabecera: se marcan SIN VERIFICAR donde se declaran (deception/policy.h).
 */
#include "peb.h"
#include "io.h"
#include "../nt_table.h"
#include "../deception/policy.h"
#include <string.h>

/* um/winternl.h:353 */
#define DAVE_ProcessBasicInformation   0
#define DAVE_ProcessWow64Information  26
#define DAVE_ProcessImageFileName     27
#define DAVE_ProcessImageFileNameWin32 43
#define DAVE_ProcessExecuteFlags      34
/* um/winternl.h:391 */
#define DAVE_SystemBasicInformation    0
#define DAVE_SystemPerformanceInformation 2
#define DAVE_SystemTimeOfDayInformation 3
#define DAVE_SystemHandleInformation   16
#define DAVE_SystemFileCacheInformation 21

/* `fixed` = la clase tiene un tamaño FIJO.
 *
 * Para esas, NT exige que el largo sea EXACTO: un buffer mas grande tambien
 * devuelve STATUS_INFO_LENGTH_MISMATCH.  daVE solo rechazaba los cortos, asi
 * que un programa que pasa de mas recibia exito donde Windows le da un error —
 * lo marco el oraculo (info.c:163).
 *
 * Para las clases de tamaño variable (listas de procesos, de handles) un
 * buffer mas grande SI es valido, y tratarlas igual romperia justo las que
 * mas se usan. */
/* EL ANCHO DE ReturnLength · CUATRO BYTES, no ocho.
 *
 * `NtQuerySystemInformation`, `NtQueryInformationProcess` y
 * `NtQueryInformationThread` lo declaran PULONG (winternl.h:4623, 4624,
 * 4641).  Los que lo declaran SIZE_T* son otros — `NtQuerySection` y
 * `NtQueryVirtualMemory` — y esos viven en otro archivo.
 *
 * daVE escribia 8 en todos.  Eso no falla: escribe los 4 bytes buenos y
 * ademas PISA LOS 4 DE AL LADO en la pila del que llama.  El sintoma aparece
 * en la variable siguiente, que es el peor sitio donde puede aparecer — el
 * test declara `ULONG len;` junto a `ULONG data;` y de golpe `data` vale otra
 * cosa sin que nadie la haya tocado.
 *
 * Es el mismo defecto de siempre con otra cara: un campo con DOS ANCHOS. */
#define RETLEN_W 4

static uint32_t put_out_ex(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                           const void *src, uint64_t n, uint64_t retlen_ptr,
                           int fixed)
{
    /* El largo se comprueba ANTES de escribir · escribir lo que quepa y
     * devolver error dejaria al programa con media estructura y un codigo de
     * error que dice "pasame un buffer mas grande", o sea con basura que el
     * cree descartada. */
    if (DAVE_ARG_U32(buflen) < n || (fixed && DAVE_ARG_U32(buflen) != n)) {
        if (retlen_ptr) c->mem.write(c->mem.user, retlen_ptr, &n, RETLEN_W);
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    if (c->mem.write(c->mem.user, buf, src, (size_t)n) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &n, RETLEN_W) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* Las clases que daVE contesta hoy son TODAS de tamaño fijo. */
static uint32_t put_out(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                        const void *src, uint64_t n, uint64_t retlen_ptr)
{ return put_out_ex(c, buf, buflen, src, n, retlen_ptr, 1); }


static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

/* NtQueryInformationProcess(ProcessHandle, Class, Buffer, Length, *ReturnLength)
 *
 * PROCESS_BASIC_INFORMATION en x64 · um/winternl.h:243:
 *   Reserved1(8) PebBaseAddress(8) Reserved2[2](16) UniqueProcessId(8)
 *   Reserved3(8)  = 48 bytes · PebBaseAddress en 8, UniqueProcessId en 32. */
static uint32_t nt_qip(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* EL HANDLE ANTES QUE LA CLASE · NT valida en ese orden, y se nota: el
     * oraculo llama con handle NULL a una clase valida y espera
     * INVALID_HANDLE.  Contestar INVALID_INFO_CLASS ahi diria que la clase no
     * existe, que es una respuesta distinta sobre una pregunta distinta. */
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    switch (DAVE_ARG_U32(args[1])) {
    case DAVE_ProcessBasicInformation: {
        uint8_t pbi[48];
        memset(pbi, 0, sizeof(pbi));
        memcpy(pbi + 8,  &c->peb_base, 8);
        { uint64_t pid = c->pid; memcpy(pbi + 32, &pid, 8); }
        return put_out(c, args[2], args[3], pbi, sizeof(pbi), args[4]);
    }
    case DAVE_PROCESS_DEBUG_PORT: {
        /* LA VERDAD · daVE no es un depurador de NT, asi que no hay puerto.
         * Que eso coincida con lo que quiere ver una muestra es una
         * casualidad afortunada, no una mentira: la mentira, si hace falta,
         * la pone la politica honey. */
        uint64_t port = c->debug_port;
        return put_out(c, args[2], args[3], &port, 8, args[4]);
    }
    case DAVE_PROCESS_DEBUG_OBJECT_HANDLE: {
        uint64_t h = c->debug_object;
        if (h == 0) {
            /* NT devuelve PORT_NOT_SET cuando no hay depurador · un proceso
             * sin depurar NO devuelve exito con handle 0, y el malware
             * comprueba el NTSTATUS, no el valor. */
            if (args[4]) { uint64_t z = 8; c->mem.write(c->mem.user, args[4], &z, 8); }
            return DAVE_STATUS_PORT_NOT_SET;
        }
        return put_out(c, args[2], args[3], &h, 8, args[4]);
    }
    case DAVE_PROCESS_DEBUG_FLAGS: {
        /* El bit 0 significa "NO heredar el depurador al salir" · un proceso
         * normal lo tiene a 1.  Devolver 0 es justo lo que hace un proceso
         * con PROCESS_DEBUG_INHERIT, o sea que el 0 es el tell. */
        uint32_t f = c->debug_flags;
        return put_out(c, args[2], args[3], &f, 4, args[4]);
    }
    case DAVE_ProcessWow64Information: {
        /* Un proceso x64 nativo devuelve 0 · un WoW64 devuelve el PEB de 32
         * bits.  El Hito 7 lo cambia; hasta entonces la respuesta verdadera
         * es 0 y lo es de verdad. */
        uint64_t z = 0;
        return put_out(c, args[2], args[3], &z, 8, args[4]);
    }
    case DAVE_ProcessExecuteFlags: {
        /* La VERDAD · NX se aplica, asi que la ejecucion esta DESACTIVADA.
         * Que sea la verdad importa: el test lee esto para decidir si puede
         * apagar DEP, y contestarle que ya esta apagado le haria saltarse la
         * llamada y medir sobre una premisa falsa. */
        uint32_t f = c->execute_flags;
        return put_out(c, args[2], args[3], &f, 4, args[4]);
    }
    case DAVE_ProcessImageFileName:
    case DAVE_ProcessImageFileNameWin32: {
        /* LA MISMA imagen, DOS NOMBRES DISTINTOS · y el oraculo comprueba
         * justo que sean distintos:
         *
         *   ProcessImageFileName       →  \Device\HarddiskVolume1\…\x.exe
         *   ProcessImageFileNameWin32  →  C:\…\x.exe
         *
         * info.c exige que la primera EMPIECE por «\Device\» y que la
         * segunda NO.  Contestar lo mismo a las dos es el atajo evidente y es
         * ademas un tell: ninguna maquina real responde igual, porque el
         * espacio de nombres de NT y el de Win32 son dos espacios.
         *
         * Y era el sitio donde la corrida se moria.  Ninguna de las dos estaba
         * implementada, asi que el test se llevaba INVALID_INFO_CLASS,
         * reservaba con un ReturnLength que nadie habia escrito y hacia
         * memcmp sobre el buffer sin mirar el status — treinta funciones de
         * prueba detras no llegaron a correr nunca. */
        char path[160];
        const char *nm = c->image_name ? c->image_name : "sotos.exe";
        dave_nt_path_join(path, sizeof(path),
                  DAVE_ARG_U32(args[1]) == DAVE_ProcessImageFileName
                      ? "\\Device\\HarddiskVolume1\\sotOs\\"
                      : "C:\\sotOs\\",
                  nm);
        return dave_nt_put_unicode_string(c, args[2], args[3], args[4], path,
                                         RETLEN_W);
    }
    default:
        c->n_info_unmodeled++;
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQuerySystemInformation(Class, Buffer, Length, *ReturnLength)
 *
 * SYSTEM_BASIC_INFORMATION en x64 · um/winternl.h:318:
 *   Reserved1[24] Reserved2[4] (PVOID) NumberOfProcessors(CCHAR)
 *   → NumberOfProcessors en el offset 24 + 4*8 = 56. */
#define DAVE_SBI_SIZE 64
#define DAVE_SBI_NPROC_OFF 56
static uint32_t nt_qsi(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    switch (DAVE_ARG_U32(args[0])) {
    case DAVE_SystemBasicInformation: {
        uint8_t sbi[DAVE_SBI_SIZE];
        memset(sbi, 0, sizeof(sbi));
        /* La VERDAD: cuantos procesadores tiene esta caja.  «Menos de dos
         * nucleos» es una de las comprobaciones anti-sandbox mas comunes, y
         * es la politica —no esta funcion— la que decide que numero mostrar. */
        sbi[DAVE_SBI_NPROC_OFF] = (uint8_t)c->n_processors;
        { uint32_t pg = 0x1000; memcpy(sbi + 0, &pg, 4); }   /* PageSize */
        return put_out(c, args[1], args[2], sbi, sizeof(sbi), args[3]);
    }
    case DAVE_SystemTimeOfDayInformation: {
        /* SE ACEPTA UN PREFIJO, Y SOLO EN CIERTOS CORTES.
         *
         * Esta clase no es de largo fijo ni de largo libre: NT devuelve
         * EXITO con 0, 24, 32 o 48 bytes —los limites naturales de sus
         * campos— y INFO_LENGTH_MISMATCH con cualquier otro (info.c:479-497
         * lo mide con 0, 24, 32, 49 y 48).  Escribe SOLO lo que se pidio: con
         * 24 el `uCurrentTimeZoneId` del llamante queda intacto, y el oraculo
         * lo comprueba dejandolo en 0xdeadbeef.
         *
         * Tratarla como fija —que es lo que daVE hacia— rechaza los tres
         * prefijos validos; tratarla como libre acepta el 49 y escribe de
         * mas.  Las dos son un largo con un solo significado donde hacen
         * falta dos: cuanto cabe, y donde se puede cortar. */
        uint8_t tod[48];
        memset(tod, 0, sizeof(tod));
        /* BootTime y CurrentTime, en unidades de 100 ns · un uptime ridiculo
         * («la maquina lleva encendida 40 segundos») es otro tell clasico. */
        uint64_t boot = c->boot_time_100ns;
        uint64_t now  = boot + (uint64_t)c->uptime_100ns;
        memcpy(tod + 0, &boot, 8);
        memcpy(tod + 8, &now, 8);
        /* TimeZoneBias queda en 0 (UTC) y TimeZoneId tambien · es la VERDAD
         * de esta caja.  Una zona horaria inventada es otro tell. */
        uint32_t want = DAVE_ARG_U32(args[2]);
        if (want != 0 && want != 24 && want != 32 && want != 48) {
            if (args[3]) { uint64_t z = 0;
                           c->mem.write(c->mem.user, args[3], &z, RETLEN_W); }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        if (want && c->mem.write(c->mem.user, args[1], tod, want) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (args[3]) {
            uint64_t r = want;
            if (c->mem.write(c->mem.user, args[3], &r, RETLEN_W) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_SystemPerformanceInformation: {
        /* SYSTEM_PERFORMANCE_INFORMATION · 312 bytes en x64 (winternl.h:2790,
         * contados campo a campo con su alineacion).
         *
         * Son CONTADORES: paginas escritas, faltas de pagina, cambios de
         * contexto, llamadas al sistema.  daVE no los lleva y contesta CEROS
         * — que es la verdad de esta caja y no un relleno.  Una maquina con
         * cero cambios de contexto es un tell enorme, y por eso el sitio
         * donde ese numero se convierte en otro es el hook de deception y no
         * esta funcion: inventarlo aqui pondria la mentira fuera de la
         * politica.
         *
         * Acepta un buffer MAS GRANDE (el oraculo prueba size+2) y devuelve
         * siempre 312 · o sea que no es «fija» en el sentido de exigir el
         * largo exacto. */
        uint8_t spi[312];
        memset(spi, 0, sizeof(spi));
        return put_out_ex(c, args[1], args[2], spi, sizeof(spi), args[3], 0);
    }
    case DAVE_SystemFileCacheInformation: {
        /* SYSTEM_CACHE_INFORMATION · winternl.h:2870 · 64 bytes en x64.
         *
         * Los 64 salen del relleno tanto como de los campos: PageFaultCount
         * es un ULONG entre dos SIZE_T, asi que arrastra 4 bytes de relleno
         * detras.  El oraculo lo dice sin rodeos — «expected 64» — y son 65
         * aserciones de un solo bucle, porque recorre todos los tamaños de
         * buffer de 128 hasta 64.
         *
         * Ese bucle dice ademas COMO es la clase: acepta un buffer mas
         * grande, pero ReturnLength es SIEMPRE 64.  O sea que no es de las
         * «fijas» (que exigen largo exacto) ni de las variables de verdad
         * (cuyo largo depende del contenido).
         *
         * daVE no modela cache de archivos, y aqui contesta con ceros: es la
         * VERDAD de esta caja, no un relleno.  El sitio donde ese numero se
         * convierte en otro es el hook de deception, igual que con el numero
         * de nucleos — inventarlo aqui pondria la mentira fuera de la
         * politica, que es justo lo que el goal no quiere. */
        uint8_t sci[64];
        memset(sci, 0, sizeof(sci));
        return put_out_ex(c, args[1], args[2], sci, sizeof(sci), args[3], 0);
    }
    case DAVE_SystemHandleInformation: {
        /* LA TABLA DE HANDLES DEL SISTEMA.
         *
         * daVE puede contestarla de verdad —tiene la tabla— y ademas TIENE
         * que contestarla: era la que mataba la corrida del oraculo.  Al
         * devolver INVALID_INFO_CLASS sin poner ReturnLength, info.c se
         * quedaba con el 0xDEADBEEF que habia dejado de centinela, lo tomaba
         * por un tamaño y pedia 3,7 GiB.
         *
         * SYSTEM_HANDLE_ENTRY en x64 · winternl.h:2935.  24 bytes, y los 24
         * importan: el campo `ObjectPointer` es un puntero, asi que el
         * compilador mete 0 de relleno tras los 8 primeros bytes y otros 4
         * al final.  Contar 20 aqui haria que el test leyera cada entrada
         * corrida — y como la primera saldria bien, el sintoma seria «a
         * partir de la segunda los datos son basura».
         *
         *   +0  ULONG  OwnerPid
         *   +4  BYTE   ObjectType
         *   +5  BYTE   HandleFlags
         *   +6  USHORT HandleValue
         *   +8  PVOID  ObjectPointer
         *   +16 ULONG  AccessMask
         *   +20 relleno
         *
         * Y la cabecera: ULONG Count en +0, el vector en +8 · el mismo
         * relleno, por el mismo motivo. */
        enum { HDR = 8, ENT = 24 };
        uint32_t n = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
            if (c->ht && c->ht->e[i].in_use) n++;

        uint64_t need = (uint64_t)HDR + (uint64_t)n * ENT;
        /* El LARGO PRIMERO · es la mitad util de la respuesta cuando no cabe,
         * y es exactamente lo que faltaba.  Un INFO_LENGTH_MISMATCH sin
         * ReturnLength no es un error: es un error que ademas miente, porque
         * el que llama usa lo que haya en la variable. */
        if (DAVE_ARG_U32(args[2]) < need) {
            if (args[3]) c->mem.write(c->mem.user, args[3], &need, RETLEN_W);
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }

        if (c->mem.write(c->mem.user, args[1], &n, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        { uint32_t pad = 0;
          if (c->mem.write(c->mem.user, args[1] + 4, &pad, 4) != 0)
              return DAVE_STATUS_ACCESS_VIOLATION; }

        uint32_t k = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX && k < n; ++i) {
            if (!c->ht->e[i].in_use) continue;
            const dave_handle_entry_t *e = &c->ht->e[i];
            uint8_t ent[ENT];
            memset(ent, 0, sizeof(ent));
            uint32_t pid = c->self_process_id;
            memcpy(ent + 0, &pid, 4);
            ent[4] = (uint8_t)e->type;
            /* Las banderas se dan tal cual las guarda la tabla · OBJ_INHERIT
             * y OBJ_PROTECT_CLOSE tienen aqui los mismos bits que en NT, y
             * traducirlos «por si acaso» es como se pierde el unico dato que
             * el test comprueba de esta estructura. */
            ent[5] = (uint8_t)e->attrs;
            { uint16_t hv = (uint16_t)dave_ht_index_to_handle(i);
              memcpy(ent + 6, &hv, 2); }
            /* ObjectPointer · la identidad del STO, no una direccion.  Es lo
             * que permite ver que dos handles apuntan al MISMO objeto, que es
             * la arista que el grafo de procedencia necesita.  Inventar un
             * puntero de kernel seria ademas regalar una direccion que no
             * existe. */
            { uint64_t op = e->obj_id;
              memcpy(ent + 8, &op, 8); }
            { uint32_t am = e->access;
              memcpy(ent + 16, &am, 4); }
            if (c->mem.write(c->mem.user, args[1] + HDR + (uint64_t)k * ENT,
                             ent, ENT) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            k++;
        }
        if (args[3] && c->mem.write(c->mem.user, args[3], &need, RETLEN_W) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    default:
        c->n_info_unmodeled++;
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQueryPerformanceCounter(*PerformanceCounter, *PerformanceFrequency) */
static uint32_t nt_qpc(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* El contador AVANZA en cada llamada.  Uno que no avanza es la huella mas
     * barata que existe: dos QPC seguidos con el mismo valor dicen «aqui el
     * tiempo no corre», y media familia de packers mide justo eso.
     * Cuanto avanza es decision de la politica de timing; que avance, no. */
    c->qpc += c->qpc_step ? c->qpc_step : 1000;
    if (c->mem.write(c->mem.user, args[0], &c->qpc, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[1]) {
        uint64_t f = c->qpc_freq ? c->qpc_freq : 10000000ull;
        if (c->mem.write(c->mem.user, args[1], &f, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationThread(ThreadHandle, Class, Buffer, Length, *ReturnLength)
 *
 * THREAD_BASIC_INFORMATION no esta en winternl.h · solo se implementa lo que
 * se puede fundamentar, y el resto dice INVALID_INFO_CLASS en vez de
 * devolver ceros con pinta de dato. */
/* THREADINFOCLASS · winternl.h:2183.  Los indices se contaron sobre ESA
 * enumeracion y no de memoria: van seguidos y un error de uno no falla, hace
 * que se conteste otra pregunta. */
#define DAVE_ThreadBasicInformation        0
#define DAVE_ThreadAffinityMask            4
#define DAVE_ThreadQuerySetWin32StartAddr  9
#define DAVE_ThreadAmILastThread          12
#define DAVE_ThreadIdealProcessor         13
#define DAVE_ThreadIsTerminated           20

/* Como put_out, pero SIN escribir ReturnLength cuando el largo no cuadra.
 *
 * Lo dice el oraculo y es al reves de lo que hacen las clases de tamaño
 * variable: `info.c:3186` llama con `sizeof(data)-1` y despues comprueba que
 * `len` siguiera valiendo su centinela `0xdeadbeef`.  Tiene sentido — para
 * una clase de tamaño fijo no hay nada que negociar, el que llama ya sabia
 * cuanto medía — pero es una regla POR CLASE y no global, y se aplica solo
 * donde esta medida. */
static uint32_t put_fixed_quiet(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                                const void *src, uint64_t n, uint64_t retlen_ptr)
{
    if (DAVE_ARG_U32(buflen) != n) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (c->mem.write(c->mem.user, buf, src, (size_t)n) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &n, RETLEN_W) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationThread(ThreadHandle, Class, Buffer, Length, *ReturnLength) */
static uint32_t nt_qit(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* El handle antes que la clase · igual que en los procesos (O15).  El 0
     * no es «este hilo»: NtCurrentThread() es (HANDLE)-2. */
    if (args[0] == 0) return DAVE_STATUS_INVALID_HANDLE;
    if (args[0] != DAVE_CURRENT_THREAD) {
        const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        if (e->type != DAVE_OBJ_THREAD) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        /* Otro hilo · daVE despacha en uno solo, asi que no hay estado ajeno
         * que contar.  Se dice y se cuenta en vez de inventarlo. */
        c->n_cross_process++;
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }

    switch (DAVE_ARG_U32(args[1])) {
    case DAVE_ThreadBasicInformation: {
        /* THREAD_BASIC_INFORMATION en x64 · 48 bytes:
         *   +0  NTSTATUS  ExitStatus      (+4 de relleno · lo que sigue es un
         *                                  puntero y se alinea a 8)
         *   +8  PVOID     TebBaseAddress
         *   +16 CLIENT_ID { UniqueProcess, UniqueThread }
         *   +32 ULONG_PTR AffinityMask
         *   +40 LONG      Priority
         *   +44 LONG      BasePriority   */
        uint8_t tbi[48];
        memset(tbi, 0, sizeof(tbi));
        memcpy(tbi + 8, &c->teb_base, 8);
        { uint64_t p = c->self_process_id, t = c->tid;
          memcpy(tbi + 16, &p, 8); memcpy(tbi + 24, &t, 8); }
        { uint64_t aff = 1; memcpy(tbi + 32, &aff, 8); }   /* un procesador */
        { int32_t pr = 8; memcpy(tbi + 40, &pr, 4); memcpy(tbi + 44, &pr, 4); }
        return put_fixed_quiet(c, args[2], args[3], tbi, sizeof(tbi), args[4]);
    }
    case DAVE_ThreadAffinityMask: {
        uint64_t aff = 1;
        return put_fixed_quiet(c, args[2], args[3], &aff, 8, args[4]);
    }
    case DAVE_ThreadQuerySetWin32StartAddr: {
        /* La direccion donde EMPEZO el hilo.  Para el principal es el punto
         * de entrada de la imagen, y el oraculo lo comprueba contra
         * `module + nt->OptionalHeader.AddressOfEntryPoint` — o sea que
         * inventar un valor plausible no alcanza: tiene que ser EL de esta
         * imagen.
         *
         * Y es un dato que el analisis quiere de verdad: un hilo cuya
         * direccion de inicio cae FUERA de cualquier modulo mapeado es la
         * firma de una inyeccion, y sin esta clase no se puede mirar. */
        uint64_t entry = c->image_entry;
        return put_fixed_quiet(c, args[2], args[3], &entry, 8, args[4]);
    }
    case DAVE_ThreadAmILastThread: {
        /* daVE despacha en un solo hilo · la verdad es que SI es el ultimo. */
        uint32_t last = 1;
        return put_fixed_quiet(c, args[2], args[3], &last, 4, args[4]);
    }
    case DAVE_ThreadIdealProcessor: {
        uint32_t idp = 0;
        return put_fixed_quiet(c, args[2], args[3], &idp, 4, args[4]);
    }
    case DAVE_ThreadIsTerminated: {
        /* Si estuviera terminado no estaria preguntando. */
        uint32_t term = 0;
        return put_fixed_quiet(c, args[2], args[3], &term, 4, args[4]);
    }
    default:
        c->n_info_unmodeled++;
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtSetInformationThread(ThreadHandle, Class, Buffer, Length)
 *
 * ThreadHideFromDebugger (17) es una tecnica anti-debug: el binario le pide al
 * kernel que deje de notificar al depurador.  daVE no tiene depurador que
 * ocultar, asi que la operacion es un exito trivial — pero se CUENTA, porque
 * pedirla es en si misma la señal. */
#define DAVE_ThreadHideFromDebugger 17   /* SIN VERIFICAR · no esta en winternl.h */
static uint32_t nt_sit(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (DAVE_ARG_U32(args[1]) == DAVE_ThreadHideFromDebugger) {
        c->n_hide_from_debugger++;
        if (c->prov) {
            dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
            ev.subj_pid = c->pid; ev.subj_tid = c->tid;
            ev.nt_id = id_of("NtSetInformationThread");
            ev.pred = DAVE_PRED_DECEIVED;
            ev.objkind = DAVE_OBJK_PROCESS;
            ev.object = c->self_process_id;
            ev.extra = DAVE_ThreadHideFromDebugger;
            ev.timestamp = c->prov->next_seq;
            dave_prov_emit(c->prov, &ev);
        }
        return DAVE_STATUS_SUCCESS;
    }
    c->n_info_unmodeled++;
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

/* NtSetInformationProcess(ProcessHandle, Class, Buffer, Length) */
static uint32_t nt_sip(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    if (DAVE_ARG_U32(args[1]) == DAVE_ProcessExecuteFlags) {
        if (DAVE_ARG_U32(args[3]) != 4) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint32_t f = 0;
        if (c->mem.read(c->mem.user, args[2], &f, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        /* PERMANENT es permanente · una vez puesto, NT no deja cambiarlo.
         * Dejarlo cambiar seria regalar una vuelta atras que Windows no da, y
         * un binario que la encuentre sabe que no esta en Windows. */
        if (c->execute_flags & DAVE_MEM_EXECUTE_OPTION_PERMANENT)
            return DAVE_STATUS_ACCESS_DENIED;

        c->execute_flags = f;
        if (f & DAVE_MEM_EXECUTE_OPTION_ENABLE) {
            /* SE CUENTA · lo pide justo quien va a ejecutar desde una pagina
             * de datos, y es de las cosas mas informativas que un binario
             * hace antes de desempacarse. */
            c->n_dep_disabled++;
            if (c->prov) {
                dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
                ev.subj_pid = c->pid; ev.subj_tid = c->tid;
                ev.nt_id = id_of("NtSetInformationProcess");
                ev.pred = DAVE_PRED_MAP;   /* como NtProtectVirtualMemory · es un cambio de lo ejecutable */
                ev.objkind = DAVE_OBJK_PROCESS;
                ev.object = c->self_process_id;
                ev.extra = f;
                ev.timestamp = c->prov->next_seq;
                dave_prov_emit(c->prov, &ev);
            }
        }
        return DAVE_STATUS_SUCCESS;
    }
    c->n_info_unmodeled++;
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

int dave_info_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtQueryInformationProcess", nt_qip },
        { "NtQuerySystemInformation",  nt_qsi },
        { "NtQueryPerformanceCounter", nt_qpc },
        { "NtQueryInformationThread",  nt_qit },
        { "NtSetInformationThread",    nt_sit },
        { "NtSetInformationProcess",   nt_sip },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
