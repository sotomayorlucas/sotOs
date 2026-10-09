/*
 * daVE · Nt* de memoria virtual · Hito 2
 *
 * El modelo (reservas, commits, protecciones) vive en dave/vm/vad.c y se
 * prueba aparte; esto es la traduccion de argumentos y los NTSTATUS.
 *
 * SOLO EL PROCESO ACTUAL, Y SE DICE
 *
 * `ProcessHandle` puede nombrar OTRO proceso · es como funciona la inyeccion
 * clasica (NtAllocateVirtualMemory + NtWriteVirtualMemory + NtCreateThreadEx
 * sobre un proceso ajeno).  daVE todavia no tiene modelo de procesos, asi que
 * un handle que no sea "yo mismo" devuelve NOT_IMPLEMENTED y se CUENTA.
 *
 * Callarlo seria el peor caso posible aqui: una muestra que inyecta en otro
 * proceso recibiria exito, creeria que el payload quedo escrito, y el analisis
 * diria "la muestra inyecta correctamente" sin que nada se haya escrito en
 * ninguna parte.
 *
 * LOS PUNTEROS DE ENTRADA/SALIDA SE ESCRIBEN SIEMPRE QUE HAYA EXITO
 *
 * `BaseAddress` y `RegionSize` son IN/OUT: el programa pasa lo que quiere y
 * lee lo que le dieron, redondeado.  Un allocator que no lee el valor devuelto
 * y confia en el que pidio se sale de su propia region — por eso NT los
 * redondea Y los devuelve, y por eso aqui se escriben los dos.
 */
#include "../vm/vad.h"
#include "io.h"
#include "../nt_table.h"
#include <string.h>
#include <stdio.h>

/* NtCurrentProcess() · winnt.h lo define como (HANDLE)-1.
 *
 * ── Y EL CERO **NO** ES «YO MISMO» ───────────────────────────────────────
 *
 * Esta linea decia que si, «igual que en NtTerminateProcess».  Era
 * permisividad, y aqui no costaba un informe equivocado: costaba MEMORIA.
 *
 * El oraculo lo dijo en dos lineas seguidas (virtual.c:2211-2217):
 *
 *     NtFreeVirtualMemory(NULL, &addr1, &size, MEM_RELEASE)
 *         → esperaba INVALID_HANDLE · daVE devolvia 00000000
 *     todo lo que venia despues sobre addr1
 *         → MEMORY_NOT_ALLOCATED
 *
 * daVE tomaba el NULL por «yo mismo» y LIBERABA DE VERDAD.  El programa creia
 * que la llamada habia fallado —porque en Windows falla— y seguia usando un
 * puntero que daVE acababa de soltar.  Sesenta lineas de la suite midiendo
 * sobre memoria que ya no existia, y el final un fault en `addr1`.
 *
 * Es el MISMO defecto que `info.c` ya pago del otro lado, donde el comentario
 * dice: «daVE aceptaba el 0 como "yo". Era permisividad, y tenia el coste de
 * que un calculo que produce un 0 pasara por una llamada legitima sobre el
 * proceso propio, que es justo el error que uno quiere ver».  Aca ese calculo
 * que produce un 0 no solo pasa: destruye. */
#define DAVE_CURRENT_PROCESS  ((uint64_t)0xFFFFFFFFFFFFFFFFull)
#define DAVE_MEMORY_BASIC_INFORMATION_CLASS 0
#define DAVE_MEMORY_REGION_INFORMATION_CLASS 3
#define DAVE_MEMORY_IMAGE_INFORMATION_CLASS 6
/* MEMORY_REGION_INFORMATION x64 · AllocationBase(8) AllocationProtect(4)
 * RegionType(4) RegionSize(8) CommitSize(8) PartitionId(8) NodePreference(8). */
#define DAVE_MRI_SIZE 48
/* MEMORY_IMAGE_INFORMATION · ImageBase(8) SizeOfImage(8) ImageFlags(4). */
#define DAVE_MII_SIZE 24

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static int is_self(dave_io_ctx_t *c, uint64_t h)
{
    /* El HIJO (2) comparte el vspace del padre · se atiende igual que «yo
     * mismo».  dave_nt_process_self devuelve 1 (yo), 2 (hijo), 0 (ajeno) o
     * -1 (invalido). */
    return dave_nt_process_self(c, h) >= 1;
}

static void vm_prov(dave_io_ctx_t *c, uint8_t pred, const char *name,
                    uint64_t base, uint32_t status, uint64_t extra)
{
    if (!c->prov) return;
    dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.subj_pid = c->pid; ev.subj_tid = c->tid;
    ev.nt_id = id_of(name);
    ev.pred = pred;
    ev.objkind = DAVE_OBJK_ADDRESS;
    ev.object = base;
    ev.status = status;
    ev.extra = extra;
    ev.timestamp = c->prov->next_seq;
    dave_prov_emit(c->prov, &ev);
}

/* NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits, *RegionSize,
 *                         AllocationType, Protect) */
/* La VENTANA de `MEM_ADDRESS_REQUIREMENTS` viaja aparte de `args` porque no
 * es un argumento de `NtAllocateVirtualMemory`: es de la version `Ex`, y las
 * dos comparten cuerpo.  Meterla en un `args` inventado seria darle a la
 * version vieja un parametro que no tiene. */
static uint32_t alloc_vm_in(void *ctx, const uint64_t *args, uint64_t *out,
                            uint64_t win_lo, uint64_t win_hi, uint64_t win_align);

static uint32_t nt_alloc_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    /* `NtAllocateVirtualMemory` (SIN Ex) NO soporta placeholders ni
     * `AT_ROUND_TO_PAGE` · esas banderas las trajo `NtAllocateVirtualMemoryEx`
     * (los placeholders) y `NtMapViewOfSection` (el redondeo).  El oraculo lo
     * mide pidiendo MEM_RESERVE_PLACEHOLDER por la puerta de siempre y
     * exigiendo INVALID_PARAMETER (virtual.c:337). */
    uint32_t type = DAVE_ARG_U32(args[4]);
    if (type & (DAVE_MEM_RESERVE_PLACEHOLDER | DAVE_MEM_REPLACE_PLACEHOLDER |
                0x40000000u /*AT_ROUND_TO_PAGE*/))
        return DAVE_STATUS_INVALID_PARAMETER;
    return alloc_vm_in(ctx, args, out, 0, 0, 0);
}

static uint32_t alloc_vm_in(void *ctx, const uint64_t *args, uint64_t *out,
                            uint64_t win_lo, uint64_t win_hi, uint64_t win_align)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    if (!args[1] || !args[3]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t base = 0, size = 0;
    if (c->mem.read(c->mem.user, args[1], &base, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[3], &size, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;

    /* La ventana y la alineacion SOLO mandan cuando el SISTEMA elige la base:
     * pedir una direccion concreta Y una ventana es una contradiccion, y el
     * oraculo la rechaza (virtual.c:821). */
    if (base != 0 && (win_lo || win_hi || win_align))
        return DAVE_STATUS_INVALID_PARAMETER;

    /* EL MODELO Y EL VSPACE NO SABEN LO MISMO.
     *
     * El modelo de VADs dice que un rango esta libre porque nadie lo reservo
     * POR ESTE CAMINO.  El vspace de verdad puede tener ahi su propia
     * contabilidad, y entonces el respaldo falla sobre una direccion que el
     * modelo acababa de dar por buena — el oraculo lo marca como
     * INSUFFICIENT_RESOURCES sobre reservas perfectamente razonables
     * (virtual.c:154).
     *
     * Cuando eso pasa, la region NO se devuelve al modelo: desde el punto de
     * vista del proceso ese espacio de direcciones ESTA ocupado, aunque lo
     * ocupe algo que el no pidio.  Dejarla marcada hace dos cosas a la vez —
     * no vuelve a elegirse, y `VirtualQuery` deja de decir que esta libre— y
     * se reintenta mas arriba.
     *
     * Con una base FIJA no hay donde reintentar y el fallo es el fallo. */
    const uint64_t base0 = base, size0 = size;
    uint32_t st = DAVE_STATUS_INSUFFICIENT_RESOURCES;
    for (int attempt = 0; attempt < 8; ++attempt) {
        base = base0; size = size0;
        st = dave_vm_alloc_in(c->vm, &base, &size, args[2],
                              DAVE_ARG_U32(args[4]), DAVE_ARG_U32(args[5]),
                              win_lo, win_hi, win_align);
        if (st != DAVE_STATUS_SUCCESS) {
            vm_prov(c, DAVE_PRED_MAP, "NtAllocateVirtualMemory", base, st, 0);
            { extern int dave_prov_echo_on(void);
              if (dave_prov_echo_on()) printf("[dave] nt ·   reserva base=0x%llx tamaño=0x%llx tipo=0x%x prot=0x%x → 0x%x\n",
                                              (unsigned long long)base0, (unsigned long long)size0,
                                              DAVE_ARG_U32(args[4]), DAVE_ARG_U32(args[5]), st); }
            return st;
        }
        if (!(DAVE_ARG_U32(args[4]) & DAVE_MEM_COMMIT) || !c->vmback.commit)
            break;
        int prot = (int)dave_nt_backend_prot(c, DAVE_ARG_U32(args[5]));
        if (c->vmback.commit(c->vmback.user, base, size / DAVE_VM_PAGE, prot) == 0)
            break;
        c->n_vm_backend_refused++;

        /* EL MODELO TIENE QUE SOLTAR LO QUE EL RESPALDO NO QUISO.
         *
         * `dave_vm_alloc` ya apunto la region antes de que el respaldo dijera
         * que no.  Sin deshacerlo, cada vuelta del reintento deja una region
         * COMPROMETIDA en el VAD que no tiene ni una pagina detras — y con
         * base0 == 0 la vuelta siguiente pide otra direccion, asi que son
         * ocho.  El programa recibe INSUFFICIENT_RESOURCES y se queda con
         * ocho trozos de su espacio de direcciones ocupados por nada, que es
         * peor que el fallo: VirtualQuery los reporta como memoria suya.
         *
         * Es el mismo defecto que este archivo ya arreglo del otro lado —
         * modelo y respaldo contandose cosas distintas — solo que aqui la
         * diferencia la crea el camino de ERROR, que es donde nadie mira. */
        { uint64_t fb = base, fs = 0;
          (void)dave_vm_free(c->vm, &fb, &fs, DAVE_MEM_RELEASE); }

        if (base0 != 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
        st = DAVE_STATUS_INSUFFICIENT_RESOURCES;
    }
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[1], &base, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[3], &size, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;

    vm_prov(c, DAVE_PRED_MAP, "NtAllocateVirtualMemory", base, st,
            ((uint64_t)(uint32_t)args[5] << 32) | (size & 0xFFFFFFFFu));
    return st;
}

/* NtFreeVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, FreeType) */
static uint32_t nt_free_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* El handle 0 NO es «un proceso ajeno»: es INVALIDO, y el oraculo lo mide
     * con NULL (virtual.c:2211) esperando INVALID_HANDLE.  «Ajeno» es un
     * handle valido de OTRO proceso, que es otra cosa y se cuenta. */
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    if (!args[1] || !args[2]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t base = 0, size = 0;
    if (c->mem.read(c->mem.user, args[1], &base, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[2], &size, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t st = dave_vm_free(c->vm, &base, &size, DAVE_ARG_U32(args[3]));
    if (st != DAVE_STATUS_SUCCESS) return st;

    /* Y AHORA EL RESPALDO · el modelo ya dice que el rango esta libre, pero
     * los frames siguen puestos hasta que alguien los quite.
     *
     * Esto faltaba, y no fallaba nada visible: el binario liberaba, volvia a
     * pedir, y el modelo contestaba bien SIEMPRE.  Lo que se acababa por
     * debajo eran los cslots del cspace — un cap por frame, 8192 en total —
     * y el sintoma llegaba lejisimos del sitio: la suite de conformidad
     * moria a un tercio de camino con «cspace exhausted» y una asercion
     * dentro de vspace.c, matando al servidor raiz.
     *
     * Es el defecto de siempre: DOS REGISTROS DEL MISMO HECHO —el VAD y el
     * vspace— separandose, y separandose en una sola direccion, asi que el
     * final no era un fallo sino un agotamiento.
     *
     * `dave_vm_free` deja en base/size el rango REALMENTE liberado, que no
     * es el que pidio el cliente: NT redondea a pagina y recorta.  Usar los
     * argumentos crudos aqui desmapearia de mas. */
    if (c->vmback.decommit && size) {
        /* El redondeo es REDUNDANTE Y ESTA MEDIDO: `dave_vm_free` ya devuelve
         * base y tamaño alineados a pagina, y el mutante que lo cambia por
         * redondeo a la baja SOBREVIVE a la suite.  Se deja porque cuesta dos
         * operaciones y porque lo que hay al otro lado es un desmapeo — y se
         * deja ANOTADO, con el invariante fijado en el grupo R5, para que
         * quien lo lea no crea que aqui se esta corrigiendo algo. */
        uint64_t pg0 = base & ~(uint64_t)0xFFF;
        uint64_t pgn = ((base + size + 0xFFFu) & ~(uint64_t)0xFFF) - pg0;
        c->vmback.decommit(c->vmback.user, pg0, pgn >> 12);
    }
    if (c->mem.write(c->mem.user, args[1], &base, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[2], &size, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    vm_prov(c, DAVE_PRED_DELETE, "NtFreeVirtualMemory", base, st, size);
    return st;
}

/* NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize,
 *                        NewProtect, *OldProtect) */
static uint32_t nt_protect_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    if (!args[1] || !args[2]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t base = 0, size = 0;
    if (c->mem.read(c->mem.user, args[1], &base, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[2], &size, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t wx_before = c->vm->n_wx_transition;
    uint32_t old = 0;
    uint32_t st = dave_vm_protect(c->vm, &base, &size, DAVE_ARG_U32(args[3]), &old);
    if (st != DAVE_STATUS_SUCCESS) return st;

    /* La proteccion del MODELO ya cambio · ahora la de verdad.  Si solo
     * cambiara el modelo, VirtualQuery diria R-X sobre paginas que siguen
     * siendo RW — y el binario que acaba de «proteger» su codigo seguiria
     * pudiendo escribirlo. */
    if (c->vmback.commit)
        (void)c->vmback.commit(c->vmback.user, base, size / DAVE_VM_PAGE,
                               dave_vm_prot_to_page((uint32_t)args[3]));

    if (c->mem.write(c->mem.user, args[1], &base, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[2], &size, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[4] && c->mem.write(c->mem.user, args[4], &old, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* La transicion W→X se emite como un evento PROPIO y no como un detalle
     * del cambio de proteccion.  Es el momento mas informativo de una corrida:
     * una region que se lleno escribiendo y ahora se va a ejecutar es
     * literalmente el final de un unpacker. */
    if (c->vm->n_wx_transition > wx_before)
        vm_prov(c, DAVE_PRED_DECEIVED, "NtProtectVirtualMemory", base, st,
                ((uint64_t)old << 32) | (uint32_t)args[3]);
    else
        vm_prov(c, DAVE_PRED_MAP, "NtProtectVirtualMemory", base, st,
                ((uint64_t)old << 32) | (uint32_t)args[3]);
    return st;
}

/* NtQueryVirtualMemory(ProcessHandle, BaseAddress, Class, Buffer, Length,
 *                      *ReturnLength)
 *
 * MEMORY_BASIC_INFORMATION en x64 · verificado en um/winnt.h:14870:
 *   BaseAddress(8) AllocationBase(8) AllocationProtect(4) PartitionId(2)
 *   pad(2) RegionSize(8) State(4) Protect(4) Type(4) pad(4)  = 48 bytes */
#define DAVE_MBI_SIZE 48
#define DAVE_MEMORY_MAPPED_FILENAME_CLASS 2
/* Comprobados en ntstatus.h de este disco, no escritos de memoria. */
#define DAVE_STATUS_BUFFER_OVERFLOW 0x80000005u
#define DAVE_STATUS_INVALID_ADDRESS 0xC0000141u

/* MemoryMappedFilenameInformation · que ARCHIVO hay mapeado en una direccion.
 *
 * MEMORY_SECTION_NAME es una UNICODE_STRING seguida de su texto, igual que
 * ProcessImageFileName — misma funcion, un solo formateador.
 *
 * Dos cosas que el oraculo fija y que es facil hacer distinto:
 *
 *   · si no cabe, el codigo es STATUS_BUFFER_OVERFLOW y NO
 *     INFO_LENGTH_MISMATCH, y la estructura NO se toca (el test comprueba que
 *     su veneno 0xcccc siga ahi).  Son errores distintos porque dicen cosas
 *     distintas: uno es «el largo esta mal», el otro «hay mas de lo que pediste»;
 *   · ReturnLength aqui son OCHO bytes · NtQueryVirtualMemory lo declara
 *     SIZE_T*, al reves que las Nt*Query*Information.
 *
 * Y vale para CUALQUIER direccion dentro del modulo, no solo su base: el
 * oraculo consulta `module + 1234`. */
static uint32_t query_mapped_filename(dave_io_ctx_t *c, const uint64_t *args)
{
    const char *name = 0;
    for (uint32_t i = 0; i < c->n_mod; ++i)
        if (args[1] >= c->mod[i].base && args[1] < c->mod[i].base + c->mod[i].size)
        { name = c->mod[i].name; break; }

    /* Una direccion que no cae en ningun modulo no es un error de largo: es
     * que ahi no hay archivo.  NT lo dice con INVALID_ADDRESS. */
    if (!name) return DAVE_STATUS_INVALID_ADDRESS;

    char path[160];
    dave_nt_module_path(c, name, 1, path, sizeof(path));   /* la imagen en su directorio; ntdll y las DLL en System32 */

    uint32_t st = dave_nt_put_unicode_string(c, args[3], args[4], args[5], path, 8);
    if (st == DAVE_STATUS_INFO_LENGTH_MISMATCH) return DAVE_STATUS_BUFFER_OVERFLOW;
    return st;
}

/* MemoryRegionInformation · el TODO de la RESERVA y su proteccion de
 * asignacion, no el estado de una pagina.  El minimo util son 24 bytes (hasta
 * RegionSize inclusive): por debajo es INFO_LENGTH_MISMATCH (virtual.c:2428). */
static uint32_t query_region_information(dave_io_ctx_t *c, const uint64_t *args)
{
    if (DAVE_ARG_U32(args[4]) < 24) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    dave_vm_query_t q;
    uint32_t st = dave_vm_query(c->vm, args[1], &q);
    if (st != DAVE_STATUS_SUCCESS) return st;

    uint8_t mri[DAVE_MRI_SIZE];
    memset(mri, 0, sizeof(mri));
    memcpy(mri + 0, &q.alloc_base, 8);
    memcpy(mri + 8, &q.alloc_protect, 4);
    /* RegionType · daVE no distingue datos/archivo/imagen a nivel de REGION:
     * se queda en cero, que es lo que el oraculo comprueba (virtual.c:2437). */
    memcpy(mri + 16, &q.size, 8);
    { uint64_t commit = (q.state == DAVE_MEM_COMMIT) ? q.size : 0;
      memcpy(mri + 24, &commit, 8); }
    /* PartitionId y NodePreference en cero. */
    if (c->mem.write(c->mem.user, args[3], mri, DAVE_MRI_SIZE) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[5]) { uint64_t rl = DAVE_MRI_SIZE;
                   if (c->mem.write(c->mem.user, args[5], &rl, 8) != 0)
                       return DAVE_STATUS_ACCESS_VIOLATION; }
    return DAVE_STATUS_SUCCESS;
}

/* MemoryImageInformation · la imagen que hay en `addr`, o nada.  Una
 * direccion fuera de todo modulo y fuera de toda region es INVALID_ADDRESS;
 * dentro de una region que no es modulo, ImageBase y SizeOfImage en cero. */
static uint32_t query_image_information(dave_io_ctx_t *c, const uint64_t *args)
{
    if (DAVE_ARG_U32(args[4]) < DAVE_MII_SIZE) return DAVE_STATUS_INFO_LENGTH_MISMATCH;

    uint64_t base = 0, size = 0;
    int in_module = 0;
    for (uint32_t i = 0; i < c->n_mod; ++i)
        if (args[1] >= c->mod[i].base && args[1] < c->mod[i].base + c->mod[i].size)
        { base = c->mod[i].base; size = c->mod[i].size; in_module = 1; break; }

    if (!in_module) {
        dave_vm_query_t q;
        uint32_t st = dave_vm_query(c->vm, args[1], &q);
        if (st != DAVE_STATUS_SUCCESS || q.state == DAVE_MEM_FREE)
            return DAVE_STATUS_INVALID_ADDRESS;
    }

    uint8_t mii[DAVE_MII_SIZE];
    memset(mii, 0, sizeof(mii));
    memcpy(mii + 0, &base, 8);
    memcpy(mii + 8, &size, 8);
    /* ImageFlags en cero · ImageSigningLevel 0 (virtual.c:2576 lo acepta). */
    if (c->mem.write(c->mem.user, args[3], mii, DAVE_MII_SIZE) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[5]) { uint64_t rl = DAVE_MII_SIZE;
                   if (c->mem.write(c->mem.user, args[5], &rl, 8) != 0)
                       return DAVE_STATUS_ACCESS_VIOLATION; }
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_query_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    uint32_t cls = DAVE_ARG_U32(args[2]);
    if (cls == DAVE_MEMORY_MAPPED_FILENAME_CLASS)
        return query_mapped_filename(c, args);
    if (cls == DAVE_MEMORY_REGION_INFORMATION_CLASS)
        return query_region_information(c, args);
    if (cls == DAVE_MEMORY_IMAGE_INFORMATION_CLASS)
        return query_image_information(c, args);
    if (cls != DAVE_MEMORY_BASIC_INFORMATION_CLASS) {
        dave_nt_unmodeled(c, "NtQueryVirtualMemory", cls);
        return DAVE_STATUS_NOT_IMPLEMENTED;   /* las demas clases */
    }
    if (DAVE_ARG_U32(args[4]) < DAVE_MBI_SIZE) return DAVE_STATUS_INFO_LENGTH_MISMATCH;

    dave_vm_query_t q;
    uint32_t st = dave_vm_query(c->vm, args[1], &q);
    if (st != DAVE_STATUS_SUCCESS) return st;

    uint8_t mbi[DAVE_MBI_SIZE];
    memset(mbi, 0, sizeof(mbi));
    memcpy(mbi + 0,  &q.base, 8);
    memcpy(mbi + 8,  &q.alloc_base, 8);
    memcpy(mbi + 16, &q.alloc_protect, 4);
    memcpy(mbi + 24, &q.size, 8);
    memcpy(mbi + 32, &q.state, 4);
    memcpy(mbi + 36, &q.protect, 4);
    memcpy(mbi + 40, &q.type, 4);
    if (c->mem.write(c->mem.user, args[3], mbi, sizeof(mbi)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[5]) {
        uint64_t rl = DAVE_MBI_SIZE;
        if (c->mem.write(c->mem.user, args[5], &rl, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtReadVirtualMemory / NtWriteVirtualMemory(ProcessHandle, BaseAddress,
 *                                            Buffer, Size, *Transferred) */
static uint32_t rw_vm(dave_io_ctx_t *c, const uint64_t *args, int write,
                      const char *name)
{
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* SOBRE OTRO PROCESO ES LA INYECCION CLASICA · y decir que si sin escribir
     * nada haria que el analisis reporte una inyeccion que no ocurrio.  El HIJO
     * (who == 2) es otro proceso PERO suyo: su memoria es un buffer aparte. */
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    /* La memoria del OTRO lado · la del hijo es su buffer, la del yo es la caja.
     * El Buffer del LLAMADOR siempre es `c->mem`. */
    const dave_nt_mem_t *remote = dave_nt_mem_of(c, who);

    uint64_t n = DAVE_ARG_U32(args[3]);
    if (n == 0) {
        if (args[4]) { uint64_t z = 0; c->mem.write(c->mem.user, args[4], &z, 8); }
        return DAVE_STATUS_SUCCESS;
    }
    uint64_t src = write ? args[2] : args[1];
    uint64_t dst = write ? args[1] : args[2];
    const dave_nt_mem_t *m_src = write ? &c->mem : remote;
    const dave_nt_mem_t *m_dst = write ? remote  : &c->mem;

    uint8_t tmp[256];
    uint64_t done = 0;
    while (done < n) {
        uint64_t take = (n - done) < sizeof(tmp) ? (n - done) : sizeof(tmp);
        if (m_src->read(m_src->user, src + done, tmp, (size_t)take) != 0) break;
        if (m_dst->write(m_dst->user, dst + done, tmp, (size_t)take) != 0) break;
        done += take;
    }
    /* Lo TRANSFERIDO de verdad · NT escribe el conteo aunque falle a la mitad,
     * y un programa que copia una estructura grande usa ese numero para saber
     * hasta donde llego.  Decir `n` siempre lo haria leer basura. */
    if (args[4] && c->mem.write(c->mem.user, args[4], &done, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (done != n) return DAVE_STATUS_PARTIAL_COPY;
    vm_prov(c, write ? DAVE_PRED_WRITE : DAVE_PRED_READ, name, args[1],
            DAVE_STATUS_SUCCESS, done);
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_read_vm(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)o; return rw_vm(ctx, a, 0, "NtReadVirtualMemory"); }
static uint32_t nt_write_vm(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)o; return rw_vm(ctx, a, 1, "NtWriteVirtualMemory"); }

/* NtFlushInstructionCache(ProcessHandle, BaseAddress, Length)
 *
 * En x86-64 la cache de instrucciones es coherente por hardware, asi que no
 * hay nada que hacer y el exito es la respuesta CORRECTA.  No es un stub: la
 * llamada valida el proceso.  Y se CUENTA, porque un binario que la invoca
 * acaba de escribir codigo que va a ejecutar — la misma señal que W→X. */
static uint32_t nt_flush_icache(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    c->n_icache_flush++;
    vm_prov(c, DAVE_PRED_MAP, "NtFlushInstructionCache", args[1],
            DAVE_STATUS_SUCCESS, args[2]);
    return DAVE_STATUS_SUCCESS;
}

/* NtAllocateVirtualMemoryEx(Process, *Base, *Size, Type, Protect,
 *                           ExtendedParameters, ParameterCount)
 *
 * ── LA MISMA LLAMADA, MENOS UN ARGUMENTO Y MAS OTROS DOS ─────────────────
 *
 * Contra `NtAllocateVirtualMemory` la diferencia es exacta: se fue `ZeroBits`
 * (el argumento 3) y llegaron `ExtendedParameters` y `ParameterCount` al
 * final.  Todo lo demas —el handle, el puntero a la base, el puntero al
 * tamanio, el tipo y la proteccion— es lo mismo y en el mismo orden relativo.
 *
 * Asi que SIN parametros extendidos esta llamada ES la otra, y delegar no es
 * un atajo: es reconocer que son la misma operacion.  Tener dos
 * implementaciones seria el defecto de siempre — dos registros del mismo
 * hecho, y el dia que se arregle uno el otro se queda atras.
 *
 * CON parametros extendidos NO se delega.  Sirven para pedir un nodo NUMA
 * concreto o un rango de direcciones obligatorio, y daVE no modela ninguna de
 * las dos: atender la llamada ignorandolos devolveria memoria que NO cumple
 * lo que el programa pidio, y el programa seguiria creyendo que si.  Eso es
 * un stub silencioso con forma de exito.
 *
 * Y el oraculo la descubrio de la peor manera: la llamada devolvia
 * NOT_IMPLEMENTED, el test se quedaba con el puntero de la reserva ANTERIOR
 * —que acababa de liberar— y el `memset` de la linea siguiente faultaba sobre
 * memoria ya devuelta.  `virtual.c` moria ahi. */
static uint32_t nt_alloc_vm_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* El handle se valida ANTES que los parametros extendidos · el oraculo
     * llama con NULL y exige INVALID_HANDLE (virtual.c:331), no
     * NOT_IMPLEMENTED: «ese proceso no existe» y «eso no lo se hacer» son dos
     * respuestas sobre dos preguntas. */
    if (!args[0]) return DAVE_STATUS_INVALID_HANDLE;

    /* ── `ParameterCount` ES UN ULONG · SE LEE CON `DAVE_ARG_U32` ────────
     *
     * Un argumento de 32 bits que viaja en la PILA ocupa un hueco de ocho, y
     * el llamador escribe SOLO los cuatro bajos: los cuatro altos son lo que
     * hubiera ahi.  Comparar el qword entero contra cero es preguntar por
     * basura.
     *
     * Y no es teorico.  La traza de la caja lo dijo asi:
     *
     *     [TRAZA] allocEx a0=ffffffffffffffff a5=0 a6=100000000
     *
     * `ParameterCount` valia CERO y el hueco traia `0x100000000`.  daVE
     * concluia «tiene parametros extendidos», contestaba NOT_IMPLEMENTED, el
     * oraculo se quedaba con el puntero de la reserva anterior —que acababa
     * de liberar— y el `memset` de la linea siguiente faultaba.
     *
     * Es el MISMO hecho que el thunk de WoW64 (dave/nt_thunks.c), visto desde
     * el otro lado: alla hay que ENSANCHAR de 32 a 64 sabiendo que es cada
     * argumento, y aca hay que ESTRECHAR por la misma razon.  Un `ULONG` es
     * de cuatro bytes en los dos anchos.
     *
     * `ExtendedParameters` SI es un puntero, y ahi los ocho bytes son suyos. */
    /* ── LOS PARAMETROS EXTENDIDOS · YA NO SE CONTESTA «NO SE» ──────────
     *
     * `MEM_ADDRESS_REQUIREMENTS` pide que la reserva caiga DENTRO de un
     * rango.  No es un capricho: es como un asignador moderno consigue que
     * todos sus bloques queden a distancia de un salto relativo de 32 bits, y
     * como algunos packers se colocan donde su codigo generado espera estar.
     *
     * Antes se validaba y se contestaba NOT_IMPLEMENTED cuando el rango de
     * verdad acotaba — honesto, pero caro: devolver una direccion FUERA del
     * rango habria sido peor, y no devolver ninguna dejaba sin medir todo el
     * bloque.  Ahora el modelo de VADs sabe colocar dentro de una ventana. */
    uint64_t win_lo = 0, win_hi = 0, win_align = 0;
    uint32_t count = DAVE_ARG_U32(args[6]);
    if (count && !args[5]) return DAVE_STATUS_INVALID_PARAMETER;
    if (count) {
        uint32_t st = dave_nt_addr_req(c, args[5], count, &win_lo, &win_hi,
                                       &win_align);
        if (st != DAVE_STATUS_SUCCESS) return st;
    }

    /* La ventana y la alineacion SOLO valen para RESERVE · un COMMIT desnudo
     * con MEM_ADDRESS_REQUIREMENTS no tiene sentido (no hay nada que colocar),
     * y el oraculo lo mide (virtual.c:810, :900). */
    { uint32_t at = DAVE_ARG_U32(args[3]);
      if ((win_lo || win_hi || win_align) &&
          (at & DAVE_MEM_COMMIT) && !(at & DAVE_MEM_RESERVE))
          return DAVE_STATUS_INVALID_PARAMETER; }

    /* Se rearma el marco de la otra: `ZeroBits` en cero, que es lo que
     * significa «sin preferencia». */
    uint64_t a[6];
    a[0] = args[0];   /* ProcessHandle */
    a[1] = args[1];   /* *BaseAddress  */
    a[2] = 0;         /* ZeroBits      */
    a[3] = args[2];   /* *RegionSize   */
    a[4] = DAVE_ARG_U32(args[3]);   /* AllocationType · ULONG */
    a[5] = DAVE_ARG_U32(args[4]);   /* Protect        · ULONG, y en la PILA:
                                     * se estrecha AQUI, en el borde, y no se
                                     * confia en que la de abajo lo haga */
    return alloc_vm_in(ctx, a, out, win_lo, win_hi, win_align);
}

/* ── LAS TRES DE CACHE Y BLOQUEO DE PAGINAS ──────────────────────────────
 *
 * `NtFlushVirtualMemory` en x86-64 no tiene cache de instrucciones separada, y
 * daVE no pagina —las paginas estan todas en el arena del cliente—, asi que
 * `NtLockVirtualMemory`/`NtUnlockVirtualMemory` no tienen nada que asegurar.
 * El exito es la respuesta CORRECTA, no un stub: se valida el proceso y se
 * cuenta, igual que NtFlushInstructionCache. */
static uint32_t nt_flush_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    c->n_icache_flush++;
    return DAVE_STATUS_SUCCESS;
}
static uint32_t nt_lock_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    return DAVE_STATUS_SUCCESS;
}
static uint32_t nt_unlock_vm(void *ctx, const uint64_t *args, uint64_t *out)
{ return nt_lock_vm(ctx, args, out); }

/* ── NtSetInformationVirtualMemory · EL PREFETCH ES UNA PISTA ────────────
 *
 * Solo se modela `VmPrefetchInformation`: es una HINTA al sistema para que
 * acerque paginas, no una operacion que devuelve datos.  El trabajo real es la
 * VALIDACION, que el oraculo mide argumento por argumento (virtual.c:2296-2402):
 * clase, puntero de informacion, tamaño, numero de entradas y entradas vacias. */
static uint32_t nt_set_info_vm(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    uint32_t cls = DAVE_ARG_U32(args[1]);
    if (cls > 7) return DAVE_STATUS_INVALID_PARAMETER_2;   /* VmRemoveFromWorkingSetInformation */
    if (!args[4]) return DAVE_STATUS_INVALID_PARAMETER_5;  /* MemoryInformation nulo */
    if (DAVE_ARG_U32(args[5]) != 4) return DAVE_STATUS_INVALID_PARAMETER_6;

    uint64_t count = args[2];
    if (count == 0) return DAVE_STATUS_INVALID_PARAMETER_3;
    if (!args[3]) return DAVE_STATUS_ACCESS_VIOLATION;

    for (uint64_t i = 0; i < count; ++i) {
        uint64_t va = 0, nb = 0;
        if (c->mem.read(c->mem.user, args[3] + i * 16, &va, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (c->mem.read(c->mem.user, args[3] + i * 16 + 8, &nb, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (va == 0 && nb == 0) return DAVE_STATUS_INVALID_PARAMETER_4;  /* entrada vacia */
    }
    return DAVE_STATUS_SUCCESS;
}

/* ── ESCRITURA VIGILADA · NtGetWriteWatch / NtResetWriteWatch ────────────
 *
 * La deteccion la hace el RESPALDO (mapea solo-lectura y despierta en el primer
 * fault de escritura); aqui se traduce: se leen las paginas sucias, se escriben
 * en el buffer del llamador y, si pidio RESET, se vuelven a vigilar. */
static uint32_t nt_get_write_watch(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    if (!c->vmback.ww_get) return DAVE_STATUS_NOT_IMPLEMENTED;

    uint64_t count = 0;
    if (args[5] && c->mem.read(c->mem.user, args[5], &count, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t pages[256];
    uint32_t max = count < 256 ? (uint32_t)count : 256;
    int reset = (DAVE_ARG_U32(args[1]) & 1u) != 0;   /* WRITE_WATCH_FLAG_RESET */
    uint32_t n = c->vmback.ww_get(c->vmback.user, pages, max, reset);

    for (uint32_t i = 0; i < n; ++i)
        if (c->mem.write(c->mem.user, args[4] + i * 8, &pages[i], 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

    if (args[5]) { uint64_t v = n;
                   if (c->mem.write(c->mem.user, args[5], &v, 8) != 0)
                       return DAVE_STATUS_ACCESS_VIOLATION; }
    if (args[6]) { uint32_t gran = DAVE_VM_PAGE;
                   if (c->mem.write(c->mem.user, args[6], &gran, 4) != 0)
                       return DAVE_STATUS_ACCESS_VIOLATION; }
    return DAVE_STATUS_SUCCESS;
}
static uint32_t nt_reset_write_watch(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    if (!c->vmback.ww_get) return DAVE_STATUS_NOT_IMPLEMENTED;
    c->vmback.ww_get(c->vmback.user, NULL, 0, 1);
    return DAVE_STATUS_SUCCESS;
}


int dave_vmem_register(void)
{

    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtAllocateVirtualMemory",  nt_alloc_vm },
        { "NtAllocateVirtualMemoryEx", nt_alloc_vm_ex },
        { "NtFreeVirtualMemory",      nt_free_vm },
        { "NtProtectVirtualMemory",   nt_protect_vm },
        { "NtQueryVirtualMemory",     nt_query_vm },
        { "NtReadVirtualMemory",      nt_read_vm },
        { "NtWriteVirtualMemory",     nt_write_vm },
        { "NtFlushInstructionCache",  nt_flush_icache },
        { "NtFlushVirtualMemory",     nt_flush_vm },
        { "NtLockVirtualMemory",      nt_lock_vm },
        { "NtUnlockVirtualMemory",    nt_unlock_vm },
        { "NtGetWriteWatch",          nt_get_write_watch },
        { "NtResetWriteWatch",        nt_reset_write_watch },
        { "NtSetInformationVirtualMemory", nt_set_info_vm },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
