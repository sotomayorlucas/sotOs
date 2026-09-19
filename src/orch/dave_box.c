/*
 * daVE · la caja de ABI NT dentro de orch · Hito 1a
 *
 * UNA SOLA MAQUINARIA, RAMIFICADA POR ABI
 *
 * Una caja daVE usa la MISMA ranura de sotbox, la misma arena, el mismo vspace
 * de cliente, el mismo TCB, el mismo endpoint de fault badgeado y el mismo
 * bucle.  Lo unico distinto son tres cosas:
 *
 *   · como se carga la imagen  (PE32+ en vez de ELF);
 *   · como arranca la pila     (ms_abi: sin argv/envp/auxv);
 *   · a donde sale el despacho (tabla Nt* en vez de lucas_dispatch).
 *
 * El documento compartido (§1.1) lo dice sin adornos: lo que NO hay que hacer
 * es un segundo bucle de faults.  Dos caminos para el mismo hecho, y solo uno
 * recibe los arreglos — es el defecto que este arbol lleva toda la sesion
 * pagando en otras formas.
 *
 * LA CONSOLA DE HOY
 *
 * El sink es la consola del operador (el printf de orch, que sale por serie y
 * por framebuffer).  El objeto de consola ya tiene su `obj_id` y su cap, que
 * es la mitad de "identidad" de la decision §3.3; la mitad transaccional —el
 * STO de verdad— llega con el Object Manager del Hito 4.  Esta escrito asi y
 * no disimulado: un andamio que se presenta como terminado no se quita nunca.
 */
#include "../lucas/state.h"
#include "../../dave/pe/pe.h"
#include "../../dave/vm/mapper_sel4.h"
#include "../../dave/nt/frame.h"
#include "../../dave/nt/io.h"
#include "../../dave/nt/object.h"
#include "../../dave/vm/vad.h"
#include "../../dave/fs/store.h"
#include "../../dave/telemetry/detect.h"
#include "../../dave/deception/policy.h"
#include "../../dave/nt_table.h"

#include <sel4utils/vspace.h>
#include <vspace/vspace.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DAVE_BUILD          26100      /* el build cuya tabla de numeros usamos */
#define DAVE_STACK_PAGES    64         /* 256 KiB · de sobra para el Hito 1a */

/* El almacen de objetos NT es de la MAQUINA, no de la caja.
 *
 * Un mutex con nombre existe para todos los procesos · si cada caja tuviera el
 * suyo, dos copias de una muestra no se verian entre si y el analisis mostraria
 * un comportamiento que en una maquina real no ocurre.  La tabla de handles SI
 * es por caja: el nombre es global, el handle no. */
static dave_nt_objstore_t g_objs;
static int                g_objs_inited;

/* Los archivos tambien son de la MAQUINA, no de la caja · que dos procesos
 * vean los mismos es justo lo que hace observable a un ransomware. */
static dave_fs_t g_fs;
static int       g_fs_inited;

/* Siembra documentos · es el ENTORNO que el sandbox provee, no algo que la
 * muestra traiga.  Una caja sin archivos que cifrar no mide nada: el binario
 * correria, no encontraria nada, y el grafo diria «no hizo nada» cuando lo que
 * pasa es que no habia que hacer. */
int dave_box_seed_docs(int n)
{
    if (!g_fs_inited) { dave_fs_init(&g_fs); g_fs_inited = 1; }
    int made = 0;
    for (int i = 0; i < n; ++i) {
        char nm[32];
        snprintf(nm, sizeof(nm), "doc%d.txt", i);
        dave_fs_file_t *f = dave_fs_create(&g_fs, nm, NULL);
        if (!f) break;
        char body[96];
        int bl = snprintf(body, sizeof(body),
                          "documento %d · contenido original del usuario\n", i);
        if (bl > 0) dave_fs_write(f, 0, body, (uint32_t)bl);
        made++;
    }
    printf("[dave] entorno · %d documentos sembrados en el almacen\n", made);
    return made;
}

/* Lo que quedo de los documentos · se imprime DESPUES de la corrida para que
 * el operador vea el efecto, no solo el veredicto. */
void dave_box_dump_docs(void)
{
    if (!g_fs_inited) return;
    printf("[dave] almacen · %u vivos · %u borrados\n", g_fs.n_live, g_fs.n_deleted);
    for (int i = dave_fs_next(&g_fs, 0); i >= 0; i = dave_fs_next(&g_fs, i + 1)) {
        const dave_fs_file_t *f = &g_fs.f[i];
        /* Los primeros bytes, y sin %s: el contenido lo escribio la muestra y
         * no tiene por que terminar en NUL. */
        int show = (int)(f->size < 28 ? f->size : 28);
        printf("[dave]   %-18s %4u B · lee=%u escribe=%u renombra=%u · \"%.*s\"\n",
               f->name, f->size, f->n_reads, f->n_writes, f->n_renames,
               show, (const char *)f->data);
    }
}

/* La politica de deception con la que arranca la PROXIMA caja.
 *
 * Global y de un solo uso, como sotbox_spawn_set_envp_next en lucAs: el
 * llamador la fija justo antes de lanzar.  La politica en si NO es global —
 * vive en la caja— porque dos cajas tienen que poder mentir distinto. */
static int g_next_policy;    /* 0 = ninguna · 1 = limpia · 2 = honey */
void dave_box_set_policy_next(int which) { g_next_policy = which; }
const char *dave_box_policy_name(int which)
{ return which == 1 ? "sandbox-limpio" : which == 2 ? "honey-environment" : "(sin politica · la verdad)"; }

typedef struct dave_box {
    dave_handle_table_t ht;
    dave_vm_t           vm;
    dave_policy_t       policy;
    int                 policy_kind;
    dave_console_t      con;
    dave_prov_t         prov;
    dave_io_ctx_t       ctx;
    dave_sel4_map_t     map;
    dave_map_backend_t  be;
    dave_map_plan_t     plan;
    lucas_state_t      *st;
    uint64_t            image_base;
    uint32_t            n_syscalls;
} dave_box_t;

/* ── la consola ───────────────────────────────────────────────────────────*/
static void dave_console_out(void *user, const uint8_t *buf, size_t n)
{
    (void)user;
    /* Sin %s: el buffer viene del cliente y no tiene por que estar terminado
     * en NUL.  Un printf("%s") sobre memoria de una muestra lee hasta el
     * primer cero que encuentre, que puede estar muy lejos. */
    printf("%.*s", (int)n, (const char *)buf);
}

/* ── acceso a la memoria de la caja ───────────────────────────────────────
 * UN SOLO CAMINO · los de lucAs, que ya honran client_page_denied.  En lucAs
 * llegaron a existir DOS implementaciones de copy_from_client y la segunda
 * dejaba que el kernel leyera paginas PROT_NONE; daVE no agrega una tercera. */
extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t uaddr,
                                  void *dst, size_t n);
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t uaddr,
                                const void *src, size_t n);

/* Las dos devuelven 0 si copiaron TODO y negativo si no · -2 significa
 * "copie algo y despues no pude", que para daVE es lo mismo que fallar: el
 * sondeo de NtWriteFile existe justo para que una copia parcial no llegue a
 * convertirse en media escritura. */
static int dave_mem_read(void *user, uint64_t addr, void *dst, size_t n)
{
    return lucas_copy_from_client((lucas_state_t *)user, (uintptr_t)addr, dst, n)
           == 0 ? 0 : -1;
}
static int dave_mem_write(void *user, uint64_t addr, const void *src, size_t n)
{
    return lucas_copy_to_client((lucas_state_t *)user, (uintptr_t)addr, src, n)
           == 0 ? 0 : -1;
}

/* ── carga ────────────────────────────────────────────────────────────────*/
int dave_box_load(lucas_state_t *st, const void *pe_bytes, size_t pe_size)
{
    dave_pe_image_t img;
    int rc = dave_pe_parse((const uint8_t *)pe_bytes, pe_size, &img);
    if (rc != DAVE_PE_OK) {
        printf("[dave] PE invalido · %s\n", dave_pe_strerror(rc));
        return -1;
    }
    printf("[dave] PE32+ · base=0x%llx entry=0x%x SizeOfImage=0x%x secciones=%d\n",
           (unsigned long long)img.image_base, img.entry_rva,
           img.size_of_image, img.n_sections);

    dave_box_t *b = (dave_box_t *)calloc(1, sizeof(*b));
    if (!b) { printf("[dave] sin memoria para el estado de la caja\n"); return -1; }
    b->st = st;
    b->image_base = img.image_base;

    /* La imagen se materializa en un buffer de orch y de ahi se copia al
     * vspace.  Es la misma division que hace el test de host, y es lo que
     * permite que TODO el cargador menos el mapeo final se pruebe sin
     * arrancar una maquina. */
    uint8_t *image = (uint8_t *)calloc(1, img.size_of_image);
    if (!image) {
        printf("[dave] sin memoria para la imagen (%u bytes)\n", img.size_of_image);
        free(b);
        return -1;
    }

    rc = dave_pe_layout((const uint8_t *)pe_bytes, pe_size, &img,
                        image, img.size_of_image, img.image_base, NULL, NULL);
    if (rc != DAVE_PE_OK) {
        printf("[dave] materializar fallo · %s\n", dave_pe_strerror(rc));
        free(image); free(b);
        return -1;
    }

    rc = dave_map_plan(&img, img.image_base, &b->plan);
    if (rc != DAVE_MAP_OK) {
        printf("[dave] plan de mapeo fallo · %s\n", dave_map_strerror(rc));
        free(image); free(b);
        return -1;
    }
    printf("[dave] plan · %d corridas · %llu paginas ejecutables · "
           "%u W^X · %u huecos\n",
           b->plan.n_runs, (unsigned long long)b->plan.n_exec_pages,
           b->plan.n_wx, b->plan.n_gap_runs);

    b->map.client      = &st->client_vspace_abs;
    b->map.loader      = st->parent_vspace;
    b->map.client_vroot = st->client_vspace;
    b->map.vka         = st->vka;
    dave_mapper_sel4_bind(&b->be, &b->map);

    int unwound = 0;
    rc = dave_map_apply(&b->plan, image, img.size_of_image, &b->be, &unwound);
    free(image);
    if (rc != DAVE_MAPPER_OK) {
        printf("[dave] mapear fallo · %s (deshechas %d corridas)\n",
               dave_mapper_strerror(rc), unwound);
        free(b);
        return -1;
    }

    /* La pila · ms_abi.  Sin argv, sin envp, sin auxv: un PE no los lleva en
     * la pila.  Lo que SI hace falta es la alineacion, y no es cosmetica —
     * el ABI de Microsoft garantiza rsp+8 multiplo de 16 a la entrada de una
     * funcion, y el codigo generado usa `movaps` sobre locales confiando en
     * eso.  Una pila desalineada no falla en el prologo: falla en la primera
     * instruccion SSE, lejos. */
    void *stack_top = vspace_new_sized_stack(&st->client_vspace_abs,
                                             DAVE_STACK_PAGES);
    if (!stack_top) {
        printf("[dave] no se pudo reservar la pila\n");
        free(b);
        return -1;
    }
    uintptr_t sp = (uintptr_t)stack_top;
    sp &= ~(uintptr_t)0xF;          /* 16 */
    sp -= 8;                        /* como si un `call` hubiera empujado el
                                     * retorno · deja rsp+8 multiplo de 16 */
    st->stack_top   = sp;
    st->entry_point = (uintptr_t)(img.image_base + img.entry_rva);

    /* El estado NT de la caja.  Nada de esto es global: dos cajas daVE en el
     * mismo orch no comparten consola ni tabla de handles. */
    dave_ht_init(&b->ht);
    dave_prov_init(&b->prov);
    b->con.out    = dave_console_out;
    b->con.user   = b;
    b->con.obj_id = 0x1000 + (uint64_t)st->slot_index;
    b->con.cap    = (uint64_t)st->client_vspace;   /* respaldo real por ahora */
    b->ctx.ht     = &b->ht;
    b->ctx.con    = &b->con;
    b->ctx.prov   = &b->prov;
    b->ctx.mem.read  = dave_mem_read;
    b->ctx.mem.write = dave_mem_write;
    b->ctx.mem.user  = st;
    if (!g_objs_inited) { dave_objs_init(&g_objs); g_objs_inited = 1; }
    if (!g_fs_inited)   { dave_fs_init(&g_fs);     g_fs_inited = 1; }
    b->ctx.objs   = &g_objs;
    b->ctx.fs     = &g_fs;
    /* El espacio de direcciones SI es por caja · es lo mas privado que tiene
     * un proceso.  Arranca por encima de la imagen y del stack para que una
     * reserva no choque con lo que el cargador ya mapeo. */
    dave_vm_init(&b->vm, 0x10000000ull, 0x70000000ull);
    b->ctx.vm     = &b->vm;
    b->ctx.pid    = (uint32_t)st->synthetic_pid;
    b->ctx.tid    = (uint32_t)st->synthetic_pid;
    b->ctx.self_process_id = 0x9000 + (uint64_t)st->slot_index;

    /* LA VERDAD DE ESTA CAJA · lo que daVE ES, antes de que ninguna politica
     * lo transforme.  Un procesador (el despacho es de un solo hilo), sin
     * puerto de depuracion, y el bit 0 de DebugFlags puesto — que es lo que
     * tiene un proceso al que nadie depura.
     *
     * Que la verdad sea "un nucleo" no es un descuido: es justo el valor que
     * una muestra evasiva lee como «esto es un sandbox».  Sin politica, el
     * binario ACIERTA, y eso es lo que hace que la politica limpia signifique
     * algo. */
    b->ctx.n_processors = 1;
    b->ctx.debug_port   = 0;
    b->ctx.debug_object = 0;
    b->ctx.debug_flags  = 1;
    b->ctx.qpc_step     = 10000;
    b->ctx.qpc_freq     = 10000000ull;
    b->ctx.boot_time_100ns = 133000000000000000ull;   /* ~2022, en 100 ns */
    b->ctx.uptime_100ns    = 36000000000ull;          /* una hora */

    /* Las implementaciones se registran una vez · la tabla es global y los
     * handlers no llevan estado: el estado viaja en el ctx. */
    static int registered;
    if (!registered) {
        int n = dave_io_register() + dave_proc_register() +
                dave_sync_register() + dave_vmem_register() +
                dave_info_register() + dave_file_register();
        size_t cov[4];
        dave_nt_coverage(cov);
        printf("[dave] Nt* registradas=%d · cobertura impl=%zu stub=%zu de %zu\n",
               n, cov[DAVE_NT_IMPL], cov[DAVE_NT_STUB],
               cov[0] + cov[1] + cov[2] + cov[3]);
        registered = 1;
    }

    dave_handle_t h = 0;
    uint32_t hs = dave_io_console_open(&b->ctx, DAVE_GENERIC_WRITE, &h);
    if (hs != DAVE_STATUS_SUCCESS) {
        printf("[dave] no se pudo abrir la consola (0x%x)\n", hs);
        free(b);
        return -1;
    }
    st->dave_entry_rcx = (uintptr_t)h;

    /* La politica se instala DESPUES de registrar las implementaciones y antes
     * de arrancar la caja · instalarla antes no tendria a quien transformar, y
     * despues de arrancar dejaria pasar las primeras llamadas sin ella. */
    b->policy_kind = g_next_policy;
    g_next_policy = 0;                 /* de un solo uso */
    if (b->policy_kind == 1)      dave_policy_clean_sandbox(&b->policy);
    else if (b->policy_kind == 2) dave_policy_honey(&b->policy);
    if (b->policy_kind) {
        dave_policy_install(&b->policy);
        printf("[dave] politica · %s\n", b->policy.name);
    } else {
        dave_policy_install(NULL);
        printf("[dave] politica · ninguna · la caja contesta la VERDAD\n");
    }

    st->dave = b;
    st->abi  = LUCAS_ABI_NT;
    printf("[dave] caja lista · entry=0x%lx rsp=0x%lx consola=handle %u\n",
           (unsigned long)st->entry_point, (unsigned long)st->stack_top,
           (unsigned)h);
    return 0;
}

/* ── el despacho ──────────────────────────────────────────────────────────
 * Lo llama el bucle de faults cuando la caja es de ABI NT.  Devuelve 1 si la
 * caja pidio terminar. */
int dave_box_syscall(lucas_state_t *st, uint64_t rax, uint64_t r10,
                     uint64_t rdx, uint64_t r8, uint64_t r9, uint64_t rcx,
                     uint64_t rsp, uint64_t rip, uint64_t *out_rax)
{
    dave_box_t *b = (dave_box_t *)st->dave;
    if (!b) { *out_rax = DAVE_NT_STATUS_INVALID_SYSCALL; return 0; }

    dave_nt_frame_t f;
    memset(&f, 0, sizeof(f));
    f.rax = rax; f.r10 = r10; f.rdx = rdx; f.r8 = r8; f.r9 = r9;
    f.rcx = rcx; f.rsp = rsp; f.rip = rip;

    b->n_syscalls++;
    uint64_t out = 0;
    uint32_t status = dave_nt_dispatch_frame(&b->ctx, DAVE_BUILD, &f,
                                             &b->ctx.mem, &out);
    *out_rax = status;

    if (b->ctx.exit_requested) {
        printf("[dave] la caja termino · status=0x%x · %u syscalls · "
               "%u eventos de procedencia (%llu descartados)\n",
               b->ctx.exit_status, b->n_syscalls, b->prov.count,
               (unsigned long long)b->prov.dropped_events);
        /* La auditoria de la mentira · «lo que una politica miente, queda
         * registrado».  Sin esto, cuando el grafo muestre que la muestra tomo
         * la rama de evasion no se podria decir QUE se le mostro. */
        if (b->policy_kind) {
            unsigned ap = 0, mu = 0;
            for (int i = 0; i < DAVE_HOOK_MAX; ++i) {
                ap += b->policy.applied[i];
                mu += b->policy.mutated[i];
            }
            printf("[dave] deception · %s · aplicada %u veces · mintio %u\n",
                   b->policy.name, ap, mu);
        }
        printf("[dave] señales · W^X=%u RWX=%u cross-proc=%u hide-dbg=%u "
               "info-sin-modelar=%u\n",
               b->vm.n_wx_transition, b->vm.n_rwx_alloc, b->ctx.n_cross_process,
               b->ctx.n_hide_from_debugger, b->ctx.n_info_unmodeled);

        /* EL VEREDICTO · el grafo se examina a si mismo, sin que nadie le diga
         * que buscar y sin saber que binario corrio.  Es la otra mitad del
         * criterio global: no alcanza con que la muestra cifre, el grafo tiene
         * que DARSE CUENTA. */
        {
            dave_detect_t d;
            (void)dave_detect_mass_encrypt(&b->prov, 0, 3, &d);
            char line[240];
            dave_detect_render(&d, line, sizeof(line));
            printf("[dave] grafo · %s\n", line);
        }
        return 1;
    }
    return 0;
}
