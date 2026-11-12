/*
 * daVE · cadena de deception · el porque y el contrato estan en policy.h.
 * Sin dependencias de sotKernel: se compila igual dentro de daVE y en el host.
 */
#include "policy.h"
#include "../nt/io.h"
#include <string.h>
#include "hw_persona.h"

/* Escribe `n` bytes en la memoria de la caja que hizo la llamada.
 *
 * ES LA PIEZA QUE FALTABA.  Los funtores de esta capa empezaron transformando
 * solo `*out`, y casi ninguna Nt* de consulta contesta por ahi: escriben en un
 * buffer del cliente.  O sea que la cadena estaba transformando un valor que
 * el binario no lee — un no-op silencioso, justo el defecto que esta capa
 * existe para no tener.  Se arregla dandole al funtor la caja. */
static int box_write(const dave_deception_ctx_t *ctx, uint64_t addr,
                     const void *src, size_t n)
{
    dave_io_ctx_t *c = ctx->box;
    if (!c || !c->mem.write || !addr) return -1;
    int rc = c->mem.write(c->mem.user, addr, src, n);
    if (rc == 0 && ctx->wrote) *ctx->wrote = 1;
    return rc;
}

void dave_policy_init(dave_policy_t *p, const char *name)
{
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->name = name ? name : "(sin nombre)";
}

int dave_policy_add(dave_policy_t *p, dave_hook_cat_t cat,
                    dave_functor_t fn, void *user, const char *name)
{
    if (!p || !fn) return 0;
    if ((int)cat < 0 || (int)cat >= DAVE_HOOK_MAX) return 0;
    if (p->n[cat] >= DAVE_POLICY_MAX_PER_CAT) {
        /* Se CUENTA.  Una politica que silenciosamente no instala un funtor
         * miente sobre lo que miente — y despues, cuando una muestra no toma
         * la rama esperada, se busca el error en el binario en vez de en la
         * politica. */
        p->overflow++;
        return 0;
    }
    uint8_t i = p->n[cat]++;
    p->f[cat][i].fn   = fn;
    p->f[cat][i].user = user;
    p->f[cat][i].name = name ? name : "(anonimo)";
    return 1;
}

uint32_t dave_policy_apply(dave_policy_t *p, const dave_deception_ctx_t *ctx,
                           uint32_t status, uint64_t *out)
{
    if (!p || !ctx) return status;
    dave_hook_cat_t cat = ctx->cat;
    if ((int)cat < 0 || (int)cat >= DAVE_HOOK_MAX) return status;
    if (p->n[cat] == 0) return status;          /* F_0 · identidad exacta */

    p->applied[cat]++;

    /* Se recuerda el estado de ENTRADA para saber si algo cambio de verdad.
     * "Se aplico" y "mintio" son hechos distintos: un funtor puede correr y
     * decidir no tocar nada en ese caso concreto, y contar las dos cosas como
     * una sola haria que la auditoria diga que se mintio cuando no. */
    uint32_t st0 = status;
    uint64_t out0 = out ? *out : 0;

    /* Y tambien si el funtor reescribio el BUFFER del cliente, que es donde
     * casi toda Nt* de consulta deja su respuesta.  Mirar solo `status` y
     * `out` dejaria fuera justo las mentiras que el binario si lee — la
     * auditoria diria "no mintio" mientras la politica cambia lo que la
     * muestra ve. */
    int wrote = 0;
    dave_deception_ctx_t c = *ctx;
    c.wrote = &wrote;

    for (uint8_t i = 0; i < p->n[cat]; ++i)
        status = p->f[cat][i].fn(p->f[cat][i].user, &c, status, out);

    if (status != st0 || (out && *out != out0) || wrote) p->mutated[cat]++;
    return status;
}

/* El puente con el despachador · su firma de hook no conoce dave_policy_t, y
 * eso es a proposito: nt_table no tiene por que saber que hay politicas. */
static uint32_t policy_hook_bridge(void *policy, void *call_ctx,
                                   dave_hook_cat_t cat,
                                   uint16_t id, uint32_t status,
                                   const uint64_t *args, uint64_t *out)
{
    dave_policy_t *p = policy;
    const dave_nt_entry_t *e = dave_nt_by_id(id);
    dave_deception_ctx_t ctx = {
        .cat = cat, .id = id,
        .name = e ? e->name : "(desconocida)",
        .args = args, .argc = e ? e->argc : 0,
        .box = call_ctx,
    };
    return dave_policy_apply(p, &ctx, status, out);
}

void dave_policy_install(dave_policy_t *p)
{
    dave_nt_set_hook(p ? policy_hook_bridge : NULL, p);
}

/* ── funtores de las politicas incorporadas ─────────────────────────────── */

/* «No me estan depurando» · la respuesta a las tres consultas que usa
 * practicamente todo binario evasivo antes de decidir si corre.
 *
 * Se mira la CLASE pedida (args[1] de NtQueryInformationProcess) y solo se
 * toca esa: sobreescribir `out` para cualquier consulta de proceso seria
 * romper las que no tienen nada que ver, y un binario que pide su nombre de
 * imagen y recibe un cero sabe tanto como uno que detecta el depurador. */
static uint32_t f_no_debugger(void *u, const dave_deception_ctx_t *ctx,
                              uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    /* NtQueryInformationProcess(Handle, Class, Buffer, Length, RetLen) */
    if (!ctx->args || ctx->argc < 5) return st;
    uint64_t cls = ctx->args[1], buf = ctx->args[2], len = ctx->args[3];

    /* DEBUG_FLAGS invierte el sentido: 1 = "no hay depurador".  Las otras dos
     * son un puntero/handle, donde 0 = "no hay".  Tratarlas igual diria lo
     * contrario de lo que se quiere en una de las tres. */
    if (cls == DAVE_PROCESS_DEBUG_PORT && len >= 8) {
        uint64_t z = 0;
        if (box_write(ctx, buf, &z, 8) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    if (cls == DAVE_PROCESS_DEBUG_OBJECT_HANDLE) {
        /* Sin objeto de depuracion NT devuelve PORT_NOT_SET · el malware mira
         * el NTSTATUS, no el valor, asi que devolver exito con handle 0 seria
         * el tell en vez de taparlo. */
        return DAVE_STATUS_PORT_NOT_SET;
    }
    if (cls == DAVE_PROCESS_DEBUG_FLAGS && len >= 4) {
        uint32_t one = 1;
        if (box_write(ctx, buf, &one, 4) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    return st;
}

/* «Esta maquina es un escritorio normal» · la otra mitad de la politica
 * limpia.  Menos de dos nucleos y un uptime ridiculo son dos de las
 * comprobaciones anti-sandbox mas baratas que hay. */
static uint32_t f_normal_machine(void *u, const dave_deception_ctx_t *ctx,
                                 uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (st != DAVE_NT_STATUS_SUCCESS) return st;
    /* NtQuerySystemInformation(Class, Buffer, Length, RetLen) */
    if (!ctx->args || ctx->argc < 4) return st;
    if (ctx->args[0] != 0 /* SystemBasicInformation */) return st;
    if (ctx->args[2] < 64) return st;
    uint8_t nproc = u ? (uint8_t)*(const uint32_t *)u : 8;
    uint64_t mask = (nproc >= 64) ? ~0ull : ((1ull << nproc) - 1);   /* ActiveProcessorsAffinityMask · coherente con la cuenta */
    if (box_write(ctx, ctx->args[1] + 48, &mask, 8) != 0) return st;
    if (box_write(ctx, ctx->args[1] + 56, &nproc, 1) != 0) return st;
    return st;
}

/* «Esta maquina es la de un analista» · un solo nucleo, que es lo que tiene
 * una VM de analisis levantada a mano. */
static uint32_t f_analyst_machine(void *u, const dave_deception_ctx_t *ctx,
                                  uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (st != DAVE_NT_STATUS_SUCCESS) return st;
    if (!ctx->args || ctx->argc < 4) return st;
    if (ctx->args[0] != 0) return st;
    if (ctx->args[2] < 64) return st;
    uint8_t nproc = 1;
    uint64_t mask = 1;
    if (box_write(ctx, ctx->args[1] + 48, &mask, 8) != 0) return st;
    if (box_write(ctx, ctx->args[1] + 56, &nproc, 1) != 0) return st;
    return st;
}

/* «Si me estan depurando» · el reflejo exacto, para la politica honey. */
static uint32_t f_yes_debugger(void *u, const dave_deception_ctx_t *ctx,
                               uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (!ctx->args || ctx->argc < 5) return st;
    uint64_t cls = ctx->args[1], buf = ctx->args[2], len = ctx->args[3];
    if (cls == DAVE_PROCESS_DEBUG_PORT && len >= 8) {
        uint64_t port = 0xDEB0;
        if (box_write(ctx, buf, &port, 8) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    if (cls == DAVE_PROCESS_DEBUG_OBJECT_HANDLE && len >= 8) {
        uint64_t h = 0x1C4;
        if (box_write(ctx, buf, &h, 8) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    if (cls == DAVE_PROCESS_DEBUG_FLAGS && len >= 4) {
        uint32_t z = 0;
        if (box_write(ctx, buf, &z, 4) != 0) return st;
        return DAVE_NT_STATUS_SUCCESS;
    }
    return st;
}

/* Jitter de temporizacion · un contador que avanza de forma plausible.
 *
 * NO se hace que el tiempo no avance: un QPC que devuelve siempre lo mismo es
 * una huella mas fuerte que cualquier artefacto de VM.  Lo que se controla es
 * que el avance sea COHERENTE entre llamadas, que es lo que un binario mide
 * cuando cronometra su propio arranque para detectar instrumentacion. */
struct timing_state { uint64_t tick; uint64_t step; };
static struct timing_state g_clean_timing = { 0x1000000ull, 10000ull };

/* LOS RELOJES SE SINCRONIZAN HACIA ADELANTE · `uptime_100ns` (lo mueve dormir y el planificador) y `qpc` (lo mueve consultarlo) son la
 * misma magnitud: cada uno se lleva al maximo de los dos.  Antes la coherencia COPIABA uno sobre el otro segun quien preguntaba, y el
 * QPC arrancaba en cero: la primera consulta borraba la hora de uptime inicial, y una consulta despues de un Sleep (antes de reescribir
 * la pagina KUSER) hacia retroceder el reloj. */
static void clocks_sync(dave_io_ctx_t *c)
{
    uint64_t freq = c->qpc_freq ? c->qpc_freq : 10000000ull;
    uint64_t qd = (c->uptime_100ns / 10000000ull) * freq + ((c->uptime_100ns % 10000000ull) * freq) / 10000000ull;
    if (c->qpc < qd) c->qpc = qd;
    uint64_t ud = (c->qpc / freq) * 10000000ull + ((c->qpc % freq) * 10000000ull) / freq;
    if (c->uptime_100ns < ud) c->uptime_100ns = ud;
}

/* RUIDO, NO OTRO RELOJ · el jitter SUMA una variacion chica (menos de 64 unidades) al valor real, y cada reloj es monotono.  Antes
 * REEMPLAZABA el valor por un contador sintetico que arrancaba en cero y avanzaba un paso por consulta: el tick decia «encendida hace 0
 * minutos», GlobalMemoryStatusEx devolvia su cache vacia (RAM 0: cachea si el tick < 1000), y Sleep(1500) duraba 107 ms de tick y 5 ms
 * de QPC — el chequeo anti-sandbox de «Sleep acelerado» (medido con evadeprobe.exe).  Una defensa contra el reloj que delataba. */
static uint32_t f_timing_jitter(void *u, const dave_deception_ctx_t *ctx,
                                uint32_t st, uint64_t *out)
{
    struct timing_state *s = u;
    if (!s || !out || !ctx || !ctx->box || !ctx->name) return st;
    dave_io_ctx_t *c = ctx->box;
    int kuser = ctx->name[0] == 'K';
    int qpc = ctx->name[0] == 'N' && ctx->name[1] == 't' && ctx->name[2] == 'Q' && ctx->name[7] == 'P';   /* NtQueryPerformanceCounter */
    if (!kuser && !qpc) return st;                     /* las demas (Delay, TimerResolution) no son una lectura de reloj */
    clocks_sync(c);
    s->tick = s->tick * 6364136223846793005ull + 1442695040888963407ull;
    uint64_t v = (kuser ? c->uptime_100ns : c->qpc) + ((s->tick >> 33) & 0x3F);
    uint64_t *last = kuser ? &c->clk_last_k : &c->clk_last_q;   /* por CAJA: la siguiente arranca con su propio reloj */
    if (v <= *last) v = *last + 1;
    *last = v;
    *out = v;
    return DAVE_NT_STATUS_SUCCESS;
}

/* COHERENCIA DE RELOJES · los cuatro caminos cuentan lo mismo ──────────────
 *
 * En Windows, `QPC`, `GetTickCount`, `NtQuerySystemTime` y `KUSER_SHARED_DATA` avanzan al MISMO ritmo — son la misma magnitud en
 * distintas unidades.  Este funtor sincroniza los campos del contexto (hacia adelante, clocks_sync); el valor de retorno lo pone el
 * jitter si esta, y si no, el que traia la llamada. */
static uint32_t f_timing_coherent(void *u, const dave_deception_ctx_t *ctx,
                                  uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (!ctx || !ctx->box) return st;
    clocks_sync(ctx->box);
    return st;
}

/* «No hay artefactos de VM en el registro» · los binarios evasivos buscan
 * claves de VMware, VirtualBox, Xen, Hyper-V y QEMU para saber si corren en
 * una VM de analisis.  Si la clave existe, se contesta OBJECT_NAME_NOT_FOUND.
 *
 * Se mira el NOMBRE de la clave (args[2] de NtOpenKey/NtCreateKey es el
 * OBJECT_ATTRIBUTES, y su ObjectName es una UNICODE_STRING).  Solo se tocan
 * las rutas que empiezan con los prefijos de VM — sobreescribir el resultado
 * de CUALQUIER apertura de clave romperia el registro normal. */
static int str_ieq_prefix(const char *s, const char *prefix)
{
    for (; *prefix; ++s, ++prefix) {
        char a = *s, b = *prefix;
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

static const char *g_vm_reg_prefixes[] = {
    "\\registry\\machine\\software\\vmware",
    "\\registry\\machine\\software\\oracle",
    "\\registry\\machine\\software\\xen",
    "\\registry\\machine\\software\\microsoft\\virtual machine",
    "\\registry\\machine\\software\\microsoft\\hyper-v",
    "\\registry\\machine\\software\\qemu",
    "\\registry\\machine\\system\\currentcontrolset\\services\\vmmouse",
    "\\registry\\machine\\system\\currentcontrolset\\services\\vmhgfs",
    "\\registry\\machine\\system\\currentcontrolset\\services\\vboxguest",
    "\\registry\\machine\\system\\currentcontrolset\\services\\vboxmouse",
    NULL,
};

/* Lee el nombre del OBJECT_ATTRIBUTES del cliente · `oa` es el puntero al
 * OBJECT_ATTRIBUTES en la memoria de la caja.
 *
 * OBJECT_ATTRIBUTES en x64:
 *   +0x00 Length(4) +0x04 pad(4) +0x08 RootDirectory(8)
 *   +0x10 ObjectName(8)  ← puntero a UNICODE_STRING
 *   +0x18 Attributes(4)  ...
 *
 * UNICODE_STRING:
 *   +0x00 Length(2) +0x02 MaximumLength(2) +0x04 pad(4) +0x08 Buffer(8) */
static void read_oa_name(const dave_deception_ctx_t *ctx, uint64_t oa,
                         char *out, size_t cap)
{
    out[0] = 0;
    if (!ctx || !ctx->box || !oa) return;
    dave_io_ctx_t *c = ctx->box;
    uint64_t us = 0;
    if (c->mem.read(c->mem.user, oa + 0x10, &us, 8) != 0) return;
    if (!us) return;
    uint16_t len = 0; uint64_t buf = 0;
    if (c->mem.read(c->mem.user, us, &len, 2) != 0) return;
    if (c->mem.read(c->mem.user, us + 8, &buf, 8) != 0) return;
    if (!buf || !len) return;
    size_t n = len / 2;
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; ++i) {
        uint16_t w = 0;
        if (c->mem.read(c->mem.user, buf + i * 2, &w, 2) != 0) break;
        out[i] = w < 0x80 ? (char)w : '?';
    }
    out[n] = 0;
}

/* ── LOS VALORES de VM · no solo las claves ───────────────────────────────
 *
 * Esconder la clave `Software\VMware` no alcanza: `HARDWARE\DESCRIPTION\System` existe en TODA maquina Windows, y sus valores
 * (`SystemBiosVersion`, `Identifier`) son lo que una muestra lee para saber en que firmware corre.  Si dicen «QEMU», la politica
 * «sandbox limpio» mentiria con las claves y diria la verdad con los valores, que es el tipo de incoherencia que delata.
 *
 * Despues de un NtQueryValueKey exitoso sobre uno de estos nombres, si el dato nombra a un hipervisor, se REESCRIBE EN SITIO con
 * lo que contesta una maquina fisica comun.  En sitio y sin cambiar `DataLength` a proposito: el llamador ya dimensiono su buffer
 * con el largo verdadero (por eso la semilla trae relleno de ceros: ver dave_reg_seed), y cambiarlo rompe el protocolo de
 * dos llamadas (primero el tamaño, luego el dato).  Si lo que va a escribir no cabe, no toca nada. */
/* `when` (opcional, en minusculas) desempata cuando DOS claves distintas usan el MISMO nombre de valor: `Identifier` es el de la
 * maquina en HARDWARE\DESCRIPTION\System y el del DISCO en HARDWARE\DEVICEMAP\Scsi\...  El funtor ve el nombre del valor, no la ruta
 * de la clave, asi que se mira el DATO: el del disco dice «harddisk».  Las entradas con `when` van primero. */
typedef struct { const char *name; const char *persona; const char *when; } vm_value_t;
static const vm_value_t g_vm_values[] = {
    { "Identifier",        DHW_DISK_PERSONA,      "harddisk" },
    { "DriverDesc",        DHW_NIC_PERSONA,       NULL },
    { "Description",       DHW_NIC_PERSONA,       NULL },
    { "ProviderName",      DHW_NIC_PROVIDER_PERSONA, NULL },
    { "ComponentId",       DHW_NIC_COMPONENT_PERSONA, NULL },
    { "NetworkAddress",    DHW_NIC_MAC_PERSONA,   NULL },
    { "SystemBiosVersion", DHW_REG_BIOS_VERSION,  NULL },  /* de hw_persona.h · la MISMA maquina que describe la tabla SMBIOS (dave/nt/info.c) */
    { "Identifier",        DHW_REG_IDENTIFIER,    NULL },
    { NULL, NULL, NULL },
};
/* `ven_1af4` es el fabricante PCI de virtio (Red Hat) y `525400` es el OUI de QEMU en la MAC: el `ComponentId` y el
 * `NetworkAddress` no nombran a ningun hipervisor en letras, lo nombran en numeros, y sin estos marcadores los dos valores
 * pasarian el filtro diciendo la verdad. */
static const char *g_vm_data_markers[] = { "qemu", "vbox", "vmware", "xen", "bochs", "virtual", "hyper-v", "virtio",
                                           "red hat", "ven_1af4", "525400", NULL };

static void read_us_name(const dave_deception_ctx_t *ctx, uint64_t us, char *out, size_t cap)
{
    out[0] = 0;
    if (!ctx || !ctx->box || !us) return;
    dave_io_ctx_t *c = ctx->box;
    uint16_t len = 0; uint64_t buf = 0;
    if (c->mem.read(c->mem.user, us, &len, 2) != 0) return;
    if (c->mem.read(c->mem.user, us + 8, &buf, 8) != 0) return;
    if (!buf || !len) return;
    size_t n = len / 2;
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; ++i) {
        uint16_t w = 0;
        if (c->mem.read(c->mem.user, buf + i * 2, &w, 2) != 0) break;
        out[i] = w < 0x80 ? (char)w : '?';
    }
    out[n] = 0;
}

/* ¿El dato (UTF-16LE con relleno) contiene `needle` (en minusculas)? */
static int data_contains(const uint8_t *d, size_t n, const char *needle)
{
    char low[96]; size_t m = 0;
    for (size_t i = 0; i + 1 < n && m < sizeof(low) - 1; i += 2) {
        char ch = d[i + 1] == 0 ? (char)d[i] : '?';
        if (ch >= 'A' && ch <= 'Z') ch += 32;
        low[m++] = ch;
    }
    low[m] = 0;
    size_t l = 0; while (needle[l]) l++;
    for (size_t i = 0; i + l <= m; ++i) {
        size_t j = 0; while (j < l && low[i + j] == needle[j]) j++;
        if (j == l) return 1;
    }
    return 0;
}

static int data_names_a_vm(const uint8_t *d, size_t n)
{
    char low[96]; size_t m = 0;
    for (size_t i = 0; i + 1 < n && m < sizeof(low) - 1; i += 2) {      /* UTF-16LE -> ASCII en minuscula; el resto es relleno */
        char ch = d[i + 1] == 0 ? (char)d[i] : '?';
        if (ch >= 'A' && ch <= 'Z') ch += 32;
        low[m++] = ch;
    }
    low[m] = 0;
    for (int k = 0; g_vm_data_markers[k]; ++k) {
        size_t l = 0; while (g_vm_data_markers[k][l]) l++;
        for (size_t i = 0; i + l <= m; ++i) {
            size_t j = 0; while (j < l && low[i + j] == g_vm_data_markers[k][j]) j++;
            if (j == l) return 1;
        }
    }
    return 0;
}

/* NtQueryValueKey(KeyHandle, ValueName*, Class, Buffer, Length, ResultLength*)
 *   Class 1 (Full):    TitleIndex(4) Type(4) DataOffset(4) DataLength(4) NameLength(4) Name...  ; el dato en Buffer+DataOffset
 *   Class 2 (Partial): TitleIndex(4) Type(4) DataLength(4) Data...                              ; el dato en Buffer+12 */
static uint32_t scrub_vm_value(const dave_deception_ctx_t *ctx, uint32_t st)
{
    if (st != DAVE_NT_STATUS_SUCCESS || !ctx->args || ctx->argc < 6 || !ctx->box) return st;
    dave_io_ctx_t *c = ctx->box;
    char name[64];
    read_us_name(ctx, ctx->args[1], name, sizeof(name));
    uint64_t cls = ctx->args[2], buf = ctx->args[3];
    uint32_t hdr[5] = {0};
    uint64_t data_at; uint32_t dlen;
    if (cls == 2) {
        if (c->mem.read(c->mem.user, buf, hdr, 12) != 0) return st;
        data_at = buf + 12; dlen = hdr[2];
    } else if (cls == 1) {
        if (c->mem.read(c->mem.user, buf, hdr, 20) != 0) return st;
        data_at = buf + hdr[2]; dlen = hdr[3];
    } else {
        return st;
    }
    if (dlen == 0 || dlen > 256) return st;
    uint8_t d[256];
    if (c->mem.read(c->mem.user, data_at, d, dlen) != 0) return st;
    if (!data_names_a_vm(d, dlen)) return st;
    const char *persona = NULL;
    for (int i = 0; g_vm_values[i].name && !persona; ++i) {
        if (!(str_ieq_prefix(name, g_vm_values[i].name) && name[strlen(g_vm_values[i].name)] == 0)) continue;
        if (g_vm_values[i].when && !data_contains(d, dlen, g_vm_values[i].when)) continue;
        persona = g_vm_values[i].persona;
    }
    if (!persona) return st;
    size_t pl = strlen(persona);
    if (dlen < (pl + 1) * 2) return st;                                  /* no cabe: no se toca */
    memset(d, 0, dlen);
    for (size_t i = 0; i < pl; ++i) d[i * 2] = (uint8_t)persona[i];
    (void)box_write(ctx, data_at, d, dlen);
    return st;
}

static uint32_t f_hide_vm_registry(void *u, const dave_deception_ctx_t *ctx,
                                   uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    if (ctx->name && !strcmp(ctx->name, "NtQueryValueKey"))
        return scrub_vm_value(ctx, st);
    /* NtOpenKey(*Key, Access, OA) · NtCreateKey(*Key, Access, OA, ...)
     * El OA esta en args[2] en las dos. */
    if (!ctx->args || ctx->argc < 3) return st;
    char name[520];
    read_oa_name(ctx, ctx->args[2], name, sizeof(name));
    if (!name[0]) return st;
    for (int i = 0; g_vm_reg_prefixes[i]; ++i)
        if (str_ieq_prefix(name, g_vm_reg_prefixes[i]))
            return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    return st;
}

/* «No hay archivos de VM en el disco» · los mismos binarios buscan drivers
 * y herramientas de VMware, VirtualBox, Xen y Hyper-V. */
static const char *g_vm_file_suffixes[] = {
    "\\vmmouse.sys", "\\vmhgfs.sys", "\\vboxguest.sys", "\\vboxmouse.sys",
    "\\vboxsf.sys",  "\\vboxvideo.sys",
    "\\vmtoolsd.exe", "\\vmwaretray.exe", "\\vmwareuser.exe",
    "\\vboxservice.exe", "\\vboxtray.exe",
    "\\xenagent.exe", "\\xenservice.exe",
    "\\vm3dservice.exe", "\\vmcompute.exe",
    NULL,
};

static uint32_t f_hide_vm_files(void *u, const dave_deception_ctx_t *ctx,
                                uint32_t st, uint64_t *out)
{
    (void)u; (void)out;
    /* NtCreateFile(*Handle, Access, OA, ...) · NtOpenFile(idem)
     *   → OA en args[2].
     * NtQueryAttributesFile(OA, ...) · NtQueryFullAttributesFile(idem)
     *   → OA en args[0]. */
    if (!ctx->args || ctx->argc < 1) return st;
    char name[520];
    uint64_t oa = (ctx->argc >= 3) ? ctx->args[2] : ctx->args[0];
    read_oa_name(ctx, oa, name, sizeof(name));
    if (!name[0] && ctx->argc >= 3) {
        /* Si args[2] no tenia nombre, probar args[0] por si es una consulta
         * de atributos (NtQueryAttributesFile). */
        read_oa_name(ctx, ctx->args[0], name, sizeof(name));
    }
    if (!name[0]) return st;
    for (int i = 0; g_vm_file_suffixes[i]; ++i) {
        size_t sl = 0; while (g_vm_file_suffixes[i][sl]) sl++;
        size_t nl = 0; while (name[nl]) nl++;
        if (nl >= sl) {
            const char *tail = name + (nl - sl);
            int match = 1;
            for (size_t j = 0; j < sl; ++j) {
                char a = tail[j], b = g_vm_file_suffixes[i][j];
                if (a >= 'A' && a <= 'Z') a += 32;
                if (b >= 'A' && b <= 'Z') b += 32;
                if (a != b) { match = 0; break; }
            }
            if (match) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
        }
    }
    return st;
}

void dave_policy_clean_sandbox(dave_policy_t *p)
{
    dave_policy_init(p, "sandbox-limpio");
    p->ncpu = 8;     /* el orquestador lo pisa con el de la persona Windows */
    p->ram_bytes = 16ull << 30;   /* idem · un escritorio comun */
    dave_policy_add(p, DAVE_HOOK_PROCINFO, f_no_debugger, NULL, "sin-depurador");
    dave_policy_add(p, DAVE_HOOK_SYSINFO,  f_normal_machine, &p->ncpu, "maquina-normal");
    dave_policy_add(p, DAVE_HOOK_TIMING,   f_timing_jitter,
                    &g_clean_timing, "timing-coherente");
    dave_policy_add(p, DAVE_HOOK_TIMING,   f_timing_coherent,
                    &g_clean_timing, "relojes-unidos");
    dave_policy_add(p, DAVE_HOOK_REGISTRY, f_hide_vm_registry, NULL,
                    "sin-artefactos-vm");
    dave_policy_add(p, DAVE_HOOK_FILESYS,  f_hide_vm_files, NULL,
                    "sin-archivos-vm");
}

void dave_policy_honey(dave_policy_t *p)
{
    dave_policy_init(p, "honey-environment");
    p->ncpu = 1;     /* «la maquina de un analista»: una VM de un nucleo */
    dave_policy_add(p, DAVE_HOOK_PROCINFO, f_yes_debugger, NULL, "con-depurador");
    dave_policy_add(p, DAVE_HOOK_SYSINFO,  f_analyst_machine, NULL, "maquina-analista");
    /* El timing NO se toca a proposito · la politica honey quiere que el
     * binario vea un sistema de analista, y un analista real no tiene el reloj
     * falseado.  Mentir en una categoria e inventar en otra es como se
     * construye un entorno incoherente, que es justo lo que delata. */
    /* Los artefactos VM SI se muestran · un analista real los tiene. */
}

/* ── EL BINDING · indice de feature → funtor real ──────────────────────────
 *
 * La METADATA de las features (nombre, categoria, que miente) vive en
 * features.c, que es pura y la enlaza hasta el sotshell.  ACA esta lo que solo
 * tiene sentido del lado del box: el funtor que cada feature enchufa.  Se ata
 * por `key`, no por posicion, asi el orden de un archivo no amarra al otro.
 *
 * `dave_policy_add_feature` toma el indice del registro (features.c), busca su
 * `key` aca y agrega el funtor con su categoria (que sale de la metadata).
 * Asi el box arma la MISMA politica que el operador eligio en la consola. */
typedef struct {
    const char    *key;
    dave_functor_t fn;
    void          *user;
    const char    *audit;   /* el nombre con que se cuenta la mentira */
} functor_binding_t;

static const functor_binding_t g_bindings[] = {
    { "no-debugger",     f_no_debugger,     NULL,            "sin-depurador"    },
    { "reveal-debugger", f_yes_debugger,    NULL,            "con-depurador"    },
    { "normal-machine",  f_normal_machine,  NULL,            "maquina-normal"   },
    { "analyst-machine", f_analyst_machine, NULL,            "maquina-analista" },
    { "timing-jitter",   f_timing_jitter,   &g_clean_timing, "timing-coherente" },
    { "timing-coherent", f_timing_coherent, &g_clean_timing, "relojes-unidos"   },
    { "hide-vm-registry",f_hide_vm_registry,NULL,            "sin-artefactos-vm"},
    { "hide-vm-files",   f_hide_vm_files,   NULL,            "sin-archivos-vm"  },
};
#define DAVE_BINDING_N ((int)(sizeof g_bindings / sizeof g_bindings[0]))

static const functor_binding_t *binding_for(const char *key)
{
    for (int i = 0; i < DAVE_BINDING_N; ++i)
        if (strcmp(g_bindings[i].key, key) == 0) return &g_bindings[i];
    return NULL;
}

int dave_policy_add_feature(dave_policy_t *p, int idx)
{
    if (!p) return -1;
    const dave_feature_meta_t *m = dave_feature_at(idx);
    if (!m) return -1;
    const functor_binding_t *b = binding_for(m->key);
    if (!b) return -1;      /* feature sin funtor · el registro y el binding se separaron */
    /* La maquina que se presenta es un HECHO de la politica, no solo de un funtor: con «maquina-normal» o «maquina-analista» la caja
     * fija ese numero en el PEB, la pagina compartida y el entorno (dave_policy_n_processors). */
    void *user = b->user;
    if (b->fn == f_normal_machine)  { if (!p->ncpu) p->ncpu = 8; if (!p->ram_bytes) p->ram_bytes = 16ull << 30; user = &p->ncpu; }
    if (b->fn == f_analyst_machine) p->ncpu = 1;
    return dave_policy_add(p, m->cat, b->fn, user, b->audit) ? 0 : -2;
}

void dave_policy_from_mask(dave_policy_t *p, uint64_t mask)
{
    dave_policy_init(p, "sesion-operador");
    for (int i = 0; i < dave_feature_count() && i < 64; ++i)
        if (mask & (1ull << i)) dave_policy_add_feature(p, i);
}

uint32_t dave_policy_n_processors(const dave_policy_t *p) { return p ? p->ncpu : 0; }
uint64_t dave_policy_ram_bytes(const dave_policy_t *p) { return p ? p->ram_bytes : 0; }
int dave_policy_desktop(const dave_policy_t *p)
{
    for (int i = 0; p && i < p->n[DAVE_HOOK_SYSINFO]; ++i)
        if (p->f[DAVE_HOOK_SYSINFO][i].fn == f_normal_machine) return 1;
    return 0;
}

void dave_policy_peb_values(dave_policy_t *p,
                            uint8_t *being_debugged, uint32_t *nt_global_flag)
{
    /* Sin politica: proceso normal. */
    uint8_t bd = 0; uint32_t ngf = 0;
    /* Por el FUNTOR y no por el nombre: una politica compuesta por el operador con «con-depurador» tiene que decir lo mismo en el PEB
     * que en ProcessDebugPort.  La honey lo trae; la limpia y cualquier otra sin el: 0, 0. */
    for (int i = 0; p && i < p->n[DAVE_HOOK_PROCINFO]; ++i)
        if (p->f[DAVE_HOOK_PROCINFO][i].fn == f_yes_debugger) {
            bd = 1;    /* «si me estan depurando» */
            ngf = 0x70; /* FLG_HEAP_ENABLE_TAIL_CHECK|FREE_CHECK|VALIDATE_PARAMETERS */
        }
    if (being_debugged)   *being_debugged = bd;
    if (nt_global_flag)   *nt_global_flag = ngf;
}
