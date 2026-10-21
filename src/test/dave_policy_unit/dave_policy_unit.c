/*
 * daVE · prueba de host de la cadena de deception.
 *
 * La propiedad central es la que NO se ve: F_0 tiene que ser identidad
 * EXACTA.  De eso depende que la cadena pueda existir desde el dia uno en las
 * 103 Nt* sin cambiar el comportamiento — y por lo tanto que el Hito 5 sea
 * «escribir politicas» y no «instrumentar 103 funciones».
 *
 * Una propiedad que no se ataca no esta probada, asi que se barre la tabla
 * ENTERA comparando con y sin politica.
 */
#include "../../../dave/deception/policy.h"
#include "../../../dave/nt/io.h"
#include <stdio.h>
#include <string.h>

/* Memoria simulada de la caja · los funtores escriben AHI, que es donde la
 * Nt* dejo su respuesta y donde el binario la lee. */
#define GBASE 0x50000u
#define GSIZE 2048u
#define BUF   ((uint64_t)GBASE + 0x40)
static uint8_t gm[GSIZE];
static int gw(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (a < GBASE || a + n > GBASE + GSIZE) return -1;
  memcpy(gm + (a - GBASE), s, n); return 0; }
static int gr(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (a < GBASE || a + n > GBASE + GSIZE) return -1;
  memcpy(d, gm + (a - GBASE), n); return 0; }
static uint64_t g64(uint64_t a){ uint64_t v; memcpy(&v, gm + (a-GBASE), 8); return v; }
static uint32_t g32(uint64_t a){ uint32_t v; memcpy(&v, gm + (a-GBASE), 4); return v; }
static dave_io_ctx_t BOX;

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

/* Una Nt* de mentira que devuelve algo reconocible · asi se puede comprobar
 * que la politica transforma el resultado REAL y no uno inventado. */
static uint32_t fake_query(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)ctx; (void)a; if (o) *o = 0xBEEFu; return DAVE_NT_STATUS_SUCCESS; }

/* Un funtor que CORRE y decide no tocar nada · distinto de no correr. */
static int count_pass;
static uint32_t f_passive(void *u, const dave_deception_ctx_t *c,
                          uint32_t st, uint64_t *o)
{ (void)u; (void)c; (void)o; count_pass++; return st; }

static int count_a, count_b;
static uint32_t f_a(void *u, const dave_deception_ctx_t *c, uint32_t st, uint64_t *o)
{ (void)u; (void)c; count_a++; if (o) *o += 1; return st; }
static uint32_t f_b(void *u, const dave_deception_ctx_t *c, uint32_t st, uint64_t *o)
{ (void)u; (void)c; count_b++; if (o) *o *= 2; return st; }

int main(void)
{
    memset(&BOX, 0, sizeof(BOX));
    BOX.mem.write = gw; BOX.mem.read = gr;

    printf("dave_policy_unit\n");
    dave_policy_t P;

    grp("1 · F_0 ES IDENTIDAD · una politica vacia no cambia NADA");
    dave_policy_init(&P, "vacia");
    {
        size_t n = 0;
        const dave_nt_entry_t *t = dave_nt_table(&n);
        int diff = 0;
        /* Se barre la tabla ENTERA · la propiedad vale para las 103 o no vale. */
        for (size_t i = 0; i < n; ++i) {
            uint64_t args[DAVE_NT_MAX_ARGS] = {0};
            dave_deception_ctx_t c = { t[i].hook, t[i].id, t[i].name, args, t[i].argc };
            for (uint32_t st = 0; st < 3; ++st) {
                uint64_t out = 0x5A5Au;
                uint32_t r = dave_policy_apply(&P, &c, st, &out);
                if (r != st || out != 0x5A5Au) diff++;
            }
        }
        chk(diff == 0, "ni el status ni `out` cambian, en ninguna de las 103");
        int any = 0;
        for (int k = 0; k < DAVE_HOOK_MAX; ++k) if (P.applied[k]) any = 1;
        chk(!any, "y no se cuenta ninguna aplicacion · no corrio nada");
    }

    grp("2 · los funtores componen EN ORDEN DE INSERCION");
    dave_policy_init(&P, "compuesta");
    chk(dave_policy_add(&P, DAVE_HOOK_TIMING, f_a, NULL, "a") == 1, "agrega a");
    chk(dave_policy_add(&P, DAVE_HOOK_TIMING, f_b, NULL, "b") == 1, "agrega b");
    {
        count_a = count_b = 0;
        uint64_t out = 10;
        dave_deception_ctx_t c = { DAVE_HOOK_TIMING, 1, "x", NULL, 0 };
        (void)dave_policy_apply(&P, &c, 0, &out);
        chk(count_a == 1 && count_b == 1, "los dos corrieron");
        /* a suma 1, b duplica · (10+1)*2 = 22.  Al reves seria 10*2+1 = 21. */
        chk(out == 22, "a antes que b · el orden es el de insercion, no el inverso");
    }

    grp("3 · una politica solo toca SU categoria");
    {
        count_a = count_b = 0;
        uint64_t out = 10;
        dave_deception_ctx_t c = { DAVE_HOOK_REGISTRY, 1, "x", NULL, 0 };
        (void)dave_policy_apply(&P, &c, 0, &out);
        chk(count_a == 0 && count_b == 0, "otra categoria no dispara los funtores");
        chk(out == 10, "y no toca el resultado");
    }

    grp("4 · «se aplico» y «mintio» son hechos distintos");
    {
        dave_policy_t Q;
        dave_policy_init(&Q, "pasiva");
        count_pass = 0;
        dave_policy_add(&Q, DAVE_HOOK_SYSINFO, f_passive, NULL, "pasivo");
        uint64_t out = 7;
        dave_deception_ctx_t c = { DAVE_HOOK_SYSINFO, 1, "x", NULL, 0 };
        (void)dave_policy_apply(&Q, &c, 0, &out);
        chk(count_pass == 1, "el funtor corrio");
        chk(Q.applied[DAVE_HOOK_SYSINFO] == 1, "se aplico");
        chk(Q.mutated[DAVE_HOOK_SYSINFO] == 0, "pero NO mintio · se cuentan aparte");
    }

    grp("5 · quedarse sin lugar se CUENTA · una politica no miente sobre su mentira");
    {
        dave_policy_t R;
        dave_policy_init(&R, "llena");
        int ok = 0;
        for (int i = 0; i < DAVE_POLICY_MAX_PER_CAT + 3; ++i)
            ok += dave_policy_add(&R, DAVE_HOOK_TIMING, f_a, NULL, "x");
        chk(ok == DAVE_POLICY_MAX_PER_CAT, "entran exactamente los que caben");
        chk(R.overflow == 3, "los 3 rechazados quedaron contados");
    }

    grp("6 · SANDBOX LIMPIO · las tres consultas de depuracion contestan «no»");
    {
        dave_policy_t C;
        dave_policy_clean_sandbox(&C);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryInformationProcess");
        chk(q != NULL && q->hook == DAVE_HOOK_PROCINFO, "la Nt* esta y es PROCINFO");
        /* La respuesta de NtQueryInformationProcess va en un BUFFER del
         * cliente, no en el valor de retorno.  Un funtor que solo tocara `out`
         * no cambiaria nada de lo que el binario lee — y eso es exactamente
         * lo que esta version arregla, asi que el test tiene que mirar el
         * buffer o no prueba nada. */
        memset(gm, 0xAA, sizeof(gm));   /* veneno · un campo sin tocar se nota */
        {
            uint64_t args[5] = { 0, DAVE_PROCESS_DEBUG_PORT, BUF, 8, 0 };
            uint64_t out = 0;
            dave_deception_ctx_t c = { DAVE_HOOK_PROCINFO, q->id, q->name,
                                       args, q->argc, &BOX };
            uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_NOT_IMPLEMENTED, &out);
            chk(st == DAVE_NT_STATUS_SUCCESS, "DebugPort contesta con exito");
            chk(g64(BUF) == 0, "y el BUFFER dice 0 · sin puerto de depuracion");
        }
        {
            uint64_t args[5] = { 0, DAVE_PROCESS_DEBUG_OBJECT_HANDLE, BUF, 8, 0 };
            uint64_t out = 0;
            dave_deception_ctx_t c = { DAVE_HOOK_PROCINFO, q->id, q->name,
                                       args, q->argc, &BOX };
            uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
            chk(st == DAVE_STATUS_PORT_NOT_SET,
                "DebugObjectHandle devuelve PORT_NOT_SET · el malware mira el "
                "NTSTATUS, no el valor, asi que exito con handle 0 seria el tell");
        }
        {
            uint64_t args[5] = { 0, DAVE_PROCESS_DEBUG_FLAGS, BUF, 4, 0 };
            uint64_t out = 0;
            dave_deception_ctx_t c = { DAVE_HOOK_PROCINFO, q->id, q->name,
                                       args, q->argc, &BOX };
            uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_NOT_IMPLEMENTED, &out);
            chk(st == DAVE_NT_STATUS_SUCCESS, "DebugFlags contesta con exito");
            chk(g32(BUF) == 1,
                "y el buffer dice 1 · invertido respecto de los otros dos: "
                "aqui 1 = sin depurador");
        }
        /* Y una clase que NO es de depuracion tiene que pasar intacta · un
         * binario que pide su nombre de imagen y recibe cero sabe tanto como
         * uno que detecta el depurador. */
        {
            memset(gm, 0xAA, sizeof(gm));
            uint64_t args[5] = { 0, 27 /*ProcessImageFileName*/, BUF, 8, 0 };
            uint64_t out = 0xBEEFu;
            dave_deception_ctx_t c = { DAVE_HOOK_PROCINFO, q->id, q->name,
                                       args, q->argc, &BOX };
            uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
            chk(g64(BUF) == 0xAAAAAAAAAAAAAAAAull,
                "una clase que no es de depuracion pasa INTACTA · el buffer "
                "conserva el veneno");
            chk(out == 0xBEEFu, "y el valor de retorno tampoco se toca");
            chk(st == DAVE_NT_STATUS_SUCCESS, "y con su status");
        }
    }
    {
        /* La otra mitad de la politica · cuantos nucleos DICE tener la maquina.
         * «Menos de dos» es de las comprobaciones anti-sandbox mas baratas. */
        dave_policy_t C, H;
        dave_policy_clean_sandbox(&C);
        dave_policy_honey(&H);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQuerySystemInformation");
        chk(q && q->hook == DAVE_HOOK_SYSINFO, "NtQuerySystemInformation es SYSINFO");
        uint64_t args[4] = { 0 /*SystemBasicInformation*/, BUF, 64, 0 };
        uint64_t out = 0;
        memset(gm, 0, sizeof(gm));
        gm[(BUF - GBASE) + 56] = 2;      /* la VERDAD de esta caja */
        dave_deception_ctx_t c = { DAVE_HOOK_SYSINFO, q->id, q->name,
                                   args, q->argc, &BOX };
        dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(gm[(BUF - GBASE) + 56] == 8,
            "la politica limpia muestra un escritorio normal · 8 nucleos");
        gm[(BUF - GBASE) + 56] = 2;
        dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(gm[(BUF - GBASE) + 56] == 1,
            "y la honey, la VM de un analista · 1 nucleo");
    }

    grp("7 · HONEY · el reflejo exacto · y el grafo puede ver la diferencia");
    {
        dave_policy_t H;
        dave_policy_honey(&H);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryInformationProcess");
        memset(gm, 0, sizeof(gm));
        uint64_t args[5] = { 0, DAVE_PROCESS_DEBUG_PORT, BUF, 8, 0 };
        uint64_t out = 0;
        dave_deception_ctx_t c = { DAVE_HOOK_PROCINFO, q->id, q->name,
                                   args, q->argc, &BOX };
        (void)dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(g64(BUF) != 0, "bajo honey el binario VE un depurador en el buffer");
        chk(H.mutated[DAVE_HOOK_PROCINFO] == 1, "y la mentira quedo registrada");
    }

    grp("8 · el reloj AVANZA · un QPC congelado delata mas que cualquier VM");
    {
        dave_policy_t C;
        dave_policy_clean_sandbox(&C);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryPerformanceCounter");
        dave_deception_ctx_t c = { DAVE_HOOK_TIMING, q->id, q->name, NULL, q->argc, &BOX };
        uint64_t prev = 0; int mono = 1, same = 0;
        for (int i = 0; i < 64; ++i) {
            uint64_t out = 0;
            (void)dave_policy_apply(&C, &c, 0, &out);
            if (i && out <= prev) mono = 0;
            if (i && out == prev) same++;
            prev = out;
        }
        chk(mono, "estrictamente creciente en 64 lecturas");
        chk(same == 0, "nunca devuelve dos veces lo mismo");
    }

    grp("9 · instalada en el despachador, la politica transforma el resultado REAL");
    {
        dave_policy_t C;
        dave_policy_clean_sandbox(&C);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryInformationProcess");
        chk(dave_nt_register(q->id, fake_query) == 1, "registra una implementacion");
        dave_policy_install(&C);
        /* El despachador pasa SU ctx al hook · es lo que deja al funtor
         * reescribir el buffer donde la implementacion dejo la respuesta. */
        memset(gm, 0, sizeof(gm));
        { uint64_t real = 0xDEADBEEFull; memcpy(gm + (BUF - GBASE), &real, 8); }
        uint64_t args[5] = { 0, DAVE_PROCESS_DEBUG_PORT, BUF, 8, 0 };
        uint64_t out = 0;
        uint32_t st = dave_nt_dispatch(&BOX, q->id, args, &out);
        chk(st == DAVE_NT_STATUS_SUCCESS, "despacha con exito");
        chk(g64(BUF) == 0,
            "la politica piso en el BUFFER lo que la implementacion escribio");
        /* Sin politica, la misma llamada devuelve lo de la implementacion. */
        dave_policy_install(NULL);
        out = 0;
        { uint64_t real = 0xDEADBEEFull; memcpy(gm + (BUF - GBASE), &real, 8); }
        (void)dave_nt_dispatch(&BOX, q->id, args, &out);
        chk(out == 0xBEEFu, "sin politica, pasa el resultado real · F_0 otra vez");
        chk(g64(BUF) == 0xDEADBEEFull, "y el buffer queda intacto");
        dave_nt_register(q->id, NULL);
    }

    grp("10 · REGISTRY · los artefactos de VM desaparecen");
    {
        dave_policy_t C, H;
        dave_policy_clean_sandbox(&C);
        dave_policy_honey(&H);
        const dave_nt_entry_t *q = dave_nt_by_name("NtOpenKey");
        chk(q && q->hook == DAVE_HOOK_REGISTRY, "NtOpenKey es REGISTRY");
        /* OBJECT_ATTRIBUTES x64: Length(4) pad(4) RootDirectory(8)
         *   ObjectName(8 en +0x10) → UNICODE_STRING */
        uint64_t oa = GBASE + 0x100;
        uint64_t us = GBASE + 0x140;
        uint64_t nm = GBASE + 0x160;
        memset(gm + (oa - GBASE), 0, 48);
        { uint32_t ln = 48; memcpy(gm + (oa - GBASE), &ln, 4); }
        memcpy(gm + (oa + 0x10 - GBASE), &us, 8);  /* ObjectName → us */
        { uint16_t ulen = 66; memcpy(gm + (us - GBASE), &ulen, 2);
          uint16_t umax = 68; memcpy(gm + (us + 2 - GBASE), &umax, 2);
          memcpy(gm + (us + 8 - GBASE), &nm, 8); }
        { const char *s = "\\registry\\machine\\software\\vmware";
          for (int i = 0; s[i]; ++i) { uint16_t w = (uint8_t)s[i];
            memcpy(gm + (nm - GBASE) + i * 2, &w, 2); } }
        uint64_t args[3] = { 0, 0x20019, oa };
        uint64_t out = 0;
        dave_deception_ctx_t c = { DAVE_HOOK_REGISTRY, q->id, q->name,
                                   args, q->argc, &BOX };
        uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(st == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "la politica limpia OCULTA la clave VMware");
        st = dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(st == DAVE_NT_STATUS_SUCCESS,
            "la honey la MUESTRA · un analista real la tiene");
    }

    grp("10b · REGISTRY · los VALORES de VM tambien (SystemBiosVersion, Identifier)");
    {
        dave_policy_t C, H;
        dave_policy_clean_sandbox(&C);
        dave_policy_honey(&H);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryValueKey");
        chk(q && q->hook == DAVE_HOOK_REGISTRY, "NtQueryValueKey es REGISTRY");
        uint64_t us = GBASE + 0x140, nm = GBASE + 0x160, buf = GBASE + 0x200, retlen = GBASE + 0x1f0;
        /* ValueName = "Identifier" (UNICODE_STRING: Len(2) Max(2) pad(4) Buffer(8)) */
        { const char *v = "Identifier"; uint16_t ulen = 20, umax = 22;
          memcpy(gm + (us - GBASE), &ulen, 2); memcpy(gm + (us + 2 - GBASE), &umax, 2); memcpy(gm + (us + 8 - GBASE), &nm, 8);
          for (int i = 0; v[i]; ++i) { uint16_t w = (uint8_t)v[i]; memcpy(gm + (nm - GBASE) + i * 2, &w, 2); } }
        /* KeyValuePartialInformation con el dato verdadero «QEMU» en un campo de 36 bytes (el relleno de la semilla) */
        uint32_t partial[3] = { 0, 1 /* REG_SZ */, 36 };
        memset(gm + (buf - GBASE), 0, 12 + 36);
        memcpy(gm + (buf - GBASE), partial, 12);
        { const char *v = "QEMU"; for (int i = 0; v[i]; ++i) gm[(buf - GBASE) + 12 + i * 2] = (uint8_t)v[i]; }
        uint64_t args[6] = { 0, us, 2 /* Partial */, buf, 12 + 36, retlen };
        uint64_t out = 0;
        dave_deception_ctx_t c = { DAVE_HOOK_REGISTRY, q->id, q->name, args, q->argc, &BOX };
        uint32_t st = dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(st == DAVE_NT_STATUS_SUCCESS && gm[(buf - GBASE) + 12] == 'Q', "la honey deja ver «QEMU» · un analista real lo tiene");
        st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(st == DAVE_NT_STATUS_SUCCESS, "la limpia no cambia el estado");
        chk(memcmp(gm + (buf - GBASE) + 12, "A\0T\0/\0A\0T\0", 10) == 0, "la limpia reescribe el valor: «AT/AT COMPATIBLE»");
        { uint32_t dl; memcpy(&dl, gm + (buf - GBASE) + 8, 4); chk(dl == 36, "y NO cambia DataLength (el protocolo de dos llamadas sigue valiendo)"); }
        /* un valor que no es de VM no se toca: otro nombre */
        { const char *v = "Other"; uint16_t ulen = 10; memcpy(gm + (us - GBASE), &ulen, 2);
          memset(gm + (nm - GBASE), 0, 32); for (int i = 0; v[i]; ++i) { uint16_t w = (uint8_t)v[i]; memcpy(gm + (nm - GBASE) + i * 2, &w, 2); } }
        memset(gm + (buf - GBASE) + 12, 0, 36); { const char *v = "QEMU"; for (int i = 0; v[i]; ++i) gm[(buf - GBASE) + 12 + i * 2] = (uint8_t)v[i]; }
        (void)dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(gm[(buf - GBASE) + 12] == 'Q', "un valor con otro nombre no se toca");
        /* un campo demasiado corto para la persona: no se toca (no se escribe fuera del dato) */
        { const char *v = "Identifier"; uint16_t ulen = 20; memcpy(gm + (us - GBASE), &ulen, 2);
          for (int i = 0; v[i]; ++i) { uint16_t w = (uint8_t)v[i]; memcpy(gm + (nm - GBASE) + i * 2, &w, 2); } }
        uint32_t shortp[3] = { 0, 1, 10 }; memcpy(gm + (buf - GBASE), shortp, 12);
        memset(gm + (buf - GBASE) + 12, 0, 36); { const char *v = "QEMU"; for (int i = 0; v[i]; ++i) gm[(buf - GBASE) + 12 + i * 2] = (uint8_t)v[i]; }
        (void)dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(gm[(buf - GBASE) + 12] == 'Q' && gm[(buf - GBASE) + 12 + 12] == 0, "un dato demasiado corto no se toca ni se escribe fuera de el");
    }

    grp("10c · REGISTRY · la PLACA DE RED (DriverDesc, ComponentId) · el fabricante en letras y en numeros");
    {
        dave_policy_t C, H;
        dave_policy_clean_sandbox(&C);
        dave_policy_honey(&H);
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryValueKey");
        uint64_t us = GBASE + 0x140, nm = GBASE + 0x160, buf = GBASE + 0x200, retlen = GBASE + 0x1f0;
        uint64_t args[6] = { 0, us, 2 /* Partial */, buf, 0, retlen };
        uint64_t out = 0;
        dave_deception_ctx_t c = { DAVE_HOOK_REGISTRY, q->id, q->name, args, q->argc, &BOX };
        /* Pone el nombre del valor y el dato VERDADERO en un campo de `cap` bytes · el mismo relleno que siembra dave_reg_seed. */
        #define SETV(name, truth, cap) do {                                                                            \
            size_t _n = strlen(name); uint16_t _ul = (uint16_t)(_n * 2), _um = (uint16_t)(_n * 2 + 2);                  \
            memcpy(gm + (us - GBASE), &_ul, 2); memcpy(gm + (us + 2 - GBASE), &_um, 2);                                 \
            memcpy(gm + (us + 8 - GBASE), &nm, 8); memset(gm + (nm - GBASE), 0, 64);                                    \
            for (size_t _i = 0; _i < _n; ++_i) { uint16_t _w = (uint8_t)(name)[_i];                                     \
                memcpy(gm + (nm - GBASE) + _i * 2, &_w, 2); }                                                           \
            uint32_t _p[3] = { 0, 1 /* REG_SZ */, (cap) };                                                              \
            memset(gm + (buf - GBASE), 0, 12 + (cap)); memcpy(gm + (buf - GBASE), _p, 12);                              \
            for (size_t _i = 0; (truth)[_i]; ++_i) gm[(buf - GBASE) + 12 + _i * 2] = (uint8_t)(truth)[_i];              \
            args[4] = 12 + (cap);                                                                                       \
        } while (0)
        /* Lee el dato del buffer como ASCII (UTF-16 de un byte por caracter). */
        #define GETV(dst, cap) do { size_t _m = 0;                                                                      \
            for (size_t _i = 0; _i + 1 < (size_t)(cap) && _m + 1 < sizeof(dst); _i += 2) {                              \
                if (!gm[(buf - GBASE) + 12 + _i]) break;                                                                \
                (dst)[_m++] = (char)gm[(buf - GBASE) + 12 + _i]; }                                                      \
            (dst)[_m] = 0; } while (0)
        char got[128];

        SETV("DriverDesc", "Red Hat VirtIO Ethernet Adapter", 96);
        (void)dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 96);
        chk(strcmp(got, "Red Hat VirtIO Ethernet Adapter") == 0, "la honey deja ver la placa virtio · un analista real la tiene");
        SETV("DriverDesc", "Red Hat VirtIO Ethernet Adapter", 96);
        uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 96);
        chk(st == DAVE_NT_STATUS_SUCCESS && strcmp(got, "Intel(R) Ethernet Connection (2) I219-V") == 0,
            "la limpia reescribe la descripcion: la integrada de la placa madre de la persona");
        { uint32_t dl; memcpy(&dl, gm + (buf - GBASE) + 8, 4); chk(dl == 96, "y NO cambia DataLength"); }
        /* `Description` es el MISMO dato en NetworkCards · las dos claves tienen que contar lo mismo. */
        SETV("Description", "Red Hat VirtIO Ethernet Adapter", 96);
        (void)dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 96);
        chk(strcmp(got, "Intel(R) Ethernet Connection (2) I219-V") == 0, "NetworkCards cuenta lo mismo que Control\\Class");
        /* El ID de dispositivo PCI · no nombra al hipervisor en letras, lo nombra en numeros (1af4 = Red Hat/virtio). */
        SETV("ComponentId", "PCI\\VEN_1AF4&DEV_1000", 48);
        (void)dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 48);
        chk(strcmp(got, "PCI\\VEN_8086&DEV_15BC") == 0, "la limpia reescribe el ID PCI con el par VEN/DEV de LA MISMA placa que nombra");
        /* La MAC · el OUI de QEMU en los tres primeros bytes es un veredicto, no un indicio. */
        SETV("NetworkAddress", "525400123456", 32);
        (void)dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 32);
        chk(strcmp(got, "7A5C14E0399B") == 0, "la limpia reescribe la MAC · el OUI deja de ser el de QEMU");
        SETV("NetworkAddress", "525400123456", 32);
        (void)dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 32);
        chk(strcmp(got, "525400123456") == 0, "la honey deja ver la MAC de QEMU");
        /* Un `Description` que NO habla de una VM se queda como esta · el filtro es el DATO, no solo el nombre, y
         * `Description` es un nombre de valor comunisimo: transformarlo siempre reescribiria media maquina. */
        SETV("Description", "Intel Management Engine", 96);
        (void)dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        GETV(got, 96);
        chk(strcmp(got, "Intel Management Engine") == 0, "un dato que no nombra una VM no se toca");
        #undef SETV
        #undef GETV
    }

    grp("11 · FILESYSTEM · los drivers de VM desaparecen");
    {
        dave_policy_t C;
        dave_policy_clean_sandbox(&C);
        const dave_nt_entry_t *q = dave_nt_by_name("NtCreateFile");
        chk(q && q->hook == DAVE_HOOK_FILESYS, "NtCreateFile es FILESYS");
        uint64_t oa = GBASE + 0x100;
        uint64_t us = GBASE + 0x140;
        uint64_t nm = GBASE + 0x160;
        memset(gm + (oa - GBASE), 0, 48);
        { uint32_t ln = 48; memcpy(gm + (oa - GBASE), &ln, 4); }
        memcpy(gm + (oa + 0x10 - GBASE), &us, 8);
        { uint16_t ulen = 42; memcpy(gm + (us - GBASE), &ulen, 2);
          uint16_t umax = 44; memcpy(gm + (us + 2 - GBASE), &umax, 2);
          memcpy(gm + (us + 8 - GBASE), &nm, 8); }
        { const char *s = "\\System32\\vmmouse.sys";
          for (int i = 0; s[i]; ++i) { uint16_t w = (uint8_t)s[i];
            memcpy(gm + (nm - GBASE) + i * 2, &w, 2); } }
        uint64_t args[11] = { 0, 0x80100000, oa, 0, 0, 0, 0, 0, 0, 0, 0 };
        uint64_t out = 0;
        dave_deception_ctx_t c = { DAVE_HOOK_FILESYS, q->id, q->name,
                                   args, q->argc, &BOX };
        uint32_t st = dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        chk(st == DAVE_STATUS_OBJECT_NAME_NOT_FOUND,
            "la politica limpia OCULTA vmmouse.sys");
    }

    grp("12 · PEB · BeingDebugged y NtGlobalFlag segun la politica");
    {
        dave_policy_t C, H;
        dave_policy_clean_sandbox(&C);
        dave_policy_honey(&H);
        uint8_t bd = 0xFF; uint32_t ngf = 0xDEAD;
        dave_policy_peb_values(&C, &bd, &ngf);
        chk(bd == 0 && ngf == 0,
            "sandbox-limpio: sin depurador, sin flags de depuracion");
        dave_policy_peb_values(&H, &bd, &ngf);
        chk(bd == 1 && ngf == 0x70,
            "honey: depurado con FLG_HEAP_ENABLE_TAIL_CHECK|FREE_CHECK|VALIDATE");
        dave_policy_peb_values(NULL, &bd, &ngf);
        chk(bd == 0 && ngf == 0,
            "sin politica: proceso normal");
    }

    grp("12b · UN SOLO NUMERO DE PROCESADORES · la politica lo declara, y SystemBasicInformation dice cuenta Y mascara");
    {
        dave_policy_t C, H, O;
        dave_policy_clean_sandbox(&C);
        dave_policy_honey(&H);
        chk(dave_policy_n_processors(&C) == 8 && dave_policy_n_processors(&H) == 1,
            "limpia 8, honey 1 · es lo que la caja pone en PEB, pagina compartida y entorno");
        chk(dave_policy_n_processors(NULL) == 0, "sin politica: 0 · la caja dice su verdad");
        C.ncpu = 6;                                 /* el orquestador pone el de la persona */
        const dave_nt_entry_t *q = dave_nt_by_name("NtQuerySystemInformation");
        uint64_t args[4] = { 0 /*SystemBasicInformation*/, BUF, 64, 0 };
        uint64_t out = 0;
        memset(gm, 0, sizeof(gm));
        gm[(BUF - GBASE) + 56] = 1;
        dave_deception_ctx_t c = { DAVE_HOOK_SYSINFO, q->id, q->name, args, q->argc, &BOX };
        dave_policy_apply(&C, &c, DAVE_NT_STATUS_SUCCESS, &out);
        uint64_t m = 0; memcpy(&m, &gm[(BUF - GBASE) + 48], 8);
        chk(gm[(BUF - GBASE) + 56] == 6 && m == 0x3F, "el funtor usa el numero de la politica · 6 nucleos, mascara 0x3F");
        dave_policy_apply(&H, &c, DAVE_NT_STATUS_SUCCESS, &out);
        memcpy(&m, &gm[(BUF - GBASE) + 48], 8);
        chk(gm[(BUF - GBASE) + 56] == 1 && m == 1, "honey · 1 nucleo, mascara 1");
        /* Compuesta por el operador · la feature fija el numero de la politica */
        int in = -1, dbg = -1;
        for (int i = 0; i < dave_feature_count(); ++i) {
            if (!strcmp(dave_feature_at(i)->key, "normal-machine")) in = i;
            if (!strcmp(dave_feature_at(i)->key, "reveal-debugger")) dbg = i;
        }
        chk(in >= 0 && dbg >= 0, "las features existen");
        dave_policy_from_mask(&O, (1ull << in) | (1ull << dbg));
        chk(dave_policy_n_processors(&O) == 8, "«maquina-normal» compuesta por el operador tambien fija 8");
        chk(dave_policy_ram_bytes(&C) == (16ull << 30) && dave_policy_ram_bytes(&H) == 0 && dave_policy_ram_bytes(NULL) == 0,
            "la limpia declara 16 GiB; la honey y sin politica dicen la RAM de la maquina (0 = la verdad)");
        chk(dave_policy_ram_bytes(&O) == (16ull << 30), "y «maquina-normal» compuesta tambien declara la RAM de un escritorio");
        uint8_t bd = 0; uint32_t ngf = 0;
        dave_policy_peb_values(&O, &bd, &ngf);
        chk(bd == 1 && ngf == 0x70, "y con «con-depurador» el PEB dice lo mismo que ProcessDebugPort (por funtor, no por nombre)");
    }

    grp("13 · TIMING COHERENCE · qpc y uptime no se separan");
    {
        dave_policy_t C;
        dave_policy_clean_sandbox(&C);
        /* Se pone un uptime conocido y se aplica la cadena con nombre
         * KUSER_SHARED_DATA · el funtor debe recalcular qpc. */
        BOX.uptime_100ns = 36000000000ull;  /* 1 hora en 100ns */
        BOX.qpc = 0;
        BOX.qpc_freq = 10000000ull;
        uint64_t out = BOX.uptime_100ns;
        dave_deception_ctx_t ck = { DAVE_HOOK_TIMING, 0, "KUSER_SHARED_DATA",
                                    NULL, 0, &BOX };
        (void)dave_policy_apply(&C, &ck, 0, &out);
        uint64_t expected_qpc = (36000000000ull * 10000000ull) / 10000000ull;
        chk(BOX.qpc == expected_qpc,
            "KUSER: qpc se recalcula desde uptime · 1:1 con freq=10MHz");
        /* Ahora al reves: se pone un qpc conocido y se consulta QPC. */
        BOX.qpc = 72000000000ull;  /* 2 horas */
        BOX.uptime_100ns = 0;
        uint64_t out2 = BOX.qpc;
        dave_deception_ctx_t cq = { DAVE_HOOK_TIMING, 0,
                                    "NtQueryPerformanceCounter",
                                    NULL, 0, &BOX };
        (void)dave_policy_apply(&C, &cq, 0, &out2);
        chk(BOX.uptime_100ns == 72000000000ull,
            "QPC: uptime se recalcula desde qpc · 1:1 con freq=10MHz");
    }

    printf("dave_policy_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}
