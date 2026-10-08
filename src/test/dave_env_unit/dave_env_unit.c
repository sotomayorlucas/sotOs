/*
 * daVE · prueba de host del ENTORNO del ntdll nativo · lo que mide env.c (Wine) en Windows, caso por caso.
 *
 * El blob llega al bloque de entorno por `gs:[0x30]` → TEB+0x60 → PEB+0x20 → ProcessParameters+0x80.  En Linux la base de GS se fija con
 * arch_prctl(ARCH_SET_GS), asi que aqui se arma un TEB, un PEB y un bloque de parametros falsos y el blob corre tal cual, sin la caja.
 * Las tablas son las de env.c: la consulta (76-92), la expansion con el buffer envenenado (250-350: 49 casos), testExpand (175-245),
 * la disposicion de RtlCreateProcessParameters (404-512) y las reglas de poner/borrar (573-717).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MS __attribute__((ms_abi))
typedef struct { uint16_t Length, MaximumLength; uint16_t *Buffer; } US;
extern volatile void *dave_native_imports[];
extern MS int32_t RtlQueryEnvironmentVariable_U(uint16_t *, const US *, US *);
extern MS int32_t RtlQueryEnvironmentVariable(uint16_t *, const uint16_t *, uint64_t, uint16_t *, uint64_t, uint64_t *);
extern MS int32_t RtlExpandEnvironmentStrings_U(void *, const US *, US *, uint32_t *);
extern MS int32_t RtlExpandEnvironmentStrings(uint16_t *, const uint16_t *, uint64_t, uint16_t *, uint64_t, uint64_t *);
extern MS int32_t RtlCreateEnvironment(uint8_t, uint16_t **);
extern MS int32_t RtlSetEnvironmentVariable(uint16_t **, const US *, const US *);
extern MS int32_t RtlSetCurrentEnvironment(uint16_t *, uint16_t **);
extern MS int32_t RtlCreateProcessParameters(void **, const US *, const US *, const US *, const US *, uint16_t *, const US *, const US *, const US *, const US *);
extern MS int32_t RtlDestroyProcessParameters(void *);
extern MS void *RtlNormalizeProcessParams(void *);
extern MS uint64_t RtlSizeHeap(void *, uint32_t, void *);
extern MS void *RtlAllocateHeap(void *, uint32_t, uint64_t);
extern MS uint8_t RtlFreeHeap(void *, uint32_t, void *);
extern MS void LdrInitializeThunk(void *, void *, void *);
extern MS int32_t LdrFindResource_U(void *, const void *, uint32_t, void **);
extern MS int32_t LdrAccessResource(void *, const void *, void **, uint32_t *);
extern MS void *RtlReAllocateHeap(void *, uint32_t, void *, uint64_t);

static MS int32_t host_alloc_vm(void *proc, void **base, uint64_t zb, uint64_t *size, uint32_t type, uint32_t prot)
{
    (void)proc; (void)zb; (void)type; (void)prot;
    void *p = mmap(0, (*size + 4095) & ~4095ull, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return (int32_t)0xC0000017;
    *base = p;
    return 0;
}
static MS int32_t host_free_vm(void *proc, void **base, uint64_t *size, uint32_t type)
{ (void)proc; (void)size; (void)type; munmap(*base, 1u << 16); return 0; }

static int total, bad;
#define CHK(c, ...) do { ++total; if (!(c)) { ++bad; if (bad <= 40) { printf("FALLA · "); printf(__VA_ARGS__); printf("\n"); } } } while (0)

#define S_OK 0
#define S_TOO_SMALL ((int32_t)0xC0000023)
#define S_NOT_FOUND ((int32_t)0xC0000100)
#define S_INVALID   ((int32_t)0xC000000D)

static uint16_t *wide(const char *a)             /* ASCII → UTF-16, en un buffer rotatorio */
{
    static uint16_t ring[16][512]; static int r;
    uint16_t *w = ring[r = (r + 1) & 15];
    size_t i = 0; for (; a[i] && i < 511; ++i) w[i] = (uint8_t)a[i];
    w[i] = 0; return w;
}
static US ustr(const char *a) { US u; u.Buffer = wide(a); u.Length = (uint16_t)(strlen(a) * 2); u.MaximumLength = u.Length + 2; return u; }
static size_t wlen(const uint16_t *w) { size_t n = 0; while (w[n]) ++n; return n; }
static int weq(const uint16_t *w, const char *a) { size_t n = wlen(w); if (n != strlen(a)) return 0; for (size_t i = 0; i < n; ++i) if (w[i] != (uint8_t)a[i]) return 0; return 1; }
static void wdump(const uint16_t *w, char *out) { size_t i = 0; for (; w[i] && i < 60; ++i) out[i] = (w[i] < 128) ? (char)w[i] : '?'; out[i] = 0; }

/* El TEB falso · gs:[0x30] = TEB, TEB+0x60 = PEB, PEB+0x20 = ProcessParameters, +0x80 = Environment, +0x38 = CurrentDirectory. */
static uint8_t *g_teb, *g_peb, *g_params;
static uint16_t g_curdir[16];
/* El bloque ACTUAL · ntdll lo adopta en su monton en la primera asignacion (ver dn_params_adopt), asi que g_params es solo el inicial. */
static uint8_t *P(void) { return *(uint8_t **)(g_peb + 0x20); }
static void fake_process(uint16_t *env)
{
    if (!g_teb) {
        g_teb = mmap(0, 0x3000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        g_peb = g_teb + 0x1000; g_params = g_teb + 0x2000;
        *(uint8_t **)(g_teb + 0x30) = g_teb;
        *(uint8_t **)(g_teb + 0x60) = g_peb;
        *(uint8_t **)(g_peb + 0x20) = g_params;
        const char *cd = "C:\\sotOs\\"; size_t i = 0; for (; cd[i]; ++i) g_curdir[i] = (uint8_t)cd[i]; g_curdir[i] = 0;
        US *c = (US *)(g_params + 0x38); c->Buffer = g_curdir; c->Length = (uint16_t)(i * 2); c->MaximumLength = 520;
        if (syscall(SYS_arch_prctl, 0x1001 /*ARCH_SET_GS*/, g_teb) != 0) { perror("arch_prctl"); exit(2); }
    }
    *(uint16_t **)(P() + 0x80) = env;
}
static uint16_t *make_env(const char *const *vars)   /* "a=b", ... → bloque (cada llamada, el suyo) */
{
    static uint16_t ring[4][4096]; static int r;
    uint16_t *blk = ring[r = (r + 1) & 3]; size_t o = 0;
    for (int i = 0; vars[i]; ++i) { for (const char *p = vars[i]; *p; ++p) blk[o++] = (uint8_t)*p; blk[o++] = 0; }
    blk[o++] = 0; return blk;
}

#include <setjmp.h>
/* NtContinue falso · LdrInitializeThunk no vuelve: continua el CONTEXT que le dieron.  Aqui se anota cual y se vuelve por longjmp. */
static jmp_buf g_cont; static void *g_cont_ctx;
static MS int32_t host_continue(void *ctx, uint8_t alert) { (void)alert; g_cont_ctx = ctx; longjmp(g_cont, 1); }

int main(void)
{
    dave_native_imports[0] = (void *)host_alloc_vm;
    dave_native_imports[1] = (void *)host_free_vm;
    dave_native_imports[4] = (void *)host_continue;   /* DN_IMP_Continue · el orden es el de module.c */

    /* ── la adopcion del bloque de parametros · env.c:515-544 ────────────────────────────────────────────────────────────────────────
     * ANTES de cualquier otra llamada: el bloque inicial (fuera del monton) lleva ImagePathName dentro y el entorno detras, y la primera
     * asignacion tiene que dejar PEB->ProcessParameters en un bloque del monton con las cadenas trasladadas y el entorno aparte. */
    {
        static const char *const first_env[] = { "a=1", "bb=22", 0 };
        uint16_t *e0 = make_env(first_env); fake_process(e0);
        uint8_t *p0 = g_params; US *img = (US *)(p0 + 0x60);
        const char *im = "C:\\x.exe"; size_t n = strlen(im); uint16_t *w = (uint16_t *)(p0 + 0x410);
        for (size_t k = 0; k < n; ++k) w[k] = (uint8_t)im[k];
        w[n] = 0;
        img->Buffer = w; img->Length = (uint16_t)(n * 2); img->MaximumLength = (uint16_t)(n * 2 + 2);
        size_t eo = (0x410 + n * 2 + 2 + 7) & ~(size_t)7; size_t eb; { const uint16_t *q = e0; while (*q) { while (*q) ++q; ++q; } eb = (size_t)(q - e0 + 1) * 2; }
        memcpy(p0 + eo, e0, eb); *(uint16_t **)(p0 + 0x80) = (uint16_t *)(p0 + eo); *(uint64_t *)(p0 + 0x3F0) = eb;
        *(uint32_t *)(p0 + 0) = (uint32_t)(eo + eb); *(uint32_t *)(p0 + 4) = (uint32_t)(eo + eb);
        CHK(P() == p0 && RtlSizeHeap(0, 0, p0) == (uint64_t)-1, "antes de entrar el bloque es el inicial y no es del monton");
        int fake_ctx = 0; g_cont_ctx = 0;
        if (setjmp(g_cont) == 0) LdrInitializeThunk(&fake_ctx, 0, 0);
        CHK(g_cont_ctx == &fake_ctx, "LdrInitializeThunk termina en NtContinue con el CONTEXT que recibio");
        uint8_t *p1 = P();
        CHK(p1 != p0, "y adopto: PEB->ProcessParameters cambio");
        CHK(RtlSizeHeap(0, 0, p1) == eo && *(uint32_t *)(p1 + 0) == eo && *(uint32_t *)(p1 + 4) == eo, "el nuevo es del monton y Size == AllocationSize == HeapSize == donde empezaba el entorno (%lu)", (unsigned long)eo);
        US *im1 = (US *)(p1 + 0x60);
        CHK((uint8_t *)im1->Buffer == p1 + 0x410 && im1->Length == n * 2 && weq(im1->Buffer, im), "ImagePathName se traslado al bloque nuevo con su contenido");
        CHK(((US *)(p1 + 0x38))->Buffer == g_curdir, "el directorio actual, que vivia fuera, no se toca");
        uint16_t *e1 = *(uint16_t **)(p1 + 0x80);
        CHK(e1 != (uint16_t *)(p0 + eo) && ((uint8_t *)e1 < p1 || (uint8_t *)e1 >= p1 + eo), "el entorno es un bloque APARTE");
        CHK(RtlSizeHeap(0, 0, e1) == eb && *(uint64_t *)(p1 + 0x3F0) == eb && memcmp(e1, e0, eb) == 0, "del monton, con EnvironmentSize == HeapSize y el mismo contenido");
        { uint16_t vb[4]; US a = ustr("bb"), b = { 0, sizeof(vb), vb };
          CHK(RtlQueryEnvironmentVariable_U(0, &a, &b) == S_OK && weq(vb, "22"), "y se consulta por el proceso"); }
        if (setjmp(g_cont) == 0) LdrInitializeThunk(&fake_ctx, 0, 0);
        CHK(P() == p1, "una segunda entrada no vuelve a adoptar");
    }

    /* ── K2 · recursos · LdrFindResource_U sobre la kernel32 escenificada (y limpiada) ──────────────────────────────────────────
     * LDR_RESOURCE_INFO.Language es de 32 BITS: kernelbase escribe 4 bytes y la mitad alta es lo que haya en su pila.  Se prueba
     * con 0x06 en la mitad alta (lo que traia winedetect.exe), y de paso que el recurso de version es el de Microsoft. */
    {
        FILE *f = fopen("build/dave-windlls/kernel32.dll", "rb");
        if (!f) printf("  (sin build/dave-windlls/kernel32.dll · grupo de recursos SKIP)\n");
        else {
            static uint8_t file[4 << 20]; size_t n = fread(file, 1, sizeof(file), f); fclose(f);
            uint32_t pe; memcpy(&pe, file + 0x3c, 4);
            uint16_t ns, so; memcpy(&ns, file + pe + 6, 2); memcpy(&so, file + pe + 20, 2);
            uint32_t soi; memcpy(&soi, file + pe + 24 + 56, 4);
            uint32_t hdrs; memcpy(&hdrs, file + pe + 24 + 60, 4);
            uint8_t *img = mmap(0, soi, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            memcpy(img, file, hdrs < n ? hdrs : n);
            for (unsigned i = 0; i < ns; ++i) {
                const uint8_t *sh = file + pe + 24 + so + i * 40; uint32_t vs, va, rs, ro;
                memcpy(&vs, sh + 8, 4); memcpy(&va, sh + 12, 4); memcpy(&rs, sh + 16, 4); memcpy(&ro, sh + 20, 4);
                if (rs && ro + rs <= n) memcpy(img + va, file + ro, rs < vs || !vs ? rs : vs);
            }
            uint8_t info[24]; memset(info, 0x06, sizeof(info));          /* basura en TODO, y despues los campos */
            uint64_t ty = 16, nm = 1; uint32_t lang = 0;
            memcpy(info, &ty, 8); memcpy(info + 8, &nm, 8); memcpy(info + 16, &lang, 4);   /* bytes 20..23 quedan 0x06 */
            void *entry = 0;
            CHK(LdrFindResource_U(img, info, 3, &entry) == 0 && entry, "RT_VERSION se encuentra aunque la mitad alta del idioma sea basura");
            void *data = 0; uint32_t dsz = 0;
            CHK(entry && LdrAccessResource(img, entry, &data, &dsz) == 0 && data && dsz > 64, "y LdrAccessResource da sus datos");
            int msft = 0; static const char M[] = "Microsoft Corporation";
            for (uint32_t i = 0; data && i + 2 * (sizeof(M) - 1) <= dsz; i += 2) {
                unsigned k = 0; while (k < sizeof(M) - 1 && ((uint8_t *)data)[i + 2 * k] == (uint8_t)M[k] && !((uint8_t *)data)[i + 2 * k + 1]) ++k;
                if (k == sizeof(M) - 1) { msft = 1; break; }
            }
            CHK(msft, "y el recurso de version dice Microsoft Corporation (K2: tools/dave-dewine.py)");
            munmap(img, soi);
        }
    }

    /* ── la consulta · env.c:76-92 (small_env: "foo=toto", "fooo=tutu", "f=", "g=<200 a>", "sr=an=ouo", "=oOH=III", "nul=") ──────── */
    char longa[205]; memset(longa, 'a', 200); longa[200] = 0;
    char gvar[216]; snprintf(gvar, sizeof(gvar), "g=%s", longa);
    const char *small[] = { "foo=toto", "fo=titi", "fooo=tutu", "sr=an=ouo", gvar, "=oOH=III", "nul=", 0 };   /* el small_env de env.c:46-55 */
    uint16_t *small_env = make_env(small);
    fake_process(make_env((const char *const[]){ "PATH=C:\\windows", 0 }));
    struct { const char *var; int len; int32_t status; const char *val; int32_t alt; } Q[] = {
        {"foo", 256, S_OK, "toto", 0}, {"FoO", 256, S_OK, "toto", 0}, {"foo=", 256, S_NOT_FOUND, 0, 0}, {"foo ", 256, S_NOT_FOUND, 0, 0},
        {"foo", 1, S_TOO_SMALL, "toto", 0}, {"foo", 3, S_TOO_SMALL, "toto", 0}, {"foo", 4, S_OK, "toto", S_TOO_SMALL}, {"foo", 5, S_OK, "toto", 0},
        {"fooo", 256, S_OK, "tutu", 0}, {"f", 256, S_NOT_FOUND, 0, 0}, {"g", 256, S_OK, longa, 0}, {"sr=an", 256, S_OK, "ouo", S_NOT_FOUND},
        {"sr", 256, S_OK, "an=ouo", 0}, {"=oOH", 256, S_OK, "III", 0}, {"", 256, S_NOT_FOUND, 0, 0}, {"nul", 256, S_OK, "", 0} };
    for (unsigned i = 0; i < sizeof(Q) / sizeof(Q[0]); ++i) {
        uint16_t bv[257]; US name = ustr(Q[i].var), value; value.Buffer = bv; value.Length = 0; value.MaximumLength = (uint16_t)(Q[i].len * 2);
        bv[Q[i].len] = '@';
        int32_t st = RtlQueryEnvironmentVariable_U(small_env, &name, &value);
        CHK(st == Q[i].status || (Q[i].alt && st == Q[i].alt), "[%u] `%s`: esperaba %x, dio %x", i, Q[i].var, Q[i].status, st);
        if (st == Q[i].status && st == S_OK) {
            CHK(value.Length == strlen(Q[i].val) * 2 && weq(bv, Q[i].val), "[%u] `%s`: valor", i, Q[i].var);
            CHK(bv[Q[i].len] == '@', "[%u] `%s`/%d: escribio de mas", i, Q[i].var, Q[i].len);
        } else if (st == Q[i].status && st == S_TOO_SMALL) {
            CHK(value.Length == strlen(Q[i].val) * 2, "[%u] `%s`: el largo que hace falta", i, Q[i].var);
        }
        /* y la forma sin _U */
        uint64_t rl = 0;
        bv[Q[i].len] = '@';
        st = RtlQueryEnvironmentVariable(small_env, name.Buffer, strlen(Q[i].var), bv, Q[i].len, &rl);
        CHK(st == Q[i].status || (Q[i].alt && st == Q[i].alt), "[%u] `%s` (sin _U): esperaba %x, dio %x", i, Q[i].var, Q[i].status, st);
        if (st == Q[i].status && st == S_OK) {
            CHK(rl == strlen(Q[i].val) && memcmp(bv, wide(Q[i].val), rl * 2) == 0, "[%u] `%s` (sin _U): largo %lu y valor", i, Q[i].var, (unsigned long)rl);
            CHK(bv[Q[i].len] == '@', "[%u] `%s`/%d (sin _U): escribio de mas", i, Q[i].var, Q[i].len);
        } else if (st == Q[i].status && st == S_TOO_SMALL) {
            CHK(rl == strlen(Q[i].val) + 1, "[%u] `%s` (sin _U): el largo que hace falta CON el cero (%lu)", i, Q[i].var, (unsigned long)rl);
        }
    }

    /* ── testExpand · env.c:175-245 ──────────────────────────────────────────────────────────────────────────────────────────────── */
    struct { const char *src, *dst; } E[] = { {"hello%foo%world", "hellototoworld"}, {"hello%=oOH%world", "helloIIIworld"}, {"hello%foo", "hello%foo"}, {"hello%bar%world", "hello%bar%world"} };
    for (unsigned i = 0; i < 4; ++i) {
        US src = ustr(E[i].src), dst; uint16_t buf[256]; uint32_t ul = 0;
        dst.Length = 0; dst.MaximumLength = 0; dst.Buffer = 0;
        CHK(RtlExpandEnvironmentStrings_U(small_env, &src, &dst, &ul) == S_TOO_SMALL && ul == strlen(E[i].dst) * 2 + 2, "`%s`: sin buffer, TOO_SMALL y el largo con el cero (%u)", E[i].src, ul);
        dst.Length = 0; dst.MaximumLength = sizeof(buf); dst.Buffer = buf;
        CHK(RtlExpandEnvironmentStrings_U(small_env, &src, &dst, &ul) == S_OK && ul == (uint32_t)dst.Length + 2 && weq(buf, E[i].dst), "`%s` → `%s`", E[i].src, E[i].dst);
        dst.Length = 0; dst.MaximumLength = 16; dst.Buffer = buf; buf[8] = '-';
        CHK(RtlExpandEnvironmentStrings_U(small_env, &src, &dst, &ul) == S_TOO_SMALL && ul == strlen(E[i].dst) * 2 + 2 && buf[8] == '-', "`%s` con 8: TOO_SMALL, el largo, y no escribe de mas", E[i].src);
    }

    /* ── la expansion con el buffer envenenado · env.c:250-350, los 49 casos ─────────────────────────────────────────────────────── */
    { US nm = ustr("TVAR"), vl = ustr("WINE");
      CHK(RtlSetEnvironmentVariable(0, &nm, &vl) == S_OK, "TVAR=WINE en el entorno del proceso"); }
    struct { const char *in, *out; int cnt, exp; } T[] = {
        {"Long long value","abcdefghijklmnopqrstuv",0,16},{"Long long value","abcdefghijklmnopqrstuv",1,16},{"Long long value","Lbcdefghijklmnopqrstuv",2,16},
        {"Long long value","Locdefghijklmnopqrstuv",3,16},{"Long long value","Long long valuopqrstuv",15,16},{"Long long value","Long long value",16,16},
        {"Long long value","Long long value",17,16},{"%TVAR% long long","abcdefghijklmnopqrstuv",0,15},{"%TVAR% long long","",1,15},{"%TVAR% long long","",2,15},
        {"%TVAR% long long","",4,15},{"%TVAR% long long","WINE",5,15},{"%TVAR% long long","WINE fghijklmnopqrstuv",6,15},{"%TVAR% long long","WINE lghijklmnopqrstuv",7,15},
        {"%TVAR% long long","WINE long long",15,15},{"%TVAR% long long","WINE long long",16,15},{"%TVAR%%TVAR% long","",4,14},{"%TVAR%%TVAR% long","WINE",5,14},
        {"%TVAR%%TVAR% long","WINE",6,14},{"%TVAR%%TVAR% long","WINE",8,14},{"%TVAR%%TVAR% long","WINEWINE",9,14},{"%TVAR%%TVAR% long","WINEWINE jklmnopqrstuv",10,14},
        {"%TVAR%%TVAR% long","WINEWINE long",14,14},{"%TVAR%%TVAR% long","WINEWINE long",15,14},{"%TVAR% %TVAR% long","WINE",5,15},{"%TVAR% %TVAR% long","WINE ",6,15},
        {"%TVAR% %TVAR% long","WINE ",8,15},{"%TVAR% %TVAR% long","WINE ",9,15},{"%TVAR% %TVAR% long","WINE WINE",10,15},{"%TVAR% %TVAR% long","WINE WINE klmnopqrstuv",11,15},
        {"%TVAR% %TVAR% long","WINE WINE llmnopqrstuv",12,15},{"%TVAR% %TVAR% long","WINE WINE lonnopqrstuv",14,15},{"%TVAR% %TVAR% long","WINE WINE long",15,15},
        {"%TVAR% %TVAR% long","WINE WINE long",16,15},{"%TVAR2% long long","abcdefghijklmnopqrstuv",1,18},{"%TVAR2% long long","%bcdefghijklmnopqrstuv",2,18},
        {"%TVAR2% long long","%TVdefghijklmnopqrstuv",4,18},{"%TVAR2% long long","%TVAR2ghijklmnopqrstuv",7,18},{"%TVAR2% long long","%TVAR2%hijklmnopqrstuv",8,18},
        {"%TVAR2% long long","%TVAR2% ijklmnopqrstuv",9,18},{"%TVAR2% long long","%TVAR2% ljklmnopqrstuv",10,18},{"%TVAR2% long long","%TVAR2% long long",18,18},
        {"%TVAR2% long long","%TVAR2% long long",19,18},{"%TVAR long long","abcdefghijklmnopqrstuv",1,16},{"%TVAR long long","%bcdefghijklmnopqrstuv",2,16},
        {"%TVAR long long","%Tcdefghijklmnopqrstuv",3,16},{"%TVAR long long","%TVAR long lonopqrstuv",15,16},{"%TVAR long long","%TVAR long long",16,16},
        {"%TVAR long long","%TVAR long long",17,16} };
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); ++i) {
        uint16_t buf[64]; uint64_t out = 0; char d[64];
        int32_t want = T[i].cnt >= T[i].exp ? S_OK : S_TOO_SMALL;
        memcpy(buf, wide("abcdefghijklmnopqrstuv"), 23 * 2);
        int32_t st = RtlExpandEnvironmentStrings(0, wide(T[i].in), strlen(T[i].in), buf, T[i].cnt, &out);
        wdump(buf, d);
        CHK(out == (uint64_t)T[i].exp && st == want && weq(buf, T[i].out), "caso %u `%s` cap %d: dio `%s` (largo %lu, st %x), esperaba `%s` (%d)", i, T[i].in, T[i].cnt, d, (unsigned long)out, st, T[i].out, T[i].exp);
        US src = ustr(T[i].in), dst; uint32_t o32 = 0;
        src.MaximumLength = src.Length;
        dst.Length = (uint16_t)(T[i].cnt * 2); dst.MaximumLength = dst.Length; dst.Buffer = buf;
        memcpy(buf, wide("abcdefghijklmnopqrstuv"), 23 * 2);
        st = RtlExpandEnvironmentStrings_U(0, &src, &dst, &o32);
        wdump(buf, d);
        CHK(o32 / 2 == (uint32_t)T[i].exp && st == want && weq(buf, T[i].out), "caso %u (_U) `%s` cap %d: dio `%s` (largo %u, st %x), esperaba `%s`", i, T[i].in, T[i].cnt, d, o32 / 2, st, T[i].out);
    }
    { US nm = ustr("TVAR"); CHK(RtlSetEnvironmentVariable(0, &nm, 0) == S_OK, "y se borra TVAR"); }

    /* ── poner y borrar · env.c:669-717 ──────────────────────────────────────────────────────────────────────────────────────────── */
    {
        uint16_t *env = 0;
        CHK(RtlCreateEnvironment(0, &env) == S_OK && env && env[0] == 0, "un entorno vacio");
        #define SETV(n, v) ({ US a = ustr(n), b = ustr((v) ? (v) : ""); RtlSetEnvironmentVariable(&env, &a, (v) ? &b : 0); })
        #define QRY(n, want) do { uint16_t vb[9]; US a = ustr(n), b = { 0, sizeof(vb), vb }; int32_t qs = RtlQueryEnvironmentVariable_U(env, &a, &b); \
            if (want) CHK(qs == S_OK && weq(vb, want), "`%s` = `%s`", n, want); else CHK(qs == S_NOT_FOUND, "`%s` no esta", n); } while (0)
        CHK(SETV("cat", "dog") == S_OK, "cat=dog"); QRY("cat", "dog");
        CHK(SETV("cat", "horse") == S_OK, "cat=horse"); QRY("cat", "horse");
        CHK(SETV("cat", (const char *)0) == S_OK, "borrar cat"); QRY("cat", (const char *)0);
        CHK(SETV("cat", (const char *)0) == S_OK, "borrar lo que no esta es EXITO");
        CHK(SETV("foo", "meouw") == S_OK, "foo=meouw"); QRY("foo", "meouw");
        CHK(SETV("fOo", (const char *)0) == S_OK, "borrar sin distinguir mayusculas"); QRY("foo", (const char *)0);
        CHK(SETV("horse", (const char *)0) == S_OK, "borrar un nombre que nunca estuvo");
        CHK(SETV("me=too", "also") == S_INVALID, "un `=` en medio del nombre es INVALID_PARAMETER");
        CHK(SETV("me", "too=also") == S_OK, "un `=` en el valor vale"); QRY("me", "too=also");
        CHK(SETV("=too", "also") == S_OK, "un `=` al PRINCIPIO del nombre vale"); QRY("=too", "also");
        CHK(SETV("=", "also") == S_OK, "y el nombre `=` tambien"); QRY("=", "also");
        QRY("", (const char *)0);
        #undef SETV
        #undef QRY
    }

    /* ── el entorno actual y su tamaño · env.c:573-643 ───────────────────────────────────────────────────────────────────────────── */
    {
        uint16_t *env = 0, *old, *prev;
        CHK(RtlCreateEnvironment(0, &env) == S_OK, "otro entorno vacio");
        { US a = ustr("testenv1"), b = ustr("heis"); CHK(RtlSetEnvironmentVariable(0, &a, &b) == S_OK, "testenv1=heis en el del proceso"); }
        { US a = ustr("testenv2"), b = ustr("dyo"); CHK(RtlSetEnvironmentVariable(0, &a, &b) == S_OK, "testenv2=dyo"); }
        { US a = ustr("testenv1"), b = ustr("unus"); CHK(RtlSetEnvironmentVariable(&env, &a, &b) == S_OK, "testenv1=unus en el otro"); }
        { US a = ustr("testenv3"), b = ustr("tres"); CHK(RtlSetEnvironmentVariable(&env, &a, &b) == S_OK, "testenv3=tres"); }
        old = *(uint16_t **)(P() + 0x80);
        uint64_t *envsize = (uint64_t *)(P() + 0x3F0);
        size_t oldlen = 0; { const uint16_t *e = old; while (*e) { while (*e) ++e; ++e; } oldlen = (size_t)(e - old + 1) * 2; }
        CHK(*envsize == oldlen, "EnvironmentSize del proceso es el largo del bloque (%lu/%lu)", (unsigned long)*envsize, (unsigned long)oldlen);
        CHK(RtlSizeHeap(0, 0, old) == oldlen, "y el bloque del proceso (ya reconstruido) mide EXACTO lo que contiene");
        CHK(RtlSetCurrentEnvironment(env, &prev) == S_OK && prev == old, "se cambia el entorno actual y vuelve el anterior");
        CHK(*(uint16_t **)(P() + 0x80) == env && *envsize == RtlSizeHeap(0, 0, env), "el nuevo esta puesto y EnvironmentSize es su tamaño de monton");
        { uint16_t vb[9]; US a = ustr("testenv1"), b = { 0, sizeof(vb), vb };
          CHK(RtlQueryEnvironmentVariable_U(0, &a, &b) == S_OK && weq(vb, "unus"), "y se lee por el proceso: unus"); }
        { uint16_t vb[9]; US a = ustr("testenv2"), b = { 0, sizeof(vb), vb };
          CHK(RtlQueryEnvironmentVariable_U(0, &a, &b) == S_NOT_FOUND, "testenv2 no esta en este"); }
        env = RtlReAllocateHeap(0, 0, env, RtlSizeHeap(0, 0, env) + 120);
        CHK(RtlSetCurrentEnvironment(env, &prev) == S_OK && *envsize == RtlSizeHeap(0, 0, env), "reasignado mas grande: EnvironmentSize sigue al monton");
        CHK(RtlSetCurrentEnvironment(old, 0) == S_OK && *envsize == oldlen, "vuelve el viejo con su tamaño");
        size_t size = (size_t)*envsize;
        { US a = ustr("testenv1"); CHK(RtlSetEnvironmentVariable(0, &a, 0) == S_OK, "borrar testenv1 del proceso"); }
        { US a = ustr("testenv2"); CHK(RtlSetEnvironmentVariable(0, &a, 0) == S_OK, "y testenv2"); }
        uint16_t *now = *(uint16_t **)(P() + 0x80);
        size_t nowlen = 0; { const uint16_t *e = now; while (*e) { while (*e) ++e; ++e; } nowlen = (size_t)(e - now + 1) * 2; }
        CHK(now == old && *envsize == size && RtlSizeHeap(0, 0, now) == size && size > nowlen, "borrar deja el MISMO bloque con el mismo tamaño y menos contenido (%lu > %lu)", (unsigned long)size, (unsigned long)nowlen);
    }

    /* ── RtlCreateProcessParameters · env.c:404-512 ──────────────────────────────────────────────────────────────────────────────── */
    {
        void *pp = 0; US image = ustr("c:\\foo.exe");
        CHK(RtlCreateProcessParameters(&pp, &image, 0, 0, 0, 0, 0, 0, 0, 0) == S_OK && pp, "con solo la imagen");
        uint8_t *p = pp;
        uint32_t maxl = *(uint32_t *)p, len = *(uint32_t *)(p + 4), flags = *(uint32_t *)(p + 8);
        uint64_t size = RtlSizeHeap(0, 0, pp);
        CHK(maxl == len && len < size && flags == 0, "AllocationSize == Size (%x) < bloque (%lu), Flags 0", len, (unsigned long)size);
        US *cd = (US *)(p + 0x38), *dll = (US *)(p + 0x50), *img = (US *)(p + 0x60), *cmd = (US *)(p + 0x70), *tit = (US *)(p + 0xB0), *dsk = (US *)(p + 0xC0), *sh = (US *)(p + 0xD0), *rt = (US *)(p + 0xE0);
        CHK(cd->MaximumLength == 520 && cd->Length == 18 && (uint64_t)cd->Buffer == 0x410 && weq((uint16_t *)(p + 0x410), "C:\\sotOs\\"), "el directorio actual: el del proceso, 520 reservados, en 0x410");
        uint64_t pos = 0x410 + 520;
        CHK(dll->MaximumLength == 0 && dll->Buffer == 0, "DllPath nulo");
        pos = (pos + 7) & ~7ull;
        CHK(img->Length == 20 && img->MaximumLength == 22 && (uint64_t)img->Buffer == pos && weq((uint16_t *)(p + pos), "c:\\foo.exe"), "ImagePathName alineada a 8 (%lx/%lx)", (unsigned long)(uint64_t)img->Buffer, (unsigned long)pos);
        pos = (pos + 22 + 7) & ~7ull;
        CHK(cmd->Length == 20 && (uint64_t)cmd->Buffer == pos, "CommandLine = la imagen, a continuacion");
        pos = (pos + 22 + 7) & ~7ull;
        CHK(tit->Length == 0 && tit->MaximumLength == 2 && (uint64_t)tit->Buffer == pos, "WindowTitle vacio (MaximumLength 2)");
        pos = (pos + 2 + 7) & ~7ull;
        CHK(dsk->Length == 0 && dsk->MaximumLength == 2 && (uint64_t)dsk->Buffer == pos, "Desktop vacio");
        pos = (pos + 2 + 7) & ~7ull;
        CHK(sh->MaximumLength == 2 && (uint64_t)sh->Buffer == pos, "ShellInfo vacio");
        pos += 2;
        CHK(rt->MaximumLength == 0 && rt->Buffer == 0, "RuntimeInfo nulo");
        pos = (pos + 3) & ~3ull;
        CHK(pos == len, "Size es el final de las cadenas alineado a 4 (%lx/%x)", (unsigned long)pos, len);
        uint16_t *envp = *(uint16_t **)(p + 0x80);
        CHK((uint8_t *)envp == p + len, "el entorno empieza en Size");
        size_t el = 0; { const uint16_t *e = envp; while (*e) { while (*e) ++e; ++e; } el = (size_t)(e - envp + 1) * 2; }
        CHK(((len + el + 7) & ~7ull) == size && *(uint64_t *)(p + 0x3F0) == size - len, "el bloque mide Size + entorno (a 8) y EnvironmentSize es el resto");
        RtlNormalizeProcessParams(pp);
        CHK((*(uint32_t *)(p + 8) & 1) && img->Buffer == (uint16_t *)(p + ((0x410 + 520 + 7) & ~7ull)) && weq(img->Buffer, "c:\\foo.exe"), "normalizado: los desplazamientos pasan a punteros");
        RtlDestroyProcessParameters(pp);

        /* con todo dado · dummy_dir tiene 520 de MaximumLength y 6 caracteres */
        uint16_t dummy_env[] = { 'a','=','b',0,'c','=','d',0,0 };
        US d = ustr("dummy1"), dd = ustr("dummy2"); dd.MaximumLength = 520;
        CHK(RtlCreateProcessParameters(&pp, &image, &d, &dd, &d, dummy_env, &d, &d, &d, &d) == S_OK, "con todos los campos");
        p = pp;
        cd = (US *)(p + 0x38); dll = (US *)(p + 0x50); rt = (US *)(p + 0xE0);
        CHK(cd->Length == 12 && cd->MaximumLength == 520 && weq((uint16_t *)(p + 0x410), "dummy2"), "el directorio dado, sin barra añadida, con 520 reservados");
        CHK(dll->Length == 12 && dll->MaximumLength == 14, "DllPath dado: largo + cero");
        CHK(rt->Length == 12 && rt->MaximumLength == 14, "RuntimeInfo dado");
        envp = *(uint16_t **)(p + 0x80);
        CHK(memcmp(envp, dummy_env, sizeof(dummy_env)) == 0, "el entorno dado, copiado dentro del bloque");
        RtlDestroyProcessParameters(pp);
    }

    printf("dave_env_unit · %d comprobaciones · %d fallos\n", total, bad);
    return bad ? 1 : 0;
}
