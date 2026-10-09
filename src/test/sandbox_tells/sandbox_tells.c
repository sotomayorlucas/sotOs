/*
 * sotOs · detector de HUELLAS DE SANDBOX · fixture sin libc.
 *
 * Corre DENTRO de una sotBox y hace las comprobaciones que hace un binario
 * evasivo antes de decidir si se ejecuta o se apaga.  Cuenta "tells": cada
 * respuesta del sistema que lo delata como entorno de analisis.
 *
 * Por que existe, y por que no es escenografia de demo:
 *
 *   El oraculo de gVisor mide COMPATIBILIDAD — que sotOs conteste lo mismo que
 *   Linux en 624 casos.  No mide COHERENCIA: que las respuestas no se
 *   contradigan ENTRE SI.  Un sistema puede pasar los 624 y aun asi decir
 *   "tengo 16 GiB" en un archivo y "tengo 2 GiB" en otro.  Eso es invisible
 *   para el oraculo y obvio para cualquiera que cruce las dos fuentes.
 *
 *   Medido: cinco corridas completas en verde mientras /proc/meminfo tenia
 *   CUATRO implementaciones con DOS valores distintos.  Este binario es la
 *   prueba de regresion que faltaba para el objetivo 3.
 *
 * Cada comprobacion imprime PASS o TELL y una razon.  El veredicto final es el
 * numero de tells: cero significa que las respuestas cierran entre si.
 *
 * Sin libc, sin PT_INTERP, sin reubicaciones.  Build:
 *   gcc -no-pie -nostdlib -static -Wl,--build-id=none -O2 \
 *       -o sandbox_tells.bin sandbox_tells.c && strip sandbox_tells.bin
 */

typedef unsigned long  u64;
typedef long           s64;
typedef unsigned int   u32;

static inline s64 sc0(s64 n)
{ s64 r; __asm__ volatile("syscall":"=a"(r):"a"(n):"rcx","r11","memory"); return r; }
static inline s64 sc1(s64 n, s64 a1)
{ s64 r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a1):"rcx","r11","memory"); return r; }
static inline s64 sc2(s64 n, s64 a1, s64 a2)
{ s64 r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a1),"S"(a2):"rcx","r11","memory"); return r; }
static inline s64 sc3(s64 n, s64 a1, s64 a2, s64 a3)
{ s64 r; register s64 rdx __asm__("rdx")=a3;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a1),"S"(a2),"r"(rdx):"rcx","r11","memory"); return r; }
static inline s64 sc4(s64 n, s64 a1, s64 a2, s64 a3, s64 a4)
{ s64 r; register s64 rdx __asm__("rdx")=a3; register s64 r10 __asm__("r10")=a4;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a1),"S"(a2),"r"(rdx),"r"(r10):"rcx","r11","memory"); return r; }
static inline s64 sc6(s64 n, s64 a1, s64 a2, s64 a3, s64 a4, s64 a5, s64 a6)
{ s64 r; register s64 rdx __asm__("rdx")=a3; register s64 r10 __asm__("r10")=a4;
  register s64 r8 __asm__("r8")=a5; register s64 r9 __asm__("r9")=a6;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a1),"S"(a2),"r"(rdx),"r"(r10),"r"(r8),"r"(r9)
                   :"rcx","r11","memory"); return r; }

#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_mmap 9
#define SYS_mprotect 10
#define SYS_pipe 22
#define SYS_sched_getaffinity 204
#define SYS_clock_gettime 228
#define SYS_clock_nanosleep 230
#define SYS_exit_group 231
#define SYS_newfstatat 262
#define SYS_sysinfo 99
#define SYS_fork 57
#define SYS_getpid 39
#define SYS_uname 63
#define SYS_getppid 110
#define SYS_getuid 102
#define SYS_geteuid 107
#define SYS_getpgrp 111
#define SYS_getpgid 121
#define SYS_getsid 124
#define SYS_wait4 61
#define SYS_setpgid 109

struct timespec64 { s64 sec, nsec; };

/* ── salida minima ──────────────────────────────────────────────────────── */
static void out(const char *s) { s64 n=0; while (s[n]) n++; (void)sc3(SYS_write,1,(s64)s,n); }
static void outn(u64 v)
{
    char b[24]; int i = 23; b[i--] = 0;
    if (!v) b[i--] = '0';
    while (v) { b[i--] = (char)('0' + (v % 10)); v /= 10; }
    out(&b[i+1]);
}

static void outs(s64 v) { if (v < 0) { out("-"); outn((u64)(-v)); } else outn((u64)v); }

/* ── presentacion ────────────────────────────────────────────────────────
 *
 * SOLO ASCII, y el color como unico adorno.
 *
 * La primera version usaba box-drawing (╔═╗║) y ✓/✗ porque sotshell los usa y
 * en el SERIAL se ven perfectos.  Mirando una captura del framebuffer —que es
 * lo que ve el publico— no aparecen: la fuente de la consola grafica no tiene
 * esos glifos y los come.  El color SI se renderiza, el video inverso no.
 *
 * Se encontro mirando los pixeles, no el log.  Misma leccion que el resto:
 * verificar en la superficie que importa y no en la comoda.
 *
 * La sangria tiene en cuenta que la consola grafica antepone "guest:N " a cada
 * linea del invitado · ~9 columnas que no estan en el serial. */
#define C_RST   "\033[0m"
#define C_BOLD  "\033[1m"
#define C_DIM   "\033[2m"
#define C_GRN   "\033[32m"
#define C_RED   "\033[31m"
#define C_INV   "\033[7m"

static int g_tells = 0;
static int g_checks = 0;

/* Nombre a ancho fijo · una columna que no baila se lee de un vistazo desde
 * tres metros, que es la distancia real de un stand. */
static void padname(const char *name)
{
    int n = 0;
    out(name);
    while (name[n]) n++;
    for (int i = n; i < 20; ++i) out(" ");
}
static void pass_(const char *name)
{
    g_checks++;
    out("  " C_GRN "[ OK ]" C_RST "  ");
    padname(name);
    out("\n");
}
static void tell_(const char *name, const char *why)
{
    g_tells++; g_checks++;
    out("  " C_RED C_BOLD "[TELL]" C_RST "  ");
    padname(name);
    out(C_RED C_BOLD);
    out(why);
    out(C_RST "\n");
}

/* ── utilidades ─────────────────────────────────────────────────────────── */
static s64 slurp(const char *path, char *buf, s64 cap)
{
    s64 fd = sc3(SYS_open, (s64)path, 0 /*O_RDONLY*/, 0);
    if (fd < 0) return fd;
    s64 n = sc3(SYS_read, fd, (s64)buf, cap - 1);
    (void)sc1(SYS_close, fd);
    if (n < 0) return n;
    buf[n] = 0;
    return n;
}
static int starts(const char *s, const char *p)
{ while (*p) { if (*s++ != *p++) return 0; } return 1; }
static const char *find(const char *h, const char *n)
{
    for (; *h; ++h) { const char *a=h,*b=n; while (*b && *a==*b) {a++;b++;} if (!*b) return h; }
    return 0;
}
/* Primer entero decimal a partir de `s`. */
static u64 num_after(const char *s)
{
    while (*s && (*s < '0' || *s > '9')) s++;
    u64 v = 0; while (*s >= '0' && *s <= '9') { v = v*10 + (u64)(*s - '0'); s++; }
    return v;
}
static u64 now_ms(void)
{
    struct timespec64 ts = {0,0};
    (void)sc2(SYS_clock_gettime, 1 /*CLOCK_MONOTONIC*/, (s64)&ts);
    return (u64)ts.sec * 1000u + (u64)(ts.nsec / 1000000);
}

static char buf[8192];

/* A _start se SALTA, no se lo llama, asi que RSP queda 16-alineado — y gcc
 * genera codigo asumiendo lo contrario (que un `call` ya empujo 8 bytes).  La
 * primera instruccion SSE sobre el stack falla.  Este stub alinea y llama de
 * verdad, que es lo unico que gcc necesita para que sus supuestos valgan. */
__asm__(".globl _start\n"
        "_start:\n"
        "  xorq %rbp, %rbp\n"
        "  andq $-16, %rsp\n"
        "  call tells_main\n"
        "  hlt\n");

void tells_main(void);
void tells_main(void)
{
    out("\n" C_BOLD
        "  +---------------------------------------------------------+\n"
        "  |  SANDBOX-TELLS - lo que un binario evasivo pregunta     |\n"
        "  |  un Linux real da 0. cada tell es una razon para irse.  |\n"
        "  +---------------------------------------------------------+"
        C_RST "\n\n");

    /* T1 · DORMIR TIENE QUE TARDAR.
     * La comprobacion anti-sandbox mas vieja que hay: pedir dos segundos y
     * mirar si el reloj avanzo.  Un sandbox que acelera el tiempo para no
     * esperar al malware se delata en una linea. */
    {
        u64 t0 = now_ms();
        struct timespec64 req = { 2, 0 };
        (void)sc4(SYS_clock_nanosleep, 1 /*CLOCK_MONOTONIC*/, 0, (s64)&req, 0);
        u64 dt = now_ms() - t0;
        if (dt < 1500) { tell_("sleep-real", "sleep(2s) devolvio antes de 1.5s"); }
        else pass_("sleep-real");
    }

    /* T2 · DOS FUENTES PARA LA MISMA RAM.
     * /proc/meminfo y sysinfo(2) describen el mismo hecho.  Si no coinciden,
     * al menos una esta inventada — y un runtime que dimensione su heap
     * cruzando las dos toma una decision sobre un sistema que no existe. */
    u64 meminfo_total = 0, meminfo_free = 0;
    {
        if (slurp("/proc/meminfo", buf, sizeof(buf)) > 0) {
            const char *t = find(buf, "MemTotal:");
            const char *f = find(buf, "MemFree:");
            if (t) meminfo_total = num_after(t + 9);
            if (f) meminfo_free  = num_after(f + 8);
        }
        /* struct sysinfo: uptime[0], loads[1..3], totalram[4], freeram[5], ...
         * Estaba leyendo si[2] — loads[1] — y comparando el load average
         * contra MemTotal.  Lo encontro correr el detector contra el HOST
         * Linux real: un host tiene que dar CERO tells, y daba tres. */
        u64 si[24]; for (int i=0;i<24;i++) si[i]=0;
        u64 si_total_kb = 0;
        if (sc1(SYS_sysinfo, (s64)si) == 0) si_total_kb = si[4] / 1024;  /* totalram */

        if (!meminfo_total)      tell_("meminfo-existe", "/proc/meminfo sin MemTotal");
        else if (!si_total_kb)   tell_("sysinfo-existe", "sysinfo(2) sin totalram");
        else {
            u64 a = meminfo_total, b = si_total_kb;
            u64 d = (a > b) ? (a - b) : (b - a);
            if (d * 20 > a) tell_("ram-coherente", "/proc/meminfo y sysinfo(2) difieren >5%");
            else pass_("ram-coherente");
        }
    }

    /* T3 · NINGUN LINUX TIENE TODA LA RAM LIBRE.
     * MemFree == MemTotal es imposible en un sistema arrancado: el kernel
     * mismo ocupa memoria.  Es un valor "verdadero" segun quien lo calcula y
     * una mentira como hecho. */
    if (meminfo_total) {
        if (meminfo_free >= meminfo_total) tell_("memfree-plausible", "MemFree == MemTotal");
        else pass_("memfree-plausible");
    }

    /* T4 · SUPERFICIE cgroup v2.
     * Lo que un runtime container-aware (JVM, Node, .NET) lee para
     * dimensionarse.  Ausente = "no estoy en contenedor" y el heap se calcula
     * contra la RAM fisica; presente pero incoherente es peor, porque lo
     * obedece. */
    {
        /* cgroup.controllers y NO memory.max: el cgroup RAIZ de un host no
         * tiene memory.max —la raiz no lleva limites— asi que exigirlo
         * declaraba sandbox a cualquier Linux sin contenedor.  Otro bug que
         * solo se ve corriendo el detector contra un host de verdad. */
        static const char *need[] = { "/proc/cgroups", "/proc/self/cgroup",
                                      "/proc/self/mountinfo",
                                      "/sys/fs/cgroup/cgroup.controllers", 0 };
        int missing = 0;
        for (int i = 0; need[i]; ++i)
            if (slurp(need[i], buf, sizeof(buf)) <= 0) {
                missing++; out("          falta: "); out(need[i]); out("\n");
            }
        if (missing) tell_("cgroup-v2-presente", "faltan archivos que un runtime lee");
        else pass_("cgroup-v2-presente");
    }

    /* T5 · EL NODO DE cgroup TIENE QUE COINCIDIR CON DONDE ESTA MONTADO.
     * /proc/self/cgroup dice "0::<path>" y mountinfo dice con que raiz esta
     * montado cgroup2.  Si difieren, el runtime busca memory.max en un
     * subdirectorio que no existe y cae al camino de "sin contenedor" — o sea
     * que el archivo puede estar perfecto y no servir para nada. */
    {
        char cg[256]; cg[0] = 0;
        if (slurp("/proc/self/cgroup", cg, sizeof(cg)) > 0) {
            char path[192]; int n = 0;
            const char *p = cg;
            if (starts(p, "0::")) {
                p += 3;
                while (*p && *p != '\n' && n < (int)sizeof(path)-1) path[n++] = *p++;
            }
            path[n] = 0;
            if (!n) tell_("cgroup-path", "/proc/self/cgroup no es una linea 0::<path> de v2");
            else if (slurp("/proc/self/mountinfo", buf, sizeof(buf)) > 0) {
                const char *m = find(buf, " - cgroup2 ");
                if (!m) tell_("cgroup-montado", "mountinfo no menciona cgroup2");
                else {
                    /* La RAIZ del montaje es el campo 4 de esa linea.  En un
                     * host es "/"; en un contenedor sin namespace de cgroup es
                     * el nodo del contenedor.  La regla correcta no es
                     * igualdad sino PREFIJO: lo que no puede pasar es que el
                     * runtime busque memory.max bajo una raiz que no contiene
                     * su propio nodo.
                     *
                     * Comparar el path entero declaraba sandbox a cualquier
                     * host — tercer bug encontrado corriendolo contra Linux. */
                    const char *ls = m;
                    while (ls > buf && ls[-1] != '\n') ls--;   /* inicio de linea */
                    const char *f = ls; int fld = 1;
                    while (*f && *f != '\n' && fld < 4) { if (*f == ' ') fld++; f++; }
                    char root[192]; int rn = 0;
                    while (*f && *f != ' ' && *f != '\n' && rn < (int)sizeof(root)-1) root[rn++] = *f++;
                    root[rn] = 0;
                    if (rn && (starts(path, root) || (rn == 1 && root[0] == '/')))
                        pass_("cgroup-coherente");
                    else
                        tell_("cgroup-coherente", "la raiz de cgroup2 no contiene el nodo de /proc/self/cgroup");
                }
            } else tell_("cgroup-coherente", "no se pudo leer mountinfo");
        } else tell_("cgroup-path", "no se pudo leer /proc/self/cgroup");
    }

    /* T6 · AFINIDAD PLAUSIBLE Y COHERENTE CON /sys.
     * Una mascara de 1 CPU no es en si una huella —hay maquinas de un core—
     * pero SI lo es que contradiga a /sys/devices/system/cpu/online.  Y una
     * mascara vacia, o un ENOSYS, apagan a Go y a la JVM. */
    {
        u64 mask = 0;
        s64 r = sc3(SYS_sched_getaffinity, 0, 8, (s64)&mask);
        if (r < 0)        tell_("affinity", "sched_getaffinity fallo");
        else if (!mask)   tell_("affinity", "mascara de CPUs vacia");
        else {
            int bits = 0; for (int i = 0; i < 64; ++i) if (mask & (1ull<<i)) bits++;
            char on[64]; on[0]=0;
            u64 online = 1;
            if (slurp("/sys/devices/system/cpu/online", on, sizeof(on)) > 0) {
                /* "0" -> 1 cpu; "0-3" -> 4 */
                const char *d = find(on, "-");
                online = d ? (num_after(d+1) + 1) : 1;
            }
            if ((u64)bits != online) tell_("affinity-coherente", "la mascara no coincide con cpu/online");
            else pass_("affinity-coherente");
        }
    }

    /* T7 · UNA PAGINA PROT_NONE NO SE LEE.
     * Se comprueba SIN señales: se le pide al kernel que lea de ahi
     * (write a un pipe).  Tiene que contestar EFAULT.  Una pagina de guarda
     * que se puede leer no es una pagina de guarda — y se detecta sin morir. */
    {
        s64 p = sc6(SYS_mmap, 0, 4096, 3 /*RW*/, 0x22 /*PRIVATE|ANON*/, -1, 0);
        if (p < 0) tell_("protnone", "mmap fallo");
        else {
            *(volatile char *)p = 1;
            if (sc3(SYS_mprotect, p, 4096, 0) != 0) tell_("protnone", "mprotect(PROT_NONE) fallo");
            else {
                int fds[2] = {-1,-1};
                if (sc1(SYS_pipe, (s64)fds) == 0) {
                    s64 w = sc3(SYS_write, fds[1], p, 1);
                    if (w != -14 /*EFAULT*/) tell_("protnone", "el kernel leyo una pagina PROT_NONE");
                    else pass_("protnone");
                    (void)sc1(SYS_close, fds[0]); (void)sc1(SYS_close, fds[1]);
                } else tell_("protnone", "pipe fallo");
            }
        }
    }

    /* T8 · W^X · UNA PAGINA DE DATOS NO SE EJECUTA.
     * Se escribe `mov eax,42; ret` en una pagina SIN PROT_EXEC y se salta ahi
     * DESDE UN HIJO, para que la muerte esperada no se lleve al detector.  El
     * padre mira como murio: SIGSEGV es lo correcto, salir con 42 significa
     * que W^X no existe.
     *
     * No es un detalle de test: si toda pagina es ejecutable, un buffer de
     * datos con bytes del atacante es codigo. */
    {
        s64 p = sc6(SYS_mmap, 0, 4096, 3 /*RW, sin EXEC*/, 0x22, -1, 0);
        if (p < 0) tell_("w-xor-x", "mmap fallo");
        else {
            unsigned char *c = (unsigned char *)p;
            c[0]=0xb8; c[1]=42; c[2]=0; c[3]=0; c[4]=0; c[5]=0xc3;  /* mov eax,42 ; ret */
            s64 pid = sc1(SYS_fork, 0);
            if (pid == 0) {
                int (*fn)(void) = (int (*)(void))p;
                int v = fn();                      /* si esto vuelve, no hay NX */
                sc1(SYS_exit_group, v);            /* sale con 42 */
            } else if (pid > 0) {
                int st = 0;
                s64 wr = sc4(SYS_wait4, pid, (s64)&st, 0, 0);
                int sig = st & 0x7f;
                if (wr == pid && sig == 11 /*SIGSEGV*/) pass_("w-xor-x");
                else if (wr != pid) {
                    /* wait4 fallo o devolvio otro hijo: no se supo como murio, que NO es lo mismo que «no hay NX» */
                    tell_("w-xor-x", "wait4 del hijo no devolvio al hijo");
                    out("          fork="); outs(pid); out(" wait4="); outs(wr); out(" status="); outn((u64)st); out("\n");
                } else {
                    tell_("w-xor-x", "se ejecuto codigo en una pagina sin PROT_EXEC");
                    out("          fork="); outs(pid); out(" wait4="); outs(wr); out(" status="); outn((u64)st); out("\n");
                }
            } else tell_("w-xor-x", "fork fallo");
        }
    }

    /* T9 · UN CAMINO LARGO NO PUEDE TENER EXITO EN SILENCIO.
     * Si el kernel trunca un camino demasiado largo, el stat responde sobre
     * OTRO archivo — y responde que si.  Exito sobre un archivo que no se
     * pidio es peor que cualquier errno. */
    {
        static char longp[1600];
        int n = 0;
        longp[n++] = '/';
        for (int i = 0; i < 160; ++i) {
            const char *seg = "nope_dir/";
            for (int k = 0; seg[k]; ++k) longp[n++] = seg[k];
        }
        longp[n] = 0;
        char stbuf[160];
        s64 r = sc4(SYS_newfstatat, -100 /*AT_FDCWD*/, (s64)longp, (s64)stbuf, 0);
        if (r == 0) tell_("camino-truncado", "stat de un camino inexistente de 1.4 KB dio EXITO");
        else pass_("camino-truncado");
    }

    /* ── LOS NUMEROS DE PROCESO · pid, grupo y sesion hablan el mismo espacio ──
     *
     * `getpid()` da el pid que el guest ve, y `getpgrp()`, `getpgid(pid)` y `getsid(pid)` tienen que contestar en ESE MISMO espacio: pasarle a getpgid
     * el pid que acabamos de recibir de getpid() es lo primero que haria cualquier libreria de control de trabajos.  Un sistema con dos contadores
     * (el que se muestra y el del gestor de procesos) contestaba ESRCH a getpgid(getpid()) y devolvia en getsid(0) un numero que ningun otro
     * syscall conocia.  Todo esto es igualdad entre dos puertas al mismo hecho, y en un Linux real se cumple siempre. */
    {
        s64 pid  = sc0(SYS_getpid);
        s64 pg   = sc0(SYS_getpgrp);
        s64 pgp  = sc1(SYS_getpgid, pid);
        s64 sid0 = sc1(SYS_getsid, 0);
        s64 sidp = sc1(SYS_getsid, pid);
        if (pid <= 0)                   tell_("pid-grupo", "getpid() no devuelve un pid");
        else if (pg <= 0 || pgp != pg)  tell_("pid-grupo", "getpgid(getpid()) no coincide con getpgrp()");
        else if (sid0 <= 0 || sidp != sid0) tell_("pid-grupo", "getsid(0) no coincide con getsid(getpid())");
        else pass_("pid-grupo");
        if (pid <= 0 || pg <= 0 || pgp != pg || sid0 <= 0 || sidp != sid0) {
            /* el valor de cada puerta, para saber CUAL de las dos miente */
            out("          pid="); outs(pid); out(" getpgrp="); outs(pg); out(" getpgid(pid)="); outs(pgp);
            out(" getsid(0)="); outs(sid0); out(" getsid(pid)="); outs(sidp); out("\n");
        }
        /* y un pid que no existe (mayor que cualquier pid_max) es ESRCH, no el pid de quien pregunta */
        if (sc1(SYS_getsid, 0x7ffffff0) != -3 || sc1(SYS_getpgid, 0x7ffffff0) != -3)
            tell_("pid-inexistente", "getsid/getpgid de un pid que no existe no dan ESRCH");
        else pass_("pid-inexistente");
    }

    /* ── LOS GRUPOS DE PROCESOS · setpgid dice que no, y un grupo sobrevive a su lider ──
     *
     * Dos cosas que un Linux real hace siempre y que se median mal:
     *   · `setpgid(0, N)` con N que no es ningun grupo de la sesion es EPERM.  Se contestaba 0 (exito): basta UNA llamada para notarlo.
     *     Se prueba en un HIJO, que no es lider de sesion (a un lider le daria EPERM por otra razon y la prueba pasaria sola).
     *   · el pgid de un grupo cuyo lider ya murio (y fue cosechado) sigue siendo el pid de ese lider.  Se contestaba un numero que el
     *     lider nunca tuvo.  El nieto espera a que el padre COSECHE al lider antes de preguntar: un zombi todavia esta en la tabla.
     * El nieto manda lo que midio por un pipe; el padre lo lee. */
    {
        int res[2], go[2];
        if (sc1(SYS_pipe, (s64)res) == 0 && sc1(SYS_pipe, (s64)go) == 0) {
            s64 c = sc1(SYS_fork, 0);
            if (c == 0) {                                         /* el futuro lider */
                s64 m[6];
                m[0] = sc2(SYS_setpgid, 0, 0x7ffffff0);           /* grupo inexistente → -EPERM (-1) */
                m[1] = sc2(SYS_setpgid, 0, 0);                    /* funda su grupo → 0 */
                m[2] = sc0(SYS_getpid);                           /* su pid, ANTES del fork: el nieto lo hereda en memoria */
                s64 g = sc1(SYS_fork, 0);
                if (g == 0) {                                     /* el nieto, en el grupo del lider */
                    char b1;
                    (void)sc3(SYS_read, go[0], (s64)&b1, 1);      /* el padre ya lo cosecho */
                    m[3] = sc0(SYS_getpgrp);
                    m[4] = sc1(SYS_getpgid, 0);
                    m[5] = 1;
                    (void)sc3(SYS_write, res[1], (s64)m, sizeof m);
                    sc1(SYS_exit_group, 0);
                }
                sc1(SYS_exit_group, 0);                           /* el lider muere enseguida */
            }
            s64 m[6] = { 0, 0, 0, 0, 0, 0 };
            if (c > 0) {
                int st = 0;
                (void)sc4(SYS_wait4, c, (s64)&st, 0, 0);          /* cosechado: ya no esta ni como zombi */
                (void)sc1(SYS_close, res[1]);
                char one = 1;
                (void)sc3(SYS_write, go[1], (s64)&one, 1);
                s64 got = 0, n;
                while (got < (s64)sizeof m && (n = sc3(SYS_read, res[0], (s64)m + got, sizeof m - got)) > 0) got += n;
                if (got != (s64)sizeof m) m[5] = 0;
            }
            (void)sc1(SYS_close, res[0]); (void)sc1(SYS_close, go[0]); (void)sc1(SYS_close, go[1]);
            if (!m[5])              tell_("setpgid-inexistente", "el nieto no informo (no corrio o murio)");
            else if (m[0] != -1)    tell_("setpgid-inexistente", "setpgid(0, N) con N inexistente no dio EPERM");
            else pass_("setpgid-inexistente");
            if (!m[5])              tell_("pgid-lider-muerto", "el nieto no informo");
            else if (m[1] != 0 || m[3] != m[2] || m[4] != m[2])
                                    tell_("pgid-lider-muerto", "el pgid de un grupo con el lider cosechado no es el pid del lider");
            else pass_("pgid-lider-muerto");
            if (m[5] && (m[0] != -1 || m[1] != 0 || m[3] != m[2] || m[4] != m[2])) {
                out("          setpgid(0,N)="); outs(m[0]); out(" setpgid(0,0)="); outs(m[1]); out(" lider="); outs(m[2]);
                out(" getpgrp="); outs(m[3]); out(" getpgid(0)="); outs(m[4]); out("\n");
            }
        }
    }

    /* ── LA IDENTIDAD DEL NUCLEO · uname contra /proc ─────────────────────────
     *
     * `uname(2)` y /proc/sys/kernel/{osrelease,hostname} y /proc/version son el mismo hecho leido por tres puertas: en un Linux real coinciden SIEMPRE, y
     * un sistema que arma cada una con su propia constante es de los delatores mas baratos que hay (`uname -r` dice una version y `/proc/version`
     * otra).  Y el ppid y el uid que el proceso declara por syscall tienen que ser los que /proc/self imprime. */
    {
        struct { char f[6][65]; } un;
        for (int i = 0; i < (int)sizeof(un); ++i) ((char *)&un)[i] = 0;
        s64 r = sc1(SYS_uname, (s64)&un);
        if (r != 0) {
            tell_("uname-release", "uname(2) falla");
        } else {
            char tmp[256]; s64 n;
            n = slurp("/proc/sys/kernel/osrelease", tmp, sizeof(tmp));
            while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == ' ')) tmp[--n] = 0;
            int i = 0; while (un.f[2][i] && tmp[i] == un.f[2][i]) ++i;
            if (n <= 0)                          tell_("uname-release", "/proc/sys/kernel/osrelease no se puede leer");
            else if (un.f[2][i] || tmp[i])       tell_("uname-release", "uname(2) y /proc/sys/kernel/osrelease dicen versiones DISTINTAS");
            else {
                char want[96]; int w = 0;
                const char *pre = "Linux version "; while (*pre) want[w++] = *pre++;
                for (int k = 0; un.f[2][k] && w < 90; ++k) want[w++] = un.f[2][k];
                want[w] = 0;
                if (slurp("/proc/version", buf, sizeof(buf)) <= 0 || !starts(buf, want))
                    tell_("uname-release", "/proc/version no empieza por «Linux version <release de uname>»");
                else pass_("uname-release");
            }
            n = slurp("/proc/sys/kernel/hostname", tmp, sizeof(tmp));
            while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == ' ')) tmp[--n] = 0;
            i = 0; while (un.f[1][i] && tmp[i] == un.f[1][i]) ++i;
            if (n <= 0)                          tell_("uname-nodename", "/proc/sys/kernel/hostname no se puede leer");
            else if (un.f[1][i] || tmp[i]) {
                tell_("uname-nodename", "uname(2) y /proc/sys/kernel/hostname dicen nombres DISTINTOS");
                out("          uname="); out(un.f[1]); out(" /proc="); out(tmp); out("\n");
            }
            else pass_("uname-nodename");
        }
        /* ppid y uid por syscall contra lo que /proc/self dice */
        {
            s64 pp = sc0(SYS_getppid), uid = sc0(SYS_getuid), euid = sc0(SYS_geteuid);
            s64 st_pp = -1;
            if (slurp("/proc/self/stat", buf, sizeof(buf)) > 0) {
                const char *p = buf, *close = 0;
                for (; *p; ++p) if (*p == ')') close = p;
                if (close && close[1] == ' ' && close[2] && close[3] == ' ') st_pp = (s64)num_after(close + 3);
            }
            if (st_pp < 0)              tell_("ppid-coherente", "/proc/self/stat no tiene el formato de Linux");
            else if (st_pp != pp)       tell_("ppid-coherente", "getppid() y el ppid de /proc/self/stat son DISTINTOS");
            else pass_("ppid-coherente");
            s64 st_uid = -1, st_euid = -1;
            if (slurp("/proc/self/status", buf, sizeof(buf)) > 0) {
                const char *u = find(buf, "\nUid:");
                if (u) { u += 5; st_uid = (s64)num_after(u); while (*u == '\t' || *u == ' ') u++; while (*u >= '0' && *u <= '9') u++; st_euid = (s64)num_after(u); }
            }
            if (st_uid < 0)             tell_("uid-coherente", "/proc/self/status no trae una linea Uid:");
            else if (st_uid != uid || st_euid != euid) {
                tell_("uid-coherente", "getuid()/geteuid() y la linea Uid: de /proc/self/status son DISTINTOS");
                out("          getuid="); outs(uid); out(" geteuid="); outs(euid); out(" status.Uid="); outs(st_uid); out(" status.euid="); outs(st_euid); out("\n");
            }
            else pass_("uid-coherente");
        }
    }

    /* ── EL PROCESADOR · CPUID contra /proc/cpuinfo ──────────────────────
     *
     * La marca que devuelve CPUID (hojas 0x80000002..4) es EXACTAMENTE lo que
     * Linux copia en la linea `model name` de /proc/cpuinfo: son el mismo
     * hecho leido por dos puertas.  Si no coinciden, el archivo esta
     * inventado y el hardware es otro — que es lo que pasaba cuando el
     * kernel ocultaba el hipervisor pero dejaba pasar el modelo del
     * ANFITRION: cpuinfo decia un Xeon Gold y CPUID, el procesador de la
     * maquina de la demo.  Una comparacion y se cae el relato.
     *
     * Es la clase de incoherencia que este binario existe para ver y el
     * oraculo de compatibilidad no puede: los dos lados pasan por separado. */
    {
        char brand[49];
        for (int l = 0; l < 3; l++) {
            u32 a = 0x80000002u + (u32)l, b, c = 0, d;
            __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
            u32 r[4] = { a, b, c, d };
            for (int i = 0; i < 4; i++)
                for (int k = 0; k < 4; k++)
                    brand[l * 16 + i * 4 + k] = (char)(r[i] >> (k * 8));
        }
        brand[48] = 0;
        /* La marca viene con relleno de espacios en algunos modelos; se recorta por los dos lados antes de comparar. */
        char *bp = brand;
        while (*bp == ' ') bp++;
        { int n = 0; while (bp[n]) n++; while (n > 0 && bp[n - 1] == ' ') bp[--n] = 0; }

        if (slurp("/proc/cpuinfo", buf, sizeof(buf)) <= 0) {
            tell_("cpu-modelo", "/proc/cpuinfo no se puede leer");
        } else {
            char *m = 0;
            for (char *q = buf; *q; ++q)
                if (q[0] == 'm' && q[1] == 'o' && q[2] == 'd' && q[3] == 'e' && q[4] == 'l' &&
                    q[5] == ' ' && q[6] == 'n' && q[7] == 'a' && q[8] == 'm' && q[9] == 'e') { m = q + 10; break; }
            while (m && (*m == '\t' || *m == ' ' || *m == ':')) m++;
            if (!m) {
                tell_("cpu-modelo", "/proc/cpuinfo no trae una linea `model name`");
            } else {
                int i = 0;
                while (bp[i] && m[i] == bp[i]) i++;
                if (bp[i] == 0 && (m[i] == '\n' || m[i] == 0))
                    pass_("cpu-modelo");
                else
                    tell_("cpu-modelo", "CPUID y /proc/cpuinfo dicen procesadores DISTINTOS");
            }
        }
    }

    out("\n");
    /* Sin borde derecho, a proposito: el ancho de la linea depende del
     * numero de tells y del de comprobaciones, asi que un borde a la derecha
     * exige aritmetica de relleno que se desalinea en cuanto uno de los dos
     * pasa de un digito.  Con reglas arriba y abajo queda enmarcado igual y no
     * se puede romper. */
    {
        const char *col = (g_tells == 0) ? (C_GRN C_BOLD) : (C_RED C_BOLD);
        out("  "); out(col);
        out("=========================================================\n");
        out("     ");
        outn((u64)g_tells);
        out(" TELLS   de ");
        outn((u64)g_checks);
        out(" comprobaciones\n     ");
        if (g_tells == 0) out("mismo veredicto que un Linux real\n");
        else              out("ESTO SE DETECTA COMO SANDBOX\n");
        out("  =========================================================");
        out(C_RST "\n\n");
    }
    sc1(SYS_exit_group, g_tells);
}
