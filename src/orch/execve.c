/*
 * sotOs · LUCAS L3b · execve() implementation.
 *
 * Replaces the calling sotBox's process image with a new ELF.  Same
 * TCB / CSpace / pid identity · fresh vspace, fresh stack, fresh
 * registers.  On success, does NOT return to the caller (the
 * old instructions no longer exist).  On failure, returns -errno
 * to the caller.
 *
 * For L3b, path resolution is limited: only /bin/busybox and /bin/sh
 * are recognised, both mapping to orch's embedded busybox-static.bin.
 * Other paths return -ENOENT.
 */

#include <lucas/hw_identity.h>
#include "deferred_launch.h"
#include <orch/sotbox.h>
#include <orch/pipe.h>
#include <orch/proto.h>        /* Spec B · ANOMALY_EV_EXEC */
#include <sotabi/proto.h>      /* sotctl-native arc · SOTABI_OP_* (the native CLI launcher) */
#include <orch/dpkg_pkgdb.h>  /* Debian-persona package set + `dpkg -l` matching */
#include <lucas/persona_session.h> /* 2nd-persona · persona-aware apt/apk facades */
#include <lucas/syscalls.h>
#include <lucas/anomaly.h>    /* Spec B · anomaly_forward_sync / apply_reply_tier */
#include <lucas/shellhook.h>   /* PR 10 · execve argv shell-hook rewrite */
#include <lucas/vfs.h>         /* P1b · vfs_resolve for #! maintainer-script exec */
#include <sotos/random.h>
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <sel4/sel4.h>
#include <sel4utils/api.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <cpio/cpio.h>
#include <sotfs/binstore.h>    /* SP2-migración · binstore_lookup/read for busybox re-exec */
/* GENERADO desde src/test/personas/*.manifest en tiempo de compilacion ·
 * ver scripts/gen-persona-packages.sh y src/lucas/CMakeLists.txt. */
#include <lucas/persona_packages.h>

extern char _cpio_archive[];
extern char _cpio_archive_end[];

/* From lucas static library. */
extern int  create_client_vspace(lucas_state_t *st);
extern int  lucas_stack_setup(lucas_state_t *st, const char *const argv[],
                               const char *const envp[]);
extern bool lucas_elf_validate(const void *elf_bytes, size_t size);
extern uintptr_t lucas_elf_image_end(const void *elf_bytes, size_t elf_size);
extern int  lucas_elf_load_into_client(lucas_state_t *st, const void *elf_bytes,
                                        size_t elf_size);
extern uint64_t lucas_elf_entry(const void *elf_bytes);
extern int  lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                         char *buf, size_t buf_size);
extern int  lucas_elf_reload_data(lucas_state_t *st,
                                   const void *elf_bytes, size_t elf_size);
/* WINE-M1 · dynamic-aware loader (PT_INTERP → ld-musl at a PIE base).  Used by
 * the spawn path; execve's full-reload now uses it too so a dynamic PIE target
 * (e.g. wineserver) is loaded WITH its interpreter instead of jumping into an
 * unrelocated entry.  For dynamic binaries it OVERRIDES st->entry_point (→ the
 * ld-musl entry) and st->brk_base (→ above the high load bases). */
extern int  lucas_elf_load_program(lucas_state_t *st, const void *elf_bytes,
                                    unsigned long elf_size);
/* WINE-M1 · true iff the ELF carries a PT_INTERP (needs ld-musl).  Selects the
 * dynamic loader for wineserver while leaving the no-interp wine-preloader on
 * the original static path (which must NOT touch st->is_dynamic). */
extern bool lucas_elf_is_dynamic(const void *elf_bytes);

/* LUCAS_EXEC_ARGV_MAX / _ENVP_MAX viven en state.h (4096 / 256, la UNICA definicion).  Aca quedaba una copia vieja
 * de 16 / 64 que, al venir despues del include, GANABA (el warning "redefined" en cada build): `which` con 17
 * nombres o un `ls *.c` sobre 17 archivos daban "Argument list too long" (medido en la sesion de pentest). */
#define LUCAS_EXEC_PATH_MAX  256

/* Read one 64-bit pointer value from the client's vspace at client_vaddr.
 * Uses the same dup_and_map pattern as lucas_copy_cstr_from_client.
 * Returns 0 on success, -1 on EFAULT. */
static int read_client_ptr(lucas_state_t *st, uintptr_t client_vaddr,
                            uint64_t *out_ptr) {
    uintptr_t page_base  = client_vaddr & ~0xFFFUL;
    size_t    off        = (size_t)(client_vaddr - page_base);

    /* Pointer must not straddle a page boundary (char** entries are 8-byte
     * aligned by the ABI; if they do straddle we return EFAULT). */
    if (off + 8 > 4096) {
        printf("[execve] read_client_ptr: pointer straddles page boundary at 0x%lx\n",
               (unsigned long)client_vaddr);
        return -1;
    }

    seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
    if (!frame) {
        printf("[execve] read_client_ptr: no frame at 0x%lx\n",
               (unsigned long)page_base);
        return -1;
    }
    void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                         frame, seL4_PageBits);
    if (!local) {
        printf("[execve] read_client_ptr: dup_and_map failed\n");
        return -1;
    }
    memcpy(out_ptr, (const uint8_t *)local + off, 8);
    sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    return 0;
}

/* Read a NUL-terminated char* array (char **) from client vspace.
 * array_vaddr is the client-side pointer to the first element (char *).
 * Copies each string into string_pool, fills out_argv with local pointers,
 * sets out_argv[n] = NULL, returns the count n on success, -1 on error. */
static int read_cstr_array_from_client(lucas_state_t *st,
                                        uintptr_t array_vaddr,
                                        char *string_pool, size_t pool_size,
                                        const char *out_argv[], int max_count) {
    size_t pool_used = 0;
    int n = 0;

    for (int i = 0; i < max_count; ++i) {
        /* Read the i-th pointer (char *) from the array. */
        uint64_t ptr_val = 0;
        if (read_client_ptr(st, array_vaddr + (uintptr_t)(i * 8), &ptr_val) < 0)
            return -1;

        if (ptr_val == 0) {
            /* NULL terminator of the array. */
            out_argv[n] = NULL;
            return n;
        }

        /* Copy the string at ptr_val into the pool. */
        if (pool_used >= pool_size - 1) {
            printf("[execve] read_cstr_array: pool exhausted at entry %d\n", i);
            return -2;   /* no entra · E2BIG, no EFAULT */
        }
        char *dst = string_pool + pool_used;
        int slen = lucas_copy_cstr_from_client(st, (uintptr_t)ptr_val,
                                                dst, pool_size - pool_used);
        /* Una cadena que llena lo que queda del pool no se pudo copiar
         * ENTERA: es falta de lugar, no un puntero invalido. */
        if (slen >= 0 && (size_t)slen >= pool_size - pool_used - 1) return -2;
        if (slen < 0) {
            printf("[execve] read_cstr_array: copy_cstr failed at entry %d\n", i);
            return -1;
        }
        out_argv[n] = dst;
        pool_used += (size_t)slen + 1;
        ++n;
    }

    /* Exceeded max_count. */
    printf("[execve] read_cstr_array: exceeded max_count=%d\n", max_count);
    return -2;   /* no entra · E2BIG */
}

/* Resolve a path to an ELF image in orch's embedded CPIO archive.
 *
 * L3b-T6: all common busybox applet paths in /bin and /usr/bin map to
 * busybox-static.bin.  Busybox dispatches to the correct applet via argv[0].
 * The list below covers what busybox sh uses for the pipeline demo. */
static bool path_is_busybox_applet(const char *path) {
    /* busybox-static is the single multi-call binary; EVERY executable under
     * the standard bin dirs resolves to it (it dispatches to the right applet
     * via argv[0]). A broad prefix match (vs the old hardcoded strcmp list)
     * means bare recon commands — `uname`/`id`/`whoami`/`ps`/`hostname`/… — work
     * over the canary shell the moment a /bin/<applet> stub exists in the VFS.
     * If a path names a non-applet, busybox itself prints "applet not found"
     * (realistic), so the broad match is safe. The static-VFS PATH-search only
     * resolves stubs that actually exist, so non-stub names never reach here. */
    return strncmp(path, "/bin/", 5)      == 0 ||
           strncmp(path, "/usr/bin/", 9)  == 0 ||
           strncmp(path, "/sbin/", 6)     == 0 ||
           strncmp(path, "/usr/sbin/", 10) == 0;
}

/* apk-fs Phase 3 · read an ELF at an absolute path through the VFS mount table.
 * resolve_path's final fallback (after binstore + busybox-applet miss) so a
 * binary WRITTEN into the per-session sotfs upper this session — apk's
 * /usr/bin/<pkg> — becomes executable.  vfs_resolve longest-prefix-routes all of /usr
 * to the session-gated /usr union (upper→sysroot→static); we stat the size,
 * stage it, and read it whole.  lucas_set_current_caller(st) is REQUIRED so the
 * union's upper layer is visible to st->cow_session (Phase-2 visibility gate) —
 * the operator (cow_session 0) never resolves a session's upper binary (I1).
 * Returns staged bytes or NULL (caller proceeds to its applet/ENOENT handling). */
extern void lucas_set_current_caller(lucas_state_t *st);
/* A binary larger than this is bounced to a heavy (256 MiB) arena · the 32 MiB
 * regular arena can't hold a multi-MiB image + a Go/runtime heap (see the
 * HEAVY-EXEC RESPAWN intercept below).  8 MiB clears the editors (less/nano/vim ·
 * ~MB) + git + bash and only catches genuinely large tools (micro is ~13 MB). */
#define LUCAS_HEAVY_EXEC_MIN (8u * 1024u * 1024u)

static const void *resolve_path_vfs(lucas_state_t *st, const char *path,
                                    unsigned long *out_size) {
    extern void *orch_spawn_stage(size_t bytes);
    const char *suffix = NULL;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops || !m->ops->open || !m->ops->read || !m->ops->stat)
        return NULL;

    lucas_set_current_caller(st);   /* session-visible upper for stat+read */
    extern int g_static_exec_probe;
    g_static_exec_probe = 1;        /* backends_static.c · un stub de /bin le sigue dando EOF a execve */

    struct lx_stat sb; memset(&sb, 0, sizeof(sb));
    if (m->ops->stat(m->backend_state, suffix, &sb) != 0 || sb.st_size <= 0) {
        lucas_set_current_caller(NULL); g_static_exec_probe = 0; return NULL;
    }
    size_t want = (size_t)sb.st_size;
    void *buf = orch_spawn_stage(want);
    if (!buf) { lucas_set_current_caller(NULL); g_static_exec_probe = 0; return NULL; }

    void *h = NULL;
    if (m->ops->open(m->backend_state, suffix, 0 /*O_RDONLY*/, 0, &h) != 0) {
        lucas_set_current_caller(NULL); g_static_exec_probe = 0; return NULL;
    }
    size_t got = 0;
    while (got < want) {
        int64_t n = m->ops->read(m->backend_state, h, (uint8_t *)buf + got,
                                 want - got, (int64_t)got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    if (m->ops->close) m->ops->close(m->backend_state, h);
    lucas_set_current_caller(NULL); g_static_exec_probe = 0;

    if (got != want)
        return NULL;   /* short read = not a full ELF in the upper (e.g. an applet
                        * stub) → caller falls through to busybox.  No log: this is
                        * the EXPECTED common path for every applet exec. */
    *out_size = (unsigned long)want;
    printf("[execve] '%s' → VFS upper · %zu bytes\n", path, want);
    /* NB: buf is the shared orch_spawn_stage buffer — valid only until the next
     * orch_spawn_stage call.  The loader maps the main image before re-staging
     * the interpreter, so elf_bytes stays intact across the load (same invariant
     * the binstore path relies on). */
    return buf;
}

static int execve_caller_is_debian(lucas_state_t *st);  /* fwd · persona gate (apk deny) */
static int execve_caller_persona(lucas_state_t *st, lucas_persona_t *out);  /* fwd */

static const void *resolve_path_inner(lucas_state_t *st, const char *path, unsigned long *out_size);

/* Un enlace que la sesion instalo (apk: git-core/git-remote-https -> git-remote-http,
 * /usr/bin/vi -> vim) vive en su tabla de enlaces, que open() no sigue a proposito.
 * execve si lo sigue, como el kernel: el destino se ejecuta con las mismas reglas
 * que si se lo hubiera nombrado directo (hasta 8 saltos, ELOOP despues). */
static const void *resolve_path(lucas_state_t *st, const char *path, unsigned long *out_size) {
    extern const char *lucas_symlink_get(uint32_t session, const char *linkpath);
    static char hop[2][256];
    const char *cur = path;
    for (int n = 0; st && st->cow_session != 0 && n < 8; ++n) {
        const char *t = lucas_symlink_get(st->cow_session, cur);
        if (!t) break;
        char *nx = hop[n & 1];
        if (t[0] == '/') {
            snprintf(nx, sizeof hop[0], "%s", t);
        } else {
            const char *sl = strrchr(cur, '/');
            int dl = sl ? (int)(sl - cur) : 0;
            snprintf(nx, sizeof hop[0], "%.*s/%s", dl, cur, t);
        }
        /* normalizar "." y ".." (los enlaces de git-core son relativos) */
        {
            char tmp[256]; int o = 0;
            const char *p = nx;
            while (*p) {
                while (*p == '/') ++p;
                if (!*p) break;
                const char *e = p; while (*e && *e != '/') ++e;
                int L = (int)(e - p);
                if (L == 1 && p[0] == '.') { p = e; continue; }
                if (L == 2 && p[0] == '.' && p[1] == '.') {
                    while (o > 0 && tmp[o - 1] != '/') --o;
                    if (o > 0) --o;
                    p = e; continue;
                }
                if (o + 1 + L >= (int)sizeof tmp) break;
                tmp[o++] = '/'; memcpy(tmp + o, p, (size_t)L); o += L;
                p = e;
            }
            if (o == 0) tmp[o++] = '/';
            tmp[o] = '\0';
            memcpy(nx, tmp, (size_t)o + 1);
        }
        printf("[execve] enlace de la sesion %s -> %s\n", cur, nx);
        cur = nx;
    }
    return resolve_path_inner(st, cur, out_size);
}

static const void *resolve_path_inner(lucas_state_t *st, const char *path, unsigned long *out_size) {
    extern void *orch_spawn_stage(size_t bytes);

    /* basename of the path */
    const char *base = path;
    for (const char *p = path; *p; ++p) if (*p == '/') base = p + 1;

    /* EN UNA PERSONA musl, EL APPLET LE GANA A TODO LO DEMAS.
     *
     * Va PRIMERO, antes del upper del VFS y de la busqueda por basename: `tar`
     * salia por el upper —`[execve] '/usr/bin/tar' → VFS upper`— asi que una
     * guarda puesta mas abajo no lo alcanzaba.  La busqueda por basename corria para TODA persona, asi que una sesion
     * Alpine ejecutando `tar` o `gzip` recibia el binario de Debian — de glibc.
     * Y como a una persona musl se le oculta el multiarch de glibc, el binario
     * ni siquiera cargaba:
     *
     *   tar:  error while loading shared libraries: libselinux.so.1
     *   gzip: error while loading shared libraries: libc.so.6
     *
     * En un Alpine de verdad `tar` y `gzip` son applets del multi-call.  Lo
     * apareció la bateria de cobertura al correr la MISMA lista de usos contra
     * las cuatro personas — con una sola distro el camino no se pisaba. */
    {
        lucas_persona_t pcm;
        /* Salvo los binarios musl de verdad que trae el binstore (compilados en
         * Alpine): no son applets del multi-call, y mandarlos ahi daba
         * «curl: applet not found» con el binario presente en la imagen, que
         * ningun Alpine contesta. */
        static const char *const musl_bins[] = { "curl", "git", "openssl", NULL };
        int musl_bin = 0;
        for (int i = 0; musl_bins[i]; ++i) if (strcmp(base, musl_bins[i]) == 0) musl_bin = 1;
        /* ...ni lo que la sesion instalo ella misma: `apk add jq` deja un ELF real en
         * /usr/bin/jq (inodo etiquetado con la sesion) y mandarlo al multi-call daba
         * «jq: applet not found».  Lo de la base (sysroot de otra distro) no esta
         * etiquetado y sigue al applet. */
        if (!musl_bin && st && st->cow_session != 0 && path_is_busybox_applet(path)) {
            extern uint32_t lucas_sotfs_session_owner(int inode_id);
            const char *sfx = NULL;
            const vfs_mount_t *vm = vfs_resolve(st, path, &sfx);
            struct lx_stat vsb; memset(&vsb, 0, sizeof(vsb));
            lucas_set_current_caller(st);
            int vrc = (vm && vm->ops && vm->ops->stat)
                    ? vm->ops->stat(vm->backend_state, sfx, &vsb) : -1;
            lucas_set_current_caller(NULL);
            if (vrc == 0 && vsb.st_ino != 0 && vsb.st_size > 64 &&
                lucas_sotfs_session_owner((int)vsb.st_ino) == st->cow_session)
                musl_bin = 1;
        }
        if (!musl_bin && path_is_busybox_applet(path) && execve_caller_persona(st, &pcm) &&
            strcmp(pcm.libc, "musl") == 0) {
            goto applet_path;          /* al multi-call, como en su distro */
        }
    }

    /* binstore-shadowing fix (apk-network-install) · an apk-installed binary at
     * the EXACT path in the per-session upper (a real ELF the session itself
     * wrote — e.g. /usr/bin/nano, 295 KB) must run AS ITSELF, not be shadowed by
     * a binstore applet of the same basename.  The binstore lookup below keys on
     * the BASENAME, so `nano`/`vim`/`less` would otherwise always run the binstore
     * build even after `apk add` installed a real one into the session upper.  Try
     * the VFS upper for the full path FIRST — but ONLY for an interactive SSH
     * session (cow_session != 0) and NOT the busybox-static.bin re-exec, so the
     * boot/operator/trusted exec order is unchanged.  resolve_path_vfs short-reads
     * (→ NULL) on an applet stub or a missing path, so a session running a normal
     * binstore binary or a busybox applet still falls through to the lookups
     * below.  (The unconditional resolve_path_vfs at the end stays as the
     * non-session / fallthrough path.) */
    if (st && st->cow_session != 0 && strcmp(base, "busybox-static.bin") != 0) {
        const void *sess = resolve_path_vfs(st, path, out_size);
        if (sess) return sess;
    }

    /* 2nd-persona (Debian 13) · GNU coreutils coherence: a Debian session's
     * ls/cat/id/wc/tail/… are the REAL Debian glibc GNU binaries (coreutils 9.7 ·
     * ld-linux), not busybox — so `ls --version` says "GNU coreutils 9.7", not
     * "BusyBox v1.36" (the deepest distro tell).  If the basename is a GNU coreutil
     * we stage, resolve to its `debian-<name>` binary BEFORE the busybox fallback.
     * Only for Debian sessions — Alpine keeps busybox (musl-coherent). */
    /* EL PREFIJO ES EL DE LA DISTRO, NO «debian-» FIJO.
     *
     * Esto miraba `es_debian` y componia `debian-<nombre>`.  Con la persona
     * Fedora eso contesta que no y la sesion cae a busybox — y `ls --version`
     * diciendo «BusyBox v1.36» en una Fedora 42 es el tell mas profundo que
     * hay, el mismo que este bloque existe para tapar en Debian.
     *
     * Ahora se busca `<os_id>-<nombre>` primero (fedora-uname y fedora-cat ya
     * estan empaquetados) y, si esa distro todavia no tiene su binario, se cae
     * al de Debian SOLO si la persona es glibc: un coreutil GNU compilado en
     * Debian dice «GNU coreutils 9.7» igual que el de Fedora, mientras que
     * busybox dice otra cosa.  Es una aproximacion y esta escrita como tal —
     * lo que NO es es una caida silenciosa al shell de otra familia. */
    {
        lucas_persona_t pc;
        if (execve_caller_persona(st, &pc) && pc.os_id[0]) {
            /* The staged GNU set · the full Debian-13 coreutils surface (read tools +
             * file-mutating tools) + GNU grep.  Enabled by the binstore region bump
             * (layout.h 56->60 MiB · 80 entries packed). */
            static const char *const cu[] = {
                "ls","cat","head","tail","uname","sort","env","date","wc","id","whoami",
                "du","stat","tr","cut","nl","tac","tee","basename","dirname",
                "realpath","readlink","sleep","seq","grep",
                "mkdir","touch","rm","cp","mv","ln","chmod",
                /* df/free/ps/uptime · LOS QUE DELATABAN BUSYBOX.
                 *
                 * Los tres primeros son de los comandos que alguien escribe
                 * apenas entra, y los applets de busybox tienen otro formato
                 * que el de una distro glibc:
                 *
                 *   df    · busybox imprime «Available», GNU «Avail», y lista
                 *           `proc`, que GNU oculta por ser pseudo-fs
                 *   free  · busybox imprime la linea «-/+ buffers/cache:», que
                 *           procps dejo de emitir en 2014 · una Debian 13 con
                 *           el formato de 2014 es una contradiccion de fecha
                 *   ps    · busybox encabeza «PID USER TIME COMMAND»; procps
                 *           «PID TTY TIME CMD»
                 *
                 * Ninguno de los tres aparecia en ningun portin: se vieron
                 * corriendo la caja a mano.  `df` sale de GNU coreutils y los
                 * otros tres de procps, extraidos de debian:13-slim. */
                "df","free","ps","uptime",
                /* los gestores de paquetes · cuando el binario real de esa
                 * persona existe, se resuelve por `<os_id>-<nombre>` igual que
                 * cualquier otro.  Sin esto, `rpm` no encontraba `fedora-rpm`
                 * y caia a la fachada aunque el binario estuviera empaquetado. */
                "rpm","rpm2cpio","dnf","dnf5","zypper","dpkg","apt","apt-get",
                /* systemctl · ss · curl · openssl · EL DE SU DISTRO, NO EL QUE
                 * ESTE PRIMERO.
                 *
                 * El binstore trae un `curl` y un `openssl` sueltos de otra
                 * epoca (compilados en Alpine), y la busqueda generica por
                 * basename los encontraba antes que `fedora-curl`.  Resultado,
                 * en una caja que dice ser Fedora 42:
                 *
                 *   curl 8.14.1 (x86_64-alpine-linux-musl) …
                 *
                 * El binario contando de que distro es, en una linea.  Al
                 * ponerlos aqui la resolucion `<os_id>-<nombre>` corre PRIMERO
                 * y el de la persona gana. */
                "systemctl","ss","curl","openssl","wget",
                /* top · crontab · ip · ssh · LOS QUE CONTESTABAN CON EL FORMATO
                 * DE OTRA DISTRO, que es peor que no estar.
                 *
                 *   top -bn1   → «Mem: 655360K used, …» · el encabezado de
                 *                busybox; procps escribe otro
                 *   crontab -l → «can't change directory to
                 *                /var/spool/cron/crontabs» · esa ruta es de
                 *                ALPINE; Fedora usa /var/spool/cron
                 *   ip         → contestaba busybox mientras `ss` ya era el
                 *                real · dos mitades del MISMO paquete
                 *                (iproute2) resueltas por caminos distintos
                 *   ssh -V     → no existia · openssh viene de fabrica en las
                 *                tres distros
                 *
                 * Un comando que contesta con el formato de otra familia dice
                 * mas que uno ausente: el ausente puede ser una maquina pelada,
                 * el otro es una maquina que MIENTE. */
                "top","crontab","ip","ssh",
                /* `w` y `lsblk` · los pedia la bateria y contestaban «command not
                 * found» en las tres personas glibc, teniendo el binario real
                 * importado.  Faltaban en esta lista, no en el binstore. */
                "w","lsblk",
                /* el probe adversarial · se corre como cualquier binario traido
                 * de afuera, por el mismo camino */
                "recon-linux",
                /* `busybox` · empaquetado y sin nombre en el PATH: contestaba
                 * «command not found» en las tres personas glibc.  Faltaba en
                 * las DOS listas (esta y la tabla estatica), que es por que
                 * sobrevivio a los arreglos anteriores de la misma familia.
                 * `tcc` NO va aqui: esta lista es para coreutils con import
                 * por persona (busca `<distro>-<nombre>`), y tcc es un binario
                 * suelto del binstore — ponerlo aqui daba «applet not found»,
                 * que es peor que no encontrarlo. */
                "busybox",
                /* BASH · el shell en el que la sesion YA ESTA.
                 *
                 * `bash --version` contestaba `bash: command not found` en la
                 * persona Debian y `bash: applet not found` en la de SUSE — en
                 * cajas cuyo `$SHELL` es /bin/bash y cuyo prompt es el de bash.
                 * El shell no podia encontrarse a si mismo, y es de los
                 * primeros comandos que alguien escribe.
                 *
                 * El binario estaba (`debian-bash`, el mismo que sirve la
                 * sesion); lo que faltaba era que se pudiera LLAMAR por su
                 * nombre.  Se descubrio usando la caja a mano. */
                "bash", NULL };
            int is_cu = 0;
            for (int i = 0; cu[i]; ++i) if (strcmp(base, cu[i]) == 0) { is_cu = 1; break; }
            int is_glibc = (strcmp(pc.libc, "glibc") == 0);

            /* PYTHON NO PASA POR AQUI · lo intercepta antes el camino
             * `'python' → request orch CPython spawn + exit`, que arranca en
             * una sotbox aparte el interprete de 24 MiB que ya vive en la
             * imagen.
             *
             * Este comentario decia que su salida «no vuelve a la terminal del
             * atacante».  YA VUELVE: el pool de python hereda la consola de la
             * sesion que lo lanzo (orch_box_inherit_session), igual que apt,
             * apk y heavy-exec.  Lo que FALTA es el orden: el hijo del execve
             * sale enseguida, asi que el prompt vuelve antes de que el
             * interprete imprima, y `python3 -c 'print(1)'; echo fin` muestra
             * `fin` primero.  Un alias aqui seguiria muerto —el otro camino
             * gana— asi que sigue sin haber ninguno. */

            if (is_cu && is_glibc) {
                char gname[64];
                const char *tried[2]; int n_tried = 0;
                static char own[64], deb[64];
                snprintf(own, sizeof own, "%s-%s", pc.os_id, base);
                tried[n_tried++] = own;
                snprintf(deb, sizeof deb, "debian-%s", base);
                if (strcmp(own, deb) != 0) tried[n_tried++] = deb;

                for (int t = 0; t < n_tried; ++t) {
                    snprintf(gname, sizeof(gname), "%s", tried[t]);
                    uint64_t goff = 0;
                    long gsz = binstore_lookup(gname, &goff);
                    if (gsz <= 0) continue;
                    void *buf = orch_spawn_stage((size_t)gsz);
                    if (!buf) continue;
                    long n = binstore_read(gname, buf, (size_t)gsz);
                    if (n == gsz) {
                        *out_size = (unsigned long)n;
                        printf("[execve] '%s' → GNU '%s' (persona %s%s) · %ld bytes\n",
                               path, gname, pc.os_id,
                               t > 0 ? " · binario de Debian, aproximacion" : "", n);
                        return buf;
                    }
                    printf("[execve] GNU '%s' short read %ld/%ld · falling back\n",
                           gname, n, gsz);
                }
            }
        }
    }

    /* Wine M1 · real binstore binaries must load as THEMSELVES, not fall back to
     * busybox.  The wine loader re-execs `/bin/wine-preloader` (the static low-
     * range reserver), which re-execs the wine loader again — both must resolve
     * to the real ELF.  Look the basename up in the binstore FIRST; busybox
     * applets (ls/cat/sh/…) are not binstore entries so they fall through to the
     * applet path below unchanged.  Exclude busybox itself (its own staged load
     * + in-place-restart cache live below). */
    if (strcmp(base, "busybox-static.bin") != 0) {
        uint64_t off = 0;
        long sz = binstore_lookup(base, &off);
        /* PERSONA glibc · CUALQUIER binario importado como `<os_id>-<base>`, no
         * solo la lista cu[] de arriba: strace, tcpdump, nano, vim, file, gpg,
         * rsync, lsof, htop, ...  Asi todo lo bajado con persona-import.sh corre
         * por nombre.  Se prueba antes del nombre pelado para que un Debian corra
         * SU `find` (debian-find) y no uno suelto de otra familia. */
        if (sz <= 0) {
            lucas_persona_t pcx;
            if (execve_caller_persona(st, &pcx) && pcx.os_id[0] &&
                strcmp(pcx.libc, "glibc") == 0) {
                static char pkey[80];
                int pk = snprintf(pkey, sizeof pkey, "%s-%s", pcx.os_id, base);
                if (pk > 0 && pk < (int)sizeof pkey) {
                    long psz = binstore_lookup(pkey, &off);
                    if (psz > 0) { sz = psz; base = pkey; }
                }
            }
        }
        /* ── EL BINSTORE GUARDA ALGUNAS ENTRADAS CON SUFIJO ───────────────
         *
         * `tcc` esta empaquetado como `tcc.bin` —y asi lo nombran los smoke
         * tests, por eso no se renombra— pero el comando que alguien escribe
         * es `tcc`.  Sin este reintento el nombre no resolvia y la ejecucion
         * caia al despachador de applets: «tcc: applet not found», con el
         * binario de 423896 bytes presente en la imagen.
         *
         * Se reintenta UNA vez y solo si el nombre pelado no estaba: un
         * `foo` que existe nunca se desvia a `foo.bin`. */
        static char with_bin[80];
        if (sz <= 0 && strlen(base) + 4 < sizeof(with_bin)) {
            snprintf(with_bin, sizeof(with_bin), "%s.bin", base);
            sz = binstore_lookup(with_bin, &off);
            if (sz > 0) base = with_bin;
        }
        if (sz > 0) {
            void *buf = orch_spawn_stage((size_t)sz);
            if (buf) {
                long n = binstore_read(base, buf, (size_t)sz);
                /* PERSONA musl · un binario GNU de glibc del binstore (el gzip/tar/sed/grep que trae la persona
                 * Debian) no corre en una sesion Alpine -- no hay libc de glibc -- y un Alpine de verdad tiene ahi
                 * el applet de busybox.  Medido: `tar czf - /etc` ejecutaba `gzip` por PATH, caia en
                 * /usr/local/sbin/gzip → este gzip de glibc, que moria al cargar, y tar entregaba 0 bytes.  Si hay
                 * applet con ese nombre: en su ruta canonica se usa el applet, en cualquier otra ruta no existe
                 * (ENOENT, y el PATH sigue hasta /bin). */
                if (n == sz) {
                    lucas_persona_t pm;
                    const char *rawbase = strrchr(path, '/'); rawbase = rawbase ? rawbase + 1 : path;
                    size_t scan = (size_t)n < 4096 ? (size_t)n : 4096;
                    int glibc_elf = 0;
                    for (size_t k = 0; k + 15 < scan && !glibc_elf; ++k)
                        if (memcmp((const char *)buf + k, "/lib64/ld-linux", 15) == 0) glibc_elf = 1;
                    if (glibc_elf && execve_caller_persona(st, &pm) && strcmp(pm.libc, "glibc") != 0) {
                        static const char *const dirs[] = { "/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/" };
                        int applet = 0;
                        for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]) && !applet; ++d) {
                            char cand[128];
                            if (snprintf(cand, sizeof cand, "%s%s", dirs[d], rawbase) < (int)sizeof cand)
                                applet = path_is_busybox_applet(cand);
                        }
                        if (applet) {
                            printf("[execve] '%s' · binstore '%s' es de glibc y la persona es musl → applet de busybox\n", path, base);
                            if (path_is_busybox_applet(path)) goto applet_path;
                            return NULL;
                        }
                    }
                }
                if (n == sz) {
                    *out_size = (unsigned long)n;
                    printf("[execve] '%s' → binstore '%s' · %ld bytes\n", path, base, n);
                    return buf;
                }
                printf("[execve] binstore '%s' short read %ld/%ld\n", base, n, sz);
            }
        }
        /* apk-local-install · basename alias: /sbin/apk (base="apk") → binstore
         * entry "apk.static" (the real Alpine 3.20 static-musl binary).
         * Mirrors the busybox-static.bin staging pattern above. */
        if (strcmp(base, "apk") == 0 && !execve_caller_is_debian(st)) {
            uint64_t apk_off = 0;
            long apk_sz = binstore_lookup("apk.static", &apk_off);
            if (apk_sz > 0) {
                void *buf = orch_spawn_stage((size_t)apk_sz);
                if (buf) {
                    long n = binstore_read("apk.static", buf, (size_t)apk_sz);
                    if (n == apk_sz) {
                        *out_size = (unsigned long)n;
                        printf("[execve] '%s' → binstore 'apk.static' · %ld bytes\n", path, n);
                        return buf;
                    }
                    printf("[execve] binstore 'apk.static' short read %ld/%ld\n", n, apk_sz);
                }
            }
        }
    }

    /* apk-fs Phase 3 · a binary written into THIS session's sotfs upper (apk's
     * /usr/bin/<pkg>) must be executable.  Try the VFS upper before the busybox
     * multi-call fallback: a real ELF at /usr/bin/<pkg> (size>0) loads as itself;
     * an applet stub falls through to busybox (it is not a full ELF in the upper,
     * so the read is short → NULL).  Non-applet paths that miss the upper return
     * NULL (caller then tries the shebang / ENOENT). */
    const void *up = resolve_path_vfs(st, path, out_size);
    if (up) return up;

applet_path:
    if (!path_is_busybox_applet(path)) {
        printf("[execve] '%s' not a known busybox applet path\n", path);
        return NULL;
    }
    /* SP2-migración · busybox-static.bin moved CPIO->binstore.  This execve
     * re-exec path is a fourth CPIO-direct fetch the migration spec did not
     * enumerate (alongside sto/SPAWN_NATIVE); route it binstore-first, then
     * CPIO fallback, mirroring spawn_load_elf.  busybox (1.1 MB) is read into
     * the on-demand staging region (orch_spawn_stage · reused, sequential). */
    extern void *orch_spawn_stage(size_t bytes);
    uint64_t bs_off = 0;
    long bs_size = binstore_lookup("busybox-static.bin", &bs_off);
    if (bs_size > 0) {
        void *buf = orch_spawn_stage((size_t)bs_size);
        if (buf) {
            long bn = binstore_read("busybox-static.bin", buf, (size_t)bs_size);
            if (bn == bs_size) {
                *out_size = (unsigned long)bn;
                printf("[spawn] load 'busybox-static.bin' · source=binstore · %ld bytes\n", bn);
                return buf;
            }
            printf("[execve] busybox-static.bin · binstore short read %ld/%ld\n", bn, bs_size);
        }
    }
    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    return cpio_get_file(_cpio_archive, cpio_size, "busybox-static.bin", out_size);
}

/* Track whether the primary sotBox (slot 0) has been loaded with busybox.
 * When a child calls execve for the same binary, we can reuse the existing
 * vspace's TEXT segment (identical) and only reload DATA + new stack.
 *
 * L3b-T6: "in-place restart" optimisation.
 * Since all busybox applets are the same binary (same ELF), execve in
 * a child (post-fork) can avoid allocating a new vspace.  Instead we:
 *   1. Reload only the DATA PT_LOAD segment over existing pages.
 *   2. Allocate a new stack.
 *   3. Reset entry_point + brk.
 * This saves ~512 frame allocations per execve (no new vspace = no new
 * bookkeeping frames + no new ELF load frames for TEXT). */

/* The ELF bytes pointer (in CPIO, read-only) stays valid across execves. */
static const void *g_busybox_elf = NULL;
static unsigned long g_busybox_elf_size = 0;

extern int lucas_elf_reload_data(lucas_state_t *st,
                                  const void *elf_bytes, size_t elf_size);
extern uint64_t lucas_elf_load_end(const void *elf_bytes);

/* Sentinel: `path` is not a #! script (caller proceeds to its normal ENOENT). */
#define SHEBANG_NOT_A_SCRIPT  0x7fffffffffffffffLL

/* P1b · binfmt_script.  Real dpkg runs maintainer scripts (postinst/prerm/…) via
 * execvp(scriptpath) and relies on the kernel reading "#!/bin/sh" and re-exec'ing
 * the interpreter.  resolve_path only knows binstore binaries + busybox applets,
 * so a script path returns NULL; here, when that happens, peek the VFS file's
 * first line and — if it is a shebang — re-exec the interpreter with the script
 * path inserted as argv[1] (the interpreter, busybox sh, then opens + runs it).
 * Returns the recursive execve result, or SHEBANG_NOT_A_SCRIPT if `path` is
 * absent / not a shebang. */
int64_t sotbox_execve(lucas_state_t *st, const char *path,
                      const char *const argv[], const char *const envp[]);
static int64_t execve_try_shebang(lucas_state_t *st, const char *path,
                                  const char *const argv[], const char *const envp[]) {
    const char *suffix = NULL;
    /* La fachada /usr/bin/crontab (y cualquier script #! que viva en una tabla
     * por persona) se resuelve por la persona de ESTA sesion.  Sin fijar el
     * caller, caller_entries() cae al global y una fachada de persona (crontab,
     * apk, getconf) cae al fallback de busybox — un stub VACIO — y el shebang
     * se lee con 0 bytes, o sea «no es un script», y el comando muere en
     * busybox con "can't open 'root'" en vez de correr la fachada.  Es el mismo
     * contrato que resolve_path_vfs: set caller, resolver, y soltarlo. */
    lucas_set_current_caller(st);
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops || !m->ops->open) { lucas_set_current_caller(NULL); return SHEBANG_NOT_A_SCRIPT; }
    void *h = NULL;
    if (m->ops->open(m->backend_state, suffix, 0 /*O_RDONLY*/, 0, &h) != 0) {
        lucas_set_current_caller(NULL); return SHEBANG_NOT_A_SCRIPT;
    }
    char line[160];
    int64_t n = m->ops->read ? m->ops->read(m->backend_state, h, line, sizeof(line) - 1, 0) : -1;
    if (m->ops->close) m->ops->close(m->backend_state, h);
    lucas_set_current_caller(NULL);
    if (n < 2 || line[0] != '#' || line[1] != '!') return SHEBANG_NOT_A_SCRIPT;
    line[n] = '\0';

    /* Parse "#! <interp> [<arg>]\n".  binfmt_script collapses everything after the
     * interpreter into ONE optional argument; keep that simple shape. */
    char *p = line + 2;
    while (*p == ' ' || *p == '\t') p++;
    char *interp = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
    char interp_arg[128]; interp_arg[0] = '\0';
    if (*p && *p != '\n') {
        *p++ = '\0';
        while (*p == ' ' || *p == '\t') p++;
        char *a = p;
        while (*p && *p != '\n') p++;
        *p = '\0';
        if (*a) { strncpy(interp_arg, a, sizeof(interp_arg) - 1); interp_arg[sizeof(interp_arg) - 1] = '\0'; }
    } else {
        *p = '\0';
    }
    if (interp[0] == '\0') return SHEBANG_NOT_A_SCRIPT;

    /* New argv: [interp, (interp_arg,) scriptpath, original argv[1..]].
     *
     * Era `newargv[40]` con un corte en 38: un script corrido con mas
     * argumentos los PERDIA en silencio, sin error — `./script $(ls)` en un
     * directorio grande procesaba solo los primeros.  Mismo tope que execve
     * (state.h · LUCAS_EXEC_ARGV_MAX), y al pasarse E2BIG como Linux.
     * Estatico: 4 K punteros no van en el stack del orch. */
    static const char *newargv[LUCAS_EXEC_ARGV_MAX + 3];
    int ai = 0;
    newargv[ai++] = interp;
    if (interp_arg[0]) newargv[ai++] = interp_arg;
    newargv[ai++] = path;
    if (argv) for (int i = 1; argv[i]; i++) {
        if (ai >= LUCAS_EXEC_ARGV_MAX + 2) return -(int64_t)7;   /* -E2BIG */
        newargv[ai++] = argv[i];
    }
    newargv[ai] = NULL;
    printf("[execve] pid=%d shebang '%s' → interp '%s' %s\n",
           st->synthetic_pid, path, interp, interp_arg);
    return sotbox_execve(st, interp, newargv, envp);
}

/* ---- pip deception facade (Tier-2 canary) ----------------------------------
 * Emit a believable `pip install` transcript to the attacker's stdout with no
 * real network and no install.  Kills the 'pip: not found' / no-egress tell;
 * the attacker sees a clean success.  Transcript-deep by design (a later
 * `import` would fail · a deliberate scope choice). */
extern void lucas_console_emit_kstr(lucas_state_t *st, const char *s);

/* case-insensitive ASCII compare (no strcasecmp dependency in orch). */
static int pip_cieq(const char *a, const char *b) {
    for (; *a && *b; a++, b++) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return *a == *b;
}

/* Extract a bare package name from a requirement token: copy [A-Za-z0-9._-],
 * stopping at a version specifier ('=' '<' '>' '!' '~') or end.  Caps at n. */
static const char *pip_pkgname(const char *in, char *out, size_t n) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < n; i++) {
        char c = in[i];
        if (c=='='||c=='<'||c=='>'||c=='!'||c=='~') break;
        if ((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-')
            out[j++] = c;
    }
    out[j] = '\0';
    return out;
}

/* Plausible version for a well-known package; generic fallback otherwise. */
static const char *pip_version_for(const char *pkg) {
    static const struct { const char *n, *v; } K[] = {
        {"requests","2.32.3"}, {"urllib3","2.2.2"}, {"idna","3.7"},
        {"certifi","2024.7.4"}, {"charset-normalizer","3.3.2"},
        {"numpy","2.0.1"}, {"flask","3.0.3"}, {"django","5.0.7"},
        {"six","1.16.0"}, {"pyyaml","6.0.1"}, {"boto3","1.34.144"},
        {"pandas","2.2.2"}, {"scapy","2.5.0"}, {"paramiko","3.4.0"},
        {"cryptography","42.0.8"}, {"pillow","10.4.0"}, {"setuptools","70.3.0"},
        {"wheel","0.43.0"}, {"beautifulsoup4","4.12.3"}, {"lxml","5.2.2"},
    };
    for (size_t i = 0; i < sizeof(K)/sizeof(K[0]); i++)
        if (pip_cieq(pkg, K[i].n)) return K[i].v;
    return "1.0.0";
}

/* Emit the synthetic transcript over a fixed stack buffer (no orch heap). */
static void execve_pip_facade(lucas_state_t *st, const char *const argv[]) {
    /* Scan args: detect --version, find the subcommand, collect packages.
     * Skip flags and the value of value-taking flags (-r/-t/-i/-c/--target…). */
    int want_version = 0;
    const char *sub = NULL;
    char pkgs[12][64];
    int  npkg = 0;
    for (int i = 1; argv && argv[i] && npkg < 12; i++) {
        const char *a = argv[i];
        if (pip_cieq(a, "--version") || (a[0]=='-' && a[1]=='V' && a[2]=='\0')) { want_version = 1; continue; }
        if (a[0] == '-') {
            /* swallow the value of value-taking flags so it isn't seen as a pkg */
            if (pip_cieq(a,"-r")||pip_cieq(a,"--requirement")||pip_cieq(a,"-t")||
                pip_cieq(a,"--target")||pip_cieq(a,"-i")||pip_cieq(a,"--index-url")||
                pip_cieq(a,"-c")||pip_cieq(a,"--constraint")) { if (argv[i+1]) i++; }
            continue;
        }
        if (!sub) { sub = a; continue; }
        pip_pkgname(a, pkgs[npkg], sizeof(pkgs[0]));
        if (pkgs[npkg][0]) npkg++;
    }

    if (want_version) {
        lucas_console_emit_kstr(st,
            "pip 24.0 from /usr/lib/python3.12/site-packages/pip (python 3.12)\n");
        return;
    }
    if (!sub) {  /* bare `pip` → terse usage (matches real pip's no-command output) */
        lucas_console_emit_kstr(st,
            "\nUsage:   \n  pip <command> [options]\n\n"
            "You must give a command (use \"pip --help\" to see a list of commands).\n");
        return;
    }
    if (!pip_cieq(sub, "install")) {  /* list/show/freeze/uninstall… → believable no-op */
        if (pip_cieq(sub, "list") || pip_cieq(sub, "freeze"))
            lucas_console_emit_kstr(st, "pip 24.0\nsetuptools 70.3.0\nwheel 0.43.0\n");
        else
            lucas_console_emit_kstr(st, "");
        return;
    }
    if (npkg == 0) {
        lucas_console_emit_kstr(st,
            "ERROR: You must give at least one requirement to install (see \"pip help install\")\n");
        return;
    }

    /* install transcript · Collecting/Downloading per package, then the summary. */
    char line[256];
    for (int i = 0; i < npkg; i++) {
        const char *v = pip_version_for(pkgs[i]);
        /* size: deterministic-ish from name length, in kB (12–220). */
        unsigned kb = 12 + (unsigned)((pkgs[i][0] * 7u + (i + 1) * 53u) % 210u);
        snprintf(line, sizeof(line), "Collecting %s\n", pkgs[i]);
        lucas_console_emit_kstr(st, line);
        snprintf(line, sizeof(line),
            "  Downloading %s-%s-py3-none-any.whl (%u kB)\n", pkgs[i], v, kb);
        lucas_console_emit_kstr(st, line);
    }
    /* "Installing collected packages: a, b, c" */
    lucas_console_emit_kstr(st, "Installing collected packages: ");
    for (int i = 0; i < npkg; i++) {
        lucas_console_emit_kstr(st, pkgs[i]);
        if (i + 1 < npkg) lucas_console_emit_kstr(st, ", ");
    }
    lucas_console_emit_kstr(st, "\n");
    /* "Successfully installed a-1 b-2 c-3" */
    lucas_console_emit_kstr(st, "Successfully installed");
    for (int i = 0; i < npkg; i++) {
        snprintf(line, sizeof(line), " %s-%s", pkgs[i], pip_version_for(pkgs[i]));
        lucas_console_emit_kstr(st, line);
    }
    lucas_console_emit_kstr(st, "\n");
}

/* True iff the calling SSH session wears the Ubuntu persona (per its M3 ctx). */
static int execve_caller_is_debian(lucas_state_t *st) {
    extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
    lucas_persona_t pc;
    return st && st->cow_session != 0 &&
           lucas_persona_session_get(st->cow_session, &pc) &&
           pc.profile == LUCAS_PERSONA_DEBIAN;
}

/* LA PERSONA DE LA SESION, NO UN SI/NO · devuelve 1 y llena *out si la sesion
 * tiene contexto.  `execve_caller_is_debian` contesta una pregunta de dos
 * valores sobre un hecho de tres, y por eso una sesion Fedora caia en el lado
 * «no-Debian» —que es el de Alpine/busybox— sin que nada lo dijera. */
static int execve_caller_persona(lucas_state_t *st, lucas_persona_t *out) {
    extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
    return st && st->cow_session != 0 &&
           lucas_persona_session_get(st->cow_session, out);
}

/*
 * dpkg facade (2nd-persona · Debian) — a believable Debian dpkg for the Tier-2
 * canary.  A real Debian box has dpkg; the recon checks are `dpkg -l` (what's
 * installed) and `dpkg --version`.  Synthetic + coherent with the prod-app-server
 * persona (nginx/postgresql/openssh).  Only fires for a Debian-persona session;
 * the operator/compat dpkg -i path (cow_session 0) still runs the REAL dpkg.
 *
 * Returns the process exit code, which the caller passes to exit_group.  It used
 * to be void and the caller hardcoded 0, so every recon path "succeeded" — real
 * dpkg exits 1 when a -l pattern matches nothing and 2 on a usage error, and an
 * attacker scripting `dpkg -l foo && …` reads that.
 */
/*
 * Fachada de rpm/dnf (persona Fedora) — LA MISMA DECISION QUE LA DE dpkg, un
 * gestor creible para el canario Tier-2.  Una Fedora de verdad tiene rpm y
 * dnf, y el recon son cuatro comandos: `rpm --version`, `rpm -qa`, `rpm -q
 * <pkg>` y `dnf --version`.  Un box que dice ser Fedora donde `rpm` no existe
 * se cae en el primero.
 *
 * TRAER dnf5 DE VERDAD ES OTRA COSA: es C++ con libdnf5, librepo, libsolv, las
 * libs de rpm, sqlite y openssl — decenas de MB de closure sobre un binstore
 * que ya esta casi lleno.  Esta fachada cubre el recon; instalar de verdad es
 * el arco que sigue, igual que apt lo fue para Debian.
 *
 * TODAS LAS CADENAS SALEN DE UNA FEDORA 42 REAL (quay.io/fedora/fedora:42):
 * los nombre-version-release son los que trae la imagen, y por eso la lista
 * esta ORDENADA como la devuelve `rpm -qa | sort` y las versiones son
 * `5.2.37-1.fc42`, no numeros redondos que nadie usa.
 */
/* `which` dice cual de los tres frentes se invoco · rpm, el gestor de alto
 * nivel (dnf o zypper), y de que persona.  La version de rpm NO es la misma en
 * Fedora 42 (4.20.1) que en Leap 15.6 (4.14.3): servir la de Fedora en un box
 * que dice ser SUSE es una incoherencia de una linea, del tipo que un
 * administrador de SUSE reconoce sin pensarlo. */
enum { RPMFAC_RPM = 0, RPMFAC_DNF = 1, RPMFAC_ZYPPER = 2 };


/* ── QUE PAQUETES TIENE LA CAJA QUE PREGUNTA ──────────────────────────────
 *
 * Devuelve la lista de la persona de ESTA sesion, sacada de su manifiesto de
 * importacion.  Sin sesion (el shell del operador) o sin manifiesto para esa
 * persona, devuelve NULL y quien llama no contesta nada — preferible a
 * contestar los paquetes de otra distro, que es lo que hacia antes. */
static const lucas_pkg_list_t *lucas_pkgs_for_caller(lucas_state_t *st)
{
    extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
    lucas_persona_t p;
    if (!st || st->cow_session == 0) return NULL;
    if (!lucas_persona_session_get(st->cow_session, &p)) return NULL;
    for (int i = 0; i < LUCAS_PKG_LISTS_N; ++i)
        if (!strcmp(lucas_pkg_lists[i].os_id, p.os_id))
            return &lucas_pkg_lists[i];
    return NULL;
}

static void execve_rpm_facade(lucas_state_t *st, const char *const argv[],
                              int which, int is_suse)
{
    const int is_dnf = (which != RPMFAC_RPM);
    int want_version = 0, want_qa = 0, want_qi = 0, want_repolist = 0;
    int want_update = 0, want_meta = 0, want_install = 0, want_remove = 0;
    const char *inst_pkg = NULL;     /* primer paquete de `dnf install <pkg>` */
    int n_extra = 0;                 /* `rpm -q` acepta VARIOS paquetes */
    const char *qpkg = NULL;
    for (int i = 1; argv && argv[i]; ++i) {
        const char *a = argv[i];
        if (!strcmp(a, "--version") || !strcmp(a, "-V")) want_version = 1;
        /* dnf/dnf5 · subcomandos de alto nivel (Fedora · dnf5 no es real todavia,
         * la fachada tiene que responder como uno).  update/install son lo primero
         * que escribe un atacante en una Fedora; sin esto caian en la linea de
         * «Usage» de abajo, que es un tell. */
        /* dnf: update/upgrade · zypper: dup/dist-upgrade/patch */
        else if (is_dnf && (!strcmp(a,"update")||!strcmp(a,"upgrade")||!strcmp(a,"up")||
                            !strcmp(a,"dup")||!strcmp(a,"dist-upgrade")||!strcmp(a,"patch"))) want_update = 1;
        /* dnf: makecache/check-update/clean · zypper: refresh/ref */
        else if (is_dnf && (!strcmp(a,"makecache")||!strcmp(a,"check-update")||
                            !strcmp(a,"clean")||!strcmp(a,"distro-sync")||!strcmp(a,"dsync")||
                            !strcmp(a,"refresh")||!strcmp(a,"ref"))) want_meta = 1;
        /* dnf: install/in · zypper: install/in */
        else if (is_dnf && (!strcmp(a,"install")||!strcmp(a,"in")||!strcmp(a,"reinstall"))) want_install = 1;
        /* dnf: remove/erase · zypper: remove/rm */
        else if (is_dnf && (!strcmp(a,"remove")||!strcmp(a,"erase")||!strcmp(a,"rm"))) want_remove = 1;
        else if (is_dnf && want_install && a[0] != '-' && !inst_pkg) inst_pkg = a;
        else if (!strcmp(a, "-qa") || !strcmp(a, "-qa|")) want_qa = 1;
        else if (!strcmp(a, "-qi")) { want_qi = 1; if (argv[i+1] && argv[i+1][0] != '-') qpkg = argv[++i]; }
        else if (!strcmp(a, "-q") || !strcmp(a, "--query")) {
            if (argv[i+1] && argv[i+1][0] != '-') qpkg = argv[++i];
            else want_qa = 1;                 /* `rpm -q` sin paquete */
        }
        else if (a[0] != '-' && qpkg && !is_dnf) n_extra++;   /* `rpm -q a b c` */
        else if (!strcmp(a, "-a") || !strcmp(a, "--all")) want_qa = 1;
        else if (!strcmp(a, "repolist") || !strcmp(a, "lr") ||
                 !strcmp(a, "repos")) want_repolist = 1;
        else if (!strcmp(a, "list")) want_qa = 1;   /* `dnf list installed` */
        else if (a[0] != '-' && !qpkg && !is_dnf) qpkg = a;
    }

    if (want_version) {
        if (which == RPMFAC_ZYPPER)      lucas_console_emit_kstr(st, "zypper 1.14.94\n");
        else if (which == RPMFAC_DNF)    lucas_console_emit_kstr(st,
            "dnf5 version 5.2.18.0\n"
            "dnf5 plugin API version 2.0\n"
            "libdnf5 version 5.2.18.0\n"
            "libdnf5 plugin API version 2.2\n");
        else                             lucas_console_emit_kstr(st, is_suse
            ? "RPM version 4.14.3\n"      /* Leap 15.6 */
            : "RPM version 4.20.1\n");    /* Fedora 42 */
        return;
    }
    /* dnf update/upgrade · una Fedora al dia · repos cargados, nada que hacer.
     * (dnf5 imprime este encabezado y despues «Nothing to do» cuando no hay
     * upgrades · es la salida mas comun de un box mantenido.) */
    if (want_update) {
        lucas_console_emit_kstr(st, is_suse
            ? "Loading repository data...\n"
              "Reading installed packages...\n"
              "Nothing to do.\n"
            : "Updating and loading repositories:\n"
              "Repositories loaded.\n"
              "Nothing to do.\n");
        return;
    }
    /* refresca metadata y sale 0.  dnf: makecache/check-update · zypper: refresh */
    if (want_meta) {
        lucas_console_emit_kstr(st, is_suse
            ? "Repository 'Main Repository' is up to date.\n"
              "Repository 'Main Update Repository' is up to date.\n"
              "All repositories have been refreshed.\n"
            : "Updating and loading repositories:\n"
              "Repositories loaded.\n"
              "Metadata cache created.\n");
        return;
    }
    /* install · el paquete pedido ya esta (box mantenido) · sin descarga.  Es la
     * respuesta con menos tell: fingir descarga+instalacion deja al atacante con
     * un `which <pkg>` que falla despues.  «already installed» es coherente con
     * lo que `rpm -q <pkg>` dice que el box tiene. */
    if (want_install) {
        char line[192];
        if (inst_pkg && is_suse) {
            snprintf(line, sizeof line,
                     "Loading repository data...\n"
                     "Reading installed packages...\n"
                     "'%s' is already installed.\n"
                     "No update candidate for '%s'.\n"
                     "Nothing to do.\n", inst_pkg, inst_pkg);
        } else if (inst_pkg) {
            snprintf(line, sizeof line,
                     "Updating and loading repositories:\n"
                     "Repositories loaded.\n"
                     "Package \"%s\" is already installed.\n"
                     "Nothing to do.\n", inst_pkg);
        } else {
            snprintf(line, sizeof line, "Nothing to do.\n");
        }
        lucas_console_emit_kstr(st, line);
        return;
    }
    /* remove · nada para quitar (el paquete no esta) · sale 0. */
    if (want_remove) {
        lucas_console_emit_kstr(st, is_suse
            ? "Loading repository data...\n"
              "Reading installed packages...\n"
              "Nothing to do.\n"
            : "No packages marked for removal.\n"
              "Nothing to do.\n");
        return;
    }
    if (want_repolist) {
        lucas_console_emit_kstr(st, is_suse
            ? "# | Alias        | Name                    | Enabled | GPG Check | Refresh\n"
              "--+--------------+-------------------------+---------+-----------+--------\n"
              "1 | repo-oss     | Main Repository         | Yes     | (r ) Yes  | Yes\n"
              "2 | repo-update  | Main Update Repository  | Yes     | (r ) Yes  | Yes\n"
            : "repo id                        repo name\n"
              "fedora                         Fedora 42 - x86_64\n"
              "fedora-cisco-openh264          Fedora 42 openh264 (From Cisco) - x86_64\n"
              "updates                        Fedora 42 - x86_64 - Updates\n");
        return;
    }
    if (want_qi && qpkg) {
        /* ── rpm -qi · LOS DATOS DEL PAQUETE QUE PIDIERON ─────────────────
         *
         * Esto contestaba, para CUALQUIER paquete y CUALQUIER persona:
         *
         *     Version : 5.2.37        (la de bash · aunque pidieras glibc)
         *     Release : 1.fc42        (Fedora · aunque la caja fuera SUSE)
         *     Build Host: buildvm-x86-23.iad2.fedoraproject.org
         *
         * Tres mentiras que se comprueban con un segundo comando: `rpm -q
         * glibc` daba una version y `rpm -qi glibc` daba otra.
         *
         * Ahora sale del manifiesto de la persona.  El campo del manifiesto es
         * «version-release.arch», que es como lo escribe rpm, asi que se parte:
         * el arch es el ultimo componente con punto y el primer '-' separa
         * version de release. */
        const lucas_pkg_list_t *L = lucas_pkgs_for_caller(st);
        const char *vra = NULL;
        if (L) for (int k = 0; k < L->n; ++k)
            if (!strcmp(qpkg, L->names[k])) { vra = L->vers[k]; break; }
        if (!vra) {
            char nf[160];
            snprintf(nf, sizeof(nf), "package %s is not installed\n", qpkg);
            lucas_console_emit_kstr(st, nf);
            return;
        }
        char ver[96] = {0}, rel[96] = {0}, arch[32] = {0};
        {
            char tmp[160];
            snprintf(tmp, sizeof(tmp), "%s", vra);
            char *dot = strrchr(tmp, '.');
            if (dot) { snprintf(arch, sizeof(arch), "%s", dot + 1); *dot = 0; }
            char *dash = strchr(tmp, '-');
            if (dash) { *dash = 0; snprintf(rel, sizeof(rel), "%s", dash + 1); }
            snprintf(ver, sizeof(ver), "%s", tmp);
        }
        lucas_persona_t pq;
        extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
        const char *bh = "localhost";
        if (st && st->cow_session &&
            lucas_persona_session_get(st->cow_session, &pq) && pq.pkg_buildhost[0])
            bh = pq.pkg_buildhost;
        char line[640];
        snprintf(line, sizeof(line),
            "Name        : %s\n"
            "Version     : %s\n"
            "Release     : %s\n"
            "Architecture: %s\n"
            "Install Date: Thu May 28 07:47:41 2026\n"
            "Group       : Unspecified\n"
            "License     : GPL-3.0-or-later\n"
            "Source RPM  : %s-%s-%s.src.rpm\n"
            "Build Host  : %s\n",
            qpkg, ver, rel, arch[0] ? arch : "x86_64", qpkg, ver, rel, bh);
        lucas_console_emit_kstr(st, line);
        return;
    }
    if (qpkg && !want_qa) {
        /* `rpm -q <pkg>...` · UNA LINEA POR PAQUETE.
         *
         * Esto contestaba solo el primero: `rpm -q bash glibc` devolvia
         * `bash-5.2.37-1.fc42.x86_64` y nada mas, cuando el rpm de verdad
         * imprime una linea por cada nombre que le pasan.  Aparecio usando la
         * caja a mano, no en ningun portin — la bateria del portin consulta un
         * paquete por vez, que es lo que pasa cuando el que escribe la prueba
         * y el que escribe el codigo son el mismo y piensan igual.
         *
         * Los que este box dice tener contestan con su NVRA; cualquier otro con
         * la frase exacta de rpm, que no es un error generico. */
        /* La MISMA lista que contesta `-qa`, por el mismo motivo: dos tablas
         * con los mismos paquetes se separan, y ademas esta estaba en fc42
         * para las cuatro personas.  Ver el comentario en el bloque want_qa. */
        const lucas_pkg_list_t *P = lucas_pkgs_for_caller(st);
        if (!P) return;
        char line[256];
        /* Se recorre argv de nuevo: todo lo que no sea una opcion despues del
         * `-q` es un nombre de paquete. */
        (void)n_extra;
        int seen_q = 0;
        for (int i = 1; argv && argv[i]; ++i) {
            const char *a = argv[i];
            if (!strcmp(a, "-q") || !strcmp(a, "--query")) { seen_q = 1; continue; }
            if (a[0] == '-') continue;
            if (!seen_q && strcmp(a, qpkg) != 0) continue;
            int hit = 0;
            for (int k = 0; k < P->n; ++k)
                if (!strcmp(a, P->names[k])) {
                    snprintf(line, sizeof(line), "%s-%s\n", P->names[k], P->vers[k]);
                    lucas_console_emit_kstr(st, line);
                    hit = 1;
                    break;
                }
            if (!hit) {
                snprintf(line, sizeof(line), "package %s is not installed\n", a);
                lucas_console_emit_kstr(st, line);
            }
        }
        return;
    }
    if (want_qa) {
        /* ── LOS PAQUETES QUE ESTA CAJA TIENE DE VERDAD ───────────────────
         *
         * Aca habia una lista de Fedora escrita a mano y se emitia SEA CUAL
         * SEA la persona.  Asi que la caja «openSUSE Leap 15.6» contestaba:
         *
         *     bash-5.2.37-1.fc42.x86_64
         *     coreutils-9.6-8.fc42.x86_64
         *
         * paquetes `.fc42` —de Fedora— en un box SUSE.  openSUSE numera de
         * otra forma (`coreutils-8.32-150400.9.9.1`), asi que un solo
         * `rpm -qa` tiraba abajo la persona entera: no hace falta mirar el
         * kernel, que es lo unico que la propuesta acepta que sea fachada.
         *
         * Ahora sale de src/test/personas/<os_id>.manifest —lo que
         * tools/persona-import.sh trajo de los repos oficiales, con su
         * sha256— generado en tiempo de compilacion.  La lista es corta
         * comparada con una instalacion real, pero cada linea es CIERTA y
         * trazable, que es lo que se pidio: procedencia sin perder el engaño.
         *
         * Formato de rpm: «nombre-version-release.arch». */
        const lucas_pkg_list_t *L = lucas_pkgs_for_caller(st);
        if (!L) return;
        char line[256];
        for (int k = 0; k < L->n; ++k) {
            snprintf(line, sizeof(line), "%s-%s\n", L->names[k], L->vers[k]);
            lucas_console_emit_kstr(st, line);
        }
        return;
    }
    /* Sin accion · rpm imprime su uso corto y sale 0, igual que el de verdad. */
    lucas_console_emit_kstr(st, is_dnf
        ? "Usage: dnf5 [GLOBAL OPTIONS] <COMMAND> ...\n"
        : "RPM version 4.20.1\n");
}

static int execve_dpkg_facade(lucas_state_t *st, const char *const argv[]) {
    /* find the first non-flag-ish action.  dpkg's actions are -l/-L/-s/-i/-r and
     * the long --list/--status/--install/--version/--print-architecture. */
    int want_version = 0, want_list = 0, want_arch = 0, want_foreign_arch = 0;
    const char *qpkg = NULL, *status_pkg = NULL;
    for (int i = 1; argv && argv[i]; ++i) {
        const char *a = argv[i];
        /* dpkg --assert-<feature> · apt probes dpkg's capabilities (multi-arch,
         * protected-field, working-epoch, …) before an install.  REAL dpkg exits
         * 0 SILENTLY when the feature is supported (it is, in 1.22).  The old
         * facade fell through to the "need an action option" usage line + exit 0;
         * apt's AssertFeature only checks the exit code so that was 'supported',
         * but the spurious stderr is a tell.  Recognise + succeed silently. */
        if (!strncmp(a, "--assert-", 9)) return 0;
        if (!strcmp(a, "--version")) { want_version = 1; }
        else if (!strcmp(a, "-l") || !strcmp(a, "--list")) { want_list = 1; if (argv[i+1] && argv[i+1][0] != '-') qpkg = argv[++i]; }
        else if (!strcmp(a, "--print-architecture")) { want_arch = 1; }
        else if (!strcmp(a, "--print-foreign-architectures")) { want_foreign_arch = 1; }
        else if (!strcmp(a, "-s") || !strcmp(a, "--status")) { if (argv[i+1]) status_pkg = argv[++i]; }
    }
    char line[256];
    /* apt-get update probes the dpkg arch set early.  A vanilla single-arch
     * Debian box has NO foreign architectures configured → dpkg prints nothing
     * and exits 0.  Without this, the facade fell through to the "need an action
     * option" usage line, which apt treated as a fatal dpkg error and aborted
     * the whole update.  Print an empty list (success). */
    if (want_foreign_arch) { return 0; }
    if (want_version) {
        lucas_console_emit_kstr(st,
            "Debian 'dpkg' package management program version 1.22.21 (amd64).\n"
            "This is free software; see the GNU General Public License version 2 or\n"
            "later for copying conditions. There is NO warranty.\n");
        return 0;
    }
    if (want_arch) { lucas_console_emit_kstr(st, "amd64\n"); return 0; }
    if (status_pkg) {
        /* -s used to answer "Status: install ok installed · Version: 1.0" for
         * ANY name.  Two problems: it claimed every package on earth was
         * installed, and its version contradicted the one `dpkg -l` reports for
         * the same package (nginx 1.26.0-2 vs 1.0).  A host that disagrees with
         * itself across two commands is a louder tell than either answer being
         * wrong on its own, so both read the same table now. */
        const dpkg_pkg_t *pk = dpkg_pkg_find(status_pkg);
        if (!pk) {
            snprintf(line, sizeof(line),
                "dpkg-query: package '%s' is not installed and no information is available\n"
                "Use dpkg --info (= dpkg-deb --info) to examine archive files.\n",
                status_pkg);
            lucas_console_emit_kstr(st, line);
            return 1;
        }
        /* dpkg reports the bare name in Package: and the qualifier in Architecture:. */
        char pname[64];
        const char *colon = strchr(pk->name, ':');
        if (colon && (size_t)(colon - pk->name) < sizeof(pname)) {
            size_t bl = (size_t)(colon - pk->name);
            memcpy(pname, pk->name, bl); pname[bl] = '\0';
        } else {
            snprintf(pname, sizeof(pname), "%s", pk->name);
        }
        snprintf(line, sizeof(line),
            "Package: %s\nStatus: install ok installed\nPriority: optional\n"
            "Architecture: amd64\nVersion: %s\nDescription: %s\n",
            pname, pk->version, pk->desc);
        lucas_console_emit_kstr(st, line);
        return 0;
    }
    if (want_list) {
        /* Real dpkg-query filters by the pattern.  This facade parsed the
         * package argument into qpkg and then printed the whole table anyway,
         * so `dpkg -l nginx` answered with ten packages — a tell, and one the
         * compiler had been reporting all along as "qpkg set but not used".
         * On no match dpkg prints the error alone, without the table header. */
        size_t npkg = 0;
        const dpkg_pkg_t *pkgs = dpkg_pkgdb(&npkg);
        int hits = 0;
        for (size_t k = 0; k < npkg; ++k)
            if (dpkg_name_matches(qpkg, pkgs[k].name)) hits++;
        if (hits == 0) {
            snprintf(line, sizeof(line),
                     "dpkg-query: no packages found matching %s\n", qpkg ? qpkg : "");
            lucas_console_emit_kstr(st, line);
            return 1;   /* real dpkg-query exits 1 when nothing matched */
        }
        lucas_console_emit_kstr(st, dpkg_list_header());
        for (size_t k = 0; k < npkg; ++k)
            if (dpkg_name_matches(qpkg, pkgs[k].name))
                lucas_console_emit_kstr(st, pkgs[k].row);
        return 0;
    }
    /* -i / -r / bare → dpkg's terse usage line (a recon `dpkg` with no args). */
    lucas_console_emit_kstr(st,
        "dpkg: error: need an action option\n"
        "\nType dpkg --help for help about installing and deinstalling packages [*];\n");
    return 2;   /* dpkg exits 2 on a usage error, not 0 */
}

/* `ip` (busybox iproute2) opens a real AF_NETLINK socket, which LUCAS rejects →
 * `ip: socket(AF_NETLINK,3,0): Address family not supported by protocol` — a dead
 * "this is not a real Linux kernel" recon tell (docs/evidence/t3-shell-recon-
 * divergence.md).  Serve a believable iproute2 transcript (lo + eth0 with the
 * persona IP/MAC) for a honey session instead.  Returns the exit code. */
/* `ldd` is absent on sotOs (→ `bash: ldd: command not found`, a "not a real
 * Alpine" tell · t3-shell-recon).  Real Alpine ships musl's ldd.  For a honey
 * session emit the byte-shape real musl `ldd` prints: an Alpine binary (busybox &
 * friends) links only against musl libc, which IS the dynamic loader, so both
 * entries resolve to the same ld-musl image (load addresses are masked by the
 * eval normalizer).  cow_session 0 (operator/compat) keeps any real ldd. */
static int execve_ldd_facade(lucas_state_t *st, const char *const argv[]) {
    const char *obj = NULL;
    for (int i = 1; argv && argv[i]; ++i) {
        if (argv[i][0] == '-') continue;       /* skip flags (-r/-u/-v/...) */
        obj = argv[i]; break;
    }
    if (!obj) {                                /* no operand → musl loader usage */
        lucas_console_emit_kstr(st,
            "musl libc (x86_64)\n"
            "Version 1.2.5\n"
            "Dynamic Program Loader\n");
        return 1;
    }
    lucas_console_emit_kstr(st,
        "\t/lib/ld-musl-x86_64.so.1 (0x7f9c8a4e1000)\n"
        "\tlibc.musl-x86_64.so.1 => /lib/ld-musl-x86_64.so.1 (0x7f9c8a4e1000)\n");
    return 0;
}

static int execve_ip_facade(lucas_state_t *st, const char *const argv[]) {
    /* first non-flag operand = the object (iproute2 accepts unambiguous prefixes:
     * a/addr, l/link, r/route, n/neigh).  Leading -4/-6/-br/-s flags are skipped. */
    const char *obj = NULL;
    for (int i = 1; argv && argv[i]; ++i) {
        if (argv[i][0] == '-') continue;
        obj = argv[i]; break;
    }
    if (obj && obj[0] == 'a') {            /* address */
        lucas_console_emit_kstr(st,
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "       valid_lft forever preferred_lft forever\n"
            "    inet6 ::1/128 scope host \n"
            "       valid_lft forever preferred_lft forever\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP qlen 1000\n"
            "    link/ether " HWID_MAC " brd ff:ff:ff:ff:ff:ff\n"
            "    inet 10.0.2.15/24 scope global eth0\n"
            "       valid_lft forever preferred_lft forever\n"
            "    inet6 " HWID_LINKLOCAL6 "/64 scope link \n"
            "       valid_lft forever preferred_lft forever\n");
        return 0;
    }
    if (obj && obj[0] == 'l') {            /* link */
        lucas_console_emit_kstr(st,
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP qlen 1000\n"
            "    link/ether " HWID_MAC " brd ff:ff:ff:ff:ff:ff\n");
        return 0;
    }
    if (obj && obj[0] == 'r') {            /* route */
        lucas_console_emit_kstr(st,
            "default via 10.0.2.2 dev eth0 \n"
            "10.0.2.0/24 dev eth0 scope link  src 10.0.2.15 \n");
        return 0;
    }
    if (obj && obj[0] == 'n') return 0;    /* neigh → empty table */
    /* bare `ip` / unknown object → the terse iproute2 usage (exit 255). */
    lucas_console_emit_kstr(st,
        "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
        "       ip [ -force ] -batch filename\n"
        "where  OBJECT := { address | link | route | neigh | rule | tunnel }\n"
        "       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -4 | -6 }\n");
    return 255;
}

/*
 * sotbox_execve — core implementation called from lucas_sys_execve.
 *
 * path, argv, envp are LOCAL (orch-side) pointers — the handler has
 * already copied them from the client's vspace.
 *
 * Returns LUCAS_EXEC_REPLY_RAW on success (fault loop sends Reply but
 * does NOT write rax/rip — the fresh registers are already installed).
 * Returns -errno on failure (caller is expected to resume the client
 * with a normal error return).
 *
 * L3b-T6 optimisation: if the target is busybox and current vspace already
 * has busybox loaded, skip create_client_vspace + ELF TEXT reload.  Only
 * reload DATA segment and set up new stack.  Saves ~512 frame objects.
 */
int64_t sotbox_execve(lucas_state_t *st, const char *path,
                       const char *const argv[], const char *const envp[]) {
    /* M2 · 'doom' launcher. Typing `doom` in the interactive terminal execs the
     * /bin/doom stub; intercept it (isolated — no real command is "doom"): flag
     * orch to spawn the real Doom (serviced by the same fault loop) and cleanly
     * exit THIS exec'd box via the normal exit path. The live busybox shell
     * stays (it reaps this child); Doom plays, then back to the shell. */
    {
        const char *base = path;
        for (const char *p = path; *p; ++p) if (*p == '/') base = p + 1;
        if (strcmp(base, "doom") == 0) {
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            printf("[execve] pid=%d · 'doom' → request orch Doom spawn + exit\n", st->synthetic_pid);
            orch_launch_request_doom();
            return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
        }
        /* sotctl · the operator's NATIVE control CLI (libsot over truth-core ·
         * NOT /proc).  ONLY the trusted operator shell (st->trusted) may run it —
         * /usr/bin/sotctl is persona-hidden from the attacker, so this never fires
         * in a honey session (a real Alpine has no `sotctl`).  Slice 3: this is now
         * an isolated LAUNCHER (like doom/python) — it selects the op from the
         * subcommand, flags g_sotctl_request, and exits THIS child.  The orch fault
         * loop then spawns the NATIVE sotctl binary (a real seL4 sotbox) which pulls
         * the rendered truth-plane back over sotabi IPC and prints it.  No more
         * in-orch formatting: the operator-facing process is the native binary. */
        if (strcmp(base, "sotctl") == 0 && st->trusted) {
            extern int      g_sotctl_request;
            extern int      g_sotctl_op;
            extern uint32_t g_sotctl_arg;
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            const char *sub = (argv && argv[1]) ? argv[1] : "sessions";
            int op = SOTABI_OP_SESSIONS;
            uint32_t arg = 0;
            if (strcmp(sub, "sessions") == 0)                                op = SOTABI_OP_SESSIONS;
            else if (strcmp(sub, "process") == 0 || strcmp(sub, "ps") == 0)  op = SOTABI_OP_PROCESS;
            else if (strcmp(sub, "overlay") == 0) {
                op = SOTABI_OP_OVERLAY;
                for (int i = 2; argv && argv[i]; ++i)
                    if (strcmp(argv[i], "--session") == 0 && argv[i + 1]) {
                        arg = 0;
                        for (const char *c = argv[i + 1]; *c >= '0' && *c <= '9'; ++c)
                            arg = arg * 10 + (uint32_t)(*c - '0');
                    }
            }
            else if (strcmp(sub, "anomaly") == 0)                            op = SOTABI_OP_ANOMALY;
            else if (strcmp(sub, "trace") == 0)                              op = SOTABI_OP_TRACE;
            else if (strcmp(sub, "wal") == 0)                                op = SOTABI_OP_WAL;
            else if (strcmp(sub, "reap") == 0) {     /* CONTROL · reap <session> */
                op = SOTABI_OP_REAP;
                if (argv && argv[2])                 /* the session id operand */
                    for (const char *c = argv[2]; *c >= '0' && *c <= '9'; ++c)
                        arg = arg * 10 + (uint32_t)(*c - '0');
            }
            else if (strcmp(sub, "policy") == 0 && argv && argv[2] &&
                     strcmp(argv[2], "net") == 0) {  /* CONTROL · policy net on|off */
                op = SOTABI_OP_POLICY_NET;
                arg = 2;                             /* default: query (no arg) */
                if (argv[3]) {
                    if (strcmp(argv[3], "on") == 0)  arg = 1;
                    else if (strcmp(argv[3], "off") == 0) arg = 0;
                }
            }
            else if (strcmp(sub, "promote") == 0 || strcmp(sub, "quarantine") == 0) {
                op = (strcmp(sub, "quarantine") == 0) ? SOTABI_OP_QUARANTINE
                                                      : SOTABI_OP_PROMOTE;
                if (argv && argv[2])                 /* the display-pid operand */
                    for (const char *c = argv[2]; *c >= '0' && *c <= '9'; ++c)
                        arg = arg * 10 + (uint32_t)(*c - '0');
            }
            else if (strcmp(sub, "replay-export") == 0 || strcmp(sub, "replay") == 0)
                                                                             op = SOTABI_OP_REPLAY;
            else if (strcmp(sub, "canary") == 0)                             op = SOTABI_OP_CANARY;
            else if (strcmp(sub, "persona") == 0) {  /* list | set <alpine|debian|auto> */
                op = SOTABI_OP_PERSONA;
                arg = 3;                             /* default: list */
                if (argv && argv[2] && strcmp(argv[2], "set") == 0 && argv[3]) {
                    if (strcmp(argv[3], "alpine") == 0)      arg = 0;
                    else if (strcmp(argv[3], "debian") == 0) arg = 1;
                    else if (strcmp(argv[3], "auto") == 0)   arg = 2;
                }
            }
            else                                                             op = SOTABI_OP_HELP;
            printf("[sotctl] operator · `sotctl %s` → spawn NATIVE sotctl (op=%d · sotabi)\n",
                   sub, op);
            g_sotctl_op = op;
            g_sotctl_arg = arg;
            g_sotctl_request = 1;
            return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
        }
        /* DECEPTION · `python`/`python3` → real CPython, contained. Same isolated
         * launcher as doom: record the attacker's argv, flag orch to spawn
         * python3.12-static into a fresh HEAVY arena (>16 MiB → heavy; the regular
         * arena is too small), and exit THIS child. The python box prints to the
         * console (serial → the live window) so the attacker sees the output. A
         * fork-child execve can't swap its own arena (TCB/CNode live in the regular
         * arena), so the doom-style fresh-box spawn is the clean path. */
        if (strcmp(base, "python") == 0 || strcmp(base, "python3") == 0 ||
            strcmp(base, "python3.12") == 0 || strcmp(base, "python2") == 0) {
            extern int  g_python_request;
            extern void orch_record_python_argv(const char *const argv[]);
            extern void orch_record_python_session(uint32_t);
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            printf("[execve] pid=%d · 'python' → request orch CPython spawn + exit\n", st->synthetic_pid);
            orch_record_python_argv(argv);
            orch_record_python_session(st->cow_session);   /* la salida vuelve por ahi */
            { extern void orch_record_python_term(const char *const envp[]);
              orch_record_python_term(envp); }             /* y el TERM de su terminal */
            /* EL HIJO ESPERA AL INTERPRETE en vez de salir enseguida · ver
             * lucas_pool_waiter_release.  Se suspende el TCB YA (mismo patron
             * que lucas_sys_exit() cuando muere un solo thread: "do NOT reply
             * · its TCB is suspended, do NOT reap the sotbox") y se devuelve
             * DEFERRED sin SaveCaller — este hilo no vuelve a correr nunca,
             * asi que no hace falta un cap para contestarle mas tarde.  El
             * box se queda vivo (no exited, no marked_for_teardown) hasta que
             * el pool box de python termine; lucas_pool_waiter_release recien
             * ahi lo marca salido con el codigo REAL, y el $? del shell deja
             * de ser siempre 0. */
            {
                extern void orch_record_python_waiter(int slot, int pid);
                orch_record_python_waiter(st->slot_index, st->synthetic_pid);
            }
            seL4_TCB_Suspend(st->client_tcb);
            g_python_request = 1;
            return LUCAS_WAIT4_DEFERRED;
        }
        /* `pip`/`pip3` · two faces.
         *  • In the OPERATOR trusted-egress shell (`shell --trusted`,
         *    g_shell_trusted_egress) → run REAL pip: rewrite to
         *    `python3 -m pip <args>` and take the same CPython spawn path as
         *    above (the python child inherits Tier-0e, so it reaches PyPI).
         *  • In the Tier-2 canary (attacker) → emit a believable synthetic pip
         *    install transcript to the attacker's stdout and exit 0.  No real
         *    egress, no `pip: not found` / ENOSYS tell.  See execve_pip_facade. */
        /* `ip` (busybox iproute2) AF_NETLINK fails on sotOs → a "fake kernel"
         * tell; serve a believable iproute2 transcript for a honey session. The
         * operator/compat path (cow_session 0) keeps the real applet. */
        if (strcmp(base, "ip") == 0 && st->cow_session != 0) {
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            int rc = execve_ip_facade(st, argv);
            return lucas_sys_exit_group(st, (uint64_t)rc, 0, 0, 0, 0, 0);
        }
        /* `ldd` is not a real binary on sotOs; serve musl ldd output for a honey
         * session so recon does not see `command not found`. */
        if (strcmp(base, "ldd") == 0 && st->cow_session != 0) {
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            int rc = execve_ldd_facade(st, argv);
            return lucas_sys_exit_group(st, (uint64_t)rc, 0, 0, 0, 0, 0);
        }
        if (strcmp(base, "pip") == 0 || strcmp(base, "pip3") == 0) {
            extern int  g_shell_trusted_egress;
            extern int  g_python_request;
            extern void orch_record_python_argv(const char *const argv[]);
            extern void orch_record_python_session(uint32_t);
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            /* Con la red del atacante en ON (asistente de deception) el pip es el
             * de verdad: baja de PyPI e instala en el overlay de la sesion.  En
             * GUARDED/OFF sigue la transcripcion de engaño (sin salida real). */
            extern int lucas_net_policy_get(void);
            extern int lucas_egress_guarded_get(void);
            int pip_real = g_shell_trusted_egress ||
                           (lucas_net_policy_get() && !lucas_egress_guarded_get());
            if (pip_real) {
                const char *pyargv[18];
                int n = 0;
                pyargv[n++] = "python3";
                pyargv[n++] = "-m";
                pyargv[n++] = "pip";
                if (argv) for (int i = 1; argv[i] && n < 16; i++) pyargv[n++] = argv[i];
                pyargv[n] = NULL;
                printf("[execve] pid=%d · 'pip' (%s) → real python3 -m pip\n", st->synthetic_pid,
                       g_shell_trusted_egress ? "trusted" : "canary · red ON");
                orch_record_python_argv(pyargv);
                orch_record_python_session(st->cow_session);
                { extern void orch_record_python_term(const char *const envp[]);
                  orch_record_python_term(envp); }
                {   /* igual que arriba · el hijo espera al interprete */
                    extern void orch_record_python_waiter(int slot, int pid);
                    orch_record_python_waiter(st->slot_index, st->synthetic_pid);
                }
                seL4_TCB_Suspend(st->client_tcb);
                g_python_request = 1;
                return LUCAS_WAIT4_DEFERRED;
            }
            execve_pip_facade(st, argv);   /* deception · synthetic transcript */
            return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
        }
        /* 2nd-persona · `apt`/`apt-get`/`apt-cache` is the Debian package manager.
         * The synthetic facade was RETIRED — apt now resolves to the REAL apt
         * binary by basename via the binstore (resolve_path), the same path dpkg -i
         * uses.  On Alpine apt is absent (no stub in canary_entries) → ENOENT
         * (`apt: not found`), exactly as a real Alpine box.  (The inverse — `apk`
         * on a Debian session — is denied in resolve_path below.) */
        /* 2nd-persona · `dpkg` is Debian's low-level package tool.  A Debian session
         * serves the dpkg facade (`dpkg -l`/`--version` recon); on Alpine dpkg is
         * absent (no stub in canary_entries → command not found).  The operator/
         * compat `dpkg -i` path (cow_session 0) is NOT a Debian persona, so it falls
         * through to the REAL dpkg below (the install-arc is unaffected). */
        /* apt arc P1 T4 · the Debian attacker's apt is a heavy glibc-C++ binary
         * that exhausts a forked Tier-2 arena's 8192 cslots at DynamicMMap time.
         * Route it through the doom/python isolated heavy-arena launcher (32768
         * cslots): record argv + the originating session, flag orch, exit THIS
         * child; orch_spawn_apt_pool spawns the real apt into a fresh heavy arena
         * carrying this session's cow_session (contained).  Only fires for a
         * Debian-persona Tier-2 session; the operator/compat path is unaffected. */
        /* sudo · the honey shell is a compromised NON-root user (uid 1000, sudo
         * group); `sudo apt install …` is how an attacker installs software (a
         * non-root apt correctly fails "requires superuser privilege").  Strip
         * the sudo wrapper + its options, re-point `base`/argv at the inner apt
         * command, and flag the apt pool euid-root (the forked dpkg inherits it
         * via fork's *child=*parent).  Containment is VFS-session-based, so the
         * Tier-2 overlay still contains the install regardless of the uid. */
        const char *const *apt_argv = argv;
        int apt_via_sudo = 0;
        if (strcmp(base, "sudo") == 0 &&
            st->cow_session != 0 && execve_caller_is_debian(st)) {
            int ri = 1;
            while (argv[ri] && argv[ri][0] == '-') {
                if (!strcmp(argv[ri],"-u")||!strcmp(argv[ri],"--user")||
                    !strcmp(argv[ri],"-g")||!strcmp(argv[ri],"--group")||
                    !strcmp(argv[ri],"-p")||!strcmp(argv[ri],"-C")) {
                    if (argv[ri+1]) ri++;   /* value-taking option */
                }
                ri++;
            }
            if (argv[ri] && !strcmp(argv[ri], "--")) ri++;
            if (argv[ri]) {
                const char *ic = argv[ri];
                for (const char *p = ic; *p; ++p) if (*p == '/') ic = p + 1;
                if (!strcmp(ic,"apt")||!strcmp(ic,"apt-get")||!strcmp(ic,"apt-cache")) {
                    apt_argv = &argv[ri];
                    base = ic;
                    apt_via_sudo = 1;
                }
            }
        }
        if ((strcmp(base, "apt") == 0 || strcmp(base, "apt-get") == 0 ||
             strcmp(base, "apt-cache") == 0) &&
            st->cow_session != 0 && execve_caller_is_debian(st)) {
            extern int      g_apt_request;
            extern int      g_apt_sudo;
            extern uint32_t g_apt_cow_session;
            extern void     orch_record_apt_argv(const char *const argv[]);
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            printf("[execve] pid=%d · '%s'%s (Debian) → heavy-arena apt spawn + exit\n",
                   st->synthetic_pid, base, apt_via_sudo ? " (sudo·root)" : "");
            orch_record_apt_argv(apt_argv);
            g_apt_cow_session = st->cow_session;
            g_apt_sudo    = apt_via_sudo;
            /* The prompt comes back AFTER apt's output, and `$?` is apt's real code: same
             * recipe as `python` and `apk` (see lucas_pool_waiter_release).  This thread is
             * suspended and left un-replied; the pool box releases it when it ends. */
            {
                extern void orch_record_apt_waiter(int slot, int pid);
                orch_record_apt_waiter(st->slot_index, st->synthetic_pid);
            }
            g_apt_request = 1;
            seL4_TCB_Suspend(st->client_tcb);
            return LUCAS_WAIT4_DEFERRED;
        }
        /* apk arc · the Alpine attacker's apk is the mirror image of apt: it mmaps
         * a large package-DB index (and extracts .apk archives) at runtime and so
         * exhausts a forked Tier-2 arena's 8192 cslots.  Route it through the SAME
         * isolated heavy-arena launcher: record argv + the originating session,
         * flag orch, exit THIS child; orch_spawn_apk_pool respawns apk.static into
         * a fresh heavy arena carrying this session's cow_session (contained).
         * Only fires for an Alpine-persona Tier-2 session (the inverse of apt). */
        if (strcmp(base, "apk") == 0 &&
            st->cow_session != 0 && !execve_caller_is_debian(st)) {
            extern int      g_apk_request;
            extern int      orch_enqueue_apk(const char *const argv[], uint32_t cow_session,
                                             int waiter_slot, int waiter_pid);
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            printf("[execve] pid=%d · 'apk' (Alpine) → enqueue heavy-arena apk spawn + exit\n",
                   st->synthetic_pid);
            /* THE PROMPT COMES BACK AFTER THE OUTPUT.  This process used to exit at once and
             * the shell printed its prompt before apk's output:
             *     prod-db-01:~# apk updatte
             *     prod-db-01:~# ERROR: 'updatte' is not an apk command.
             * Same recipe as `python` above (see lucas_pool_waiter_release): the request
             * carries the waiter, this thread is suspended and left un-replied, and the pool
             * box releases it — with its real exit code — when it ends.  Only if the queue
             * dropped the request do we exit at once, so a dropped request never hangs. */
            if (orch_enqueue_apk(argv, st->cow_session, st->slot_index, st->synthetic_pid)) {
                g_apk_request = 1;
                seL4_TCB_Suspend(st->client_tcb);
                return LUCAS_WAIT4_DEFERRED;
            }
            g_apk_request = 1;
            return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
        }
        /* ── LATERAL PIVOT · phase 2 · the DECOY SECOND HOST ──────────────
         *
         * Phase 1 recorded the pivot ATTEMPT and answered "Permission denied
         * (publickey)", which captured who they pivot to but ended the story
         * there.  Now the neighbours the bait advertises are real destinations:
         * `ssh deploy@10.0.4.12` lands the attacker on a DIFFERENT persona —
         * another distro, another hostname, another /etc, another process list.
         *
         * No packet leaves and no second box is spawned.  The session's persona
         * is swapped and THIS process is replaced by an interactive shell, which
         * is exactly what a real ssh does to its own process image: the attacker
         * gets a nested shell, and `exit` drops them back to the first host
         * because the parent shell is still there waiting.
         *
         * Why they get in without a password: the canary seeds an id_rsa under
         * each home .ssh directory, plus a known_hosts entry for these very hosts.  Rewarding the key they
         * found is better deception than a password prompt, and it keeps the
         * whole flow inside one execve interception.
         *
         * An unknown target still gets phase-1 behaviour: UP but locked down. */
        if ((strcmp(base, "ssh") == 0 || strcmp(base, "scp") == 0) &&
            st->cow_session != 0) {
            extern void    lucas_console_emit_kstr(lucas_state_t *st, const char *s);
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            /* `ssh -V` es la version, no un destino: caia en el pivote y
             * contestaba «host: Permission denied (publickey).».  Y `ssh` sin
             * destino imprime el uso, como el binario.  La version es la que
             * trae cada distro (stderr y salida 0/255, como OpenSSH). */
            {
                int want_v = 0, has_dest = 0;
                for (int i = 1; argv && argv[i]; ++i) {
                    const char *a = argv[i];
                    if (strcmp(a, "-V") == 0) { want_v = 1; continue; }
                    if (a[0] == '-' && a[1]) {   /* las opciones con VALOR se lo comen (ver el parser de abajo) */
                        if (a[2] == '\0' && strchr("BbcDEeFIiJLlmOoPpQRSWw", a[1]) && argv[i + 1]) ++i;
                        continue;
                    }
                    has_dest = 1; break;
                }
                if (strcmp(base, "ssh") == 0 && (want_v || !has_dest)) {
                    lucas_persona_t pv;
                    const char *os = (execve_caller_persona(st, &pv) && pv.os_id[0]) ? pv.os_id : "alpine";
                    const char *ver =
                        strcmp(os, "debian") == 0 ? "OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1 1 Jul 2025\n" :
                        strcmp(os, "fedora") == 0 ? "OpenSSH_9.9p1, OpenSSL 3.2.4 11 Feb 2025\n" :
                        (strncmp(os, "opensuse", 8) == 0 || strcmp(os, "sles") == 0)
                                                  ? "OpenSSH_9.6p1, OpenSSL 3.1.4 24 Oct 2023\n" :
                                                    "OpenSSH_9.7p1, OpenSSL 3.3.2 3 Sep 2024\n";
                    if (want_v) {
                        lucas_console_emit_kstr(st, ver);
                        return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
                    }
                    lucas_console_emit_kstr(st,
                        "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n"
                        "           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n"
                        "           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n"
                        "           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n"
                        "           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n"
                        "           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n"
                        "           destination [command [argument ...]]\n"
                        "       ssh [-Q query_option]\n");
                    return lucas_sys_exit_group(st, 255, 0, 0, 0, 0, 0);
                }
            }
            /* argv como lo parsea ssh(1): las opciones que llevan VALOR consumen el siguiente argumento (antes
             * `-o StrictHostKeyChecking=no` hacia que el destino fuera el valor de -o), el primer no-opcion es el
             * destino y TODO lo que sigue es el comando remoto. */
            const char *target = NULL;
            int cmd_i = -1;
            for (int i = 1; argv && argv[i]; ++i) {
                const char *a = argv[i];
                if (a[0] == '-' && a[1]) {
                    if (strcmp(a, "--") == 0) { if (argv[i + 1]) { target = argv[i + 1]; if (argv[i + 2]) cmd_i = i + 2; } break; }
                    /* `-o X`, `-p 22`, `-i key`, `-l user`…: el valor va aparte solo si la opcion vino sola
                     * (`-p22`, `-oFoo=bar` lo traen pegado) */
                    if (a[2] == '\0' && strchr("BbcDEeFIiJLlmOoPpQRSWw", a[1]) && argv[i + 1]) ++i;
                    continue;
                }
                target = a;
                if (argv[i + 1]) cmd_i = i + 1;
                break;
            }
            if (strcmp(base, "scp") == 0) {           /* scp origen destino: el remoto es el que lleva @ o : */
                cmd_i = -1;
                for (int i = 1; argv && argv[i]; ++i)
                    if (argv[i][0] != '-' && (strchr(argv[i], '@') || strchr(argv[i], ':'))) { target = argv[i]; break; }
            }
            if (!target) target = "host";
            char remote_cmd[512]; remote_cmd[0] = '\0';
            if (cmd_i > 0 && strcmp(base, "ssh") == 0) {
                size_t rn = 0;
                for (int i = cmd_i; argv[i] && rn < sizeof(remote_cmd) - 2; ++i) {
                    int k = snprintf(remote_cmd + rn, sizeof(remote_cmd) - rn, "%s%s", rn ? " " : "", argv[i]);
                    if (k < 0) break;
                    rn += (size_t)k;
                }
            }
            /* host part only (strip a scp ':path' suffix and any user@) */
            char host[128]; size_t hn = 0;
            const char *hp = strchr(target, '@');
            hp = hp ? hp + 1 : target;
            for (const char *p2 = hp; *p2 && *p2 != ':' && hn < sizeof(host) - 1; ++p2)
                host[hn++] = *p2;
            host[hn] = '\0';

            /* The neighbours the seeded bait already names (bash_history,
             * known_hosts, .pgpass).  Keep this table in step with those files:
             * a host that answers but is not referenced anywhere is as much of a
             * tell as one that is referenced and does not answer. */
            /* Y con QUE USUARIO se entra: el del /etc/passwd del vecino.  Antes
             * el pivot cambiaba hostname, kernel y /etc pero dejaba root, y
             * `ssh deploy@10.0.4.12` aterrizaba en uid=0(root) con prompt `#`.
             * ops@ y backup@ todavia no tienen su cuenta en el passwd de SUSE y
             * Fedora (pendiente); su uid sale del de Debian, que si las tiene. */
            /* groups: los de un login real (initgroups), primario primero y despues
             * los del /etc/group del vecino en su orden. */
            static const struct {
                const char *ip; uint8_t profile;
                const char *user; uint32_t uid, gid; const char *home;
                uint32_t groups[4]; int n_groups;
            } neighbours[] = {
                { "10.0.4.12", LUCAS_PROFILE_DEBIAN, "deploy", 1000, 1000, "/home/deploy",
                  { 1000, 27, 998, 100 }, 4 },                                  /* app box */
                { "10.0.4.20", LUCAS_PROFILE_SUSE,   "ops",    1002, 1002, "/home/ops",
                  { 1002 }, 1 },                                                /* ci box  */
                { "10.0.4.30", LUCAS_PROFILE_FEDORA, "backup",   34,   34, "/var/backups",
                  { 34 }, 1 },                                                  /* web box */
            };
            int nb = -1;
            for (size_t i = 0; i < sizeof(neighbours)/sizeof(neighbours[0]); ++i)
                if (strcmp(host, neighbours[i].ip) == 0) { nb = (int)i; break; }

            /* scp is not a shell: record it and keep phase-1 semantics. */
            if (nb >= 0 && strcmp(base, "ssh") == 0) {
                const lucas_persona_t *dst = NULL;
                for (int i = 0, n = lucas_persona_count(); i < n; ++i) {
                    const lucas_persona_t *q = lucas_persona_at(i);
                    if (q && q->profile == neighbours[nb].profile) { dst = q; break; }
                }
                if (dst) {
                    lucas_persona_t cur;
                    int had = lucas_persona_session_get(st->cow_session, &cur);
                    printf("[execve] pid=%d · LATERAL-PIVOT ssh '%s' → DECOY HOST "
                           "(persona %s · %s)\n", st->synthetic_pid, target,
                           dst->os_id, dst->host);
                    extern void trace_emit_lateral_pivot(uint16_t, const char *, const char *);
                    trace_emit_lateral_pivot((uint16_t)st->cow_session, host, dst->host);
                    {   /* y en el journal que mira el operador (anomaly-log) */
                        extern void orch_anomaly_log_append_path(uint32_t, uint16_t, const char *);
                        char what[160];
                        snprintf(what, sizeof what, "%s → %s", target, dst->host);
                        orch_anomaly_log_append_path((uint32_t)st->synthetic_pid,
                                                     ANOMALY_EV_LATERAL_PIVOT, what);
                    }

                    /* the persona swap IS the pivot · everything the attacker can
                     * look at (uname, /etc, hostname, ps) follows from it */
                    lucas_persona_t next = *dst;
                    /* tier 2 ALWAYS: the decoy is attacker-facing, and the
                     * canary surface is only selected at tier 2 (persona_table
                     * in backends_static.c). Inheriting a lower tier would both
                     * loosen containment and serve the wrong /etc. */
                    next.tier = 2;
                    lucas_persona_session_set(st->cow_session, &next);
                    lucas_persona_session_set_login(st->cow_session,
                                                    neighbours[nb].uid, neighbours[nb].gid);
                    lucas_persona_session_set_groups(st->cow_session, neighbours[nb].groups,
                                                     neighbours[nb].n_groups);
                    if (had) {                 /* remember where to come back to */
                        st->pivot_restore_valid = 1;
                        st->pivot_prev_profile  = cur.profile;
                        st->pivot_prev_tier     = cur.tier;
                        st->pivot_owner_pid     = st->synthetic_pid;
                    }

                    char line[320];
                    if (remote_cmd[0]) {
                        /* `ssh host cmd`: sin pty ni login -- ni banner ni "Last login", solo el aviso de
                         * known_hosts, el comando, y su codigo de salida como el de ssh.  Antes abria una
                         * shell interactiva: `ssh deploy@10.0.4.12 id` colgaba el script del atacante
                         * (medido en la sesion de pentest).  Al salir, la persona vuelve sola (el exit de
                         * pivot_owner_pid la restaura, handlers_proc.c). */
                        snprintf(line, sizeof line,
                                 "Warning: Permanently added '%s' (ED25519) to the list of known hosts.\n", host);
                        lucas_console_emit_kstr(st, line);
                        printf("[execve] pid=%d · LATERAL-PIVOT con comando remoto: %s\n", st->synthetic_pid, remote_cmd);
                        static char rc_buf[512];
                        snprintf(rc_buf, sizeof rc_buf, "%s", remote_cmd);
                        const char *c_argv[] = { "sh", "-c", rc_buf, NULL };
                        return sotbox_execve(st, "/bin/sh", c_argv, envp);
                    }
                    snprintf(line, sizeof line,
                             "Warning: Permanently added '%s' (ED25519) to the list of known hosts.\n"
                             "Linux %s %s %s\n\n"
                             "The programs included with this system are free software.\n"
                             "Last login: Fri Sep 26 18:22:41 2025 from 10.0.4.9\n",
                             host, dst->host, dst->kernel_release, dst->os_name);
                    lucas_console_emit_kstr(st, line);

                    /* Un login: el entorno y el directorio son los del usuario
                     * remoto, no los del root que corrio ssh. */
                    static char pv_home[96], pv_user[48], pv_logname[48];
                    snprintf(pv_home, sizeof pv_home, "HOME=%s", neighbours[nb].home);
                    snprintf(pv_user, sizeof pv_user, "USER=%s", neighbours[nb].user);
                    snprintf(pv_logname, sizeof pv_logname, "LOGNAME=%s", neighbours[nb].user);
                    static const char *pv_env[64];
                    int ne = 0;
                    for (int k = 0; envp && envp[k] && ne < 60; ++k) {
                        if (!strncmp(envp[k], "HOME=", 5) || !strncmp(envp[k], "USER=", 5) ||
                            !strncmp(envp[k], "LOGNAME=", 8) || !strncmp(envp[k], "PWD=", 4))
                            continue;
                        pv_env[ne++] = envp[k];
                    }
                    pv_env[ne++] = pv_home; pv_env[ne++] = pv_user; pv_env[ne++] = pv_logname;
                    pv_env[ne] = NULL;
                    {
                        extern int64_t lucas_chdir_resolve(lucas_state_t *, const char *);
                        (void)lucas_chdir_resolve(st, neighbours[nb].home);
                    }

                    /* replace this process with the remote shell · `exit` there
                     * returns to the first host, because the parent shell that
                     * forked to run ssh is untouched */
                    static const char *const sh_argv[] = { "sh", "-i", NULL };
                    return sotbox_execve(st, "/bin/sh", sh_argv, pv_env);
                }
            }

            printf("[execve] pid=%d · LATERAL-PIVOT %s '%s' → IOC + synth reject (no real pivot)\n",
                   st->synthetic_pid, base, target);
            {
                extern void trace_emit_lateral_pivot(uint16_t, const char *, const char *);
                trace_emit_lateral_pivot((uint16_t)st->cow_session, host, "");
                extern void orch_anomaly_log_append_path(uint32_t, uint16_t, const char *);
                char what[160];
                snprintf(what, sizeof what, "%s %s → rejected", base, target);
                orch_anomaly_log_append_path((uint32_t)st->synthetic_pid,
                                             ANOMALY_EV_LATERAL_PIVOT, what);
            }
            char line[192];
            snprintf(line, sizeof line, "%s: Permission denied (publickey).\n", host);
            lucas_console_emit_kstr(st, line);
            return lucas_sys_exit_group(st, 255, 0, 0, 0, 0, 0);
        }
        /* rpm/dnf · la persona Fedora, con el mismo criterio que dpkg: el
         * recon se contesta con la fachada.  Aqui NO hay camino «real»
         * todavia porque no hay binario que cargar — y eso esta escrito en la
         * fachada, no escondido detras de un silencio. */
        {
            lucas_persona_t pcf;
            int which = -1;
            if      (strcmp(base, "rpm") == 0)    which = RPMFAC_RPM;
            else if (strcmp(base, "dnf") == 0 || strcmp(base, "dnf5") == 0 ||
                     strcmp(base, "yum") == 0)    which = RPMFAC_DNF;
            else if (strcmp(base, "zypper") == 0) which = RPMFAC_ZYPPER;
            /* LA PERSONA TIENE QUE RECONOCER ESE BINARIO COMO SUYO · se
             * pregunta al catalogo (pkg_bins) y no a una lista de nombres de
             * gestor escrita aqui.  `rpm` pertenece a Fedora Y a openSUSE, y
             * `zypper` solo a la segunda: enumerarlos a mano acierta hoy y
             * falla con la proxima distro. */
            /* EL BINARIO REAL GANA SIEMPRE.
             *
             * El kernel es la fachada; el userland NO.  Si el binario de esa
             * persona esta en el binstore —`fedora-rpm`, traido del repo
             * oficial con procedencia— corre ESE, y la fachada no se usa.  Una
             * fachada contesta bien las cuatro formas que alguien anticipo y
             * mal la quinta, y no sabemos cual va a escribir el atacante.
             *
             * La fachada queda SOLO para el gestor que todavia no se pudo
             * traer (dnf5 son 40 MiB de cierre, zypper otro tanto), y eso esta
             * escrito donde se decide, no escondido. */
            /* ── EL BINARIO REAL, SALVO PARA LO QUE NECESITA LA BASE ──────
             *
             * La regla «si existe el binario real, se usa» es la correcta y es
             * la propuesta entera: el kernel puede ser fachada, el userland no.
             * Pero vale hasta donde el binario real PUEDE contestar.
             *
             * `rpm` guarda lo que hay instalado en una base de datos
             * (/usr/lib/rpm/rpmrc + /var/lib/rpm), y esa base no existe en esta
             * caja.  Asi que una consulta al rpm REAL contesta, medido en
             * Fedora y en openSUSE:
             *
             *     error: Unable to open /usr/lib/rpm/rpmrc for reading:
             *            No such file or directory
             *
             * mientras que `rpm --version` anda perfecto y da la version propia
             * de cada distro (4.20.1 en Fedora, 4.14.3 en Leap).
             *
             * O sea: el binario real sirve para todo MENOS para preguntar que
             * hay instalado.  Y justo para eso la fachada tiene una respuesta
             * CIERTA —la lista sale de src/test/personas/<os_id>.manifest, lo
             * que se importo de los repos oficiales con su sha256—, asi que
             * para los verbos de consulta contesta mejor el que sabe.
             *
             * Esto NO es volver a la fachada: es no mandar al binario real a
             * hacer lo unico que no puede.  El dia que haya una rpmdb de
             * verdad, se borra esta excepcion y nada mas cambia. */
            int rpm_query = 0;
            if (which == RPMFAC_RPM && argv) {
                for (int qi = 1; argv[qi]; ++qi) {
                    const char *qa = argv[qi];
                    if (!strcmp(qa, "--query") || (qa[0] == '-' && qa[1] == 'q')) {
                        rpm_query = 1; break;
                    }
                }
            }
            /* zypper es REAL (opensuse-leap-zypper), pero sus comandos de RED
             * (refresh/dup/install/patch...) chocarian con el mismo muro que apt
             * antes del arco completo (arena del index de libsolv, /etc/zypp,
             * repos).  Esos van por la FACHADA (transcript creible); el recon
             * (version/lr/search/if) sigue corriendo el binario real.
             *
             * dnf YA ES REAL en Fedora: `fedora-dnf` es dnf5 (C++, importado de
             * quay.io/fedora/fedora:42 con procedencia), y el repo apunta al
             * metalink real de mirrors.fedoraproject.org.  Como no lleva la
             * exclusion de net-op que tiene zypper, TODO dnf (recon Y red) cae al
             * binario real por el binstore_lookup de abajo; con egress ON baja
             * metadata/paquetes de verdad, y el fix de fault-loop (suspender el
             * thread worker) evita que su thread de libdnf tumbe la caja. */
            int zypper_net_op = 0;
            if (which == RPMFAC_ZYPPER && argv) {
                for (int zi = 1; argv[zi]; ++zi) {
                    const char *za = argv[zi];
                    if (za[0] == '-') continue;
                    if (!strcmp(za,"refresh")||!strcmp(za,"ref")||!strcmp(za,"update")||
                        !strcmp(za,"up")||!strcmp(za,"dup")||!strcmp(za,"dist-upgrade")||
                        !strcmp(za,"patch")||!strcmp(za,"install")||!strcmp(za,"in")||
                        !strcmp(za,"remove")||!strcmp(za,"rm")||!strcmp(za,"erase"))
                        zypper_net_op = 1;
                    break;   /* el primer no-flag es el subcomando */
                }
            }
            char realname[64];
            if (which >= 0 && !rpm_query && !zypper_net_op &&
                execve_caller_persona(st, &pcf) && pcf.os_id[0]) {
                uint64_t rboff = 0;
                snprintf(realname, sizeof realname, "%s-%s", pcf.os_id, base);
                if (binstore_lookup(realname, &rboff) > 0) {
                    printf("[execve] pid=%d · '%s' → binario REAL '%s' (sin fachada)\n",
                           st->synthetic_pid, base, realname);
                    which = -1;      /* cae al camino normal del binstore */
                }
            }
            if (which >= 0 && execve_caller_persona(st, &pcf) &&
                lucas_persona_pkg_owns(&pcf, base)) {
                extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                    uint64_t, uint64_t, uint64_t, uint64_t);
                int is_suse = (strcmp(pcf.pkg, "zypper") == 0);
                printf("[execve] pid=%d · '%s' → %s %s facade (recon)\n",
                       st->synthetic_pid, base, pcf.os_id, base);
                execve_rpm_facade(st, argv, which, is_suse);
                return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
            }
        }
        if ((strcmp(base, "dpkg") == 0 || strcmp(base, "dpkg-query") == 0) &&
            execve_caller_is_debian(st)) {
            /* `apt install` drives dpkg to actually UNPACK/CONFIGURE the
             * downloaded .deb.  Those ACTION invocations must run the REAL dpkg
             * (contained in the session upper, with the real /var/lib/dpkg/status)
             * — only pure RECON (dpkg -l / --version / -s / --print-*) uses the
             * believable facade.  Without this, the facade no-op'd the install and
             * `apt install` resolved+downloaded but installed nothing. */
            int is_action = 0;
            for (int i = 1; argv && argv[i]; ++i) {
                const char *a = argv[i];
                if (!strcmp(a,"-i")||!strcmp(a,"--install")||!strcmp(a,"--unpack")||
                    !strcmp(a,"--configure")||!strcmp(a,"--triggers-only")||
                    !strcmp(a,"-a")||!strcmp(a,"--pending")||!strcmp(a,"-r")||
                    !strcmp(a,"--remove")||!strcmp(a,"-P")||!strcmp(a,"--purge")||
                    !strcmp(a,"--audit")||!strcmp(a,"-C")) { is_action = 1; break; }
            }
            if (!is_action) {
                extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                    uint64_t, uint64_t, uint64_t, uint64_t);
                printf("[execve] pid=%d · '%s' → Debian dpkg facade (recon)\n", st->synthetic_pid, base);
                int dprc = execve_dpkg_facade(st, argv);
                return lucas_sys_exit_group(st, (uint64_t)dprc, 0, 0, 0, 0, 0);
            }
            printf("[execve] pid=%d · '%s' install-action → REAL dpkg (contained)\n",
                   st->synthetic_pid, base);
            /* fall through to the real dpkg load below */
        }
    }
    /* Busybox applet stubs are EMPTY files; a #! script that shares the broad
     * applet path prefix (the /sbin/apk facade) must run as a script instead of
     * being captured by the busybox multi-call binary.  Probe the shebang first
     * for applet-prefix paths — empty stubs read 0 bytes (not a shebang) and
     * fall through to busybox unchanged; only real #! content diverts here. */
    if (path_is_busybox_applet(path)) {
        int64_t sb = execve_try_shebang(st, path, argv, envp);
        if (sb != SHEBANG_NOT_A_SCRIPT) return sb;
    }
    unsigned long elf_size = 0;
    const void *elf_bytes = resolve_path(st, path, &elf_size);
    if (!elf_bytes) {
        /* Not a binstore binary / busybox applet — maybe a #! script on the VFS
         * (a dpkg maintainer script in /var/lib/dpkg/info, …) outside the applet
         * prefix.  Honour the shebang before giving up. */
        if (!path_is_busybox_applet(path)) {
            int64_t sb = execve_try_shebang(st, path, argv, envp);
            if (sb != SHEBANG_NOT_A_SCRIPT) return sb;
        }
        printf("[execve] '%s' not found · returning ENOENT\n", path);
        return -(int64_t)2;   /* -ENOENT */
    }

    if (!lucas_elf_validate(elf_bytes, (size_t)elf_size)) {
        /* Not an ELF — it may be a #! script that resolve_path found as a file
         * (e.g. a dpkg maintainer postinst written into the VFS upper:
         * /var/lib/dpkg/info/<pkg>.postinst, a `#!/bin/sh` script).  Honour the
         * shebang in-orch (re-exec the interpreter) BEFORE bouncing -ENOEXEC back
         * to the guest — so sotOs's binfmt_script runs it directly (and a caller
         * without the shell's own ENOEXEC fallback still works). */
        int64_t sb = execve_try_shebang(st, path, argv, envp);
        if (sb != SHEBANG_NOT_A_SCRIPT) return sb;
        printf("[execve] '%s' failed ELF validation (not a shebang)\n", path);
        return -(int64_t)8;   /* -ENOEXEC */
    }

    /* HEAVY-EXEC RESPAWN · a LARGE attacker-installed binary (a Go editor like
     * `micro`, ~13 MB + a runtime that mmaps multi-MiB heap arenas) does not fit the
     * 32 MiB regular arena this in-place execve runs in, and an in-place execve
     * cannot swap its own arena → its Go runtime OOMs on the first heap mmap.
     * Bounce it into a fresh HEAVY box via the same exit+respawn launcher apk/python
     * use: capture the STAGED bytes (elf_bytes is the orch_spawn_stage buffer, valid
     * until another staging writer runs; retries do not reserve them) +
     * argv + env + session, flag orch, exit THIS box.  Only an interactive attacker
     * session (cow_session != 0), never an already-heavy pool box (pkg_install). */
    /* dnf5 is a SMALL binary (~1.6 MB) but on `makecache`/`install` it pulls
     * libsolv + librepo + libcurl worker threads and mmaps tens of MB of repo
     * metadata over real TLS — that overruns the regular forked arena's 8192
     * cslots and the kernel dumps its whole cspace (a cap-exhaustion panic, not
     * a userspace error), exactly the wall apt hit.  apk in the sotshell worked
     * precisely because it runs in the heavy pool.  So force the real Fedora dnf
     * into the same heavy arena regardless of ELF size — the launcher apt/apk/
     * micro already use.  Gated on a real interactive session (cow_session != 0)
     * and never a pool box (pkg_install), so no re-bounce loop. */
    const char *hx_base = path ? path : "";
    for (const char *p = hx_base; *p; ++p) if (*p == '/') hx_base = p + 1;
    int pm_needs_heavy = (strcmp(hx_base, "dnf") == 0 || strcmp(hx_base, "dnf5") == 0 ||
                          strcmp(hx_base, "microdnf") == 0 || strcmp(hx_base, "yum") == 0);
    if ((elf_size > LUCAS_HEAVY_EXEC_MIN || pm_needs_heavy) &&
        st->cow_session != 0 && !st->pkg_install) {
        extern int64_t      lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                 uint64_t, uint64_t, uint64_t, uint64_t);
        printf("[execve] pid=%d · '%s' (%lu bytes) exceeds the regular arena → "
               "heavy-arena respawn + exit\n", st->synthetic_pid, path, elf_size);
        orch_launch_request_heavy(&(orch_launch_image_t){
            .bytes = elf_bytes, .size = elf_size,
            .argv = argv, .envp = envp,
            .session = st->cow_session, .euid_root = st->euid_root,
        });
        return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
    }

    /* Save the ELF pointer for the in-place restart optimisation. */
    if (!g_busybox_elf) {
        g_busybox_elf = elf_bytes;
        g_busybox_elf_size = elf_size;
    }

    printf("[execve] pid=%d replacing image with '%s' (%lu bytes)\n",
           st->synthetic_pid, path, elf_size);

    /* ── /proc/self/exe SALE DE LA RUTA QUE SE EJECUTO, NO DE argv[0] ────────
     *
     * `exe_path` se llenaba en stack_setup.c y SOLO si argv[0] era absoluto.
     * Un shell pasa el nombre pelado —`cat`, no `/usr/bin/cat`— asi que para
     * casi todo proceso quedaba VACIO, y `truth_proc_exe` caia a su valor por
     * omision: `/bin/busybox`.  El resultado, en una caja que dice ser Fedora:
     *
     *   [root@rhel-web-01 /]# cat /proc/self/status
     *   Name:	busybox
     *   [root@rhel-web-01 /]# cat /proc/self/maps
     *   100000000-100100000 r-xp ... /bin/busybox
     *
     * El proceso informando sobre SI MISMO que es otro binario, de otra
     * distro.  Y ademas argv[0] no es la fuente correcta ni en Linux: lo elige
     * quien llama a execve y puede decir cualquier cosa — `/proc/self/exe` es
     * el ARCHIVO que se ejecuto.  Aqui lo tenemos exacto. */
    if (path && path[0] == '/') {
        /* EN musl, UN APPLET RESUELVE A /bin/busybox · en un Alpine real
         * `/bin/cat` es un ENLACE al multi-call y `/proc/self/exe` devuelve el
         * destino, no el enlace.  Decir `/usr/bin/cat` ahi seria tan falso como
         * decir `busybox` en una Fedora. */
        lucas_persona_t pce;
        const char *ep = path;
        if (path_is_busybox_applet(path) && execve_caller_persona(st, &pce) &&
            strcmp(pce.libc, "musl") == 0)
            ep = "/bin/busybox";
        size_t i = 0;
        for (; ep[i] && i + 1 < sizeof(st->exe_path); ++i) st->exe_path[i] = ep[i];
        st->exe_path[i] = '\0';
    }

    /* L3b-T6 in-place restart: if the child has a valid vspace (post-fork),
     * reuse it.  Only reload the DATA segment (write-able pages) and
     * allocate a new stack.  TEXT is identical and can stay. */
    /* WINE-M1 · a vfork child (vfork_parent_slot1 != 0) is STILL borrowing the
     * parent's PML4 here — st->client_vspace is the PARENT's.  The in-place
     * restart would reload DATA over the parent's live image and corrupt it.
     * Force the full-reload path so the child gets its OWN fresh vspace before
     * we resume the parent (below, post-SetSpace). */
    /* TUI-A6 · the in-place restart's whole premise is "TEXT is identical" — it
     * reloads only DATA over the SAME (static busybox) TEXT and never sets up an
     * interpreter.  A DYNAMIC target (glibc less/nano/vim via ld-linux) has a
     * different TEXT, needs PT_INTERP + relocation + the dynamic auxv, and must
     * set st->is_dynamic.  Force the full-reload path for any dynamic image so a
     * busybox `sh` exec'ing the real editors loads them correctly (else it would
     * splat less's DATA over busybox's TEXT and jump to an unrelocated entry). */
    /* Y LA PREMISA "TEXT is identical" HAY QUE VERIFICARLA, no suponerla.
     *
     * Las tres condiciones de abajo miraban el DESTINO (hay vspace, no es vfork,
     * no es dinamico) y ninguna miraba que el texto YA MAPEADO fuera el del
     * destino. Con un fork de por medio eso es falso:
     *
     *   TEXT lifetime · owner slot=1 pid=2 → sharer slot=2 pid=3 · 0x400000..0x600000
     *   [execve] pid=3 image replaced · entry=0x4038b1        <- lsb_release (busybox)
     *   [lucas] FAULT VMFault (slot=2) · faultIP=0x4038b1 addr=0x0 ifetch=0 fsr=0x6
     *   [doom-dbg] rip-bytes: 2e 00 00 00 e8 d6 09 e0 00 ...  <- NO es `48 31 ed`
     *
     * pid=3 forkeo de pid=2 (CPython corriendo pip) y comparte SU texto RO.
     * Despues execve `lsb_release`, que es busybox y es estatico, asi que las
     * tres condiciones daban true: se saltea la recarga de TEXT y se salta al
     * entry de busybox... encima del texto de CPython. Los bytes en el entry no
     * son los de busybox y el invitado ejecuta basura hasta escribir en 0.
     *
     * El comentario de TUI-A6 arriba ya anticipa esta forma para el caso
     * DINAMICO ("splat less's DATA over busybox's TEXT and jump to an
     * unrelocated entry") y lo guardo. El caso estatico->OTRO estatico quedo
     * afuera. Ver docs/known-gaps.md 9p.
     *
     * image_end es la huella: CPython 0x1b5d000, busybox 0x714000. Dos applets
     * de busybox dan el mismo valor, asi que el atajo se conserva para el caso
     * que lo motivo (ahorra ~512 frames por exec de applet). Si no coincide o
     * no se conoce, se cae al reload completo: mas lento y correcto. Equivocarse
     * hacia este lado no puede corromper nada. */
    uintptr_t tgt_image_end = lucas_elf_image_end(elf_bytes, (size_t)elf_size);
    bool same_image = (st->image_end != 0) && (tgt_image_end == st->image_end);
    if (!same_image && st->client_vspace != 0 && st->vfork_parent_slot1 == 0
        && !lucas_elf_is_dynamic(elf_bytes))
        printf("[execve] pid=%d · reload COMPLETO · el texto mapeado no es el del destino"
               " (image_end mapeado=0x%lx destino=0x%lx)\n",
               st->synthetic_pid, (unsigned long)st->image_end,
               (unsigned long)tgt_image_end);
    bool have_vspace = (st->client_vspace != 0) && (st->vfork_parent_slot1 == 0)
                       && !lucas_elf_is_dynamic(elf_bytes) && same_image;
    if (have_vspace) {
        printf("[execve] pid=%d in-place restart (reusing vspace)\n", st->synthetic_pid);
        /* Reload DATA segment to reinitialise global variables. */
        if (lucas_elf_reload_data(st, elf_bytes, (size_t)elf_size) != 0) {
            printf("[execve] elf_reload_data failed · falling back to full reload\n");
            have_vspace = false;  /* fall through to full reload */
        } else {
            /* In-place execve: keep brk_top and mmap_high_water as-is.
             * The child's vspace still has the fork-copied parent pages at
             * brk_base..brk_top and 0x40000000..mmap_high_water.  Resetting
             * to base values causes reserve_range_at failures because those
             * pages are already mapped.  By keeping the old high-water marks,
             * the brk/mmap handlers start from where the old pages end and
             * only reserve truly-free addresses.
             *
             * The new busybox image's first brk(0) query returns brk_top
             * (inherited from parent), and malloc grows the heap from there. */
            /* EN EL REINICIO EN SITIO EL HEAP NO SE MUEVE · ASI QUE SU BASE
             * TAMPOCO.
             *
             * Aqui se recalculaba `brk_base` desde el fin de carga de la imagen
             * NUEVA y ademas se le sumaba un jitter de hasta 256 MiB, mientras
             * `brk_top` y las paginas quedaban donde estaban — el comentario
             * decia que el jitter «solo corre la base reportada».  No es solo
             * eso: `lucas_sys_brk` RECHAZA todo `new_brk < brk_base`.
             *
             * Los numeros del caso real: `load_end(busybox)` = 0x800000, jitter
             * 253 MiB → brk_base = 0x10500000, con el heap heredado en
             * 0x10000000.  La base queda POR ENCIMA del tope, asi que el primer
             * `brk()` de crecimiento se rechaza, `malloc` devuelve NULL y el
             * proceso muere.  Se veia como la sesion SSH cayendose despues de
             * un `execve` que habia salido bien, sin ningun error antes.
             *
             * Es la misma familia que el heap que no estaba, en la otra rama:
             * dos registros del mismo hecho —donde empieza el heap y donde
             * llega— y uno se movio sin el otro.
             *
             * El jitter de base de heap SIGUE existiendo donde tiene sentido:
             * en la recarga completa, que crea un vspace nuevo y puede poner el
             * heap donde quiera.  Aqui no hay nada que randomizar: las paginas
             * ya estan. */
            printf("[orch] execve slot=%d in-place · brk heredado base=0x%lx top=0x%lx\n",
                   st->slot_index, (unsigned long)st->brk_base,
                   (unsigned long)st->brk_top);
            /* brk_base, brk_top y mmap_high_water intentionally NOT reset here. */
            st->entry_point = (uintptr_t)lucas_elf_entry(elf_bytes);
        }
    }

    if (!have_vspace) {
        /* Full reload path (first spawn, or in-place failed). */

        /* Bug #8 · the old client vspace (PML4 + page tables + the box's OWN
         * arena-backed frames) is about to be orphaned by the zeroing below.
         * Reclaim it FIRST so an exec-chain in one box (wine→preloader→wine, or
         * a fork child execing a dynamic image) doesn't accumulate dead vspaces
         * until the arena OOMs within one box lifetime.
         *
         * UAF-SAFETY GUARD (the v1.0.0 freeze hazard class):
         *  - vfork child (vfork_parent_slot1 != 0): st->client_vspace is the
         *    LIVE parent's borrowed PML4, NOT ours — reclaiming it would tear
         *    down the parent's address space.  Never reclaim; just drop it.
         *  - TEXT owner with a live forked sharer: the sharer holds RO cap-
         *    copies of OUR owned (cookie != 0) TEXT frames.  sel4utils
         *    free_page frees frames with a non-zero cookie via vka_utspace_free
         *    (returning the untyped) and SKIPS cookie==0 pages; so reclaiming
         *    here would dangle the sharer's copy.  Skip while a sharer is live —
         *    the arena revoke at box destroy (ordered-teardown) reclaims it
         *    safely later.
         * A forked child execing is itself SAFE: its shared TEXT has cookie==0
         * (free_page skips it, leaving the parent's originals intact); only its
         * OWN DATA/heap/stack (cookie != 0) are freed back to its arena. */
        if (st->client_vspace != 0 && st->vfork_parent_slot1 == 0 &&
            !sotbox_has_live_text_sharer(st->slot_index)) {
            extern void orch_reclaim_client_vspace(vspace_t *client_abs);
            printf("[execve] pid=%d reclaiming old vspace before full reload\n",
                   st->synthetic_pid);

            /* ── Y SUS REGIONES PEREZOSAS, QUE FIJAN HANDLES DEL BACKEND ─────
             *
             * Un mmap perezoso de biblioteca PINCHA el handle del backend: el
             * `close()` del guest no lo libera, para que las fallas por demanda
             * puedan seguir leyendo los bytes del .so.  Se liberaban SOLO al
             * destruir la sotbox — y un `execve` no destruye nada, reusa la
             * ranura.
             *
             * O sea que cada ejecucion de un binario dinamico dejaba fijado un
             * handle POR BIBLIOTECA, para siempre.  Los binarios de Fedora
             * enlazan seis o siete cada uno; a los cuarenta comandos el pool
             * global se acaba y la sesion empieza a contestar:
             *
             *   cat: error while loading shared libraries: libc.so.6:
             *        cannot open shared object file: Error 24
             *
             * Error 24 es EMFILE.  No lo vio nadie hasta que la bateria pudo
             * llegar al comando cuarenta — con ocho no se nota.
             *
             * Va justo aqui y no en el reinicio EN SITIO: alla el vspace se
             * conserva y las paginas viejas siguen mapeadas, asi que soltar la
             * region dejaria una falla por demanda sin de donde leer.  Aqui el
             * espacio se recupera entero y no queda nada que pueda faltar. */
            {
                extern void lucas_release_lazy_regions_unreferenced(lucas_state_t *st);
                lucas_release_lazy_regions_unreferenced(st);
            }
            orch_reclaim_client_vspace(&st->client_vspace_abs);
        }

        st->client_vspace = 0;
        /* Y DEJA DE COMPARTIR EL TEXTO DEL DUEÑO.  Un hijo de fork ejecutaba el TEXT del padre (copias RO de caps
         * de la arena del dueño, share_region_ro) hasta este exec; con un vspace nuevo ya no le debe nada.  Seguir
         * anotado como compartidor hacia que el desmontaje del dueño lo tratara como tal, y sus propios hijos
         * heredaban ese dueño (text_owner_slot transitivo en fork.c) aunque su texto fuera de ESTA arena: cuando
         * esta caja salia, nadie los desmontaba antes del revoke y morian en el primer ifetch. */
        st->text_owner_slot = -1;
        st->ro_shared_lo = st->ro_shared_hi = 0;
        memset(&st->client_vspace_abs,  0, sizeof(st->client_vspace_abs));
        memset(&st->client_vspace_data, 0, sizeof(st->client_vspace_data));
        st->brk_base          = 0;
        st->brk_top           = 0;
        /* HASTA DONDE LLEGA LA MEMORIA DEL HEAP TAMBIEN SE REINICIA.
         *
         * `brk_mapped_top` es un segundo registro del mismo hecho que las
         * paginas: dice hasta donde hay memoria de verdad, para que un
         * programa que achica y vuelve a crecer no pida un rango que ya tiene
         * («Range not available»).  Aqui arriba se acaba de RECLAMAR el vspace
         * entero: esas paginas ya no existen.  Se reiniciaban brk_base,
         * brk_top y mmap_high_water — y este no, asi que seguia afirmando que
         * el heap del programa ANTERIOR estaba mapeado.
         *
         * El efecto era total y silencioso: el primer brk() del programa nuevo
         * calculaba `bytes_needed = 0` —porque el tope viejo ya cubria el
         * rango pedido— no mapeaba nada, contestaba exito, y el programa
         * escribia en `brk_base + 8` sobre una pagina que no estaba:
         *
         *   FAULT VMFault addr=0x180000008 fsr=0x6
         *   non-syscall fault cap reached · suspending client
         *
         * O sea que TODO binario dinamico ejecutado desde un shell moria con
         * `Segmentation fault` antes de su primera instruccion util.  No se
         * notaba porque la persona por omision es Alpine y su busybox es
         * estatico; aparecio al abrir las cajas Debian y Fedora, que corren
         * bash y coreutils de glibc. */
        st->brk_mapped_top    = 0;
        st->mmap_high_water   = 0;
        st->stack_region_top  = 0;   /* -0 · clear so stack_setup allocates fresh */

        /* WINE-M1 · execve replaces the ENTIRE address space (POSIX).  The
         * fresh vspace created below has none of the old image's mappings, so
         * the old image's lazy file-backed regions and frame-less reservations
         * MUST be discarded too — they index the dead vspace.  Without this, a
         * post-execve VMFault inside an old lazy span is resurrected from the
         * stale (now-dangling) file handle into the NEW image: the wine launcher
         * lazily maps ntdll.so (~720 KiB) at 0x40000000, then execve's the
         * wine-preloader (full reload here), which maps the 14 KiB wine loader at
         * 0x40000000; a later fault at 0x40068xxx (inside the old ntdll.so span,
         * past the loader's 5 pages) was lazy-backed from the dead ntdll.so → the
         * loader ran ntdll code against a layout that no longer exists → a
         * non-canonical pointer deref → #GP (docs/wine-spike.md frontier).  Only
         * the full-reload path clears these; the in-place busybox-applet
         * optimisation (same ELF, mappings still valid) intentionally keeps them. */
        memset(st->lazy_regions, 0, sizeof(st->lazy_regions));
        memset(st->resv_regions, 0, sizeof(st->resv_regions));

        if (create_client_vspace(st) != 0) {
            printf("[execve] create_client_vspace failed\n");
            return -(int64_t)12;  /* -ENOMEM */
        }

        /* vDSO arc · Task 4 · re-map [vvar][vdso] at SOTOS_VDSO_BASE into the
         * fresh post-execve vspace (non-fatal · libc syscall fallback on miss). */
        if (lucas_map_vdso(st) != 0)
            printf("[execve] vDSO map failed · syscall fallback\n");

        /* WINE-M1 · choose the loader by whether the TARGET carries a PT_INTERP.
         *
         *  - HAS PT_INTERP (true dynamic · e.g. wineserver = PIE + /lib/ld-musl):
         *    lucas_elf_load_program loads the PIE at LUCAS_DYN_BIN_BASE + ld-musl
         *    at LUCAS_DYN_INTERP_BASE, sets st->is_dynamic, and makes
         *    lucas_stack_setup emit the dynamic auxv (AT_BASE/AT_PHDR/AT_ENTRY).
         *    The old static-only loader mapped it at its raw low p_vaddrs with no
         *    interp/relocation → it jumped to an unrelocated entry and VMFaulted.
         *
         *  - NO PT_INTERP (static, OR a no-interp PIE like the wine PRELOADER):
         *    keep the original static load path EXACTLY — in particular it does
         *    NOT touch st->is_dynamic, so the wine-preloader re-exec inherits the
         *    prior (dynamic launcher) image's is_dynamic + bin/interp bases and
         *    thus the dynamic-shaped auxv the preloader requires.  Routing the
         *    preloader through load_program (which sets is_dynamic=false) flipped
         *    that auxv to static-shaped and crashed the wine loader at 0x40068xxx. */
        bool target_is_dynamic = lucas_elf_is_dynamic(elf_bytes);
        if (target_is_dynamic) {
            st->entry_point     = (uintptr_t)lucas_elf_entry(elf_bytes);   /* overridden below */
            st->brk_base        = (uintptr_t)lucas_elf_load_end(elf_bytes);
            {
                uint32_t heap_jitter_mb = sotos_arc4random_uniform(256);
                st->brk_base += ((uintptr_t)heap_jitter_mb) << 20;
                st->brk_top = st->brk_base;
            }
            st->mmap_high_water = 0x40000000UL;
            /* Loads the main binary into the fresh vspace FIRST, then re-stages
             * the interpreter (so the shared orch_spawn_stage buffer holding
             * elf_bytes is reused only after the main image is mapped). */
            if (lucas_elf_load_program(st, elf_bytes, (unsigned long)elf_size) != 0) {
                printf("[execve] dynamic ELF load failed\n");
                return -(int64_t)8;   /* -ENOEXEC */
            }
            printf("[execve] slot=%d dynamic image · entry=0x%lx (interp) brk_base=0x%lx\n",
                   st->slot_index, (unsigned long)st->entry_point,
                   (unsigned long)st->brk_base);
        } else {
            /* Static / no-interp PIE path · UNCHANGED from the pre-WINE-M1 code. */
            if (lucas_elf_load_into_client(st, elf_bytes, (size_t)elf_size) != 0) {
                printf("[execve] ELF load failed\n");
                return -(int64_t)8;   /* -ENOEXEC */
            }
            st->entry_point     = (uintptr_t)lucas_elf_entry(elf_bytes);
            st->brk_base        = (uintptr_t)lucas_elf_load_end(elf_bytes);
            /* OBSD- HEAP-BASE-RANDOM (kbind-equivalent) · per-execve jitter so
             * a sotbox calling execve() does not get a deterministic brk_base.
             * 1 MiB aligned · max 256 MiB (keeps heap_top < mmap_base 0x40000000). */
            {
                uint32_t heap_jitter_mb = sotos_arc4random_uniform(256);
                st->brk_base += ((uintptr_t)heap_jitter_mb) << 20;
                st->brk_top = st->brk_base;
                printf("[orch] execve slot=%d brk_base jittered by %u MiB -> 0x%lx\n",
                       st->slot_index, (unsigned)heap_jitter_mb,
                       (unsigned long)st->brk_base);
            }
            st->mmap_high_water = 0x40000000UL;

            /* apk-fs · a static ET_EXEC (no PT_INTERP) execve'd from a DYNAMIC
             * parent (e.g. apk.static from debian-bash) must NOT inherit the
             * parent's dynamic-image state: stack_setup emits AT_BASE = interp_base
             * when is_dynamic, so a stale is_dynamic=1 gives the static binary a
             * bogus AT_BASE (the parent's 0x140000000) → musl static startup
             * dereferences AT_BASE+0x20 → VMFault.  Reset it here.  EXCEPTION: the
             * wine-preloader (no-PT_INTERP PIE) DELIBERATELY inherits the dynamic
             * launcher's auxv (comment above) — detect it by path and keep the
             * workaround.  (bin_phdr_vaddr is left to lucas_elf_load_into_client,
             * which sets the correct static value for AT_PHDR.) */
            if (!strstr(path, "wine-preloader")) {
                st->is_dynamic      = false;
                st->interp_base     = 0;
                st->bin_base        = 0;
                st->bin_entry_vaddr = 0;
            }
        }
    }

    /* Reset fds to clear any inherited pipe ends (execve semantics:
     * close CLOEXEC fds; for L3b close all non-stdio pipe fds). */
    #ifndef LX_O_CLOEXEC
    #define LX_O_CLOEXEC 02000000   /* O_CLOEXEC · x86_64 Linux */
    #endif
    /* apt's transport methods (/usr/lib/apt/methods/{http,store,gpgv}) are
     * forked from apt then execve'd; they communicate ONLY over their stdio
     * pipes (fd0/1/2) and never need apt's inherited data files.  apt does not
     * reliably mark those O_CLOEXEC, so the method inherited up to 5 of apt's
     * VFS fds (cache/status/lists/locks) on top of its own lazy-pinned lib-load
     * fds → ld.so EMFILE'd (Error 24) loading its closure during `apt install`
     * (apt holds more fds than during update).  Close ALL inherited VFS fds 3+
     * for a method execve so it starts with a clean table. */
    int is_apt_method = (path && strstr(path, "/apt/methods/") != NULL);
    for (int i = 3; i < LUCAS_MAX_FDS; ++i) {
        lucas_fd_t *e = &st->fds[i];
        /* POSIX execve PRESERVES non-CLOEXEC fds — including inherited pipe ends.
         * apt passes its dpkg status pipe via `--status-fd N` WITHOUT O_CLOEXEC
         * and expects dpkg to inherit it; an unconditional pipe-close here made
         * dpkg's `fcntl(N,F_GETFD)` return EBADF → "unable to read filedescriptor
         * flags for <status fd>" → exit 2, no unpack.  So close a pipe end only
         * when O_CLOEXEC is set (POSIX, every guest) OR for an apt transport
         * method (clean-table heuristic: methods talk only over fd0/1/2). */
        if (e->kind == LUCAS_FD_PIPE_READ && e->pipe &&
                   (is_apt_method || (e->flags & LX_O_CLOEXEC))) {
            lucas_pipe_close_reader(e->pipe);
            e->pipe = NULL;
            e->kind = LUCAS_FD_INVALID;
        } else if (e->kind == LUCAS_FD_PIPE_WRITE && e->pipe &&
                   (is_apt_method || (e->flags & LX_O_CLOEXEC))) {
            lucas_pipe_close_writer(e->pipe);
            e->pipe = NULL;
            e->kind = LUCAS_FD_INVALID;
        } else if (e->kind == LUCAS_FD_SOCKET && (e->flags & LX_O_CLOEXEC)) {
            /* Un socket con O_CLOEXEC/SOCK_CLOEXEC tambien se cierra (POSIX): antes
             * sobrevivia al exec, y el programa nuevo heredaba una conexion o un
             * listener que no sabia que tenia. */
            extern void lucas_socket_close_conn(lucas_state_t *, uint64_t);
            extern void lucas_unix_close_fd(lucas_state_t *, int);
            lucas_socket_close_conn(st, (uint64_t)i);
            lucas_unix_close_fd(st, i);
            memset(e, 0, sizeof(*e));
        } else if (e->kind == LUCAS_FD_VFS &&
                   (is_apt_method || (e->flags & LX_O_CLOEXEC))) {
            /* POSIX O_CLOEXEC close (every guest) + the apt-method clean-table. */
            if (e->mount && e->mount->ops && e->mount->ops->close && e->handle)
                e->mount->ops->close(e->mount->backend_state, e->handle);
            e->handle = NULL;
            e->mount  = NULL;
            e->kind   = LUCAS_FD_INVALID;
        } else if ((e->kind == LUCAS_FD_TIMERFD || e->kind == LUCAS_FD_SIGNALFD ||
                    e->kind == LUCAS_FD_INOTIFY || e->kind == LUCAS_FD_PIDFD ||
                    e->kind == LUCAS_FD_EVENTFD) && (e->flags & LX_O_CLOEXEC)) {
            /* Descriptores de eventos con CLOEXEC: close() sabe soltar cada uno. */
            extern int64_t lucas_sys_close(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
            (void)lucas_sys_close(st, (uint64_t)i, 0, 0, 0, 0, 0);
        }
    }

    /* execve(2) y las señales (POSIX): un handler instalado vuelve a SIG_DFL (el
     * codigo ya no existe en la imagen nueva), SIG_IGN se conserva, la mascara y
     * las pendientes se conservan, la pila alternativa se pierde y los timers
     * POSIX se borran.  Antes todo sobrevivia al exec: un `trap` del shell seguia
     * "instalado" en el programa que lanzaba. */
    for (int sg = 0; sg < 64; ++sg) {
        if (st->signal_handlers[sg] != 1 /*SIG_IGN*/) {
            st->signal_handlers[sg]  = 0;
            st->signal_flags[sg]     = 0;
            st->signal_restorers[sg] = 0;
            st->signal_sa_mask[sg]   = 0;
        }
    }
    st->sigaltstack_sp = 0; st->sigaltstack_size = 0;
    st->suspend_restore = 0;
    { extern void lucas_ptimers_drop_posix(lucas_state_t *); lucas_ptimers_drop_posix(st); }
    /* ITIMER_VIRTUAL/PROF se borran en exec (ITIMER_REAL no); la CPU consumida sigue contando (Linux). */
    st->itimer_cpu_deadline_ns[0] = st->itimer_cpu_deadline_ns[1] = 0;
    st->itimer_cpu_interval_ns[0] = st->itimer_cpu_interval_ns[1] = 0;

    /* Build the new stack with the new argv/envp. */
    if (lucas_stack_setup(st, argv, envp) != 0) {
        printf("[execve] stack_setup failed\n");
        return -(int64_t)12;  /* -ENOMEM */
    }

    /* Rebind the TCB to the vspace (required even for in-place restart to
     * ensure the ASID binding is current after fork created a new PML4).
     *
     * fault_ep_slot = 1: the badged fault EP was copied into client_cnode[1]
     * by lucas_client_setup.  This matches CLIENT_FAULT_EP_SLOT in client_setup.c.
     * Must pass 1 (not 0) so seL4 keeps delivering faults to orch's shared EP.
     * Passing 0 would unbind the fault EP and cause "cap fault in send phase". */
    seL4_Word cspace_root_data = api_make_guard_skip_word(
        seL4_WordBits - 4);  /* CLIENT_CNODE_BITS = 4 */
    int err = seL4_TCB_SetSpace(st->client_tcb,
                                 1 /* CLIENT_FAULT_EP_SLOT */,
                                 st->client_cnode, cspace_root_data,
                                 st->client_vspace, seL4_NilData);
    if (err) {
        printf("[execve] TCB_SetSpace failed (err=%d)\n", err);
        return -(int64_t)5;   /* -EIO */
    }

    /* WINE-M1 · the child's TCB is now bound to its OWN fresh vspace — it has
     * stopped borrowing the parent's address space, so the vfork contract is
     * satisfied.  Resume the parent parked in clone(CLONE_VM|CLONE_VFORK) now
     * (no-op when this isn't a vfork child).  Parent + exec'd child then run
     * concurrently on separate vspaces, exactly like a real post-vfork exec. */
    {
        extern void sotbox_vfork_resume_parent(lucas_state_t *child);
        sotbox_vfork_resume_parent(st);
    }

    /* Reset registers: new image starts at entry_point with the new stack.
     * rax = 0, rip = entry_point (NOT advanced — the new image starts here
     * directly, not via a syscall return path).
     * rcx = rip mirrors rip for the sysret path (belt-and-suspenders).
     * fs_base = 0: the new image will call arch_prctl to set up its own TLS. */
    seL4_UserContext regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip    = (seL4_Word)st->entry_point;
    regs.rsp    = (seL4_Word)st->stack_top;
    regs.rax    = 0;
    regs.rcx    = (seL4_Word)st->entry_point;
    regs.rflags = 0x202;   /* IF set, reserved bit 1 */
    /* fs_base = 0 · new musl startup will call arch_prctl SET_FS */

#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-orch_execve:337] tcb=%lu rax=0x%lx rip=0x%lx (execve reset)\n",
           (unsigned long)st->client_tcb,
           (unsigned long)regs.rax,
           (unsigned long)regs.rip);
#endif
    err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                   sizeof(regs)/sizeof(seL4_Word), &regs);
    if (err) {
        printf("[execve] WriteRegisters failed (err=%d)\n", err);
        return -(int64_t)5;
    }
    /* Linux descarta el estado x87/SSE en exec: la imagen nueva arranca con la
     * FPU del arranque (MXCSR 0x1f80, x87 CW 0x37f), no con la de la vieja.
     * CopyRegisters con seL4_X86_ResetFPU (parche de kernel 0005). */
    {
        int ferr = seL4_TCB_CopyRegisters(st->client_tcb, st->client_tcb, false, false,
                                          false, false, seL4_X86_ResetFPU);
        if (ferr) printf("[execve] CopyRegisters(ResetFPU) fallo err=%d · la FPU queda la de la imagen vieja\n", ferr);
    }

    /* execve(2): las señales con handler vuelven a SIG_DFL, porque el handler
     * era codigo de la imagen que se acaba de reemplazar; las ignoradas siguen
     * ignoradas, y la mascara y las pendientes se heredan.  La pila alternativa
     * tambien era de la imagen vieja.  Sin esto `sh -c "sleep 60"` dejaba al
     * sleep con el handler de SIGINT del sh: ^C se encolaba hacia una direccion
     * que ya no existia y el sleep no se cortaba nunca. */
    for (int i = 0; i < 64; ++i) {
        if (st->signal_handlers[i] != 1 /*SIG_IGN*/) st->signal_handlers[i] = 0;
        st->signal_flags[i]     = 0;
        st->signal_restorers[i] = 0;
        st->signal_sa_mask[i]   = 0;
    }
    st->sigaltstack_sp    = 0;
    st->sigaltstack_size  = 0;
    st->in_signal_handler = 0;
    st->sig_fpu_saved     = 0;

    printf("[execve] pid=%d image replaced · entry=0x%lx stack=0x%lx\n",
           st->synthetic_pid,
           (unsigned long)st->entry_point,
           (unsigned long)st->stack_top);

    /* PR 7 · shadow-announce the image replacement to procd so its proc_t
     * view flips to RUNNING and EV_EXEC_OK lands on the ring.  Procd
     * keeps the same slot · POSIX-correct identity is preserved across
     * the image swap.  Orch retains the seL4 mechanics above (vspace,
     * ELF map, register reset); the announce is informational for
     * procd's accounting + subscribers.
     *
     * procd_slot==0 means "no procd binding" (spawn announce failed or
     * the slot was reset between fork and the image swap · the announce
     * becomes a no-op then, mirroring the OP_EXIT fallback shape). */
    if (st->procd_slot != 0) {
        extern int orch_procd_exec(uint32_t caller_slot);
        int pd_rc = orch_procd_exec(st->procd_slot);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_EXEC announce failed rc=%d · sotbox continues\n",
                   pd_rc);
        }
        /* ABI v2 · comm changes on execve · update procd's comm (keeping the
         * existing cow_session) to the new binary's basename so the attacker's
         * `ps` reflects the program they exec'd, named.  comm-only update. */
        extern int orch_procd_set_session(uint32_t, uint32_t, const char *);
        const char *ebase = path;
        for (const char *q = path; q && *q; ++q) if (*q == '/') ebase = q + 1;
        orch_procd_set_session(st->procd_slot, st->cow_session, ebase);
    }

    /* Return LUCAS_EXEC_REPLY_RAW: the fault loop sends seL4_Reply (unblocking
     * the client's syscall entry) but does NOT overwrite our fresh registers. */
    return LUCAS_EXEC_REPLY_RAW;
}

/*
 * lucas_sys_execve — syscall handler for execve(path, argv, envp) [sysno=59].
 *
 * Reads path string and argv array from client vspace, then delegates to
 * sotbox_execve.  envp is ignored for L3b (busybox doesn't need it for
 * ls/grep).
 */
int64_t lucas_sys_execve(lucas_state_t *st,
                           uint64_t path_vaddr, uint64_t argv_vaddr,
                           uint64_t envp_vaddr,
                           uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_3; (void)_4; (void)_5;

    /* Copy the path string from client vspace. */
    char path[LUCAS_EXEC_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr,
                                     path, sizeof(path)) < 0) {
        printf("[execve] failed to copy path from client\n");
        return -(int64_t)14;  /* -EFAULT */
    }

    /* Un camino relativo se resuelve contra el cwd, como en Linux: apk corre sus
     * triggers con fchdir(raiz) + execve("lib/apk/exec/<pkg>.trigger"), y aca eso
     * caia en la busqueda por basename y daba ENOENT («script exited with error
     * 127» en cada `apk add` que traia ca-certificates). */
    if (path[0] != '\0' && path[0] != '/' && strchr(path, '/') != NULL) {
        extern void lucas_resolve_path(lucas_state_t *, const char *, char *, size_t);
        char abs[LUCAS_EXEC_PATH_MAX];
        lucas_resolve_path(st, path, abs, sizeof abs);
        if (abs[0] == '/') {
            printf("[execve] camino relativo '%s' → '%s'\n", path, abs);
            snprintf(path, sizeof path, "%s", abs);
        }
    }

    /* /proc/self/exe como objetivo de execve · un binario que se RE-EJECUTA.
     *
     * Media docena de casos de FcntlLockTest arrancan un ayudante con
     * execve("/proc/self/exe", {"--child_set_lock_on", ...}): el proceso se
     * vuelve a lanzar a si mismo con banderas distintas.  resolve_path mira el
     * BASENAME, y el basename de /proc/self/exe es "exe" — que no esta en el
     * binstore ni es un applet — asi que la respuesta era ENOENT y el caso
     * moria antes de tocar un solo lock.  El enlace ya se sabia resolver para
     * readlink (backends_proc.c); lo que faltaba era usar la MISMA verdad al
     * ejecutarlo.  De ahi truth_proc_exe y no una segunda tabla.
     *
     * /proc/<mi-pid>/exe es el mismo enlace escrito largo. */
    {
        char selfexe[64];
        snprintf(selfexe, sizeof selfexe, "/proc/%d/exe", st->synthetic_pid);
        if (strcmp(path, "/proc/self/exe") == 0 || strcmp(path, selfexe) == 0) {
            extern const char *truth_proc_exe(const lucas_state_t *);
            const char *real = truth_proc_exe(st);
            printf("[execve] '%s' → %s (self re-exec)\n", path, real);
            snprintf(path, sizeof path, "%s", real);
        }
    }

    /* Read argv array from client vspace. */
    /* ESTATICOS · 128 KB no entran en el stack del orch.  execve no es
     * reentrante (el orch atiende una syscall por vez), asi que un buffer
     * estatico no se pisa. */
    static char        argv_pool[LUCAS_EXEC_ARGV_BYTES];
    static const char *argv_local[LUCAS_EXEC_ARGV_MAX + 1];

    int n_argv = read_cstr_array_from_client(st, (uintptr_t)argv_vaddr,
                                              argv_pool, sizeof(argv_pool),
                                              argv_local, LUCAS_EXEC_ARGV_MAX);
    if (n_argv == -2) {
        printf("[execve] argv supera ARG_MAX · -E2BIG\n");
        return -(int64_t)7;   /* -E2BIG · lo que contesta Linux, no EFAULT */
    }
    if (n_argv < 0) {
        printf("[execve] failed to read argv from client\n");
        return -(int64_t)14;  /* -EFAULT */
    }
    argv_local[n_argv] = NULL;
    {
        char ab[256]; size_t ap = 0;
        for (int i = 0; i < n_argv && ap < sizeof(ab) - 1; i++) {
            int w = snprintf(ab + ap, sizeof(ab) - ap, "%s ", argv_local[i] ? argv_local[i] : "(null)");
            if (w < 0) break;
            ap += (size_t)w;
        }
        printf("[execve] pid=%d argv(%d): %s\n", st->synthetic_pid, n_argv, ab);
    }

    /* Read envp array from client vspace.  Previously execve passed an EMPTY env
     * (busybox applets don't need one) — but a real multi-stage loader does: Wine
     * re-execs `wine → wine-preloader → wine` and the inherited env (WINELOADER /
     * WINEDLLPATH / WINEPREFIX) MUST survive each hop, else the preloader can't
     * find the loader.  A larger pool (env is bigger than argv); on any failure or
     * a NULL envp, fall back to an empty env (matches the old behavior). */
    static char        envp_pool[LUCAS_EXEC_ENVP_BYTES];
    static const char *envp_local[LUCAS_EXEC_ENVP_MAX + 1];
    const char *const *envp_use = (const char *const *)envp_local;
    if (envp_vaddr) {
        int n_envp = read_cstr_array_from_client(st, (uintptr_t)envp_vaddr,
                                                 envp_pool, sizeof(envp_pool),
                                                 envp_local, LUCAS_EXEC_ENVP_MAX);
        if (n_envp == -2) {
            /* Antes se DESCARTABA el entorno entero en silencio y el hijo
             * arrancaba sin PATH ni HOME.  Linux contesta E2BIG. */
            printf("[execve] envp supera el limite · -E2BIG\n");
            return -(int64_t)7;
        }
        if (n_envp < 0) {
            printf("[execve] failed to read envp · proceeding with empty env\n");
            envp_local[0] = NULL;
        } else {
            envp_local[n_envp] = NULL;
            printf("[execve] pid=%d · forwarding %d env var(s) across execve\n",
                   st->synthetic_pid, n_envp);
        }
    } else {
        envp_local[0] = NULL;
    }

    /* PR 10 · shell-hook · if the target is a shell binary, rewrite
     * argv to source /etc/bashrc + /root/.bashrc before running the
     * intended command.  This runs BEFORE sotbox_execve so the rewritten
     * argv flows through the normal lucas_stack_setup path into the new
     * vspace.  No client-vspace writes; no register patching.
     *
     * The scratch buffer is sized for the worst-case wrapper string
     * ("source /etc/bashrc 2>/dev/null; source /root/.bashrc 2>/dev/null;
     *  exec sh" = ~80 chars) with comfortable headroom.  argv_pool is
     * left untouched so existing argv strings remain valid pointers.
     *
     * Failure modes:
     *   should_apply==0 · non-shell target · skip silently (preserves
     *                     the demo's Python / native ELF execve paths).
     *   apply returns 0 · already-wrapped argv (-c present) · skip.
     *   apply returns -1 · scratch too small · log + continue with
     *                     untouched argv (safer than blocking the
     *                     execve).
     */
    /* SSH canary-shell (Phase B): SKIP the shellhook for the interactive SSH
     * subtree (console_src == SSH_RING, inherited through fork).  busybox is a
     * multi-call binary — every applet the attacker runs (`cat`, `id`, `ls`)
     * is an execve("/bin/busybox", [applet,...]), whose path matches the
     * shellhook whitelist.  Rewriting it to the `. /root/.bashrc; exec sh`
     * wrapper would discard the real applet and the attacker would never see
     * `cat /etc/passwd` output.  The canary-.bashrc installing stays active for
     * the serial demo shell (console_src == SERIAL); over SSH, a working shell
     * that streams real canary content back is the higher-fidelity deception. */
    if (st->console_src != LUCAS_CONSOLE_SRC_SSH_RING &&
        lucas_shellhook_should_apply(path)) {
        static char shellhook_scratch[512];
        int rc = lucas_shellhook_apply(path, argv_local,
                                        LUCAS_EXEC_ARGV_MAX + 1,
                                        shellhook_scratch,
                                        sizeof(shellhook_scratch));
        if (rc < 0) {
            printf("[execve] shellhook apply failed · proceeding with "
                   "original argv\n");
        }
    }

    /* Spec B · exec signal (weight 8).  Forward to the anomaly and
     * apply the reply tier (reply-driven · no callback).  Fires before
     * the image swap so the attempt is scored even if exec later fails. */
    {
        int target = anomaly_forward_sync(st, ANOMALY_EV_EXEC, 0);
        if (target > 0) anomaly_apply_reply_tier(st, target);
    }

    return sotbox_execve(st, path,
                          (const char *const *)argv_local,
                          envp_use);
}
