/*
 * sotOs · LUCAS L1 entry implementation.
 *
 * Phase 1: receive host env + ELF bytes from root.
 * Phase 2: validate ELF, walk PT_LOAD segments (Task 6-7).
 * Phase 3: allocate client vspace, map segments, set up stack (Task 8-9).
 * Phase 4: allocate client TCB, fault EP, configure (Task 10).
 * Phase 5: enter fault loop until client exits (Tasks 11-21).
 */

#include <sot/io.h>
#include "lucas_l1.h"
#include <lucas/persona_session.h>
#include "state.h"
#include "elf_loader.h"
#include "stack_setup.h"
#include "client_setup.h"
#include "fault_loop.h"

#include <lucas/vfs.h>
#include <lucas/gm.h>
#include <orch/arena.h>
#include <stdio.h>
#include <string.h>

/* Slot allocator supplied by the orchestrator (sotbox_table.c).
 * The lucas library is always statically linked into orch, so these
 * symbols resolve at link time from src/orch/sotbox_table.c. */
extern int  sotbox_alloc_slot(lucas_state_t *st);
extern void sotbox_free_slot(int slot);

/* LUCAS_DYN_BIN_BASE / _INTERP_BASE / _BRK_BASE are defined in state.h
 * (shared with the MSYSCALL text-range check in fault_loop.c). */

/* Interp bytes come from the binstore (mirrors execve.c busybox fetch). */
extern void *orch_spawn_stage(size_t bytes);
extern long  binstore_lookup(const char *name, uint64_t *offset_out);
extern long  binstore_read(const char *name, void *buf, size_t cap);

/* The sotbox's VSpace object, from its arena.  Page tables live inside it (a pool of GM_VSPACE_PAGES pages), and what is mapped where is the
 * arena guest's table (lucas/gm.h): there is nothing else to bootstrap. */
#define GM_VSPACE_PAGES 512

int create_client_vspace(lucas_state_t *st) {
    if (!st->arena) {
        printf("[lucas] create_client_vspace: no arena\n");
        return -1;
    }
    if (st->client_vspace == 0 && gm_vspace_new(st, GM_VSPACE_PAGES)) {
        printf("[lucas] VSpace alloc failed\n");
        return -1;
    }
    printf("[lucas] client vspace ready (cptr=%lu)\n", (unsigned long)st->client_vspace);
    return 0;
}

/*
 * lucas_elf_load_program — load a validated program (static OR dynamic) into
 * the ALREADY-CREATED client vspace, setting st->entry_point and, for dynamic
 * binaries, the auxv state (bin_* and interp_base) and brk_base.  A static-pie
 * is a dynamic one without interpreter.
 *
 * Shared by lucas_run_l1 (initial slot-0 boot) and sotbox_init (spawn.c, the
 * fixture-spawn path) so both honour PT_INTERP.  Static path is unchanged
 * (sotutils_elf_load at fixed vaddrs); dynamic path loads the PIE at
 * LUCAS_DYN_BIN_BASE + ld-musl at LUCAS_DYN_INTERP_BASE and jumps to ld-musl.
 */
int lucas_elf_load_program(lucas_state_t *st, const void *elf_bytes,
                           unsigned long elf_size)
{
    st->is_dynamic = lucas_elf_is_dynamic(elf_bytes);

    if (!st->is_dynamic) {
        /* Static ET_EXEC: unchanged path (sotutils_elf_load, fixed vaddrs). */
        st->entry_point = lucas_elf_entry(elf_bytes);
        if (lucas_elf_load_into_client(st, elf_bytes, elf_size) != 0) {
            printf("[lucas] segment mapping failed\n");
            return -1;
        }
        return 0;
    }

    /* Dynamic PIE: load the binary at BIN_BASE, then ld-musl at INTERP_BASE,
     * then jump to ld-musl's entry. */
    char interp[128] = {0};
    const bool self = !lucas_elf_get_interp(elf_bytes, (size_t)elf_size, interp, sizeof(interp));   /* static-pie */
    printf("[lucas] dynamic ELF · interp='%s'\n", self ? "(ninguno: se reubica solo)" : interp);
    /* Un espacio nuevo: sin el tramo de la imagen anterior ni sus protecciones.  El tramo lo anota solo el cargador
     * estatico (lucas_elf_load_into_client); sin esto un dinamico se quedaba con el del programa anterior (busybox:
     * 0x400000..0x714000), que fork y lucas_copy_to_client leen.  En cero fork usa su ventana por omision, donde un
     * dinamico no tiene nada mapeado (su imagen va en LUCAS_DYN_BIN_BASE), y el chequeo de texto no aplica. */
    st->img_lo = st->img_hi = st->img_rw_lo = 0;
    st->ro_shared_lo = st->ro_shared_hi = 0;
    memset(st->prot_ranges, 0, sizeof(st->prot_ranges));
    st->prot_overflow = 0;
    /* SE GUARDA · `st->interp_path` existia, lo LEIA /proc/self/maps y NADIE lo
     * escribia nunca.  Un campo leido y jamas asignado: la lectura caia siempre
     * al valor por omision, que estaba escrito a mano como
     * `/lib/ld-musl-x86_64.so.1`.
     *
     * O sea que un `cat /proc/self/maps` en una sesion Debian o Fedora —de
     * glibc— mostraba el cargador de MUSL, que es de los tells mas caros que
     * hay: dice la familia entera de la distro de un vistazo, y lo dice el
     * proceso sobre SI MISMO.
     *
     * El dato estaba aqui, en una variable local, a una linea de distancia. */
    if (st) {
        size_t il = 0;
        while (interp[il] && il + 1 < sizeof(st->interp_path)) {
            st->interp_path[il] = interp[il]; ++il;
        }
        st->interp_path[il] = '\0';
    }

    /* 1. Load the main binary at BIN_BASE and capture its phdr/entry BEFORE
     *    re-staging clobbers elf_bytes. */
    if (lucas_elf_load_at_base(st, elf_bytes, elf_size,
                               LUCAS_DYN_BIN_BASE) != 0) {
        printf("[lucas] binary base-load failed\n");
        return -1;
    }
    st->bin_base        = LUCAS_DYN_BIN_BASE;
    st->bin_phdr_vaddr  = LUCAS_DYN_BIN_BASE + lucas_elf_phdr_vaddr(elf_bytes);
    st->bin_phnum       = lucas_elf_phnum(elf_bytes);
    st->bin_phent       = lucas_elf_phentsize(elf_bytes);
    st->bin_entry_vaddr = LUCAS_DYN_BIN_BASE + lucas_elf_entry(elf_bytes);

    if (self) {
        /* Sin cargador: entra directo al programa, y AT_BASE va en 0, como en Linux. */
        st->interp_base = 0;
        st->entry_point = st->bin_entry_vaddr;
        st->brk_base = st->brk_top = st->brk_mapped_top = LUCAS_DYN_BRK_BASE;
        printf("[lucas] static-pie ready · bin_base=0x%lx entry=0x%lx phdr=0x%lx phnum=%u\n", (unsigned long)st->bin_base,
               (unsigned long)st->entry_point, (unsigned long)st->bin_phdr_vaddr, st->bin_phnum);
        return 0;
    }

    /* 2. Fetch ld-musl from the binstore by its basename.  The INTERP path is
     *    an absolute "/lib/..." string; the binstore is keyed by basename. */
    const char *base = interp;
    for (const char *p = interp; *p; ++p) if (*p == '/') base = p + 1;

    /* ── Y EL CARGADOR TAMBIEN PUEDE SER EL DE LA PERSONA ─────────────────
     *
     * Todo binario dinamico de x86_64 nombra el MISMO intérprete
     * (`/lib64/ld-linux-x86-64.so.2`), asi que buscarlo por nombre base daba
     * siempre el mismo: el de Debian.  Eso es lo que impedia darle a una
     * persona su propia glibc, y esta escrito como limitacion conocida en
     * lucas_persona_rewrite: el `libc.so.6` de openSUSE Leap (2.38) importa
     * simbolos GLIBC_PRIVATE que solo exporta SU ld.so, asi que con el cargador
     * de Debian ni arranca el shell.
     *
     * Con esto, una persona que traiga su propio `<os_id>-ld-linux-x86-64.so.2`
     * lo usa, y la que no, sigue con el compartido.  Es el mismo idiom que ya
     * resuelve los binarios (`<os_id>-<nombre>` y si no, el comun), asi que
     * agregar una distro no toca este archivo. */
    char pbase[96];
    const char *use = base;
    uint64_t ld_off = 0;
    long ld_size = -1;
    {
        extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
        extern const char *lucas_spawn_persona_next(void);
        lucas_persona_t pl;
        const char *osid = NULL;
        if (st && st->cow_session &&
            lucas_persona_session_get(st->cow_session, &pl) && pl.os_id[0])
            osid = pl.os_id;
        /* EL SHELL DE LA SESION TODAVIA NO TIENE SESION.
         *
         * Es el PRIMER proceso de la sesion: cuando se carga, `cow_session`
         * aun es 0, asi que preguntarle a la sesion por su persona contesta
         * «no se» justo para el proceso que mas importa.  Quien lo arma SI
         * sabe cual es (main.c ya elige `<os_id>-bash` con ese dato), y lo
         * deja anotado para el proximo spawn — mismo idiom que el envp. */
        if (!osid) osid = lucas_spawn_persona_next();
        if (osid && osid[0]) {
            int pk = snprintf(pbase, sizeof pbase, "%s-%s", osid, base);
            /* un nombre que no cabe no esta en el almacen (sus nombres son de menos de 64 bytes): no se busca su mitad */
            long ps = (pk > 0 && (size_t)pk < sizeof pbase) ? binstore_lookup(pbase, &ld_off) : -1;
            if (ps > 0) {
                use = pbase; ld_size = ps;
                printf("[lucas] interp de la persona '%s' → '%s'\n", osid, pbase);
            }
        }
    }
    if (ld_size <= 0) ld_size = binstore_lookup(base, &ld_off);
    if (ld_size <= 0) {
        printf("[lucas] interp '%s' not in binstore\n", base);
        return -1;
    }
    base = use;
    void *ld_buf = orch_spawn_stage((size_t)ld_size);
    if (!ld_buf || binstore_read(base, ld_buf, (size_t)ld_size) != ld_size) {
        printf("[lucas] interp '%s' binstore read failed\n", base);
        return -1;
    }
    if (!lucas_elf_validate(ld_buf, (size_t)ld_size)) {
        printf("[lucas] interp failed ELF validation\n");
        return -1;
    }

    /* 3. Load ld-musl at INTERP_BASE and set the entry to its entrypoint. */
    if (lucas_elf_load_at_base(st, ld_buf, (size_t)ld_size,
                               LUCAS_DYN_INTERP_BASE) != 0) {
        printf("[lucas] interp base-load failed\n");
        return -1;
    }
    st->interp_base = LUCAS_DYN_INTERP_BASE;
    st->entry_point = LUCAS_DYN_INTERP_BASE + lucas_elf_entry(ld_buf);
    st->brk_base    = LUCAS_DYN_BRK_BASE;
    st->brk_top     = st->brk_base;
    /* Y el tope MAPEADO con ellos · una ranura reutilizada lo traeria del
     * inquilino anterior y el primer brk() no mapearia nada.  Es el mismo
     * olvido que rompia execve (ver orch/execve.c), un nivel mas arriba. */
    st->brk_mapped_top = st->brk_base;
    printf("[lucas] dynamic ready · bin_base=0x%lx interp_base=0x%lx "
           "entry=0x%lx phdr=0x%lx phnum=%u\n",
           (unsigned long)st->bin_base, (unsigned long)st->interp_base,
           (unsigned long)st->entry_point, (unsigned long)st->bin_phdr_vaddr,
           st->bin_phnum);
    return 0;
}

int lucas_run_l1(const void *elf_bytes,
                 unsigned long elf_size,
                 const char *const argv[])
{
    lucas_state_t st;
    memset(&st, 0, sizeof(st));
    st.arena         = sotbox_arena_acquire();
    if (!st.arena) {
        printf("[lucas] no free arena for the first sotbox\n");
        return -1;
    }

    int slot = sotbox_alloc_slot(&st);
    if (slot < 0) {
        printf("[lucas] sotbox_alloc_slot failed · table full\n");
        return -1;
    }
    st.slot_index = slot;
    printf("[lucas] sotbox slot=%d allocated\n", slot);

    printf("[lucas] L1 starting · elf=%p size=%lu · environment borrowed from root\n",
           elf_bytes, elf_size);

    if (!lucas_elf_validate(elf_bytes, elf_size)) {
        printf("[lucas] ELF validation failed · aborting client\n");
        return -1;
    }
    if (create_client_vspace(&st) != 0) {
        printf("[lucas] client vspace setup failed · halting\n");
        return -1;
    }

    /* vDSO arc · Task 4 · map [vvar][vdso] at SOTOS_VDSO_BASE into the fresh
     * guest vspace.  Non-fatal: a miss only means guest libc uses the
     * clock_gettime syscall fallback instead of the vDSO fast-path. */
    if (lucas_map_vdso(&st) != 0)
        printf("[lucas] vDSO map failed · guest libc uses syscall fallback\n");

    if (lucas_elf_load_program(&st, elf_bytes, elf_size) != 0) {
        printf("[lucas] program load failed · halting\n");
        return -1;
    }
    printf("[lucas] all segments mapped · entry=0x%lx\n",
           (unsigned long)st.entry_point);

    static const char *envp[] = { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm", NULL };
    if (lucas_stack_setup(&st, argv, envp) != 0) {
        printf("[lucas] stack setup failed · halting\n");
        return -1;
    }

    if (lucas_client_setup(&st) != 0) {
        printf("[lucas] client TCB setup failed · halting\n");
        return -1;
    }

    /* Install default VFS mounts (T2-T4 backends). */
    vfs_install_defaults(&st);

    /* Pre-install stdin/stdout/stderr in the fd table.  Their is_std
     * flag short-circuits the read/write handlers to the stdio path
     * (write goes straight to sot_putc). */
    for (int i = 0; i < 3; ++i) {
        st.fds[i].kind   = LUCAS_FD_STDIO;
        st.fds[i].is_std = true;
        st.fds[i].mount  = NULL;
        st.fds[i].handle = NULL;
        st.fds[i].cursor = 0;
        st.fds[i].flags  = 0;
        st.fds[i].pipe   = NULL;
    }

    if (lucas_client_resume(&st) != 0) {
        printf("[lucas] client resume failed · halting\n");
        return -1;
    }

    lucas_fault_loop(&st);
    printf("[lucas] L1 demo complete · final state code=%d\n", st.exit_code);
    sotbox_free_slot(st.slot_index);
    printf("[lucas] sotbox slot=%d freed\n", st.slot_index);
    return st.exit_code;
}
