/*
 * sotOs · orchestrator · sotbox_spawn entry.
 *
 * For L3a, sotbox_spawn is a thin wrapper around the existing
 * lucas_run_l1 from the sotOs-lucas static library.  It accepts the
 * ELF bytes (already located in orch's CPIO by the caller) and an
 * argv array, builds the seL4 environment from orch_vka()/etc., and
 * calls lucas_run_l1.
 *
 * lucas_run_l1 blocks the calling thread in the fault loop until the
 * client exits.  Multi-sotBox concurrency (T7+) introduces a multi-
 * client fault loop.  For now (L3a-T6) one sotBox at a time is fine.
 *
 * The orchestrator is a child process spawned by sotutils, NOT the
 * root task.  It does NOT have a bootinfo frame.  Its CSpace is laid
 * out per the sotutils enum:
 *   SOTUTILS_CNODE_SLOT      = 1 (root CNode)
 *   SOTUTILS_ENDPOINT_SLOT   = 2 (listen EP)
 *   SOTUTILS_PD_SLOT         = 3 (own VSpace root / PML4)
 *   SOTUTILS_ASID_POOL_SLOT  = 4 (ASID pool delegated from root)
 *   SOTUTILS_TCB_SLOT        = 5 (own TCB)
 *   SOTUTILS_FIRST_FREE      = 8 (start of allocman's free range)
 *
 * The orch allocman pool is 64 KiB.  We must NOT call
 * sotutils_bootstrap_vspace_leaky (it creates many paging-structure
 * objects and exhausts the metadata pool).  Instead we build a
 * minimal orch_vspace_t whose new_pages directly allocates frames
 * from the VKA and maps them into orch's own PML4 via sotutils_map_page.
 * This consumes just ~10 allocman entries per frame, keeping metadata
 * usage well within 64 KiB for the ~30 frames a typical LUCAS L2 run
 * needs for bookkeeping.
 */

#include <lucas/gm.h>
#include "../../dave/mach/macho.h"   /* maCH · Hito 9 · reconocer Mach-O */
#include <orch/sotbox.h>
#include <orch/proto.h>
#include <orch/arena.h>
#include <lucas/pledge.h>
#include <lucas/functor.h>
#include <sotos/random.h>
#include <sotos/pidrand.h>   /* C2 #10 · deterministic display_pid (ASLR-independent) */
#include <stdio.h>
#include <string.h>
#include <sotapi/sotapi.h>
#include <simple/simple.h>
#include <sotutils/vspace.h>
#include <sotutils/vspace_internal.h>
#include <sotutils/process.h>   /* SOTUTILS_* slot constants */
#include <sotutils/mapping.h>   /* sotutils_map_page */
#include <vka/vka.h>
#include <vka/object.h>
#include <vspace/vspace.h>
#include "oblob.h"
#include <lucas_l1.h>   /* from sotOs-lucas PUBLIC include dir (src/lucas/) */

/* From bootstrap.c. */
extern vka_t *orch_vka(void);

/* Storage for the "primary" (first-spawned) sotBox.
 * L3b: lucas_run_l1 allocates its state on the stack, so we need a place
 * for it to live for the lifetime of orch_fault_loop.  We use a static
 * here; a future multi-spawn extension would use a table. */
static lucas_state_t g_primary_st;
static int           g_primary_inited = 0;

/* ---------------------------------------------------------------------------
 * Minimal simple_t for orch (child process · no bootinfo).
 *
 * The orchestrator's CSpace was built by sotutils_configure_process_custom
 * with 14 bits.  sotutils always places caps at the fixed offsets defined
 * in SOTUTILS_* above.
 *
 * The only simple callback that lucas_run_l1 actually invokes:
 *   init_cap(sot_CapInitThreadASIDPool) → SOTUTILS_ASID_POOL_SLOT = 4
 * ---------------------------------------------------------------------------*/

static sot_cap_t orch_simple_init_cap(void *data, sot_cap_t cap_pos)
{
    (void)data;
    switch (cap_pos) {
        case sot_CapInitThreadASIDPool:  return SOTUTILS_ASID_POOL_SLOT;
        case sot_CapInitThreadVSpace:    return SOTUTILS_PD_SLOT;
        case sot_CapInitThreadCNode:     return SOTUTILS_CNODE_SLOT;
        case sot_CapInitThreadTCB:       return SOTUTILS_TCB_SLOT;
        default:                          return cap_pos;
    }
}

static sot_err_t orch_simple_asid_assign(void *data, sot_cap_t vspace)
{
    (void)data;
    return sot_X86_ASIDPool_Assign(SOTUTILS_ASID_POOL_SLOT, vspace);
}

static int      orch_simple_cap_count(void *d)    { (void)d; return 0; }
static sot_cap_t orch_simple_nth_cap(void *d, int n) { (void)d; (void)n; return sot_CapNull; }
static uint8_t  orch_simple_cnode_size(void *d)   { (void)d; return 18; /* 17->18 · apt pkgCache cslots · matches root/bootstrap.c */ }
static int      orch_simple_untyped_count(void *d){ (void)d; return 0; }
static sot_cap_t orch_simple_nth_untyped(void *d, int n, size_t *sb, uintptr_t *pa, bool *dev)
    { (void)d; (void)n; (void)sb; (void)pa; (void)dev; return sot_CapNull; }
static int      orch_simple_userimage_count(void *d) { (void)d; return 0; }
static sot_cap_t orch_simple_nth_userimage(void *d, int n) { (void)d; (void)n; return sot_CapNull; }
static int      orch_simple_core_count(void *d)  { (void)d; return 1; }
static void     orch_simple_print(void *d)        { (void)d; }

static void orch_simple_init(simple_t *s)
{
    memset(s, 0, sizeof(*s));
    s->data            = NULL;
    s->init_cap        = orch_simple_init_cap;
    s->ASID_assign     = orch_simple_asid_assign;
    s->cap_count       = orch_simple_cap_count;
    s->nth_cap         = orch_simple_nth_cap;
    s->cnode_size      = orch_simple_cnode_size;
    s->untyped_count   = orch_simple_untyped_count;
    s->nth_untyped     = orch_simple_nth_untyped;
    s->userimage_count = orch_simple_userimage_count;
    s->nth_userimage   = orch_simple_nth_userimage;
    s->core_count      = orch_simple_core_count;
    s->print           = orch_simple_print;
}

/* ---------------------------------------------------------------------------
 * Minimal vspace_t for orch (parent_vspace passed to lucas_run_l1).
 *
 * lucas_run_l1 uses parent_vspace in two ways:
 *
 *   (A) new_pages — called by sotutils_get_vspace to allocate the bookkeeping
 *       tree for the client vspace.  We bump-allocate frames from orch_vka()
 *       and map them into orch's PML4 (slot SOTUTILS_PD_SLOT=3).
 *
 *   (B) map_pages / unmap_pages — called by sotutils_elf_load (via
 *       load_segment in libsotutils/src/elf.c) to temporarily map each
 *       client page into the loader (=orch) address space so the ELF data
 *       can be memcpy'd.  The caller already has a valid frame cap in orch's
 *       CSpace; we just need to map it at a temporary vaddr and return that.
 *       unmap_pages with VSPACE_PRESERVE = NULL just unmaps without freeing.
 *
 * The bump range is 32 MB starting at 0x20000000 (well above orch's image
 * which is loaded at 0x400000-0x9e8000, and below the LUCAS mmap base
 * at 0x40000000).  32 MB = 8192 pages which is more than enough.
 *
 * We share the same bump allocator for (A) and (B).  Temporary loader
 * pages from (B) are never freed from the bump; they are just unmapped and
 * the vaddr is reused by the next call (we reset the bump back after each
 * unmap).  Because elf.c does exactly one map/unmap at a time we only ever
 * need one "active" loader slot.
 * ---------------------------------------------------------------------------*/

static long g_root_pages_total = 0;      /* kept for the status line: pages the orchestrator accounts for (no longer fed by a vspace emulation) */
long orch_root_pages_total(void) { return g_root_pages_total; }

#define ORCH_STAGE_MAX_BYTES (28u * 1024u * 1024u)   /* >= python3.12-static (24.4 MB) */
static uint8_t *g_stage_base = NULL;
static uint64_t g_stage_frames[ORCH_STAGE_MAX_BYTES / 4096];
static oblob_t  g_stage_blob;
#define ORCH_STAGE_VA 0x6b0000000000UL      /* where orch sees its staging region */

void *orch_spawn_stage(size_t bytes)
{
    if (bytes > ORCH_STAGE_MAX_BYTES) {
        printf("[orch] stage: %zu bytes exceeds ORCH_STAGE_MAX_BYTES (%u)\n",
               bytes, ORCH_STAGE_MAX_BYTES);
        return NULL;
    }
    if (g_stage_base == NULL) {
        if (oblob_init(&g_stage_blob, g_stage_frames, ORCH_STAGE_MAX_BYTES / 4096, ORCH_STAGE_VA, ORCH_STAGE_MAX_BYTES) != 0) {
            printf("[orch] stage: failed to map %u pages (%u MiB)\n",
                   ORCH_STAGE_MAX_BYTES / 4096, ORCH_STAGE_MAX_BYTES / (1024 * 1024));
            return NULL;
        }
        g_stage_base = (uint8_t *)ORCH_STAGE_VA;
        printf("[orch] stage: mapped %u MiB staging region @ %p\n",
               ORCH_STAGE_MAX_BYTES / (1024 * 1024), (void *)g_stage_base);
    }
    return g_stage_base;
}

static simple_t   g_simple;
static int        g_env_initialised = 0;

int orch_env_init(void) {
    if (g_env_initialised) return 0;

    orch_simple_init(&g_simple);

    g_env_initialised = 1;
    printf("[orch] env_init: simple ready\n");
    return 0;
}

extern int create_client_vspace(lucas_state_t *st);
/* MUST match the definition in src/lucas/elf_loader.c.  This was declared
 * `int` while the definition returns `bool`: under the SysV x86-64 ABI a bool
 * return only sets AL, so reading it as int is UB that happens to work only
 * because GCC/Clang zero-extend.  This is the security gate on every spawned
 * image — it does not get to depend on that. */
extern bool lucas_elf_validate(const void *elf_bytes, size_t elf_size);
extern uintptr_t lucas_elf_entry(const void *elf_bytes);
extern uint64_t lucas_elf_load_end(const void *elf_bytes);
extern int lucas_elf_load_into_client(lucas_state_t *st,
                                       const void *elf_bytes,
                                       unsigned long elf_size);
/* N3/D1 · static-or-dynamic program loader (honours PT_INTERP via ld-musl). */
extern int lucas_elf_load_program(lucas_state_t *st,
                                  const void *elf_bytes,
                                  unsigned long elf_size);
extern int lucas_stack_setup(lucas_state_t *st,
                              const char *const argv[],
                              const char *const envp[]);
extern int lucas_client_setup(lucas_state_t *st);
extern int lucas_client_resume(lucas_state_t *st);
extern void vfs_install_defaults(lucas_state_t *st);
extern int  sotbox_alloc_slot(lucas_state_t *st);
extern void lucas_fault_loop_reset_slot(int slot);

/* v2.4 · one-shot "route the NEXT spawn to the heavy (64 MiB) arena" request.
 * For a small ELF with a large runtime footprint (e.g. gtkspike.bin: 14 KiB but
 * a ~20 MiB GTK3 closure + big heap) that the ELF-size heavy heuristic misses.
 * Consumed + cleared inside the next sotbox_spawn_into. */
static int s_force_heavy_next = 0;
void sotbox_request_heavy_next(void) { s_force_heavy_next = 1; }
/* Like request_heavy, but the spawn ABORTS (-2) instead of silently falling back to
 * a regular arena if the heavy pool is busy — for boxes (a Go binary like micro)
 * that are GUARANTEED to OOM in a 32 MiB regular arena.  The caller retries. */
static int s_require_heavy_next = 0;
void sotbox_require_heavy_next(void) { s_force_heavy_next = 1; s_require_heavy_next = 1; }

/* v2.x · one-shot envp override for the next spawn (see the envp note in
 * sotbox_spawn_into).  Set by a handler that launches an unmodified app needing
 * a launcher-provided environment; consumed + cleared by the next spawn. */
static const char *const *s_spawn_envp_next = NULL;
/* La persona del PROXIMO spawn · ver lucas_l1.c (la eleccion del interprete).
 * Se consume una sola vez, como el envp: un valor que sobreviviera al spawn
 * se lo comeria el siguiente proceso, que puede ser de otra persona. */
static char g_spawn_persona_next[32];
void sotbox_spawn_set_persona_next(const char *os_id) {
    int i = 0;
    if (os_id) while (os_id[i] && i + 1 < (int)sizeof g_spawn_persona_next) {
        g_spawn_persona_next[i] = os_id[i]; ++i; }
    g_spawn_persona_next[i] = '\0';
}
const char *lucas_spawn_persona_next(void) {
    static char out[32];
    int i = 0;
    while (g_spawn_persona_next[i] && i + 1 < (int)sizeof out) {
        out[i] = g_spawn_persona_next[i]; ++i; }
    out[i] = '\0';
    return out;
}

void sotbox_spawn_set_envp_next(const char *const envp[]) { s_spawn_envp_next = envp; }
const char *const *orch_spawn_take_envp_override(void) {
    const char *const *e = s_spawn_envp_next; s_spawn_envp_next = NULL; return e;
}

/* The real init — parameterized on the state storage so multiple independent
 * sotboxes can coexist (P4a).  Behavior-identical to the old sotbox_init body
 * (operates on the caller-provided st; the g_primary_inited guard + set move
 * to the sotbox_init wrapper below). */
int sotbox_spawn_into(lucas_state_t *st, const void *elf_bytes, unsigned long elf_size,
                      const char *const argv[], int initial_tier,
                      uint64_t pledge_mask, bool trusted) {
    if (orch_env_init() != 0) return -1;

    memset(st, 0, sizeof(*st));
    st->simple        = &g_simple;
    st->tier          = initial_tier;       /* L6: Tier 1 = Silenced Mode */
    st->trusted       = trusted;             /* SP1: operator-trusted · tier-pinned by lucas_set_tier */
    st->functor       = lucas_functor_for_tier(initial_tier); /* sotFS-: silent init */
    st->silenced_write_count = 0;
    st->cwd[0] = '\0';   /* fidelity · fresh cwd ("/") per spawn · no cross-session bleed */
    /* obsd-: propagate pledge from spawn message; 0 means use default PLEDGE_ALL. */
    st->pledge = (pledge_mask == 0) ? PLEDGE_ALL : pledge_mask;
    if (pledge_mask == 0) {
        /* Make the wide-open default AUDIBLE.  Every attacker-facing spawn
         * lands here — the SSH honey shell and the heavy-exec respawn of an
         * attacker-supplied binary both pass 0 — so the pledge mitigation this
         * project advertises is inert exactly where it would matter, and it was
         * inert silently.
         *
         * Arming it is NOT a drop-in change and is deliberately left out of
         * this commit: the existing PLEDGE_T_SHELL template omits PLEDGE_VMINFO
         * (include/lucas/pledge.h), so a dynamically-linked busybox would trip
         * on its first mmap, and a pledge violation does not fail the call — it
         * promotes the sotbox a tier and returns synthetic success
         * (lucas/dispatch.c).  A wrong mask therefore degrades the deception
         * silently rather than erroring.  Building a correct mask needs a
         * measured syscall trace of the honey shell first. */
        printf("[pledge] sotbox spawn · UNPLEDGED (PLEDGE_ALL) · tier=%d trusted=%d\n",
               initial_tier, (int)trusted);
    }
    st->pledge_violations = 0;

    int slot = sotbox_alloc_slot(st);
    if (slot < 0) {
        printf("[orch] sotbox_spawn_into: sotbox_alloc_slot failed\n");
        return -1;
    }
    st->slot_index = slot;
    st->parent_slot = -1;
    st->parent_proc_id = 0;
    st->child_storage_idx = -1;
    st->text_owner_slot = -1;   /* v1.0-rc1 · primary spawn owns its own TEXT */
    st->synthetic_pid   = slot + 1;
    /* OBSD- PID-DISPLAY · sotbox-visible pid · C2 #10 · reproducible-by-design
     * (deterministic in synthetic_pid · never 0) · drawn from a SEPARATE stateless
     * PRNG so the entropy-seeded arc4random/ASLR stream is untouched.
     * synthetic_pid stays sequential for internal LUCAS/anomaly state indexing. */
    st->display_pid = sotbox_pid_display_for(st);   /* 9w · desde proc_id */
    /* v0.10-fix: each fresh sotBox gets a clean non-syscall-fault budget. */
    lucas_fault_loop_reset_slot(slot);
    printf("[orch] sotbox_spawn_into: slot=%d pid=%d display_pid=%u\n",
           slot, st->synthetic_pid, (unsigned int)st->display_pid);

    /* P2a · all this sotbox's OWN objects (PML4/TCB/CNode/IPC frame + ELF/stack
     * frames + client-side page-tables) come from a dedicated arena untyped, so
     * sotbox_destroy reclaims them wholesale via revoke.  orch's parent-vspace
     * bookkeeping + staging stay on orch_vka() (NOT routed — see arena.h note). */
    /* A large guest (CPython · python3.12-static is 24 MiB ≈ 6000+ frame-cslots
     * + heap + 2.6 MiB stdlib) exceeds a regular arena (8192 cslots / 32 MiB) →
     * route it to the HEAVY arena (borrows cslots + a 64 MiB untyped from the
     * allocman on demand). Threshold 16 MiB: only python crosses it (busybox 1.1,
     * chocodoom 2.2, doom 0.5). One heavy box at a time.
     *
     * v2.4 · a SMALL ELF can still have a HUGE runtime footprint: gtkspike.bin is
     * 14 KiB but drags a 57-lib GTK3 closure (~20 MiB eagerly-seeded) + a big
     * heap (pango/cairo/GObject) → it OOM'd in a regular arena (GLib-ERROR
     * "failed to allocate 131072 bytes" → G_BREAKPOINT/int3).  An explicit
     * one-shot request (sotbox_request_heavy_next) routes such a box to heavy. */
    if (elf_size > (16u * 1024u * 1024u) || s_force_heavy_next) {
        int require = s_require_heavy_next;   /* heavy-exec respawn: MUST be heavy or abort */
        s_force_heavy_next = 0; s_require_heavy_next = 0;
        st->arena = sotbox_heavy_acquire();
        if (!st->arena) {
            if (require) {
                /* A regular arena is guaranteed too small for this box (a Go binary's
                 * runtime OOMs) — better to abort + let the caller retry once a heavy
                 * slot frees than to silently degrade into a doomed regular arena. */
                printf("[orch] sotbox_spawn_into: heavy REQUIRED but pool busy · abort (caller retries)\n");
                sotbox_set_state(st, SOTBOX_STATE_FAILED);
                sotbox_free_slot(slot);
                return -2;   /* distinct from -1 · heavy-unavailable, retryable */
            }
            printf("[orch] sotbox_spawn_into: heavy arena unavailable · regular fallback (likely too small)\n");
        }
    } else {
        st->arena = NULL;
    }
    if (!st->arena) st->arena = sotbox_arena_acquire();
    if (!st->arena) {
        printf("[orch] sotbox_spawn_into: no free arena · teardown pool exhausted\n");
        sotbox_set_state(st, SOTBOX_STATE_FAILED);
        sotbox_free_slot(slot);
        return -1;
    }

    /* ── daVE · un PE32+ se carga por otro camino ──────────────────────────
     *
     * La MISMA ranura, la misma arena, el mismo vspace, el mismo TCB, el mismo
     * endpoint de fault y el mismo bucle.  Lo distinto es como se carga la
     * imagen y a donde sale el despacho.  Un segundo camino de spawn seria el
     * defecto de siempre: dos sitios donde arreglar lo mismo. */
    if (elf_size >= 2 && ((const unsigned char *)elf_bytes)[0] == 'M'
                      && ((const unsigned char *)elf_bytes)[1] == 'Z') {
        extern int dave_box_load(lucas_state_t *, const void *, size_t);
        printf("[orch] sotbox_spawn_into: firma MZ · caja daVE (ABI NT)\n");
        if (create_client_vspace(st) != 0) {
            printf("[orch] sotbox_spawn_into: create_client_vspace failed\n");
            goto fail;
        }
        if (dave_box_load(st, elf_bytes, (size_t)elf_size) != 0) goto fail;
        if (lucas_client_setup(st) != 0) {
            printf("[orch] sotbox_spawn_into: client_setup failed\n");
            goto fail;
        }
        if (lucas_client_resume(st) != 0) {
            printf("[orch] sotbox_spawn_into: client_resume failed\n");
            goto fail;
        }
        st->sot_objects_owned = 1;
        st->forked             = 0;
        printf("[orch] sotbox_spawn_into done · slot=%d · daVE\n", slot);
        return 0;
    }

    /* ── maCH · HITO 9 · un Mach-O se RECONOCE antes de rechazarse ────────
     *
     * Sin esto, un ejecutable de Darwin sale por «ELF validation failed»: una
     * linea cierta y completamente inutil.  No dice que el binario ES valido,
     * ni de que arquitectura, ni que le falta al sistema — y quien la lee
     * concluye que el archivo esta roto.
     *
     * Es el mismo criterio que el Hito 8 aplico al .NET y que el Hito 7
     * aplicaba al PE32 antes de poder correrlo: el MOTIVO del rechazo ES
     * telemetria.  Cero stubs silenciosos vale tambien para los formatos que
     * no se cargan. */
    if (dave_macho_sniff(elf_bytes, (size_t)elf_size) != DAVE_MACHO_NONE) {
        dave_macho_t mh;
        if (dave_macho_parse(elf_bytes, (size_t)elf_size, &mh) == 0) {
            if (mh.kind == DAVE_MACHO_FAT) {
                printf("[maCH] HITO 9 · Mach-O FAT · %u arquitecturas · %s\n",
                       (unsigned)mh.n_arch, dave_macho_verdict(&mh));
            } else {
                printf("[maCH] HITO 9 · Mach-O %s · %s · %s · %u segmentos · "
                       "%u dylibs%s%s%s\n",
                       mh.kind == DAVE_MACHO_64 ? "64" : "32",
                       dave_macho_cpu_name(mh.cputype, mh.cpusubtype),
                       dave_macho_filetype_name(mh.filetype),
                       (unsigned)mh.n_segments, (unsigned)mh.n_dylibs,
                       mh.has_main ? " · LC_MAIN" : "",
                       mh.has_unixthread ? " · LC_UNIXTHREAD" : "",
                       mh.has_signature ? " · FIRMADO" : " · SIN FIRMA");
                printf("[maCH] HITO 9 · no se carga · %s\n",
                       dave_macho_verdict(&mh));
            }
        } else {
            printf("[maCH] HITO 9 · la firma es de Mach-O pero la cabecera no "
                   "es coherente · no se carga\n");
        }
        goto fail;
    }

    if (!lucas_elf_validate(elf_bytes, elf_size)) {
        printf("[orch] sotbox_spawn_into: ELF validation failed\n");
        goto fail;
    }
    st->entry_point = lucas_elf_entry(elf_bytes);
    /* Initialise brk_base from ELF load end so the heap doesn't alias
     * the stack (which sits at LUCAS_MMAP_BASE / vspace_new_sized_stack). */
    st->brk_base        = (uintptr_t)lucas_elf_load_end(elf_bytes);
    st->brk_top         = st->brk_base;
    st->mmap_high_water = 0x40000000UL;   /* canonical mmap area */

    /* OBSD- HEAP-BASE-RANDOM (kbind-equivalent) · per-spawn jitter
     * of brk_base so cross-sotbox heap layout is unpredictable.
     * 1 MiB aligned · keeps brk pages aligned for sotnet/sotfs I/O.
     * Max offset 256 MiB · keeps heap_top < mmap_base (0x40000000). */
    uint32_t heap_jitter_mb = sotos_arc4random_uniform(256);
    st->brk_base += ((uintptr_t)heap_jitter_mb) << 20;
    st->brk_top = st->brk_base;  /* reset top to new base */
    printf("[orch] sotbox slot=%d brk_base jittered by %u MiB -> 0x%lx\n",
           slot, (unsigned int)heap_jitter_mb,
           (unsigned long)st->brk_base);

    if (create_client_vspace(st) != 0) {
        printf("[orch] sotbox_spawn_into: create_client_vspace failed\n");
        goto fail;
    }

    /* vDSO arc · Task 4 · map [vvar][vdso] at SOTOS_VDSO_BASE into the fresh
     * guest vspace (non-fatal · libc falls back to the syscall path on miss). */
    if (lucas_map_vdso(st) != 0)
        printf("[orch] sotbox_spawn_into: vDSO map failed · syscall fallback\n");

    /* N3/D1 · dynamic-aware load (PT_INTERP → ld-musl at a PIE base).  For
     * dynamic binaries this overrides st->entry_point (→ ld-musl entry) and
     * brk_base (→ above the high load bases); static binaries are unchanged. */
    if (lucas_elf_load_program(st, elf_bytes, elf_size) != 0) {
        printf("[orch] sotbox_spawn_into: elf_load failed\n");
        goto fail;
    }

    /* envp · default minimal Linux env, OR a caller-supplied override for the
     * next spawn (v2.x · an unmodified off-the-shelf app — e.g. gtk3-demo —
     * expects the LAUNCHER to set GDK_BACKEND, WAYLAND_DISPLAY, the XDG dirs and
     * fontconfig, unlike our fixtures that self-setenv in main).  One-shot. */
    static const char *def_envp[] = { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm", NULL };
    extern const char *const *orch_spawn_take_envp_override(void);
    const char *const *envp = orch_spawn_take_envp_override();
    if (!envp) envp = def_envp;
    if (lucas_stack_setup(st, argv, envp) != 0) {
        printf("[orch] sotbox_spawn_into: stack_setup failed\n");
        goto fail;
    }

    /* DOOM-DBG · pin which setup step clobbers a client text frame (large
     * static binaries only). Verify-only after stack_setup. */
    if (st->trusted) {
        extern int lucas_verify_text_pages(lucas_state_t *, const void *, int, const char *);
        lucas_verify_text_pages(st, elf_bytes, 0, "post-stack");
    }

    if (lucas_client_setup(st) != 0) {
        printf("[orch] sotbox_spawn_into: client_setup failed\n");
        goto fail;
    }

    vfs_install_defaults(st);

    /* Pre-install stdin/stdout/stderr. */
    for (int i = 0; i < 3; ++i) {
        st->fds[i].kind   = LUCAS_FD_STDIO;
        st->fds[i].is_std = true;
        st->fds[i].mount  = NULL;
        st->fds[i].handle = NULL;
        st->fds[i].cursor = 0;
        st->fds[i].flags  = 0;
        st->fds[i].pipe   = NULL;
    }

    /* DOOM-DBG · verify+repair the client text immediately before resume —
     * heals any frame clobbered during stack/client setup so the box executes
     * the real code (vs. foreign frame content). */
    if (st->trusted) {
        extern int lucas_verify_text_pages(lucas_state_t *, const void *, int, const char *);
        lucas_verify_text_pages(st, elf_bytes, 1, "pre-resume");
    }

    if (lucas_client_resume(st) != 0) {
        printf("[orch] sotbox_spawn_into: client_resume failed\n");
        goto fail;
    }

    /* DOOM-DBG · probe the victim text page the instant Resume returns — the
     * box has NOT been scheduled yet (orch is still on-CPU), so this reads the
     * exact handoff state.  Corrupt here => the corruption is at/before Resume
     * (verify-vs-real-PTE divergence or the resume path); clean here => the box
     * (or a concurrent orch thread) corrupts it once it runs. */
    {
        extern void lucas_doom_probe(const char *tag);
        lucas_doom_probe("spawn:post-resume(handoff)");
    }

    /* P2a · the client's seL4 objects (vspace/TCB/CNode/IPC frame/fault EP)
     * are now fully built and the child is resumed.  Mark this sotbox as the
     * owner so sotbox_destroy() reclaims them at reap.  Failure paths above
     * returned early, so the flag stays 0 and destroy is a no-op for them. */
    st->sot_objects_owned = 1;
    st->forked             = 0;

    printf("[orch] sotbox_spawn_into done · slot=%d\n", slot);
    return 0;

fail:
    sotbox_set_state(st, SOTBOX_STATE_FAILED);
    if (st->arena) { sotbox_arena_revoke(st->arena, st->synthetic_pid); st->arena = NULL; }
    sotbox_free_slot(slot);
    return -1;
}

/* The primary single-spawn path keeps its exact old semantics: a thin wrapper
 * around sotbox_spawn_into on g_primary_st, gated by g_primary_inited. */
int sotbox_init(const void *elf_bytes, unsigned long elf_size,
                const char *const argv[], int initial_tier,
                uint64_t pledge_mask, bool trusted) {
    if (g_primary_inited) {
        printf("[orch] sotbox_init: already initialised (use ORCH_OP_VALIDATE for multi-spawn)\n");
        return -1;
    }
    int rc = sotbox_spawn_into(&g_primary_st, elf_bytes, elf_size, argv,
                               initial_tier, pledge_mask, trusted);
    if (rc == 0) g_primary_inited = 1;
    return rc;
}

/* ---------------------------------------------------------------------------
 * sotbox_reset_primary — called after orch_fault_loop() returns (all sotBoxes
 * from the previous spawn have exited and their slots have been freed).
 * Clears g_primary_inited so sotbox_init() can service the next ORCH_OP_SPAWN.
 *
 * NOTE: we do NOT reset g_parent_vspace_bump because the pages allocated in
 * the bump range are owned by orch's VKA and remain mapped in orch's PML4.
 * Reusing the same bump range would double-map frames that are still tracked
 * by the VKA.  The bump range (0x20000000-0x28000000, 128 MiB VA) has room
 * for many sequential spawns before it can be exhausted.
 * ---------------------------------------------------------------------------*/
void sotbox_reset_primary(void)
{
    g_primary_inited = 0;
    memset(&g_primary_st, 0, sizeof(g_primary_st));
    printf("[orch] sotbox_reset_primary · ready for next spawn\n");
}

/*
 * sotbox_spawn — legacy shim for callers that still want the blocking model.
 * For L3b this is no longer used directly by main.c; kept for compilation.
 */
int sotbox_spawn(const void *elf_bytes, unsigned long elf_size,
                  const char *const argv[]) {
    if (orch_env_init() != 0) return -1;
    return lucas_run_l1(&g_simple,
                         elf_bytes, elf_size, argv);
}

/* ---------------------------------------------------------------------------
 * L4-T3: accessors for orch's env singletons, used by spawn_native.c.
 * ---------------------------------------------------------------------------*/
simple_t  *orch_simple(void) {
    orch_env_init();
    return &g_simple;
}

