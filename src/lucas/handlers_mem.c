/*
 * sotOs · LUCAS · memory handlers · brk, mmap.
 *
 * L1 scope: brk grows a contiguous heap region; mmap supports only
 * MAP_ANONYMOUS|MAP_PRIVATE (added in T18).
 *
 * obsd-: guard pages + ASLR jitter in lucas_sys_mmap (spec §12.7.3).
 */

#include "handlers.h"
#include "state.h"
#include "fmap_invalidate.h"
#include <lucas/linux_abi.h>
#include <lucas/mpk.h>
#include <sotos/random.h>
#include <orch/arena.h>   /* SOTBOX_ARENA_CSLOTS · the per-sotbox frame budget */
#include <stdint.h>       /* UINTPTR_MAX · sel4utils's RESERVED marker */



#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>
#include <vspace/vspace.h>
#include <vka/object.h>
#include <stdio.h>
#include <string.h>
extern int g_orch_quiet;   /* v2.9 · operator `watch` quiet mode (suppress per-mmap spam) */

/* DOOM-DBG · write-path paddr watch (defined in handlers_fs.c).  Flags any
 * client-frame WRITE whose dest physical frame == the chocodoom text frame. */
void lucas_doom_watch_frame(seL4_CPtr frame, uintptr_t client_vaddr, const char *tag);

#define LUCAS_BRK_BASE  0x10000000UL    /* fixed location for heap */

int64_t lucas_sys_brk(lucas_state_t *st, uint64_t new_brk,
                       uint64_t _a1, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* Initialize brk on first call. */
    if (st->brk_base == 0) {
        st->brk_base = LUCAS_BRK_BASE;
        st->brk_top  = LUCAS_BRK_BASE;
    }
    if (st->brk_mapped_top < st->brk_top) st->brk_mapped_top = st->brk_top;

    if (new_brk == 0) {
        /* Query · return current brk_top. */
        return (int64_t)st->brk_top;
    }
    if (new_brk < st->brk_base) {
        return (int64_t)st->brk_top;  /* Linux semantics: refuse, return current */
    }
    if (new_brk == st->brk_top) {
        return (int64_t)st->brk_top;
    }

    if (new_brk > st->brk_top) {
        /* RLIMIT_DATA acota el heap.  Linux compara el tamaño que QUEDARIA
         * contra el limite y, si no entra, NO mueve el break — y brk(2) de la
         * libc traduce "el break no llego a donde pedi" en -1/ENOMEM.
         *
         * Aceptar siempre era una promesa que el programa no pidio: el que
         * llama a setrlimit(RLIMIT_DATA) esta acotandose a proposito, muchas
         * veces para que un bug de crecimiento se manifieste como un fallo
         * temprano en vez de comerse la maquina.  (gVisor: ExceedLimitData,
         * ExceedLimitDataPrlimit, ExceedLimitDataPrlimitPID, y del otro lado
         * NoExceedLimitData, que pide un byte con el limite en infinito.) */
        if (st->rlim_data_set &&
            (uint64_t)(new_brk - st->brk_base) > st->rlim_data_cur) {
            printf("[brk] pid=%d heap %lu > RLIMIT_DATA %lu · el break no se mueve\n",
                   st->synthetic_pid, (unsigned long)(new_brk - st->brk_base),
                   (unsigned long)st->rlim_data_cur);
            return (int64_t)st->brk_top;
        }
        /* Se reserva desde donde REALMENTE llega la memoria, no desde donde
         * esta el break.  Si el programa achico y vuelve a crecer, las paginas
         * de esa franja ya son suyas: pedirlas de nuevo es pedir un rango que
         * ya tiene, y sel4utils contesta "Range not available". */
        uintptr_t cur_top    = (st->brk_mapped_top + 4095) & ~4095UL;
        uintptr_t target_top = (new_brk + 4095) & ~4095UL;
        size_t bytes_needed = (target_top > cur_top) ? (target_top - cur_top) : 0;

        /* Crecer sobre una franja que ya estaba reservada (achicar y volver a
         * crecer) tiene que entregar CEROS, igual que en Linux: ahi el achique
         * desmapea y el crecimiento trae paginas limpias.  Aca las paginas
         * sobreviven, asi que hay que limpiarlas a mano — si no, un calloc
         * posterior recibe restos del heap anterior.  Es la misma clase de
         * fuga que el agujero de archivo que devolvia bytes de otro archivo:
         * memoria que el programa cree virgen y no lo es. */
        {
            extern int lucas_copy_to_client_raw(lucas_state_t *, uintptr_t, const void *, size_t);
            static const uint8_t zero_pg[4096];
            uintptr_t reuse_lo = (st->brk_top + 4095) & ~4095UL;
            uintptr_t reuse_hi = target_top < cur_top ? target_top : cur_top;
            for (uintptr_t va = reuse_lo; va < reuse_hi; va += 4096u)
                (void)lucas_copy_to_client_raw(st, va, zero_pg, 4096);
        }

        if (bytes_needed > 0) {
            /* L2 fix: use vspace API (with reservation) so the mapping is
             * registered in vspace_t metadata, allowing copy_from/to_client
             * to find frame caps via vspace_get_cap. */
            size_t pages = bytes_needed / 4096;
            reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                          (void *)cur_top,
                                                          bytes_needed,
                                                          seL4_ReadWrite, 1);
            if (res.res == NULL) {
                printf("[lucas] sys_brk: vspace_reserve_range_at failed\n");
                return (int64_t)st->brk_top;
            }
            int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                 (void *)cur_top,
                                                 pages, 12, res);
            if (err) {
                printf("[lucas] sys_brk: vspace_new_pages_at_vaddr failed (err=%d)\n", err);
                vspace_free_reservation(&st->client_vspace_abs, res);
                return (int64_t)st->brk_top;
            }
        }
    } else {
        /* El achique NO devuelve paginas (no hay munmap de heap todavia), pero
         * el break SI baja: eso es lo que brk(2) promete, y malloc lo usa.  La
         * memoria sigue reservada — por eso brk_mapped_top no se toca. */
    }

    st->brk_top = new_brk;
    if (st->brk_mapped_top < st->brk_top) st->brk_mapped_top = st->brk_top;
    return (int64_t)st->brk_top;
}

/* MAP_SHARED bit · not in lucas/linux_abi.h yet, defined locally to keep
 * U5 within its allowed file scope. */
#ifndef LX_MAP_SHARED
#define LX_MAP_SHARED   0x01
#endif
/* MAP_FIXED_NOREPLACE (Linux 4.17+) · map at EXACTLY addr, fail (EEXIST) if any
 * page is occupied — never relocate, never replace.  Wine's try_map_free_area
 * probes for a free span for the PE image with this flag and rejects+retries any
 * mmap that does not return the requested address; honouring addr verbatim (via
 * the fresh-reserve path, which fails if occupied) stops that probe loop, which
 * otherwise retypes a fresh frame per attempt and exhausts the arena untyped. */
/* MAP_32BIT · el nucleo TIENE que devolver una direccion por debajo de 2^32.
 * Estaba sin implementar: el asignador ignoraba el flag y entregaba donde
 * estuviera su puntero incremental.  El caso Map32Bit de gVisor pasaba o
 * fallaba segun cuantos mmap hubieran corrido antes — o sea, por suerte, y
 * un dia el bump cruzo los 4 GiB (0x103219000) y se puso rojo.  Un test que
 * pasa por donde quedo un contador no estaba midiendo nada. */
#define LX_MAP_32BIT 0x40
#ifndef LX_MAP_FIXED_NOREPLACE
#define LX_MAP_FIXED_NOREPLACE 0x100000
#endif

/* ── MAP_32BIT · ELEGIR POR DEBAJO DE 2^32 ────────────────────────────────
 *
 * Linux atiende este flag desde una ventana baja propia, y quien lo pide es
 * porque NECESITA punteros de 32 bits.  Devolver una direccion alta no es una
 * aproximacion: es la respuesta equivocada a una pregunta explicita.
 *
 * Estaba sin implementar y el caso Map32Bit de gVisor pasaba o fallaba segun
 * cuantos mmap hubieran corrido antes — o sea por suerte.  Un dia el puntero
 * incremental cruzo los 4 GiB (0x103219000) y se puso rojo; el test no estaba
 * midiendo la caja, estaba midiendo donde habia quedado un contador.
 *
 * Devuelve 1 y escribe `out` si entra; 0 si la ventana se agoto, y entonces el
 * llamador sigue por el camino general (mejor una direccion alta que un ENOMEM
 * donde Linux entrega algo). */
static int lucas_pick_32bit(lucas_state_t *st, size_t length, uintptr_t *out)
{
    if (st->mmap32_high_water == 0) st->mmap32_high_water = LUCAS_MMAP32_BASE;
    uintptr_t c = st->mmap32_high_water
                + (uintptr_t)sotos_arc4random_uniform(16) * 4096;
    uintptr_t e = (c + length + 0xFFFUL) & ~0xFFFUL;
    if (e <= c || e > LUCAS_MMAP32_TOP) return 0;
    st->mmap32_high_water = e + 4096;   /* pagina de guarda, como el general */
    *out = c;
    return 1;
}

/* ---- PROTPRES · the protection-exception table ---------------------------
 *
 * See lucas_prot_range_t in state.h for why this exists. Two rules keep it
 * honest:
 *
 *   - Recording a span first PUNCHES IT OUT of every existing entry. Without
 *     that, an mprotect(RW) over a previously PROT_NONE span would leave the
 *     old entry standing and fork would re-apply a protection the guest had
 *     already lifted -- a lie that only shows up in the child.
 *   - Only departures from seL4_ReadWrite are stored. A lookup that finds
 *     nothing means "the default", which is what the overwhelming majority of
 *     pages are.
 */
static inline int prot_is_rw(seL4_CapRights_t r) {
    return r.words[0] == seL4_ReadWrite.words[0];
}

/* Remove [vs,ve) from every recorded span · trimming, splitting or freeing as
 * the overlap requires. Returns 0, or -1 if a split needed a slot and none was
 * free (the caller reports it; silently dropping a protection is exactly the
 * failure mode this table exists to prevent). */
static int lucas_prot_punch(lucas_state_t *st, uintptr_t vs, uintptr_t ve) {
    int rc = 0;
    for (int i = 0; i < LUCAS_MAX_PROT_RANGES; ++i) {
        lucas_prot_range_t *p = &st->prot_ranges[i];
        if (!p->in_use) continue;
        if (ve <= p->vstart || vs >= p->vend) continue;        /* disjoint */
        if (vs <= p->vstart && ve >= p->vend) { p->in_use = false; continue; }
        if (vs > p->vstart && ve < p->vend) {                  /* split in two */
            int f = -1;
            for (int j = 0; j < LUCAS_MAX_PROT_RANGES; ++j)
                if (!st->prot_ranges[j].in_use) { f = j; break; }
            if (f < 0) { rc = -1; p->vend = vs; continue; }     /* keep the low half */
            st->prot_ranges[f] = (lucas_prot_range_t){
                .in_use = true, .vstart = ve, .vend = p->vend, .rights = p->rights };
            p->vend = vs;
            continue;
        }
        if (vs <= p->vstart) p->vstart = ve;                   /* trim the front */
        else                 p->vend   = vs;                   /* trim the back  */
    }
    return rc;
}

void lucas_prot_note(lucas_state_t *st, uintptr_t vstart, uintptr_t vend,
                     seL4_CapRights_t rights) {
    if (!st || vend <= vstart) return;
    vstart &= ~0xFFFUL;
    vend    = (vend + 0xFFFUL) & ~0xFFFUL;
    if (lucas_prot_punch(st, vstart, vend) != 0) {
        ++st->prot_overflow;
        printf("[protpres] pid=%d table full while splitting 0x%lx..0x%lx · a "
               "forked child may inherit RW where the guest asked for less "
               "(overflows=%u)\n",
               st->synthetic_pid, (unsigned long)vstart, (unsigned long)vend,
               st->prot_overflow);
    }
    if (prot_is_rw(rights)) return;      /* the default needs no entry */
    for (int i = 0; i < LUCAS_MAX_PROT_RANGES; ++i) {
        if (st->prot_ranges[i].in_use) continue;
        st->prot_ranges[i] = (lucas_prot_range_t){
            .in_use = true, .vstart = vstart, .vend = vend, .rights = rights };
        return;
    }
    ++st->prot_overflow;
    printf("[protpres] pid=%d protection table FULL · 0x%lx..0x%lx not recorded "
           "· a forked child will inherit RW there (overflows=%u)\n",
           st->synthetic_pid, (unsigned long)vstart, (unsigned long)vend,
           st->prot_overflow);
}

/* The rights a page should be mapped with in a fresh copy of this vspace.
 * Defaults to seL4_ReadWrite, which is what every unrecorded page is. */
seL4_CapRights_t lucas_prot_lookup(const lucas_state_t *st, uintptr_t vaddr) {
    if (st) {
        for (int i = 0; i < LUCAS_MAX_PROT_RANGES; ++i) {
            const lucas_prot_range_t *p = &st->prot_ranges[i];
            if (p->in_use && vaddr >= p->vstart && vaddr < p->vend)
                return p->rights;
        }
    }
    return seL4_ReadWrite;
}

/* N3/D3 · register a lazy file-backed region (span reserved, no frames yet). */
static int lucas_lazy_register(lucas_state_t *st, uintptr_t vstart, uintptr_t vend,
                               uint64_t file_off, uint64_t file_len,
                               seL4_CapRights_t rights, reservation_t res,
                               const void *mount, void *handle) {
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        if (st->lazy_regions[i].in_use) continue;
        /* ── EL MAPEO RETIENE EL ARCHIVO ──────────────────────────────────
         *
         * Igual que en Linux: cerrar el fd no invalida el mapeo.  Sin esto el
         * backend devolvia el handle a su pool, un `open` posterior lo
         * reciclaba, y los faults de esta region leian por un slot con
         * `in_use=false` — EBADF pagina tras pagina, la pagina en ceros, y la
         * ejecucion saltando adentro.  Ver vfs.h · pin. */
        {
            const vfs_mount_t *mm = (const vfs_mount_t *)mount;
            if (mm && mm->ops && mm->ops->pin && handle)
                mm->ops->pin(mm->backend_state, handle, 1);
        }
        st->lazy_regions[i] = (lucas_lazy_region_t){
            .in_use = true, .vstart = vstart, .vend = vend,
            .file_off = file_off, .file_len = file_len, .rights = rights,
            .res = res, .mount = mount, .handle = handle,
            .owner_slot = st->slot_index };
        return 0;
    }
    return -1;  /* table full */
}

/* Release every lazy region's PINNED VFS backend handle at sotbox teardown.
 * A lazy file-backed mmap (e.g. a shared library) keeps its backend handle open
 * past the guest's close() (close() skips op_close when lazy_pinned, so on-demand
 * faults can still read the .so bytes).  Nothing freed those handles when the
 * sotbox exited → the GLOBAL backend handle pools (e.g. sysroot's g_handles[])
 * leaked one slot per mapped library per launch.  Harmless when dynamic apps were
 * small + few (the pins stayed under the old cap of 16); a 57-lib GTK3 app — or
 * just many app launches over time — exhausts the pool.  sotbox_destroy calls
 * this (frames are reclaimed by the arena revoke; these handles are NOT, so this
 * is the only place they're freed).  op_close is pure bookkeeping (marks the
 * slot free) — no vspace/cap ops — so ordering vs the arena revoke is irrelevant.
 *
 * NOTE (fork): a forked child inherits COPIES of the parent's lazy_regions that
 * alias the SAME backend handles; if such a child were torn down independently it
 * would free a handle the parent still faults through.  Today only dynamic apps
 * have lazy regions and none of them fork (static fixtures have zero lazy
 * regions, so this loop is a no-op for them), so the alias never arises.  A
 * future forking dynamic guest would need per-handle refcounting here. */
/* ── LO MISMO, PERO PARA `execve` · SOLO LO QUE NADIE MAS USA ───────────────
 *
 * Un mmap perezoso PINCHA el handle del backend y el `close()` del guest no lo
 * libera, para que las fallas por demanda puedan seguir leyendo el .so.  Eso se
 * soltaba SOLO al destruir la sotbox — y un `execve` no destruye nada, reusa la
 * ranura.  Cada binario dinamico dejaba un handle fijado POR BIBLIOTECA, y a
 * los cuarenta comandos el pool global se acababa: EMFILE.
 *
 * Pero soltarlas TODAS en execve rompe: el handle lo comparten la region y el
 * fd del guest, y `execve` CONSERVA los fds (lo dice POSIX).  Cerrar el handle
 * con un fd todavia apuntandolo es un uso despues de liberar — medido: `rpm
 * -qa` pasaba de dar un error honesto a matar la sesion.
 *
 * Asi que se libera la region solo si NINGUN fd abierto tiene su handle.  En la
 * practica eso cubre el caso que importa: `ld.so` cierra el fd apenas mapea, o
 * sea que para cuando llega el execve la region ya es la unica duena. */
void lucas_release_lazy_regions_unreferenced(lucas_state_t *st) {
    if (!st) return;
    int freed = 0, kept = 0;
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        lucas_lazy_region_t *r = &st->lazy_regions[i];
        if (!r->in_use) continue;
        /* SOLO LAS PROPIAS · una region heredada de un `fork` apunta al handle
         * del PADRE, que sigue vivo y lo va a usar. */
        if (r->owner_slot != st->slot_index) continue;
        int referenced = 0;
        if (r->handle) {
            for (int f = 0; f < LUCAS_MAX_FDS; ++f) {
                lucas_fd_t *e = &st->fds[f];
                if (e->kind != LUCAS_FD_INVALID && e->handle == r->handle) {
                    referenced = 1; break;
                }
            }
        }
        if (referenced) { ++kept; continue; }
        const vfs_mount_t *m = (const vfs_mount_t *)r->mount;
        if (m && m->ops && m->ops->pin && r->handle)
            m->ops->pin(m->backend_state, r->handle, 0);   /* recien ahora se suelta */
        if (m && m->ops && m->ops->close && r->handle)
            m->ops->close(m->backend_state, r->handle);
        r->in_use = false; r->mount = NULL; r->handle = NULL;
        ++freed;
    }
    if (freed || kept)
        printf("[lazy] execve · %d region(es) liberada(s), %d en uso por un fd\n",
               freed, kept);
}

void lucas_release_lazy_regions(lucas_state_t *st) {
    if (!st) return;
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        lucas_lazy_region_t *r = &st->lazy_regions[i];
        if (!r->in_use) continue;
        /* SOLO LAS PROPIAS · una heredada de un fork aliasa el handle del
         * padre.  Antes esto se resolvia saltando la llamada ENTERA para los
         * hijos (`if (!st->forked)`), con esta nota al lado:
         *
         *   «A child that pins its OWN post-fork handles would leak them —
         *    none do today; per-handle refcounting is the full fix.»
         *
         * La premisa vencio.  «Ninguno lo hace hoy» era cierto cuando el
         * userland era busybox estatico; ahora CADA comando de una persona
         * glibc es un hijo forkeado que mapea sus propias bibliotecas, fija sus
         * propios handles, y al salir no libera ninguno.
         *
         * Se veia asi, en la SEGUNDA sesion de un mismo arranque:
         *
         *   cat: error while loading shared libraries: libc.so.6:
         *        cannot open shared object file: Error 24
         *
         * Error 24 es EMFILE.  Con el dueño anotado no hace falta refcontar:
         * cada region la libera quien la creo, y una sola vez. */
        if (r->owner_slot != st->slot_index) continue;
        const vfs_mount_t *m = (const vfs_mount_t *)r->mount;
        if (m && m->ops && m->ops->pin && r->handle)
            m->ops->pin(m->backend_state, r->handle, 0);   /* recien ahora se suelta */
        if (m && m->ops && m->ops->close && r->handle)
            m->ops->close(m->backend_state, r->handle);
        r->in_use = false;
        r->mount  = NULL;
        r->handle = NULL;
    }
}

/* Close the backend handles of any STILL-OPEN VFS fds at sotbox teardown.  The
 * guest closes most fds itself (op_close frees the pooled backend handle), and
 * lazy-mmap-pinned fds are released by lucas_release_lazy_regions above — but a
 * process that exits with VFS fds still open (a member of dpkg's fork tree
 * reaped mid-operation) leaks a backend-pool slot per open fd.  At 16 sotfs /
 * 128 union slots that leak exhausted the pools across dpkg's heavy fork tree,
 * so a LATER process's ld couldn't open its libs → exited 127 (the tui-gate vim
 * flake).  Each forked child's VFS handles are INDEPENDENT clones
 * (lucas_dup_vfs_handles on fork), so closing the child's own fds never double-
 * frees the parent's.  SKIP lazy_pinned fds — their handle IS the lazy region's
 * (already freed above) → closing it here would double-free. */
void lucas_release_open_vfs_fds(lucas_state_t *st) {
    if (!st) return;
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        lucas_fd_t *e = &st->fds[i];
        if (e->kind != LUCAS_FD_VFS || !e->mount || !e->handle) continue;
        if (e->lazy_pinned) continue;
        if (e->mount->ops && e->mount->ops->close)
            e->mount->ops->close(e->mount->backend_state, e->handle);
        e->handle = NULL;
        e->mount  = NULL;
        e->kind   = LUCAS_FD_INVALID;
    }
}

/* N3/D3 · back one page of a lazy region on first-touch.  Returns 0 if the
 * fault address fell in a lazy region (we backed it, or consumed the fault),
 * -1 if it is not in any lazy region (caller falls through to normal fault). */
int lucas_lazy_back_page_ex(lucas_state_t *st, uintptr_t fault_vaddr, int is_write) {
    uintptr_t page = fault_vaddr & ~0xFFFUL;
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        lucas_lazy_region_t *r = &st->lazy_regions[i];
        if (!r->in_use || page < r->vstart || page >= r->vend) continue;

        /* GUARD · a WRITE fault into a lazy region whose rights lack write
         * (e.g. a relocation into a GOT/.data.rel.ro slot on an R|X-mapped page)
         * would silently fail to land → NULL function pointer.  Surface it (this
         * fires only on the bug; verified silent on the GTK/dynamic path). */
        if (is_write && r->rights.words[0] != seL4_ReadWrite.words[0])
            printf("[lazy] WARN WRITE-fault to RO lazy region · vaddr=0x%lx page=0x%lx rights=0x%lx\n",
                   (unsigned long)fault_vaddr, (unsigned long)page,
                   (unsigned long)r->rights.words[0]);

        /* Already backed? (second fault on the same page) → just succeed. */
        if (vspace_get_cap(&st->client_vspace_abs, (void *)page) != seL4_CapNull)
            return 0;

        int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                            (void *)page, 1, 12, r->res);
        if (err) {
            printf("[lazy] back page 0x%lx · new_pages err=%d · region [0x%lx,0x%lx) slot=%d owner=%d me=%d res=%p\n",
                   (unsigned long)page, err, (unsigned long)r->vstart,
                   (unsigned long)r->vend, i, (int)r->owner_slot,
                   (int)st->slot_index, (void *)r->res.res);
            /* NO consumir el fault.  Devolver 0 aca hacia que el handler
             * respondiera "resuelto" sin haber mapeado nada: el guest volvia a
             * fallar en la misma instruccion, para siempre (medido: `tar`
             * girando con "Range ... not reserved!" en cada vuelta).  -1 deja
             * que el fault siga por brk/reserva y, si nadie lo respalda,
             * termine en SIGSEGV como uno real. */
            return -1;
        }
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page);
        lucas_doom_watch_frame(frame, page, "lazy-back");
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                            frame, seL4_PageBits);
        if (local) {
            memset(local, 0, 4096);
            uint64_t off_in_region = (uint64_t)(page - r->vstart);
            if (off_in_region < r->file_len) {
                size_t want = 4096;
                if (off_in_region + want > r->file_len)
                    want = (size_t)(r->file_len - off_in_region);
                const vfs_mount_t *m = (const vfs_mount_t *)r->mount;
                /* Phase C · thread the caller into op_read so the COW read-merge
                 * fires — an edited-then-mmap'd file must serve the session
                 * overlay, not leak the pristine base (mirrors handlers_fs.c). */
                lucas_set_current_caller(st);
                int64_t got = m->ops->read(m->backend_state, r->handle, local, want,
                                           (int64_t)(r->file_off + off_in_region));
                lucas_set_current_caller(NULL);
                /* GUARD · a short read leaves the page-tail zero-filled — a NULL
                 * function pointer if it lands in a GOT/.data.rel.ro/vtable page.
                 * The return was previously discarded; surface a short read (it
                 * fires only on a real backend mismatch · verified silent here). */
                if (got < 0 || (size_t)got != want) {
                    /* ── EL AVISO TIENE QUE DECIR CONTRA QUE FALLO ────────
                     *
                     * Decia la pagina y el offset y nada mas.  Con eso, un
                     * `got=-9` (EBADF) sobre una biblioteca de 2 MB no dice
                     * ni que montaje la servia ni que handle murio, y hay que
                     * salir a cruzar el `[mmap] lazy ok` de mil lineas antes
                     * para enterarse.  El montaje y el handle son los dos
                     * datos que nombran al culpable. */
                    printf("[lazy] WARN short read · page=0x%lx off=%lu file_off=%lu "
                           "want=%zu got=%ld · mount=%s handle=%p region=[0x%lx+%lu)\n",
                           (unsigned long)page, (unsigned long)off_in_region,
                           (unsigned long)r->file_off, want, (long)got,
                           (m && m->prefix) ? m->prefix : "?", r->handle,
                           (unsigned long)r->vstart, (unsigned long)r->file_len);
                }
            }
            sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
        }
        return 0;
    }
    return -1;
}

/* Back-compat shim · the read fault path passes is_write=0 (treated read). */
int lucas_lazy_back_page(lucas_state_t *st, uintptr_t fault_vaddr) {
    return lucas_lazy_back_page_ex(st, fault_vaddr, 0);
}

/* ------------------------------------------------------------------ *
 * brk demand-back · repair a hole inside the heap the guest owns.     *
 *                                                                     *
 * brk() maps eagerly, so a fault inside [brk_base, brk_top) should be *
 * impossible — yet a secondary (pthread) thread reading a main-arena  *
 * pointer faulted on a brk page that lucas claimed mapped (real       *
 * opensuse-leap-zypper's libzypp worker → SIGSEGV on `zypper lr`).    *
 * Linux keeps the ENTIRE program break accessible as anonymous zero,  *
 * so the correct answer to a fault below the break is to back it, not *
 * to kill the box.  This maps a single zero page at the fault and is  *
 * bounded to the guest's own break: a fault AT OR ABOVE brk_top is a  *
 * genuine over-read (Linux would SIGSEGV too) and is left to the      *
 * caller's fatal path.  Returns 0 if backed/handled, -1 otherwise.    */
int lucas_brk_back_page(lucas_state_t *st, uintptr_t fault_vaddr) {
    if (st->brk_base == 0) return -1;
    uintptr_t page = fault_vaddr & ~0xFFFUL;
    /* Bounded to the guest's actual heap [brk_base, brk_top): repairs a hole
     * inside memory the guest legitimately owns.  A fault AT OR ABOVE brk_top
     * is a genuine over-read (Linux would SIGSEGV too) and is left fatal —
     * zeroing it does NOT help the real zypper case (libzypp reads a wild
     * pointer ~1 MB past its break, and a zero there just becomes a NULL call),
     * and backing the whole band would mask heap over-reads for every guest. */
    if (page < st->brk_base || page >= st->brk_top) return -1;

    /* Already mapped (the common, non-hole case)?  Nothing to do. */
    if (lucas_is_real_frame(vspace_get_cap(&st->client_vspace_abs, (void *)page)))
        return 0;

    reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                (void *)page, 4096,
                                                seL4_ReadWrite, 1);
    if (res.res == NULL) {
        printf("[brk-back] pid=%d reserve_at(0x%lx) failed\n",
               st->synthetic_pid, (unsigned long)page);
        return -1;
    }
    int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                        (void *)page, 1, 12, res);
    if (err) {
        printf("[brk-back] pid=%d new_pages(0x%lx) err=%d\n",
               st->synthetic_pid, (unsigned long)page, err);
        vspace_free_reservation(&st->client_vspace_abs, res);
        return -1;
    }
    /* Zero the fresh page · a heap page the guest believes it already owns
     * must read as zero, not as whatever frame the vka just handed back. */
    seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page);
    void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                        frame, seL4_PageBits);
    if (local) {
        memset(local, 0, 4096);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    }
    printf("[brk-back] pid=%d backed heap page @ 0x%lx %s (base=0x%lx top=0x%lx)\n",
           st->synthetic_pid, (unsigned long)page,
           page >= st->brk_top ? "above-break" : "hole",
           (unsigned long)st->brk_base, (unsigned long)st->brk_top);
    return 0;
}

/* ===================================================================== *
 * Wine-prep · logical address-space RESERVATIONS (state.h resv_regions). *
 *                                                                        *
 * A large PROT_NONE anonymous mmap reserves a Windows address range (the *
 * wine-preloader reserves the DOS area + ~1.7 GiB low + a high top-down  *
 * window BEFORE the PE loader runs, so Win32 images land where they      *
 * expect).  We record a LOGICAL span only — no vspace reservation, no    *
 * frames (committing 1.7 GiB of page bookkeeping would exhaust the       *
 * arena).  A later MAP_FIXED mmap, or an mprotect that makes a page      *
 * accessible, commits just the touched sub-range; the anon/file high-    *
 * water allocator skips reserved spans so a non-fixed mmap never lands   *
 * inside a reserved-but-uncommitted Windows range.                       *
 * ===================================================================== */
#define LUCAS_MMAP_RESERVE_MIN (8u * 1024 * 1024)   /* >= 8 MiB PROT_NONE = a reservation, not a guard page */

static struct lucas_resv_region *lucas_resv_find(lucas_state_t *st, uintptr_t vaddr) {
    for (int i = 0; i < LUCAS_MAX_RESV_REGIONS; ++i) {
        struct lucas_resv_region *r = &st->resv_regions[i];
        if (r->in_use && vaddr >= r->vstart && vaddr < r->vend) return r;
    }
    return NULL;
}

/* Un mmap de `length` bytes se pasaria del RLIMIT_AS que el proceso se puso?
 *
 * El espacio de direcciones en uso sale de la tabla de VMAs · es la misma
 * estructura que fork consulta para los permisos, asi que no hay una segunda
 * contabilidad que se pueda desincronizar de la primera. */
static int lucas_as_would_exceed(lucas_state_t *st, uint64_t length)
{
    /* NOTA HISTORICA · esta aplicacion estuvo desactivada una corrida.
     *
     * La primera version comparaba vma_table_total() contra el limite y
     * sobrecontaba masivamente.  Medido en fr41, con el serial preservado:
     *
     *     [mmap] pid=1 RLIMIT_AS 26214400 · en uso 577003520 + 4096 · -ENOMEM
     *
     * 577 MB "en uso" cuando el proceso tenia unas pocas paginas.  La tabla de
     * VMAs acumula rangos que munmap solo limpia con coincidencia EXACTA, y
     * encima registra la region gigante que copia el fork.  Con eso todo mmap
     * posterior fallaba: 84 casos dejaron de ejecutarse (541 comparable contra
     * 625) y la corrida entera se corto.
     *
     * Aplicar un limite con un numero que no es el espacio de direcciones real
     * es peor que no aplicarlo: convierte un hueco conocido en fallas
     * arbitrarias rio abajo.  El limite se SIGUE guardando y reportando —
     * getrlimit dice la verdad sobre lo que el proceso pidio — y la aplicacion
     * vuelve cuando la contabilidad sea real.
     *
     * LA CAUSA REAL era otra, y mas simple: /proc/self/status reportaba VmSize
     * como (mmap_high_water - 0x40000000), un SPAN con huecos, mientras que
     * esta funcion contaba la SUMA de rangos.  El test lee VmSize, fija
     * RLIMIT_AS en vss + 20 MiB, y despues mmapea esperando que falle — si el
     * numero que lee no es el que se aplica, el resultado es arbitrario.
     *
     * truth_core.c ahora deriva VmSize de vma_table_total, o sea de esta misma
     * contabilidad.  Un solo numero para los dos consumidores. */
    /* DESACTIVADA · SEGUNDO intento fallido, y conviene que quede escrito.
     *
     * Unificar VmSize con esta contabilidad era necesario —VmSize reportaba un
     * span con huecos y ahora reporta la suma real— pero NO alcanzo.  fr43 dio
     * el mismo resultado que fr41: 541 comparable, 84 sin ejecutar.
     *
     * Lo que la sonda angosta no ve y la suite si:
     *
     *     aislado       [mmap] RLIMIT_AS 26214400 · en uso 184320   -> 4/4
     *     suite entera  [mmap] RLIMIT_AS 26214400 · en uso 577003520
     *
     * 577 MB acumulados contra 180 KB.  La tabla junta rangos a lo largo de la
     * corrida y algo no los suelta; ademas el limite sigue activo despues del
     * test que lo puso, asi que todo mmap posterior falla y se lleva la corrida.
     *
     * Dos intentos, dos veces 84 casos.  Aplicar un limite con una
     * contabilidad que se comporta distinto en aislamiento que en la suite es
     * exactamente el error que ya cometi; repetirlo una tercera vez sin
     * entender POR QUE difiere seria peor.
     *
     * Lo que hay que medir primero, en este orden:
     *   1. de donde salen los 577 MB · imprimir las entradas de la tabla al
     *      llegar a ExceedLimitAS, no el total
     *   2. si el restore del limite llega · el test usa Cleanup y deberia
     *      volver a RLIM_INFINITY; no hay linea [rlimit] que lo confirme
     *
     * El limite se SIGUE guardando y getrlimit reporta lo que el proceso pidio.
     * Lo unico que no pasa es el rechazo. */
    /* REACTIVADA en fr63, con la causa raiz encontrada.
     *
     * El numero que el test LEE y el que se APLICA salian de lugares
     * distintos: VirtualMemorySize() abre /proc/self/statm, y statm era una
     * CADENA FIJA ("1280 612 110 5 0 60 0" = 5 MiB de VmSize, siempre),
     * mientras /proc/self/status si se habia unificado con vma_table_total.
     * Por eso el test acotaba el proceso a 25 MiB mientras esta funcion medía
     * 577 MB: no eran dos mediciones distintas del mismo espacio, eran dos
     * REGLAS distintas.  El diagnostico de fr43 —"si el numero que lee no es
     * el que se aplica, el resultado es arbitrario"— era correcto; lo que
     * faltaba era ver que el numero que lee sale de statm.
     *
     * Arreglado eso (backends_proc.c), los dos lados leen vma_table_total y el
     * limite queda medido con la misma regla que lo aplica.
     *
     * Si esto vuelve a tumbar la corrida, el diagnostico de abajo imprime las
     * ENTRADAS de la tabla —no el total—, que es exactamente lo que fr43 dejo
     * anotado como el paso siguiente y lo que faltaba para no intentarlo a
     * ciegas una tercera vez. */
    if (!st || st->rlim_as_cur == 0) return 0;      /* sin limite */
    const uint64_t in_use = vma_table_total(&st->vmas);
    if (in_use + length <= st->rlim_as_cur) return 0;

    printf("[mmap] pid=%d RLIMIT_AS %lu · en uso %lu + %lu · -ENOMEM\n",
           st->synthetic_pid, (unsigned long)st->rlim_as_cur,
           (unsigned long)in_use, (unsigned long)length);
    /* Las ENTRADAS, no el total · acotado a las 12 mas grandes para no inundar
     * el serial si la tabla esta llena. */
    {
        int shown = 0;
        for (int i = 0; i < VMA_TABLE_MAX && shown < 12; ++i) {
            const vma_entry_t *v = &st->vmas.e[i];
            if (v->end == 0) continue;
            printf("[mmap]   vma[%d] 0x%lx..0x%lx (%lu KiB) prot=%d\n", i,
                   (unsigned long)v->start, (unsigned long)v->end,
                   (unsigned long)((v->end - v->start) / 1024), v->prot);
            shown++;
        }
        printf("[mmap]   total %d entradas · %lu KiB\n",
               vma_table_count(&st->vmas), (unsigned long)(in_use / 1024));
    }
    return 1;
}

/* Soltar las reservas que [start, end) deja sin sentido.
 *
 * NO EXISTIA, y hasta que PROT_NONE frame-less se aplico a todo tamaño no se
 * notaba: solo los mapeos grandes registraban, y eran pocos.  Con toda
 * PROT_NONE registrando, la tabla de 16 entradas se llena y a partir de ahi
 * mmap devuelve ENOMEM para siempre.
 *
 * Medido en fr38, con el serial preservado:
 *
 *     [mmap] pid=1 RESERVE · resv table full · -ENOMEM     (21 veces)
 *     MMapTest.MapFixed · Map(0x30000000, kPageSize, 0x0, ...) fallo
 *
 * Doce tests basicos de mmap se rompieron por esto — y pasaban en aislamiento,
 * porque hace falta llenar la tabla primero.  Una reserva cuyo rango se
 * desmapeo ya no describe nada; soltarla es lo correcto, no una optimizacion. */
static void lucas_resv_release(lucas_state_t *st, uintptr_t start, uintptr_t end) {
    for (int i = 0; i < LUCAS_MAX_RESV_REGIONS; ++i) {
        struct lucas_resv_region *r = &st->resv_regions[i];
        if (!r->in_use) continue;
        if (r->vstart >= start && r->vend <= end) {
            *r = (struct lucas_resv_region){ 0 };
        }
    }
}

static int lucas_resv_register(lucas_state_t *st, uintptr_t vstart, uintptr_t vend,
                               uint64_t prot) {
    for (int i = 0; i < LUCAS_MAX_RESV_REGIONS; ++i) {
        if (st->resv_regions[i].in_use) continue;
        st->resv_regions[i] = (struct lucas_resv_region){ .in_use = true, .vstart = vstart,
                                                          .vend = vend, .prot = prot };
        return 0;
    }
    return -1;   /* table full */
}

/* Bump a high-water candidate [start, start+len) past every reservation it
 * intersects, so a non-fixed mmap never collides with a reserved window. */
static uintptr_t lucas_resv_skip(lucas_state_t *st, uintptr_t start, size_t len) {
    bool moved = true;
    while (moved) {
        moved = false;
        for (int i = 0; i < LUCAS_MAX_RESV_REGIONS; ++i) {
            struct lucas_resv_region *r = &st->resv_regions[i];
            if (r->in_use && start < r->vend && r->vstart < start + len) {
                start = r->vend; moved = true;
            }
        }
    }
    return start;
}

/* Commit one page at `va` when it lies inside a logical reservation (called by
 * mprotect on an otherwise-unmapped page, and reusable elsewhere).  Returns 1 if
 * va is in a reservation (committed it if prot is accessible; left it reserved-
 * unmapped for PROT_NONE), 0 if va is not reserved (caller handles as before). */
int lucas_mmap_commit_reserved(lucas_state_t *st, uintptr_t va, uint64_t prot);

/* Respaldar una pagina reservada A RAIZ DE UN FAULT.
 *
 * Es un llamador distinto de mprotect y con MENOS autoridad: no sabe con que
 * acceso se pidio la pagina, y antes de esto el manejador de faults llamaba a
 * lucas_mmap_commit_reserved pasando READ|WRITE fijo
 * (src/lucas/fault_loop.c) — o sea, INVENTABA el permiso.  Con eso una
 * reserva PROT_NONE quedaba legible y escribible al primer toque, en
 * silencio, y MMapTest.ProtNoneDeath leia sin morir.
 *
 * Las dos rutas compartian una sola funcion y la distincion se perdio ahi.
 * Ahora el fault usa el prot QUE LA RESERVA GUARDA, y si es PROT_NONE
 * devuelve 0 para que el fault siga su curso y termine en SIGSEGV. */
int lucas_mmap_commit_on_fault(lucas_state_t *st, uintptr_t va) {
    struct lucas_resv_region *rr = lucas_resv_find(st, va & ~0xFFFUL);
    if (!rr) return 0;              /* no reservada · problema del llamador */
    if (rr->prot == 0) return 0;    /* PROT_NONE · el fault ES el comportamiento */
    return lucas_mmap_commit_reserved(st, va, rr->prot);
}

int lucas_mmap_commit_reserved(lucas_state_t *st, uintptr_t va, uint64_t prot) {
    va &= ~0xFFFUL;
    struct lucas_resv_region *rr = lucas_resv_find(st, va);
    if (!rr) return 0;                                /* not reserved · caller's problem */
    /* PEDIDO EXPLICITO · viene de mprotect(2), que dice con que acceso quiere
     * la pagina.  Ese pedido MANDA y actualiza el prot de la reserva: es
     * exactamente el patron reserve-then-commit que usa pthread_create (una
     * reserva PROT_NONE grande, y despues mprotect del pedazo que va a ser
     * stack).  El camino de fault NO pasa por aca · ver
     * lucas_mmap_commit_on_fault. */
    rr->prot = prot;
    if (prot == 0) return 1;                          /* mprotect(PROT_NONE) · queda reservado */
    int can_read  = (prot & (LX_PROT_READ | LX_PROT_EXEC)) ? 1 : 0;
    int can_write = (prot & LX_PROT_WRITE) ? 1 : 0;
    seL4_CapRights_t rights = seL4_CapRights_new(0, 0, can_read, can_write);
    if (lucas_is_real_frame(vspace_get_cap(&st->client_vspace_abs, (void *)va))) {
        seL4_CPtr fr = vspace_get_cap(&st->client_vspace_abs, (void *)va);
        (void)seL4_X86_Page_Map(fr, st->client_vspace, (seL4_Word)va, rights,
                                seL4_X86_Default_VMAttributes);
        return 1;
    }
    reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs, (void *)va,
                                                4096, rights, 1);
    if (!res.res) {
        printf("[mmap-commit] reserve @0x%lx failed (consuming)\n", (unsigned long)va);
        return 1;   /* in-reservation but couldn't back · don't fall to EACCES */
    }
    int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs, (void *)va, 1, 12, res);
    if (err) {
        printf("[mmap-commit] new_page @0x%lx err=%d\n", (unsigned long)va, err);
        vspace_free_reservation(&st->client_vspace_abs, res);
        return 1;
    }
    seL4_CPtr fr = vspace_get_cap(&st->client_vspace_abs, (void *)va);
    (void)seL4_X86_Page_Map(fr, st->client_vspace, (seL4_Word)va, rights,
                            seL4_X86_Default_VMAttributes);
    return 1;
}

/* ── UN SOLO REGISTRO DE MAPEOS DE ARCHIVO ─────────────────────────────────
 *
 * Dos cosas necesitan saber que rangos de memoria vienen de un archivo:
 *
 *   · la VUELTA A DISCO de un MAP_SHARED escribible (msync/munmap/exit), y
 *   · el SIGBUS de las paginas enteramente mas alla del fin del archivo.
 *
 * Son la misma tabla.  La escribi dos veces primero — una por pregunta — y eso
 * es exactamente el defecto que esta sesion viene corrigiendo en otros lados:
 * un hecho con dos registros que se pueden desincronizar.  Aca va uno, con un
 * bit que dice si ademas hay que devolverlo al archivo.
 *
 * SOBRE EL -ENOSYS QUE HABIA.  Su comentario tenia razon en lo importante:
 * entregar en silencio una copia PRIVADA a alguien que pidio compartir es peor
 * que un error limpio, porque el error se maneja y la mentira no.  Lo que
 * cambia es que hay una tercera opcion: un MAP_SHARED escribible de UN SOLO
 * proceso no comparte nada con nadie, y lo unico observable es que los cambios
 * lleguen AL ARCHIVO.  Eso se cumple de verdad.  Si OTRO proceso ya tiene el
 * mismo inodo mapeado compartido y escribible, se sigue contestando -ENOSYS:
 * ahi si hay algo que compartir.
 *
 * SOBRE EL FIN DEL ARCHIVO.  Linux distingue tres zonas: las paginas enteras
 * antes del fin son accesibles; la que CONTIENE el fin es accesible entera
 * (el resto lee cero); las enteramente mas alla dan SIGBUS.  sotOs sembraba
 * todas, asi que un programa podia leer y escribir a gusto un area que en
 * Linux lo mata — huella de sandbox y bug real del programa escondido a la vez.
 * El tamaño se consulta EN EL MOMENTO DEL FALLO: un ftruncate posterior mueve
 * el fin y con el la frontera.
 *
 * Lo que NO se escribe de vuelta: nada mas alla del fin (MMapFileTest.
 * WriteSharedBeyondEnd comprueba que el archivo no crece). */
#define LUCAS_MAX_FILE_MAPS 32
typedef struct {
    int                in_use;
    int                owner_pid;
    int                inode;       /* clave entre procesos · -1 = sin inodo */
    int                shared_wr;   /* 1 = hay que devolverlo al archivo */
    uintptr_t          vstart, vend;
    uint64_t           file_off;
    const vfs_mount_t *mount;
    void              *handle;
    /* El DUEÑO, no solo su pid.  Para re-sembrar la vista de otro proceso hace
     * falta su vspace, y `owner_pid` no lleva a el: en lucas no hay tabla de
     * pid -> estado.  La entrada se limpia en lucas_fmap_release_owner, asi que
     * el puntero no sobrevive a la caja que lo puso. */
    lucas_state_t     *owner;
    /* Con que permisos se mapeo · hace falta para volver a mapear una pagina
     * que se desmapeo al truncar y despues volvio a existir. */
    int                prot;
    /* Desde que byte de ARCHIVO hay paginas desprendidas por un truncado.
     * UINT64_MAX = ninguna.  No alcanza con "no tiene frame": el frame sigue
     * en la contabilidad del vspace a proposito (es lo que permite volver a
     * mapearlo), asi que hace falta decir aparte que esta desprendido. */
    uint64_t           detached_from;
} lucas_file_map_t;
static lucas_file_map_t g_file_maps[LUCAS_MAX_FILE_MAPS];

/* El inodo detras de un fd de VFS, o -1. */
static int fmap_inode_of(lucas_state_t *st, int fd)
{
    if (fd < 0 || fd >= LUCAS_MAX_FDS) return -1;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_VFS || !e->mount || !e->mount->ops ||
        !e->mount->ops->fstat || !e->handle) return -1;
    struct lx_stat sb;
    if (e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb) != 0) return -1;
    return (int)sb.st_ino;
}

/* El tamaño actual del archivo detras de una entrada, o -1. */
static int64_t fmap_size(const lucas_file_map_t *r)
{
    if (!r->mount || !r->mount->ops || !r->mount->ops->fstat || !r->handle) return -1;
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    if (r->mount->ops->fstat(r->mount->backend_state, r->handle, &sb) != 0) return -1;
    return sb.st_size;
}

/* ¿Hay OTRO proceso con un mapeo compartido escribible de este inodo? */
static int fmap_shared_elsewhere(int inode, int my_pid)
{
    if (inode < 0) return 0;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i)
        if (g_file_maps[i].in_use && g_file_maps[i].shared_wr &&
            g_file_maps[i].inode == inode &&
            g_file_maps[i].owner_pid != my_pid) return 1;
    return 0;
}

static int fmap_track(lucas_state_t *st, int inode, int shared_wr,
                      uintptr_t vstart, uintptr_t vend, uint64_t file_off,
                      const vfs_mount_t *mount, void *handle, int prot)
{
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        if (g_file_maps[i].in_use) continue;
        g_file_maps[i] = (lucas_file_map_t){
            .in_use = 1, .owner_pid = (int)st->synthetic_pid, .inode = inode,
            .shared_wr = shared_wr, .vstart = vstart, .vend = vend,
            .file_off = file_off, .mount = mount, .handle = handle,
            .owner = st, .prot = prot, .detached_from = UINT64_MAX };
        return 0;
    }
    return -1;   /* tabla llena · el llamador decide */
}

/* Devuelve [start,end) al archivo, recortado al tamaño actual. */
static void fmap_writeback_one(lucas_state_t *st, lucas_file_map_t *r,
                               uintptr_t start, uintptr_t end)
{
    if (!r->shared_wr || !r->mount->ops->write) return;
    const int64_t fsize = fmap_size(r);
    if (fsize <= 0) return;
    uintptr_t a = start > r->vstart ? start : r->vstart;
    uintptr_t b = end   < r->vend   ? end   : r->vend;
    static uint8_t page[4096];
    for (uintptr_t va = a & ~4095UL; va < b; va += 4096) {
        const int64_t off = (int64_t)r->file_off + (int64_t)(va - r->vstart);
        if (off >= fsize) break;                 /* nada mas alla del fin */
        size_t n = 4096;
        if (off + (int64_t)n > fsize) n = (size_t)(fsize - off);
        if (lucas_copy_from_client(st, va, page, 4096) != 0) continue;
        (void)r->mount->ops->write(r->mount->backend_state, r->handle,
                                   page, n, off);
    }
}

/* msync (drop=0) / munmap y salida (drop=1). */
void lucas_fmap_writeback(lucas_state_t *st, uintptr_t start, uintptr_t end,
                          int drop)
{
    if (!st) return;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        lucas_file_map_t *r = &g_file_maps[i];
        if (!r->in_use || r->owner_pid != (int)st->synthetic_pid) continue;
        if (start >= r->vend || r->vstart >= end) continue;
        fmap_writeback_one(st, r, start, end);
        if (drop && start <= r->vstart && end >= r->vend)
            memset(r, 0, sizeof(*r));
    }
}

void lucas_fmap_release_owner(lucas_state_t *st)
{
    lucas_fmap_writeback(st, 0, UINTPTR_MAX, 1);
}

/* fork · el hijo HEREDA los mapeos del padre.
 *
 * El registro esta indexado por pid, y sin esto el hijo de un fork no aparece
 * en ninguna entrada: sus faults detras del fin del archivo salian por el
 * camino de siempre y el proceso moria con SIGSEGV en vez de SIGBUS.  Se vio
 * en los seis MMapFileParamTest.SigBusDeath, que escriben DESDE UN HIJO y
 * comparan la señal exacta — "died but not with expected exit code".
 *
 * En Linux el hijo hereda el mapeo entero, compartido incluido; aca alcanza
 * con que herede el REGISTRO, porque las paginas ya se las copio fork. */
static void fmap_reseed_range(lucas_file_map_t *r, uintptr_t va_start,
                              uintptr_t va_end);   /* definida mas abajo */

/* Despues de que fork COPIO las paginas · vuelve a desprender en el hijo todo
 * lo que este mas alla del fin del archivo.
 *
 * Va aparte de lucas_fmap_inherit y DESPUES de las copias por una razon de
 * orden: el inherit corre antes de copy_region, cuando el hijo todavia no
 * tiene las paginas, asi que desprenderlas ahi no desprende nada — y la copia
 * posterior las mapea igual.  Se vio midiendo: el arreglo "obvio" quedo neutro
 * dos corridas seguidas porque atendia el hecho correcto en el momento
 * equivocado.
 *
 * Consulta el tamaño VIVO del archivo, no la marca del padre: si el archivo
 * cambio entre medio, la verdad es el archivo. */
void lucas_fmap_redetach_after_fork(lucas_state_t *child)
{
    if (!child) return;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        lucas_file_map_t *r = &g_file_maps[i];
        if (!r->in_use || r->owner != child) continue;
        const int64_t fsize = fmap_size(r);
        if (fsize < 0) continue;
        const uint64_t eof_pg = (uint64_t)((fsize + 4095) & ~(int64_t)4095);
        if (r->file_off + (r->vend - r->vstart) <= eof_pg) continue;  /* nada detras del fin */
        uintptr_t lo = (eof_pg > r->file_off)
                     ? r->vstart + (uintptr_t)(eof_pg - r->file_off)
                     : r->vstart;
        fmap_reseed_range(r, lo & ~4095UL, r->vend);
    }
}

void lucas_fmap_inherit(lucas_state_t *parent, lucas_state_t *child)
{
    if (!parent || !child) return;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        const lucas_file_map_t *r = &g_file_maps[i];
        if (!r->in_use || r->owner_pid != (int)parent->synthetic_pid) continue;
        if (fmap_track(child, r->inode, r->shared_wr, r->vstart, r->vend,
                       r->file_off, r->mount, r->handle, r->prot) != 0) continue;

    }
}

/* ── coherencia · un write(2) y un MAP_SHARED son la MISMA pagina ───────── */

/*
 * Vuelve a sembrar, desde el archivo, las paginas de TODOS los mapeos vivos de
 * `inode` que cubren los bytes [off, off+len).
 *
 * El registro ya estaba indexado por inodo y ya cruzaba procesos; lo que no
 * habia era quien lo consultara DESDE EL LADO DE LA ESCRITURA.  Para Linux un
 * write(2) sobre el fd y un MAP_SHARED del mismo archivo son dos vistas de la
 * misma pagina; aca eran dos copias que nadie reconciliaba, y el mapeo seguia
 * mostrando lo viejo.  Son los MMapFileTest.ReadSharedConsistent*.
 *
 * Se RE-SIEMBRA, no se desmapea.  Los mapeos de estos casos son de una o dos
 * paginas — por debajo del umbral perezoso de 64 KiB— asi que van por el camino
 * ANSIOSO y no tienen region perezosa detras: desmapear los dejaria sin nadie
 * que los respalde en el proximo fault, y el proceso moriria reintentando.  Es
 * el mismo defecto que ya costo el caso 663 con MAP_SHARED escribible.
 *
 * La cola de una pagina parcial se rellena con CEROS y no con lo que hubiera
 * antes: mas alla del fin del archivo no hay datos viejos, hay cero — y servir
 * lo de antes seria entregar bytes que el archivo ya no tiene
 * (MMapFileTest.{Read,Write}SharedTruncatePartialPage).
 *
 * `skip_pid` (-1 = ninguno) excluye a un proceso.  El que escribe NO se excluye
 * por defecto: su propio mapeo tambien tiene que ver lo que acaba de escribir.
 */
static void fmap_reseed_range(lucas_file_map_t *r, uintptr_t va_start,
                              uintptr_t va_end)
{
    lucas_state_t *own = r->owner;
    if (!own || !r->mount || !r->mount->ops || !r->mount->ops->read) return;
    const int64_t fsize = fmap_size(r);
    if (fsize < 0) return;

    extern int lucas_copy_to_client_raw(lucas_state_t *, uintptr_t, const void *, size_t);

    static uint8_t buf[4096];
    for (uintptr_t va = va_start; va < va_end; va += 4096u) {
        /* Sin frame no hay nada que re-sembrar · la pagina todavia no se toco
         * y el proximo acceso la traera por el camino de siempre. */
        if (!lucas_is_real_frame(vspace_get_cap(&own->client_vspace_abs, (void *)va)))
            continue;

        const uint64_t foff = r->file_off + (uint64_t)(va - r->vstart);

        /* Una pagina ENTERAMENTE mas alla del fin no se re-siembra con ceros:
         * se DESMAPEA.  Mas alla del fin de un archivo mapeado Linux no da
         * ceros, da SIGBUS — y una señal solo puede salir de un fault, asi que
         * la pagina tiene que dejar de estar.  El fault posterior lo atiende
         * lucas_fmap_is_beyond_eof (fault_loop.c), que consulta el tamaño VIVO
         * del archivo; si para entonces el archivo volvio a crecer, lo atiende
         * lucas_fmap_reback_on_fault y la pagina vuelve.
         * (MMapFileTest.{Read,Write}SharedTruncateSIGBUS.) */
        if (foff >= (uint64_t)((fsize + 4095) & ~(int64_t)4095)) {
            seL4_CPtr cap = vspace_get_cap(&own->client_vspace_abs, (void *)va);
            if (lucas_is_real_frame(cap)) {
                /* Se DESPRENDE, no se libera · el mismo idioma que mprotect
                 * PROT_NONE (handlers_proc.c): sacarle el bit de presente sin
                 * sacarlo de la contabilidad del vspace, que es justo lo que
                 * permite volver a mapearlo si el archivo vuelve a crecer.
                 * Soltar el frame y volver a reservar el rango NO funciona: la
                 * reserva del mmap original sigue viva y reservarlo de nuevo da
                 * "Range not available" — el mismo defecto que se acaba de
                 * arreglar en brk. */
                (void)seL4_X86_Page_Unmap(cap);
                if (foff < r->detached_from) r->detached_from = foff;
            }
            continue;
        }

        memset(buf, 0, sizeof(buf));
        if ((int64_t)foff < fsize) {
            size_t want = 4096;
            if (foff + want > (uint64_t)fsize) want = (size_t)((uint64_t)fsize - foff);
            lucas_set_current_caller(own);
            (void)r->mount->ops->read(r->mount->backend_state, r->handle,
                                      buf, want, (int64_t)foff);
            lucas_set_current_caller(NULL);
        }
        (void)lucas_copy_to_client_raw(own, va, buf, 4096);
    }
}

/* El registro, en los tipos planos que entiende la aritmetica. */
static void fmap_flatten(fmap_ent_t *flat)
{
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        const lucas_file_map_t *r = &g_file_maps[i];
        flat[i] = (fmap_ent_t){ .in_use = r->in_use && r->owner != NULL,
                                .owner_pid = r->owner_pid, .inode = r->inode,
                                .vstart = r->vstart, .vend = r->vend,
                                .file_off = r->file_off };
    }
}

static void fmap_apply(const fmap_inval_t *out, int n, int inode)
{
    for (int k = 0; k < n; ++k)
        for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
            lucas_file_map_t *r = &g_file_maps[i];
            if (!r->in_use || r->inode != inode) continue;
            if (r->owner_pid != out[k].owner_pid) continue;
            if (out[k].va_start < r->vstart || out[k].va_end > r->vend) continue;
            fmap_reseed_range(r, out[k].va_start, out[k].va_end);
            break;
        }
}

/* Aviso desde el lado de la escritura · se escribieron los bytes
 * [off, off+len) de `inode`. */
/* Aplicar un TRUNCADO a un mapeo · NO es lo mismo que re-sembrar.
 *
 * Un write(2) ajeno cambia el contenido del archivo, y ahi re-leer del archivo
 * es exactamente lo correcto.  Un truncado NO: lo unico que cambia es que de
 * `new_size` en adelante ya no hay archivo.  Lo de antes sigue siendo lo que el
 * mapeo mostraba — y en un MAP_SHARED escribible eso puede ser data SUCIA que
 * todavia no bajo a disco, porque la vuelta a disco pasa en msync/munmap.
 *
 * Re-leer del archivo ahi PISA esa data con lo que el archivo tiene (ceros), y
 * es lo que hacia fallar MMapFileTest.WriteSharedTruncatePartialPage: llena la
 * pagina de 'A' por el mapeo, trunca a la mitad, y exige que la PRIMERA mitad
 * siga siendo 'A' y la segunda sea cero.
 *
 * Entonces, por pagina:
 *   · entera mas alla del fin  -> se desprende (el proximo toque es SIGBUS)
 *   · la del corte, parcial    -> se ceran SOLO los bytes de `new_size` en
 *                                 adelante; el resto no se toca
 *   · entera antes del fin     -> no se toca
 */
static void fmap_truncate_range(lucas_file_map_t *r, uint64_t new_size)
{
    lucas_state_t *own = r->owner;
    if (!own) return;
    extern int lucas_copy_to_client_raw(lucas_state_t *, uintptr_t, const void *, size_t);
    static const uint8_t zeros[4096];

    const uint64_t eof_pg = (new_size + 4095u) & ~(uint64_t)4095u;

    for (uintptr_t va = r->vstart; va < r->vend; va += 4096u) {
        const uint64_t foff = r->file_off + (uint64_t)(va - r->vstart);
        if (foff + 4096u <= eof_pg && foff + 4096u <= new_size) continue;  /* intacta */

        seL4_CPtr cap = vspace_get_cap(&own->client_vspace_abs, (void *)va);
        if (!lucas_is_real_frame(cap)) continue;

        if (foff >= eof_pg) {                 /* enteramente detras del fin */
            (void)seL4_X86_Page_Unmap(cap);
            if (foff < r->detached_from) r->detached_from = foff;
            continue;
        }
        if (foff < new_size && new_size < foff + 4096u) {   /* la del corte */
            const size_t keep = (size_t)(new_size - foff);
            (void)lucas_copy_to_client_raw(own, (uintptr_t)(va + keep), zeros, 4096u - keep);
        }
    }
}

void lucas_fmap_invalidate(int inode, uint64_t off, uint64_t len, int skip_pid)
{
    if (inode < 0 || len == 0) return;
    fmap_ent_t   flat[LUCAS_MAX_FILE_MAPS];
    fmap_inval_t out[LUCAS_MAX_FILE_MAPS];
    fmap_flatten(flat);
    int n = fmap_invalidations(flat, LUCAS_MAX_FILE_MAPS, inode, off, len,
                               skip_pid, out, LUCAS_MAX_FILE_MAPS);
    if (n > 0) fmap_apply(out, n, inode);
}

/* Aviso desde el lado del truncado · el archivo mide ahora `new_size`.  Todo
 * mapeo desde ahi en adelante deja de nombrar lo que nombraba. */
void lucas_fmap_invalidate_truncate(int inode, uint64_t new_size)
{
    if (inode < 0) return;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        lucas_file_map_t *r = &g_file_maps[i];
        if (!r->in_use || r->inode != inode || !r->owner) continue;
        fmap_truncate_range(r, new_size);
    }
}

/* Una pagina de un mapeo de archivo que se quedo SIN FRAME (la desmapeo el
 * truncado de arriba) y que hoy vuelve a caer dentro del archivo.
 *
 * Sin esto, truncar para abajo y despues para arriba deja al programa con un
 * SIGSEGV en una pagina que en Linux es legible — el mapeo sobrevive al
 * truncado, es el CONTENIDO el que cambia.  El camino de reserva de lucas
 * (lucas_mmap_commit_on_fault) no sirve: un mmap de archivo ansioso no deja
 * una lucas_resv_region detras, asi que la pagina no es "reservada" para el.
 *
 * Devuelve 1 si respaldo la pagina (el fault esta atendido), 0 si no era suya.
 * El llamador ya descarto el caso "mas alla del fin" · ese es SIGBUS. */
int lucas_fmap_reback_on_fault(lucas_state_t *st, uintptr_t va)
{
    if (!st) return 0;
    va &= ~0xFFFUL;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        lucas_file_map_t *r = &g_file_maps[i];
        if (!r->in_use || r->owner != st) continue;
        if (va < r->vstart || va >= r->vend) continue;
        if (r->detached_from == UINT64_MAX) return 0;   /* nada desprendido aca */

        const uint64_t foff = r->file_off + (uint64_t)(va - r->vstart);
        if (foff < r->detached_from) return 0;          /* esta pagina no la desprendimos */

        const int64_t fsize = fmap_size(r);
        if (fsize < 0) return 0;
        if (foff >= (uint64_t)((fsize + 4095) & ~(int64_t)4095))
            return 0;                                   /* sigue mas alla del fin · es SIGBUS */

        seL4_CPtr cap = vspace_get_cap(&st->client_vspace_abs, (void *)va);
        if (!lucas_is_real_frame(cap)) return 0;        /* no hay frame que devolver */

        int can_read  = (r->prot & (LX_PROT_READ | LX_PROT_EXEC)) ? 1 : 0;
        int can_write = (r->prot & LX_PROT_WRITE) ? 1 : 0;
        seL4_CapRights_t rights = seL4_CapRights_new(0, 0, can_read, can_write);
        if (seL4_X86_Page_Map(cap, st->client_vspace, (seL4_Word)va, rights,
                              seL4_X86_Default_VMAttributes) != 0)
            return 0;

        fmap_reseed_range(r, va, va + 4096);
        printf("[fmap] pid=%d · pagina 0x%lx vuelta a mapear tras un truncado\n",
               st->synthetic_pid, (unsigned long)va);
        return 1;
    }
    return 0;
}

/* El inodo de un fd, para que el lado de la escritura pueda avisar sin conocer
 * la tabla.  -1 si el fd no tiene inodo (pipe, socket, ...). */
int lucas_fmap_inode_of_fd(lucas_state_t *st, int fd)
{
    return st ? fmap_inode_of(st, fd) : -1;
}

/* ¿`va` cae en un mapeo de archivo, en una pagina enteramente mas alla del
 * fin?  1 = corresponde SIGBUS. */
int lucas_fmap_is_beyond_eof(lucas_state_t *st, uintptr_t va)
{
    if (!st) return 0;
    for (int i = 0; i < LUCAS_MAX_FILE_MAPS; ++i) {
        const lucas_file_map_t *r = &g_file_maps[i];
        if (!r->in_use || r->owner_pid != (int)st->synthetic_pid) continue;
        if (va < r->vstart || va >= r->vend) continue;
        const int64_t fsize = fmap_size(r);
        if (fsize < 0) return 0;
        const uint64_t page_off = r->file_off + ((va & ~4095UL) - r->vstart);
        return page_off >= ((((uint64_t)fsize) + 4095u) & ~4095ULL);
    }
    return 0;
}

/* U5 · MS-M5 partial · file-backed mmap (MAP_PRIVATE only).
 *
 * Allocates frames in the client's vspace and seeds them with file content
 * fetched via the VFS op_read of the open fd.  Read-only or copy-on-read
 * for now · MAP_SHARED write-back is deferred.  The dynamic-linker text/data
 * mappings the musl loader emits use MAP_PRIVATE, which is what this path
 * targets.  Pattern mirrors elf_segments.c lucas_elf_reload_data: dup the
 * frame cap into parent_vspace, memcpy through that window, unmap.  Returns
 * the chosen vaddr on success, negative Linux errno on failure. */
static int64_t lucas_mmap_file_backed(lucas_state_t *st, uint64_t addr,
                                       uint64_t length, uint64_t prot,
                                       uint64_t flags, int fd, uint64_t offset) {
    /* N3/D2 · file-backed mappings up to 16 MiB (real .so segments).  The
     * ceiling bounds eager frame seeding against the static allocman pool;
     * a single musl .so segment is well under this.  (Lazy fault-in is a
     * future optimisation; eager is the lower-risk D2 path.) */
    const size_t LUCAS_MMAP_FILE_MAX = 16 * 1024 * 1024;  /* 16 MiB */
    if (length > LUCAS_MMAP_FILE_MAX) {
        printf("[mmap] file-backed · len=%lu > 16 MiB cap · -ENOMEM\n",
               (unsigned long)length);
        return -(int64_t)LX_ENOMEM;
    }

    if (fd < 0 || fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *fde = &st->fds[fd];

    /* EL ORDEN DE LOS RECHAZOS ES PARTE DE LA ABI.
     *
     * Linux contesta, en este orden:
     *   O_PATH            -> EBADF   (el fd no sirve para leer nada)
     *   fd no legible     -> EACCES  (todo mapeo de archivo lee, aunque sea
     *                                 para llenar la pagina)
     *   no es mapeable    -> ENODEV  (pipe, directorio, dispositivo de caracter)
     *
     * El orden se ve en MMapTest.MapPipe, que mapea LOS DOS extremos del mismo
     * pipe y espera DOS errores distintos: ENODEV por el de lectura (es
     * legible, pero un pipe no se mapea) y EACCES por el de escritura (ni
     * siquiera llega a preguntarse si se mapea).  Un solo errno para los dos
     * casos no puede estar bien.
     *
     * sotOs contestaba ENOSYS para todo lo que no fuera VFS — un errno que
     * Linux no usa aca — y ni miraba el modo de apertura.
     * (gVisor: MapPipe, MapDirectory, MapCharDevice, MmapFileWithOpath,
     *  MMapFileParamTest.WriteOnlyFd x6.) */
    if (fd_is_opath(fde)) {
        printf("[mmap] file-backed · fd=%d es O_PATH · -EBADF\n", fd);
        return -(int64_t)LX_EBADF;
    }
    if (!fd_dir_readable(fde)) {
        printf("[mmap] file-backed · fd=%d no es legible · -EACCES\n", fd);
        return -(int64_t)LX_EACCES;
    }
    if (fde->kind != LUCAS_FD_VFS || fde->mount == NULL ||
        fde->mount->ops == NULL || fde->mount->ops->read == NULL) {
        printf("[mmap] file-backed · fd=%d no es mapeable (kind=%d) · -ENODEV\n",
               fd, (int)fde->kind);
        return -(int64_t)LX_ENODEV;
    }
    /* Un directorio tampoco se mapea, y es un fd de VFS como cualquier otro. */
    if (fde->mount->ops->fstat && fde->handle) {
        struct lx_stat sb;
        if (fde->mount->ops->fstat(fde->mount->backend_state, fde->handle, &sb) == 0 &&
            (sb.st_mode & 0170000) == 0040000 /*S_IFDIR*/) {
            printf("[mmap] file-backed · fd=%d es un directorio · -ENODEV\n", fd);
            return -(int64_t)LX_ENODEV;
        }
    }
    /* MAP_SHARED handling.  A WRITABLE shared file map needs real write-back
     * (dirty pages propagated to the file) which is still deferred.  But a
     * READ-ONLY (no PROT_WRITE) shared map needs NO write-back — it is
     * semantically identical to a private read-only map (content seeded from the
     * file, no dirty pages to flush), so we allow it via the same seed path.
     * Many libraries mmap data files this way: e.g. libxkbcommon maps the xkb
     * rules/keymap files MAP_SHARED|PROT_READ (GTK keymap compile).  The musl
     * dynamic linker uses MAP_PRIVATE for code+data. */
    bool wine_shared_zero_ok = false;   /* wine writable MAP_SHARED · tolerate a failed seed-read (zeroed section) */
    /* DOS HECHOS DISTINTOS, y por eso dos variables.
     *
     * `shared_inode` es QUE ARCHIVO mapea esto, y sirve para que una escritura
     * al archivo pueda encontrar esta vista y refrescarla.  `register_shared`
     * es si hay que DEVOLVER las paginas al archivo.  Vivian juntos: el inodo
     * solo se resolvia en la rama PROT_WRITE, asi que un MAP_SHARED de SOLO
     * LECTURA —que es exactamente lo que hacen los MMapFileTest.ReadShared*—
     * quedaba registrado con inode = -1, o sea invisible para el lado de la
     * escritura.  El aviso de coherencia nunca lo habria encontrado. */
    int  shared_inode    = -1;   /* que archivo mapea · -1 = ninguno */
    int  register_shared = 0;    /* hay que escribirlo de vuelta */
    if (!(flags & LX_MAP_PRIVATE)) {
        /* Linux requires EXACTLY one of MAP_PRIVATE / MAP_SHARED (/SHARED_VALIDATE,
         * which includes the MAP_SHARED bit) · neither → EINVAL.  Don't silently
         * accept flags==0 as a read-only map (a deception tell + lenient input). */
        if (!(flags & LX_MAP_SHARED))
            return -(int64_t)22;   /* -EINVAL */

        /* EOVERFLOW · el offset mas el largo no puede pasarse del tamaño
         * maximo de archivo.  Linux lo chequea en file_mmap_ok (mm/mmap.c)
         * contra MAX_LFS_FILESIZE, y la regla completa sale de las cinco
         * expectativas de MMapFileTest, que juntas la determinan sin
         * ambiguedad:
         *
         *   offset = INT64_MAX & ~(PAGE-1)      -> EOVERFLOW
         *   offset = (INT64_MAX-PAGE) & ~(…)    -> EXITO   <- la que importa
         *   offset = INT64_MIN                  -> EOVERFLOW
         *   offset = -(2*PAGE)                  -> EOVERFLOW
         *   offset = -PAGE                      -> EOVERFLOW
         *
         * El caso que tiene que TENER EXITO es el que fija la regla: no
         * alcanza con rechazar offsets negativos o grandes, hay que rechazar
         * exactamente aquellos cuyo FINAL se pasa.  Por eso la comparacion es
         * contra (maxsize - len) >> PAGE_SHIFT y no contra maxsize.
         *
         * El offset se lee como SIN SIGNO, igual que el shift de
         * ksys_mmap_pgoff, que es lo que hace que los negativos den numeros de
         * pagina enormes y caigan solos. */
        {
            const uint64_t MAX_LFS_FILESIZE = 0x7FFFFFFFFFFFFFFFULL;
            uint64_t len_aligned = ((uint64_t)length + 4095u) & ~(uint64_t)4095u;
            uint64_t pgoff       = (uint64_t)offset >> 12;
            uint64_t maxsize     = MAX_LFS_FILESIZE;
            if (len_aligned > maxsize || pgoff > ((maxsize - len_aligned) >> 12)) {
                printf("[mmap] file-backed · offset 0x%lx + len 0x%lx se pasa del "
                       "tamaño maximo de archivo · -EOVERFLOW\n",
                       (unsigned long)offset, (unsigned long)len_aligned);
                return -(int64_t)75;   /* -EOVERFLOW */
            }
        }
        /* Un MAP_SHARED escribible ESCRIBE EN EL ARCHIVO, asi que necesita un
         * descriptor abierto para escribir.  Linux contesta EACCES — y aca
         * importa doble: sin el chequeo, un fd de solo lectura terminaba
         * registrado para vuelta a disco.  El caso privado es distinto y sigue
         * permitido: MAP_PRIVATE no toca el archivo.
         * (gVisor: MMapFileTest.WriteSharedOnReadOnlyFd.) */
        if ((prot & LX_PROT_WRITE) && !fd_dir_writable(fde)) {
            printf("[mmap] MAP_SHARED escribible sobre un fd no escribible "
                   "· -EACCES\n");
            return -(int64_t)LX_EACCES;
        }

        int is_wine = 0;
        for (const char *p = st->exe_path; *p; ++p)
            if (p[0]=='w'&&p[1]=='i'&&p[2]=='n'&&p[3]=='e') { is_wine = 1; break; }

        /* Cualquier mapeo compartido de archivo se anota con su inodo, escriba
         * o no.
         * Un MAP_SHARED de solo lectura tiene que ver lo que otro escriba en el
         * archivo — es la definicion de compartido — y para eso el lado de la
         * escritura tiene que poder encontrarlo. */
        shared_inode = fmap_inode_of(st, fd);

        if (prot & LX_PROT_WRITE) {
            /* WINE-M1 · writable MAP_SHARED file-backed.  TRUE cross-process
             * shared-frame write-back is a larger feature (a global inode→frames
             * registry · TODO).  But wine's __wine_user_shared_data section only
             * needs the map to SUCCEED; a per-process seeded copy of the (zeroed)
             * backing is enough to unblock the SCM.  GATE to the wine chain so
             * every OTHER guest keeps the honest -ENOSYS: a genuine MAP_SHARED IPC
             * user must NOT silently get a private copy (worse than a clean
             * failure it can handle).  Falls through to the seed/overlay path. */
            if (!is_wine) {
                /* Ver el bloque grande arriba de lucas_mmap_file_backed: se
                 * acepta cuando NADIE MAS tiene el mismo inodo mapeado
                 * compartido y escribible, y se devuelve al archivo en msync /
                 * munmap / salida.  Si hay otro proceso, el -ENOSYS honesto
                 * sigue siendo la respuesta correcta. */
                if (shared_inode < 0) {
                    printf("[mmap] MAP_SHARED escribible sobre un fd sin inodo "
                           "· -ENOSYS\n");
                    return -(int64_t)LX_ENOSYS;
                }
                if (fmap_shared_elsewhere(shared_inode, (int)st->synthetic_pid)) {
                    printf("[mmap] MAP_SHARED escribible · inodo %d ya mapeado por "
                           "otro proceso · -ENOSYS (no hay cache de paginas)\n",
                           shared_inode);
                    return -(int64_t)LX_ENOSYS;
                }
                /* Eager quiere decir un frame por pagina AHORA · un mapeo
                 * compartido mas grande que lo que el arena puede sostener se
                 * rechaza con -ENOSYS, que es lo que el llamador ya sabe
                 * manejar, en vez de morir a mitad de camino. */
                if (length > (8u << 20)) {
                    printf("[mmap] MAP_SHARED escribible de %lu B · mas de 8 MiB "
                           "· -ENOSYS\n", (unsigned long)length);
                    return -(int64_t)LX_ENOSYS;
                }
                register_shared = 1;
            }
            printf("[mmap] file-backed · writable MAP_SHARED · WINE per-process seeded copy "
                   "(cross-process sharing TODO) · pid=%d fd=%d len=%lu\n",
                   st->synthetic_pid, fd, (unsigned long)length);
            /* fall through to the seed/overlay path */
        }
        /* WINE-M1 · a wine MAP_SHARED section (RW *or* RO) may be backed by an
         * open-but-unlinked wineserver tmpmap whose SCM-dup'd handle reads EISDIR
         * — e.g. __wine_user_shared_data, which services.exe maps READ-ONLY at
         * 0x7ffe0000 (run38).  Such sections are zero-initialized, so tolerate a
         * failed seed-read (leave the page zeroed) below.  Non-wine RO MAP_SHARED
         * (libxkbcommon keymaps, …) keeps the flag false → a read failure stays a
         * real error, as it must be. */
        if (is_wine) wine_shared_zero_ok = true;
        /* read-only MAP_SHARED → fall through, treated as a seeded (or zeroed) map */
    }

    size_t pages = (length + 4095) / 4096;

    /* Las paginas enteramente MAS ALLA del fin del archivo no se mapean · ver
     * el bloque de SIGBUS arriba.  El mapeo abarca lo que el guest pidio (eso
     * lo dice el rango registrado), pero solo se respaldan las paginas que el
     * archivo alcanza a cubrir. */
    size_t backed_pages = pages;
    {
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        if (fde->mount->ops->fstat &&
            fde->mount->ops->fstat(fde->mount->backend_state, fde->handle, &sb) == 0) {
            const uint64_t eof_page = ((uint64_t)sb.st_size + 4095u) & ~4095ULL;
            if (offset >= eof_page) backed_pages = 0;
            else {
                const uint64_t avail = (eof_page - offset) >> 12;
                if (avail < backed_pages) backed_pages = (size_t)avail;
            }
        }
    }

    /* Pick vaddr · mirror the MAP_ANONYMOUS branch (without ASLR jitter for
     * file-backed since the dynamic linker passes specific addrs). */
    uintptr_t chosen_vaddr;
    if ((flags & LX_MAP_FIXED) && addr != 0) {
        chosen_vaddr = addr & ~4095UL;
    } else if (addr != 0) {
        /* Hint · honour it page-aligned (musl ld.so uses hint+MAP_FIXED later). */
        chosen_vaddr = addr & ~4095UL;
    } else {
        if (st->mmap_high_water == 0) st->mmap_high_water = LUCAS_MMAP_BASE;
        chosen_vaddr = lucas_resv_skip(st, st->mmap_high_water, length);  /* avoid Windows reservations */
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;
        st->mmap_high_water = end + 4096;  /* one-page guard gap */
    }

    /* OBSD- XONLY / W⊕X enforcement.  Reject contradictory combos
     * outright; downgrade EXEC-only to read-only (closest seL4 has
     * to pure execute-only on x86_64).  Mirror of OpenBSD mprotect
     * semantics adapted for capability-based MMU.  File-backed seeding
     * via sel4utils_dup_and_map(parent_vspace, frame, ...) is independent
     * of the client-side rights stored in the reservation, so applying
     * the W^X policy here does not break the seed loop below. */
    seL4_CapRights_t rights;
    {
        const uint64_t W = LX_PROT_WRITE;
        const uint64_t X = LX_PROT_EXEC;
        const uint64_t R = LX_PROT_READ;

        if ((prot & W) && (prot & X)) {
            if (st->trusted) {
                /* SP1 · the trusted in-OS C compiler needs writable-executable
                 * memory for code generation.  Grant ReadWrite caprights;
                 * pages stay executable via the default (no-NX) VMAttributes
                 * the mapping path already uses.  Untrusted sotboxes keep the
                 * W^X rejection below. */
                rights = seL4_ReadWrite;
            } else {
                /* W⊕X violation · OpenBSD rejects this outright.  We log + reject
                 * with -EINVAL.  Anomaly logs this as an exploit indicator. */
                printf("[obsd-] W^X violation pid=%d prot=0x%lx · rejecting (file-backed)\n",
                       st->synthetic_pid, (unsigned long)prot);
                return -(int64_t)22;  /* -EINVAL */
            }
        } else if (prot & X) {
            /* Execute-only request · we don't have pure XO on x86_64
             * but seL4_CanRead is the closest (still readable, but at least
             * not writable · same as OpenBSD's fallback on non-XO archs). */
            rights = seL4_CanRead;
        } else if (prot & W) {
            /* Writable (with or without R · userland always implicitly R) */
            rights = seL4_ReadWrite;
        } else if (prot & R) {
            /* Pure read-only */
            rights = seL4_CanRead;
        } else {
            /* PROT_NONE · map but make unreadable.  seL4 forces at least
             * CanRead; fault-on-access is the userland-visible effect via
             * a guard-page handler.  Use seL4_CanRead and document. */
            rights = seL4_CanRead;
        }
    }

    /* TIER1-MMAP-RO · disabled · forcing seL4_CanRead on every Tier-1
     * mmap broke the L6·silenced smoke (busybox couldn't allocate writable
     * heap and crashed before reaching its silent-success write path).
     * Tier-1 hardening at the mmap level is too aggressive: the sotbox
     * still needs writable heap/stack/data to function · STAR's
     * deception requires the malware to KEEP RUNNING, not crash on a
     * mprotect/munmap pattern.  The behavioral hardening in
     * src/lucas/functor.c + handlers_fs.c + handlers_net.c covers the
     * actually-observable side-effects (writes, sockets, connects).
     * See docs/star-tier2-hardening.md for the cap-revoke audit. */

    /* N3/D3 · LAZY path for large file-backed MAP_PRIVATE mappings (the .so
     * span reservation the dynamic loader makes).  Reserve the span WITHOUT
     * allocating/seeding frames; register a lazy region; the VMFault handler
     * backs pages on first-touch.  Keep D2's eager path for small mappings and
     * for the MAP_FIXED segment overlays (handled below).  Pin the VFS handle:
     * the guest closes the .so fd right after mmap, so the region owns it. */
    #define LUCAS_LAZY_THRESHOLD (64 * 1024)   /* 64 KiB */
    /* Un MAP_SHARED escribible NO va por el camino perezoso.  La vuelta a
     * disco tiene que poder leer las paginas, y el camino perezoso las deja
     * sin respaldar hasta que alguien las toca — con lo cual un write a la
     * mitad del mapeo faulta sobre una reserva que el manejador de anonimas no
     * sabe respaldar y el proceso muere reintentando.  Se vio con
     * MMapFileTest.Bug38498194 (mapeo de 4 MiB): 64 faults iguales en
     * 0x9ef04000 y la corrida cortada en el caso 663 de 715. */
    if (!(flags & LX_MAP_FIXED) && length >= LUCAS_LAZY_THRESHOLD &&
        !register_shared) {
        reservation_t lres = vspace_reserve_range_at(&st->client_vspace_abs,
                                                     (void *)chosen_vaddr,
                                                     pages * 4096,
                                                     rights, 1 /*cacheable*/);
        if (lres.res == NULL) {
            printf("[mmap] lazy · reserve_range_at failed at 0x%lx (pages=%zu)\n",
                   (unsigned long)chosen_vaddr, pages);
            return -(int64_t)LX_ENOMEM;
        }
        if (lucas_lazy_register(st, chosen_vaddr, chosen_vaddr + pages * 4096,
                                offset, length, rights, lres,
                                fde->mount, fde->handle) != 0) {
            printf("[mmap] lazy · region table full · -ENOMEM\n");
            vspace_free_reservation(&st->client_vspace_abs, lres);
            return -(int64_t)LX_ENOMEM;
        }
        fde->lazy_pinned = true;   /* close() must not free the handle */
        printf("[mmap] lazy ok · pid=%d fd=%d off=%lu len=%lu prot=0x%lx · vaddr=0x%lx pages=%zu (on-demand)\n",
               st->synthetic_pid, fd, (unsigned long)offset, (unsigned long)length,
               (unsigned long)prot, (unsigned long)chosen_vaddr, pages);
                /* Registrar el rango y su prot · fork lo consulta para no darle al hijo
     * mas permisos que los que el padre tiene (ver include/lucas/vma_table.h). */
    (void)vma_table_set(&st->vmas, chosen_vaddr,
                        (chosen_vaddr + pages * 4096), (int)prot);
        return (int64_t)chosen_vaddr;
    }

    /* N3/D2 · MAP_FIXED overlay.  The musl dynamic loader reserves a .so's
     * whole span with one mmap, then MAP_FIXED-overlays each PT_LOAD segment
     * (e.g. the RW data segment) onto that span.  Those target pages are
     * already mapped, so vspace_reserve_range_at would fail with "Range not
     * available".  Detect the overlay and RE-MAP the existing frames with the
     * new prot's rights (seL4_X86_Page_Map · the mprotect idiom) instead of
     * reserving fresh; the seed loop below then overwrites their content. */
    /* Find a lazy region covering chosen_vaddr (a MAP_FIXED segment overlay
     * onto a lazily-reserved .so span · e.g. the RW data segment). */
    lucas_lazy_region_t *lazy_hit = NULL;
    if (flags & LX_MAP_FIXED) {
        for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
            lucas_lazy_region_t *r = &st->lazy_regions[i];
            if (r->in_use && chosen_vaddr >= r->vstart &&
                chosen_vaddr + pages * 4096 <= r->vend) { lazy_hit = r; break; }
        }
    }
    bool overlay = false;
    if ((flags & LX_MAP_FIXED) &&
        vspace_get_cap(&st->client_vspace_abs, (void *)chosen_vaddr) != seL4_CapNull) {
        overlay = true;
    }

    /* #3 · track a FRESH reservation (the else-branch below) so a seed-read error
     * frees the frames + reservation it allocated, instead of leaking them until
     * the wholesale arena revoke (mirrors the new_pages_at_vaddr alloc-error
     * cleanup just below).  The overlay / lazy_hit paths re-use PRE-EXISTING
     * frames owned by another mapping/reservation, so they leave this false and
     * the seed_fail label must NOT free on their behalf. */
    reservation_t fresh_res;
    fresh_res.res = NULL;
    bool    fresh_reserved = false;
    int64_t seed_rc = 0;

    if (overlay) {
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            if (!frame) {
                /* UNA PAGINA SIN MARCO EN EL MEDIO NO ES UN ERROR · ES UNA
                 * PAGINA QUE HAY QUE TRAER.
                 *
                 * `overlay` se decide mirando LA PRIMERA pagina del rango, y
                 * despues este bucle exigia que TODAS tuvieran marco.  Pero
                 * `ld.so` mapea asi: reserva el span entero de la biblioteca y
                 * despues pone cada segmento con MAP_FIXED encima — asi que un
                 * segmento cae rutinariamente mitad sobre paginas ya
                 * respaldadas y mitad sobre reservadas.  Ahi esto devolvia
                 * -ENOMEM y `ld.so` contestaba:
                 *
                 *   rpm: error while loading shared libraries: libacl.so.1:
                 *        failed to map segment from shared object
                 *
                 * Lo mismo con `tar` y con el `grep` de Leap.  Tres binarios
                 * REALES de tres distros muertos por la misma linea, y ninguno
                 * de nuestros propios binarios la tocaba nunca: los nuestros
                 * son pocos y chicos, y sus segmentos caen alineados.
                 *
                 * Se reserva la pagina y se sigue, que es lo que hace la rama
                 * perezosa de aca abajo para el mismo caso. */
                /* LA RESERVA SE BUSCA POR PAGINA, NO POR RANGO.
                 *
                 * `lazy_hit` exige que el rango ENTERO este dentro de una
                 * region perezosa; un segmento que la desborda por una pagina
                 * —lo normal cuando memsz > filesz, o sea cualquier .bss— no
                 * calza y quedaba sin reserva.  Y sin reserva, seL4 contesta
                 * «reservation is required» y la caja se queda colgada. */
                reservation_t pres = { NULL };
                for (int k = 0; k < LUCAS_MAX_LAZY_REGIONS; ++k) {
                    lucas_lazy_region_t *r = &st->lazy_regions[k];
                    if (r->in_use && pv >= r->vstart && pv < r->vend) { pres = r->res; break; }
                }
                if (pres.res == NULL && lazy_hit) pres = lazy_hit->res;
                if (pres.res != NULL) {
                    int e = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                      (void *)pv, 1, 12, pres);
                    if (e == 0) frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
                }
                if (!frame) {
                    /* LA PAGINA ESTA UNA MAS ALLA DEL FINAL · ES EL .bss.
                     *
                     * `ld.so` mapea la biblioteca entera de forma perezosa
                     * (del tamaño del ARCHIVO) y despues pone cada segmento con
                     * MAP_FIXED encima.  El ultimo segmento tiene memsz > filesz
                     * —eso es el .bss, que toda biblioteca tiene— asi que
                     * desborda la region perezosa por una pagina.  Esa pagina no
                     * esta en ninguna reserva porque esta PASADO el final, y por
                     * eso se puede reservar de cero.
                     *
                     * Va por vspace_reserve_range_at y no por un marco crudo a
                     * proposito: el bucle de siembra de mas abajo busca el marco
                     * con `vspace_get_cap`, o sea por la contabilidad del
                     * vspace.  Un marco mapeado a mano funciona y es invisible
                     * ahi — el mapeo sale bien y la siembra falla, que fue
                     * exactamente lo que paso al intentarlo. */
                    reservation_t gres = vspace_reserve_range_at(
                        &st->client_vspace_abs, (void *)pv, 4096, rights, 1);
                    if (gres.res != NULL &&
                        vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                  (void *)pv, 1, 12, gres) == 0) {
                        frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
                    }
                }
                if (!frame) {
                    /* Sin reserva que la contenga no se puede traer · eso SI es
                     * un error, y se dice con el dato que hace falta para
                     * entenderlo (cual pagina, de que rango). */
                    printf("[mmap] file-backed overlay · pagina sin marco ni reserva "
                           "en 0x%lx (rango 0x%lx+%zu pags) · -ENOMEM\n",
                           (unsigned long)pv, (unsigned long)chosen_vaddr, pages);
                    return -(int64_t)LX_ENOMEM;
                }
            }
            lucas_doom_watch_frame(frame, pv, "mmap-overlay");
            int merr = seL4_X86_Page_Map(frame, st->client_vspace, (seL4_Word)pv,
                                         rights, seL4_X86_Default_VMAttributes);
            if (merr) {
                printf("[mmap] file-backed overlay · Page_Map failed at 0x%lx (err=%d)\n",
                       (unsigned long)pv, merr);
                return -(int64_t)LX_ENOMEM;
            }
        }
    } else if (lazy_hit) {
        /* MAP_FIXED segment overlay onto a lazy span · alloc just these pages
         * into the lazy region's existing reservation (small · the RW data
         * segment) + map with the overlay's rights.  The seed loop below then
         * fills their file content. */
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            if (vspace_get_cap(&st->client_vspace_abs, (void *)pv) == seL4_CapNull) {
                int e = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                  (void *)pv, 1, 12, lazy_hit->res);
                if (e) {
                    printf("[mmap] lazy-overlay · new_pages err=%d at 0x%lx\n",
                           e, (unsigned long)pv);
                    return -(int64_t)LX_ENOMEM;
                }
            }
            seL4_CPtr fr = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            (void)seL4_X86_Page_Map(fr, st->client_vspace, (seL4_Word)pv, rights,
                                    seL4_X86_Default_VMAttributes);
        }
    } else {
        /* Reserve + allocate fresh frames at chosen_vaddr. */
        reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                     (void *)chosen_vaddr,
                                                     pages * 4096,
                                                     rights, 1 /*cacheable*/);
        if (res.res == NULL) {
            printf("[mmap] file-backed · reserve_range_at failed at 0x%lx (pages=%zu)\n",
                   (unsigned long)chosen_vaddr, pages);
            return -(int64_t)LX_ENOMEM;
        }
        /* Solo las paginas que el archivo alcanza · la reserva cubre el rango
         * entero (el guest lo pidio) pero mas alla del fin no hay frames, y
         * por eso tocar ahi faulta.  Ver el bloque de SIGBUS arriba. */
        int err = backed_pages ? vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                             (void *)chosen_vaddr,
                                             backed_pages, 12, res) : 0;
        if (err) {
            printf("[mmap] file-backed · new_pages_at_vaddr failed (err=%d)\n", err);
            vspace_free_reservation(&st->client_vspace_abs, res);
            return -(int64_t)LX_ENOMEM;
        }
        /* #3 · own this reservation+frames: a later seed-read error frees them. */
        fresh_res      = res;
        fresh_reserved = true;

        /* SE ANOTA LA RESERVA · si no, nadie la puede encontrar despues.
         *
         * Solo se registraban las regiones PEREZOSAS.  Una reserva hecha aqui
         * quedaba sin anotar, asi que cuando `ld.so` ponia el segmento
         * siguiente encima —el caso normal: los segmentos de una biblioteca se
         * solapan pagina a pagina— el camino de solape encontraba una pagina
         * sin marco, no hallaba reserva que la contuviera, y no podia ni
         * crearle una (ya estaba reservada, por ESTA, que no figuraba en
         * ningun lado).  El sintoma era:
         *
         *   rpm: error while loading shared libraries: libacl.so.1:
         *        failed to map segment from shared object
         *
         * Se anota con mount/handle en NULL: no hay contenido que traer por
         * demanda —las paginas ya estan respaldadas— y el manejador de fallos
         * sale temprano al ver que la pagina ya tiene marco. */
        lucas_lazy_register(st, chosen_vaddr, chosen_vaddr + pages * 4096,
                            0, 0, rights, res, NULL, NULL);
    }

    /* Seed each frame with file content via the VFS op_read.  Use the
     * dup_and_map window pattern (same as elf_segments.c reload_data). */
    size_t total_filled = 0;
    for (size_t i = 0; i < backed_pages; ++i) {
        uintptr_t pv = chosen_vaddr + i * 4096;
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
        if (!frame) {
            printf("[mmap] file-backed · no frame at 0x%lx after alloc\n",
                   (unsigned long)pv);
            seed_rc = -(int64_t)LX_ENOMEM;
            goto seed_fail;
        }
        lucas_doom_watch_frame(frame, pv, "mmap-seed");
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) {
            printf("[mmap] file-backed · dup_and_map failed at 0x%lx\n",
                   (unsigned long)pv);
            seed_rc = -(int64_t)LX_ENOMEM;
            goto seed_fail;
        }

        /* Compute the portion of the file mapped into this page.  Page i
         * corresponds to file offset (offset + i*4096), capped at length. */
        size_t want = 4096;
        size_t page_start_in_map = i * 4096;
        if (page_start_in_map + want > length) {
            want = length - page_start_in_map;
        }
        /* Zero the page first · pages past EOF or trailing bytes are zero
         * per POSIX mmap semantics. */
        memset(local, 0, 4096);
        if (want > 0) {
            /* Phase C · thread the caller into op_read so the COW read-merge
             * fires — an edited-then-mmap'd file must serve the session overlay,
             * not leak the pristine base (mirrors handlers_fs.c). */
            lucas_set_current_caller(st);
            int64_t got = fde->mount->ops->read(fde->mount->backend_state,
                                                fde->handle, local, want,
                                                (int64_t)(offset + page_start_in_map));
            lucas_set_current_caller(NULL);
            if (got < 0) {
                if (wine_shared_zero_ok) {
                    /* wine writable MAP_SHARED · the backing can't be seeded — e.g.
                     * __wine_user_shared_data is backed by an open-but-unlinked
                     * wineserver tmpmap whose SCM-dup'd handle reads EISDIR.  The
                     * section is zero-initialized anyway, so leave the page zeroed
                     * (memset'd above) and proceed instead of failing the mmap
                     * (run37: services.exe virtual_map_user_shared_data → EISDIR). */
                    printf("[mmap] wine MAP_SHARED · seed read rc=%ld tolerated · page zeroed (fd=%d off=%lu)\n",
                           (long)got, fd, (unsigned long)(offset + page_start_in_map));
                    got = 0;
                } else {
                    printf("[mmap] file-backed · op_read failed at off=%lu (rc=%ld) · fd=%d kind=%d handle=%p pinned=%d memfd=%d\n",
                           (unsigned long)(offset + page_start_in_map), (long)got,
                           fd, (int)fde->kind, fde->handle, fde->lazy_pinned ? 1 : 0, fde->is_memfd);
                    sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
                    seed_rc = (int64_t)got;
                    goto seed_fail;
                }
            }
            total_filled += (size_t)got;
            /* Short read · remainder already zeroed by memset above. */
        }
        /* Wine M1 · Phase 5k · author KUSER_SHARED_DATA.SystemCall (offset 0x308).
         * That ULONG byte selects how wine's PE-side ntdll syscall stubs
         * transition: bit0 SET → `call *[0x7ffe1000]` (__wine_syscall_dispatcher,
         * a userspace routine); CLEAR → a raw `syscall` instruction.  On real
         * wine only the wineserver sets SystemCall=1, via a *writable* MAP_SHARED
         * of the USD section — which LUCAS refuses (writable shared write-back is
         * unimplemented, returns -ENOSYS above), so the flag never reaches the
         * section backing.  The spawned wineboot is then the first process to run
         * the PE-side stubs, hits the raw `syscall` with eax=0x0b
         * (NtAllocateVirtualMemory), which LUCAS reads as Linux munmap (#11) →
         * the alloc silently no-ops → RtlCreateHeap returns NULL → ProcessHeap
         * NULL → VMFault locking a NULL heap's CS.  Author the bit deterministically
         * as we seed the USD page (fixed guest vaddr 0x7ffe0000, SystemCall is in
         * page 0) so every wine process takes the dispatcher path.  The per-process
         * dispatcher pointer at 0x7ffe1000 is already written by wine's own
         * signal_init_process, so setting bit0 here is sufficient. */
        if (i == 0 && chosen_vaddr == 0x7ffe0000UL) {
            int is_wine = 0;
            for (const char *p = st->exe_path; *p; ++p)
                if (p[0] == 'w' && p[1] == 'i' && p[2] == 'n' && p[3] == 'e') { is_wine = 1; break; }
            if (is_wine) {
                ((volatile uint8_t *)local)[0x308] |= 0x1u;
                printf("[mmap] wine USD · KUSER[0x308].SystemCall |= 1 → dispatcher path (pid=%d)\n",
                       st->synthetic_pid);
            }
        }
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    }

#ifdef CONFIG_X86_MPK
    /* OBSD- · attach protection key 1 to execute-only mappings.
     * Combined with the orch-startup PKRU config that sets key 1 = AD,
     * this gives pure execute-only: malware can jump to .text but
     * cannot read its bytes back (defeats ROP gadget scouting). */
    if ((prot & LX_PROT_EXEC) && !(prot & LX_PROT_WRITE)) {
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)pv);
            if (frame) {
                (void)seL4_X86_Frame_SetProtectionKey(frame, 1);
            }
        }
    }
#endif

    /* C1 · one line per successful file-backed mmap (entry+ok coalesced) ·
     * Python/busybox startup maps many files, so a single summary line per
     * call keeps the trace readable; error paths above keep their own lines. */
    printf("[mmap] file-backed ok · pid=%d fd=%d off=%lu len=%lu prot=0x%lx flags=0x%lx · vaddr=0x%lx pages=%zu seeded=%zu bytes\n",
           st->synthetic_pid, fd, (unsigned long)offset, (unsigned long)length,
           (unsigned long)prot, (unsigned long)flags,
           (unsigned long)chosen_vaddr, pages, total_filled);
        /* Registrar el rango y su prot · fork lo consulta para no darle al hijo
     * mas permisos que los que el padre tiene (ver include/lucas/vma_table.h). */
    (void)vma_table_set(&st->vmas, chosen_vaddr,
                        (chosen_vaddr + pages * 4096), (int)prot);
    /* Sin lugar en el registro un mapeo compartido nunca llegaria al archivo,
     * y esa es la mentira que este camino existe para no contar · se niega. */
    if (fmap_track(st, shared_inode, register_shared, chosen_vaddr,
                   chosen_vaddr + pages * 4096, offset,
                   fde->mount, fde->handle, (int)prot) != 0 && register_shared)
        return -(int64_t)LX_ENOMEM;
    return (int64_t)chosen_vaddr;

seed_fail:
    /* #3 · free ONLY a fresh-reserve allocation (overlay/lazy_hit re-use frames
     * owned elsewhere · fresh_reserved stays false → preserve the old no-free
     * behavior for them).  vka non-NULL unmaps + deletes the frame caps, reclaiming
     * the cslots — the exhaustion vector a looped seed-error (directory-fd EISDIR)
     * would otherwise leak one-per-call — then the reservation node is freed,
     * mirroring the alloc-error cleanup above. */
    if (fresh_reserved) {
        /* y se DESANOTA · una entrada que apunta a una reserva ya liberada es
         * peor que ninguna: el proximo solape la encontraria y pediria paginas
         * contra memoria que ya no es suya. */
        for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
            lucas_lazy_region_t *r = &st->lazy_regions[i];
            if (r->in_use && r->vstart == chosen_vaddr && r->mount == NULL)
                { r->in_use = false; break; }
        }
        vspace_unmap_pages(&st->client_vspace_abs, (void *)chosen_vaddr, pages,
                           seL4_PageBits, st->vka);
        vspace_free_reservation(&st->client_vspace_abs, fresh_res);
    }
    return seed_rc;
}

int64_t lucas_sys_mmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                       uint64_t prot, uint64_t flags, uint64_t fd, uint64_t offset) {
    st->mmap_calls++;
    /* L13 · wl_shm pool: map the shared frames RW into the guest. Must precede the
     * file-backed early-return (MAP_SHARED would otherwise hit -ENOSYS). */
    if (fd < LUCAS_MAX_FDS && st->fds[fd].is_memfd && (flags & LX_MAP_SHARED)) {
        int pid = st->fds[fd].shm_pool_id;
        if (pid < 0) return -22;                  /* -EINVAL: ftruncate must precede mmap */
        extern uintptr_t orch_shm_pool_map_guest(int, vspace_t *, uintptr_t, size_t);
        /* pass the mmap length so the pool grows to cover what the guest maps. */
        uintptr_t va = orch_shm_pool_map_guest(pid, &st->client_vspace_abs,
                                               LUCAS_SHM_POOL_BASE, (size_t)length);
        if (!va) return -12;                       /* -ENOMEM */
        st->fds[fd].shm_guest_vaddr = va;
        printf("[l13-mmap] memfd fd=%lu pool=%d -> guest @0x%lx (%lu B)\n",
               (unsigned long)fd, pid, (unsigned long)va,
               (unsigned long)st->fds[fd].shm_pool_size);
        return (int64_t)va;
    }
    /* MAP_TYPE tiene que nombrar EXACTAMENTE una cosa.
     *
     * MAP_PRIVATE|MAP_SHARED juntos son 0x03, que es el valor de
     * MAP_SHARED_VALIDATE — y para un mapeo anonimo Linux cae al `default:` de
     * su switch y contesta EINVAL.  sotOs solo miraba "¿esta MAP_PRIVATE?",
     * asi que 0x03 pasaba por privado.  Aceptar una combinacion que el kernel
     * rechaza es la clase de permisividad que un detector de sandbox usa como
     * huella: le pide al kernel algo imposible y mira si se lo conceden.
     * (gVisor: MMapTest.PrivateAndShared.) */
    if ((flags & LX_MAP_ANONYMOUS) &&
        (flags & 0x0f) != LX_MAP_PRIVATE && (flags & 0x0f) != LX_MAP_SHARED)
        return -(int64_t)LX_EINVAL;

    /* MAP_FIXED exige una direccion alineada a pagina · MMapTest.FixedAlignment
     * (sin MAP_FIXED la direccion es una sugerencia y se puede redondear, que
     * es MMapTest.NonFixedAlignment y ya pasa). */
    if ((flags & LX_MAP_FIXED) && (addr & 4095UL))
        return -(int64_t)LX_EINVAL;

    /* MAP_FIXED_NOREPLACE · "aca o en ningun lado".
     *
     * Existe porque MAP_FIXED es destructivo: pisa en silencio lo que hubiera
     * en el rango.  NOREPLACE pide la misma direccion exacta pero prefiere
     * fallar con EEXIST antes que tocar nada — y NO se reubica, que es la otra
     * mitad del contrato (un mmap que devuelve otra direccion es peor que un
     * error, porque el que llama cree que gano).
     *
     * sotOs honraba la direccion solo en el camino EAGER.  Los cinco tests que
     * lo miden piden PROT_NONE, que va por el camino SIN FRAMES de mas abajo,
     * y ese ignoraba la bandera: devolvia una direccion cualquiera del rango de
     * Windows.  Dos caminos para un mapeo, y la regla escrita en uno solo.
     *
     * Aca arriba se aplica a los dos, antes de que se separen.
     * (gVisor: MapFixedNoReplace{Empty,Existing,PartialOverlap,WithMapFixed,
     *  Alignment}.) */
    if ((flags & LX_MAP_FIXED_NOREPLACE) && addr != 0) {
        if (addr & 4095UL) {
            printf("[mmap] NOREPLACE addr=0x%lx sin alinear · -EINVAL\n",
                   (unsigned long)addr);
            return -(int64_t)LX_EINVAL;
        }
        const uint64_t end = (addr + length + 0xFFFUL) & ~0xFFFUL;
        if (vma_table_any(&st->vmas, addr, end)) {
            printf("[mmap] NOREPLACE [0x%lx,0x%lx) ya ocupado · -EEXIST\n",
                   (unsigned long)addr, (unsigned long)end);
            return -(int64_t)LX_EEXIST;
        }
        /* Libre · de aca en mas es un MAP_FIXED comun, que es lo que NOREPLACE
         * quiere decir cuando el rango esta vacio. */
        flags |= LX_MAP_FIXED;
    }

    /* /dev/zero es memoria anonima con otro nombre.
     *
     * Los mapeos anonimos no son POSIX, asi que durante decadas la forma
     * portable de pedir una region en cero fue mapear /dev/zero — y todavia
     * hay software que lo hace.  El resultado que Linux entrega es memoria en
     * cero PRIVADA DE ESE MAPEO: dos mapeos del mismo fd no se ven entre si
     * (gVisor: MapDevZeroNoPersistence y MapDevZeroSharedFdNoPersistence lo
     * comprueban escribiendo 0xFF en uno y leyendo ceros en el otro).  O sea
     * que MAP_SHARED sobre /dev/zero NO comparte nada con nadie.
     *
     * sotOs lo mandaba al camino file-backed, que pide un fd de VFS, y
     * contestaba ENOSYS.  Ruteado como anonimo sale gratis y correcto, y de
     * paso MAP_SHARED se puede tratar como privado sin mentir: no hay nada con
     * quien compartir. */
    if (fd < LUCAS_MAX_FDS && !(flags & LX_MAP_ANONYMOUS) &&
        st->fds[fd].kind == LUCAS_FD_ZERO) {
        printf("[mmap] /dev/zero fd=%lu · memoria anonima en cero (%lu B)\n",
               (unsigned long)fd, (unsigned long)length);
        flags = (flags | LX_MAP_ANONYMOUS | LX_MAP_PRIVATE) & ~LX_MAP_SHARED;
        fd = (uint64_t)-1;
        offset = 0;
    }

    /* File-backed path · MS-M5 partial (U5). */
    if (!(flags & LX_MAP_ANONYMOUS)) {
        if (length == 0) return -(int64_t)LX_EINVAL;
        return lucas_mmap_file_backed(st, addr, length, prot, flags,
                                       (int)(int64_t)fd, offset);
    }

    (void)offset;
    /* known-gaps §5j · Linux's rule is "exactly one of MAP_PRIVATE / MAP_SHARED",
     * not "MAP_PRIVATE is set".  Testing only for PRIVATE rejected every
     * MAP_SHARED|MAP_ANONYMOUS mapping with EINVAL — and that is CPython's
     * mmap module's DEFAULT: mmap.mmap(-1, n) issues
     * mmap(NULL, n, PROT_READ|PROT_WRITE, 0x21, -1, 0).  Every mmap sotOs
     * normally sees comes from malloc and is 0x22 (MAP_PRIVATE|MAP_ANONYMOUS),
     * which is why nothing had hit this: the bit that differs is the one bit
     * nobody else sets.  Measured by strace of the guest's own python3.12-static
     * running host-side, and confirmed on the guest console as
     * `[syserr] sysno=9 -> -22 (a0=0x0 a1=0x1000 a2=0x3)`.
     *
     * Keep the "neither bit → EINVAL" half.  Do NOT simplify this to accepting
     * everything: flags==0 must still fail, exactly as the file-backed helper
     * requires, or the leniency itself becomes a deception tell.
     *
     * MAP_SHARED|MAP_ANONYMOUS with fd == -1 has no second mapper — no file and
     * no other process holds the frames — so for one process it is
     * indistinguishable from the private case and takes the same zero-fill
     * path.  CAVEAT: that equivalence ends the day fork gains real shared
     * frames.  Today orch/fork.c eagerly COPIES the anonymous mmap range, so
     * this patch cannot lose sharing that works; it would become a silent lie
     * (two private copies where the guest expects one shared region) rather
     * than a clean EINVAL, and whoever implements shared-frame fork has to
     * revisit this line. */
    if (!(flags & (LX_MAP_PRIVATE | LX_MAP_SHARED))) {
        return -(int64_t)LX_EINVAL;
    }
    if (fd != (uint64_t)-1 && !(flags & LX_MAP_ANONYMOUS)) {
        return -(int64_t)LX_EINVAL;
    }
    if (length == 0) return -(int64_t)LX_EINVAL;

    size_t pages = (length + 4095) / 4096;


    /* Un mapeo anonimo PROT_NONE es una RESERVA de espacio de direcciones, no
     * memoria real: no hay frames, y tocarlo tiene que dar SIGSEGV.
     *
     * Esto estaba condicionado a `length >= LUCAS_MMAP_RESERVE_MIN`, con el
     * comentario "las PROT_NONE chicas (guard pages) siguen por el camino
     * eager de abajo".  Ese camino las mapea con seL4_CanRead — LEGIBLES —
     * justificandolo con
     *
     *     PROT_NONE · map but make unreadable.  seL4 forces at least
     *     CanRead; fault-on-access is the userland-visible effect via
     *     a guard-page handler.
     *
     * y eso es falso en las dos mitades: seL4 no fuerza nada (la forma de
     * hacer una pagina inaccesible es NO MAPEARLA, que es lo que hace este
     * bloque) y no hay ningun guard-page handler que convierta el acceso en
     * fault, porque la pagina esta mapeada y el acceso simplemente funciona.
     *
     * Medido · MMapTest.ProtNoneDeath lee un mapeo PROT_NONE y espera morir:
     *
     *     Death test: *reinterpret_cast<volatile int*>(addr)
     *         Result: failed to die.
     *
     * con CERO faults en todo el serial.  Una pagina de guarda que se puede
     * leer no es una pagina de guarda, y un PROT_NONE legible se detecta en
     * una linea — cuenta como huella de sandbox, no solo como bug.
     *
     * Sin el tope de tamaño: toda PROT_NONE anonima es frame-less.  Un
     * mprotect posterior que la vuelva accesible la compromete por
     * lucas_mmap_commit_reserved, que ya es el camino de las grandes. */
    if ((prot & (LX_PROT_READ | LX_PROT_WRITE | LX_PROT_EXEC)) == 0) {
        /* Una reserva no consume frames, pero SI consume espacio de
         * direcciones · un pedido que no entra en el rango de usuario es
         * ENOMEM, igual que en Linux.
         *
         * Sin esto, MMapTest.HugeLength —que pide (uint64_t)(-4096+1) bytes y
         * espera ENOMEM— tenia exito, porque el camino sin frames no miraba el
         * tamaño.  El eager si lo hacia (tope del arena), asi que el chequeo
         * se perdio al mover PROT_NONE a este camino.
         *
         * USER_TOP en x86-64 con 4 niveles es 2^47; se usa eso como cota. */
        if (lucas_as_would_exceed(st, length)) return -(int64_t)LX_ENOMEM;
        const uint64_t USER_AS_MAX = (uint64_t)1 << 47;
        if (length > USER_AS_MAX || length + 0xFFFUL < length) {
            printf("[mmap] pid=%d RESERVE len=%lu no entra en el espacio de "
                   "direcciones de usuario · -ENOMEM\n",
                   st->synthetic_pid, (unsigned long)length);
            return -(int64_t)LX_ENOMEM;
        }
        uintptr_t rv;
        if ((flags & LX_MAP_FIXED) && addr != 0) {
            rv = addr & ~4095UL;
        } else if ((flags & LX_MAP_32BIT) && addr == 0 &&
                   lucas_pick_32bit(st, length, &rv)) {
            /* Este es el camino que toma el caso Map32Bit de gVisor: pide
             * PROT_NONE, y una reserva sin marcos tambien tiene direccion. */
        } else {
            if (st->mmap_high_water == 0) st->mmap_high_water = LUCAS_MMAP_BASE;
            rv = lucas_resv_skip(st, st->mmap_high_water, length);
            st->mmap_high_water = ((rv + length + 0xFFFUL) & ~0xFFFUL) + 4096;
        }
        uintptr_t rvend = (rv + length + 0xFFFUL) & ~0xFFFUL;
        if (lucas_resv_register(st, rv, rvend, prot) != 0) {
            printf("[mmap] pid=%d RESERVE · resv table full · -ENOMEM\n", st->synthetic_pid);
            return -(int64_t)LX_ENOMEM;
        }
            /* PROT_NONE · registrar para que fork lo mapee inaccesible y no RW. */
        (void)vma_table_set(&st->vmas, rv, rvend, 0);
        printf("[mmap] pid=%d RESERVE vaddr=0x%lx len=%lu fixed=%d (frame-less · Windows range)\n",
               st->synthetic_pid, (unsigned long)rv, (unsigned long)length,
               (flags & LX_MAP_FIXED) ? 1 : 0);
        return (int64_t)rv;
    }

    /* A request this arena could not possibly back is ENOMEM here, rather than
     * an exhaustion five thousand pages in.
     *
     * Anonymous mmap is EAGER in sotOs, so a mapping that COMMITS frames is
     * really an allocation of that size.  ReadvTestNoFixture.TruncatedAtMax asks
     * for INT_MAX plus two pages; Linux hands back a lazy 2 GiB and never
     * touches it, while this arena has 32 MiB and 8192 cslots.  Trying produced
     * "cspace exhausted (8192/8192)", the containment fallback, and a sotbox
     * torn down mid-suite.
     *
     * The check belongs HERE, after the frame-less reservation path above, and
     * not before it — which is where I first put it.  A large PROT_NONE
     * reservation costs no frames at all, so capping it refused the 128 MiB and
     * 64 MiB address-space reservations that pthread_create makes for a thread
     * stack.  pthread_create then failed, the caller dereferenced the null it
     * got back, and the guest faulted at addr=0x0 — a compatibility regression
     * created by a fix aimed at a containment bound.  The bound is about frames;
     * only a mapping that commits them can exceed it.
     *
     * The cap is the cslot range rather than the byte size: one cslot per frame
     * is what actually runs out first. */
    /* El limite que el proceso se puso a si mismo manda antes que el del
     * arena: un ENOMEM por RLIMIT_AS es lo que el programa pidio, y uno por
     * agotamiento del arena es un detalle de esta implementacion. */
    if (lucas_as_would_exceed(st, (uint64_t)length)) return -(int64_t)LX_ENOMEM;
    if (pages > SOTBOX_ARENA_CSLOTS) {
        printf("[lucas] mmap pid=%d len=%lu (%lu pages, committing) > arena budget %u · -ENOMEM\n",
               st->synthetic_pid, (unsigned long)length,
               (unsigned long)pages, (unsigned)SOTBOX_ARENA_CSLOTS);
        return -(int64_t)LX_ENOMEM;
    }

    /* Pick vaddr. */
    uintptr_t chosen_vaddr;
    uint32_t  jitter_pages = 0;
    if ((flags & LX_MAP_FIXED) && addr != 0) {
        /* MAP_FIXED must honour the requested address verbatim;
         * guard-page logic does NOT apply to this branch.  (A MAP_FIXED that
         * lands inside a logical reservation just commits frames there via the
         * fresh-reserve path below — the span was never vspace-reserved.) */
        chosen_vaddr = addr & ~4095UL;
    } else if ((flags & LX_MAP_FIXED_NOREPLACE) && addr != 0) {
        /* MAP_FIXED_NOREPLACE · honour addr verbatim but DO NOT take the
         * MAP_FIXED replace/overlay path below (NOREPLACE must never clobber an
         * existing mapping).  The fresh-reserve path reserves at this exact
         * address and fails if it is occupied, which is the correct EEXIST-ish
         * behaviour — and for a free address (wine's probe) returns addr, ending
         * the retry loop.  Do not touch mmap_high_water (addr is caller-chosen). */
        chosen_vaddr = addr & ~4095UL;
    } else if ((flags & LX_MAP_32BIT) && addr == 0 &&
               lucas_pick_32bit(st, length, &chosen_vaddr)) {
        /* nada mas que hacer · ver lucas_pick_32bit */
    } else {
        if (st->mmap_high_water == 0) {
            st->mmap_high_water = LUCAS_MMAP_BASE;
        }
        /* obsd- (§12.7.3): jitter base by 0-15 pages before each
         * allocation so successive mmaps don't land on predictable
         * addresses (ASLR).  arc4random is seeded at orch BOOTSTRAP
         * (obsd-). */
        jitter_pages = sotos_arc4random_uniform(16);
        chosen_vaddr = st->mmap_high_water + (uintptr_t)jitter_pages * 4096;
        /* Wine-prep · skip past any reserved Windows window (LUCAS_MMAP_BASE
         * 0x40000000 falls inside the preloader's ~1.7 GiB low reservation). */
        chosen_vaddr = lucas_resv_skip(st, chosen_vaddr, length);

        /* Round the end of the mapped region up to a page boundary. */
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;

        /* obsd-: leave a 1-page guard gap so any overrun past `end`
         * hits an unmapped page and page-faults rather than silently
         * corrupting the next allocation. */
        st->mmap_high_water = end + 4096;
    }

    /* OBSD- XONLY / W⊕X enforcement.  Reject contradictory combos
     * outright; downgrade EXEC-only to read-only (closest seL4 has
     * to pure execute-only on x86_64).  Mirror of OpenBSD mprotect
     * semantics adapted for capability-based MMU. */
    seL4_CapRights_t rights;
    const uint64_t W = LX_PROT_WRITE;
    const uint64_t X = LX_PROT_EXEC;
    const uint64_t R = LX_PROT_READ;

    if ((prot & W) && (prot & X)) {
        if (st->trusted) {
            /* SP1 · the trusted in-OS C compiler needs writable-executable
             * memory for code generation.  Grant ReadWrite caprights; pages
             * stay executable via the default (no-NX) VMAttributes the mapping
             * path already uses.  Untrusted sotboxes keep the W^X rejection
             * below. */
            rights = seL4_ReadWrite;
        } else {
            /* W⊕X violation · OpenBSD rejects this outright.  We log + reject
             * with -EINVAL.  Anomaly logs this as an exploit indicator. */
            printf("[obsd-] W^X violation pid=%d prot=0x%lx · rejecting\n",
                   st->synthetic_pid, (unsigned long)prot);
            return -(int64_t)22;  /* -EINVAL */
        }
    } else if (prot & X) {
        /* Execute-only request · we don't have pure XO on x86_64
         * but seL4_CanRead is the closest (still readable, but at least
         * not writable · same as OpenBSD's fallback on non-XO archs). */
        rights = seL4_CanRead;
    } else if (prot & W) {
        /* Writable (with or without R · userland always implicitly R) */
        rights = seL4_ReadWrite;
    } else if (prot & R) {
        /* Pure read-only */
        rights = seL4_CanRead;
    } else {
        /* PROT_NONE · genuinely inaccessible.
         *
         * This used to be seL4_CanRead, justified by "seL4 forces at least
         * CanRead". That is not true, and the tree refutes it twice over.
         *
         * The kernel, first. maskVMRights(VMReadWrite, seL4_NoRights) --
         * external/kernel/src/arch/x86/kernel/vspace.c:673 -- tries three
         * guards: VMReadOnly (no), VMReadWrite && capAllowRead (no, NoRights
         * has none), !read && write (no). It falls through to VMKernelOnly at
         * :690. Then SuperUserFromVMRights(VMKernelOnly) is 0 (:604-616), so
         * makeUserPTE builds a page that is present and writable but SUPERVISOR
         * ONLY. Any access from the guest takes a #PF. That is PROT_NONE, in
         * hardware, with no guard-page handler needed.
         *
         * And mprotect, second: lucas_sys_mprotect has computed rights the
         * honest way all along (can_read = prot & (READ|EXEC)), so prot==0
         * there already yields NoRights. The two syscalls disagreed about what
         * PROT_NONE means, and a guest measures that disagreement in two lines:
         * mmap(PROT_NONE) then read -> succeeds; mmap(RW) + mprotect(PROT_NONE)
         * then read -> dies. No Linux does that.
         *
         * mmap also contradicted ITSELF: a large PROT_NONE region takes the
         * reservation early-return (this file, the wine-reserve path) and is
         * never backed at all, so it faults today. Only the small case was
         * readable. One literal closes both divergences.
         *
         * Raising the rights later needs no remap: decodeX86FrameInvocation
         * masks from the frame cap's own capFVMRights (still VMReadWrite) and
         * never narrows it, so musl's mmap(PROT_NONE) + mprotect(RW) guard-page
         * idiom keeps working exactly as before. */
        rights = seL4_NoRights;
    }

    /* TIER1-MMAP-RO · disabled · forcing seL4_CanRead on every Tier-1
     * mmap broke the L6·silenced smoke (busybox couldn't allocate writable
     * heap and crashed before reaching its silent-success write path).
     * Tier-1 hardening at the mmap level is too aggressive: the sotbox
     * still needs writable heap/stack/data to function · STAR's
     * deception requires the malware to KEEP RUNNING, not crash on a
     * mprotect/munmap pattern.  The behavioral hardening in
     * src/lucas/functor.c + handlers_fs.c + handlers_net.c covers the
     * actually-observable side-effects (writes, sockets, connects).
     * See docs/star-tier2-hardening.md for the cap-revoke audit. */

    /* L2 fix: use vspace_reserve_range_at + vspace_new_pages_at_vaddr
     * (rather than sel4utils_map_page_leaky) so the mapping is registered
     * in the vspace_t metadata · this is what vspace_get_cap relies on
     * for the companion to be able to read/write client buffers via
     * dup_and_map.  sel4utils_map_page_leaky was "leaky" in the sense
     * that it bypassed this bookkeeping. */
    /* N3/D3 · anonymous MAP_FIXED overlay onto a lazy span (the .so's bss tail:
     * musl maps the zero-fill bss as a separate MAP_ANONYMOUS|MAP_FIXED region
     * at the end of the data segment, INSIDE the lazily-reserved span).  Those
     * vaddrs are owned by the lazy reservation, so reserve_range_at would fail.
     * Alloc the pages into the lazy region's reservation (seL4 zero-fills) +
     * map with the rights · no seeding (anonymous = zero). */
    lucas_lazy_region_t *anon_lazy_hit = NULL;
    bool anon_fixed_premapped = false;
    if (flags & LX_MAP_FIXED) {
        for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
            lucas_lazy_region_t *r = &st->lazy_regions[i];
            if (r->in_use && chosen_vaddr >= r->vstart &&
                chosen_vaddr + pages * 4096 <= r->vend) { anon_lazy_hit = r; break; }
        }
        /* No lazy region, but the target is ALREADY MAPPED → an anon MAP_FIXED
         * overlay onto an EAGERLY-mapped (<64 KiB) lib span.  musl maps a small
         * lib's whole span (incl .bss pages) from the file, then anon-overlays
         * the .bss pages to zero them.  The lazy path registers a region so this
         * is caught above; the eager path does NOT — so without this case the
         * overlay fell through to the fresh-reserve below and failed "Range not
         * available" (e.g. libeconf/libblkid/libz · the GTK closure's small libs).
         * Mirror the file-backed `overlay` detection (cap-present, not lazy). */
        if (!anon_lazy_hit &&
            vspace_get_cap(&st->client_vspace_abs, (void *)chosen_vaddr) != seL4_CapNull)
            anon_fixed_premapped = true;
    }
    if (anon_fixed_premapped) {
        extern int lucas_copy_to_client_raw(lucas_state_t *, uintptr_t, const void *, size_t);
        static const uint8_t zero_pg2[4096];
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            seL4_CPtr fr = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            if (!fr) {   /* a gap inside the overlay (bss beyond the mapped span) */
                printf("[lucas] sys_mmap: anon fixed-overlay gap at 0x%lx · -ENOMEM\n",
                       (unsigned long)pv);
                return -(int64_t)LX_ENOMEM;
            }
            (void)seL4_X86_Page_Map(fr, st->client_vspace, (seL4_Word)pv, rights,
                                    seL4_X86_Default_VMAttributes);
            (void)lucas_copy_to_client_raw(st, pv, zero_pg2, 4096);   /* anon ≡ zero */
        }
    } else if (anon_lazy_hit) {
        extern int lucas_copy_to_client_raw(lucas_state_t *, uintptr_t, const void *, size_t);
        static const uint8_t zero_pg[4096];
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            int preexisting =
                (vspace_get_cap(&st->client_vspace_abs, (void *)pv) != seL4_CapNull);
            if (!preexisting) {
                int e = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                  (void *)pv, 1, 12, anon_lazy_hit->res);
                if (e) {
                    printf("[lucas] sys_mmap: anon lazy-overlay new_pages err=%d at 0x%lx\n",
                           e, (unsigned long)pv);
                    return -(int64_t)LX_ENOMEM;
                }
            }
            seL4_CPtr fr = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            (void)seL4_X86_Page_Map(fr, st->client_vspace, (seL4_Word)pv, rights,
                                    seL4_X86_Default_VMAttributes);
            /* N3 · anonymous MAP_FIXED ≡ zero-fill.  A FRESH vspace page is
             * already zero, but a page that PRE-EXISTED at this vaddr was seeded
             * by musl's whole-segment file-backed over-map (map_library maps
             * this_max-this_min, which spans the .bss pages, from the file).
             * The dynamic loader then anonymously MAP_FIXED-overlays exactly
             * those pages so the .bss reads as ZERO — so we must wipe the stale
             * file bytes here, else .bss globals (e.g. SDL_generic_TLS_mutex)
             * hold garbage → a non-canonical pointer → #GP. */
            if (preexisting)
                (void)lucas_copy_to_client_raw(st, pv, zero_pg, 4096);
        }
    } else {
    reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                  (void *)chosen_vaddr,
                                                  pages * 4096,
                                                  rights, 1 /*cacheable*/);
    if (res.res == NULL) {
        printf("[lucas] sys_mmap: vspace_reserve_range_at failed at 0x%lx (pages=%zu)\n",
               (unsigned long)chosen_vaddr, pages);
        return -(int64_t)LX_ENOMEM;
    }
    int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                         (void *)chosen_vaddr,
                                         pages, 12 /*page_bits*/, res);
    if (err) {
        printf("[lucas] sys_mmap: vspace_new_pages_at_vaddr failed (err=%d)\n", err);
        vspace_free_reservation(&st->client_vspace_abs, res);
        return -(int64_t)LX_ENOMEM;
    }

    /* W^X · sin PROT_EXEC, la pagina NO se ejecuta.
     *
     * seL4 en x86_64 escribia el bit NX de la PTE como constante cero (ver el
     * PARCHE sotOs en external/kernel/.../vspace.c makeUserPTE), asi que TODA
     * pagina de usuario era ejecutable sin importar el prot que el programa
     * pidio.  Eso no es un caso de test: es DEP apagado.  Un buffer de datos
     * con bytes controlados por el atacante era codigo ejecutable, y un
     * programa que se protege pidiendo memoria sin PROT_EXEC no obtenia nada.
     *
     * vspace_new_pages_at_vaddr mapea con los atributos por defecto, asi que
     * se vuelve a mapear con el mismo frame y los mismos derechos, agregando
     * ExecuteNever — el idioma de mprotect, que ya se usa en este archivo.
     *
     * ALCANCE DELIBERADAMENTE ANGOSTO · solo mmap anonimo.  El texto del ELF,
     * el vdso, los segmentos que arma el loader y los trampolines se mapean
     * por otros caminos y NO se tocan acá: encender NX en todos de una es
     * exactamente el cambio que deja la maquina sin arrancar, y la unica forma
     * honesta de ampliarlo es medir cada camino por separado.
     * (gVisor: MMapTest.NoProtExecDeath.) */
    if (!(prot & LX_PROT_EXEC)) {
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            seL4_CPtr fr = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            if (!lucas_is_real_frame(fr)) continue;
            (void)seL4_X86_Page_Map(fr, st->client_vspace, (seL4_Word)pv, rights,
                                    seL4_X86_Default_VMAttributes |
                                    seL4_X86_ExecuteNever);
        }
    }
#ifdef SOTOS_DIAG_PAGE_RIGHTS
    /* DIAGNOSTICO · ¿la cap que devuelve vspace_get_cap es la del mapeo REAL?
     *
     * Cinco hipotesis sobre por que mprotect(PROT_READ) no restringe fueron
     * refutadas por medicion.  La unica que queda: esa cap no es con la que la
     * pagina esta mapeada de verdad, asi que Unmap/Map sobre ella son
     * operaciones validas sobre OTRA cosa — y seL4 devuelve 0 con razon
     * mientras la PTE del guest no se toca.
     *
     * La prueba mas simple es desmapear y NO volver a mapear.  Si la cap es la
     * del mapeo, la pagina queda inaccesible y el primer acceso DEBE faultar.
     * Si el acceso sigue funcionando, la cap no es esa · queda probado.
     *
     * Solo para mapeos PROT_READ chicos, que es lo que usa
     * MMapTest.ReadOnlyDeath, para no tocar nada mas. */
    if (prot == LX_PROT_READ && pages == 1) {
        seL4_CPtr c = vspace_get_cap(&st->client_vspace_abs, (void *)chosen_vaddr);
        int ue = lucas_is_real_frame(c) ? seL4_X86_Page_Unmap(c) : -1;
        printf("[diag-cap] va=0x%lx cap=0x%lx unmap_err=%d · si el acceso "
               "siguiente NO faulta, la cap no es la del mapeo\n",
               (unsigned long)chosen_vaddr, (unsigned long)c, ue);
    }
#endif
    /* PROTPRES · remember a non-default protection so fork() can reproduce it.
     * Placed after the mapping succeeded: a span that never got mapped has no
     * protection to inherit, and recording it would make fork narrow pages the
     * guest does not have. */
    lucas_prot_note(st, chosen_vaddr, chosen_vaddr + pages * 4096, rights);
    }

#ifdef CONFIG_X86_MPK
    /* OBSD- · attach protection key 1 to execute-only mappings.
     * Combined with the orch-startup PKRU config that sets key 1 = AD,
     * this gives pure execute-only: malware can jump to .text but
     * cannot read its bytes back (defeats ROP gadget scouting).
     *
     * Iterate frames in the new mapping and set key 1 on each.  The
     * X86_Frame_SetProtectionKey invocation comes from sibling Unit M1
     * (KernelLucasMPK cmake flag → CONFIG_X86_MPK).  Block is dead code
     * when the kernel patch isn't applied. */
    if ((prot & X) && !(prot & W)) {
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)pv);
            if (frame) {
                (void)seL4_X86_Frame_SetProtectionKey(frame, 1);
            }
        }
    }
#endif

    /* obsd-: log every successful anonymous mmap for visibility.
     * guard@ is the first byte of the unmapped guard page past the
     * allocation's end.  Anomaly composition point: a VMFault on
     * the guard page is the signal sotFS- uses for the overrun-
     * detector rule (wired in L6-Phase-B, A3). */
    {
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;
        if (!g_orch_quiet)
        printf("[mmap] pid=%d obsd- vaddr=0x%lx len=%lu guard@0x%lx (jitter=%u pages)\n",
               st->synthetic_pid,
               (unsigned long)chosen_vaddr,
               (unsigned long)length,
               (unsigned long)end,
               jitter_pages);
    }

    /* Registrar el rango y su prot · fork lo consulta para no darle al hijo
     * mas permisos que los que el padre tiene (ver include/lucas/vma_table.h). */
    (void)vma_table_set(&st->vmas, chosen_vaddr,
                        (chosen_vaddr + pages * 4096), (int)prot);
    return (int64_t)chosen_vaddr;
}

/* === L2 munmap stub ===================================================== */

/* True if `va` falls inside a LAZY file-backed mmap region or an address-space
 * RESERVATION.  The arena reclaim must NOT zero/recycle/unmap such pages: a lazy
 * region pins a VFS handle and faults pages on-demand INTO a vspace reservation,
 * so tearing its frames + reservation out from under the lazy_regions[]
 * bookkeeping invokes an invalid cap on the next fault (the GTK breaker); a
 * reservation has no committed frames at all.  Only PURE anon-private frames
 * (the python/pip churn the reclaim exists for) are safe to recycle. */
static int lucas_va_in_lazy_or_resv(const lucas_state_t *st, uintptr_t va)
{
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i)
        if (st->lazy_regions[i].in_use &&
            va >= st->lazy_regions[i].vstart && va < st->lazy_regions[i].vend)
            return 1;
    for (int i = 0; i < LUCAS_MAX_RESV_REGIONS; ++i)
        if (st->resv_regions[i].in_use &&
            va >= st->resv_regions[i].vstart && va < st->resv_regions[i].vend)
            return 1;
    return 0;
}

/* Is `va` inside a LAZY region specifically — one whose pages are faulted in
 * from a FILE?
 *
 * The distinction matters to munmap's reclaim.  A lazy file-backed page holds a
 * frame that the backing mapping may still reference, so zeroing and recycling
 * it would corrupt the file's view.  A page committed inside an ANONYMOUS
 * RESERVATION is nothing of the sort: it is ordinary private memory that merely
 * happened to be faulted in on demand rather than up front, and it is exactly as
 * safe to reclaim as an eagerly-mapped anon page.
 *
 * munmap used to skip both, with the comment "reclaimed at the wholesale
 * revoke".  For a long-lived guest that is not a reclaim, it is a leak: every
 * pthread stack is a reservation, every thread that exits leaves its committed
 * stack pages behind, and the arena runs to its 8192-frame ceiling with
 * `freelist=0` while the guest's live footprint is a fraction of that.  Measured
 * at case 537 of the oracle suite: retyped=8154, reused=266, freelist=0, and the
 * next pthread_create faulted. */
static int lucas_va_in_lazy(const lucas_state_t *st, uintptr_t va)
{
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i)
        if (st->lazy_regions[i].in_use &&
            va >= st->lazy_regions[i].vstart && va < st->lazy_regions[i].vend)
            return 1;
    return 0;
}

/* mremap IN-PLACE extend · grow an anon region by mapping ONLY the delta pages
 * [old_end, new_end) when that span is free.  Returns 0 on success, -1 if it
 * cannot extend (next page occupied/reserved, or reserve/map fails → caller
 * relocates).  apt's pkgCacheGenerator grows its ~50 MiB DynamicMMap by
 * mremap(MAYMOVE); the always-move fallback advances the arena's untyped
 * watermark every grow → "Dynamic MMap ran out of room" at ~22 MiB.  In-place
 * maps only the 1 MiB delta against the SAME base: monotonic, no copy, no
 * double residency, no watermark churn.  apt's cache lives at the mmap high-
 * water + grows contiguous, so the span after it is normally free → in-place hits. */
int lucas_mmap_extend_inplace(lucas_state_t *st, uint64_t addr,
                              uint64_t old_size, uint64_t new_size) {
    if (new_size <= old_size) return 0;
    uintptr_t base    = addr & ~0xFFFUL;
    uintptr_t old_end = (base + old_size + 0xFFFUL) & ~0xFFFUL;
    uintptr_t new_end = (base + new_size + 0xFFFUL) & ~0xFFFUL;
    if (new_end <= old_end) return 0;
    for (uintptr_t va = old_end; va < new_end; va += 4096) {
        if (vspace_get_cap(&st->client_vspace_abs, (void *)va) != seL4_CapNull)
            return -1;                            /* occupied · must relocate */
        if (lucas_va_in_lazy_or_resv(st, va))
            return -1;                            /* reserved/lazy · must relocate */
    }
    size_t bytes = (size_t)(new_end - old_end);
    size_t pages = bytes / 4096;
    reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                (void *)old_end, bytes,
                                                seL4_ReadWrite, 1);
    if (res.res == NULL) return -1;
    if (vspace_new_pages_at_vaddr(&st->client_vspace_abs, (void *)old_end,
                                  pages, 12, res) != 0) {
        vspace_free_reservation(&st->client_vspace_abs, res);
        return -1;
    }
    if (new_end + 4096 > st->mmap_high_water) st->mmap_high_water = new_end + 4096;
    return 0;
}

/* #7 · Free the vspace RESERVATION nodes the munmap reclaim leaves behind.  Each
 * anon mmap creates a reservation via vspace_reserve_range_at; munmap recycles the
 * frames + vspace_unmap_pages(...,NULL), but because the reservation still covers
 * the range, unmap_pages RE-RESERVES the entries (find_reserve != NULL) and the
 * node stays on the list — one leaked reservation per mmap/munmap cycle, so the
 * exact python/pip churn the frame reclaim targets still grows the vspace
 * book-keeping (alloc-pool) without bound.  vspace_free_reservation_by_vaddr()
 * can't be used directly: it NULL-derefs find_reserve's miss on any unreserved
 * vaddr (e.g. a bogus huge munmap).  Walk the list ourselves and free every
 * reservation FULLY covered by [start,end) — EXCEPT lazy/resv-region reservations,
 * which the lazy_regions[]/resv_regions[] bookkeeping still owns (freeing one
 * invalidates a pinned cap on the next fault · the GTK breaker).  A reservation
 * only partially covered is left intact (its surviving pages still need it). */
/* Upper bound on the per-call page walk shared by the munmap reclaim and the
 * MADV_DONTNEED discard.  Both walk every 4 KiB page of their range with a
 * vspace_get_cap each, and the private-window clamp alone still spans ~1.8M
 * pages — so a single enormous call would otherwise cost two full passes of
 * that.  Any real mapping is far below the cap (apt's ~50 MiB pkgcache is the
 * largest legitimate one); a larger range is handled up to the cap and the
 * surplus is reclaimed wholesale at arena teardown. */
#define LUCAS_MUNMAP_MAX_PAGES (65536u)   /* 256 MiB / 4 KiB */

/* MADV_DONTNEED on anonymous memory · discard the pages and keep the mapping.
 *
 * Linux's contract is exact: the pages are gone, the address range stays valid,
 * and the next read returns zeros.  glibc's thread-stack cache depends on it —
 * retiring a thread DONTNEEDs its 8 MiB stack rather than unmapping, so the
 * mapping can be handed to the next thread without a fresh mmap.  With the
 * advice ignored, every stack that was ever allocated stayed resident.
 *
 * Implemented as: unmap + recycle the frames, then register the span as a
 * RESERVATION so a later touch is re-backed with a fresh zero page through the
 * same reserve-then-commit path a large PROT_NONE mmap already uses.
 *
 * Clamped to the private anon window for the same reason munmap's reclaim is:
 * below 0x40000000 is fork-shared text whose frames alias the parent's, and at
 * or above the shm pool base are orch-owned frames the compositor still reads.
 * Outside that window this returns -1 and the caller keeps the advisory no-op,
 * where ignoring the hint is genuinely safe.
 *
 * Returns the number of frames discarded, or -1 if the range is not eligible. */
int lucas_madvise_dontneed(lucas_state_t *st, uintptr_t addr, size_t len)
{
    if (len == 0) return -1;
    uintptr_t start = addr & ~0xFFFUL;
    uintptr_t end   = (addr + len + 0xFFFUL) & ~0xFFFUL;
    if (start < 0x40000000UL || end > LUCAS_SHM_POOL_BASE) return -1;
    if (end <= start) return -1;
    /* A vfork child shares the parent's whole vspace · never discard there. */
    if (st->vfork_parent_slot1 != 0) return -1;
    if ((end - start) >> 12 > LUCAS_MUNMAP_MAX_PAGES) return -1;

    extern int sotbox_arena_recycle_frame(vka_t *vka, seL4_CPtr frame_cap);
    extern int lucas_copy_to_client_raw(lucas_state_t *st, uintptr_t client_vaddr,
                                    const void *src_buf, size_t size);
    static const uint8_t zero4k[4096];
    int freed = 0;
    for (uintptr_t va = start; va < end; va += 4096u) {
        if (lucas_va_in_lazy(st, va)) continue;      /* file-backed · not ours to drop */
        seL4_CPtr cap = vspace_get_cap(&st->client_vspace_abs, (void *)va);
        if (!lucas_is_real_frame(cap)) continue;     /* absent, or a RESERVED marker */
        /* Zero while still mapped, so a frame that gets reused elsewhere before
         * this range is touched again carries no residue. */
        (void)lucas_copy_to_client_raw(st, va, zero4k, 4096);
        if (sotbox_arena_recycle_frame(st->vka, cap)) freed++;
        vspace_unmap_pages(&st->client_vspace_abs, (void *)va, 1, seL4_PageBits, NULL);
    }
    /* Keep the address range claimed so the next touch is re-backed rather than
     * faulting into nothing.  If the reservation table is full, the pages simply
     * stay unmapped and the fault path reports it — losing the recycle is
     * better than losing the range. */
    /* Accesible a proposito · MADV_DONTNEED descarta el CONTENIDO, no el
     * acceso: la proxima lectura tiene que devolver ceros, no morir.  Por eso
     * esta reserva se registra con READ|WRITE y no con 0 — es lo contrario de
     * la reserva PROT_NONE, que existe justamente para que tocarla falle. */
    (void)lucas_resv_register(st, start, end, LX_PROT_READ | LX_PROT_WRITE);
    return freed;
}

static void lucas_free_reclaimed_reservations(lucas_state_t *st,
                                              uintptr_t start, uintptr_t end) {
    sel4utils_alloc_data_t *data =
        (sel4utils_alloc_data_t *)st->client_vspace_abs.data;
    if (data == NULL) return;
    sel4utils_res_t *cur = data->reservation_head;
    while (cur != NULL) {
        sel4utils_res_t *next = cur->next;   /* free_reservation unlinks cur */
        if (cur->start >= start && cur->end <= end &&
            !lucas_va_in_lazy_or_resv(st, cur->start)) {
            reservation_t r;
            r.res = cur;
            vspace_free_reservation(&st->client_vspace_abs, r);
        }
        cur = next;
    }
}

/* msync(addr, len, flags) · "poné en el archivo lo que escribí en el mapeo".
 *
 * No existia, asi que contestaba ENOSYS — y un programa que escribe sobre un
 * MAP_SHARED y llama a msync para asegurarse recibia un error por hacer
 * exactamente lo que el manual le dice que haga.  MS_INVALIDATE (0x2) no tiene
 * nada que invalidar mientras cada proceso tenga su copia; MS_SYNC (0x4) y
 * MS_ASYNC (0x1) hacen lo mismo aca, porque la escritura al archivo es
 * sincronica de todos modos. */
int64_t lucas_sys_msync(lucas_state_t *st, uint64_t addr, uint64_t length,
                        uint64_t flags, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    if (addr & 4095UL) return -(int64_t)LX_EINVAL;
    if ((flags & ~0x7UL) != 0) return -(int64_t)LX_EINVAL;
    if ((flags & 0x1) && (flags & 0x4)) return -(int64_t)LX_EINVAL;  /* ASYNC|SYNC */
    const uintptr_t start = (uintptr_t)addr;
    const uintptr_t end   = (uintptr_t)((addr + length + 0xFFFUL) & ~0xFFFUL);
    lucas_fmap_writeback(st, start, end, /*drop=*/0);
    return 0;
}

/* Return the unused mmap tail to the address allocator.  A reservation may
 * have no frames (lazy files / Wine / guards), and fork copies can have frames
 * WITHOUT reservations, so neither bookkeeping source is sufficient alone.
 * Keep the highest reservation end plus its guard, then inspect actual caps
 * above it.  Bound the walk to 4096 pages per munmap: a malicious sparse window
 * cannot turn this reclaim into an unbounded orch stall. */
static void lucas_mmap_trim_tail(lucas_state_t *st)
{
    const uintptr_t page = 4096;
    uintptr_t old = st->mmap_high_water, floor = LUCAS_MMAP_BASE;
    if (old <= floor || old > LUCAS_SHM_POOL_BASE) return;
    sel4utils_alloc_data_t *data =
        (sel4utils_alloc_data_t *)st->client_vspace_abs.data;
    if (!data) return;

    for (sel4utils_res_t *r = data->reservation_head; r; r = r->next) {
        if (r->start >= old || r->end <= LUCAS_MMAP_BASE) continue;
        uintptr_t end = r->end >= old - page ? old : r->end + page;
        if (end > floor) floor = end;
    }
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        const lucas_lazy_region_t *r = &st->lazy_regions[i];
        if (!r->in_use || r->vstart >= old || r->vend <= LUCAS_MMAP_BASE) continue;
        uintptr_t end = r->vend >= old - page ? old : r->vend + page;
        if (end > floor) floor = end;
    }
    for (int i = 0; i < LUCAS_MAX_RESV_REGIONS; ++i) {
        const struct lucas_resv_region *r = &st->resv_regions[i];
        if (!r->in_use || r->vstart >= old || r->vend <= LUCAS_MMAP_BASE) continue;
        uintptr_t end = r->vend >= old - page ? old : r->vend + page;
        if (end > floor) floor = end;
    }

    uintptr_t va = old - page;
    for (unsigned scanned = 0; va >= floor && scanned < 4096; ++scanned) {
        /* Check the old guard too: MAP_FIXED can have populated it. */
        if (vspace_get_cap(&st->client_vspace_abs, (void *)va) != seL4_CapNull)
            break;
        va -= page;
    }
    /* va is the last occupied/unexamined page; keep its guard. */
    uintptr_t cursor = va < floor ? floor : va + 2 * page;
    if (cursor > old) cursor = old;
    if (cursor < floor) cursor = floor;
    st->mmap_high_water = cursor;
}

int64_t lucas_sys_munmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    st->munmap_calls++;
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (addr == 0 || length == 0) return 0;

    /* PROTPRES · forget any protection recorded for this span.
     *
     * Noting ReadWrite punches the range out without storing anything (the
     * default needs no entry). Without it the record outlives the mapping, and
     * a later mmap that lands on the same address would have its pages narrowed
     * in a forked child to whatever the PREVIOUS tenant had asked for -- a
     * protection the guest never requested, appearing only after a fork. */
    lucas_prot_note(st, addr, addr + length, seL4_ReadWrite);

    /* ARENA IN-LIFE RECLAIM.  Historically munmap was a NO-OP that LEAKED the pages
     * (seL4's untyped watermark can't roll back, so a freed frame's memory is lost
     * until the wholesale arena revoke).  For a CHURNING heavy guest (python import
     * / pip: mmap→munmap→mmap a moving heap) that exhausts the 128 MiB arena even
     * with a tiny live set.  Reclaim by REUSE: unmap each page keeping its cap
     * (vspace_unmap_pages with vka=NULL), zero it, and hand the cap to the arena's
     * frame free-list (arena_utspace_alloc reuses it for the next 4 KiB mmap).
     *
     * GATED for safety by ADDRESS RANGE (not arena class): only the PRIVATE mmap
     * region (addr >= 0x40000000).  NEVER the low text/data/fork-shared region — a
     * fork child's RO-shared frames alias the parent's, so zeroing + reusing one
     * would corrupt the parent.  Pages outside that window keep the historical no-op
     * (a benign leak reclaimed wholesale at teardown). */
    extern int sotbox_arena_recycle_frame(vka_t *vka, seL4_CPtr frame_cap);
    extern int lucas_copy_to_client_raw(lucas_state_t *st, uintptr_t client_vaddr,
                                    const void *src_buf, size_t size);
    /* UNCONDITIONAL for ALL arenas — heavy AND regular ("light").  This reclaim is
     * what stops musl's mmap->munmap->mmap churn from growing without bound; light
     * boxes (busybox-static `ls`, the persistent canary shell) churn just as hard as
     * heavy ones, and gating it to heavy arenas leaked their freed frames until the
     * wholesale revoke — a single `ls` climbed toward the 8192-cslot ceiling
     * (`cspace exhausted` -> code=1) and the shell's footprint grew over uptime.
     * The reclaim ZEROS + RECYCLES each freed frame, so it must NEVER touch a frame
     * that is SHARED (another vspace/process still reads it).  The REAL safety
     * invariant is the ADDRESS-SPACE LAYOUT — not the arena class — and it makes the
     * safe set exact, with no per-region tracking (enforced by the clamp just below):
     *   - [0x40000000, LUCAS_SHM_POOL_BASE) is the PRIVATE anon-mmap window (the
     *     churn heap).  BELOW 0x40000000 = fork-shared TEXT/RODATA (a child's RO
     *     cap-copies ALIAS the parent · zeroing one corrupts the parent).  AT/ABOVE
     *     LUCAS_SHM_POOL_BASE (0x200000000) = wl_shm pools — orch-owned frames the
     *     compositor still reads, the exact frames that broke GTK when the gate was
     *     merely "heavy arena".  File-backed MAP_SHARED inside the window is a
     *     per-process SEEDED COPY (private frames · cross-process write-back is a
     *     TODO in lucas_mmap_file_backed), hence safe to reclaim.
     *   - A vfork child shares the parent's WHOLE vspace (CLONE_VM), so reclaiming
     *     its high pages would corrupt the parent · skip vfork children entirely. */
    if (st->vfork_parent_slot1 != 0)
        return 0;   /* vfork child shares the parent vspace · never reclaim here */

    /* EL RANGO QUE EL PROCESO PIDIO · sin recortar.
     *
     * Abajo hay un recorte a [0x40000000, SHM_POOL) que protege el RECICLAJE de
     * frames: por debajo de 0x40000000 viven las paginas de texto compartidas
     * con el padre despues de un fork, y ponerlas en cero corrompe al padre.
     * Ese recorte es correcto PARA ESO.
     *
     * Lo que estaba mal es que tambien recortaba la CONTABILIDAD.  Un munmap de
     * [0x30000000,0x30001000) se convertia en [0x40000000,0x40000000) — vacio —
     * y vma_table_clear no borraba nada: el rango quedaba registrado como
     * mapeado para siempre.  Una cota con dos trabajos, y solo uno de los dos
     * la necesitaba.
     *
     * Se vio con MMapTest.MapFixedNoReplaceEmpty, que pide 0x30000000 despues
     * de que MMapTest.MapFixed lo mapeo y lo solto: la tabla seguia diciendo
     * "ocupado" y el EEXIST era correcto sobre un dato falso.  Y lo mismo
     * inflaba VmSize, que se calcula sumando esta tabla. */
    const uintptr_t req_start = addr & ~(uintptr_t)0xFFFu;
    const uintptr_t req_end   = (addr + length + 0xFFFu) & ~(uintptr_t)0xFFFu;

    /* Un mapeo MAP_SHARED escribible vuelve al archivo ANTES de que se
     * desmapeen sus paginas · despues ya no hay de donde leerlas. */
    lucas_fmap_writeback(st, req_start, req_end, /*drop=*/1);

    uintptr_t start = req_start;
    uintptr_t end   = req_end;
    /* Clamp to the private anon-mmap window · never zero fork-text or wl_shm. */
    if (start < 0x40000000UL)          start = 0x40000000UL;
    if (end   > LUCAS_SHM_POOL_BASE)   end   = LUCAS_SHM_POOL_BASE;
    /* #4 · BOUND the per-munmap page-walk.  The window clamp still spans up to
     * ~1.8M pages, and both the has_special pre-scan and the recycle loop below
     * walk EVERY 4K page (a vspace_get_cap each) with no count cap — so a single
     * munmap(0x40000000, 0x1c0000000) forces ~2 full passes of ~1.8M lookups in
     * the single-threaded orch, starving every other sotbox (cf. the egress-pump
     * deadline cap that bounds a guest-driven loop).  Cap the EFFECTIVE end to
     * start + LUCAS_MUNMAP_MAX_PAGES: any real munmap is fully covered (the
     * largest legit mapping — apt's ~50 MiB pkgcache DynamicMMap, python arenas —
     * is well under 256 MiB), and a larger range unmaps up to the cap while the
     * surplus pages, if any, are reclaimed wholesale at arena teardown (bounded,
     * safe).  Normal-sized munmaps are unaffected. */
    if (start < end &&
        (((end - start) >> 12) > (uintptr_t)LUCAS_MUNMAP_MAX_PAGES))
        end = start + ((uintptr_t)LUCAS_MUNMAP_MAX_PAGES << 12);
    if (start >= end) {
        /* Nada que reciclar, pero el rango SI se solto: la contabilidad va
         * igual, sobre lo que el proceso pidio.
         *
         * Las DOS tablas de sotOs, si.  La lista de reservas de sel4utils NO:
         * esa es del vspace y el recorte de arriba la protege — soltar una
         * reserva de TEXT/DATA porque el guest desmapeo algo debajo de
         * 0x40000000 rompe el vspace del proceso, no su contabilidad. */
        vma_table_clear(&st->vmas, req_start, req_end);
        lucas_resv_release(st, req_start, req_end);
        return 0;
    }
    static const uint8_t zero4k[4096];   /* .bss · all-zero */
    int recycled = 0;

    /* Does this munmap range touch a lazy/reservation region?  If not (the common
     * pure-anon churn case · python/pip), take the FAST path: zero+recycle every
     * page then ONE bulk unmap.  If it does, go per-page so lazy/resv pages are
     * left completely untouched (historical no-op · reclaimed at the wholesale
     * revoke) while the interleaved anon pages are still recycled+unmapped. */
    int has_special = 0;
    for (uintptr_t va = start; va < end && !has_special; va += 4096u)
        has_special = lucas_va_in_lazy_or_resv(st, va);

    if (!has_special) {
        for (uintptr_t va = start; va < end; va += 4096u) {
            seL4_CPtr cap = vspace_get_cap(&st->client_vspace_abs, (void *)va);
            if (!lucas_is_real_frame(cap)) continue;         /* unmapped, or RESERVED */
            /* zero the frame WHILE still mapped here, so the reused frame is clean for
             * the next MAP_ANONYMOUS (POSIX zero-fill · musl calloc-via-mmap relies on
             * it).  lucas_copy_to_client_raw maps the frame into orch, memsets, unmaps. */
            (void)lucas_copy_to_client_raw(st, va, zero4k, 4096);
            if (sotbox_arena_recycle_frame(st->vka, cap)) recycled++;
            /* PAGINA POR PAGINA, DENTRO DEL GUARD.  Antes esto era UNA sola
             * llamada sobre todo el rango, despues del bucle:
             *
             *   vspace_unmap_pages(&st->client_vspace_abs, (void *)start,
             *                      npages, seL4_PageBits, NULL);
             *
             * El guard de arriba protegia el RECICLADO pero no ese barrido, y
             * sel4utils_unmap_pages recorre todas las paginas del rango con el
             * get_cap INTERNO — no con sel4utils_get_cap(), que es el unico que
             * mapea RESERVED a 0 (vspace.c:418-424).  Sobre una entrada
             * RESERVED (= UINTPTR_MAX) el chequeo `if (cap != 0)` da verdadero
             * y la biblioteca invoca:
             *
             *   seL4_ARCH_Page_Unmap(0xFFFFFFFFFFFFFFFF)
             *   -> seL4: "Invocation of invalid cap #18446744073709551615"
             *
             * y despues vka_cspace_free(vka, RESERVED) mete un slot inventado
             * en el asignador.  Un mmap PROT_NONE grande (el stack de cada
             * pthread) deja el rango entero RESERVED, se compromete un pedazo,
             * y al munmap del rango completo la biblioteca se come los
             * marcadores.  Es el bloqueo del caso 537 de la suite gVisor
             * (FcntlTest.SetFlSetOwnSetSigDoNotRace: 40 hilos, 40 stacks).
             *
             * La rama has_special de abajo ya desmapeaba por pagina DESPUES del
             * guard y por eso nunca fallaba.  Las dos ramas hacen ahora lo
             * mismo: la biblioteca solo ve paginas con un frame real. */
            vspace_unmap_pages(&st->client_vspace_abs, (void *)va, 1,
                               seL4_PageBits, NULL);
        }
    } else {
        for (uintptr_t va = start; va < end; va += 4096u) {
            /* Only a LAZY (file-backed) page is left intact — its frame may be
             * shared with the backing mapping.  A committed page inside an
             * anonymous reservation is private memory and is reclaimed like any
             * other; skipping it is what leaked every exited thread's stack.
             * An UNcommitted reservation page has no cap at all, so the check
             * below already skips it without needing an address test. */
            if (lucas_va_in_lazy(st, va)) continue;
            seL4_CPtr cap = vspace_get_cap(&st->client_vspace_abs, (void *)va);
            if (!lucas_is_real_frame(cap)) continue;
            (void)lucas_copy_to_client_raw(st, va, zero4k, 4096);
            if (sotbox_arena_recycle_frame(st->vka, cap)) recycled++;
            vspace_unmap_pages(&st->client_vspace_abs, (void *)va, 1, seL4_PageBits, NULL);
        }
    }
    /* #7 · also reclaim the reservation nodes the unmap left RESERVED on the list,
     * so the python/pip mmap→munmap→mmap churn doesn't grow the vspace book-keeping
     * unbounded even though the frame reclaim above works. */
    /* Contabilidad sobre el rango PEDIDO, no sobre el recortado · ver arriba.
     * La lista de reservas del vspace sigue el rango RECORTADO a proposito. */
    vma_table_clear(&st->vmas, req_start, req_end);
    lucas_resv_release(st, req_start, req_end);
    lucas_free_reclaimed_reservations(st, start, end);
    lucas_mmap_trim_tail(st);
    if (recycled)
        printf("[munmap] pid=%d · reclaimed %d frame(s) [0x%lx..0x%lx)\n",
               st->synthetic_pid, recycled, (unsigned long)start, (unsigned long)end);
    return 0;
}
