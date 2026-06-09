/*
 * sotOs · LUCAS · memory handlers · brk, mmap.
 *
 * L1 scope: brk grows a contiguous heap region; mmap supports only
 * MAP_ANONYMOUS|MAP_PRIVATE (added in T18).
 *
 * obsd-γ: guard pages + ASLR jitter in lucas_sys_mmap (spec §12.7.3).
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/mpk.h>
#include <sotos/random.h>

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
        /* Grow. Map pages from brk_top up to round(new_brk, page). */
        uintptr_t cur_top   = (st->brk_top + 4095) & ~4095UL;
        uintptr_t target_top = (new_brk + 4095) & ~4095UL;
        size_t bytes_needed = target_top - cur_top;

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
        /* Shrink not supported in L1 (we leak pages until L2 munmap). */
    }

    st->brk_top = new_brk;
    return (int64_t)st->brk_top;
}

/* MAP_SHARED bit · not in lucas/linux_abi.h yet, defined locally to keep
 * U5 within its allowed file scope. */
#ifndef LX_MAP_SHARED
#define LX_MAP_SHARED   0x01
#endif

/* N3/D3 · register a lazy file-backed region (span reserved, no frames yet). */
static int lucas_lazy_register(lucas_state_t *st, uintptr_t vstart, uintptr_t vend,
                               uint64_t file_off, uint64_t file_len,
                               seL4_CapRights_t rights, reservation_t res,
                               const void *mount, void *handle) {
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        if (st->lazy_regions[i].in_use) continue;
        st->lazy_regions[i] = (lucas_lazy_region_t){
            .in_use = true, .vstart = vstart, .vend = vend,
            .file_off = file_off, .file_len = file_len, .rights = rights,
            .res = res, .mount = mount, .handle = handle };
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
void lucas_release_lazy_regions(lucas_state_t *st) {
    if (!st) return;
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        lucas_lazy_region_t *r = &st->lazy_regions[i];
        if (!r->in_use) continue;
        const vfs_mount_t *m = (const vfs_mount_t *)r->mount;
        if (m && m->ops && m->ops->close && r->handle)
            m->ops->close(m->backend_state, r->handle);
        r->in_use = false;
        r->mount  = NULL;
        r->handle = NULL;
    }
}

/* N3/D3 · back one page of a lazy region on first-touch.  Returns 0 if the
 * fault address fell in a lazy region (we backed it, or consumed the fault),
 * -1 if it is not in any lazy region (caller falls through to normal fault). */
int lucas_lazy_back_page(lucas_state_t *st, uintptr_t fault_vaddr) {
    uintptr_t page = fault_vaddr & ~0xFFFUL;
    for (int i = 0; i < LUCAS_MAX_LAZY_REGIONS; ++i) {
        lucas_lazy_region_t *r = &st->lazy_regions[i];
        if (!r->in_use || page < r->vstart || page >= r->vend) continue;

        /* Already backed? (second fault on the same page) → just succeed. */
        if (vspace_get_cap(&st->client_vspace_abs, (void *)page) != seL4_CapNull)
            return 0;

        int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                            (void *)page, 1, 12, r->res);
        if (err) {
            printf("[lazy] back page 0x%lx · new_pages err=%d\n",
                   (unsigned long)page, err);
            return 0;  /* consume the fault (avoid a tight refault loop) */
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
                (void)m->ops->read(m->backend_state, r->handle, local, want,
                                   (int64_t)(r->file_off + off_in_region));
            }
            sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
        }
        return 0;
    }
    return -1;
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
    if (fde->kind != LUCAS_FD_VFS || fde->mount == NULL ||
        fde->mount->ops == NULL || fde->mount->ops->read == NULL) {
        printf("[mmap] file-backed · fd=%d not a VFS fd (kind=%d) · -ENOSYS\n",
               fd, (int)fde->kind);
        return -(int64_t)LX_ENOSYS;
    }
    /* MAP_SHARED handling.  A WRITABLE shared file map needs real write-back
     * (dirty pages propagated to the file) which is still deferred.  But a
     * READ-ONLY (no PROT_WRITE) shared map needs NO write-back — it is
     * semantically identical to a private read-only map (content seeded from the
     * file, no dirty pages to flush), so we allow it via the same seed path.
     * Many libraries mmap data files this way: e.g. libxkbcommon maps the xkb
     * rules/keymap files MAP_SHARED|PROT_READ (GTK keymap compile).  The musl
     * dynamic linker uses MAP_PRIVATE for code+data. */
    if (!(flags & LX_MAP_PRIVATE)) {
        /* Linux requires EXACTLY one of MAP_PRIVATE / MAP_SHARED (/SHARED_VALIDATE,
         * which includes the MAP_SHARED bit) · neither → EINVAL.  Don't silently
         * accept flags==0 as a read-only map (a deception tell + lenient input). */
        if (!(flags & LX_MAP_SHARED))
            return -(int64_t)22;   /* -EINVAL */
        if (prot & LX_PROT_WRITE) {
            printf("[mmap] file-backed · writable MAP_SHARED write-back not supported · -ENOSYS\n");
            return -(int64_t)LX_ENOSYS;
        }
        /* read-only MAP_SHARED → fall through, treated as a seeded private map */
    }

    size_t pages = (length + 4095) / 4096;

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
        chosen_vaddr = st->mmap_high_water;
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;
        st->mmap_high_water = end + 4096;  /* one-page guard gap */
    }

    /* OBSD-ε XONLY / W⊕X enforcement.  Reject contradictory combos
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
                printf("[obsd-ε] W^X violation pid=%d prot=0x%lx · rejecting (file-backed)\n",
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
    if (!(flags & LX_MAP_FIXED) && length >= LUCAS_LAZY_THRESHOLD) {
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

    if (overlay) {
        for (size_t i = 0; i < pages; ++i) {
            uintptr_t pv = chosen_vaddr + i * 4096;
            seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            if (!frame) {
                /* Overlay must stay within the already-reserved span. */
                printf("[mmap] file-backed overlay · gap page at 0x%lx · -ENOMEM\n",
                       (unsigned long)pv);
                return -(int64_t)LX_ENOMEM;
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
        int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                             (void *)chosen_vaddr,
                                             pages, 12, res);
        if (err) {
            printf("[mmap] file-backed · new_pages_at_vaddr failed (err=%d)\n", err);
            vspace_free_reservation(&st->client_vspace_abs, res);
            return -(int64_t)LX_ENOMEM;
        }
    }

    /* Seed each frame with file content via the VFS op_read.  Use the
     * dup_and_map window pattern (same as elf_segments.c reload_data). */
    size_t total_filled = 0;
    for (size_t i = 0; i < pages; ++i) {
        uintptr_t pv = chosen_vaddr + i * 4096;
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
        if (!frame) {
            printf("[mmap] file-backed · no frame at 0x%lx after alloc\n",
                   (unsigned long)pv);
            return -(int64_t)LX_ENOMEM;
        }
        lucas_doom_watch_frame(frame, pv, "mmap-seed");
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) {
            printf("[mmap] file-backed · dup_and_map failed at 0x%lx\n",
                   (unsigned long)pv);
            return -(int64_t)LX_ENOMEM;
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
            int64_t got = fde->mount->ops->read(fde->mount->backend_state,
                                                fde->handle, local, want,
                                                (int64_t)(offset + page_start_in_map));
            if (got < 0) {
                printf("[mmap] file-backed · op_read failed at off=%lu (rc=%ld)\n",
                       (unsigned long)(offset + page_start_in_map), (long)got);
                sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
                return (int64_t)got;
            }
            total_filled += (size_t)got;
            /* Short read · remainder already zeroed by memset above. */
        }
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    }

#ifdef CONFIG_X86_MPK
    /* OBSD-η · attach protection key 1 to execute-only mappings.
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
    return (int64_t)chosen_vaddr;
}

int64_t lucas_sys_mmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                       uint64_t prot, uint64_t flags, uint64_t fd, uint64_t offset) {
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
    /* File-backed path · MS-M5 partial (U5). */
    if (!(flags & LX_MAP_ANONYMOUS)) {
        if (length == 0) return -(int64_t)LX_EINVAL;
        return lucas_mmap_file_backed(st, addr, length, prot, flags,
                                       (int)(int64_t)fd, offset);
    }

    (void)offset;
    if (!(flags & LX_MAP_PRIVATE)) {
        return -(int64_t)LX_EINVAL;
    }
    if (fd != (uint64_t)-1 && !(flags & LX_MAP_ANONYMOUS)) {
        return -(int64_t)LX_EINVAL;
    }
    if (length == 0) return -(int64_t)LX_EINVAL;

    size_t pages = (length + 4095) / 4096;

    /* Pick vaddr. */
    uintptr_t chosen_vaddr;
    uint32_t  jitter_pages = 0;
    if ((flags & LX_MAP_FIXED) && addr != 0) {
        /* MAP_FIXED must honour the requested address verbatim;
         * guard-page logic does NOT apply to this branch. */
        chosen_vaddr = addr & ~4095UL;
    } else {
        if (st->mmap_high_water == 0) {
            st->mmap_high_water = LUCAS_MMAP_BASE;
        }
        /* obsd-γ (§12.7.3): jitter base by 0-15 pages before each
         * allocation so successive mmaps don't land on predictable
         * addresses (ASLR).  arc4random is seeded at orch BOOTSTRAP
         * (obsd-β). */
        jitter_pages = sotos_arc4random_uniform(16);
        chosen_vaddr = st->mmap_high_water + (uintptr_t)jitter_pages * 4096;

        /* Round the end of the mapped region up to a page boundary. */
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;

        /* obsd-γ: leave a 1-page guard gap so any overrun past `end`
         * hits an unmapped page and page-faults rather than silently
         * corrupting the next allocation. */
        st->mmap_high_water = end + 4096;
    }

    /* OBSD-ε XONLY / W⊕X enforcement.  Reject contradictory combos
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
            printf("[obsd-ε] W^X violation pid=%d prot=0x%lx · rejecting\n",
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
        extern int lucas_copy_to_client(lucas_state_t *, uintptr_t, const void *, size_t);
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
            (void)lucas_copy_to_client(st, pv, zero_pg2, 4096);   /* anon ≡ zero */
        }
    } else if (anon_lazy_hit) {
        extern int lucas_copy_to_client(lucas_state_t *, uintptr_t, const void *, size_t);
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
                (void)lucas_copy_to_client(st, pv, zero_pg, 4096);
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
    }

#ifdef CONFIG_X86_MPK
    /* OBSD-η · attach protection key 1 to execute-only mappings.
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

    /* obsd-γ: log every successful anonymous mmap for visibility.
     * guard@ is the first byte of the unmapped guard page past the
     * allocation's end.  Anomaly composition point: a VMFault on
     * the guard page is the signal sotFS-θ uses for the overrun-
     * detector rule (wired in L6-Phase-B, A3). */
    {
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;
        if (!g_orch_quiet)
        printf("[mmap] pid=%d obsd-γ vaddr=0x%lx len=%lu guard@0x%lx (jitter=%u pages)\n",
               st->synthetic_pid,
               (unsigned long)chosen_vaddr,
               (unsigned long)length,
               (unsigned long)end,
               jitter_pages);
    }

    return (int64_t)chosen_vaddr;
}

/* === L2 munmap stub ===================================================== */

int64_t lucas_sys_munmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)addr; (void)length; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* L2 leaks the pages (no munmap of frame caps · L3 work to track).
     * Return success so callers don't abort. */
    return 0;
}
