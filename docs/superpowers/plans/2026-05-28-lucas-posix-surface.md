# LUCAS POSIX surface Implementation Plan (Spec A)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the POSIX gaps the Python milestone exposed — unlink/unlinkat, readv/writev, a conservative noop allowlist for hint-only syscalls, and a console/FS boundary so stdout writes stop being miscounted as filesystem mutations.

**Architecture:** All work in `src/lucas/` (the Ring-3 Linux ABI translator). New syscall handlers in `handlers_fs.c`, wired into the `switch(sysno)` dispatcher in `dispatch.c`; a `safe_noop[]` table checked before the ENOSYS fall-through; the console/FS boundary is a one-line early-return in `sentinel_on_write` (it already receives `fd`). unlink is WAL-logged by parent_id+name (replay-stable, like create_file) so deletions survive simreboot.

**Tech Stack:** C11, seL4 IPC, no malloc, bounded buffers, raw-syscall asm for the test fixture.

---

## Architectural risks

1. **PR 1 unlink WAL:** must log by parent_id+name (replay-stable, like CREATE_FILE) so a deletion survives simreboot. Verify a deleted file stays deleted after simreboot (torn=0).
2. **PR 3 readv/writev:** pointer validation is the bug-prone core. Each `iov_base` must be validated inside the client vspace before the per-iov read/write (else -EFAULT). Partial-return: stop at first short/error, return accumulated bytes. iovcnt bounded [0, IOV_MAX].
3. **PR 4 safe_noop[]:** keep conservative (only the 7 listed) + justify each inline + distinct log. Do NOT noop-by-default — that hides real gaps with fake success.
4. **PR 5 console boundary:** the fix is an early-return in `sentinel_on_write` when `fd==1||fd==2`. Risk: do not touch the real-file write path (VFS-backed fds still log/count). The serial write itself already happens before `sentinel_on_write` is called, so console output is unaffected.
5. **Baseline:** L1-L8 33/47 + smoke-procd PASS baseline MUST hold at every PR. simreboot 10/10 stress holds.
6. **Boundary with Spec B/C:** A does NOT change the promotion threshold (B) and gives unlink no suspicion policy (B); A does not touch the zombie table (C). Keep the baseline quiet for B to build on.

---

## Code anchors (verified · re-read before editing, line numbers drift)
- `src/lucas/dispatch.c:~274` — `lucas_handler_fn lucas_dispatch(unsigned int sysno)` · `switch(sysno)` · `default: return sys_enosys;` at ~line 375.
- `src/lucas/dispatch.c:~148` — `sys_enosys` stub (logs `[lucas] ENOSYS sysno=%u`).
- `src/lucas/handlers_fs.c:~157` — `lucas_sys_write` · per-fd `switch(e->kind)` · ends with `sentinel_on_write(st, fd, ret)` (~line 240).
- `src/lucas/handlers_fs.c:~245` — `lucas_sys_read` (reuse for readv).
- `src/lucas/sentinel.c:~57` — `void sentinel_on_write(lucas_state_t *st, uint64_t fd, uint64_t bytes)` · `(void)fd; st->write_count++;` + sentinel forward. **The console gate goes here.**
- `src/lucas/backends_sotfs.c` — `lucas_sotfs_plant` (~96, template), `strip_tmp_prefix` (~304), `split_path` (~260), `sotfs_rewrite_unlink`, `sotfs_rewrite_rmdir`, `sotfs_find_edge`, `sotfs_resolve_path`, `sotfs_wal_log_unlink`, `sto_local_*`, `lazy_init`.
- `include/lucas/syscalls.h` — `LX_SYS_*` defines. Present: write=1, writev=20, sched_yield=24, madvise=28, newfstatat=262. **Missing (add):** readv=19, fsync=74, fdatasync=75, unlink=87, mlock=149, munlock=150, fadvise64=221, unlinkat=263. Errno `LX_ENOSYS/LX_EFAULT/LX_EINVAL/LX_EBADF` already defined (used in handlers_fs.c).
- Handler signature: `int64_t fn(struct lucas_state *st, uint64_t a0..a5)` (`lucas_handler_fn`, `src/lucas/handlers.h:19`).

---

## Pre-flight
- [ ] **Step 0.1**
```bash
cd /home/lkz/sotOs && git checkout main && git pull origin main 2>&1 | tail -2
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-base.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-base.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-base.log)"
```
Expected: HEAD `02f5d4c`, build OK, PASS ~66-68. (If QEMU write-lock error → operator QEMU running · report, don't pkill.)

---

## Task 1: unlink (87) + WAL + path-namespace log

**Files:** Modify `include/lucas/syscalls.h`, `src/lucas/backends_sotfs.c`, `src/lucas/handlers_fs.c`, `src/lucas/dispatch.c`.

**Branch:** `posix/pr-1-unlink` from `main`.

- [ ] **Step 1.1: Branch**
```bash
git checkout main && git checkout -b posix/pr-1-unlink
```

- [ ] **Step 1.2: Add LX_SYS_unlink to `include/lucas/syscalls.h`**

Near the other defines:
```c
#define LX_SYS_unlink        87
```

- [ ] **Step 1.3: Backend `lucas_sotfs_unlink` in `src/lucas/backends_sotfs.c`**

Add after `lucas_sotfs_plant` (mirror its tx + WAL structure). Use the existing `split_path` (returns parent_path + leaf), `sotfs_resolve_path`, `sotfs_find_edge`, `sotfs_rewrite_unlink`, `sotfs_wal_log_unlink`:
```c
/* Spec A · unlink a file by path.  WAL-logged by parent_id+name (stable
 * across replay like create_file) so the deletion survives simreboot.
 * Returns 0 on success, negative errno-like on failure. */
int lucas_sotfs_unlink(const char *path)
{
    lazy_init();
    if (!path) return -22; /* EINVAL */
    const char *fs_path = strip_tmp_prefix(path);

    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0) return -2; /* ENOENT */
    if (sotfs_find_edge(&g_sotfs, parent_id, leaf) == 0) return -2; /* ENOENT */

    char ex[80];
    snprintf(ex, sizeof(ex), "path=%s", fs_path);
    sto_local_tx_t tx = sto_local_begin("sotfs:unlink", ex);
    sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);
    sotfs_wal_log_unlink((uint64_t)tx, parent_id, leaf);
    sto_local_commit(tx);
    return 0;
}

/* Spec A · rmdir a directory by path (used by unlinkat AT_REMOVEDIR). */
int lucas_sotfs_rmdir(const char *path)
{
    lazy_init();
    if (!path) return -22;
    const char *fs_path = strip_tmp_prefix(path);
    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0) return -2;
    if (sotfs_find_edge(&g_sotfs, parent_id, leaf) == 0) return -2;
    char ex[80];
    snprintf(ex, sizeof(ex), "path=%s", fs_path);
    sto_local_tx_t tx = sto_local_begin("sotfs:rmdir", ex);
    int rc = sotfs_rewrite_rmdir(&g_sotfs, parent_id, leaf);
    if (rc < 0) { sto_local_abort(tx); return rc; }
    sotfs_wal_log_rmdir((uint64_t)tx, parent_id, leaf);
    sto_local_commit(tx);
    return 0;
}
```
(`sotfs_wal_log_rmdir` exists per include/sotfs/wal.h:170. Verify `sotfs_rewrite_rmdir` return contract by reading rewrite.h · it returns SOTFS_OK(0) or negative.)

- [ ] **Step 1.4: Handler `lucas_sys_unlink` in `src/lucas/handlers_fs.c`**

```c
extern int lucas_sotfs_unlink(const char *path);

int64_t lucas_sys_unlink(lucas_state_t *st, uint64_t path_vaddr,
                         uint64_t _a1, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5)
{
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[256];
    if (lucas_copy_string_from_client(st, (uintptr_t)path_vaddr,
                                      path, sizeof(path)) != 0)
        return -(int64_t)LX_EFAULT;
    printf("[vfs] unlink %s\n", path);
    int rc = lucas_sotfs_unlink(path);
    return (rc == 0) ? 0 : (int64_t)rc;
}
```
**Check the exact string-copy helper name** — grep `lucas_copy_string_from_client` / `lucas_copy_from_client` in handlers_fs.c and use whatever the openat handler uses to pull a path from the client (openat at ~line 767 copies `path_vaddr` · mirror that). If only `lucas_copy_from_client` (fixed-len) exists, copy a bounded 255 bytes + NUL-terminate.

- [ ] **Step 1.5: Wire dispatch in `src/lucas/dispatch.c`**

Add a case in `lucas_dispatch`'s switch (near the FS handlers):
```c
        case LX_SYS_unlink:       return lucas_sys_unlink;
```
Add the forward declaration next to the other `lucas_sys_*` externs at the top of dispatch.c (or in handlers.h where they're declared).

- [ ] **Step 1.6: Build + smoke + simreboot survival**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr1.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr1.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr1.log)"
grep -E "stress simreboot 10/10|replay applied.*torn 0" /tmp/smoke-pr1.log | head
```
Expected: build OK, baseline preserved, simreboot 10/10, torn 0. (Functional unlink validation lands in the PR 6 fixture · here just confirm no regression + clean build.)

- [ ] **Step 1.7: Commit + PR**
```bash
git add include/lucas/syscalls.h src/lucas/backends_sotfs.c src/lucas/handlers_fs.c src/lucas/dispatch.c
git commit -m "$(cat <<'EOF'
feat(lucas): PR 1 · unlink(87) syscall · WAL-logged path-keyed

os.remove / Path.unlink returned ENOSYS.  lucas_sys_unlink copies the
path from the client, routes to lucas_sotfs_unlink (new) which does
sotfs_rewrite_unlink + sotfs_wal_log_unlink inside an STO tx.  WAL keyed
on parent_id+name (stable across replay like create_file) so deletions
survive simreboot.  lucas_sotfs_rmdir added for unlinkat AT_REMOVEDIR
(PR 2).  Path-namespace log line clarifies the /tmp→root mapping.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-1-unlink
gh pr create --base main --title "feat(lucas): PR 1 · unlink(87) WAL-logged" --body "unlink syscall · path-keyed WAL · survives simreboot. rmdir backend for PR 2."
```

---

## Task 2: unlinkat (263) + AT_FDCWD / AT_REMOVEDIR

**Files:** Modify `include/lucas/syscalls.h`, `src/lucas/handlers_fs.c`, `src/lucas/dispatch.c`.

**Branch:** `posix/pr-2-unlinkat` from PR 1.

- [ ] **Step 2.1: Branch**
```bash
git checkout posix/pr-1-unlink && git pull origin posix/pr-1-unlink
git checkout -b posix/pr-2-unlinkat
```

- [ ] **Step 2.2: Defines**

`include/lucas/syscalls.h`:
```c
#define LX_SYS_unlinkat      263
```
Add AT_* constants (near the top of handlers_fs.c if not already present):
```c
#define LX_AT_FDCWD     (-100)
#define LX_AT_REMOVEDIR 0x200
```

- [ ] **Step 2.3: Handler `lucas_sys_unlinkat`**

In `src/lucas/handlers_fs.c`:
```c
extern int lucas_sotfs_rmdir(const char *path);

int64_t lucas_sys_unlinkat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                           uint64_t flags, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    /* sotOs has a single /tmp-rooted namespace · only AT_FDCWD (and a
     * dir fd that maps to root) is meaningful.  Reject other dirfds. */
    if ((int)dirfd != LX_AT_FDCWD) {
        /* Accept a dirfd only if it is a VFS dir handle · otherwise EBADF.
         * For v1 we support AT_FDCWD only; real dirfd-relative paths are a
         * future extension. */
        return -(int64_t)LX_EBADF;
    }
    char path[256];
    if (lucas_copy_string_from_client(st, (uintptr_t)path_vaddr,
                                      path, sizeof(path)) != 0)
        return -(int64_t)LX_EFAULT;
    if (flags & LX_AT_REMOVEDIR) {
        printf("[vfs] unlinkat(rmdir) %s\n", path);
        int rc = lucas_sotfs_rmdir(path);
        return (rc == 0) ? 0 : (int64_t)rc;
    }
    printf("[vfs] unlinkat %s\n", path);
    int rc = lucas_sotfs_unlink(path);
    return (rc == 0) ? 0 : (int64_t)rc;
}
```

- [ ] **Step 2.4: Dispatch**
```c
        case LX_SYS_unlinkat:     return lucas_sys_unlinkat;
```
+ forward decl.

- [ ] **Step 2.5: Build + smoke + commit**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 | grep -E "PASS · |FAIL · " | wc -l
```
Expected: build OK, baseline preserved.
```bash
git add include/lucas/syscalls.h src/lucas/handlers_fs.c src/lucas/dispatch.c
git commit -m "$(cat <<'EOF'
feat(lucas): PR 2 · unlinkat(263) · AT_FDCWD + AT_REMOVEDIR

unlinkat routes AT_FDCWD-relative paths to lucas_sotfs_unlink, and
AT_REMOVEDIR to lucas_sotfs_rmdir.  Non-AT_FDCWD dirfds return EBADF
(single /tmp-rooted namespace · dirfd-relative paths are a future
extension).  Covers Path.unlink / os.rmdir / shutil paths in CPython.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-2-unlinkat
gh pr create --base posix/pr-1-unlink --title "feat(lucas): PR 2 · unlinkat(263)" --body "AT_FDCWD unlink + AT_REMOVEDIR rmdir."
```

---

## Task 3: readv (19) + writev (20)

**Files:** Modify `include/lucas/syscalls.h`, `src/lucas/handlers_fs.c`, `src/lucas/dispatch.c`.

**Branch:** `posix/pr-3-iov` from PR 2.

- [ ] **Step 3.1: Branch**
```bash
git checkout posix/pr-2-unlinkat && git pull origin posix/pr-2-unlinkat
git checkout -b posix/pr-3-iov
```

- [ ] **Step 3.2: Defines**

`include/lucas/syscalls.h` (writev=20 already exists · add readv):
```c
#define LX_SYS_readv         19
```
Add near the top of handlers_fs.c:
```c
#define LX_IOV_MAX 1024
struct lx_iovec { uint64_t iov_base; uint64_t iov_len; };  /* 16 bytes · x86_64 */
```

- [ ] **Step 3.3: Handlers `lucas_sys_readv` / `lucas_sys_writev`**

Reuse the existing per-fd `lucas_sys_read` / `lucas_sys_write` (they validate fd + copy via bounce buffers, so the per-iov pointer is validated by their own `lucas_copy_*`):
```c
int64_t lucas_sys_writev(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                         uint64_t iovcnt, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    if ((int64_t)iovcnt < 0 || iovcnt > LX_IOV_MAX) return -(int64_t)LX_EINVAL;
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return (total > 0) ? total : -(int64_t)LX_EFAULT;
        if (iov.iov_len == 0) continue;
        int64_t n = lucas_sys_write(st, fd, iov.iov_base, iov.iov_len, 0, 0, 0);
        if (n < 0) return (total > 0) ? total : n;   /* partial → return so far */
        total += n;
        if ((uint64_t)n < iov.iov_len) break;          /* short write · stop */
    }
    return total;
}

int64_t lucas_sys_readv(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                        uint64_t iovcnt, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    if ((int64_t)iovcnt < 0 || iovcnt > LX_IOV_MAX) return -(int64_t)LX_EINVAL;
    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        struct lx_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(iov_vaddr + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return (total > 0) ? total : -(int64_t)LX_EFAULT;
        if (iov.iov_len == 0) continue;
        int64_t n = lucas_sys_read(st, fd, iov.iov_base, iov.iov_len, 0, 0, 0);
        if (n < 0) return (total > 0) ? total : n;
        total += n;
        if ((uint64_t)n < iov.iov_len) break;          /* short read (EOF) · stop */
    }
    return total;
}
```
Note: delegating to `lucas_sys_write` means console/FS semantics (incl. the PR 5 fd 1/2 boundary) apply automatically per-iov · no duplication. Pointer validation is inherited from `lucas_sys_read/write`'s own `lucas_copy_*` (which return EFAULT on bad client addresses).

- [ ] **Step 3.4: Dispatch**
```c
        case LX_SYS_readv:        return lucas_sys_readv;
        case LX_SYS_writev:       return lucas_sys_writev;
```
(`LX_SYS_writev` may currently fall through to ENOSYS · add the case. + forward decls.)

- [ ] **Step 3.5: Build + smoke + commit**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 | grep -cE "^PASS · "
```
Expected: build OK, baseline preserved. (Round-trip validated in PR 6 fixture.)
```bash
git add include/lucas/syscalls.h src/lucas/handlers_fs.c src/lucas/dispatch.c
git commit -m "$(cat <<'EOF'
feat(lucas): PR 3 · readv(19) + writev(20) scatter-gather

Vectored IO over the existing per-fd lucas_sys_read/write: iterate the
iovec array, delegate each segment, accumulate.  iovcnt bounded
[0, IOV_MAX]; per-iov pointers validated by the delegated handler's
lucas_copy_* (EFAULT on bad client addr); partial-return semantics
(stop at first short/error, return bytes so far).  Delegating to
lucas_sys_write means the PR 5 console/FS boundary applies per-iov for
free.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-3-iov
gh pr create --base posix/pr-2-unlinkat --title "feat(lucas): PR 3 · readv/writev" --body "Scatter-gather over existing read/write · bounds + partial returns."
```

---

## Task 4: safe_noop[] table

**Files:** Modify `include/lucas/syscalls.h`, `src/lucas/dispatch.c`.

**Branch:** `posix/pr-4-noop` from PR 3.

- [ ] **Step 4.1: Branch**
```bash
git checkout posix/pr-3-iov && git pull origin posix/pr-3-iov
git checkout -b posix/pr-4-noop
```

- [ ] **Step 4.2: Defines**

`include/lucas/syscalls.h` (madvise=28, sched_yield=24, writev=20 already exist · add the missing):
```c
#define LX_SYS_fsync         74
#define LX_SYS_fdatasync     75
#define LX_SYS_mlock        149
#define LX_SYS_munlock      150
#define LX_SYS_fadvise64    221
```

- [ ] **Step 4.3: noop handler + table in `src/lucas/dispatch.c`**

Add above `lucas_dispatch`:
```c
/* Spec A · hint-only syscalls that are safe to no-op (return 0) because
 * ignoring them affects only performance/advice, never correctness.  Each
 * entry is justified; the table is the single source of truth.  Everything
 * NOT here keeps returning ENOSYS (the honest default) — we never noop by
 * default, which would mask real gaps with fake success. */
static const unsigned int safe_noop[] = {
    LX_SYS_madvise,     /* 28  · memory-use advice · hint only */
    LX_SYS_fadvise64,   /* 221 · file-access advice · hint only */
    LX_SYS_sched_yield, /* 24  · cooperative yield · returning 0 is valid */
    LX_SYS_mlock,       /* 149 · best-effort page lock · no swap in sotOs */
    LX_SYS_munlock,     /* 150 · inverse of mlock */
    LX_SYS_fsync,       /* 74  · durability hint · sotfs persists per-write via WAL */
    LX_SYS_fdatasync,   /* 75  · as fsync */
};

static int64_t sys_noop(lucas_state_t *st,
                        uint64_t a0, uint64_t a1, uint64_t a2,
                        uint64_t a3, uint64_t a4, uint64_t a5) {
    (void)st; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[lucas] noop sysno=%u (hint·safe)\n", lucas_last_enosys_sysno);
    return 0;
}

static int is_safe_noop(unsigned int sysno) {
    for (size_t i = 0; i < sizeof(safe_noop)/sizeof(safe_noop[0]); ++i)
        if (safe_noop[i] == sysno) return 1;
    return 0;
}
```

- [ ] **Step 4.4: Wire into `lucas_dispatch` default**

Change the `default:` arm to check the noop table before ENOSYS:
```c
        default:
            return is_safe_noop(sysno) ? sys_noop : sys_enosys;
```
(Note: `lucas_last_enosys_sysno` is set by fault_loop before dispatch · `sys_noop` reuses it for the log. Verify it's set for ALL syscalls, not only the ENOSYS path · read `src/lucas/fault_loop.c` around where `lucas_last_enosys_sysno` is assigned. If it's only set right before ENOSYS, move the assignment to before `lucas_dispatch_call` so noop sees the right value. If madvise=28 already had a real case earlier in the switch, remove that case so it routes through the table — or leave it; the table is only consulted in `default`.)

- [ ] **Step 4.5: Build + smoke + commit**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 | grep -cE "^PASS · "
```
Expected: build OK, baseline preserved.
```bash
git add include/lucas/syscalls.h src/lucas/dispatch.c
git commit -m "$(cat <<'EOF'
feat(lucas): PR 4 · safe_noop[] table for hint-only syscalls

Conservative allowlist (madvise/fadvise64/sched_yield/mlock/munlock/
fsync/fdatasync) returns 0 with a distinct "[lucas] noop sysno=N
(hint·safe)" log instead of ENOSYS, so Python doesn't die on cosmetic
syscalls.  Everything not in the table still returns ENOSYS (honest
default · no noop-by-default).  The table is the single source of truth
with per-entry justification.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-4-noop
gh pr create --base posix/pr-3-iov --title "feat(lucas): PR 4 · safe_noop hint-only allowlist" --body "Conservative noop table · rest stays ENOSYS."
```

---

## Task 5: console/FS boundary

**Files:** Modify `src/lucas/sentinel.c`.

**Branch:** `posix/pr-5-console` from PR 4.

- [ ] **Step 5.1: Branch**
```bash
git checkout posix/pr-4-noop && git pull origin posix/pr-4-noop
git checkout -b posix/pr-5-console
```

- [ ] **Step 5.2: Gate `sentinel_on_write` on fd 1/2**

In `src/lucas/sentinel.c`, `sentinel_on_write` currently starts:
```c
void sentinel_on_write(lucas_state_t *st, uint64_t fd, uint64_t bytes) {
    (void)fd;
    st->write_count++;
    ...
```
Replace the head with:
```c
void sentinel_on_write(lucas_state_t *st, uint64_t fd, uint64_t bytes) {
    /* Spec A · console/FS boundary.  Writes to stdout(1)/stderr(2) are
     * console output, not filesystem mutations.  They must NOT count
     * toward write_count nor forward a SENTINEL_EV_WRITE — otherwise a
     * print-only program (e.g. a Python script) crosses the Tier-1
     * threshold and floods the log.  Real-file writes (fd >= 3) are
     * unchanged.  The serial write itself already happened in
     * lucas_sys_write before this hook, so console output is unaffected. */
    if (fd == 1 || fd == 2) return;
    st->write_count++;
    ...
```
Remove the now-stale `(void)fd;`. Leave the rest of the function (the sentinel forward) intact — it now only runs for fd != 1,2.

- [ ] **Step 5.3: Build + smoke + commit**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr5.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr5.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr5.log)"
```
Expected: build OK, baseline preserved. The demo's file-write-driven promotions (sto/honey) still fire (they use fd>=3); only stdout stops counting.

CRITICAL regression check: confirm the existing PROCD/sentinel smoke gates that depend on tier promotion still pass — they're driven by FS writes / honey reads (fd>=3 or non-write triggers), not stdout, so they should be unaffected. If any tier-promotion gate regresses, STOP and report (the gate may have been relying on stdout counting, which would be a latent bug worth surfacing).
```bash
git add src/lucas/sentinel.c
git commit -m "$(cat <<'EOF'
feat(lucas): PR 5 · console/FS boundary · stdout writes don't count

sentinel_on_write now early-returns for fd 1/2 (stdout/stderr): no
write_count++, no SENTINEL_EV_WRITE forward.  Console output is not a
filesystem mutation, so a print-only program no longer crosses the
Tier-1 write_count threshold or floods the log with sentinel/WAL events.
Real-file writes (fd >= 3) are unchanged; the serial write already
happened before this hook so console output still appears.

This removes the stdout MISCOUNT only.  The richer promotion model
(weighting FS vs net vs exec vs cred) is Spec B · it builds on this
quiet baseline.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-5-console
gh pr create --base posix/pr-4-noop --title "feat(lucas): PR 5 · console/FS boundary" --body "fd 1/2 writes skip write_count + sentinel forward. Kills stdout miscount + log flood."
```

---

## Task 6: C-static syscall test fixture

**Files:** Create `src/test/sotOs-syscall-test/{syscall_test.S, main.c, Makefile.fixture, CMakeLists.txt}` + `.bin`; modify `src/test/CMakeLists.txt`, the CPIO bundle (`src/orch/CMakeLists.txt` — confirm where shellhook_test.bin is bundled), `src/root/main.c` (Phase-1 configure + Phase-2 spawn), `scripts/smoke-procd.sh`.

**Branch:** `posix/pr-6-fixture` from PR 5.

- [ ] **Step 6.1: Branch**
```bash
git checkout posix/pr-5-console && git pull origin posix/pr-5-console
git checkout -b posix/pr-6-fixture
```

- [ ] **Step 6.2: Inspect the shellhook-test wiring first**
```bash
cat src/test/sotOs-shellhook-test/shellhook_test.S
cat src/test/sotOs-shellhook-test/Makefile.fixture
cat src/test/sotOs-shellhook-test/CMakeLists.txt
grep -n "shellhook_test\|SHELLHOOK_TEST_BIN" src/orch/CMakeLists.txt src/root/CMakeLists.txt src/root/main.c src/test/CMakeLists.txt
```
Mirror this exact mechanism (CPIO bundle location + the root Phase-1/Phase-2 spawn pattern). The shellhook test is the freshest committed-binary fixture · copy its structure.

- [ ] **Step 6.3: Write `src/test/sotOs-syscall-test/syscall_test.S`**

Raw x86_64 syscalls (no libc). Sequence:
1. `write(1, banner, len)` — stdout (proves console path + that it doesn't promote).
2. `open("/tmp/sc.tmp", O_CREAT|O_WRONLY|O_TRUNC=0x241, 0644)` → fd; `write(fd, "hello", 5)`; `close(fd)`.
3. `unlink("/tmp/sc.tmp")` (sysno 87).
4. `open("/tmp/sc.tmp", O_RDONLY=0)` → expect rc < 0 (ENOENT). If rc >= 0 → FAIL marker.
5. `madvise(0, 0, 0)` (sysno 28) → expect rc == 0 (noop).
6. write final marker: `[syscall-test] ALL PASS` (or `FAIL` if any step diverged).

Use a register (r12) to track pass/fail; print the appropriate marker. Model the asm on shellhook_test.S (same syscall/ret idiom). Constants: SYS_write=1, SYS_open=2, SYS_close=3, SYS_unlink=87, SYS_madvise=28, SYS_exit_group=231, O_CREAT|O_WRONLY|O_TRUNC=0x241.

Also include a writev/readv round-trip if it fits cleanly (writev fd to file, lseek 0, readv back, compare) — if the asm gets too long, defer the iov round-trip to a separate marker line `[syscall-test] iov OK` and keep the core (unlink + noop) as the ALL PASS gate.

- [ ] **Step 6.4: main.c (doc-only), Makefile.fixture, CMakeLists.txt**

Mirror shellhook-test exactly:
- `main.c` documents the asm (kept for reference).
- `Makefile.fixture`: `gcc -no-pie -nostdlib -static -Wl,--build-id=none -o syscall_test.bin syscall_test.S && strip syscall_test.bin`.
- `CMakeLists.txt`: expose `SYSCALL_TEST_BIN` CACHE FILEPATH.

Build the .bin:
```bash
cd src/test/sotOs-syscall-test && make -f Makefile.fixture && file syscall_test.bin && cd -
```

- [ ] **Step 6.5: Wire CPIO + root spawn + CMake**

- `src/test/CMakeLists.txt`: `add_subdirectory(sotOs-syscall-test)`.
- CPIO bundle (the file where `shellhook_test.bin` is added · likely `src/orch/CMakeLists.txt`): add `${SYSCALL_TEST_BIN}` to the bundle + DEPENDS.
- `src/root/main.c`: add a Phase-1 configure + Phase-2 spawn block for `syscall_test.bin`, mirroring shellhook_test (it spawns as a sotbox via orch · OR if shellhook-test is operator-driven via sotShell `shellhook-test` command, mirror THAT instead — check which mechanism prints at boot vs on command). The fixture must run so its `[syscall-test] ALL PASS` reaches the serial log for the smoke gate. If shellhook-test is operator-command-driven (not boot-spawned), add a `syscall-test` sotShell command in `src/sotshell/main.c` + the demo_commands array, mirroring `cmd_shellhook_test`.

- [ ] **Step 6.6: Smoke gate**

`scripts/smoke-procd.sh`:
```bash
"SYSCALL·all-pass:\\[syscall-test\\] ALL PASS"
```

- [ ] **Step 6.7: Build + smoke + commit**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 | grep -E "syscall-test|SYSCALL" | head
```
Expected: `[syscall-test] ALL PASS` + gate green. Baseline preserved.
```bash
git add src/test/sotOs-syscall-test/ src/test/CMakeLists.txt src/orch/CMakeLists.txt src/root/main.c src/sotshell/main.c scripts/smoke-procd.sh
git commit -m "$(cat <<'EOF'
test(lucas): PR 6 · sotOs-syscall-test fixture · unlink/iov/noop + console

Raw-syscall C-static fixture (mirror shellhook-test): writes to stdout
(console path), creates+writes+unlinks a file and asserts it's gone,
exercises madvise (noop=0), and an iov round-trip.  Prints
[syscall-test] ALL PASS · smoke gate SYSCALL·all-pass.  Validates the
PR 1-5 handlers without needing a Python script in the loop.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-6-fixture
gh pr create --base posix/pr-5-console --title "test(lucas): PR 6 · syscall-test fixture" --body "C-static fixture · unlink/iov/madvise/console · ALL PASS gate."
```

---

## Task 7: closure · simreboot-survival gate · docs · tag prep

**Files:** Modify `scripts/smoke-procd.sh`, `docs/HORIZON.md`.

**Branch:** `posix/pr-7-closure` from PR 6.

- [ ] **Step 7.1: Branch**
```bash
git checkout posix/pr-6-fixture && git pull origin posix/pr-6-fixture
git checkout -b posix/pr-7-closure
```

- [ ] **Step 7.2: simreboot-survival of unlink (smoke evidence)**

The PR 6 fixture deletes `/tmp/sc.tmp` at boot. After the scripted demo's simreboot stress, the file must STAY deleted (unlink WAL replay-stable). Add a gate that asserts the absence of a re-created `sc.tmp` is consistent — simplest: the fixture re-checks after its own run isn't enough across simreboot. Pragmatic gate: assert the existing replay lines show `torn 0` (already gated) AND no `[plant] /sc.tmp` reappears. Add:
```bash
"POSIX·unlink-replay-clean:\\[wal\\] replay applied .* torn 0"
```
(This reuses the existing torn=0 evidence as the unlink-replay-safety signal · a dedicated cross-simreboot file-absence check is a future hardening if needed.)

- [ ] **Step 7.3: HORIZON update**

`docs/HORIZON.md`: add a line marking Spec A done (`v0.30.0-posix-surface`), and note siblings B (Sentinel heuristic) + C (procd reaper) queued, plus deferred syscalls (pread/pwrite, rename/renameat, dirfd-relative unlinkat).

- [ ] **Step 7.4: Build + full smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr7.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr7.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr7.log)"
grep -E "SYSCALL·all-pass|simreboot 10/10" /tmp/smoke-pr7.log | head
```
Expected: build OK, SYSCALL gate green, simreboot 10/10, baseline preserved.
```bash
git add scripts/smoke-procd.sh docs/HORIZON.md
git commit -m "$(cat <<'EOF'
docs(posix): PR 7 · Spec A closure · v0.30.0-posix-surface

Closing PR for the LUCAS POSIX surface arc (Spec A).  unlink/unlinkat,
readv/writev, safe_noop[] hint allowlist, and the console/FS boundary
all landed.  HORIZON marks A done; siblings B (Sentinel heuristic) and
C (procd reaper) remain queued.  Deferred syscalls noted (pread/pwrite,
rename/renameat, dirfd-relative unlinkat).

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
git push -u origin posix/pr-7-closure
gh pr create --base posix/pr-6-fixture --title "docs(posix): PR 7 · Spec A closure" --body "Closure · simreboot-clean gate · HORIZON · v0.30.0-posix-surface."
```

---

## Post-stack: super-PR + tag
After all 7 PRs are open + green:
1. `git checkout main && git pull`
2. `git checkout -b release/v0.30.0-posix-surface`
3. `git checkout origin/posix/pr-7-closure -- .`
4. Single commit `feat(posix): LUCAS POSIX surface · v0.30.0-posix-surface · super-PR` with `Closes #N` for each PR.
5. `git push -u origin release/v0.30.0-posix-surface`
6. `gh pr create --base main`
7. After user authorization: `gh pr merge --merge --delete-branch`
8. `git tag -a v0.30.0-posix-surface <merge-sha>` + push.

---

## Self-review · spec coverage
| Spec §  | Task |
|---------|------|
| §1.2(1) unlink/unlinkat | PR 1 + PR 2 |
| §1.2(1) readv/writev | PR 3 |
| §1.2(2) safe_noop taxonomy | PR 4 |
| §1.2(3) console/FS boundary | PR 5 |
| §1.2(4) path-namespace log | PR 1 (Step 1.4 log line) |
| §1.2(5) test fixture | PR 6 |
| §3.1 lucas_sys_unlink | PR 1 |
| §3.2 unlinkat AT_* | PR 2 |
| §3.3 readv/writev semantics | PR 3 |
| §3.4 safe_noop[] table | PR 4 |
| §3.5 console boundary in sentinel_on_write | PR 5 |
| §3.6 path log | PR 1 |
| §5 testing (fixture + simreboot + console-quiet) | PR 6 + PR 7 |
| §6 cosmetic guidance | recorded in spec · no code |
| §7 phasing | PR 1-7 |

All spec sections mapped. §6 is guidance-only (no deliverable).

## Self-review · placeholder scan
No "TBD/TODO/fill in" in task steps. Two steps say "verify the exact helper name / mechanism by reading X first" (Step 1.4 string-copy helper, Step 6.2/6.5 fixture wiring) — these are deliberate verification points where the repo is the source of truth, not planning placeholders; the surrounding code is concrete.

## Self-review · type consistency
- `lucas_sotfs_unlink` / `lucas_sotfs_rmdir` defined PR 1, used PR 1/2. Consistent.
- `lucas_sys_unlink` / `unlinkat` / `readv` / `writev` handler signatures match `lucas_handler_fn` (st + a0..a5). Consistent.
- `safe_noop[]` / `sys_noop` / `is_safe_noop` defined + used in PR 4. Consistent.
- `LX_SYS_*` defines added across PRs are unique (87/263/19/74/75/149/150/221; 20/24/28 pre-exist).
- `sentinel_on_write(st, fd, bytes)` signature unchanged in PR 5 (only body gated). Consistent.
