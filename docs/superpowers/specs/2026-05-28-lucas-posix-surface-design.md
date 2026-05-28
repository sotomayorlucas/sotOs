# LUCAS POSIX surface + console/FS boundary (Spec A)

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.30.0-posix-surface`
> **Arc**: POSIX-surface remediation surfaced by the Python-on-sotOs milestone.
> **Sibling specs (not this one)**: B · Sentinel promotion-heuristic redesign · C · procd zombie reaper. A is first.

## 1 · Goals · Scope · Non-goals

### 1.1 Why
Running a real CPython 3.12.13 script on sotOs (`inject-script`) now boots the full runtime (stdlib under `/install`, bytecode execution, dynamic heap, clean `exit_group(0)`). That milestone exposed concrete POSIX gaps in LUCAS (the Ring-3 Linux ABI translator):
- `unlink`/`unlinkat` return ENOSYS → `os.remove` / `Path.unlink` fail (the Matrix verification script's cleanup broke).
- `readv`/`writev` return ENOSYS → vectored IO from CPython's IO layer fails (non-fatal but real).
- Every guest `write` to stdout/stderr is miscounted as a filesystem mutation: it emits a sentinel event, a WAL `sentinel_ev` record, and increments `write_count`. A Python script that only prints crosses `write_count > 20` and is falsely promoted to Tier 1, and the serial log is flooded.

### 1.2 Scope (Spec A)
1. **Syscall handlers**: `unlink` (87), `unlinkat` (263), `readv` (19), `writev` (20).
2. **Unknown-syscall taxonomy**: a conservative, explicit `safe_noop[]` table of hint-only syscalls that return 0 (logged distinctly); everything else keeps returning ENOSYS (the honest default).
3. **Console/FS boundary**: writes to fd 1 (stdout) and fd 2 (stderr) are console output — they do **not** emit sentinel events, do **not** generate WAL `sentinel_ev` records, and do **not** increment `write_count`. This removes both the log noise and the false Tier promotion at their root.
4. **Path-namespace logging clarity**: when `strip_tmp_prefix` collapses `/tmp/x` → `/x`, log it explicitly so the namespace mapping is visible.
5. **Test fixture**: a C-static `sotOs-syscall-test` validating the new handlers + a simreboot-survival check for unlink.

### 1.3 Non-goals (deferred to sibling specs)
- **Rich suspicion model** (weighting FS-persistent vs net vs exec vs cred-access for tier promotion) → **Spec B**. A only removes the stdout miscount; it does not redesign the promotion heuristic.
- **unlink as a suspicion signal** (ransomware-style mass delete) → **Spec B**. A makes unlink functional + WAL-logged, with no policy.
- **procd zombie-table reaper** → **Spec C**.
- **Generalized readdir / deep-path syscalls** beyond the four listed → future, add when a concrete ENOSYS appears.

---

## 2 · Architecture

All work in `src/lucas/`. The syscall dispatcher is a `switch (sysno)` at `src/lucas/dispatch.c:242`; `write_count` is incremented in `src/lucas/sentinel.c:58` and the threshold lives in `src/sentinel/main.c:398`.

```
guest syscall
  → src/lucas/dispatch.c  switch(sysno)
      ├── 87  unlink     → handlers_fs.c::lucas_sys_unlink   → sotfs_rewrite_unlink + WAL(path)
      ├── 263 unlinkat   → handlers_fs.c::lucas_sys_unlinkat → resolve dirfd + unlink/rmdir
      ├── 19  readv      → handlers_fs.c::lucas_sys_readv    → iovec loop over lucas_sys_read
      ├── 20  writev     → handlers_fs.c::lucas_sys_writev   → iovec loop over lucas_sys_write
      ├── in safe_noop[] → return 0 + "[lucas] noop sysno=N (hint·safe)"
      └── else           → ENOSYS + existing "[lucas] ENOSYS sysno=N" log

  write / writev to fd 1|2  → console passthrough (serial) · SKIP sentinel-event + WAL + write_count++
```

---

## 3 · Component design

### 3.1 `lucas_sys_unlink(path)` · `src/lucas/handlers_fs.c`
```
1. Copy path from client vspace (bounded, NUL-terminated).
2. fs_path = strip_tmp_prefix(path); log "[vfs] unlink /tmp/x → sotfs /x (mount=/tmp)".
3. split_path(fs_path) → parent_path, leaf.  parent_id = sotfs_resolve_path(parent_path).
   parent_id == 0 → return -2 (ENOENT).
4. If leaf does not exist under parent (sotfs_find_edge == 0) → return -2.
5. sto_local_begin("sotfs:unlink") · sotfs_rewrite_unlink(g, parent_id, leaf) ·
   sotfs_wal_log_unlink(tx, parent_id, leaf) · sto_local_commit.
6. return 0.
```
WAL-logged by parent_id + name (parent is root for /tmp files · stable across replay, like create_file). Deletions survive simreboot.

**No sentinel interaction** in A (policy → B).

### 3.2 `lucas_sys_unlinkat(dirfd, path, flags)`
- `dirfd == AT_FDCWD (-100)` → resolve `path` relative to the sotfs root (the /tmp mount). Other dirfd values: if the fd maps to a known directory inode, resolve relative to it; else -EBADF.
- `flags & AT_REMOVEDIR (0x200)` → route to `sotfs_rewrite_rmdir` (directory removal) instead of unlink.
- Otherwise identical to `lucas_sys_unlink`.

### 3.3 `lucas_sys_readv(fd, iov, iovcnt)` / `lucas_sys_writev(fd, iov, iovcnt)`
```
1. iovcnt < 0 || iovcnt > IOV_MAX(1024) → return -22 (EINVAL).
2. Copy the iovec array from client vspace (iovcnt × sizeof(struct iovec)=16B).
   Reject if the array pointer is outside the client mapping → -14 (EFAULT).
3. total = 0.
   for i in [0, iovcnt):
       base = iov[i].iov_base; len = iov[i].iov_len; if len == 0 continue;
       validate base..base+len is in the client vspace → else -14.
       n = lucas_sys_read/write(fd, base, len);   // reuse existing per-fd handler
       if n < 0: return (total > 0) ? total : n;  // first error, after partial → return partial
       total += n;
       if (writev && n < len) break;              // short write · stop (POSIX)
       if (readv  && n < len) break;              // short read (EOF) · stop
   return total.
```
- For `writev` with `fd==1||fd==2`: take the console path (§3.5) per iov — no sentinel/WAL/count.
- Overflow guard: `total` accumulation is `ssize_t`-typed; cap total at SSIZE_MAX.

### 3.4 `safe_noop[]` table · `src/lucas/dispatch.c`
A file-scope `static const int safe_noop[]` (sorted, justified inline). On dispatch, before the ENOSYS fall-through, check membership:
| sysno | name | why safe to noop |
|-------|------|------------------|
| 28 | madvise | memory-use advice · hint only |
| 221 | fadvise64 | file-access advice · hint only |
| 24 | sched_yield | cooperative yield · returning 0 is valid |
| 149 | mlock | best-effort page lock · sotOs has no swap, pages already resident |
| 150 | munlock | inverse of the above |
| 74 | fsync | durability hint · sotfs already persists via WAL on each write |
| 75 | fdatasync | as fsync |

Hit → `return 0;` + `printf("[lucas] noop sysno=%u (hint·safe)\n", sysno)`. Miss → existing ENOSYS path unchanged. The table is the single source of truth; adding/removing a noop is a one-line edit with a justification.

### 3.5 Console/FS boundary · `src/lucas/handlers_fs.c` + `src/lucas/sentinel.c`
In `lucas_sys_write` (and the writev console branch): if `fd == 1 || fd == 2`, perform the serial write (existing behavior) but **return before** the sentinel-event emission, the WAL `sentinel_ev` append, and the `st->write_count++`. Console output is not a filesystem mutation.

Concretely: the sentinel/WAL/count block currently runs for all writes; gate it with `if (fd != 1 && fd != 2)`. The `sotfs_*` FS write path (for real files) is unaffected — it already only runs for VFS-backed fds, not the console.

### 3.6 Path-namespace logging
Where `strip_tmp_prefix` collapses a `/tmp/...` path, emit one line:
`[vfs] <op> /tmp/<rest> → sotfs /<rest> (mount=/tmp)`. Applies to open/unlink/write-at. Purely observability — makes the `/tmp` → root mapping explicit so it doesn't look like a namespace collision.

---

## 4 · Error handling

| Case | Return |
|------|--------|
| unlink path missing | -2 (ENOENT) |
| unlink parent dir missing | -2 (ENOENT) |
| unlinkat AT_REMOVEDIR on a file | -20 (ENOTDIR) → or rmdir if dir |
| unlinkat bad dirfd | -9 (EBADF) |
| readv/writev iovcnt > IOV_MAX or < 0 | -22 (EINVAL) |
| readv/writev iov_base outside client vspace | -14 (EFAULT) |
| readv/writev error after partial transfer | return bytes transferred so far |
| noop-table syscall | 0 |
| unknown syscall (not in table) | -38 (ENOSYS) + log (unchanged) |

---

## 5 · Testing

### 5.1 C-static fixture `src/test/sotOs-syscall-test/`
Mirror `sotOs-procd-unit` / `sotOs-shellhook-test` (raw syscalls, no libc, committed `.bin`, spawned by root, prints a marker). Cases:
- `open("/tmp/sc.tmp", O_CREAT|O_WRONLY)` + `write` + `close`, then `unlink("/tmp/sc.tmp")`, then `open(... O_RDONLY)` expecting -ENOENT → asserts unlink worked.
- `writev(fd, iov[3])` to a file + `readv(fd, iov[3])` back → asserts gather/scatter round-trip.
- `madvise(addr, len, MADV_NORMAL)` → asserts return 0 (noop).
- `write(1, "[syscall-test] ...", n)` to stdout → asserts it does NOT promote tier (observable: no `[sentinel-ext]` event for fd 1 writes).
Prints `[syscall-test] ALL PASS` on success. Smoke gate `SYSCALL·all-pass`.

### 5.2 simreboot survival
The fixture (or a smoke step) creates a file, unlinks it, triggers simreboot, and verifies the file stays deleted on replay (unlink is WAL-logged path-keyed). Verify `torn 0`.

### 5.3 Console-quiet check
After the fixture writes N lines to stdout, assert `write_count` for that pid did NOT cross the Tier-1 threshold (no `promoting Tier 0 → 1` line attributable to stdout). This proves the console/FS boundary.

### 5.4 Baseline
L1-L8 smoke 33/47 + smoke-procd PASS baseline preserved at every PR. simreboot 10/10 stress holds.

---

## 6 · Cosmetic guidance (no code deliverable)

The operator's Matrix-style verification script printed `VERIFICATION COMPLETE · self-consistent` even though `unlink` returned ENOSYS. That script is authored at runtime (not in the repo), so there is no repo fix. **Guidance recorded here**: verification scripts should print `core passed · <syscall> gap` when any syscall returns ENOSYS, rather than an unconditional "complete". If a canonical syscall-smoke script is later added to the repo, it must follow this rule.

---

## 7 · Phasing · ~6-8 PRs

| PR | Component | LOC est. |
|----|-----------|----------|
| 1 | unlink (87) + WAL(path) + path-namespace log | ~80 |
| 2 | unlinkat (263) + AT_FDCWD/AT_REMOVEDIR | ~60 |
| 3 | readv (19) + writev (20) + iovec validation | ~120 |
| 4 | safe_noop[] table + dispatch integration | ~50 |
| 5 | console/FS boundary (fd 1/2 skip sentinel+WAL+count) | ~40 |
| 6 | sotOs-syscall-test fixture + smoke gate | ~150 |
| 7 | closure · simreboot-survival gate · docs · tag | ~30 |

**Total**: ~530 LOC across 7 PRs. Stack + super-PR pattern (mirror procd/persistence/init-cron/f-persistence/sotnano).

---

## 8 · Open questions (defer)
- `pread`/`pwrite` (17/18), `preadv`/`pwritev` (295/296) · add if a concrete ENOSYS appears.
- `rename`/`renameat` · sotfs has `sotfs_rewrite_rename`; expose when needed (not seen in the Python log yet).
- Whether `fsync` should actually flush the WAL (today sotfs persists per-write, so noop is correct; revisit if write batching is added).

## 9 · Closure criteria
- All PRs land via super-PR (mirror prior releases).
- `os.remove` / `Path.unlink` work from a Python script; vectored IO works.
- A Python script that only prints does NOT promote past Tier 0 and does NOT flood the log.
- syscall-test fixture green + simreboot-survival green.
- L1-L8 33/47 + smoke-procd baseline preserved.
- Tag `v0.30.0-posix-surface`.
- Sibling specs B (Sentinel heuristic) and C (procd reaper) remain queued.
