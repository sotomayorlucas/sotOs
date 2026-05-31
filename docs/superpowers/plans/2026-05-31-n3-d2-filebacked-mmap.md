# N3 / D2 · File-Backed mmap for Multi-Lib Dynamic Binaries — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A dynamically-linked PIE that `DT_NEEDED`s one extra shared object beyond libc runs end-to-end on sotOs, calling a function in the **runtime-mmap'd** `.so` — proving the file-backed-mmap path that opens the universe of multi-lib adversary tools.

**Architecture:** Keep D1 (kernel base-loads PIE + ld-musl, jumps to ld-musl). For the extra `.so`, **unmodified ld-musl** `openat`+`mmap`s it at runtime; sotOs completes the ~70%-built file-backed `mmap` path (`lucas_mmap_file_backed`) and serves the `.so` bytes from the sysroot via a `/lib`→`/usr/lib` alias. The `.so` code lands in the `LUCAS_MMAP_BASE` region (outside the D1 text whitelist) → it trips the MSYSCALL OUTSIDE-TEXT detector, which we make **audit-only for dynamic boxes** (record the deception signal, no blocking mid-fault Call that would hang the box).

**Tech Stack:** C, seL4 (libsel4utils vspace/mmap), LUCAS (`src/lucas`), the sysroot VFS backend + packer (`build-sysroot.sh`), the musl-cross toolchain (`/tmp/x86_64-linux-musl-cross`), QEMU boot-eyeball verification (`LC_ALL=C grep -a`).

---

## SPEC CORRECTION (read first)

The spec named a `-lm`/`libm.so` gate, but **musl folds all libm functions into libc — there is no separate `libm.so`**. So a `-lm` binary would NOT `DT_NEEDED` a second `.so` and would not exercise runtime mmap. The technically-correct realization of "a real separate `.so` that ld-musl must mmap" is a **toolchain-built `libonefn.so`** — a genuine `ET_DYN` with real R-X + RW `PT_LOAD` segments, exporting one function. This is "real" in every way that matters for the mmap path (real ELF, real `DT_NEEDED`, real `open`+`mmap`+`mprotect` cycle); it is just minimal and fully controlled. This plan uses `libonefn.so`.

## Verification reality (same as D1)

- Kernel/loader code; the real test is an **integrated QEMU boot** (Task 7). Per-task steps are compile checks.
- **QEMU write-lock**: never `pkill` the operator's QEMU; boot to a separate log path; if a lock conflict appears, ask the operator to exit.
- **Serial grep gotcha**: always `LC_ALL=C grep -a` (UTF-8 locale → plain grep silently empty).
- `*.bin`/`*.so` fixtures are git-ignored → commit with `git add -f`.
- Judge by **regression-delta vs the D1 parent**, not absolute green.

---

## File Structure

| File | Responsibility | Change |
|------|----------------|--------|
| `src/lucas/handlers_mem.c` | mmap handlers | Lift the 1 MiB file-backed cap |
| `src/lucas/vfs.c` | VFS path resolution | Add `/lib`→sysroot(`/usr/lib`) alias |
| `src/lucas/fault_loop.c` | syscall fault loop / MSYSCALL | Audit-only OUTSIDE-TEXT for dynamic boxes (+ sotGuard signal, no blocking Call) |
| `src/test/sotOs-hello-dyn2/` | D2 fixtures | CREATE: `libonefn.c`+`libonefn.so`, `hello_dyn2.c`+`hello_dyn2.bin`, `Makefile.fixture`, `README.md` |
| `src/CMakeLists.txt` | image packing | Pack `libonefn.so`→sysroot `/usr/lib`; `hello_dyn2.bin`→binstore |
| `src/sotshell/main.c` | demo commands | Add `hello-dyn2` command + demo_commands entry |

---

## Task 1: Lift the file-backed mmap size cap

**Files:**
- Modify: `src/lucas/handlers_mem.c:101-107`

- [ ] **Step 1: Replace the 1 MiB cap with a 16 MiB ceiling**

Find (handlers_mem.c:101-107):

```c
    /* δ-1 scope cap · larger file-backed mappings deferred to MS-M5 full. */
    const size_t LUCAS_MMAP_FILE_MAX = 1 * 1024 * 1024;  /* 1 MiB */
    if (length > LUCAS_MMAP_FILE_MAX) {
        printf("[mmap] file-backed · len=%lu > 1 MiB cap · -ENOMEM (deferred)\n",
               (unsigned long)length);
        return -(int64_t)LX_ENOMEM;
    }
```

Replace with:

```c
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
```

- [ ] **Step 2: Verify compile**

Run: `cd build && ninja sotOs-lucas 2>&1 | LC_ALL=C grep -a -iE "error|handlers_mem" | head`
Expected: no errors.

- [ ] **Step 3: Commit**

```bash
git add src/lucas/handlers_mem.c
git commit -m "feat(lucas): D2 lift file-backed mmap cap to 16 MiB"
```

---

## Task 2: `/lib` → sysroot `/usr/lib` alias

**Files:**
- Modify: `src/lucas/vfs.c` (in `vfs_resolve`, after the F-PERSISTENCE-ALIAS block, before `if (best)`)

The sysroot mount (prefix `/usr`) keys entries relative to `/usr` (`"lib/libonefn.so"`) and its `rel()` strips a leading `/`. So routing `"/lib/libonefn.so"` to the sysroot mount with the **full path as the suffix** resolves to `"lib/libonefn.so"` — matching the packed entry. ld-musl's default search path tries `/lib` first.

- [ ] **Step 1: Add the alias block**

In `src/lucas/vfs.c`, find the end of the F-PERSISTENCE-ALIAS block (the line `    }` closing it, immediately before `    if (best) {` at line ~87). Insert BEFORE `    if (best) {`:

```c
    /* N3/D2 · /lib → sysroot /usr/lib alias.  ld-musl resolves DT_NEEDED .so's
     * via its default search path (/lib first).  The /lib mount is a static
     * placeholder that ENOENTs; route "/lib/<x>" to the sysroot mount (prefix
     * "/usr") which holds the packed .so's.  The sysroot keys entries relative
     * to /usr ("lib/<x>") and rel() strips the leading '/', so handing it the
     * full "/lib/<x>" path as the suffix resolves to "lib/<x>". */
    if (strncmp(path, "/lib/", 5) == 0) {
        for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
            const vfs_mount_t *m = &st->mount_table[i];
            if (m->prefix != NULL && strcmp(m->prefix, "/usr") == 0) {
                *out_suffix = path;   /* "/lib/x.so" → sysroot rel() → "lib/x.so" */
                return m;
            }
        }
        /* sysroot mount missing · fall through (will hit /lib placeholder → ENOENT). */
    }
```

- [ ] **Step 2: Verify compile**

Run: `cd build && ninja sotOs-lucas 2>&1 | LC_ALL=C grep -a -iE "error|vfs" | head`
Expected: no errors.

- [ ] **Step 3: Commit**

```bash
git add src/lucas/vfs.c
git commit -m "feat(lucas): D2 /lib -> sysroot /usr/lib alias for runtime .so resolution"
```

---

## Task 3: MSYSCALL audit-only for dynamic boxes

**Files:**
- Modify: `src/lucas/fault_loop.c` (the OUTSIDE-TEXT branch, ~lines 193-238)

Dynamic-box lib code runs from the `LUCAS_MMAP_BASE` region (outside `[BIN_BASE,BRK_BASE)`), so it trips OUTSIDE-TEXT. For an untrusted box that path does a **blocking mid-fault `seL4_Call`** to the sentinel — the exact hang that bit D1's `arch_prctl`. Make dynamic boxes audit-only (like trusted), but still emit the sotGuard deception signal (operator's "keep the signal" choice).

- [ ] **Step 1: Change the trusted-branch condition to include dynamic boxes**

Find (fault_loop.c, the `if (st->trusted) {` that opens the audit-only branch, ~line 193):

```c
            if (st->trusted) {
```

Replace with:

```c
            if (st->trusted || st->is_dynamic) {
```

- [ ] **Step 2: Make the audit-only log + sotGuard signal cover dynamic boxes**

Find the body of that branch (fault_loop.c ~204-209):

```c
                if (prev == 0) {
                    printf("[msyscall] trusted pid=%d rip=0x%lx sysno=%u "
                           "audit-only · not promoted\n",
                           st->fake_pid, (unsigned long)syscall_site,
                           (unsigned int)sysno);
                }
```

Replace with:

```c
                if (prev == 0) {
                    printf("[msyscall] %s pid=%d rip=0x%lx sysno=%u "
                           "audit-only · not promoted\n",
                           st->trusted ? "trusted" : "dynamic",
                           st->fake_pid, (unsigned long)syscall_site,
                           (unsigned int)sysno);
                    /* N3/D2 · a dynamic box runs real lib code from the mmap
                     * region (outside the PIE text window) · record the
                     * deception signal in sotGuard, but NEVER the blocking
                     * mid-fault seL4_Call (it would hang the box · cf. D1). */
                    if (st->is_dynamic && !st->trusted) {
                        static uint64_t sg_dyn_seq;
                        sotguard_event_t ev;
                        memset(&ev, 0, sizeof(ev));
                        ev.pid = (uint32_t)st->fake_pid;
                        ev.type = SG_EV_FAULT_SYSCALL;
                        ev.timestamp = ++sg_dyn_seq;
                        ev.detail.fault.syscall_nr = (uint32_t)sysno;
                        ev.detail.fault.rip = (uint64_t)syscall_site;
                        (void)sotguard_emit(&ev);
                    }
                }
```

- [ ] **Step 3: Verify compile**

Run: `cd build && ninja sotOs-lucas 2>&1 | LC_ALL=C grep -a -iE "error|fault_loop|sotguard" | head`
Expected: no errors. (`sotguard_event_t`/`sotguard_emit`/`SG_EV_FAULT_SYSCALL` are already used in the untrusted branch below, so the headers are in scope.)

- [ ] **Step 4: Commit**

```bash
git add src/lucas/fault_loop.c
git commit -m "feat(lucas): D2 MSYSCALL audit-only (no blocking Call) for dynamic boxes"
```

---

## Task 4: Build + vendor the D2 fixtures (libonefn.so + hello_dyn2.bin)

**Files:**
- Create: `src/test/sotOs-hello-dyn2/libonefn.c`
- Create: `src/test/sotOs-hello-dyn2/hello_dyn2.c`
- Create: `src/test/sotOs-hello-dyn2/Makefile.fixture`
- Create (built): `src/test/sotOs-hello-dyn2/libonefn.so`, `src/test/sotOs-hello-dyn2/hello_dyn2.bin`
- Create: `src/test/sotOs-hello-dyn2/README.md`

- [ ] **Step 1: Write `libonefn.c`** (real separate `.so` · one exported fn + a RW datum to force a 2nd PT_LOAD)

```c
/* sotOs N3/D2 fixture · a REAL separate shared object (ET_DYN) that ld-musl
 * must open()+mmap() at runtime.  Exports one function; the writable global
 * forces a RW PT_LOAD distinct from the R-X text PT_LOAD (so the file-backed
 * mmap path exercises both a PROT_READ|EXEC and a PROT_READ|WRITE mapping). */
volatile int d2_state = 0x0D2;
int d2_probe(void) { return d2_state; }
```

- [ ] **Step 2: Write `hello_dyn2.c`** (PIE that calls into the runtime-mmap'd `.so`)

```c
/* sotOs N3/D2 · dynamically-linked PIE · DT_NEEDED = [libonefn.so, libc.so].
 * Calls d2_probe() (in libonefn.so · runtime-mmap'd) and prints the gate. */
#include <unistd.h>
extern int d2_probe(void);
int main(void) {
    int v = d2_probe();
    if (v == 0x0D2) write(1, "[hello-dyn2] libonefn OK\n", 25);
    else            write(1, "[hello-dyn2] libonefn FAIL\n", 27);
    return 0;
}
```

- [ ] **Step 3: Write `Makefile.fixture`**

```make
# Host build recipe for the N3/D2 fixtures (musl-cross · musl.cc).
#   export MUSL_CROSS=/path/to/x86_64-linux-musl-cross ; make -f Makefile.fixture
MUSL_CROSS ?= /tmp/x86_64-linux-musl-cross
CC := $(MUSL_CROSS)/bin/x86_64-linux-musl-gcc

all: libonefn.so hello_dyn2.bin

libonefn.so: libonefn.c
	$(CC) -O2 -fPIC -shared -o $@ $<
	@echo "built $@ ($$(stat -c%s $@) bytes) · $$(readelf -hl $@ | grep -c PT_LOAD || true) PT_LOAD"

hello_dyn2.bin: hello_dyn2.c libonefn.so
	$(CC) -O2 -fPIC -pie -o $@ $< -L. -lonefn -Wl,-rpath,/lib
	@echo "built $@ ($$(stat -c%s $@) bytes) · INTERP=$$(readelf -l $@ | grep -o '/lib/ld-musl[^]]*') · NEEDED=$$(readelf -d $@ | grep NEEDED)"

.PHONY: all clean
clean:
	rm -f libonefn.so hello_dyn2.bin
```

- [ ] **Step 4: Build the fixtures**

Run:
```bash
cd src/test/sotOs-hello-dyn2 && make -f Makefile.fixture MUSL_CROSS=/tmp/x86_64-linux-musl-cross
```
Expected: `libonefn.so` (a few KB, ≥2 PT_LOAD) and `hello_dyn2.bin` built; the readelf line shows `INTERP=/lib/ld-musl-x86_64.so.1` and `NEEDED` listing BOTH `libonefn.so` and `libc.so`. If the toolchain is gone, re-fetch: `wget https://musl.cc/x86_64-linux-musl-cross.tgz -O /tmp/m.tgz && tar -C /tmp -xf /tmp/m.tgz`.

- [ ] **Step 5: Verify the .bin really needs the .so**

Run: `readelf -d src/test/sotOs-hello-dyn2/hello_dyn2.bin | LC_ALL=C grep -aE "NEEDED|RUNPATH"`
Expected: `NEEDED ... libonefn.so`, `NEEDED ... libc.so`, `RUNPATH ... /lib`. (If `libonefn.so` is NOT listed as NEEDED, the linker dropped it — rebuild without `--as-needed`, or add a stronger reference; the gate depends on this.)

- [ ] **Step 6: Write `README.md`**

```markdown
# sotOs N3/D2 fixture — multi-lib dynamic binary

`hello_dyn2.bin` is a dynamically-linked musl PIE whose `DT_NEEDED` includes a
SEPARATE shared object, `libonefn.so` (exporting `d2_probe()`), beyond libc.
At runtime ld-musl `open()`+`mmap()`s `libonefn.so` (resolved via the `/lib` →
sysroot `/usr/lib` alias), relocates it, and the binary calls into it. Proves
the sotOs file-backed-mmap path. (musl has no separate libm.so — math is in
libc — so a custom one-function `.so` is the minimal real multi-lib test.)
Rebuild: `make -f Makefile.fixture MUSL_CROSS=/path/to/x86_64-linux-musl-cross`.
```

- [ ] **Step 7: Commit (force-add the binaries)**

```bash
git add src/test/sotOs-hello-dyn2/libonefn.c src/test/sotOs-hello-dyn2/hello_dyn2.c \
        src/test/sotOs-hello-dyn2/Makefile.fixture src/test/sotOs-hello-dyn2/README.md
git add -f src/test/sotOs-hello-dyn2/libonefn.so src/test/sotOs-hello-dyn2/hello_dyn2.bin
git commit -m "feat(test): D2 fixtures · libonefn.so (real separate .so) + hello_dyn2 PIE"
```

---

## Task 5: Pack the fixtures into the image

**Files:**
- Modify: `src/CMakeLists.txt`

- [ ] **Step 1: Add CMake path vars for the D2 fixtures**

In `src/CMakeLists.txt`, near the existing D1 fixture vars (after `set(LUCAS_HELLO_DYN ...)`), add:

```cmake
# N3/D2 · multi-lib dynamic fixtures.
set(LUCAS_LIBONEFN "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn2/libonefn.so")
set(LUCAS_HELLO_DYN2 "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn2/hello_dyn2.bin")
```

- [ ] **Step 2: Pack `hello_dyn2.bin` into the binstore**

Find the binstore packer COMMAND (the `bash "${SOTFS_BINSTORE_PACKER}" ...` line, currently ending `... "${LUCAS_LD_MUSL}" "${LUCAS_HELLO_DYN}"`). Append `"${LUCAS_HELLO_DYN2}"` (8th entry; binstore MAX_ENTRIES=16):

```cmake
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}" "$<TARGET_FILE:sotOs-sto>" "$<TARGET_FILE:sotOs-shell>" "${LUCAS_LD_MUSL}" "${LUCAS_HELLO_DYN}" "${LUCAS_HELLO_DYN2}"
```

- [ ] **Step 3: Stage `libonefn.so` into the sysroot lib dir (so the packer bakes it to `/usr/lib`)**

Find the `COMMAND ${CMAKE_COMMAND} -E copy` that stages `libc.a crt1.o crti.o crtn.o libtcc1.a` into `${SOTFS_SYSROOT_LIB}` (src/CMakeLists.txt ~76-80). Add `"${LUCAS_LIBONEFN}"` to that copy's source list (before the destination `"${SOTFS_SYSROOT_LIB}/"`):

```cmake
    COMMAND ${CMAKE_COMMAND} -E copy
            "${SOTFS_MUSL_LIB}/libc.a" "${SOTFS_MUSL_LIB}/crt1.o"
            "${SOTFS_MUSL_LIB}/crti.o" "${SOTFS_MUSL_LIB}/crtn.o"
            "${SOTFS_LIBTCC1}" "${LUCAS_LIBONEFN}" "${SOTFS_SYSROOT_LIB}/"
```

- [ ] **Step 4: Rebuild the image; verify both fixtures packed**

Run: `cd build && ninja sotfs-img 2>&1 | LC_ALL=C grep -aE "binstore-pack|sysroot-pack|hello_dyn2|libonefn"`
Expected: a `binstore-pack` line for `hello_dyn2.bin` (8 entries total, end offset < 60 MiB), and the `sysroot-pack` summary (libonefn.so now in `/usr/lib`; entry count +1, region not overflowed).

- [ ] **Step 5: Commit**

```bash
git add src/CMakeLists.txt
git commit -m "feat(build): D2 pack libonefn.so to sysroot /usr/lib + hello_dyn2 to binstore"
```

---

## Task 6: `hello-dyn2` shell command + demo entry

**Files:**
- Modify: `src/sotshell/main.c`

- [ ] **Step 1: Add `cmd_hello_dyn2`** (mirror `cmd_hello_dyn`; ordinary sotbox · Tier-0 · untrusted · PLEDGE_ALL)

After the `cmd_hello_dyn` function, add:

```c
/* cmd_hello_dyn2 · N3/D2 · spawn the multi-lib dynamic probe (DT_NEEDED an
 * extra libonefn.so beyond libc · runtime file-backed mmap). */
static int cmd_hello_dyn2(seL4_CPtr orch_ep)
{
    static orch_spawn_msg_t hd_msg;
    memset(&hd_msg, 0, sizeof(hd_msg));
    const char *hd_argv[] = { "hello_dyn2" };
    strlcpy(hd_msg.binname, "hello_dyn2.bin", ORCH_SPAWN_BINNAME_BYTES);
    hd_msg.argc         = 1;
    hd_msg.profile      = 0;
    hd_msg.initial_tier = 0;             /* Tier-0 · F_0 pass-through */
    hd_msg.trusted      = 0;
    hd_msg.pledge       = (uint64_t)-1;  /* PLEDGE_ALL · ld-musl + lib startup */
    size_t l = strlen(hd_argv[0]) + 1;
    memcpy(hd_msg.argv_pool, hd_argv[0], l);
    size_t nw = sizeof(hd_msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&hd_msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
    seL4_MessageInfo_t reply = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(reply);
    if (rc != 0) {
        printf("[hello-dyn2] spawn failed · rc=%lu\n", (unsigned long)rc);
    } else {
        printf("[hello-dyn2] spawn OK · multi-lib dynamic probe in flight\n");
    }
    return 0;
}
```

- [ ] **Step 2: Wire the dispatch** (next to the `hello-dyn` branch)

Find:

```c
    if (strcmp(cmd, "hello-dyn") == 0) {
        return cmd_hello_dyn(orch_ep);
    }
```

Add immediately after:

```c
    if (strcmp(cmd, "hello-dyn2") == 0) {
        return cmd_hello_dyn2(orch_ep);
    }
```

- [ ] **Step 3: Add to `demo_commands[]`** (right after the `hello-dyn` entry, PHASE 3)

Find `"hello-dyn",` in `demo_commands[]` and add immediately after:

```c
        "hello-dyn2",                           /* N3/D2 · multi-lib dynamic · ld-musl runtime-mmaps libonefn.so → [hello-dyn2] libonefn OK */
```

- [ ] **Step 4: Verify compile**

Run: `cd build && ninja sotOs-shell 2>&1 | LC_ALL=C grep -a -iE "error|hello_dyn2|cmd_hello_dyn2" | head`
Expected: no errors.

- [ ] **Step 5: Commit**

```bash
git add src/sotshell/main.c
git commit -m "feat(sotshell): D2 hello-dyn2 command + demo entry"
```

---

## Task 7: Integrated boot — the D2 gate

**Files:** none (verification only)

- [ ] **Step 1: Full build**

Run: `just build 2>&1 | LC_ALL=C grep -a -iE "error" | head`
Expected: no errors. (If the operator's QEMU holds the image lock, ask them to exit — do NOT pkill.)

- [ ] **Step 2: Boot headless to a known log**

Run: `just run-headless 240 /tmp/d2.log` then wait for POWEROFF.

- [ ] **Step 3: Check the gate + the mmap/loader trace**

Run: `LC_ALL=C grep -aE "hello-dyn2|libonefn|mmap\] file-backed ok|dynamic ELF|dyn seg|msyscall\] dynamic" /tmp/d2.log`
Expected (success): `[lucas] dynamic ELF · interp='/lib/ld-musl-x86_64.so.1'`; `dyn seg` lines for hello_dyn2 + ld-musl; `[mmap] file-backed ok · ... vaddr=0x40...` (ld-musl mmapping libonefn.so segments); optionally `[msyscall] dynamic pid=... audit-only` (the recorded deception signal, NOT a hang); and finally `[hello-dyn2] libonefn OK`.

- [ ] **Step 4: Triage any fault**

Run: `LC_ALL=C grep -aE "fault|UnknownSyscall|VMFault|halting|ENOENT|libonefn.*not|interp '" /tmp/d2.log`
Likely failure modes:
- **`open`/ENOENT for `/lib/libonefn.so`** → the `/lib` alias (Task 2) or the sysroot pack (Task 5) is wrong; confirm the entry is `lib/libonefn.so` and the alias passes the full `/lib/...` path.
- **`-ENOMEM` / mmap cap** → Task 1 not applied or segment > 16 MiB (won't happen for this tiny `.so`).
- **box hang after a libonefn syscall (no further output)** → Task 3 not applied (blocking Call still fires for the dynamic box).
- **`UnknownSyscall`** during ld-musl's `.so` load → an `openat`/`fstat`/`mmap`/`mprotect` variant not yet dispatched; add it (incremental ABI work). Instrument the first run: ld-musl's exact `mmap(prot,flags,fd,off)` args reveal whether it maps the whole file once then mprotects, vs per-segment.

- [ ] **Step 5: Regression-delta check vs D1 parent**

Run: `LC_ALL=C grep -aE "hello-dyn\]|dynamic musl OK|tls-probe|wayland|DHCP|POWEROFF" /tmp/d2.log | tail -30`
Expected: the D1 `[hello-dyn] dynamic musl OK` + TLS/wayland/DHCP gates still fire; clean POWEROFF; root faults unchanged vs the D1 parent.

- [ ] **Step 6: Final commit (if triage edits were made)**

```bash
git add -A && git commit -m "fix(lucas): D2 boot triage — <specific fix>"
```

---

## Self-Review (against the spec)

**Spec coverage:**
- §1 complete `lucas_mmap_file_backed` (lift cap) → Task 1. The seeding/offset/W^X/mprotect machinery already exists (confirmed in code), so only the cap needs lifting; bss tail uses the existing anon path. ✔
- §2 backing store (sysroot `/usr/lib`) → Task 5 Step 3. ✔
- §3 `/lib`→`/usr/lib` resolution → Task 2 (+ RUNPATH=/lib belt-and-suspenders in Task 4). ✔
- §4 MSYSCALL audit-only for dynamic boxes, keep the signal, no blocking Call → Task 3. ✔
- §5 frame budget → 16 MiB ceiling in Task 1 bounds it; tiny `.so` is ~pages. ✔
- §6 fixture → Task 4 (libonefn.so, NOT libm.so — see SPEC CORRECTION). ✔
- Gate `[hello-dyn2] ... OK` → Task 7. ✔
- Non-goals (no munmap reclaim, no dlopen, no transitive chains, no exec-mmap whitelist) → honored. ✔

**Placeholder scan:** No TBD/TODO; every code step has complete code. Task 7 triage lists conditional fixes (expected for an integrated-boot gate), not placeholders.

**Type consistency:** `cmd_hello_dyn2` mirrors `cmd_hello_dyn` (same `orch_spawn_msg_t` fields). `LUCAS_LIBONEFN`/`LUCAS_HELLO_DYN2` CMake vars used consistently in Task 5. `d2_probe()` / `d2_state` / `0x0D2` consistent between `libonefn.c`, `hello_dyn2.c`, and the gate check. The `/lib`-alias suffix contract (full path → sysroot `rel()` → `lib/x`) matches the packer's `lib/<file>` keying (verified against `build-sysroot.sh`).

**Carried risk:** ld-musl's exact `.so` mmap sequence (whole-file-then-mprotect vs per-segment) is confirmed by instrumenting the first boot (Task 7 Step 4); the existing offset-seeding handles either, but MAP_FIXED multi-segment placement into a reserved range is the thing to watch.
