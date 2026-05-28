# TCC `-run` in-sotOs (SP1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run TinyCC inside a sotbox so the operator can `tcc -run /hello.c` from the sotShell — compile a C source and execute it in memory — with the compiler tier-pinned as a trusted process so the Spec B sentinel observes but never promotes it.

**Architecture:** TinyCC is vendored under `external/tcc/`, cross-built on the host into a static x86_64 ELF, embedded in the boot CPIO (like `syscall_test.bin` / CPython). A new `trusted` flag on `lucas_state_t` (set at spawn) makes `lucas_set_tier` refuse promotion (a single guard covers every promotion path). A `tcc` sotShell command trusted-spawns TCC with an argv vector. LUCAS's W^X policy is relaxed *only for trusted sotboxes* so TCC's JIT memory can be executable; untrusted sotboxes keep W^X (the OBSD-ε hardening).

**Tech Stack:** C11, seL4 IPC (raw libsel4), TinyCC (vendored), x86_64 cross-build on host. Build `just build`; validation via QEMU smoke gates `bash scripts/smoke-procd.sh` (no unit-test harness — the gate IS the test).

---

## Dependency · base branch

**SP1 builds ON TOP OF Spec B** (it relies on the Spec B sentinel: the MSYSCALL rule, `lucas_set_tier` as the promotion chokepoint, and the trusted exemption suppresses Spec B's score-driven promotions). Spec B is on the local stack `sentinel/pr-8-closure` (not yet merged to main).

- If the Spec B super-PR has been merged to `main` by execution time → branch SP1 PRs from `main`.
- Otherwise → branch the first SP1 PR from `sentinel/pr-8-closure` and stack the rest.

The pre-flight below assumes the latter (stack on `sentinel/pr-8-closure`); adjust the base if Spec B has landed.

---

## Architectural risks

1. **W^X relaxation for trusted (PR 4) — the crux.** LUCAS enforces OpenBSD-style W^X: `lucas_sys_mmap` / `lucas_mmap_file_backed` reject `PROT_WRITE|PROT_EXEC` with `-EINVAL` (`src/lucas/handlers_mem.c:158-164` file-backed, mirror block ~`:333` anon) and downgrade execute-only to `seL4_CanRead`. TCC's `tcc_run` maps RWX (or RW then mprotect RX) for its codegen → it would be rejected. PR 4 must allow executable+writable mappings *for `st->trusted` sotboxes only*, while leaving the W^X rejection intact for untrusted sotboxes (preserving the deception/hardening). Executable mappings themselves already work (the MPK execute-only feature at `:260-274` proves pages can be made executable), so the work is the *policy bypass + ensuring writable-executable VMAttributes for trusted*, not inventing exec support. Prove it with a tiny hand-written RWX-and-jump test before relying on TCC.
2. **`lucas_set_tier` must be the sole tier mutator (PR 2).** The trusted guard lives in `lucas_set_tier`; if any code path writes `st->tier` / `st->functor` directly, it escapes the guard. Grep for `->tier =` and `->functor =` and confirm `lucas_set_tier` is the only mutator (or guard those sites too).
3. **TCC syscall-surface gaps (PR 5).** TCC issues syscall patterns CPython didn't (specific `mmap`/`mprotect` flags, maybe `memfd_create`/`ftruncate`). Like the Python milestone, gaps surface as ENOSYS at runtime; close iteratively. The freestanding target minimizes surface (no libc/headers).
4. **TCC build configuration (PR 1).** TCC must be configured for a *static, freestanding-capable* x86_64 target. Its own `configure`/`Makefile` or a direct `gcc -static` of the amalgamated source must produce a self-contained binary. Confirm the produced binary is static (`file`/`readelf`) before embedding.
5. **Trusted sotbox isolation.** The sentinel keys per-pid; a trusted pid's forwarded events must only touch its own `score[pid]`. Confirm no shared accumulator and that other sotboxes' scoring is unaffected.
6. **Baseline.** L1-L8 + smoke-procd PASS baseline + Spec A gates + Spec B `SENTINEL·test·*` gates + simreboot 10/10 hold at every PR.

---

## Code anchors (verified · re-read before editing, line numbers drift)

- `include/lucas/state.h:~159` — `int tier;` field on `lucas_state_t`. **Add `bool trusted;` near it.**
- `include/orch/proto.h:203-211` — `orch_spawn_msg_t` (`initial_tier` at `:207`, total 456 B / 57 words). **Add a `trusted` field; bump the size accounting.**
- `src/lucas/functor.c:42` — `lucas_set_tier(struct lucas_state *st, int tier)`. **Add the trusted guard at the top.**
- `src/sotshell/main.c:1558` — `cmd_syscall_test` (spawns `syscall_test.bin` via `ORCH_OP_SPAWN`); `:1548` header comment. Template for `cmd_tcc`. Boot launch is the `demo_commands[]` array near the top (`:16` comment).
- `src/orch/` SPAWN handler (grep `ORCH_OP_SPAWN`) — reads `orch_spawn_msg_t`, sets `st->tier = initial_tier`. **Set `st->trusted` from the new field; thread argv.**
- `src/lucas/handlers_mem.c:152-183` — W^X rights block (file-backed mmap); `:333-361` — same block (anon mmap); `lucas_sys_mprotect` (grep). **Relax for trusted at all three sites.**
- `src/lucas/handlers_mem.c:260-274` — MPK execute-only mapping (proof that executable client mappings work).
- `src/orch/CMakeLists.txt` — `ORCH_CHILD_BINS` + `MakeCPIO` list (where `syscall_test.bin` / `sentinel_test.bin` are embedded). **Add the TCC binary.**
- `src/test/sotOs-sentinel-test/{CMakeLists.txt,Makefile.fixture}` — the prebuilt-binary-in-CPIO pattern (marker target + `set(... CACHE FILEPATH ...)`); `.bin` force-added to git (gitignored `*.bin`).
- `scripts/smoke-procd.sh:32` — `CHECKS=(` array; gate format `"NAME·label:egrep-regex"`.

---

## Pre-flight
- [ ] **Step 0.1**
```bash
cd /home/lkz/sotOs
# SP1 stacks on Spec B (see "Dependency" above). If Spec B is merged to main, use main instead.
git checkout sentinel/pr-8-closure
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-base.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-base.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-base.log)"
grep -E "SENTINEL·test·|SYSCALL·all-pass|simreboot" /tmp/smoke-base.log
```
Expected: build OK; `SENTINEL·test·{all-pass,tier1,tier2}` PASS, Spec A gates PASS, simreboot 10/10. (If QEMU `sotfs.img` write-lock → operator QEMU running · report, don't pkill.)

---

## Task 1: Vendor TinyCC + cross-build static + embed in CPIO

**Files:**
- Create: `external/tcc/` (vendored TinyCC source), build glue
- Create: `src/test/tcc-bin/CMakeLists.txt` (marker target exposing the prebuilt binary path · mirror `sotOs-sentinel-test/CMakeLists.txt`)
- Modify: `src/orch/CMakeLists.txt` (add the TCC binary to the CPIO child list)

**Branch:** `tcc/pr-1-vendor` from `sentinel/pr-8-closure`.

- [ ] **Step 1.1: Branch**
```bash
git checkout sentinel/pr-8-closure && git checkout -b tcc/pr-1-vendor
```

- [ ] **Step 1.2: Vendor TinyCC**

Fetch a pinned TinyCC release (e.g. the mob/0.9.27 tarball) into `external/tcc/`. Record the exact version + source URL in `external/tcc/VENDOR.md` (one line: version, URL, sha256). Do NOT add a git submodule — vendor the source verbatim (matches how `external/musllibc` / `external/python` are carried).

- [ ] **Step 1.3: Cross-build a static x86_64 binary**

TinyCC builds with its own `configure`. Produce a static binary:
```bash
cd external/tcc
./configure --cpu=x86_64 --extra-cflags="-static" --extra-ldflags="-static" --prefix=/usr
make tcc
file tcc   # MUST report: ELF 64-bit LSB executable, x86-64, ... statically linked
```
If `make tcc` pulls in host libc dynamically despite `-static`, fall back to compiling the amalgamated single-file build (`make tcc` with `CONFIG_TCC_STATIC`), or `gcc -static -o tcc tcc.c` from the libtcc amalgamation. The hard requirement (verify with `readelf -d tcc` showing no `NEEDED`): the binary is fully static. Copy the result to `src/test/tcc-bin/tcc.bin` and force-add it (`*.bin` is gitignored):
```bash
cp external/tcc/tcc src/test/tcc-bin/tcc.bin
git add -f src/test/tcc-bin/tcc.bin
```

- [ ] **Step 1.4: Marker CMake target** — create `src/test/tcc-bin/CMakeLists.txt` mirroring `src/test/sotOs-sentinel-test/CMakeLists.txt`:
```cmake
# Prebuilt-and-committed TinyCC binary (same pattern as syscall_test.bin /
# sentinel_test.bin).  Exposed as a path var for the orch CPIO bundling step.
set(TCC_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/tcc.bin"
    CACHE FILEPATH "Path to the pre-built static TinyCC binary"
    FORCE)
if(NOT EXISTS "${TCC_BIN}")
    message(WARNING "tcc-bin: ${TCC_BIN} not found · rebuild per external/tcc/VENDOR.md")
endif()
```
Add `add_subdirectory(tcc-bin)` to `src/test/CMakeLists.txt` (mirror the sentinel-test line).

- [ ] **Step 1.5: Embed in the boot CPIO** — in `src/orch/CMakeLists.txt`, add `${TCC_BIN}` to `ORCH_CHILD_BINS` and the `MakeCPIO` list, exactly mirroring the two lines that add `${SENTINEL_TEST_BIN}`. The CPIO entry name should be `tcc` (so the spawn op can reference it).

- [ ] **Step 1.6: Build + confirm embedded**
```bash
just build 2>&1 | tail -5
# Confirm the tcc entry is in the root CPIO (mirror how you'd verify sentinel_test.bin):
grep -rn "tcc" build/ 2>/dev/null | grep -i cpio | head   # or inspect the generated children_archive
```
Expected: build OK, `tcc` present in the CPIO. No runtime use yet. Baseline smoke unchanged.

- [ ] **Step 1.7: Commit (LOCAL ONLY)**
```bash
git add external/tcc/ src/test/tcc-bin/CMakeLists.txt src/test/CMakeLists.txt src/orch/CMakeLists.txt
git add -f src/test/tcc-bin/tcc.bin
git commit -m "$(cat <<'EOF'
build(tcc): SP1 PR 1 · vendor TinyCC + embed static binary in boot CPIO

Vendor a pinned TinyCC under external/tcc/ (see VENDOR.md), cross-build a
static x86_64 binary, and embed it in the boot CPIO via the same
prebuilt-binary pattern as syscall_test.bin / sentinel_test.bin.  No
runtime use yet · the tcc command + exec-mapping support land in PR 3-4.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Task 2: Trusted-process model (`trusted` flag + `lucas_set_tier` guard)

**Files:**
- Modify: `include/lucas/state.h` (add `trusted`)
- Modify: `include/orch/proto.h` (add `trusted` to `orch_spawn_msg_t`)
- Modify: the orch SPAWN handler (`src/orch/*`, grep `initial_tier`) — set `st->trusted`
- Modify: `src/lucas/functor.c` (`lucas_set_tier` guard)

**Branch:** `tcc/pr-2-trusted` from PR 1.

- [ ] **Step 2.1: Branch**
```bash
git checkout tcc/pr-1-vendor && git checkout -b tcc/pr-2-trusted
```

- [ ] **Step 2.2: Add `trusted` to `lucas_state_t`** (`include/lucas/state.h`, near `int tier;`):
```c
    /* SP1 · operator-trusted sotbox (e.g. the in-OS C compiler).  When set,
     * lucas_set_tier refuses promotion: the sentinel still scores + logs the
     * sotbox's activity (observability) but it is pinned at Tier 0.  Set at
     * spawn from orch_spawn_msg_t.trusted; never visible to the client. */
    bool        trusted;
```

- [ ] **Step 2.3: Add `trusted` to `orch_spawn_msg_t`** (`include/orch/proto.h`, after `initial_tier`):
```c
    uint32_t trusted;       /* SP1 · 1 = operator-trusted · sentinel never promotes */
```
Update the size comment on the struct's closing line accordingly (the byte/word total grows by 4 bytes · recompute; if a `_Static_assert` on the struct size exists, update it).

- [ ] **Step 2.4: Set `st->trusted` in the SPAWN handler** — find where the handler copies `initial_tier` into the new sotbox state (grep `initial_tier` in `src/orch/`); right next to `st->tier = msg->initial_tier;` add `st->trusted = (msg->trusted != 0);`.

- [ ] **Step 2.5: The guard in `lucas_set_tier`** (`src/lucas/functor.c:42`), at the very top after the `if (!st) return;`:
```c
    if (st->trusted && tier > 0) {
        printf("[functor] pid=%d trusted · tier-pin · would promote → %d · suppressed\n",
               st->fake_pid, tier);
        return;   /* never promote a trusted sotbox */
    }
```

- [ ] **Step 2.6: Confirm `lucas_set_tier` is the sole tier mutator**
```bash
grep -rn '\->tier *=' src/lucas src/orch | grep -v 'initial_tier\|st->tier = msg'
```
Every hit that PROMOTES (sets tier > 0 outside spawn init) must go through `lucas_set_tier`. If a direct write exists on a promotion path, route it through `lucas_set_tier` (or replicate the guard). Document any intentional direct writes (e.g. spawn-time init) in the commit.

- [ ] **Step 2.7: Build + behavior test + commit**

Verify by temporarily spawning an existing fixture trusted is overkill here; the unit of proof is: build clean, and the guard compiles. Functional proof lands in PR 5 (the freestanding hello's MSYSCALL is suppressed).
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr2.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr2.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr2.log)"
```
Expected: build OK; baseline + Spec A/B gates unchanged (no sotbox is spawned trusted yet, so behavior is identical).
```bash
git add include/lucas/state.h include/orch/proto.h src/lucas/functor.c src/orch/
git commit -m "$(cat <<'EOF'
feat(tcc): SP1 PR 2 · trusted-process model · tier-pin + observability

Add a per-sotbox `trusted` flag (lucas_state_t + orch_spawn_msg_t, set at
spawn).  A single guard in lucas_set_tier refuses promotion for a trusted
sotbox — every promotion path (reply-driven sync, async orch_ep callbacks
incl. MSYSCALL, pledge, net-connect) funnels through it, so the sentinel
keeps scoring + logging (observability) while the sotbox stays Tier 0.
No sotbox is spawned trusted yet · the tcc command lands in PR 3.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Task 3: `tcc` sotShell command + spawn-arg + trusted plumbing

**Files:**
- Modify: the SPAWN path (`src/orch/*` + `orch_spawn_msg_t` already has args? check) to carry an `argv` vector into the spawned sotbox
- Modify: `src/sotshell/main.c` (`cmd_tcc` + dispatch entry)

**Branch:** `tcc/pr-3-cmd` from PR 2.

- [ ] **Step 3.1: Branch**
```bash
git checkout tcc/pr-2-trusted && git checkout -b tcc/pr-3-cmd
```

- [ ] **Step 3.2: Determine the argv mechanism**

Read `cmd_syscall_test` (`src/sotshell/main.c:1558`) and the SPAWN handler to see how argv reaches a spawned sotbox today (fixtures take no args; `inject-script` passes a script path — read `cmd_inject_script` at `:1691` for how IT threads a path through the spawn message). Reuse whichever path already carries a string arg to the sotbox (likely the inject-script path field in `orch_spawn_msg_t`). The goal: spawn the `tcc` CPIO binary with `argv = ["tcc", "-run", <path>]` and `trusted=1`.

- [ ] **Step 3.3: Implement `cmd_tcc`** (`src/sotshell/main.c`, mirror `cmd_syscall_test` + the inject-script arg threading):
```c
/* cmd_tcc · SP1 · trusted-spawn the embedded TinyCC binary to compile +    */
/* run a C source in memory:  tcc -run <sotfs-path-to-.c>                    */
static int cmd_tcc(seL4_CPtr orch_ep, const char *args)
{
    while (*args == ' ') ++args;
    if (!*args) { printf("usage: tcc <sotfs-path-to-.c>\n"); return -1; }

    orch_spawn_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    /* binname = the CPIO entry from PR 1 */
    strncpy(msg.binname, "tcc", sizeof(msg.binname) - 1);
    msg.initial_tier = 0;
    msg.trusted      = 1;                      /* PR 2 · sentinel won't promote */
    /* argv: pass "-run <path>" via whatever arg field the spawn msg uses.
     * Mirror cmd_inject_script's arg threading (read it · it sets the
     * path/arg field that orch forwards as the sotbox's argv tail). */
    /* ... set msg arg field to "-run <path>" per the inject-script pattern ... */

    size_t nw = sizeof(msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
    info = seL4_Call(orch_ep, info);
    long rc = (long)seL4_GetMR(0);
    if (rc < 0) { printf("[tcc] spawn failed · rc=%ld\n", rc); return 1; }
    return 0;
}
```
Fill the argv-threading per the actual `orch_spawn_msg_t` arg field (Step 3.2). If the spawn op only carries ONE string today (the script path), pass the `.c` path there and have the orch-side TCC launch prepend `-run` to the sotbox argv; otherwise pass the full `"-run <path>"`. Wire the dispatch: add a `"tcc"` case to `run_command` (mirror how `syscall-test` / `inject-script` are dispatched).

- [ ] **Step 3.4: Orch-side argv for the spawned binary** — ensure the orch SPAWN/exec path builds the sotbox's `argv` as `{"tcc", "-run", <path>, NULL}`. If the existing path only sets `argv[0]=binname`, extend it to append the arg field's tokens. (Read how `inject-script` makes CPython see its script path as `argv` — replicate for tcc.)

- [ ] **Step 3.5: Build + commit** (TCC will fault on its first executable mapping until PR 4 — that's expected; just confirm the command spawns and TCC starts):
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr3.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr3.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr3.log)"
```
Expected: build OK; baseline unchanged (no boot-time tcc run yet). 
```bash
git add src/sotshell/main.c src/orch/
git commit -m "$(cat <<'EOF'
feat(tcc): SP1 PR 3 · `tcc` sotShell command · trusted-spawn with argv

cmd_tcc trusted-spawns the embedded TinyCC binary as argv
["tcc","-run",<path>], reusing the inject-script arg-threading to pass
the .c path through the spawn message.  TCC starts but faults on its
first executable mapping until the W^X relaxation lands in PR 4.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Task 4: Relax W^X for trusted sotboxes (executable JIT memory)

**Files:**
- Modify: `src/lucas/handlers_mem.c` (the W^X rights blocks + mprotect)

**Branch:** `tcc/pr-4-wx` from PR 3.

- [ ] **Step 4.1: Branch**
```bash
git checkout tcc/pr-3-cmd && git checkout -b tcc/pr-4-wx
```

- [ ] **Step 4.2: Prove an executable+writable mapping works (gating micro-test)**

Before touching TCC, confirm a trusted sotbox CAN map RWX and execute from it. The MPK execute-only feature (`handlers_mem.c:260-274`) shows executable client mappings are possible; the open question is whether a *writable+executable* page executes. Easiest proof: temporarily extend the `sotOs-sentinel-test` fixture (or a tiny throwaway) spawned trusted to `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)`, write a `0xC3` (RET) / a tiny stub that does `write(1,...)`, and call it. If it executes → the relaxation in 4.3 is sufficient. If it faults → the mapping needs executable VMAttributes (NX cleared); fix the VMAttributes for the trusted exec path. Capture which.

- [ ] **Step 4.3: Relax W^X for trusted at the rights-decision sites**

In `lucas_mmap_file_backed` (`handlers_mem.c:152-183`) and the anonymous-mmap rights block (`~:333-361`) and `lucas_sys_mprotect` (grep its definition), the current logic rejects `W&&X` with `-EINVAL` and downgrades `X`→`seL4_CanRead`. Add a trusted bypass BEFORE the W^X rejection:
```c
        if ((prot & W) && (prot & X)) {
            if (st->trusted) {
                /* SP1 · trusted JIT (e.g. tcc -run) needs writable-executable
                 * memory for codegen.  Grant RW rights + executable mapping;
                 * untrusted sotboxes keep the W^X rejection below (OBSD-ε). */
                rights = seL4_ReadWrite;   /* writable; executability via VMAttributes */
            } else {
                printf("[obsd-ε] W^X violation pid=%d prot=0x%lx · rejecting\n",
                       st->fake_pid, (unsigned long)prot);
                return -(int64_t)22;  /* -EINVAL */
            }
        } else if (prot & X) {
            rights = seL4_CanRead;        /* read+execute (unchanged) */
        } else if (prot & W) {
            rights = seL4_ReadWrite;
        } else {
            rights = seL4_CanRead;
        }
```
Apply the SAME trusted bypass at all three sites (file-backed mmap, anon mmap, mprotect). If Step 4.2 showed the page needs explicit executable VMAttributes (NX cleared) to actually execute, set that VMAttributes for the trusted exec mapping at the `vspace_*` map call (the implementer determines the exact `seL4_X86_*_VMAttributes` flag from Step 4.2). Do NOT change untrusted behavior — W^X rejection + X→CanRead stay for `!st->trusted`.

- [ ] **Step 4.4: Build + smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr4.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr4.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr4.log)"
```
Expected: build OK; baseline + Spec A/B gates unchanged (untrusted W^X intact · no trusted sotbox runs in the smoke yet). If you kept the 4.2 micro-test in a fixture, its RWX-execute proof line should appear; remove the throwaway before commit.
```bash
git add src/lucas/handlers_mem.c
git commit -m "$(cat <<'EOF'
feat(tcc): SP1 PR 4 · relax W^X for trusted sotboxes · executable JIT memory

Trusted sotboxes (the in-OS compiler) may map writable-executable memory
for codegen; the OBSD-ε W^X rejection + execute→read-only downgrade stay
intact for untrusted sotboxes.  Applied at all three rights-decision
sites (file-backed mmap, anon mmap, mprotect).  Enables tcc -run's JIT.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Task 5: Freestanding milestone — `tcc -run` at boot + gates

**Files:**
- Create: a freestanding hello `.c` planted into sotfs at boot (mirror how honey/demo files are planted)
- Modify: the boot path to run `tcc -run /st-hello.c` (sotShell `demo_commands[]` or root boot sequence)
- Modify: `scripts/smoke-procd.sh` (gates)

**Branch:** `tcc/pr-5-hello` from PR 4.

- [ ] **Step 5.1: Branch**
```bash
git checkout tcc/pr-4-wx && git checkout -b tcc/pr-5-hello
```

- [ ] **Step 5.2: Freestanding hello source** — content (no libc, no headers, raw `write(1)` + `exit`):
```c
/* st-hello.c · SP1 freestanding · raw syscalls, no libc, no headers. */
static long sc3(long n,long a,long b,long c){long r;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");
  return r;}
int main(void){ const char m[]="[st-hello] tcc-run OK\n";
  sc3(1,1,(long)m,sizeof(m)-1);   /* write(1,m,len) */
  sc3(60,0,0,0);                  /* exit(0) */
  return 0;}
```
Plant this into sotfs at boot at `/st-hello.c`. Find how existing demo/honey files are planted into sotfs at boot (grep `plant` / the sotfs seed path used for `/honey-*`) and add `/st-hello.c` to that seed set.

- [ ] **Step 5.3: Run `tcc -run /st-hello.c` at boot** — add a boot-time invocation so the gate fires in the unattended smoke. In the sotShell `demo_commands[]` array (where `sentinel-test` / `syscall-test` are auto-run at boot), add an entry that invokes `cmd_tcc` with `/st-hello.c` (or call `cmd_tcc` directly in the boot sequence). The expected serial output: TCC compiles the source, JITs it, and the program prints `[st-hello] tcc-run OK`, and the program's `write(1)` (executed from JIT memory) trips MSYSCALL which `lucas_set_tier` suppresses (logging the trusted line).

- [ ] **Step 5.4: Add gates** (`scripts/smoke-procd.sh` CHECKS array):
```bash
  "TCC·run-output:\\[st-hello\\] tcc-run OK"
  "TCC·trusted-suppressed:\\[functor\\] pid=[0-9]+ trusted · tier-pin · would promote → [0-9]+ · suppressed"
```
Document them with a comment block (the operator-driven convention does NOT apply here — these fire in the unattended smoke because the run is boot-time). Verify the `TCC·trusted-suppressed` regex matches the exact `lucas_set_tier` guard printf from PR 2.

- [ ] **Step 5.5: Build + smoke + commit (the milestone proof)**
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr5.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr5.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr5.log)"
grep -E "TCC·|st-hello|tcc-run OK" /tmp/smoke-pr5.log
```
Expected: `TCC·run-output` PASS (TCC compiled + ran the hello), `TCC·trusted-suppressed` PASS (the exemption held). If `TCC·run-output` fails, TCC hit an ENOSYS or a mapping fault — capture the serial (run the qemu line from `smoke-procd.sh:23-30` to a persistent log and grep for `[lucas] ENOSYS` / fault lines) and close the gap (risk #3). Baseline + Spec A/B gates green.
```bash
git add scripts/smoke-procd.sh src/sotshell/main.c src/orch/ src/sotfs/ # wherever the plant + boot-run land
git commit -m "$(cat <<'EOF'
feat(tcc): SP1 PR 5 · freestanding tcc -run milestone + gates

Plant a freestanding raw-syscall hello at /st-hello.c and run
`tcc -run /st-hello.c` at boot.  TCC compiles + JIT-executes it in memory;
the program's write(1) executes from JIT memory (RIP outside .text →
MSYSCALL), which the trusted tier-pin suppresses.  Gates TCC·run-output
+ TCC·trusted-suppressed (always-on, unattended smoke).

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Task 6: musl-linked stretch (optional within SP1)

**Files:**
- Modify: plant musl headers + `libc.a` reachable by TCC; a `printf` hello

**Branch:** `tcc/pr-6-musl` from PR 5.

> **Slip rule:** if PR 5 already exposed a large syscall-surface gap, or musl linking needs significant TCC `-I`/`-L`/`-B` plumbing, STOP and split this into a follow-up arc (`v0.33.0-tcc-libc`). SP1's milestone (freestanding) is already met by PR 5. Note the decision in the commit / closure.

- [ ] **Step 6.1: Branch**
```bash
git checkout tcc/pr-5-hello && git checkout -b tcc/pr-6-musl
```

- [ ] **Step 6.2: Plant musl headers + libc.a** — make `external/musllibc`'s installed headers (`include/`) and `libc.a` reachable by TCC inside sotOs. Either plant them into sotfs under a known prefix (e.g. `/usr/include`, `/usr/lib/libc.a`) and invoke TCC with `-I/usr/include -L/usr/lib -lc`, or bake a TCC sysroot. Determine the minimal set from what a `printf` hello needs (`stdio.h` + its transitive headers + `libc.a` + crt). Plant via the boot sotfs seed (same path as Step 5.2).

- [ ] **Step 6.3: musl hello + boot run + gate**
```c
/* st-hello-libc.c · musl-linked. */
#include <stdio.h>
int main(void){ printf("[st-hello-libc] tcc-run libc OK\n"); return 0; }
```
Plant at `/st-hello-libc.c`; run `tcc -run -I/usr/include -L/usr/lib /st-hello-libc.c -lc` at boot. Add gate:
```bash
  "TCC·run-libc:\\[st-hello-libc\\] tcc-run libc OK"
```

- [ ] **Step 6.4: Build + smoke + commit** (or, per the slip rule, defer)
```bash
just build 2>&1 | tail -5
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr6.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr6.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr6.log)"
grep -E "TCC·run-libc|st-hello-libc" /tmp/smoke-pr6.log
```
Expected: `TCC·run-libc` PASS, or the slip decision documented. Baseline + Spec A/B + `TCC·run-output` green.
```bash
git add scripts/smoke-procd.sh src/sotfs/ src/sotshell/main.c
git commit -m "$(cat <<'EOF'
feat(tcc): SP1 PR 6 · musl-linked tcc -run stretch

Plant musl headers + libc.a reachable by TCC; tcc -run a printf hello
linking libc.  Gate TCC·run-libc.  (If the surface gap was large this
was deferred to a follow-up arc · see commit/closure note.)

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Task 7: Closure · docs · tag prep

**Files:** Modify `docs/HORIZON.md`.

**Branch:** `tcc/pr-7-closure` from PR 6 (or PR 5 if PR 6 was deferred).

- [ ] **Step 7.1: Branch** — `git checkout tcc/pr-6-musl && git checkout -b tcc/pr-7-closure` (or from `tcc/pr-5-hello`).

- [ ] **Step 7.2: HORIZON update** — add a roadmap row + a closure subsection (mirror the Spec B closure section format): TCC `-run` in-sotOs (SP1) · Done · `v0.32.0-tcc-run`. Note: trusted-process model (tier-pin + observability), W^X relaxed for trusted, freestanding milestone met (+ musl if landed). Queued siblings: **SP2** (emit ELF + load/run arbitrary ELF from sotfs · TCC migrates into sotfs) and **SP3** (sotnano↔tcc↔run dev loop + persistence). Record the "trusted-process exemption" deferred item from Spec B as now satisfied (SP1 shipped the minimal mechanism).

- [ ] **Step 7.3: Build + full smoke + commit**
```bash
just build 2>&1 | tail -3
bash scripts/smoke-procd.sh 2>&1 > /tmp/smoke-pr7.log
echo "PASS=$(grep -c '^PASS · ' /tmp/smoke-pr7.log) FAIL=$(grep -c '^FAIL · ' /tmp/smoke-pr7.log)"
grep -E "TCC·|SENTINEL·test·|SYSCALL·all-pass|simreboot" /tmp/smoke-pr7.log
```
Expected: TCC gates + Spec A/B gates green, simreboot 10/10.
```bash
git add docs/HORIZON.md
git commit -m "$(cat <<'EOF'
docs(tcc): SP1 PR 7 · closure · v0.32.0-tcc-run

Closing PR for SP1 (TCC -run in-sotOs).  Trusted-process tier-pin,
W^X relaxation for trusted, vendored TinyCC, and a boot-time
tcc -run freestanding milestone (TCC·run-output / TCC·trusted-suppressed
gates).  HORIZON marks SP1 done; SP2 (ELF emit + sotfs load) and SP3
(dev-loop UX) queued.  Satisfies Spec B's deferred trusted-exemption item.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
EOF
)"
```
Do NOT push or open a PR.

---

## Post-stack: super-PR + tag
After all PRs are committed + green locally (per the project release workflow · [[project_release_workflow]]; remote actions only on user authorization):
1. Ensure Spec B has landed on `main` first (SP1 stacks on it). If not, the SP1 super-PR base is the Spec B super-PR.
2. `git checkout -b release/v0.32.0-tcc-run` from the SP1 base.
3. Squash the SP1 stack content into one commit `feat(tcc): TCC -run in-sotOs · v0.32.0-tcc-run · super-PR` with `Closes #N` per PR.
4. Push + `gh pr create --base main` (after user authorization).
5. After merge authorization: `gh pr merge --merge --delete-branch`; `git tag -a v0.32.0-tcc-run <merge-sha>`; push; prune branches.

---

## Self-review · spec coverage
| Spec §  | Task |
|---------|------|
| §1.2(1) vendor + embed TCC | PR 1 |
| §1.2(2) trusted-process model | PR 2 |
| §1.2(3) `tcc` command | PR 3 |
| §1.2(4) PROT_EXEC / W^X relax | PR 4 |
| §1.2(5) freestanding milestone | PR 5 |
| §1.2(6) musl stretch | PR 6 |
| §1.2(7) always-on gate | PR 5 (gates) |
| §2.2 trusted = tier-pin + observability | PR 2 (guard) |
| §2.4 executable mappings | PR 4 |
| §2.5 MSYSCALL interaction | PR 5 (trusted-suppressed gate proves it) |
| §6 risks | PR 4 (W^X), PR 2 (sole mutator), PR 5 (surface) |

All spec sections mapped.

## Self-review · placeholder scan
The argv-threading in PR 3 (Steps 3.3-3.4) is specified as "mirror cmd_inject_script's arg field" rather than literal code, because the exact `orch_spawn_msg_t` arg field + orch-side argv assembly must be read from the current source (it differs by how inject-script threads the script path) — this is a deliberate read-the-source anchor, not a vague placeholder; the surrounding command structure is concrete. PR 1's TCC build flags (Step 1.3) give the primary path + a fallback because TinyCC's `configure` output depends on the host; the hard requirement (static binary, verified) is concrete. PR 4's VMAttributes detail (Step 4.3) is gated by the 4.2 micro-test result by design.

## Self-review · type consistency
- `trusted` is `bool` on `lucas_state_t` (PR 2.2) and `uint32_t` on `orch_spawn_msg_t` (PR 2.3) with `st->trusted = (msg->trusted != 0)` bridging them (PR 2.4) — consistent.
- `lucas_set_tier(struct lucas_state *st, int tier)` signature unchanged; guard added (PR 2.5). Consistent with `functor.c:42`.
- `msg.binname` / `msg.initial_tier` / `msg.trusted` field names match `orch_spawn_msg_t` (PR 2.3, PR 3.3). Consistent.
- Gate regex strings (PR 5.4) match the `lucas_set_tier` printf (PR 2.5) and the hello's output (PR 5.2). Consistent.
- `TCC_BIN` cache var (PR 1.4) referenced in `src/orch/CMakeLists.txt` (PR 1.5). Consistent.
