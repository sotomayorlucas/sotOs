# SSH → real busybox honey shell (Phase B) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.
> Spec: `docs/superpowers/specs/2026-06-03-ssh-interactive-honey-shell-design.md` (Phase B) +
> the architecture spike `docs/superpowers/specs/2026-06-03-ssh-busybox-phaseB-spike.md`.
> Parent: main = v0.83.0. Branch: `ssh-busybox`. One super-PR → `v0.84.0-ssh-busybox`.

**Goal:** Replace Phase A's CHANNEL_DATA echo with a REAL `busybox sh -i` running under LUCAS at
Tier-2 — so a real `ssh -tt`, after login, gets an authentic honey shell (typed commands run,
`cat /etc/passwd` = honey, writes = mirror-drop) over the encrypted SSH transport.

**Architecture:** Two new shared-memory rings carry the DECRYPTED shell stream between net-phantom
(SSH crypto) and orch (busybox): `SHELL_IN` (net-phantom → busybox stdin) and `SHELL_OUT`
(busybox stdout → net-phantom). net-phantom signals orch to spawn busybox via an in_p2c control
marker; orch spawns it (the validate concurrent-spawn pattern) bound to the rings and runs the
fault loop — which now also drains in_p2c so the encrypted replies keep flowing. busybox's
read-park/flush are re-sourced from the UART to the rings via a `console_src` selector. Everything
mirrors an existing pattern (no new seL4 mechanism) — see the spike.

**Tech stack:** the N2-T bytepipe rings (`bytepipe_push`/`bytepipe_pull`), root's cross-vspace SHM
mapping (`root_map_bytepipe_shm2` template), `sotbox_spawn_into`, the v0.82 read-park/flush.

---

## File structure

- `include/sotnet/bytepipe.h` — `BYTEPIPE_SHELL_IN/OUT_VADDR` + control-port markers.
- `src/root/bytepipe_shm_map.{h,c}` — `root_map_bytepipe_shm3` (mirror of shm2).
- `src/root/main.c` — call shm3, set `bytepipe3_ready`, pass via BOOTSTRAP + argv[5].
- `src/orch/main.c` — `bytepipe3_ready` from BOOTSTRAP; the SHELL_START handler in
  `orch_bytepipe_drain_in_p2c`; SHELL_EOF/KILL.
- `src/orch/fault_loop.c` — `orch_bytepipe_drain_in_p2c()` in the idle branch (coexistence).
- `src/lucas/state.h` + `handlers_fs.c` — `console_src` selector; read-park ← SHELL_IN, flush → SHELL_OUT.
- `src/net-phantom/main.c` + `ssh_transport.c` — shell-req → SHELL_START; CHANNEL_DATA → SHELL_IN;
  SHELL_OUT pump → CHANNEL_DATA; in_c2p SHELL_EOF → CHANNEL_CLOSE.
- `tools/ssh-busybox-gate.sh` — the end-to-end gate.

Reference (read first): the spike doc; `src/root/bytepipe_shm_map.c` (`alloc_ring`/`map_ring`/
`root_map_bytepipe_shm2`); `include/sotnet/bytepipe.h` (`bytepipe_push`/`bytepipe_pull`/
`bytepipe_producer_init`, REGION_PAGES=4); `src/orch/main.c:449` (`orch_bytepipe_drain_in_p2c`);
`src/orch/main.c:255-296` (`orch_handle_validate` spawn pattern); `src/orch/fault_loop.c:44-55`
(idle branch); `src/net-phantom/main.c:378-400` (inbound dispatch); the v0.82 read-park +
`console_interactive` flush in `src/lucas/handlers_fs.c`; the Phase A CHANNEL_DATA handler in
`src/net-phantom/ssh_transport.c`.

---

### Task 1: Two shared-memory rings (root)

**Files:** `include/sotnet/bytepipe.h`, `src/root/bytepipe_shm_map.{h,c}`, `src/root/main.c`,
`src/orch/main.c` (BOOTSTRAP), `src/net-phantom/main.c` (argv).

- [ ] **Step 1: VADDRs + markers** in `include/sotnet/bytepipe.h` (after the IN_* VADDRs):
```c
#define BYTEPIPE_SHELL_IN_VADDR  0xE00000000UL   /* net-phantom writes decrypted keystrokes, orch/busybox reads */
#define BYTEPIPE_SHELL_OUT_VADDR 0xF00000000UL   /* orch/busybox writes shell output, net-phantom reads */
/* control markers carried as the `local_port` of a 0-or-tiny frame (out of the real 0-65535
 * port space is impossible, so use the high values as in-band signals on the existing rings). */
#define BYTEPIPE_PORT_SHELL_START 0xFF01u  /* net-phantom→orch (in_p2c): spawn the SSH busybox */
#define BYTEPIPE_PORT_SHELL_EOF   0xFF02u  /* orch→net-phantom (in_c2p): busybox exited → CHANNEL_CLOSE */
#define BYTEPIPE_PORT_SHELL_KILL  0xFF03u  /* net-phantom→orch (in_p2c): attacker gone → reap busybox */
```

- [ ] **Step 2: `root_map_bytepipe_shm3`** — add to `bytepipe_shm_map.h` (decl) + `.c` (impl), a
  FAITHFUL MIRROR of `root_map_bytepipe_shm2` with these substitutions:
  - new static arrays `g_shell_in_frames`/`g_shell_in_ro_caps`/`g_shell_out_frames`/`g_shell_out_ro_caps`;
  - `alloc_ring(... g_shell_in_frames, g_shell_in_ro_caps, … "shell_in")` + same for shell_out;
  - SHELL_IN: `map_ring(... responder, NULL, g_shell_in_frames, BYTEPIPE_SHELL_IN_VADDR, seL4_ReadWrite …)`
    (RW→net-phantom, the producer) + `map_ring(... orch, g_shell_in_ro_caps, NULL, …VADDR, seL4_CanRead …)`
    (RO→orch, the consumer);
  - SHELL_OUT: `map_ring(... orch, NULL, g_shell_out_frames, BYTEPIPE_SHELL_OUT_VADDR, seL4_ReadWrite …)`
    (RW→orch) + `map_ring(... responder, g_shell_out_ro_caps, NULL, …VADDR, seL4_CanRead …)` (RO→net-phantom).
  Return 0 on all-4-mapped, negative otherwise (exactly shm2's contract).

- [ ] **Step 3: Call it from root** (`src/root/main.c`, right after the `root_map_bytepipe_shm2`
  block at ~line 524):
```c
    int bytepipe3_ready = 0;
    if (bytepipe2_ready) {
        if (root_map_bytepipe_shm3(&env, &orch_proc, &phantom_proc) == 0) bytepipe3_ready = 1;
        else printf("[root] shell bytepipe SHM map failed · SSH shell disabled\n");
    }
```
  Add `bs.bytepipe3_ready = (uint64_t)bytepipe3_ready;` next to `bs.bytepipe2_ready` (~537), add a
  `bytepipe3_ready` field to the BOOTSTRAP struct (`bootstrap.h`), and pass argv[5] to phantom:
  `snprintf(ph_bp3_str,…,"%d",bytepipe3_ready);` added to the phantom argv array (after argv[4]).

- [ ] **Step 4: Consume the flags.** In `src/orch/main.c` BOOTSTRAP handling, read
  `bs.bytepipe3_ready` into a file-scope `g_bytepipe3_ready` (mirror `g_bytepipe2_ready`); orch is
  the SHELL_OUT producer (call `bytepipe_producer_init((bytepipe_ring_t*)BYTEPIPE_SHELL_OUT_VADDR)`
  where it inits the other producer rings, ~main.c:839) and the SHELL_IN consumer. In
  `src/net-phantom/main.c`, parse `argv[5]` into `g_bytepipe3_ready` (mirror argv[4]/`g_bytepipe2_ready`,
  ~line 172) and `bytepipe_producer_init((bytepipe_ring_t*)BYTEPIPE_SHELL_IN_VADDR)` (net-phantom is
  the SHELL_IN producer).

- [ ] **Step 5: Build** (`ps -C qemu-system-x86_64` guard → BLOCKED if operator QEMU). `just build`.
- [ ] **Step 6: Commit** — `feat(ssh-shell): SHELL_IN/OUT shared rings + bootstrap mapping (root)`.

---

### Task 2: fault-loop ↔ inbound-bridge coexistence (orch)

**Files:** `src/orch/fault_loop.c`.

- [ ] **Step 1:** In `orch_fault_loop`'s `badge==0` idle branch (after `sotnet_poll()` /
  `tcp_timer_tick()` / `lucas_console_resume_parked()`, before `seL4_Yield()`), add the in_p2c
  drain so net-phantom's encrypted replies reach the attacker DURING a busybox SSH session:
```c
            extern void orch_bytepipe_drain_in_p2c_pub(void);
            orch_bytepipe_drain_in_p2c_pub();   /* SSH replies flow while busybox runs */
```
  `orch_bytepipe_drain_in_p2c` is `static` in main.c — expose a non-static wrapper
  `void orch_bytepipe_drain_in_p2c_pub(void) { orch_bytepipe_drain_in_p2c(); }` in main.c and
  declare it `extern` here (mirrors how `sotnet_poll` is reached from fault_loop.c).
- [ ] **Step 2: Build** (`ps -C` guard). **Step 3: Commit** — `feat(ssh-shell): drain in_p2c in the fault-loop idle branch (SSH session coexistence)`.

---

### Task 3: re-target busybox stdin/stdout to the rings (LUCAS)

**Files:** `src/lucas/state.h`, `src/lucas/handlers_fs.c`.

- [ ] **Step 1: state.h** — add to the console field cluster:
```c
    uint8_t  console_src;        /* 0 = SERIAL (bbsh/UART), 1 = SSH_RING (SHELL_IN/OUT bytepipe) */
    uint32_t shell_in_rd;        /* private read cursor into SHELL_IN (console_src==SSH_RING) */
```
  with `#define LUCAS_CONSOLE_SRC_SERIAL 0` / `LUCAS_CONSOLE_SRC_SSH_RING 1`.

- [ ] **Step 2: read path** — in `lucas_console_read_or_park` (handlers_fs.c, v0.82), branch the
  byte source on `console_src`:
```c
    if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
        extern uint32_t bytepipe_pull(bytepipe_ring_t *, uint32_t *, uint8_t *, uint32_t);
        bytepipe_ring_t *in = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR;
        uint8_t ch; uint32_t got = bytepipe_pull(in, &st->shell_in_rd, &ch, 1);
        if (got == 1) { if (lucas_copy_to_client(st, buf_vaddr, &ch, 1) != 0) return -(int64_t)LX_EFAULT; return 1; }
        /* empty → park exactly as the UART path does (reuse console_reply_cslot + WAITING_FOR_CONSOLE) */
    } else {
        int b = lucas_console_getbyte();  /* existing UART path */
        ...
    }
```
  The park block (alloc/reuse `console_reply_cslot`, SaveCaller, set `WAITING_FOR_CONSOLE`, return
  `LUCAS_WAIT4_DEFERRED`) is shared. `lucas_console_resume_parked` already polls on the idle pump;
  extend its byte-fetch to also try SHELL_IN when the parked box has `console_src==SSH_RING`.
  (Include `<sotnet/bytepipe.h>` in handlers_fs.c.)

- [ ] **Step 3: write path** — in `write_serial`'s interactive branch (v0.82), when
  `console_src==SSH_RING` push to SHELL_OUT instead of `serial_putc`:
```c
    if (st->console_interactive) {
        if (st->console_src == LUCAS_CONSOLE_SRC_SSH_RING) {
            extern uint32_t bytepipe_push(bytepipe_ring_t *, const uint8_t *, uint32_t);
            bytepipe_push((bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR, (const uint8_t *)&c, 1);
        } else {
            serial_putc(c);
        }
        continue;
    }
```
- [ ] **Step 4: Build** (`ps -C` guard). **Step 5: Commit** — `feat(ssh-shell): console_src selector — busybox I/O over SHELL_IN/OUT rings`.

---

### Task 4: spawn busybox on SHELL_START + lifecycle (orch)

**Files:** `src/orch/main.c`.

- [ ] **Step 1: SHELL_START handler** in `orch_bytepipe_drain_in_p2c` (main.c:449). The drain loop
  pulls frames; a frame with `fh.local_port == BYTEPIPE_PORT_SHELL_START` is the spawn signal
  (not wire data → do NOT tcp_send it). Add at the top of the loop body, before `tcp_conn_by_id`:
```c
        if (fh.local_port == BYTEPIPE_PORT_SHELL_START) {
            extern void orch_ssh_shell_run(uint16_t conn_id);   /* defined below */
            orch_ssh_shell_run(fh.conn_id);
            continue;
        }
```
- [ ] **Step 2: `orch_ssh_shell_run`** — spawn busybox bound to the rings + run the fault loop,
  mirroring `orch_handle_validate` (main.c:255) and the `bbsh` handler:
```c
static lucas_state_t g_ssh_shell_st;
void orch_ssh_shell_run(uint16_t conn_id) {
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("busybox-static.bin", &elf, &sz, &src) != 0) {
        printf("[orch] ssh-shell: busybox not found\n"); return;
    }
    const char *argv[] = { "busybox", "sh", "-i", NULL };
    vfs_set_profile(LUCAS_PROFILE_ALPINE); vfs_set_tier(2);
    if (sotbox_spawn_into(&g_ssh_shell_st, elf, sz, argv, 2, 0, false) != 0) {
        printf("[orch] ssh-shell: spawn failed\n"); return;
    }
    g_ssh_shell_st.console_interactive = 1;
    g_ssh_shell_st.console_src = LUCAS_CONSOLE_SRC_SSH_RING;
    g_ssh_shell_st.shell_in_rd = 0;
    printf("[orch] ssh-shell: busybox sh -i Tier-2 over SSH conn=%u · entering fault loop\n", conn_id);
    orch_fault_loop(orch_get_fault_ep());   /* idle branch keeps draining in_p2c (Task 2) */
    sotbox_reset_primary();
    /* busybox exited → tell net-phantom to CHANNEL_CLOSE this conn (in_c2p marker). */
    bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
    bytepipe_push_frame(in_c2p, conn_id, BYTEPIPE_PORT_SHELL_EOF, NULL, 0);
    printf("[orch] ssh-shell: busybox exited · SHELL_EOF → conn=%u\n", conn_id);
}
```
  > NOTE: `orch_ssh_shell_run` re-enters `orch_fault_loop` while already inside the op/shell-window
  > loop's `orch_bytepipe_drain_in_p2c` call. That is the SAME re-entrancy the top-level
  > `ORCH_OP_SPAWN`/validate use (a nested fault loop that returns when the box exits). Confirm
  > `g_bytepipe3_ready` gates the whole path (no-op if the shell rings didn't map).
- [ ] **Step 3: SHELL_KILL** — a `fh.local_port == BYTEPIPE_PORT_SHELL_KILL` frame (attacker
  disconnect, pushed by net-phantom) → if the SSH-shell box is alive, `seL4_TCB_Suspend` + mark it
  exited so its fault loop returns (mirror the antidos doom path); `continue`. (For v1, a clean
  attacker `exit` inside busybox is the primary path; SHELL_KILL handles abrupt RST.)
- [ ] **Step 4: Build** (`ps -C` guard). **Step 5: Commit** — `feat(ssh-shell): spawn busybox on SHELL_START + SHELL_EOF/KILL lifecycle`.

---

### Task 5: net-phantom — wire the channel to the rings

**Files:** `src/net-phantom/ssh_transport.c`, `src/net-phantom/main.c`.

- [ ] **Step 1: shell-req → SHELL_START.** In `consume()` (Phase A), when the `"shell"` CHANNEL_REQUEST
  sets `shell_active`, ALSO signal orch ONCE to spawn busybox. Since `consume()` only has the `out`
  buffer (the wire reply), the SHELL_START must be pushed on in_p2c from `main.c` (which owns the
  rings). Add a per-conn `shell_start_pending` flag to `ssh_conn_t`; set it when shell_active is
  first set. In `main.c`'s :22 dispatch (after `ssh_respond`), if the conn's `shell_start_pending`
  is set and not yet sent, `bytepipe_push_frame(in_p2c, conn_id, BYTEPIPE_PORT_SHELL_START, NULL, 0)`
  and clear it. (Expose a tiny `ssh_take_shell_start(conn_id)` accessor from ssh_transport.c.)

- [ ] **Step 2: CHANNEL_DATA → SHELL_IN.** Replace Phase A's echo in the CHANNEL_DATA handler:
  when `shell_active` AND `g_bytepipe3_ready`, write the decrypted `data` to SHELL_IN
  (`bytepipe_push((bytepipe_ring_t*)BYTEPIPE_SHELL_IN_VADDR, data, dlen)`) instead of echoing. Keep
  the echo as a fallback only when the rings are absent. (Include `<sotnet/bytepipe.h>`.)

- [ ] **Step 3: SHELL_OUT pump → CHANNEL_DATA.** In `main.c`'s main loop (the `g_bytepipe2_ready`
  block), each iteration drain SHELL_OUT and, for the active SSH-shell conn, emit the bytes as an
  encrypted CHANNEL_DATA on in_p2c:
```c
    if (g_bytepipe3_ready && g_ssh_shell_conn != 0) {
        bytepipe_ring_t *so = (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR;
        static uint8_t sbuf[1024];
        uint32_t n = bytepipe_pull(so, &g_shell_out_rd, sbuf, sizeof sbuf);
        if (n) {
            uint8_t resp[1024 + 16];
            uint32_t rl = ssh_emit_channel_data(g_ssh_shell_conn, sbuf, n, resp, sizeof resp);
            if (rl) bytepipe_push_frame(in_p2c, g_ssh_shell_conn, 22, resp, rl);
        }
    }
```
  Track `g_ssh_shell_conn` (set when SHELL_START is sent, cleared on CHANNEL_CLOSE/SHELL_EOF) +
  `g_shell_out_rd`. Add `ssh_emit_channel_data(conn_id, data, len, out, outmax)` to ssh_transport.c —
  it wraps `data` as `CHANNEL_DATA(peer_chan)` and runs it through `ssh_emit` on that conn's crypto
  state (reuses `ssh_slot(conn_id, false)`).

- [ ] **Step 4: in_c2p SHELL_EOF → CHANNEL_CLOSE.** In `main.c`'s inbound dispatch, a frame with
  `fh.local_port == BYTEPIPE_PORT_SHELL_EOF` (pushed by orch on busybox exit) → emit CHANNEL_EOF +
  CHANNEL_CLOSE on that conn (`ssh_emit_channel_close(conn_id, out, …)` → in_p2c) and clear
  `g_ssh_shell_conn`. (On the attacker side, a CHANNEL_CLOSE arriving in `consume()` → push
  `BYTEPIPE_PORT_SHELL_KILL` on in_p2c so orch reaps busybox.)

- [ ] **Step 5: Build** (`ps -C` guard). **Step 6: Commit** — `feat(ssh-shell): bridge CHANNEL_DATA ↔ SHELL_IN/OUT rings + SHELL_START/EOF`.

---

### Task 6: end-to-end gate + super-PR

**Files:** `tools/ssh-busybox-gate.sh`.

- [ ] **Step 1: Gate** — clone `tools/ssh-shell-gate.sh` (the Phase A SSH_ASKPASS 3-prompt harness,
  boots the honeypot + connects `ssh -tt`). Change the injected session to real commands +
  assert a REAL busybox shell (not echo):
  inject `busybox id\ncat /etc/passwd\ncat /tmp/honey-aws-creds\necho CORRUPTED > /tmp/probe\nexit\n`;
  assert (`LC_ALL=C grep -a`): the serial shows `[orch] ssh-shell: busybox sh -i` + 3 `SSH cred`
  captures; the CLIENT output (decrypted by the attacker's ssh) shows honey `/etc/passwd` content
  (a planted honey username) AND the mirror-drop `Permission denied` on the write; `[orch] ssh-shell:
  busybox exited`; and ZERO `Invocation of invalid cap`/`FAULT CapFault`/`cspace exhausted`/SIGSEGV.
- [ ] **Step 2 (CONTROLLER):** `ps -C` guard; `rm build/images/sotfs.img && just build`; run the gate.
  Triage: client hangs after login → SHELL_START not delivered / orch didn't spawn (Task 4); no
  shell output → SHELL_OUT pump (Task 5 Step 3) or console_src write (Task 3 Step 3); input ignored →
  SHELL_IN / read-park (Task 3 Step 2); replies stall → the in_p2c fault-loop drain (Task 2).
- [ ] **Step 3:** Commit the gate. **Step 4:** regression-delta boot (autonomous demo) — churn/
  fork-bomb/validate/hello-dyn/wayland unchanged vs v0.83.0; the new rings + the fault-loop drain
  must not perturb the demo (the SSH-shell path is dormant unless an attacker connects).
- [ ] **Step 5:** Push `ssh-busybox`; PR → main; squash-merge; tag `v0.84.0-ssh-busybox`.
- [ ] **Step 6: Memory** — `project_ssh_transport` + `project_interactive_shell` (the SSH honey
  shell is COMPLETE — `ssh honeypot` → real busybox serving honey) + `project_v1_0_manifesto`
  (Pillar 1 interactive persona responder landed end-to-end). Update `MEMORY.md`. Add the
  `tools/__pycache__/*.pyc` to `.gitignore` (recurring junk on main).

---

## Risks (the 5-critic reviews this plan before execution)

1. **Cross-process lifecycle/timing** (the dominant execution risk): the SHELL_START/EOF/KILL
   markers race against the wire data; `g_ssh_shell_conn` must be set BEFORE busybox produces
   output, cleared exactly once on close. Single concurrent SSH shell for v1 (refuse a 2nd).
2. **Nested fault loop re-entrancy** — `orch_ssh_shell_run` enters `orch_fault_loop` from within
   `orch_bytepipe_drain_in_p2c` (itself called from the op/shell-window loop). Confirm this matches
   the validate/ORCH_OP_SPAWN nesting and that the in_p2c read cursor (`g_in_p2c_rd`) isn't
   corrupted by re-entrant draining (the nested loop's idle branch ALSO calls drain_in_p2c → the
   SHELL_START frame is already consumed, so no double-spawn; verify the cursor advance).
3. **Ring RW/RO direction** — SHELL_IN RW→net-phantom/RO→orch, SHELL_OUT RW→orch/RO→net-phantom;
   the consumer's private cursor (`shell_in_rd` in the sotbox, `g_shell_out_rd` in net-phantom)
   makes RO sufficient. A swapped direction → a write-fault.
4. **read-park wake source** — `lucas_console_resume_parked` must poll SHELL_IN (not just the UART)
   for an SSH-shell box; otherwise a parked `read(fd0)` never wakes on attacker input.
5. **CHANNEL_DATA segmentation** — SHELL_OUT bursts > the 256 B `tcp_send` cap are segmented by
   `orch_bytepipe_drain_in_p2c` (pre-existing); cap each SHELL_OUT pull at ~1 KB.
6. **busybox `id`/`whoami`** — "not found" is the prebuilt applet set (use `busybox id`), not a bug
   (per [[project_interactive_shell]]); the gate uses `busybox id` + `cat`.
7. **bytepipe3 gating** — every new path is a no-op when `g_bytepipe3_ready==0` (mapping failed) so
   the honeypot degrades to Phase A echo, never crashes.

---

## 5-critic revisions (AUTHORITATIVE overrides — apply these on top of the tasks above)

**R0 · LUCAS runs in orch's vspace (resolves the "map into LUCAS" blockers).** LUCAS handlers
(`handlers_fs.c`) execute IN orch's process/vspace — `write_serial` maps client frames via
`st->parent_vspace` (= orch's). So SHELL_IN/OUT mapped into ORCH (Task 1) are directly
dereferenceable from `handlers_fs.c`; there is **no** separate LUCAS vspace and
`root_map_bytepipe_shm3` keeps the `(env, orch, responder)` signature (exactly shm2). The SHELL_IN
consumer cursor lives on the (single) SSH-shell sotbox state (`g_ssh_shell_st.shell_in_rd`); the
SHELL_OUT consumer cursor is net-phantom's global `g_shell_out_rd`.

**R1 · HOIST the busybox spawn OUT of `orch_bytepipe_drain_in_p2c` (re-entrancy blocker, HIGH).**
Do NOT call `orch_ssh_shell_run` from inside the drain (it re-enters `orch_fault_loop`, whose idle
branch calls the drain AGAIN → re-entrant mutation of the static `g_in_p2c_rd`). Instead:
- Task 4 Step 1: the SHELL_START frame handler sets a file-scope `static uint16_t g_ssh_shell_pending = conn_id;` and `continue;` (consumes the frame, no spawn).
- Both loop sites that call `orch_bytepipe_drain_in_p2c()` (the op loop ~main.c:757 AND the
  shell-window loop ~main.c:1309) gain, immediately AFTER the drain call:
  `if (g_ssh_shell_pending) { uint16_t cid = g_ssh_shell_pending; g_ssh_shell_pending = 0; orch_ssh_shell_run(cid); }`
  Now `orch_ssh_shell_run`'s nested `orch_fault_loop` is the ONLY drain active (the outer drain
  already returned), so `g_in_p2c_rd` is never re-entrantly advanced.

**R2 · Single concurrent SSH shell (enforced in code, blocker).**
- orch: a `static bool g_ssh_shell_active;` — `orch_ssh_shell_run` returns immediately if it is
  already true; set it true before the fault loop, false after `sotbox_reset_primary`.
- net-phantom: a guard so a 2nd concurrent shell-req is refused — when `consume()` would set
  `shell_active`/`shell_start_pending`, if `g_ssh_shell_conn != 0` (a shell is live) emit
  `CHANNEL_FAILURE` for that channel-request instead of SHELL_START. v1 = one attacker shell at a time.

**R3 · BOOTSTRAP struct: append `bytepipe3_ready` as the NEW last field** — AFTER
`wayland_shadow_ep_slot` in `include/orch/proto.h` (the current last field), NOT between existing
fields (the struct is MR-serialized word-by-word; insertion shifts every later word). Move the
"LAST field" comment to `bytepipe3_ready`.

**R4 · EOF / lifecycle (both directions).**
- busybox exit → `orch_ssh_shell_run` pushes SHELL_EOF on in_c2p → net-phantom emits CHANNEL_EOF +
  CHANNEL_CLOSE on that conn + clears `g_ssh_shell_conn`.
- attacker CHANNEL_EOF (msg 96) in `consume()` → push a **zero-length SHELL_IN write is not an EOF
  signal** (the ring can't carry EOF), so instead set a per-conn `client_eof` flag and push
  SHELL_KILL on in_p2c (orch suspends busybox → fault loop returns → SHELL_EOF path). attacker
  CHANNEL_CLOSE (97) → same SHELL_KILL. So both a clean `exit` (busybox-side) and an attacker
  disconnect terminate the session and reap the sotbox.

**R5 · SHELL_OUT drain-fully each iteration (truncation/latency).** Task 5 Step 3: loop
`bytepipe_pull(SHELL_OUT,…,sbuf,1024)` until it returns 0, emitting a CHANNEL_DATA per chunk, so a
>1 KB burst (e.g. honey `/etc/passwd`) isn't left in the ring or truncated. The ring is 16 KiB;
draining fully each main-loop pass keeps it from filling.

**R6 · seq_out/cc_out coherence (single-threaded).** net-phantom is ONE seL4 thread; `consume()`
(inbound dispatch) and the SHELL_OUT pump both run in the SAME main-loop body, SEQUENTIALLY (pump
AFTER the inbound dispatch, never interleaved). `ssh_emit_channel_data` therefore mutates the
conn's `seq_out`/`cc_out` with no concurrency. Keep the pump in the same loop body — do NOT move it
to a separate thread/callback. (A wrong ordering = AES-CTR nonce reuse / MAC failure.)

**R7 · Degrade to Phase A echo.** Every shell path is gated on `g_bytepipe3_ready`. If the rings
did not map (==0), `consume()` keeps the Phase A CHANNEL_DATA **echo** (so the attacker still gets
feedback) and never signals SHELL_START. No crash, graceful Phase-A fallback.

**R8 · Reserve the control-marker port range.** Document in `include/sotnet/bytepipe_frame.h` that
`local_port` values `0xFF00–0xFFFF` are reserved in-band control markers (real listen ports are
22/80/443 — never collide).

**R9 · console_src + shell_in_rd init BEFORE spawn.** Set `g_ssh_shell_st.console_src`/`shell_in_rd`
BEFORE `sotbox_spawn_into` returns the running box (Task 4) so busybox's first `read(fd0)` already
sees SSH_RING (no race with a UART read).
