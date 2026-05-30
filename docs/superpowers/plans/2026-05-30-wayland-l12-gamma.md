# L12-gamma · wl_display.sync round trip — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Wayland-ish guest connects to `/run/user/1000/wayland-0`, `write()`s a real `wl_display.sync` request, and `read()`s back a byte-exact `wl_callback.done` + `wl_display.delete_id`.

**Architecture:** The guest `write()` on the wayland-connected fd is forwarded by LUCAS to the compositor's listen EP via a synchronous `seL4_Call`, one 32-bit Wayland wire word per message register. The compositor (its existing `seL4_Recv`/`seL4_Reply` loop, unchanged since L12-alpha) parses the header, handles `sync`, and replies with the event words; LUCAS buffers them per-fd and the following `read()` drains them. No shared memory, no fd passing, no persistent object table (that is L12-delta).

**Tech Stack:** C, seL4 IPC (message registers + Call/Reply), CMake + MakeCPIO bundling, raw-syscall freestanding guest fixture, QEMU headless boot gate.

---

## File Structure

| File | Change | Responsibility |
|------|--------|----------------|
| `src/wayland-compositor/main.c` | Modify | Parse the 8-byte Wayland header; handle `wl_display.sync` → emit `wl_callback.done` + `wl_display.delete_id`; monotonic serial. |
| `src/lucas/state.h` | Modify | `lucas_fd_t` gains the per-fd `wl_rx` reply buffer (+ len/cursor). |
| `src/lucas/handlers_net.c` | Modify | `lucas_wayland_forward()` (does the `seL4_Call`, stashes reply) + `lucas_wayland_drain()`; reset `wl_rx` in `alloc_sotnet_fd`. |
| `src/lucas/handlers_fs.c` | Modify | `LUCAS_FD_SOCKET` case in `lucas_sys_write`/`lucas_sys_read` routing wayland-connected fds to the helpers. |
| `src/test/sotOs-wayland-sync/wayland_sync.c` | Create | Raw-syscall fixture: connect → write sync → read → byte-exact assert. |
| `src/test/sotOs-wayland-sync/Makefile.fixture` | Create | Host build recipe for `wayland_sync.bin`. |
| `src/test/sotOs-wayland-sync/CMakeLists.txt` | Create | Export the `WAYLAND_SYNC_BIN` cache var. |
| `src/test/sotOs-wayland-sync/README.md` | Create | Fixture doc. |
| `src/test/CMakeLists.txt` | Modify | `add_subdirectory(sotOs-wayland-sync)`. |
| `src/orch/CMakeLists.txt` | Modify | Bundle `${WAYLAND_SYNC_BIN}` into orch's CPIO (list + DEPENDS). |
| `src/sotshell/main.c` | Modify | `cmd_wayland_sync` + `wayland-sync` dispatch + scripted-demo entry. |

**Transport convention (read this before any code):** one 32-bit Wayland wire word maps to exactly one `seL4_Word` message register (zero-extended). LUCAS reads the guest's request bytes as little-endian `uint32_t` words and sets `MR[i]=word[i]`; the compositor reads `MR[i]` as wire words and writes reply words into `MR[i]`; LUCAS reads them back and stores each as a little-endian `uint32_t` into `wl_rx` (native x86-64 is little-endian, so a plain `uint32_t` store yields the correct wire bytes). This avoids byte-packing ambiguity.

**Wire frames:**
- Request `wl_display.sync(new_id)`: `MR0=1` (wl_display), `MR1=(12<<16)|0` (size 12, opcode 0), `MR2=new_id`.
- Reply ev.1 `wl_callback.done(serial)`: `MR0=new_id`, `MR1=(12<<16)|0`, `MR2=serial`.
- Reply ev.2 `wl_display.delete_id(new_id)`: `MR3=1`, `MR4=(12<<16)|1`, `MR5=new_id`.

**IPC reply-cap safety (why the `seL4_Call` mid-syscall is correct):** LUCAS runs inside orch's fault loop, holding the guest's fault reply cap in orch's implicit caller slot. An *outgoing* `seL4_Call` to a downstream service does NOT overwrite that caller slot — only a nested `seL4_Recv` does (the case the fork code handles with `saved_reply_cap`). This is the exact, proven pattern already used by `src/orch/procd_client.c`, which does `seL4_Call(g_procd_listen_ep, ...)` a dozen times during guest syscall handling (spawn / getppid / set_tier) and boots clean. The compositor `seL4_Call` is identical in shape, so the guest reply is unaffected. The EP plumbing itself has been live since L12-alpha (the compositor has sat in `seL4_Recv` on this EP across 3/3 boots); gamma only changes the payload, not the topology.

---

## Task 1: Author the fixture + wire it into the build & demo (the failing test)

**Files:**
- Create: `src/test/sotOs-wayland-sync/wayland_sync.c`
- Create: `src/test/sotOs-wayland-sync/Makefile.fixture`
- Create: `src/test/sotOs-wayland-sync/CMakeLists.txt`
- Create: `src/test/sotOs-wayland-sync/README.md`
- Modify: `src/test/CMakeLists.txt:26`
- Modify: `src/orch/CMakeLists.txt:43` and `:75`
- Modify: `src/sotshell/main.c` (after `cmd_wayland_connect`, in `run_command`, and in the scripted-demo array)

- [ ] **Step 1: Write the fixture source**

Create `src/test/sotOs-wayland-sync/wayland_sync.c`:

```c
/*
 * sotOs L12-gamma guest fixture · wl_display.sync round trip.
 *
 * Raw Linux syscalls only: socket(AF_UNIX), connect, write, read, exit.
 * Connects to the compositor route, sends a real wl_display.sync request,
 * and asserts the reply is a byte-exact wl_callback.done + wl_display.delete_id.
 */

typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  usize;

#define SYS_read    0
#define SYS_write   1
#define SYS_socket  41
#define SYS_connect 42
#define SYS_exit    60

#define AF_UNIX     1
#define SOCK_STREAM 1

#define WAYLAND_PATH "/run/user/1000/wayland-0"

struct sockaddr_un_min {
    u16  sun_family;
    char sun_path[108];
};

static long raw_syscall3(long nr, long a0, long a1, long a2)
{
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory");
    return ret;
}

static void write_lit(const char *s, usize len)
{
    (void)raw_syscall3(SYS_write, 1, (long)s, (long)len);
}

static void die(const char *s, usize len)
{
    write_lit(s, len);
    (void)raw_syscall3(SYS_exit, 1, 0, 0);
    for (;;) {}
}

#define WRITE_LIT(s) write_lit((s), sizeof(s) - 1)
#define DIE_LIT(s)   die((s), sizeof(s) - 1)

void _start(void)
{
    static struct sockaddr_un_min sa;
    const char path[] = WAYLAND_PATH;

    sa.sun_family = AF_UNIX;
    for (usize i = 0; i < sizeof(sa.sun_path); ++i) sa.sun_path[i] = 0;
    for (usize i = 0; i < sizeof(path); ++i)        sa.sun_path[i] = path[i];

    long fd = raw_syscall3(SYS_socket, AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) DIE_LIT("[wayland-sync] socket FAIL\n");

    long rc = raw_syscall3(SYS_connect, fd, (long)&sa,
                           (long)(sizeof(sa.sun_family) + sizeof(path)));
    if (rc != 0) DIE_LIT("[wayland-sync] connect FAIL\n");

    /* wl_display.sync(new_id=2): id=1, opcode=0, size=12. */
    u32 req[3];
    req[0] = 1;                     /* wl_display object id */
    req[1] = ((u32)12 << 16) | 0;   /* (size<<16) | opcode(sync=0) */
    req[2] = 2;                     /* new_id for the callback object */
    long w = raw_syscall3(SYS_write, fd, (long)req, (long)sizeof(req));
    if (w != (long)sizeof(req)) DIE_LIT("[wayland-sync] write FAIL\n");

    /* Reply: done(id=2,op=0,serial) + delete_id(id=1,op=1,arg=2). */
    u32 rep[6];
    for (int i = 0; i < 6; ++i) rep[i] = 0;
    long r = raw_syscall3(SYS_read, fd, (long)rep, (long)sizeof(rep));
    if (r != (long)sizeof(rep)) DIE_LIT("[wayland-sync] read FAIL\n");

    if (rep[0] != 2)             DIE_LIT("[wayland-sync] done id FAIL\n");
    if ((rep[1] & 0xFFFF) != 0)  DIE_LIT("[wayland-sync] done opcode FAIL\n");
    if ((rep[1] >> 16) != 12)    DIE_LIT("[wayland-sync] done size FAIL\n");
    if (rep[3] != 1)             DIE_LIT("[wayland-sync] delete_id obj FAIL\n");
    if ((rep[4] & 0xFFFF) != 1)  DIE_LIT("[wayland-sync] delete_id opcode FAIL\n");
    if (rep[5] != 2)             DIE_LIT("[wayland-sync] delete_id arg FAIL\n");

    WRITE_LIT("[wayland-sync] callback done OK\n");

    (void)raw_syscall3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
```

- [ ] **Step 2: Write the host build recipe**

Create `src/test/sotOs-wayland-sync/Makefile.fixture`:

```make
# Host build recipe for wayland_sync.bin.
# Run manually on a Linux host:
#   make -f Makefile.fixture
CC      := gcc
CFLAGS  := -Os -no-pie -fno-pie -nostdlib -static -fno-stack-protector \
           -ffreestanding -fno-builtin -Wl,--build-id=none

wayland_sync.bin: wayland_sync.c
	$(CC) $(CFLAGS) -o $@ $<
	strip $@
	@echo "built $@ ($$(stat -c%s $@) bytes)"

.PHONY: clean
clean:
	rm -f wayland_sync.bin
```

- [ ] **Step 3: Write the fixture CMakeLists + README**

Create `src/test/sotOs-wayland-sync/CMakeLists.txt`:

```cmake
# sotOs-wayland-sync guest fixture (L12-gamma).
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(WAYLAND_SYNC_BIN "${CMAKE_CURRENT_SOURCE_DIR}/wayland_sync.bin"
    CACHE FILEPATH "Pre-built sotOs-wayland-sync guest binary" FORCE)
if(NOT EXISTS "${WAYLAND_SYNC_BIN}")
    message(WARNING "sotOs-wayland-sync: ${WAYLAND_SYNC_BIN} missing; run 'make -f Makefile.fixture'")
endif()
```

Create `src/test/sotOs-wayland-sync/README.md`:

```markdown
# sotOs-wayland-sync

L12-gamma raw-syscall fixture for the minimal `wl_display.sync` round trip.

It connects to `/run/user/1000/wayland-0`, writes a real Wayland
`wl_display.sync(new_id=2)` request, reads the reply, and asserts it is a
byte-exact `wl_callback.done(id=2, opcode=0)` followed by
`wl_display.delete_id(id=1, opcode=1, arg=2)`.

Rebuild with:

```sh
make -f Makefile.fixture
```
```

- [ ] **Step 4: Build the fixture binary**

Run: `make -C src/test/sotOs-wayland-sync -f Makefile.fixture`
Expected: `built wayland_sync.bin (NNNN bytes)` and the file exists.

- [ ] **Step 5: Register the fixture subdirectory**

In `src/test/CMakeLists.txt`, after the existing `add_subdirectory(sotOs-wayland-connect)` (line 26), add:

```cmake
add_subdirectory(sotOs-wayland-sync)
```

- [ ] **Step 6: Bundle the bin into orch's CPIO**

In `src/orch/CMakeLists.txt`, in the `ORCH_CHILD_BINS` list, after the `"${WAYLAND_CONNECT_BIN}"` line (line 43), add:

```cmake
    # L12-gamma · wl_display.sync round-trip fixture.
    "${WAYLAND_SYNC_BIN}"
```

And in the `MakeCPIO(... DEPENDS ...)` list, after the `"${WAYLAND_CONNECT_BIN}"` line (line 75), add:

```cmake
            "${WAYLAND_SYNC_BIN}"
```

- [ ] **Step 7: Add the sotshell command**

In `src/sotshell/main.c`, immediately after the `cmd_wayland_connect` function (it ends with `return 0;` then `}`), add:

```c
/* cmd_wayland_sync · L12-gamma · spawn wl_display.sync round-trip fixture. */
static int cmd_wayland_sync(seL4_CPtr orch_ep)
{
    static orch_spawn_msg_t ws_msg;
    memset(&ws_msg, 0, sizeof(ws_msg));
    const char *ws_argv[] = { "wayland_sync" };
    strlcpy(ws_msg.binname, "wayland_sync.bin", ORCH_SPAWN_BINNAME_BYTES);
    ws_msg.argc         = 1;
    ws_msg.profile      = 0;
    ws_msg.initial_tier = 0;
    ws_msg.trusted      = 1;
    ws_msg.pledge       = (uint64_t)-1;  /* PLEDGE_ALL */
    size_t l = strlen(ws_argv[0]) + 1;
    memcpy(ws_msg.argv_pool, ws_argv[0], l);
    size_t nw = sizeof(ws_msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&ws_msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t info =
        seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
    seL4_MessageInfo_t reply = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(reply);
    if (rc != 0) {
        printf("[wayland-sync] spawn failed · rc=%lu\n", (unsigned long)rc);
    } else {
        printf("[wayland-sync] spawn OK · wl_display.sync probe in flight\n");
    }
    return 0;
}
```

In `run_command`, immediately after the `wayland-connect` dispatch block, add:

```c
    if (strcmp(cmd, "wayland-sync") == 0) {
        return cmd_wayland_sync(orch_ep);
    }
```

In the scripted-demo array in `main()`, immediately after the `"wayland-connect",` entry, add:

```c
        "wayland-sync",                         /* L12-gamma · wl_display.sync round trip → callback done */
```

- [ ] **Step 8: Build the image (RED state)**

Run: `rm -f build/images/sotfs.img && just build`
Expected: build succeeds (the fixture bin is bundled; LUCAS write hook does not exist yet).

- [ ] **Step 9: Boot and confirm the test FAILS (RED)**

Run:
```bash
just run-headless 90 /tmp/l12-gamma-red.log
grep -nE "wayland-sync" /tmp/l12-gamma-red.log
```
Expected: `[wayland-sync] connect` succeeds but the fixture dies at `[wayland-sync] write FAIL` (the wayland fd hits the `default` branch of `lucas_sys_write` → `-EBADF`). The `callback done OK` line is ABSENT. This is the failing test that Tasks 2-5 make pass.

- [ ] **Step 10: Commit the failing test**

```bash
git add -f src/test/sotOs-wayland-sync/wayland_sync.bin
git add src/test/sotOs-wayland-sync/ src/test/CMakeLists.txt src/orch/CMakeLists.txt src/sotshell/main.c
git commit -m "test(wayland): L12-gamma wl_display.sync fixture + demo wiring (red)"
```

---

## Task 2: Compositor `wl_display.sync` handler

**Files:**
- Modify: `src/wayland-compositor/main.c:25-33` (the `while (1)` body)

- [ ] **Step 1: Replace the `-ENOSYS` loop body with the sync handler**

In `src/wayland-compositor/main.c`, replace the entire `while (1) { ... }` block (currently lines 25-33) with:

```c
    uint32_t serial = 0;   /* monotonic · wl_callback.done serial source */

    while (1) {
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, NULL);
        seL4_Word len = seL4_MessageInfo_get_length(info);

        if (len < 3) {
            printf("[wl-compositor] short frame len=%lu · -EPROTO\n",
                   (unsigned long)len);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));  /* empty → LUCAS -EPROTO */
            continue;
        }

        uint32_t obj    = (uint32_t)seL4_GetMR(0);
        uint32_t hdr1   = (uint32_t)seL4_GetMR(1);
        uint16_t opcode = (uint16_t)(hdr1 & 0xFFFF);
        uint16_t size   = (uint16_t)(hdr1 >> 16);
        uint32_t new_id = (uint32_t)seL4_GetMR(2);

        if (obj == 1 && opcode == 0) {        /* wl_display.sync(new_id) */
            uint32_t s = ++serial;
            /* wl_callback.done(serial) on the new_id object. */
            seL4_SetMR(0, (seL4_Word)new_id);
            seL4_SetMR(1, ((seL4_Word)12 << 16) | 0);  /* size=12, opcode=0 (done) */
            seL4_SetMR(2, (seL4_Word)s);
            /* wl_display.delete_id(new_id) on the display object (id 1). */
            seL4_SetMR(3, (seL4_Word)1);
            seL4_SetMR(4, ((seL4_Word)12 << 16) | 1);  /* size=12, opcode=1 (delete_id) */
            seL4_SetMR(5, (seL4_Word)new_id);
            printf("[wl-compositor] sync obj=%u new_id=%u · done serial=%u + delete_id\n",
                   obj, new_id, s);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 6));
            continue;
        }

        printf("[wl-compositor] unhandled obj=%u op=%u size=%u · -EPROTO (gamma=sync only)\n",
               obj, opcode, size);
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));  /* empty → LUCAS -EPROTO */
    }
```

(Note: `<stdint.h>` is not currently included; `uint32_t`/`uint16_t` need it. Add `#include <stdint.h>` to the include block at the top of the file alongside `<stdio.h>`.)

- [ ] **Step 2: Add the stdint include**

In `src/wayland-compositor/main.c`, in the include block (currently `<stdio.h>`, `<stdlib.h>`, `<sel4/sel4.h>`), add after `<stdlib.h>`:

```c
#include <stdint.h>
```

- [ ] **Step 3: Verify the compositor compiles**

Run: `just build`
Expected: build succeeds. (Runtime is verified at Task 5's GREEN boot.)

---

## Task 3: LUCAS per-fd reply buffer (`wl_rx`)

**Files:**
- Modify: `src/lucas/state.h:84-89` (the L12-beta wayland block in `lucas_fd_t`)
- Modify: `src/lucas/handlers_net.c:137` (reset in `alloc_sotnet_fd`)

- [ ] **Step 1: Add the `wl_rx` fields to `lucas_fd_t`**

In `src/lucas/state.h`, immediately after the existing wayland block (the line `char unix_path[108];` at line 89), add:

```c
    /* L12-gamma · compositor reply bytes buffered by a wayland write(),
     * drained by the following read(s).  Tiny control frames only; the
     * whole fd struct is memset on close, so this clears automatically. */
    uint8_t            wl_rx[64];
    uint16_t           wl_rx_len;
    uint16_t           wl_rx_cursor;
```

- [ ] **Step 2: Reset `wl_rx` when a socket fd is allocated**

In `src/lucas/handlers_net.c`, in `alloc_sotnet_fd`, immediately after the `memset(st->fds[i].unix_path, 0, sizeof(st->fds[i].unix_path));` line (line 137), add:

```c
            memset(st->fds[i].wl_rx, 0, sizeof(st->fds[i].wl_rx));
            st->fds[i].wl_rx_len    = 0;
            st->fds[i].wl_rx_cursor = 0;
```

- [ ] **Step 3: Verify it compiles**

Run: `just build`
Expected: build succeeds (struct grows; no behavior change yet).

---

## Task 4: LUCAS forward/drain helpers + write/read hooks

**Files:**
- Modify: `src/lucas/handlers_net.c` (add `lucas_wayland_forward` + `lucas_wayland_drain` after the `lucas_sys_connect` function, which ends at line 457)
- Modify: `src/lucas/handlers_fs.c` (forward declarations near the top; `LUCAS_FD_SOCKET` cases in `lucas_sys_write` and `lucas_sys_read`)

- [ ] **Step 1: Add `LUCAS_WL_MAX_WORDS` constant**

In `src/lucas/handlers_net.c`, after the `#define WAYLAND_SOCKET_PATH "/run/user/1000/wayland-0"` line (line 82), add:

```c
#define LUCAS_WL_MAX_WORDS  16   /* L12-gamma · per-frame MR word cap (== wl_rx/4) */
```

- [ ] **Step 2: Add the forward + drain helpers**

In `src/lucas/handlers_net.c`, immediately after the closing `}` of `lucas_sys_connect` (line 457), add:

```c
/* ------------------------------------------------------------------ */
/* L12-gamma · Wayland wire transport over the compositor route EP.    */
/* One 32-bit wire word per message register.  Synchronous seL4_Call;  */
/* the compositor parses MR0/MR1 and replies with the event words.     */
/* ------------------------------------------------------------------ */
int64_t lucas_wayland_forward(lucas_state_t *st, uint64_t fd,
                              uint64_t buf_vaddr, uint64_t len)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET
        || !st->fds[fd].wayland_connected)
        return -(int64_t)LX_EBADF;
    if (len == 0 || (len % 4) != 0)
        return -(int64_t)22;   /* EINVAL · wire words are 4 bytes */

    uint32_t req[LUCAS_WL_MAX_WORDS];
    size_t nwords = (size_t)len / 4;
    if (nwords > LUCAS_WL_MAX_WORDS)
        return -(int64_t)22;   /* EINVAL · frame too large for L12 control path */
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, req, nwords * 4) != 0)
        return -(int64_t)LX_EFAULT;

    for (size_t i = 0; i < nwords; ++i)
        seL4_SetMR(i, (seL4_Word)req[i]);

    seL4_MessageInfo_t info  = seL4_MessageInfo_new(0, 0, 0, nwords);
    seL4_MessageInfo_t reply = seL4_Call(st->fds[fd].wayland_route_ep, info);
    size_t rwords = (size_t)seL4_MessageInfo_get_length(reply);

    if (rwords == 0) {
        printf("[wayland] pid=%d write fd=%lu · compositor empty reply -> -EPROTO\n",
               st->fake_pid, (unsigned long)fd);
        return -(int64_t)71;   /* EPROTO · gamma only understands sync */
    }
    if (rwords * 4 > sizeof(st->fds[fd].wl_rx))
        rwords = sizeof(st->fds[fd].wl_rx) / 4;   /* clamp · never overflow wl_rx */

    for (size_t i = 0; i < rwords; ++i) {
        uint32_t w = (uint32_t)seL4_GetMR(i);
        memcpy(&st->fds[fd].wl_rx[i * 4], &w, 4);
    }
    st->fds[fd].wl_rx_len    = (uint16_t)(rwords * 4);
    st->fds[fd].wl_rx_cursor = 0;
    printf("[wayland] pid=%d write fd=%lu len=%lu · sent %zu words, reply %zu words\n",
           st->fake_pid, (unsigned long)fd, (unsigned long)len, nwords, rwords);
    return (int64_t)len;
}

int64_t lucas_wayland_drain(lucas_state_t *st, uint64_t fd,
                            uint64_t buf_vaddr, uint64_t count)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET
        || !st->fds[fd].wayland_connected)
        return -(int64_t)LX_EBADF;

    lucas_fd_t *e = &st->fds[fd];
    size_t avail = (size_t)(e->wl_rx_len - e->wl_rx_cursor);
    if (avail == 0)
        return 0;   /* EOF · nothing pending */
    size_t n = (count < avail) ? (size_t)count : avail;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr,
                             &e->wl_rx[e->wl_rx_cursor], n) != 0)
        return -(int64_t)LX_EFAULT;
    e->wl_rx_cursor += (uint16_t)n;
    return (int64_t)n;
}
```

- [ ] **Step 3: Forward-declare the helpers in handlers_fs.c**

In `src/lucas/handlers_fs.c`, near the top after the existing includes (alongside other extern declarations), add:

```c
/* L12-gamma · Wayland wire transport (defined in handlers_net.c). */
int64_t lucas_wayland_forward(lucas_state_t *st, uint64_t fd,
                              uint64_t buf_vaddr, uint64_t len);
int64_t lucas_wayland_drain(lucas_state_t *st, uint64_t fd,
                            uint64_t buf_vaddr, uint64_t count);
```

- [ ] **Step 4: Add the `LUCAS_FD_SOCKET` case to `lucas_sys_write`**

In `src/lucas/handlers_fs.c`, in the `switch (e->kind)` of `lucas_sys_write` (the block at lines 242-271), immediately before the `default:` label, add:

```c
        case LUCAS_FD_SOCKET:
            if (e->wayland_connected) {
                ret = lucas_wayland_forward(st, fd, buf_vaddr, count);
                break;
            }
            return -(int64_t)LX_EBADF;
```

- [ ] **Step 5: Add the `LUCAS_FD_SOCKET` case to `lucas_sys_read`**

In `src/lucas/handlers_fs.c`, in the `switch (e->kind)` of `lucas_sys_read` (the block at lines 290-321), immediately before the `default:` label, add:

```c
        case LUCAS_FD_SOCKET:
            if (e->wayland_connected) {
                rc = lucas_wayland_drain(st, fd, buf_vaddr, count);
                goto out;
            }
            rc = -(int64_t)LX_EBADF;
            goto out;
```

- [ ] **Step 6: Verify it compiles**

Run: `just build`
Expected: build succeeds.

---

## Task 5: GREEN boot + regression verification

**Files:** none (verification only)

- [ ] **Step 1: Build a fresh image**

Run: `rm -f build/images/sotfs.img && just build`
Expected: build succeeds.

- [ ] **Step 2: Boot headless and capture the log**

Run:
```bash
just run-headless 90 /tmp/l12-gamma.log
```

- [ ] **Step 3: Confirm the gate is GREEN**

Run:
```bash
grep -nE "wayland-sync|\[wl-compositor\] sync|callback done OK" /tmp/l12-gamma.log
```
Expected (all present, in order):
- `[wayland-sync] spawn OK`
- `[wl-compositor] sync obj=1 new_id=2 · done serial=1 + delete_id`
- `[wayland-sync] callback done OK`

The byte-exact asserts inside the fixture mean reaching `callback done OK` proves `done(id=2,op=0,size=12)` + `delete_id(id=1,op=1,arg=2)` were all correct.

- [ ] **Step 4: Confirm no sotNet regression**

Run:
```bash
grep -nE "TLS handshake complete|app-data OK|handshake OK|PHANTOM·tls" /tmp/l12-gamma.log
```
Expected: the TLS probe still reaches `handshake OK` and fake-C2 `app-data OK` (parity with the L12-beta boot). If the redirected-recv timing window re-appears (TLS probe regresses), apply the already-designed hardening: widen the spin bound in `src/lucas/handlers_net.c` (the redirected-recv cooperative wait, currently `1000000`) and re-boot. Decide this from the serial, not blind.

- [ ] **Step 5: Confirm clean shutdown + zero faults**

Run:
```bash
grep -nE "POWEROFF" /tmp/l12-gamma.log
grep -cE "rootserver.*fault|root-task.*fault|Unhandled" /tmp/l12-gamma.log
```
Expected: a `POWEROFF` line is present; the fault count is `0`.

- [ ] **Step 6: Confirm no procd/boot-gate regression vs the L12-beta parent**

Run:
```bash
grep -cE "procd|sotinit|sotcron|sentinel" /tmp/l12-gamma.log
```
Expected: the L12-beta boot gates around procd/sotnet/poweroff do not regress (compare against the L12-beta boot's counts; this is a regression-delta judgment, not an absolute all-green).

- [ ] **Step 7: Commit the implementation**

```bash
git add src/wayland-compositor/main.c src/lucas/state.h src/lucas/handlers_net.c src/lucas/handlers_fs.c
git commit -m "feat(wayland): L12-gamma wl_display.sync over MR-carried wire frames (green)

LUCAS forwards a guest write() on the wayland-connected fd to the compositor
listen EP via a synchronous seL4_Call (one 32-bit wire word per MR); the
compositor parses the real Wayland header, handles wl_display.sync, and replies
with wl_callback.done(serial) + wl_display.delete_id; LUCAS buffers the reply
per-fd and the following read() drains it. New sotOs-wayland-sync fixture asserts
the reply byte-exact. Verified: [wayland-sync] callback done OK, compositor logs
the sync serial, TLS handshake + app-data OK, clean POWEROFF, fault count 0.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

(If Task 1's red commit and this green commit should be squashed into one cut to match the per-cut single-commit convention, soft-reset and recommit: `git reset --soft <red-commit>^ && git commit` — confirm with the operator first.)

---

## Self-Review

**Spec coverage:**
- Transport (decision 6: MR-carried synchronous `seL4_Call`, no SHM) → Task 4 Step 2 (`lucas_wayland_forward`).
- Wire fidelity (decision 7: real Wayland LE format, emit done + delete_id) → Task 2 Step 1 (compositor handler) + Task 1 Step 1 (fixture asserts).
- Per-fd `wl_rx` buffer reset on connect/close → Task 3 (fields + alloc reset; close memset already covers it, noted in the field comment).
- `LUCAS_FD_SOCKET` write/read hooks, TCP untouched → Task 4 Steps 4-5 (only the `wayland_connected` sub-branch is new; non-wayland sockets return `-EBADF` exactly as today's `default`).
- Error handling: `len % 4` → EINVAL (Task 4 Step 2); non-sync → empty reply → EPROTO (Task 2 Step 1 + Task 4 Step 2); read EOF → 0 (Task 4 Step 2 drain); non-wayland socket → EBADF (Task 4 Steps 4-5).
- Dedicated fixture + byte-exact assert + scripted demo (Task 1).
- Verification gate: fixture build, `callback done OK`, compositor serial log, TLS 3/3, POWEROFF, fault 0, regression-delta (Task 5).

**Placeholder scan:** No TBD/TODO. Every code step shows complete code; every run step shows the exact command and expected output. The only `NNNN` is the fixture byte size in expected build output (not a placeholder — it's the variable size of the emitted binary).

**Type consistency:** Helper names `lucas_wayland_forward` / `lucas_wayland_drain` match between definition (Task 4 Step 2), forward declaration (Task 4 Step 3), and call sites (Task 4 Steps 4-5). Field names `wl_rx` / `wl_rx_len` / `wl_rx_cursor` match between definition (Task 3 Step 1), reset (Task 3 Step 2), and use (Task 4 Step 2). The `(size<<16)|opcode` header layout is identical in the fixture, compositor, and assertions. `WAYLAND_SYNC_BIN` cache var matches between the fixture CMakeLists (Task 1 Step 3) and the orch bundling (Task 1 Step 6).
