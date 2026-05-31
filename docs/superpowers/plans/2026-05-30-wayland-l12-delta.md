# L12-delta · registry globals + bind — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Wayland-ish guest connects, does `wl_display.get_registry`, receives the `wl_registry.global` events for `wl_compositor` (v4) + `wl_shm` (v1), and `wl_registry.bind`s `wl_compositor`.

**Architecture:** Extends the L12-gamma MR-carried transport (one 32-bit Wayland wire word per message register, synchronous `seL4_Call`). The compositor gains a static globals table; `get_registry` packs all `wl_registry.global` events into one buffered reply; `bind` parses the request and acks with no events. The reply's IPC **label** becomes the status (0 = OK with/without events, errno ≠ 0 = error), replacing gamma's "0 reply words = error" rule so `bind`'s no-event reply succeeds. `wl_rx` grows 64 → 256 B to hold the multi-event reply.

**Tech Stack:** C, seL4 IPC (message registers + Call/Reply, label as status), CMake + MakeCPIO bundling, raw-syscall freestanding guest fixture, QEMU headless boot gate.

**Branch:** `l12-wayland-delta` (already created off main @ v0.56.0). Current HEAD: the delta design-spec commit `a170291`.

---

## File Structure

| File | Change | Responsibility |
|------|--------|----------------|
| `src/wayland-compositor/main.c` | Modify | Static globals table + `emit_global` helper; `get_registry` + `bind` dispatch branches; migrate all replies to label-as-status. |
| `src/lucas/handlers_net.c` | Modify | `LUCAS_WL_MAX_WORDS` 16 → 64; `lucas_wayland_forward` reads the reply label as status instead of treating 0 words as `-EPROTO`. |
| `src/lucas/state.h` | Modify | `lucas_fd_t.wl_rx[64]` → `wl_rx[256]`. |
| `src/test/sotOs-wayland-info/wayland_info.c` | Create | Raw-syscall fixture: connect → get_registry → byte-exact assert both globals → bind wl_compositor. |
| `src/test/sotOs-wayland-info/Makefile.fixture` | Create | Host build recipe for `wayland_info.bin`. |
| `src/test/sotOs-wayland-info/CMakeLists.txt` | Create | Export the `WAYLAND_INFO_BIN` cache var. |
| `src/test/sotOs-wayland-info/README.md` | Create | Fixture doc. |
| `src/test/CMakeLists.txt` | Modify | `add_subdirectory(sotOs-wayland-info)`. |
| `src/orch/CMakeLists.txt` | Modify | Bundle `${WAYLAND_INFO_BIN}` (list + DEPENDS). |
| `src/sotshell/main.c` | Modify | `cmd_wayland_info` + `wayland-info` dispatch + scripted-demo entry. |

**Transport recap:** one 32-bit Wayland wire word ↔ one `seL4_Word` MR. Header `[obj u32][(size_u16<<16)|opcode_u16]`; string arg = `[len u32 incl-NUL][bytes padded to 4]`.

**Wire frames:**
- Request `wl_display.get_registry(new_id)`: `[1, (12<<16)|1, 2]` (3 words).
- Event `wl_registry.global` (opcode 0 on the registry obj): `[reg, (size<<16)|0, name, strlen, <string words>, version]`. wl_compositor → 9 words (size 36); wl_shm → 7 words (size 28); reply = 16 words.
- Request `wl_registry.bind(name, interface, version, new_id)` (opcode 0 on the registry obj): bind wl_compositor → `[2, (40<<16)|0, 1, 14, "wl_c","ompo","sito","r\0\0\0", 4, 3]` (10 words). Reply `label=0, length=0`.

**Compositor dispatch** (after the `len<3` guard, decode `obj=MR0`, `opcode=MR1&0xFFFF`, `arg2=MR2`):
- `obj==1 && opcode==0` → sync (unchanged from gamma).
- `obj==1 && opcode==1` → get_registry (emit globals).
- `obj!=1 && opcode==0` → bind (the only client-created object that receives requests in L12 is the registry; the sync callback object is server→client only, so it never appears here).
- else → unhandled, label EPROTO.

---

## Task 1: Fixture + wiring (the failing test)

**Files:**
- Create: `src/test/sotOs-wayland-info/wayland_info.c`
- Create: `src/test/sotOs-wayland-info/Makefile.fixture`
- Create: `src/test/sotOs-wayland-info/CMakeLists.txt`
- Create: `src/test/sotOs-wayland-info/README.md`
- Modify: `src/test/CMakeLists.txt`
- Modify: `src/orch/CMakeLists.txt`
- Modify: `src/sotshell/main.c`

- [ ] **Step 1: Create `src/test/sotOs-wayland-info/wayland_info.c`** with EXACTLY this content:

```c
/*
 * sotOs L12-delta guest fixture · wl_registry globals + bind.
 *
 * Raw Linux syscalls only: socket(AF_UNIX), connect, write, read, exit.
 * connect → wl_display.get_registry → assert the wl_registry.global events
 * for wl_compositor (v4) + wl_shm (v1) byte-exact → wl_registry.bind the
 * compositor → exit. LUCAS returns the whole get_registry reply in one drain.
 */

typedef unsigned char  u8;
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

static u32 rd32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

/* Verify one wl_registry.global event at byte offset *off; advance *off.
 * Returns 0 on match, negative on any mismatch. */
static int check_global(const u8 *buf, usize *off, usize buflen,
                        u32 want_obj, u32 want_name,
                        const char *want_iface, u32 want_ilen /* incl NUL */,
                        u32 want_version)
{
    usize o = *off;
    if (o + 16 > buflen) return -1;
    u32 obj  = rd32(buf + o);
    u32 hdr  = rd32(buf + o + 4);
    u32 name = rd32(buf + o + 8);
    u32 slen = rd32(buf + o + 12);
    if (obj != want_obj)          return -2;
    if ((hdr & 0xFFFF) != 0)      return -3;   /* wl_registry.global = opcode 0 */
    if (name != want_name)        return -4;
    if (slen != want_ilen)        return -5;
    u32 padded = (slen + 3u) & ~3u;
    if (o + 16 + padded + 4 > buflen) return -6;
    for (u32 i = 0; i < want_ilen; ++i)
        if (buf[o + 16 + i] != (u8)want_iface[i]) return -7;
    u32 version = rd32(buf + o + 16 + padded);
    if (version != want_version)  return -8;
    *off = o + 16 + padded + 4;
    return 0;
}

void _start(void)
{
    static struct sockaddr_un_min sa;
    const char path[] = WAYLAND_PATH;

    sa.sun_family = AF_UNIX;
    for (usize i = 0; i < sizeof(sa.sun_path); ++i) sa.sun_path[i] = 0;
    for (usize i = 0; i < sizeof(path) && i < sizeof(sa.sun_path); ++i)
        sa.sun_path[i] = path[i];

    long fd = raw_syscall3(SYS_socket, AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) DIE_LIT("[wayland-info] socket FAIL\n");
    if (raw_syscall3(SYS_connect, fd, (long)&sa,
                     (long)(sizeof(sa.sun_family) + sizeof(path))) != 0)
        DIE_LIT("[wayland-info] connect FAIL\n");

    /* wl_display.get_registry(new_id=2): obj=1, opcode=1, size=12. */
    u32 req[3];
    req[0] = 1;
    req[1] = ((u32)12 << 16) | 1;
    req[2] = 2;
    if (raw_syscall3(SYS_write, fd, (long)req, (long)sizeof(req)) != (long)sizeof(req))
        DIE_LIT("[wayland-info] get_registry write FAIL\n");

    /* Reply = wl_registry.global(wl_compositor) + (wl_shm), 16 words / 64 B,
     * delivered in one drain. */
    static u8 buf[256];
    long r = raw_syscall3(SYS_read, fd, (long)buf, (long)sizeof(buf));
    if (r <= 0) DIE_LIT("[wayland-info] get_registry read FAIL\n");
    usize blen = (usize)r;

    usize off = 0;
    if (check_global(buf, &off, blen, 2, 1, "wl_compositor", 14, 4) != 0)
        DIE_LIT("[wayland-info] wl_compositor global FAIL\n");
    if (check_global(buf, &off, blen, 2, 2, "wl_shm", 7, 1) != 0)
        DIE_LIT("[wayland-info] wl_shm global FAIL\n");
    WRITE_LIT("[wayland-info] globals OK\n");

    /* wl_registry.bind(name=1, "wl_compositor", version=4, new_id=3) on obj=2. */
    u32 b[10];
    b[0] = 2;                       /* registry object */
    b[1] = ((u32)40 << 16) | 0;     /* size 40, opcode 0 = bind */
    b[2] = 1;                       /* name */
    b[3] = 14;                      /* interface strlen incl NUL */
    {
        u8 *sb = (u8 *)&b[4];
        const char ifc[] = "wl_compositor";   /* 13 chars + NUL = 14 */
        for (usize i = 0; i < 16; ++i)        sb[i] = 0;
        for (usize i = 0; i < sizeof(ifc); ++i) sb[i] = (u8)ifc[i];
    }
    b[8] = 4;                       /* version */
    b[9] = 3;                       /* new_id */
    if (raw_syscall3(SYS_write, fd, (long)b, (long)sizeof(b)) != (long)sizeof(b))
        DIE_LIT("[wayland-info] bind write FAIL\n");
    WRITE_LIT("[wayland-info] bind OK\n");

    (void)raw_syscall3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
```

- [ ] **Step 2: Create `src/test/sotOs-wayland-info/Makefile.fixture`** (recipe lines MUST be TAB-indented):

```make
# Host build recipe for wayland_info.bin.
# Run manually on a Linux host:
#   make -f Makefile.fixture
CC      := gcc
CFLAGS  := -Os -no-pie -fno-pie -nostdlib -static -fno-stack-protector \
           -ffreestanding -fno-builtin -Wl,--build-id=none

wayland_info.bin: wayland_info.c
	$(CC) $(CFLAGS) -o $@ $<
	strip $@
	@echo "built $@ ($$(stat -c%s $@) bytes)"

.PHONY: clean
clean:
	rm -f wayland_info.bin
```

- [ ] **Step 3: Create `src/test/sotOs-wayland-info/CMakeLists.txt`:**

```cmake
# sotOs-wayland-info guest fixture (L12-delta).
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(WAYLAND_INFO_BIN "${CMAKE_CURRENT_SOURCE_DIR}/wayland_info.bin"
    CACHE FILEPATH "Pre-built sotOs-wayland-info guest binary" FORCE)
if(NOT EXISTS "${WAYLAND_INFO_BIN}")
    message(WARNING "sotOs-wayland-info: ${WAYLAND_INFO_BIN} missing; run 'make -f Makefile.fixture'")
endif()
```

- [ ] **Step 4: Create `src/test/sotOs-wayland-info/README.md`:**

```markdown
# sotOs-wayland-info

L12-delta raw-syscall fixture for `wl_registry` global enumeration + bind.

It connects to `/run/user/1000/wayland-0`, sends `wl_display.get_registry`,
asserts the reply is a byte-exact `wl_registry.global` for `wl_compositor`
(name 1, version 4) followed by one for `wl_shm` (name 2, version 1), then sends
`wl_registry.bind` for `wl_compositor` and asserts the write succeeded.

Rebuild with:

```sh
make -f Makefile.fixture
```
```

- [ ] **Step 5: Build the fixture binary**

Run: `make -C src/test/sotOs-wayland-info -f Makefile.fixture`
Expected: `built wayland_info.bin (NNNN bytes)`; the file exists.

- [ ] **Step 6: Register the subdirectory** — in `src/test/CMakeLists.txt`, immediately after the existing `add_subdirectory(sotOs-wayland-sync)` line, add:

```cmake
add_subdirectory(sotOs-wayland-info)
```

- [ ] **Step 7: Bundle the bin** — in `src/orch/CMakeLists.txt`, in the `ORCH_CHILD_BINS` list, immediately after the `"${WAYLAND_SYNC_BIN}"` line, add:

```cmake
    # L12-delta · wl_registry globals + bind fixture.
    "${WAYLAND_INFO_BIN}"
```

And in the `MakeCPIO(... DEPENDS ...)` block, immediately after the `"${WAYLAND_SYNC_BIN}"` line there, add:

```cmake
            "${WAYLAND_INFO_BIN}"
```

- [ ] **Step 8: Add the shell command** — in `src/sotshell/main.c`, immediately after the `cmd_wayland_sync` function, add:

```c
/* cmd_wayland_info · L12-delta · spawn wl_registry globals + bind fixture. */
static int cmd_wayland_info(seL4_CPtr orch_ep)
{
    static orch_spawn_msg_t wi_msg;
    memset(&wi_msg, 0, sizeof(wi_msg));
    const char *wi_argv[] = { "wayland_info" };
    strlcpy(wi_msg.binname, "wayland_info.bin", ORCH_SPAWN_BINNAME_BYTES);
    wi_msg.argc         = 1;
    wi_msg.profile      = 0;
    wi_msg.initial_tier = 0;
    wi_msg.trusted      = 1;
    wi_msg.pledge       = (uint64_t)-1;  /* PLEDGE_ALL */
    size_t l = strlen(wi_argv[0]) + 1;
    memcpy(wi_msg.argv_pool, wi_argv[0], l);
    size_t nw = sizeof(wi_msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&wi_msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t info =
        seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
    seL4_MessageInfo_t reply = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(reply);
    if (rc != 0) {
        printf("[wayland-info] spawn failed · rc=%lu\n", (unsigned long)rc);
    } else {
        printf("[wayland-info] spawn OK · wl_registry probe in flight\n");
    }
    return 0;
}
```

In `run_command`, immediately after the `wayland-sync` dispatch block, add:

```c
    if (strcmp(cmd, "wayland-info") == 0) {
        return cmd_wayland_info(orch_ep);
    }
```

In the scripted-demo array in `main()`, immediately after the `"wayland-sync",` entry, add:

```c
        "wayland-info",                         /* L12-delta · wl_registry globals + bind */
```

- [ ] **Step 9: Commit (controller will run the integrated build + RED boot)**

```bash
git add -f src/test/sotOs-wayland-info/wayland_info.bin
git add src/test/sotOs-wayland-info/ src/test/CMakeLists.txt src/orch/CMakeLists.txt src/sotshell/main.c
git commit -m "test(wayland): L12-delta wl_registry globals + bind fixture + wiring (red)"
```

**RED expectation (controller boot):** the fixture connects, then `get_registry` `write()` returns `-EPROTO` (the gamma compositor treats `obj=1,opcode=1` as unhandled → 0-word reply → gamma LUCAS maps to `-EPROTO`), so the fixture dies at `[wayland-info] get_registry write FAIL`. No `globals OK`. Tasks 2-3 make it green.

---

## Task 2: Compositor — get_registry + bind + label-status

**Files:**
- Modify: `src/wayland-compositor/main.c`

- [ ] **Step 1: Add the globals table + emit helper**

In `src/wayland-compositor/main.c`, immediately after the `#define SEL4UTILS_INITIAL_EP_SLOT 1` line (and before `int main(...)`), add:

```c
/* L12-delta · advertised registry globals (name / interface / len-incl-NUL / version). */
struct wl_global { uint32_t name; const char *iface; uint32_t ifacelen; uint32_t version; };
static const struct wl_global GLOBALS[] = {
    { 1, "wl_compositor", 14, 4 },
    { 2, "wl_shm",         7, 1 },
};
#define N_GLOBALS (sizeof(GLOBALS) / sizeof(GLOBALS[0]))

/* Emit one wl_registry.global(name, interface, version) event into the reply
 * message registers starting at word index `mr`; return the next free index.
 * One 32-bit wire word per MR; the interface string is NUL-terminated and
 * zero-padded to a 4-byte boundary. */
static size_t emit_global(size_t mr, uint32_t registry, const struct wl_global *g)
{
    uint32_t slen   = g->ifacelen;             /* string length incl NUL */
    uint32_t padded = (slen + 3u) & ~3u;
    uint32_t nstr   = padded / 4;
    uint32_t words  = 2 + 1 + 1 + nstr + 1;    /* hdr + name + strlen + string + version */
    uint32_t size   = words * 4;
    seL4_SetMR(mr + 0, (seL4_Word)registry);
    seL4_SetMR(mr + 1, ((seL4_Word)size << 16) | 0);   /* opcode 0 = wl_registry.global */
    seL4_SetMR(mr + 2, (seL4_Word)g->name);
    seL4_SetMR(mr + 3, (seL4_Word)slen);
    for (uint32_t w = 0; w < nstr; ++w) {
        uint32_t word = 0;
        for (uint32_t bi = 0; bi < 4; ++bi) {
            uint32_t idx = w * 4 + bi;
            uint8_t  c   = (idx < slen) ? (uint8_t)g->iface[idx] : 0;
            word |= (uint32_t)c << (8 * bi);
        }
        seL4_SetMR(mr + 4 + w, (seL4_Word)word);
    }
    seL4_SetMR(mr + 4 + nstr, (seL4_Word)g->version);
    return mr + words;
}
```

- [ ] **Step 2: Replace the entire `while (1) { ... }` loop body** (the gamma version that handles only sync) with EXACTLY this:

```c
    uint32_t serial = 0;   /* monotonic · wl_callback.done serial source */

    while (1) {
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, NULL);
        seL4_Word len = seL4_MessageInfo_get_length(info);

        if (len < 3) {
            printf("[wl-compositor] short frame len=%lu · status EPROTO\n",
                   (unsigned long)len);
            seL4_Reply(seL4_MessageInfo_new(71, 0, 0, 0));   /* EPROTO */
            continue;
        }

        uint32_t obj    = (uint32_t)seL4_GetMR(0);
        uint32_t hdr1   = (uint32_t)seL4_GetMR(1);
        uint16_t opcode = (uint16_t)(hdr1 & 0xFFFF);
        uint16_t size   = (uint16_t)(hdr1 >> 16);
        uint32_t arg2   = (uint32_t)seL4_GetMR(2);   /* sync/get_registry: new_id · bind: name */

        if (obj == 1 && opcode == 0) {        /* wl_display.sync(new_id) */
            uint32_t s = ++serial;
            seL4_SetMR(0, (seL4_Word)arg2);                /* wl_callback.done on new_id */
            seL4_SetMR(1, ((seL4_Word)12 << 16) | 0);
            seL4_SetMR(2, (seL4_Word)s);
            seL4_SetMR(3, (seL4_Word)1);                   /* wl_display.delete_id(new_id) */
            seL4_SetMR(4, ((seL4_Word)12 << 16) | 1);
            seL4_SetMR(5, (seL4_Word)arg2);
            printf("[wl-compositor] sync obj=%u new_id=%u · done serial=%u + delete_id\n",
                   obj, arg2, s);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 6));
            continue;
        }

        if (obj == 1 && opcode == 1) {        /* wl_display.get_registry(new_id) */
            uint32_t registry = arg2;
            size_t mr = 0;
            for (size_t i = 0; i < N_GLOBALS; ++i)
                mr = emit_global(mr, registry, &GLOBALS[i]);
            printf("[wl-compositor] get_registry registry=%u · %u globals, %zu words\n",
                   registry, (unsigned)N_GLOBALS, mr);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, mr));
            continue;
        }

        if (obj != 1 && opcode == 0) {        /* wl_registry.bind(name, iface, version, new_id) */
            uint32_t name = arg2;             /* MR2 */
            if (len < 4) {
                printf("[wl-compositor] bind short frame len=%lu · status EPROTO\n",
                       (unsigned long)len);
                seL4_Reply(seL4_MessageInfo_new(71, 0, 0, 0));
                continue;
            }
            uint32_t slen = (uint32_t)seL4_GetMR(3);
            uint32_t nstr = ((slen + 3u) & ~3u) / 4;
            if (slen > 64 || len < (seL4_Word)(4 + nstr + 2)) {
                printf("[wl-compositor] bind name=%u bad iface len=%u (frame %lu words) · status EINVAL\n",
                       name, slen, (unsigned long)len);
                seL4_Reply(seL4_MessageInfo_new(22, 0, 0, 0));   /* EINVAL */
                continue;
            }
            uint32_t version = (uint32_t)seL4_GetMR(4 + nstr);
            uint32_t bound   = (uint32_t)seL4_GetMR(4 + nstr + 1);
            const struct wl_global *g = 0;
            for (size_t i = 0; i < N_GLOBALS; ++i)
                if (GLOBALS[i].name == name) g = &GLOBALS[i];
            if (!g) {
                printf("[wl-compositor] bind name=%u UNKNOWN · status EINVAL\n", name);
                seL4_Reply(seL4_MessageInfo_new(22, 0, 0, 0));   /* EINVAL */
                continue;
            }
            printf("[wl-compositor] bind name=%u interface=%s version=%u new_id=%u\n",
                   name, g->iface, version, bound);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));        /* ack · no events */
            continue;
        }

        printf("[wl-compositor] unhandled obj=%u op=%u size=%u · status EPROTO\n",
               obj, opcode, size);
        seL4_Reply(seL4_MessageInfo_new(71, 0, 0, 0));   /* EPROTO */
    }
```

(Note: the sync branch is byte-identical to gamma except the local is named `arg2` instead of `new_id`. The short-frame and unhandled replies now carry label `EPROTO` instead of a bare 0-length reply — this is the label-as-status migration.)

- [ ] **Step 3: Verify it compiles in isolation is not possible (whole-image build); the controller builds at the GREEN gate. Commit:**

```bash
git add src/wayland-compositor/main.c
git commit -m "feat(wayland): L12-delta compositor get_registry + bind + label-status

Add a static globals table (wl_compositor v4, wl_shm v1) + emit_global; handle
wl_display.get_registry (pack all wl_registry.global events into one reply) and
wl_registry.bind (parse name/interface/version/new_id, validate, log, ack with no
events). Migrate every reply to label-as-status (0=OK, EPROTO/EINVAL on error) so
bind's legitimate no-event reply is success, not the gamma 0-words=-EPROTO error.
sync is unchanged. Bound object is not persisted (no requests on it until L13)."
```

---

## Task 3: LUCAS — wl_rx grow + forward label-status

**Files:**
- Modify: `src/lucas/state.h`
- Modify: `src/lucas/handlers_net.c`

- [ ] **Step 1: Grow `wl_rx`** — in `src/lucas/state.h`, change the `wl_rx` field:

Find:
```c
    uint8_t            wl_rx[64];
```
Replace with:
```c
    uint8_t            wl_rx[256];   /* L12-delta · holds the multi-event get_registry reply */
```

(`wl_rx_len`/`wl_rx_cursor` stay `uint16_t` — 256 fits.)

- [ ] **Step 2: Raise the word cap** — in `src/lucas/handlers_net.c`, change:

Find:
```c
#define LUCAS_WL_MAX_WORDS  16   /* L12-gamma · per-frame MR word cap (== wl_rx/4) */
```
Replace with:
```c
#define LUCAS_WL_MAX_WORDS  64   /* L12-delta · per-frame MR word cap (== wl_rx/4 = 256/4) */
```

- [ ] **Step 3: Switch `forward` to label-as-status** — in `src/lucas/handlers_net.c`, inside `lucas_wayland_forward`, find this block:

```c
    size_t rwords = (size_t)seL4_MessageInfo_get_length(reply);

    if (rwords == 0) {
        printf("[wayland] pid=%d write fd=%lu · compositor empty reply -> -EPROTO\n",
               st->fake_pid, (unsigned long)fd);
        return -(int64_t)71;   /* EPROTO · gamma only understands sync */
    }
    if (rwords * 4 > sizeof(st->fds[fd].wl_rx))
```

Replace it with:

```c
    seL4_Word status = seL4_MessageInfo_get_label(reply);
    if (status != 0) {
        printf("[wayland] pid=%d write fd=%lu · compositor status=%lu -> error\n",
               st->fake_pid, (unsigned long)fd, (unsigned long)status);
        return -(int64_t)status;   /* L12-delta · label carries the errno */
    }
    size_t rwords = (size_t)seL4_MessageInfo_get_length(reply);
    if (rwords * 4 > sizeof(st->fds[fd].wl_rx))
```

(Now a handled request with zero event words — e.g. `bind` — buffers 0 bytes and the write succeeds; the following `read()` returns 0 / EOF.)

- [ ] **Step 4: Commit**

```bash
git add src/lucas/state.h src/lucas/handlers_net.c
git commit -m "feat(wayland): L12-delta LUCAS wl_rx 256 + forward label-status

Grow wl_rx 64->256 and LUCAS_WL_MAX_WORDS 16->64 to hold the multi-event
get_registry reply. lucas_wayland_forward now reads the reply's MessageInfo label
as the status (nonzero -> -errno) instead of treating a 0-word reply as -EPROTO,
so a handled no-event request (bind) succeeds and the following read returns EOF."
```

---

## Task 4: GREEN boot + regression verification (controller)

**Files:** none (verification only)

- [ ] **Step 1: Fresh build**

Run: `rm -f build/images/sotfs.img && just build`
Expected: build succeeds.

- [ ] **Step 2: Boot headless**

Run: `just run-headless 90 /tmp/l12-delta.log`

- [ ] **Step 3: Confirm GREEN (byte-mode grep — a UTF-8 locale + a truncated multibyte char from trace/banner interleave makes plain grep silently empty)**

Run:
```bash
LC_ALL=C grep -anE "wayland-info|wl-compositor\] (get_registry|bind)" /tmp/l12-delta.log
```
Expected (in order):
- `[wayland-info] spawn OK`
- `[wl-compositor] get_registry registry=2 · 2 globals, 16 words`
- `[wayland-info] globals OK`
- `[wl-compositor] bind name=1 interface=wl_compositor version=4 new_id=3`
- `[wayland-info] bind OK`

Reaching `globals OK` proves the two `wl_registry.global` events were byte-exact (name, interface string, version); `bind OK` proves the label-status no-event reply path.

- [ ] **Step 4: Confirm no gamma regression**

Run:
```bash
LC_ALL=C grep -anE "wayland-sync\] callback done OK|wl-compositor\] sync" /tmp/l12-delta.log
```
Expected: the L12-gamma sync gate still passes (`[wayland-sync] callback done OK`) — the label-status migration must not regress sync.

- [ ] **Step 5: Confirm no sotNet regression + clean shutdown**

Run:
```bash
LC_ALL=C grep -anE "tls-probe\] (handshake|app-data) OK" /tmp/l12-delta.log
LC_ALL=C grep -acE "rootserver.*fault|root-task.*fault|Unhandled" /tmp/l12-delta.log
LC_ALL=C grep -anE "POWEROFF" /tmp/l12-delta.log | tail -1
```
Expected: TLS `handshake OK` + `app-data OK`; narrow root-fault gate `0`; a `POWEROFF` line. Guest VMFault count rides the normal ~18-22 band (deception fixtures) — judge by regression-delta vs the v0.56.0 parent, not absolute zero.

---

## Self-Review

**Spec coverage:**
- Decision 8 (reply status = IPC label) → Task 2 Step 2 (compositor sets label 0 / EPROTO / EINVAL) + Task 3 Step 3 (LUCAS reads label).
- Decision 9 (one buffered multi-event reply, wl_rx 64→256, MAX_WORDS 16→64) → Task 2 Step 2 (get_registry packs all globals) + Task 3 Steps 1-2.
- get_registry + global events (wl_compositor v4, wl_shm v1) → Task 2 Steps 1-2; fixture asserts byte-exact → Task 1 Step 1.
- bind (parse string, validate name, log, ack; object not persisted) → Task 2 Step 2.
- Error handling: short/unhandled → EPROTO; unknown bind name → EINVAL; malformed bind frame → EPROTO/EINVAL; forward len%4/oversize → EINVAL (pre-existing in forward, unchanged) → Task 2 Step 2.
- Dedicated byte-exact fixture + scripted demo → Task 1.
- Gate (globals OK, bind OK, compositor logs, gamma sync intact, TLS, root-faults 0, POWEROFF) → Task 4.

**Placeholder scan:** No TBD/TODO. Every code step shows complete code; every run step shows the command and expected output. The only `NNNN` is the variable fixture byte size in expected build output.

**Type consistency:** `emit_global(size_t mr, uint32_t registry, const struct wl_global *g)` returns the next word index and is called consistently in Task 2 Step 2. `check_global(...)` signature matches its two call sites in Task 1 Step 1. `GLOBALS`/`N_GLOBALS`/`struct wl_global` defined (Task 2 Step 1) before use (Task 2 Step 2). `LUCAS_WL_MAX_WORDS` (Task 3 Step 2) and `wl_rx[256]` (Task 3 Step 1) agree (256/4 = 64). The wire layout (`(size<<16)|opcode`, string `[len][bytes pad]`) is identical in the compositor emit, the fixture parser, and the bind request builder. `WAYLAND_INFO_BIN` matches between the fixture CMakeLists (Task 1 Step 3) and the orch bundling (Task 1 Step 7).
