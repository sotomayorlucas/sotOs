# N1a · δ-2 connected-TCP data path + Tier-0e egress carve-out + cable proof — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A designated **Tier-0e** sandbox makes a REAL outbound TCP connection that leaves the VM, sends an HTTP GET, and reads the real response (proven by a pcap).

**Architecture:** Two pieces. (1) **δ-2**: the TCP handshake already reaches `ESTABLISHED` and `tcp_data.c` already has `tcp_send_data`/`tcp_data_on_segment`, but `connect()` never stored the `tcp_conn*` on the fd — so wire the conn to the fd and route `write()/read()` on a connected-TCP socket to those primitives. (2) **Tier-0e carve-out**: a new functor (`is_egress`) exempts a sandbox from the deception auto-promote so its traffic targets the real wire while every other sotbox stays deception. N1a uses a literal target IP (no DNS/TLS yet — those are N1b/N1c).

**Tech Stack:** C, sotNet TCP (`tcp_active_open`/`tcp_send_data`/`tcp_data_on_segment`/`sotnet_poll`), seL4, QEMU `-netdev user` SLIRP NAT + `-object filter-dump` pcap, raw-syscall freestanding guest fixture.

**Branch:** `sotnet-egress-n1` (off main @ `v0.57.0`). Spec: `docs/superpowers/specs/2026-05-30-sotnet-egress-n1-design.md`.

> **Environmental dependency:** verification (Task 5) requires the HOST running QEMU to have working internet + the SLIRP NAT to forward outbound. If the egress connect times out, check host connectivity / `-netdev user` before assuming a code bug.

---

## File Structure

| File | Change | Responsibility |
|------|--------|----------------|
| `include/lucas/functor.h` | Modify | Add `is_egress` field, `FUNCTOR_TIER_EGRESS`, `LUCAS_F_0E` decl. |
| `src/lucas/functor.c` | Modify | Define `LUCAS_F_0E`; map tier 3 → F_0E. |
| `src/lucas/state.h` | Modify | `lucas_fd_t` gains `struct tcp_conn *tcp_conn`. |
| `src/lucas/handlers_net.c` | Modify | `lucas_is_egress` helper; connect carve-out + conn-store; `lucas_tcp_send`/`lucas_tcp_recv`/`lucas_socket_close_conn`; alloc reset. |
| `src/lucas/handlers_fs.c` | Modify | `LUCAS_FD_SOCKET` write/read route connected-TCP fds to the helpers; close releases the conn. |
| `src/test/sotOs-egress-probe/egress_probe.c` | Create | Raw-syscall fixture: connect literal IP:80, GET, read, print first response line. |
| `src/test/sotOs-egress-probe/{Makefile.fixture,CMakeLists.txt,README.md}` | Create | Fixture build glue. |
| `src/test/CMakeLists.txt` | Modify | `add_subdirectory(sotOs-egress-probe)`. |
| `src/orch/CMakeLists.txt` | Modify | Bundle `${EGRESS_PROBE_BIN}`. |
| `src/sotshell/main.c` | Modify | `cmd_egress_probe` (Tier-0e + trusted) + dispatch + demo entry. |
| `justfile` | Modify | `run-egress` recipe with `-object filter-dump` pcap. |

---

## Task 1: Functor Tier-0e

**Files:** `include/lucas/functor.h`, `src/lucas/functor.c`

- [ ] **Step 1: Add the field + tier id + decl** — in `include/lucas/functor.h`:

In the `lucas_functor_tier_t` enum (currently `FUNCTOR_TIER_0/1/2 = 0/1/2`), add after `FUNCTOR_TIER_2 = 2,`:
```c
    FUNCTOR_TIER_EGRESS = 3,   /* Tier-0e · pass-through + authorised REAL egress */
```
In `typedef struct lucas_functor { ... }`, immediately after the `bool is_shadow;` line, add:
```c
    bool                  is_egress;   /* N1 · true for F_0e · this sandbox reaches the REAL wire */
```
After `extern const lucas_functor_t LUCAS_F_2;`, add:
```c
extern const lucas_functor_t LUCAS_F_0E;
```

- [ ] **Step 2: Define F_0E + map the tier** — in `src/lucas/functor.c`:

The existing `LUCAS_F_0/1/2` use designated initializers; `is_egress` is zero-initialized (false) in them, so they need no change. Immediately after the `LUCAS_F_2` definition, add:
```c
const lucas_functor_t LUCAS_F_0E = {
    .name      = "F_0e",
    .tier      = FUNCTOR_TIER_EGRESS,
    .is_ghost  = false,
    .is_shadow = false,
    .is_egress = true,
};
```
In `lucas_functor_for_tier`, add a case before `default:`:
```c
        case FUNCTOR_TIER_EGRESS: return &LUCAS_F_0E;
```

- [ ] **Step 3: Commit**
```bash
git add include/lucas/functor.h src/lucas/functor.c
git commit -m "feat(sotnet): N1 functor Tier-0e (is_egress) for authorised real egress"
```

Note: `sotbox_init` (spawn.c:458) sets `st->functor = lucas_functor_for_tier(initial_tier)` directly, so spawning with `initial_tier=3` yields F_0E even when `trusted=1`. The `lucas_set_tier` trusted-pin (`functor.c:44`) only blocks *later* promotion. The sentinel's `target > st->tier` (sentinel.c:60) never fires for tier 3 (max target is 2) — so a Tier-0e sandbox cannot be auto-promoted into deception. No code compares raw `st->tier == 2`/`>= 2` for shadow behavior (interception keys on `is_shadow`), so tier 3 is safe.

---

## Task 2: δ-2 data path + carve-out in `handlers_net.c` + `state.h`

**Files:** `src/lucas/state.h`, `src/lucas/handlers_net.c`

- [ ] **Step 1: Add the `tcp_conn` field to `lucas_fd_t`** — in `src/lucas/state.h`:

Near the top, beside the existing `struct lucas_pipe;` forward declaration, add:
```c
struct tcp_conn;
```
In `typedef struct lucas_fd { ... }`, immediately after the `connect_peer_port_be;` field (the last γ-3-γ-2b field), add:
```c
    /* N1 · δ-2 · the real TCP connection bound to this fd by connect() once it
     * reaches ESTABLISHED.  NULL unless a real (non-phantom) TCP connect
     * succeeded; write()/read() then drive tcp_send_data / conn->rx_buf. */
    struct tcp_conn   *tcp_conn;
```

- [ ] **Step 2: Reset it at fd alloc** — in `src/lucas/handlers_net.c`, in `alloc_sotnet_fd`, immediately after the `st->fds[i].connect_peer_port_be  = 0;` line, add:
```c
            st->fds[i].tcp_conn = NULL;             /* N1 · δ-2 */
```

- [ ] **Step 3: Add the `lucas_is_egress` helper** — in `src/lucas/handlers_net.c`, immediately after the `lucas_socket_type` static inline helper (near line 112), add:
```c
/* N1 · Tier-0e · true when this sandbox is authorised for REAL wire egress. */
static inline bool lucas_is_egress(const lucas_state_t *st) {
    return st && st->functor && st->functor->is_egress;
}
```

- [ ] **Step 4: Carve out the connect auto-promote** — in `lucas_sys_connect`, find the `N-CONNECT-AUTO-T2` block:
```c
    {
        bool non_local = (a != 127) && !(a == 10 && b == 0 && c == 2);
        if (non_local && st->functor && !st->functor->is_shadow) {
            extern void lucas_set_tier(struct lucas_state *st, int tier);
            printf("[connect] pid=%d → non-local %u.%u.%u.%u · auto-promote Tier→2 (phantom redirect)\n",
                   st->fake_pid, a, b, c, d);
            lucas_set_tier(st, 2);
        }
    }
```
Replace it with (adds the Tier-0e exemption + audit log; the `else if` keeps the existing behavior for non-egress):
```c
    {
        bool non_local = (a != 127) && !(a == 10 && b == 0 && c == 2);
        if (non_local && lucas_is_egress(st)) {
            /* N1 · Tier-0e · authorised for REAL egress · do NOT promote to the
             * phantom Tier-2 · fall through to the real tcp_active_open below. */
            printf("[egress] pid=%d → REAL connect %u.%u.%u.%u:%u (Tier-0e · wire)\n",
                   st->fake_pid, a, b, c, d, port_host);
        } else if (non_local && st->functor && !st->functor->is_shadow) {
            extern void lucas_set_tier(struct lucas_state *st, int tier);
            printf("[connect] pid=%d → non-local %u.%u.%u.%u · auto-promote Tier→2 (phantom redirect)\n",
                   st->fake_pid, a, b, c, d);
            lucas_set_tier(st, 2);
        }
    }
```
(The phantom fast-path below — `if (st->functor && st->functor->is_shadow)` — is naturally skipped for a Tier-0e sandbox since it is not shadow; no change needed there.)

- [ ] **Step 5: Store the conn on the fd at ESTABLISHED** — in `lucas_sys_connect`'s synchronous poll loop, find:
```c
        if (conn->state == TCP_STATE_ESTABLISHED) {
            printf("[connect] pid=%d → %u.%u.%u.%u:%u ESTABLISHED\n",
                   st->fake_pid, a, b, c, d, port_host);
            return 0;
        }
```
Replace with:
```c
        if (conn->state == TCP_STATE_ESTABLISHED) {
            st->fds[fd].tcp_conn = conn;   /* N1 · δ-2 · bind conn to fd for write/read */
            printf("[connect] pid=%d → %u.%u.%u.%u:%u ESTABLISHED · fd=%lu bound\n",
                   st->fake_pid, a, b, c, d, port_host, (unsigned long)fd);
            return 0;
        }
```

- [ ] **Step 6: Add the connected-TCP send/recv/close helpers** — in `src/lucas/handlers_net.c`, immediately after the closing `}` of `lucas_sys_connect`, add:
```c
/* ------------------------------------------------------------------ */
/* N1 · δ-2 · connected-TCP data path.  write()/read() on a socket fd  */
/* bound to a real tcp_conn (Tier-0e egress) drive the existing        */
/* tcp_send_data() / conn->rx_buf primitives in src/sotnet/tcp_data.c. */
/* ------------------------------------------------------------------ */
int64_t lucas_tcp_send(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t len)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET
        || st->fds[fd].tcp_conn == NULL)
        return -(int64_t)LX_EBADF;
    struct tcp_conn *conn = st->fds[fd].tcp_conn;
    if (conn->state != TCP_STATE_ESTABLISHED)
        return -(int64_t)107;   /* ENOTCONN */
    if (len == 0) return 0;

    static uint8_t txb[TCP_TX_BUF_SIZE];
    size_t n = (len < TCP_TX_BUF_SIZE) ? (size_t)len : TCP_TX_BUF_SIZE;
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, txb, n) != 0)
        return -(int64_t)LX_EFAULT;

    int sent = tcp_send_data(conn, txb, n);
    if (sent < 0) return -(int64_t)5;   /* EIO */

    /* Drive the stack so the peer's ACK of our data is processed. */
    for (int i = 0; i < 200; ++i) { (void)sotnet_poll(); tcp_timer_tick(); }
    printf("[egress] pid=%d write fd=%lu · sent %d bytes on the wire\n",
           st->fake_pid, (unsigned long)fd, sent);
    return (int64_t)sent;
}

int64_t lucas_tcp_recv(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t count)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET
        || st->fds[fd].tcp_conn == NULL)
        return -(int64_t)LX_EBADF;
    struct tcp_conn *conn = st->fds[fd].tcp_conn;

    /* Drain any already-buffered segment first; else spin RX until a data
     * segment lands, the peer closes, or the budget is exhausted.  Pure RX
     * poll · tick sparsely (every 4096) so our retransmit timer is paced. */
    if (conn->rx_len == 0) {
        for (int i = 0; i < 2000000; ++i) {
            (void)sotnet_poll();
            if ((i & 0xFFF) == 0) tcp_timer_tick();
            if (conn->rx_len > 0) break;
            if (conn->state != TCP_STATE_ESTABLISHED &&
                conn->state != TCP_STATE_CLOSE_WAIT) break;   /* peer done */
        }
    }
    if (conn->rx_len == 0)
        return 0;   /* EOF · no data (peer closed or budget exhausted) */

    size_t n = (count < conn->rx_len) ? (size_t)count : conn->rx_len;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, conn->rx_buf, n) != 0)
        return -(int64_t)LX_EFAULT;
    /* Consume n bytes from the single-segment rx_buf; keep any remainder so a
     * short read() doesn't lose the rest of the segment (rx_buf is overwritten
     * only when the next in-order segment arrives, which we only poll for when
     * rx_len == 0). */
    if (n < conn->rx_len) {
        memmove(conn->rx_buf, conn->rx_buf + n, conn->rx_len - n);
        conn->rx_len -= n;
    } else {
        conn->rx_len = 0;
    }
    printf("[egress] pid=%d read fd=%lu · got %zu bytes from the wire\n",
           st->fake_pid, (unsigned long)fd, n);
    return (int64_t)n;
}

void lucas_socket_close_conn(lucas_state_t *st, uint64_t fd)
{
    if (fd >= LUCAS_MAX_FDS) return;
    if (st->fds[fd].tcp_conn) {
        tcp_close(st->fds[fd].tcp_conn);
        st->fds[fd].tcp_conn = NULL;
    }
}
```
(`TCP_TX_BUF_SIZE`, `TCP_STATE_*`, `tcp_send_data`, `tcp_close`, `sotnet_poll`, `tcp_timer_tick` are all declared via the `<sotnet/tcp_conn.h>`/`<sotnet/sotnet.h>` includes already present at the top of `handlers_net.c`. `memcpy`/`memmove`/`printf` are already used in this file.)

- [ ] **Step 7: Verify it compiles is not possible standalone — commit** (the controller builds at the GREEN gate):
```bash
git add src/lucas/state.h src/lucas/handlers_net.c
git commit -m "feat(sotnet): N1 δ-2 connected-TCP send/recv + Tier-0e connect carve-out

connect() binds the tcp_conn to the fd on ESTABLISHED (the δ-2 fd↔conn linkage
TODO at handlers_net.c:302) and exempts a Tier-0e sandbox from the non-local
auto-promote so it takes the real tcp_active_open path. lucas_tcp_send/recv wire
write()/read() on a connected-TCP fd to the existing tcp_send_data / conn->rx_buf
primitives; lucas_socket_close_conn releases the conn on close."
```

---

## Task 3: route `write()`/`read()`/`close()` to the connected-TCP path

**Files:** `src/lucas/handlers_fs.c`

- [ ] **Step 1: Forward-declare the helpers** — in `src/lucas/handlers_fs.c`, beside the existing L12-gamma wayland forward declarations (just before `lucas_sys_write`), add:
```c
/* N1 · δ-2 · connected-TCP data path (defined in handlers_net.c). */
int64_t lucas_tcp_send(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t len);
int64_t lucas_tcp_recv(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t count);
void    lucas_socket_close_conn(lucas_state_t *st, uint64_t fd);
```

- [ ] **Step 2: write() socket case** — in `lucas_sys_write`, find the `case LUCAS_FD_SOCKET:` (the L12 wayland one):
```c
        case LUCAS_FD_SOCKET:
            if (e->wayland_connected) {
                ret = lucas_wayland_forward(st, fd, buf_vaddr, count);
                break;
            }
            return -(int64_t)LX_EBADF;
```
Replace with:
```c
        case LUCAS_FD_SOCKET:
            if (e->wayland_connected) {
                ret = lucas_wayland_forward(st, fd, buf_vaddr, count);
                break;
            }
            if (e->tcp_conn != NULL) {       /* N1 · δ-2 · real connected TCP */
                ret = lucas_tcp_send(st, fd, buf_vaddr, count);
                break;
            }
            return -(int64_t)LX_EBADF;
```

- [ ] **Step 3: read() socket case** — in `lucas_sys_read`, find:
```c
        case LUCAS_FD_SOCKET:
            if (e->wayland_connected) {
                rc = lucas_wayland_drain(st, fd, buf_vaddr, count);
                goto out;
            }
            rc = -(int64_t)LX_EBADF;
            goto out;
```
Replace with:
```c
        case LUCAS_FD_SOCKET:
            if (e->wayland_connected) {
                rc = lucas_wayland_drain(st, fd, buf_vaddr, count);
                goto out;
            }
            if (e->tcp_conn != NULL) {       /* N1 · δ-2 · real connected TCP */
                rc = lucas_tcp_recv(st, fd, buf_vaddr, count);
                goto out;
            }
            rc = -(int64_t)LX_EBADF;
            goto out;
```

- [ ] **Step 4: close() releases the conn** — in `lucas_sys_close`, find the `LUCAS_FD_SOCKET` case:
```c
        case LUCAS_FD_SOCKET:
            /* sotNet-α stub: no real resource to release yet. */
            e->kind  = LUCAS_FD_INVALID;
            e->flags = 0;
            /* OBSD-ε OMALLOC · junk on free. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
```
Replace with:
```c
        case LUCAS_FD_SOCKET:
            lucas_socket_close_conn(st, fd);   /* N1 · δ-2 · release the real TCP conn */
            e->kind  = LUCAS_FD_INVALID;
            e->flags = 0;
            /* OBSD-ε OMALLOC · junk on free. */
            memset(&st->fds[fd], 0, sizeof(lucas_fd_t));
            return 0;
```

- [ ] **Step 5: Commit**
```bash
git add src/lucas/handlers_fs.c
git commit -m "feat(sotnet): N1 route write/read/close on a connected-TCP fd to the δ-2 path

The LUCAS_FD_SOCKET cases in lucas_sys_write/read now route a fd with tcp_conn!=NULL
to lucas_tcp_send/recv (distinct from the wayland_connected sub-case); close releases
the conn via lucas_socket_close_conn. Non-wayland, non-TCP sockets keep -EBADF."
```

---

## Task 4: the egress-probe fixture + build + shell + pcap recipe

**Files:** `src/test/sotOs-egress-probe/{egress_probe.c,Makefile.fixture,CMakeLists.txt,README.md}`, `src/test/CMakeLists.txt`, `src/orch/CMakeLists.txt`, `src/sotshell/main.c`, `justfile`

- [ ] **Step 1: Create `src/test/sotOs-egress-probe/egress_probe.c`:**
```c
/*
 * sotOs N1a egress-probe · plain HTTP GET to a literal IP, proving REAL wire
 * egress from a Tier-0e sandbox. Raw Linux syscalls only: socket(AF_INET),
 * connect(sockaddr_in), write, read, close, exit. No DNS/TLS (those are N1b/N1c).
 * Target: 1.1.1.1:80 (stable anycast; returns an HTTP 301). The first response
 * line printed to the serial + the pcap are the real-egress proof.
 */

typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  usize;

#define SYS_read    0
#define SYS_write   1
#define SYS_close   3
#define SYS_socket  41
#define SYS_connect 42
#define SYS_exit    60

#define AF_INET     2
#define SOCK_STREAM 1

#define DST_A 1
#define DST_B 1
#define DST_C 1
#define DST_D 1
#define DST_PORT 80

struct sockaddr_in_min {
    u16           sin_family;
    u16           sin_port;     /* network byte order */
    u32           sin_addr;     /* network byte order */
    unsigned char pad[8];
};

static long sc3(long nr, long a, long b, long c)
{
    long r;
    __asm__ volatile("syscall" : "=a"(r)
                     : "a"(nr), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return r;
}
static void wl(const char *s, usize n) { (void)sc3(SYS_write, 1, (long)s, (long)n); }
static void die(const char *s, usize n) { wl(s, n); (void)sc3(SYS_exit, 1, 0, 0); for (;;) {} }
#define WL(s)  wl((s), sizeof(s) - 1)
#define DIE(s) die((s), sizeof(s) - 1)

static u16 htons16(u16 v) { return (u16)((v << 8) | (v >> 8)); }

void _start(void)
{
    long fd = sc3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) DIE("[egress-probe] socket FAIL\n");

    struct sockaddr_in_min sa;
    for (usize i = 0; i < sizeof(sa); ++i) ((unsigned char *)&sa)[i] = 0;
    sa.sin_family = AF_INET;
    sa.sin_port   = htons16(DST_PORT);
    ((unsigned char *)&sa.sin_addr)[0] = DST_A;
    ((unsigned char *)&sa.sin_addr)[1] = DST_B;
    ((unsigned char *)&sa.sin_addr)[2] = DST_C;
    ((unsigned char *)&sa.sin_addr)[3] = DST_D;

    WL("[egress-probe] connecting 1.1.1.1:80 ...\n");
    if (sc3(SYS_connect, fd, (long)&sa, (long)sizeof(sa)) != 0)
        DIE("[egress-probe] connect FAIL\n");
    WL("[egress-probe] connect OK\n");

    static const char req[] =
        "GET / HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";
    long w = sc3(SYS_write, fd, (long)req, (long)(sizeof(req) - 1));
    if (w != (long)(sizeof(req) - 1)) DIE("[egress-probe] write FAIL\n");
    WL("[egress-probe] GET sent\n");

    static char buf[512];
    long r = sc3(SYS_read, fd, (long)buf, (long)sizeof(buf));
    if (r <= 0) DIE("[egress-probe] read FAIL (no response)\n");

    /* Print "[egress-probe] http OK · " + the first line of the real response. */
    WL("[egress-probe] http OK · ");
    usize n = (usize)r, i = 0;
    for (; i < n && buf[i] != '\r' && buf[i] != '\n'; ++i) {}
    wl(buf, i);
    WL("\n");

    (void)sc3(SYS_close, fd, 0, 0);
    (void)sc3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
```

- [ ] **Step 2: Create `src/test/sotOs-egress-probe/Makefile.fixture`** (recipe lines MUST be TAB-indented):
```make
# Host build recipe for egress_probe.bin.
#   make -f Makefile.fixture
CC      := gcc
CFLAGS  := -Os -no-pie -fno-pie -nostdlib -static -fno-stack-protector \
           -ffreestanding -fno-builtin -Wl,--build-id=none

egress_probe.bin: egress_probe.c
	$(CC) $(CFLAGS) -o $@ $<
	strip $@
	@echo "built $@ ($$(stat -c%s $@) bytes)"

.PHONY: clean
clean:
	rm -f egress_probe.bin
```

- [ ] **Step 3: Create `src/test/sotOs-egress-probe/CMakeLists.txt`:**
```cmake
# sotOs-egress-probe guest fixture (N1a).
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(EGRESS_PROBE_BIN "${CMAKE_CURRENT_SOURCE_DIR}/egress_probe.bin"
    CACHE FILEPATH "Pre-built sotOs-egress-probe guest binary" FORCE)
if(NOT EXISTS "${EGRESS_PROBE_BIN}")
    message(WARNING "sotOs-egress-probe: ${EGRESS_PROBE_BIN} missing; run 'make -f Makefile.fixture'")
endif()
```

- [ ] **Step 4: Create `src/test/sotOs-egress-probe/README.md`:**
```markdown
# sotOs-egress-probe

N1a raw-syscall fixture proving REAL outbound wire egress from a Tier-0e sandbox.

Connects to `1.1.1.1:80`, sends a plain `GET / HTTP/1.0`, reads the real response,
and prints its first line. No DNS/TLS (N1b/N1c add those). Spawned Tier-0e +
trusted so its traffic bypasses the deception interception and hits the real wire
(captured in the QEMU `filter-dump` pcap).

Rebuild with:

```sh
make -f Makefile.fixture
```
```

- [ ] **Step 5: Build the fixture** — Run: `make -C src/test/sotOs-egress-probe -f Makefile.fixture`. Expected: `built egress_probe.bin (NNNN bytes)`.

- [ ] **Step 6: Register the subdirectory** — in `src/test/CMakeLists.txt`, after the existing `add_subdirectory(sotOs-wayland-info)` line, add:
```cmake
add_subdirectory(sotOs-egress-probe)
```

- [ ] **Step 7: Bundle the bin** — in `src/orch/CMakeLists.txt`, in the `ORCH_CHILD_BINS` list, after the `"${WAYLAND_INFO_BIN}"` line, add:
```cmake
    # N1a · real-egress probe fixture.
    "${EGRESS_PROBE_BIN}"
```
and in the `MakeCPIO(... DEPENDS ...)` block, after the `"${WAYLAND_INFO_BIN}"` line, add:
```cmake
            "${EGRESS_PROBE_BIN}"
```

- [ ] **Step 8: Add the shell command** — in `src/sotshell/main.c`, after the `cmd_wayland_info` function, add:
```c
/* cmd_egress_probe · N1a · spawn the Tier-0e real-egress probe. */
static int cmd_egress_probe(seL4_CPtr orch_ep)
{
    static orch_spawn_msg_t eg_msg;
    memset(&eg_msg, 0, sizeof(eg_msg));
    const char *eg_argv[] = { "egress_probe" };
    strlcpy(eg_msg.binname, "egress_probe.bin", ORCH_SPAWN_BINNAME_BYTES);
    eg_msg.argc         = 1;
    eg_msg.profile      = 0;
    eg_msg.initial_tier = 3;   /* FUNCTOR_TIER_EGRESS · Tier-0e */
    eg_msg.trusted      = 1;   /* pin against sentinel promotion mid-connection */
    eg_msg.pledge       = (uint64_t)-1;  /* PLEDGE_ALL */
    size_t l = strlen(eg_argv[0]) + 1;
    memcpy(eg_msg.argv_pool, eg_argv[0], l);
    size_t nw = sizeof(eg_msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&eg_msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
    seL4_MessageInfo_t reply = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(reply);
    if (rc != 0) {
        printf("[egress-probe] spawn failed · rc=%lu\n", (unsigned long)rc);
    } else {
        printf("[egress-probe] spawn OK · Tier-0e real-egress probe in flight\n");
    }
    return 0;
}
```
In `run_command`, after the `wayland-info` dispatch block, add:
```c
    if (strcmp(cmd, "egress-probe") == 0) {
        return cmd_egress_probe(orch_ep);
    }
```
In the scripted-demo array in `main()`, after the `"wayland-info",` entry, add:
```c
        "egress-probe",                         /* N1a · real outbound TCP to 1.1.1.1:80 */
```

- [ ] **Step 9: Add the pcap-capturing run recipe** — in `justfile`, copy the `run-headless` recipe to a new `run-egress` recipe, adding the filter-dump object. After the existing `run-headless` recipe block, add a `run-egress` recipe identical to `run-headless` but with this extra line in the `qemu-system-x86_64` invocation, immediately after the `-device virtio-net-pci,netdev=net0,...` line:
```
        -object filter-dump,id=f0,netdev=net0,file=/tmp/egress.pcap \
```
(Read the existing `run-headless` recipe first; duplicate it verbatim as `run-egress timeout="90" log="/tmp/n1a.log"` and insert the one `-object filter-dump` line. Keep everything else — drive, serial, timeout — identical.)

- [ ] **Step 10: Build the fixture bin (if not already) and commit**
```bash
git add -f src/test/sotOs-egress-probe/egress_probe.bin
git add src/test/sotOs-egress-probe/ src/test/CMakeLists.txt src/orch/CMakeLists.txt src/sotshell/main.c justfile
git commit -m "test(sotnet): N1a egress-probe fixture + Tier-0e spawn + run-egress pcap recipe"
```

---

## Task 5: Build + boot (pcap) + verify the cable proof

**Files:** none (verification only)

- [ ] **Step 1: Fresh build** — Run: `rm -f build/images/sotfs.img && just build`. Expected: build succeeds.

- [ ] **Step 2: Boot with pcap capture** — Run: `just run-egress 90 /tmp/n1a.log`. (This boots headless with `-object filter-dump` writing `/tmp/egress.pcap`.)

- [ ] **Step 3: Confirm the serial proof (byte-mode grep — UTF-8 locale gotcha)** — Run:
```bash
LC_ALL=C grep -anE "egress-probe|\[egress\] pid|ESTABLISHED · fd=" /tmp/n1a.log
```
Expected (in order):
- `[egress-probe] spawn OK · Tier-0e real-egress probe in flight`
- `[egress] pid=… → REAL connect 1.1.1.1:80 (Tier-0e · wire)`
- `[connect] pid=… → 1.1.1.1:80 ESTABLISHED · fd=… bound`
- `[egress-probe] connect OK`
- `[egress] pid=… write fd=… · sent NN bytes on the wire` + `[egress-probe] GET sent`
- `[egress] pid=… read fd=… · got NN bytes from the wire`
- `[egress-probe] http OK · HTTP/1.1 301 …` (the real first line from Cloudflare)

- [ ] **Step 4: Confirm the pcap shows real wire frames** — Run:
```bash
tcpdump -nr /tmp/egress.pcap 'host 1.1.1.1' 2>/dev/null | head -20
```
Expected: a real TCP SYN to 1.1.1.1:80, a SYN-ACK back, the GET payload, and response segments — with the gateway MAC `52:55:0a:00:02:02` on egress frames. This is the irrefutable "wire bytes" proof (closes the δ "0 wire bytes" gap). If `tcpdump` is unavailable, `tshark -r /tmp/egress.pcap | head` or `od -c /tmp/egress.pcap | grep -i "GET /"`.

- [ ] **Step 5: Confirm deception is NOT leaked (the key safety property)** — Run:
```bash
LC_ALL=C grep -anE "phantom|tls-probe\] (handshake|app-data) OK|callback done OK" /tmp/n1a.log
```
Expected: the existing deception still works for NON-egress sotboxes — the `tls-probe`/phantom path still synthesizes (a non-egress Tier-2 sotbox does NOT reach the real wire), and the wayland gates still pass. Only the `egress-probe` (Tier-0e) reached the wire. Confirm no non-egress sotbox produced an `[egress] … REAL connect` line.

- [ ] **Step 6: Regression gate** — Run:
```bash
LC_ALL=C grep -acE "rootserver.*fault|root-task.*fault|Unhandled" /tmp/n1a.log
LC_ALL=C grep -anE "POWEROFF" /tmp/n1a.log | tail -1
```
Expected: narrow root-fault gate `0`; a `POWEROFF` line. Guest VMFault count in the normal band. If the egress connect TIMED OUT (`[egress-probe] connect FAIL`), confirm the HOST has internet + QEMU SLIRP NAT before treating it as a code failure (see the environmental-dependency note).

- [ ] **Step 7: Final commit (if any verification-only doc tweak)** — none expected; N1a's code commits are Tasks 1-4. If a spin-budget tweak was needed in `lucas_tcp_recv` (Task 2 Step 6) after eyeballing, commit it:
```bash
git add src/lucas/handlers_net.c
git commit -m "fix(sotnet): N1a tune connected-TCP recv spin budget after boot-eyeball"
```

---

## Self-Review

**Spec coverage:**
- δ-2 fd↔conn linkage → Task 2 Step 5 (store conn at ESTABLISHED) + Step 1 (fd field).
- δ-2 connected-TCP write/read → Task 2 Step 6 (`lucas_tcp_send`/`lucas_tcp_recv` over `tcp_send_data`/`conn->rx_buf`) + Task 3 (dispatch).
- Tier-0e carve-out → Task 1 (functor) + Task 2 Step 4 (connect auto-promote exemption). The other interception points (phantom fast-path, sendto redirect, sentinel pre-commit, DNS synth) are NOT reached by N1a's plain-TCP-to-literal-IP path: the fast-path is `is_shadow`-gated (skipped), and sendto/DNS are not used (the fixture uses write/read on a connected TCP socket). They become `is_egress`-aware in N1b (DNS) / when UDP egress is needed.
- Default-off safety → Task 5 Step 5 (deception still intercepts non-egress sotboxes; only Tier-0e reaches the wire).
- pcap verification → Task 4 Step 9 (recipe) + Task 5 Step 4.
- Build-epoch / Mozilla bundle / real DNS / BearSSL TLS → **NOT in N1a** (N1b/N1c); the spec stages these.

**Placeholder scan:** No TBD/TODO. Every code step has complete code; every run step has the command + expected output. `NN`/`NNNN`/`…` are runtime values in expected log/output lines.

**Type consistency:** `lucas_tcp_send`/`lucas_tcp_recv`/`lucas_socket_close_conn` signatures match between definition (Task 2 Step 6), forward decls (Task 3 Step 1), and call sites (Task 3 Steps 2-4). `st->fds[fd].tcp_conn` (Task 2 Step 1) is the field read in the send/recv/close helpers and the dispatch cases. `FUNCTOR_TIER_EGRESS = 3` (Task 1) matches `initial_tier = 3` in `cmd_egress_probe` (Task 4 Step 8). `is_egress` is defined (Task 1 Step 1) before use in `lucas_is_egress` (Task 2 Step 3). `EGRESS_PROBE_BIN` matches between the fixture CMakeLists (Task 4 Step 3) and the orch bundling (Task 4 Step 7).
