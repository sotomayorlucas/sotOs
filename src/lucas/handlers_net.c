/*
 * sotOs · LUCAS · sotNet-α · socket syscall ABI stubs (spec §12.8.4).
 *
 * No actual network operations yet · these handlers return coherent
 * values so binaries calling socket() don't crash on ENOSYS.  Phase
 * β wires the IPC channel to sotOs-net-stack; Phase γ adds the STAR
 * tiers (Silenced Connection / Synth Internet).
 *
 * fd allocation reuses the existing LUCAS fd table.  The 'sotnet'
 * fd kind (LUCAS_FD_SOCKET = 5) is introduced in state.h so future
 * handlers can dispatch on it.  Close is handled by the LUCAS_FD_SOCKET
 * case added to lucas_sys_close in handlers_fs.c.
 *
 * Phase β plan:
 *   handlers_net.c becomes the IPC client side.
 *   sotOs-net-driver (new process) handles virtio-net frames.
 *   sotOs-net-stack (new process) maintains the IP/TCP state machine.
 *   LUCAS routes socket ops via badged IPC to net-stack.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotnet/sotnet.h>
#include <sotnet/tcp_conn.h>
#include <sotnet/dns.h>
#include <sotnet/bytepipe.h>
#include <sottrace/trace.h>

/* sotNet γ-3-γ-1 · byte-channel readiness, defined in orch/main.c. */
extern int orch_bytepipe_ready(void);
/* L12-beta · Wayland route readiness, defined in orch/main.c. */
extern int orch_wayland_ready(void);
extern seL4_CPtr orch_wayland_listen_ep(void);
/* L13-A1 · compositor PD cap (PML4) minted by root, defined in orch/main.c. */
extern seL4_CPtr orch_wayland_pd_cap(void);
/* L14a-A1 · shadow compositor listen EP minted by root, defined in orch/main.c. */
extern seL4_CPtr orch_wayland_canary_ep(void);
/* α · PR 4 · WAL writer for synth redirects.  sotos-sotfs is linked
 * into the orch ELF (via sotOs-lucas) so this is an in-process call ·
 * gated by g_wal_attached from <sotfs/wal_ipc.h>. */
#include <sotfs/wal.h>
#include <sotfs/wal_ipc.h>

#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vka/capops.h>

/* Byte-swap helpers (no <arpa/inet.h> in seL4 muslc env). */
static inline uint16_t net_htons(uint16_t v) {
    return (uint16_t)((v << 8) | (v >> 8));
}
static inline uint32_t net_ntohl(uint32_t v) {
    return ((v >> 24) & 0x000000FFu) |
           ((v >>  8) & 0x0000FF00u) |
           ((v <<  8) & 0x00FF0000u) |
           ((v << 24) & 0xFF000000u);
}

/* δ-1 default local port (BE) used until lucas_sys_bind stores a real port.
 * 80 → BE = 0x5000 = 20480. */
static inline uint16_t lucas_default_local_port_be(void) {
    return net_htons(80);
}

/* N-SYNTH · static synthetic HTTP 200 reply returned by recv()
 * on synth-redirected sockets.  The malware (Stage 4 of the demo) does
 *   c2.connect((c2_ip, 443)); c2.sendall(...); c2.recv(1024)
 * and sees a coherent ACK · close-the-loop without touching the wire.
 * Defined once · bounded · no malloc. */
static const char SYNTH_HTTP_REPLY[] =
    "HTTP/1.1 200 OK\r\n"
    "Server: nginx/1.18.0\r\n"
    "Content-Length: 26\r\n"
    "\r\n"
    "ACK ID=7d9a · NEXT-STAGE=ok\r\n";

#define LUCAS_AF_UNIX       1
#define LUCAS_AF_INET       2
#define LUCAS_SOCK_STREAM   1
#define LUCAS_SOCK_TYPEMASK 0xF
#define LUCAS_UNIX_PATH_MAX 108
#define WAYLAND_SOCKET_PATH "/run/user/1000/wayland-0"
#define LUCAS_WL_MAX_WORDS  64   /* L12-delta · per-frame MR word cap (== wl_rx/4 = 256/4) */
/* L13-B3 · compositor read base for wl_shm pools.  MUST equal the compositor's
 * read base in C1 (built to 0x60000000); A3 smoke mapped a frame here OK. */
#define COMPOSITOR_SHM_POOL_BASE 0x60000000UL
/* L14a-C1 · client vaddr base where the canary screenshot RO view is mapped.
 * Clear of LUCAS_SHM_POOL_BASE 0x200000000 (L13's guest pool span) + anon/D3/N3. */
#define LUCAS_CANARY_SCREENSHOT_VIEW_BASE 0x210000000UL
#define LUCAS_KEYMAP_VIEW_BASE 0x220000000UL   /* clear of canary 0x210000000 */

/* N-SYNTH · is_synth_redirected(st, fd).
 *
 * Predicate: should the given socket fd be served by the synth server
 * instead of the real sotnet TCP path?  Used by sendto/recvfrom to fork
 * between synthesized-reply path and real-net path.
 *
 * Heuristic (self-contained, no cross-unit dep on N-CONNECT's
 * per-fd synth_redirected flag): a Tier-2 (isolated-write path) sotbox has
 * `st->functor->is_isolated == true`.  Any of its socket fds are treated
 * as synth-redirected · the existing sendto code at line 335 already
 * relies on the same predicate, so we mirror it here for recvfrom.
 *
 * When N-CONNECT merges and adds a per-fd flag, this helper can be
 * refined to honour both signals · the merge is intended to be
 * additive (logical OR). */
static inline bool is_synth_redirected(lucas_state_t *st, uint64_t fd) {
    if (!st || !st->functor) return false;
    if (fd >= LUCAS_MAX_FDS) return false;
    if (st->fds[fd].kind != LUCAS_FD_SOCKET) return false;
    return st->functor->is_isolated;
}

static inline int lucas_socket_family(const lucas_state_t *st, uint64_t fd) {
    return (int)((st->fds[fd].flags >> 16) & 0xFFFF);
}

static inline int lucas_socket_type(const lucas_state_t *st, uint64_t fd) {
    return (int)(st->fds[fd].flags & 0xFFFF);
}

/* N1 · Tier-0e · true when this sandbox is authorised for REAL wire egress. */
static inline bool lucas_is_egress(const lucas_state_t *st) {
    return st && st->functor && st->functor->is_egress;
}

/* Forward-declare the copy helper defined in handlers_fs.c. */
int lucas_copy_to_client(struct lucas_state *st, uintptr_t client_vaddr,
                          const void *src_buf, size_t size);

/* Allocate a free fd slot (>=3) and mark it as a sotNet socket.
 * Stores family and type in flags for future Phase-β dispatch.
 * Returns the new fd index, or -(int)LX_EMFILE on exhaustion. */
static int alloc_sotnet_fd(lucas_state_t *st, int family, int type, int protocol)
{
    (void)protocol;
    for (int i = 3; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) {
            st->fds[i].kind   = LUCAS_FD_SOCKET;
            st->fds[i].pipe   = NULL;
            st->fds[i].mount  = NULL;
            st->fds[i].handle = NULL;
            st->fds[i].cursor = 0;
            /* Stash family in high 16 bits, type in low 16 bits.
             * Phase β will extend this when it allocates a real handle. */
            st->fds[i].flags  = (family << 16) | (type & 0xFFFF);
            st->fds[i].synth_recv_consumed = 0;
            st->fds[i].wayland_connected     = 0;
            st->fds[i].wayland_route_ep      = 0;
            memset(st->fds[i].unix_path, 0, sizeof(st->fds[i].unix_path));
            memset(st->fds[i].wl_rx, 0, sizeof(st->fds[i].wl_rx));
            st->fds[i].wl_rx_len    = 0;
            st->fds[i].wl_rx_cursor = 0;
            st->fds[i].connect_peer_ip_be    = 0;  /* γ-3-γ-2b */
            st->fds[i].connect_peer_port_be  = 0;
            st->fds[i].tcp_conn = NULL;             /* N1 · δ-2 */
            return i;
        }
    }
    return -24;  /* -EMFILE */
}

/* ------------------------------------------------------------------ */
/* socket() · allocate a LUCAS fd slot for the requested socket type.  */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_socket(lucas_state_t *st,
                          uint64_t family, uint64_t type, uint64_t protocol,
                          uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    /* In Tier-1 the sotbox is allowed to *create* sockets · the deception
     * happens at connect() time (auto-promote Tier→2 + synth synth
     * fast-path).  Denying socket() outright surfaces -EACCES inside the
     * malware before any interesting interception can fire, which makes
     * the operator-visible narrative less useful (no `[synth] connect
     * FAST-PATH`, no `[dns] HIT`).  Let the cap through · gates are at
     * connect()/sendto() where the destination is observable. */
    int fd = alloc_sotnet_fd(st, (int)family, (int)type, (int)protocol);
    printf("[sotnet-α] pid=%d socket(family=%lu, type=%lu, protocol=%lu) → fd=%d\n",
           st->synthetic_pid,
           (unsigned long)family, (unsigned long)type,
           (unsigned long)protocol, fd);
    return (int64_t)fd;
}

/* ------------------------------------------------------------------ */
/* bind() · no-op success; addr is parsed-but-ignored in Phase α.      */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_bind(lucas_state_t *st,
                        uint64_t fd, uint64_t addr_vaddr, uint64_t addrlen,
                        uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)addr_vaddr; (void)addrlen; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d bind(fd=%lu, addrlen=%lu) → 0 (stub)\n",
           st->synthetic_pid, (unsigned long)fd, (unsigned long)addrlen);
    return 0;
}

/* ------------------------------------------------------------------ */
/* listen() · sotNet-δ-1 · drive tcp_passive_open to create LISTEN slot. */
/* For δ-1: bind() is a stub, so we use a default local port (80).      */
/* δ-2 will wire bind to stash a real port into the fd struct.          */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_listen(lucas_state_t *st,
                          uint64_t fd, uint64_t backlog,
                          uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    uint16_t local_port_be = lucas_default_local_port_be();
    struct tcp_conn *lc = tcp_passive_open(local_port_be);
    if (!lc) {
        printf("[listen] pid=%d port=80 backlog=%lu · tcp_passive_open FAILED\n",
               st->synthetic_pid, (unsigned long)backlog);
        return -(int64_t)98;   /* EADDRINUSE · all TCP conn slots taken or port already LISTEN */
    }
    printf("[listen] pid=%d port=%u backlog=%d\n",
           st->synthetic_pid, 80, (int)backlog);
    return 0;
}

/* ------------------------------------------------------------------ */
/* accept() · sotNet-δ-1 · dequeue an ESTABLISHED conn from the LISTEN  */
/* slot.  Returns -EAGAIN if no completed handshakes are pending.       */
/* On success, allocates a fresh LUCAS_FD_SOCKET fd for the new conn    */
/* and fills *addr_out / *addrlen_out (when non-NULL) with the peer.    */
/* ------------------------------------------------------------------ */
/* do_accept · the accept "success tail" shared by the in-syscall fast path
 * (lucas_sys_accept) and the wake-up path (lucas_accept_wake_waiter).
 *
 *   dequeue (tcp_accept_dequeue) -> alloc_sotnet_fd -> bind st->fds[].tcp_conn
 *   -> fill peer sockaddr_in -> trace_emit_accept -> return new_fd.
 *
 * Returns:
 *   >= 0          · new fd for the accepted conn (success)
 *   -(int64_t)11  · EAGAIN anomaly · accept queue empty (no conn dequeued)
 *   < 0 (other)   · negative errno (fd-alloc / copy fault)
 *
 * Callers distinguish "no conn" from "got a conn" by the EAGAIN anomaly:
 * the fast path parks on it, the wake path stays parked on it (race). */
static int64_t do_accept(lucas_state_t *st, int listen_fd,
                         uintptr_t addr_vaddr, uintptr_t addrlen_vaddr)
{
    uint16_t local_port_be = lucas_default_local_port_be();
    struct tcp_conn *conn = tcp_accept_dequeue(local_port_be);
    if (!conn) {
        return -(int64_t)11;  /* EAGAIN · accept queue empty */
    }

    /* Allocate a new fd for the accepted connection.  Inherit family/type
     * from the listening socket's flags stash (high/low 16 bits). */
    int family = (int)((st->fds[listen_fd].flags >> 16) & 0xFFFF);
    int type   = (int)( st->fds[listen_fd].flags        & 0xFFFF);
    int new_fd = alloc_sotnet_fd(st, family, type, 0);
    if (new_fd < 0) {
        return (int64_t)new_fd;
    }

    /* Fill peer sockaddr_in when caller asked for it. */
    if (addr_vaddr && addrlen_vaddr) {
        struct {
            uint16_t family;
            uint16_t port_be;
            uint32_t addr_be;
            uint8_t  pad[8];
        } __attribute__((packed)) sa;
        memset(&sa, 0, sizeof(sa));
        sa.family  = 2;  /* AF_INET */
        sa.port_be = conn->remote_port_be;
        sa.addr_be = conn->remote_ip_be;

        uint32_t user_alen = sizeof(sa);
        (void)lucas_copy_from_client(st, (uintptr_t)addrlen_vaddr,
                                     &user_alen, sizeof(user_alen));
        uint32_t write_len = user_alen < sizeof(sa) ? user_alen : sizeof(sa);
        if (write_len && lucas_copy_to_client(st, (uintptr_t)addr_vaddr,
                                              &sa, write_len) != 0) {
            /* Roll the fd back so we don't leak it. */
            st->fds[new_fd].kind = LUCAS_FD_INVALID;
            tcp_close(conn);   /* v1.1 · don't orphan the dequeued conn on EFAULT */
            return -(int64_t)LX_EFAULT;
        }
        uint32_t actual = sizeof(sa);
        (void)lucas_copy_to_client(st, (uintptr_t)addrlen_vaddr,
                                   &actual, sizeof(actual));
    }

    /* N1/v1 · bind the accepted conn to the new fd so lucas_tcp_send/recv work.
     * Without this, read/write on an accepted fd hits the tcp_conn==NULL guard
     * and returns EBADF (the v0 inbound dead-path). Mirrors connect at :460. */
    st->fds[new_fd].tcp_conn = conn;

    trace_emit_accept(st->slot_index, (uint32_t)st->synthetic_pid, conn->conn_id,
                      conn->remote_ip_be, conn->remote_port_be, lucas_default_local_port_be());

    uint32_t rip = conn->remote_ip_be;
    uint16_t rport_host = (uint16_t)(((conn->remote_port_be & 0xFF) << 8) |
                                     ((conn->remote_port_be >> 8) & 0xFF));
    printf("[accept] pid=%d new conn from %u.%u.%u.%u:%u fd=%d\n",
           st->synthetic_pid,
           (unsigned)( rip        & 0xFF),
           (unsigned)((rip >>  8) & 0xFF),
           (unsigned)((rip >> 16) & 0xFF),
           (unsigned)((rip >> 24) & 0xFF),
           (unsigned)rport_host, new_fd);
    return (int64_t)new_fd;
}

int64_t lucas_sys_accept(lucas_state_t *st,
                          uint64_t fd, uint64_t addr_vaddr,
                          uint64_t addrlen_vaddr,
                          uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    int64_t r = do_accept(st, (int)fd,
                          (uintptr_t)addr_vaddr, (uintptr_t)addrlen_vaddr);
    if (r != -(int64_t)11) {
        /* Got a conn (>=0) or a hard errno · return it directly. */
        return r;
    }

    /* Accept queue empty · park the sotbox (mirror the recvfrom BG2 park).
     * SaveCaller stashes the reply cap · lucas_accept_wake_waiter Sends to it
     * once a handshake reaches ESTABLISHED. */
    seL4_CPtr cslot;
    if (vka_cspace_alloc(st->vka, &cslot) != 0) {
        printf("[sotnet] pid=%d accept park · vka_cspace_alloc FAILED · -EAGAIN\n",
               st->synthetic_pid);
        return -(int64_t)11;  /* EAGAIN · best-effort fall back */
    }
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    int err = seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth);
    if (err) {
        vka_cspace_free(st->vka, cslot);
        printf("[sotnet] pid=%d accept park · SaveCaller FAILED (err=%d) · -EAGAIN\n",
               st->synthetic_pid, err);
        return -(int64_t)11;
    }

    st->waiting_reply_cap            = cslot;
    st->waiting_accept_fd            = (int)fd;
    st->waiting_accept_addr_vaddr    = (uintptr_t)addr_vaddr;
    st->waiting_accept_addrlen_vaddr = (uintptr_t)addrlen_vaddr;
    st->state                        = SOTBOX_STATE_WAITING_FOR_ACCEPT;
    printf("[sotnet] PARK accept pid=%d fd=%lu\n",
           st->synthetic_pid, (unsigned long)fd);
    return LUCAS_WAIT4_DEFERRED;
}

/* ------------------------------------------------------------------ */
/* accept4() · thin wrapper around accept.  flags (SOCK_NONBLOCK /     */
/* SOCK_CLOEXEC) are ignored in δ-1 · they affect the new fd state     */
/* and will be wired when alloc_sotnet_fd grows a flags arg.           */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_accept4(lucas_state_t *st,
                           uint64_t fd, uint64_t addr_vaddr,
                           uint64_t addrlen_vaddr,
                           uint64_t flags, uint64_t _4, uint64_t _5)
{
    (void)flags; (void)_4; (void)_5;
    return lucas_sys_accept(st, fd, addr_vaddr, addrlen_vaddr, 0, 0, 0);
}

/* ------------------------------------------------------------------ */
/* connect() · sotNet-δ-1 · drive TCP active open synchronously.       */
/* Calls tcp_active_open() then spins sotnet_poll + tcp_timer_tick     */
/* until the conn reaches ESTABLISHED, CLOSED (RST), or 100-tick TO.   */
/* The fd↔conn linkage is δ-2 work · here we only return success/fail. */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_connect(lucas_state_t *st,
                           uint64_t fd, uint64_t addr_vaddr, uint64_t addrlen,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    /* In Tier-1 the connect() does NOT outright deny · instead, the
     * destination-aware N-CONNECT-AUTO-T2 block below auto-promotes the
     * sotbox to Tier-2 on any non-local destination, which then triggers
     * the synth synth fast-path further down.  This preserves the
     * STAR deception narrative (the sotbox sees a successful connect to
     * its C2, but the traffic was synthesized by the synth server).
     * Local destinations (loopback, QEMU NAT 10.0.2.0/24) fall through
     * unchanged so DNS UDP queries to the local resolver still work. */
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    uint16_t family = 0;
    if (addrlen < sizeof(family)) {
        return -(int64_t)22;  /* EINVAL */
    }
    if (lucas_copy_from_client(st, (uintptr_t)addr_vaddr, &family, sizeof(family)) != 0)
        return -(int64_t)LX_EFAULT;

    if (family == LUCAS_AF_UNIX) {
        struct {
            uint16_t family;
            char     path[LUCAS_UNIX_PATH_MAX];
        } __attribute__((packed)) usa;

        memset(&usa, 0, sizeof(usa));
        size_t copy_len = addrlen < sizeof(usa) ? (size_t)addrlen : sizeof(usa);
        if (lucas_copy_from_client(st, (uintptr_t)addr_vaddr, &usa, copy_len) != 0)
            return -(int64_t)LX_EFAULT;
        usa.path[LUCAS_UNIX_PATH_MAX - 1] = '\0';

        int sock_family = lucas_socket_family(st, fd);
        int sock_type   = lucas_socket_type(st, fd);
        if (sock_family != LUCAS_AF_UNIX
            || ((sock_type & LUCAS_SOCK_TYPEMASK) != LUCAS_SOCK_STREAM)) {
            printf("[wayland] pid=%d connect fd=%lu path=%s wrong socket family/type=%d/%d -> -ECONNREFUSED\n",
                   st->synthetic_pid, (unsigned long)fd, usa.path,
                   sock_family, sock_type);
            return -(int64_t)111;  /* ECONNREFUSED */
        }

        if (strcmp(usa.path, WAYLAND_SOCKET_PATH) != 0 || !orch_wayland_ready()) {
            printf("[wayland] pid=%d connect fd=%lu path=%s route=%s -> -ECONNREFUSED\n",
                   st->synthetic_pid, (unsigned long)fd, usa.path,
                   orch_wayland_ready() ? "active" : "absent");
            return -(int64_t)111;  /* ECONNREFUSED */
        }

        st->fds[fd].wayland_connected = 1;
        st->fds[fd].wayland_route_ep  = (st->tier >= 2 && orch_wayland_canary_ep() != 0)
            ? orch_wayland_canary_ep()      /* hostile → isolated shadow compositor */
            : orch_wayland_listen_ep();     /* normal → honest compositor */
        memset(st->fds[fd].unix_path, 0, sizeof(st->fds[fd].unix_path));
        for (size_t i = 0; i < sizeof(st->fds[fd].unix_path) - 1 && usa.path[i]; ++i) {
            st->fds[fd].unix_path[i] = usa.path[i];
        }
        printf("[wayland] pid=%u connect tier=%d route=%s\n",
               st->synthetic_pid, st->tier, (st->tier >= 2 && orch_wayland_canary_ep() != 0) ? "CANARY" : "compositor");
        printf("[wayland] pid=%d connect fd=%lu path=%s route_ep=%lu -> OK\n",
               st->synthetic_pid, (unsigned long)fd, st->fds[fd].unix_path,
               (unsigned long)st->fds[fd].wayland_route_ep);
        return 0;
    }

    /* Parse sockaddr_in from client. */
    struct {
        uint16_t family;
        uint16_t port_be;
        uint32_t addr_be;
    } __attribute__((packed)) sa;

    if (lucas_copy_from_client(st, (uintptr_t)addr_vaddr, &sa, sizeof(sa)) != 0)
        return -(int64_t)LX_EFAULT;

    if (sa.family != LUCAS_AF_INET) {
        printf("[connect] pid=%d non-INET family=%u · -ECONNREFUSED\n",
               st->synthetic_pid, (unsigned int)sa.family);
        return -(int64_t)111;  /* ECONNREFUSED */
    }

    /* Pretty-print dotted quad + host-order port for logs. */
    uint8_t  a = (uint8_t)(sa.addr_be      );
    uint8_t  b = (uint8_t)(sa.addr_be >>  8);
    uint8_t  c = (uint8_t)(sa.addr_be >> 16);
    uint8_t  d = (uint8_t)(sa.addr_be >> 24);
    uint16_t port_host = (uint16_t)(((sa.port_be & 0xFF) << 8) |
                                    ((sa.port_be >> 8) & 0xFF));

    /* N-CONNECT-AUTO-T2 · Outbound connect to a non-local IP is the
     * canonical "exfiltration in progress" trigger.  If the sotbox isn't
     * Tier-2 yet, promote it now so the synthetic-response fast path
     * below fires (otherwise we'd burn 100 ticks SYN-SENT and return
     * ETIMEDOUT, missing the deception).  Skip 127.0.0.0/8 (loopback)
     * and 10.0.2.0/24 (QEMU NAT · the synthetic local subnet). */
    {
        bool non_local = (a != 127) && !(a == 10 && b == 0 && c == 2);
        if (non_local && lucas_is_egress(st)) {
            /* N1 · Tier-0e · authorised for REAL egress · do NOT promote to the
             * synth Tier-2 · fall through to the real tcp_active_open below. */
            printf("[egress] pid=%d → REAL connect %u.%u.%u.%u:%u (Tier-0e · wire)\n",
                   st->synthetic_pid, a, b, c, d, port_host);
            /* P3a · push the egress connect into the trace rings (netgraph
             * keys egress on pid+peer). Use the LOCAL sa decode (network
             * order) — st->fds[fd].connect_peer_* is written later, still 0.
             * Egress conns carry no conn_id (tcp_active_open → 0). */
            trace_emit_net(st->slot_index, (uint32_t)st->synthetic_pid, 0,
                           SG_EV_NET_CONNECT, sa.addr_be, sa.port_be, 0);
        } else if (non_local && st->functor && !st->functor->is_isolated) {
            extern void lucas_set_tier(struct lucas_state *st, int tier);
            printf("[connect] pid=%d → non-local %u.%u.%u.%u · auto-promote Tier→2 (synth redirect)\n",
                   st->synthetic_pid, a, b, c, d);
            lucas_set_tier(st, 2);
        }
    }

    /* γ-3-γ-2b · cache the connect peer so a connected send()/recv() (no
     * per-call address · how a TLS client talks) routes over the byte-pipe. */
    if (fd < LUCAS_MAX_FDS && st->fds[fd].kind == LUCAS_FD_SOCKET) {
        st->fds[fd].connect_peer_ip_be   = sa.addr_be;
        st->fds[fd].connect_peer_port_be = sa.port_be;
    }

    /* N-CONNECT synth fast-path · Tier-2 sotbox connecting non-local
     * gets synthetic instant success (no real SYN sent).  Subsequent
     * send/recv land in the synth synth handler (is_synth_redirected). */
    if (st->functor && st->functor->is_isolated) {
        bool non_local = (a != 127) && !(a == 10 && b == 0 && c == 2);
        if (non_local) {
            printf("[synth] connect FAST-PATH · pid=%d tier=2 dst=%u.%u.%u.%u:%u · synthetic success\n",
                   st->synthetic_pid, a, b, c, d, port_host);
            return 0;
        }
    }

    struct tcp_conn *conn = tcp_active_open(sa.addr_be, sa.port_be,
                                              (uint32_t)st->synthetic_pid);
    if (!conn) {
        printf("[connect] pid=%d → %u.%u.%u.%u:%u no conn slot · -ENOBUFS\n",
               st->synthetic_pid, a, b, c, d, port_host);
        return -(int64_t)105;  /* ENOBUFS */
    }

    /* Synchronous poll · drive RX + timer until ESTABLISHED/CLOSED or budget.
     * N1 · a Tier-0e egress connect must wait for a REAL internet SYN-ACK
     * (~ms = thousands of polls), not the µs a synthetic/local connect needs,
     * so widen the spin for egress.  Early-breaks on ESTABLISHED, so a fast
     * connect is unaffected; a non-egress connect keeps the original 100. */
    int spin = lucas_is_egress(st) ? 200000 : 100;
    for (int i = 0; i < spin; ++i) {
        (void)sotnet_poll();
        tcp_timer_tick();

        /* conn struct may be cleared by tcp_conn_free on RST · state
         * field then reads as 0 = TCP_STATE_CLOSED, which is what we
         * want for the refused branch. */
        if (conn->state == TCP_STATE_ESTABLISHED) {
            st->fds[fd].tcp_conn = conn;   /* N1 · δ-2 · bind conn to fd for write/read */
            printf("[connect] pid=%d → %u.%u.%u.%u:%u ESTABLISHED · fd=%lu bound\n",
                   st->synthetic_pid, a, b, c, d, port_host, (unsigned long)fd);
            return 0;
        }
        if (conn->state == TCP_STATE_CLOSED) {
            printf("[connect] pid=%d → %u.%u.%u.%u:%u REFUSED\n",
                   st->synthetic_pid, a, b, c, d, port_host);
            return -(int64_t)111;  /* ECONNREFUSED */
        }
        /* else still SYN_SENT · continue spinning. */
    }

    printf("[connect] pid=%d → %u.%u.%u.%u:%u TIMEOUT\n",
           st->synthetic_pid, a, b, c, d, port_host);
    /* Free the still-pending conn so we don't leak the slot. */
    tcp_close(conn);
    return -(int64_t)110;  /* ETIMEDOUT */
}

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
           st->synthetic_pid, (unsigned long)fd, sent);
    return (int64_t)sent;
}

int64_t lucas_tcp_recv(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr, uint64_t count)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET
        || st->fds[fd].tcp_conn == NULL)
        return -(int64_t)LX_EBADF;
    struct tcp_conn *conn = st->fds[fd].tcp_conn;

    /* Drain any already-buffered segment first; else spin RX until a data
     * segment lands, the peer closes, or the budget is exhausted.
     * N1 · KICK the RX queue every iteration while waiting (re-arm QEMU) — the
     * in-orch RX-drain probe proved this is what unsticks delivery past the
     * initial burst (the scan-hack only kicked on delivery → QEMU stayed dry →
     * the response was never delivered).  Wide budget for a real-internet RTT. */
    extern void virtio_net_rx_kick(void);
    if (conn->rx_len == 0) {
        for (long i = 0; i < 1500000L; ++i) {
            (void)sotnet_poll();
            virtio_net_rx_kick();                /* re-arm QEMU while waiting (proven by the in-orch drain) */
            if ((i & 0xFF) == 0) tcp_timer_tick();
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
           st->synthetic_pid, (unsigned long)fd, n);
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

/* ------------------------------------------------------------------ */
/* L12-gamma · Wayland wire transport over the compositor route EP.    */
/* One 32-bit wire word per message register.  Synchronous seL4_Call;  */
/* the compositor parses MR0/MR1 and replies with the event words.     */
/* ------------------------------------------------------------------ */
/* L13-B3 · forward a Wayland wire frame to the compositor, optionally appending
 * `n_extra` sotOs-internal words after the `len`-byte request frame.  The base
 * `lucas_wayland_forward` is the thin wrapper (extra=NULL,n_extra=0); the
 * create_pool recognition path (below) calls this with the mapped compositor
 * vaddr + pool size as the two extra words. */
static int64_t lucas_wayland_forward_ex(lucas_state_t *st, uint64_t fd,
                                        uint64_t buf_vaddr, uint64_t len,
                                        const uint32_t *extra, size_t n_extra,
                                        int scm_fd)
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
    if (nwords + n_extra > LUCAS_WL_MAX_WORDS)
        return -(int64_t)22;   /* EINVAL · request + appended words exceed MR cap */
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, req, nwords * 4) != 0)
        return -(int64_t)LX_EFAULT;

    /* L13-B3 · request recognition (only on the direct entry path · n_extra==0,
     * so the recursive create_pool forward below does not re-trigger). */
    if (n_extra == 0 && nwords >= 2) {
        uint32_t obj    = req[0];
        uint32_t opcode = req[1] & 0xFFFFu;
        /* L14a-C1 · canary screenshot map (RO view into the Tier-2 client). */
        extern uintptr_t orch_canary_screenshot_map_view(vspace_t*, uintptr_t, uint32_t*, uint32_t*, uint32_t*);
        extern int orch_canary_screenshot_ready(void);
        /* L14b · orch xkb keymap pool (mirrors the canary externs above). */
        extern uintptr_t orch_keymap_map_view(vspace_t*, uintptr_t, uint32_t*);
        extern int orch_keymap_ready(void);
        extern void trace_emit_input_inject(int, uint16_t, uint32_t);

        /* wl_registry.bind(name, iface, version, new_id): obj is a registry id
         * (!= the wl_display id 1), opcode 0.  Wire (matches compositor):
         *   word2=name, word3=iface strlen, word[4..4+nstr)=string,
         *   word[4+nstr]=version, word[4+nstr+1]=bound new_id (last word).
         * When name==2 (wl_shm global), record the bound new_id. */
        if (obj != 1 && opcode == 0 && nwords >= 4 && req[2] == 2) {
            uint32_t bound = req[nwords - 1];   /* bound new_id is the last word */
            st->fds[fd].wl_shm_obj_id = bound;
            printf("[l13-bind] registry=%u name=2 (wl_shm) -> obj_id=%u\n",
                   obj, bound);
        }

        /* L14a-A1/C1 · wl_registry.bind for the sotos_capture global (name==3,
         * advertised by the shadow compositor).  Record the bound new_id so a
         * later request on it triggers the canary-screenshot map. */
        else if (obj != 1 && opcode == 0 && nwords >= 4 && req[2] == 3) {
            uint32_t bound = req[nwords - 1];   /* bound new_id is the last word */
            st->fds[fd].wl_capture_obj_id = bound;
            printf("[l14a-bind] registry=%u name=3 (sotos_capture) -> obj_id=%u\n",
                   obj, bound);
        }

        /* L14b · wl_registry.bind for the wl_seat global (name==4).  Record the
         * bound new_id so a later poll request on it triggers synthetic input. */
        else if (obj != 1 && opcode == 0 && nwords >= 4 && req[2] == 4) {
            uint32_t bound = req[nwords - 1];   /* bound new_id is the last word */
            st->fds[fd].wl_seat_obj_id = bound;
            printf("[l14b-bind] registry=%u name=4 (wl_seat) -> obj_id=%u\n",
                   obj, bound);
        }

        /* v2.7 live input · bind for the HONEST compositor's xdg_wm_base (name==5)
         * and wl_seat (name==6).  Recorded so a later get_xdg_surface / get_pointer
         * can be sniffed and synthesized wl_pointer events addressed at the WINDOW
         * surface.  (The Tier-2 shadow compositor uses name==4 for its seat, above.) */
        else if (st->tier < 2 && obj != 1 && opcode == 0 && nwords >= 4 && req[2] == 5) {
            st->fds[fd].wl_xdg_obj_id = req[nwords - 1];
        }
        else if (st->tier < 2 && obj != 1 && opcode == 0 && nwords >= 4 && req[2] == 6) {
            st->fds[fd].wl_seat_obj_id = req[nwords - 1];
            printf("[l14c-bind] registry=%u name=6 (wl_seat) -> obj_id=%u\n",
                   obj, st->fds[fd].wl_seat_obj_id);
        }

        /* wl_shm.create_pool(pool_new_id, opcode 0): the request object id is the
         * bound wl_shm id, opcode 0.  sotOs wire (4 words):
         *   word0=pool_new_id, word1=(size<<16)|0, word2=memfd_fd, word3=pool_sz */
        else if (st->fds[fd].wl_shm_obj_id != 0
                 && obj == st->fds[fd].wl_shm_obj_id
                 && opcode == 0
                 && (nwords >= 5 || (scm_fd >= 0 && nwords >= 4))) {
            /* create_pool. Two wire shapes:
             *  - hand-rolled (5 words): [wl_shm_id, hdr, pool_new_id, memfd_fd, pool_size]
             *  - real libwayland (4 words): [wl_shm_id, hdr, pool_new_id, pool_size];
             *    the pool fd arrives out-of-band via SCM_RIGHTS (scm_fd). */
            uint32_t memfd_fd = (scm_fd >= 0) ? (uint32_t)scm_fd : req[3];
            uint32_t pool_sz  = (scm_fd >= 0) ? req[3]           : req[4];
            (void)pool_sz;
            if (memfd_fd < LUCAS_MAX_FDS && st->fds[memfd_fd].is_memfd
                && st->fds[memfd_fd].shm_pool_id >= 0) {
                extern uintptr_t orch_shm_pool_map_compositor(int, seL4_CPtr, uintptr_t);
                extern size_t    orch_shm_pool_size(int);
                int pid = st->fds[memfd_fd].shm_pool_id;
                uintptr_t cva = orch_shm_pool_map_compositor(pid, orch_wayland_pd_cap(),
                                                             COMPOSITOR_SHM_POOL_BASE);
                if (!cva) {
                    printf("[l13-create_pool] memfd=%u pool=%d · compositor map FAILED · forwarding unmodified\n",
                           memfd_fd, pid);
                    return lucas_wayland_forward_ex(st, fd, buf_vaddr, len, NULL, 0, -1);
                }
                /* v2.6 present · export the virtio-gpu scanout into the compositor's
                 * PD ONCE (at a fixed VA), so on commit the compositor can blit the
                 * surface straight into the scanout.  orch keeps owning the virtqueue
                 * flush (see the opcode-6 flush after the forward Call below), so the
                 * commit path never does a compositor→orch IPC that would deadlock
                 * LUCAS while it awaits the commit reply.  Headless (no virtio-gpu, as
                 * in the gate boot) → va stays 0 and the compositor skips the blit. */
                static uintptr_t s_scanout_va = 0;
                static int s_scanout_w = 0, s_scanout_h = 0, s_scanout_stride = 0;
                static int s_scanout_tried = 0;
                if (!s_scanout_tried) {
                    s_scanout_tried = 1;
                    extern uintptr_t gpu_export_to_pd(seL4_CPtr, uintptr_t, int *, int *, int *);
                    s_scanout_va = gpu_export_to_pd(orch_wayland_pd_cap(), 0x71000000UL,
                                                    &s_scanout_w, &s_scanout_h, &s_scanout_stride);
                }
                uint32_t cp_extra[6] = {
                    (uint32_t)(cva & 0xFFFFFFFFu),
                    (uint32_t)orch_shm_pool_size(pid),
                    (uint32_t)(s_scanout_va & 0xFFFFFFFFu),
                    (uint32_t)s_scanout_w,
                    (uint32_t)s_scanout_h,
                    (uint32_t)s_scanout_stride,
                };
                /* M4 · the wl_shm_pool object (req[2]=pool_new_id) now references
                 * the backing (ref C); record its wire id for refcount events. */
                extern void orch_shm_pool_attach(int, uint32_t, uint64_t, uint32_t);
                orch_shm_pool_attach(pid, (uint32_t)st->synthetic_pid, fd, req[2]);
                st->fds[fd].wl_pool_obj_id = req[2];  /* v2.7 · sniff create_buffer dims */
                printf("[l13-create_pool] memfd=%u pool=%d -> compositor @0x%lx size=%u scanout@0x%lx %dx%d\n",
                       memfd_fd, pid, (unsigned long)cva, cp_extra[1],
                       (unsigned long)s_scanout_va, s_scanout_w, s_scanout_h);
                return lucas_wayland_forward_ex(st, fd, buf_vaddr, len, cp_extra, 6, -1);
            }
        }

        /* v2.7 live input · sniff (record + fall through to forward) the honest
         * client's xdg_wm_base.get_xdg_surface, wl_seat.get_pointer, and
         * wl_shm_pool.create_buffer so LUCAS knows the WINDOW surface/pointer ids +
         * window dims needed to address & coordinate-map synthesized wl_pointer
         * events.  get_xdg_surface (not create_surface) pins the WINDOW surface —
         * a toolkit also create_surfaces a separate cursor surface for set_cursor. */
        else if (st->tier < 2 && st->fds[fd].wl_xdg_obj_id != 0
                 && obj == st->fds[fd].wl_xdg_obj_id
                 && opcode == 2 && nwords >= 4) {        /* xdg_wm_base.get_xdg_surface(new_id, wl_surface) */
            st->fds[fd].wl_surface_obj_id = req[3];      /* req[3] = the window's wl_surface */
        }
        else if (st->tier < 2 && st->fds[fd].wl_seat_obj_id != 0
                 && obj == st->fds[fd].wl_seat_obj_id
                 && opcode == 0 && nwords >= 3) {        /* wl_seat.get_pointer(new_id) */
            st->fds[fd].wl_pointer_obj_id = req[2];
            printf("[l14c] pid=%u wl_pointer obj_id=%u (live input armed)\n",
                   st->synthetic_pid, req[2]);
        }
        else if (st->tier < 2 && st->fds[fd].wl_pool_obj_id != 0
                 && obj == st->fds[fd].wl_pool_obj_id
                 && opcode == 0 && nwords >= 6) {        /* wl_shm_pool.create_buffer */
            st->fds[fd].wl_win_w = (uint16_t)req[4];     /* wire: [pool,hdr,id,off,w,h,...] */
            st->fds[fd].wl_win_h = (uint16_t)req[5];
        }

        /* L14a-C1 · sotos_capture request: a Tier-2 client issued a capture on
         * the bound sotos_capture object.  Map a fresh RO view of the installed
         * canary screenshot frame into the client and reply addr+dims, so the
         * client reads the installed GNOME scene.  Gated on the bound obj id so it
         * never fires on get_registry/bind frames. */
        else if (st->tier >= 2                       /* defense-in-depth: only hostile clients capture */
                 && st->fds[fd].wl_capture_obj_id != 0
                 && obj == st->fds[fd].wl_capture_obj_id
                 && opcode == 0 && orch_canary_screenshot_ready()) {
            uint32_t cw=0, ch=0, cstride=0;
            uintptr_t va = orch_canary_screenshot_map_view(&st->client_vspace_abs, LUCAS_CANARY_SCREENSHOT_VIEW_BASE, &cw, &ch, &cstride);
            if (va) {
                /* va is >32-bit (0x210000000) → send BOTH halves. 5 words = 20 bytes. */
                uint32_t reply[5] = { (uint32_t)va, (uint32_t)(va >> 32), cw, ch, cstride };
                memcpy(st->fds[fd].wl_rx, reply, sizeof reply);
                st->fds[fd].wl_rx_len = sizeof reply; st->fds[fd].wl_rx_cursor = 0;
                trace_emit_canary_screenshot(-1, 0 /* no conn_id · canary capture is fd-local */, cw*ch*4);
                printf("[l14a-capture] pid=%u -> canary view @0x%lx %ux%u\n",
                       st->synthetic_pid, (unsigned long)va, cw, ch);
                return (int64_t)len;   /* write() succeeds; the client read()s the 5-word reply */
            }
        }

        /* L14b · wl_seat poll: a Tier-2 client polled the bound wl_seat object.
         * Inject a deterministic synthetic input batch into the client's read
         * buffer so the canary desktop looks "live".  Gated on the bound obj id
         * + opcode 1 so it never fires on get_registry/bind/capture frames. */
        else if (st->tier >= 2
                 && st->fds[fd].wl_seat_obj_id != 0
                 && obj == st->fds[fd].wl_seat_obj_id
                 && opcode == 1) {                          /* sotOs wl_seat poll */
            /* L14b · realistic synthetic input: smooth wl_fixed pointer motion +
             * timed key sequence. Record = {type,a,b,ts_ms}. type1=motion (a,b are
             * wl_fixed 24.8 = px<<8), type2=key (a=keycode,b=state). Deterministic
             * (hand-authored jitter) so the fnv1a gate is reproducible. */
            #define WLFX(px) ((uint32_t)((px) << 8))
            static const uint32_t EV[15][4] = {
                /* 11 smooth pointer steps (700,420)->(760,450), jittered timing */
                {1, WLFX(700), WLFX(420),   0},
                {1, WLFX(706), WLFX(423),  14},
                {1, WLFX(713), WLFX(426),  27},
                {1, WLFX(719), WLFX(429),  39},
                {1, WLFX(726), WLFX(432),  54},
                {1, WLFX(732), WLFX(435),  66},
                {1, WLFX(739), WLFX(438),  81},
                {1, WLFX(745), WLFX(441),  93},
                {1, WLFX(752), WLFX(444), 108},
                {1, WLFX(758), WLFX(447), 121},
                {1, WLFX(760), WLFX(450), 133},
                /* key sequence: 'l' down/up, Enter down/up — real evdev keycodes */
                {2, 38, 1, 360},   /* KEY_L  press   (evdev 38) */
                {2, 38, 0, 432},   /* KEY_L  release */
                {2, 28, 1, 690},   /* KEY_ENTER press (evdev 28) */
                {2, 28, 0, 754},   /* KEY_ENTER release */
            };
            uint32_t batch[1 + 15*4];
            /* S2 buffer guard — use sizeof on the actual member (no type-name guess; sizeof is
             * compile-time even on a runtime ptr). 244 <= 256. */
            _Static_assert(sizeof(uint32_t) * (1 + 15*4) <= sizeof st->fds[fd].wl_rx,
                           "wl_rx too small for the 15-event input batch");
            batch[0] = 15;
            for (int e = 0; e < 15; ++e)
                for (int w = 0; w < 4; ++w) batch[1 + e*4 + w] = EV[e][w];
            memcpy(st->fds[fd].wl_rx, batch, sizeof batch);   /* 244 bytes <= wl_rx[256] */
            st->fds[fd].wl_rx_len = sizeof batch; st->fds[fd].wl_rx_cursor = 0;
            uint32_t hh = 2166136261u; const uint8_t *bp = (const uint8_t*)batch;
            for (size_t i = 0; i < sizeof batch; ++i) { hh ^= bp[i]; hh *= 16777619u; }
            trace_emit_input_inject(-1, 0, 15);
            printf("[l14b-inject] pid=%u 15 events fnv1a=0x%08x\n", st->synthetic_pid, hh);
            return (int64_t)len;
        }

        /* L14b · wl_seat.get_keyboard (opcode 2): deliver a real xkb keymap. Map
         * the orch keymap blob RO into the client + reply [vaddr_lo, vaddr_hi,
         * size, format=1 (XKB_V1)] so the synthetic keyboard is protocol-correct. */
        else if (st->tier >= 2
                 && st->fds[fd].wl_seat_obj_id != 0
                 && obj == st->fds[fd].wl_seat_obj_id
                 && opcode == 2 && orch_keymap_ready()) {
            uint32_t ksize = 0;
            uintptr_t kva = orch_keymap_map_view(&st->client_vspace_abs, LUCAS_KEYMAP_VIEW_BASE, &ksize);
            if (kva) {
                uint32_t reply[4] = { (uint32_t)kva, (uint32_t)(kva >> 32), ksize, 1 /* XKB_V1 */ };
                memcpy(st->fds[fd].wl_rx, reply, sizeof reply);
                st->fds[fd].wl_rx_len = sizeof reply; st->fds[fd].wl_rx_cursor = 0;
                printf("[l14b-keymap] pid=%u -> keymap @0x%lx %u B\n",
                       st->synthetic_pid, (unsigned long)kva, ksize);
                return (int64_t)len;
            }
        }
    }

    /* M4 · observe wl_shm_pool.create_buffer/destroy + wl_buffer.destroy on the
     * direct forward path to maintain the pool refcount.  Acts only on tracked
     * pool/buffer wire-ids (keyed by owner), so wl_surface/xdg/etc never match. */
    if (n_extra == 0 && nwords >= 2) {
        extern void orch_shm_pool_wire_event(uint32_t, uint64_t, uint32_t, uint32_t, uint32_t);
        orch_shm_pool_wire_event((uint32_t)st->synthetic_pid, fd, req[0],
                                 req[1] & 0xFFFFu, nwords >= 3 ? req[2] : 0);
    }

    for (size_t i = 0; i < nwords; ++i)
        seL4_SetMR(i, (seL4_Word)req[i]);
    for (size_t i = 0; i < n_extra; ++i)
        seL4_SetMR(nwords + i, (seL4_Word)extra[i]);

    seL4_MessageInfo_t info  = seL4_MessageInfo_new(0, 0, 0, nwords + n_extra);
    seL4_MessageInfo_t reply = seL4_Call(st->fds[fd].wayland_route_ep, info);
    seL4_Word status = seL4_MessageInfo_get_label(reply);
    if (status != 0) {
        printf("[wayland] pid=%d write fd=%lu · compositor status=%lu -> error\n",
               st->synthetic_pid, (unsigned long)fd, (unsigned long)status);
        return -(int64_t)status;   /* L12-delta · label carries the errno */
    }
    /* v2.6 present · on a wl_surface.commit (opcode 6) the compositor has just
     * blitted the surface into the shared scanout (mapped via gpu_export_to_pd);
     * flush it to the QEMU display NOW — orch is free (the compositor already
     * replied), so this never deadlocks the commit Call above. */
    if (n_extra == 0 && nwords >= 2 && (req[1] & 0xFFFFu) == 6) {
        extern uint8_t *gpu_fb(int *, int *, int *);
        extern void     gpu_flush(int, int, int, int);
        int gw, gh, gs;
        if (gpu_fb(&gw, &gh, &gs)) gpu_flush(0, 0, gw, gh);
    }
    size_t rwords = (size_t)seL4_MessageInfo_get_length(reply);
    if (rwords * 4 > sizeof(st->fds[fd].wl_rx))
        rwords = sizeof(st->fds[fd].wl_rx) / 4;   /* clamp · never overflow wl_rx */

    for (size_t i = 0; i < rwords; ++i) {
        uint32_t w = (uint32_t)seL4_GetMR(i);
        memcpy(&st->fds[fd].wl_rx[i * 4], &w, 4);
    }
    st->fds[fd].wl_rx_len    = (uint16_t)(rwords * 4);
    st->fds[fd].wl_rx_cursor = 0;
    /* (per-request forward trace silenced · M4 · it dominated the serial and
     * slowed window create/destroy churn; the compositor still logs key ops.) */
    return (int64_t)len;
}

/* L12-gamma entry · thin wrapper: forward with no appended sotOs words. */
int64_t lucas_wayland_forward(lucas_state_t *st, uint64_t fd,
                              uint64_t buf_vaddr, uint64_t len)
{
    return lucas_wayland_forward_ex(st, fd, buf_vaddr, len, NULL, 0, -1);
}

/* v2-wl-transport · real libwayland sends a sendmsg byte stream that may pack
 * MULTIPLE Wayland wire messages back-to-back (e.g. get_registry + the
 * roundtrip sync); the compositor parses exactly one message per seL4_Call.
 * Split the stream on wire-header boundaries (size = hdr>>16) and forward each
 * message via forward_ex, ACCUMULATING the per-message replies into `acc` (the
 * caller publishes acc into wl_rx once — forward_ex writes wl_rx[0..] per call,
 * which we'd otherwise clobber on the 2nd message).  base_vaddr is the client
 * address of the stream; each message is re-copied by forward_ex. */
static int64_t lucas_wayland_forward_stream(lucas_state_t *st, uint64_t fd,
                                            uint64_t base_vaddr, uint64_t len,
                                            uint8_t *acc, size_t acc_cap,
                                            size_t *acc_len, int scm_fd)
{
    if (len == 0 || (len % 4) != 0) return -(int64_t)22;   /* EINVAL */
    uint8_t local[LUCAS_WL_MAX_WORDS * 4 * 4];             /* up to 4 messages */
    if (len > sizeof(local)) return -(int64_t)22;          /* EINVAL · batch too large (defer) */
    if (lucas_copy_from_client(st, (uintptr_t)base_vaddr, local, (size_t)len) != 0)
        return -(int64_t)LX_EFAULT;
    uint64_t off = 0;
    while (off + 8 <= len) {
        uint32_t hdr; memcpy(&hdr, local + off + 4, 4);
        uint64_t msg_size = (uint64_t)(hdr >> 16);          /* total bytes incl 8B header */
        if (msg_size < 8 || (msg_size % 4) != 0 || off + msg_size > len)
            return -(int64_t)22;                            /* EINVAL · malformed wire */
        int64_t rc = lucas_wayland_forward_ex(st, fd, base_vaddr + off, msg_size,
                                              NULL, 0, scm_fd);
        if (rc < 0) return rc;
        size_t rlen = st->fds[fd].wl_rx_len;                /* this message's reply */
        if (*acc_len + rlen > acc_cap) rlen = acc_cap - *acc_len;
        memcpy(acc + *acc_len, st->fds[fd].wl_rx, rlen);
        *acc_len += rlen;
        off += msg_size;
    }
    return (int64_t)len;
}

/* x86_64 struct iovec / struct msghdr (LUCAS-local copies). */
struct wl_iovec  { uint64_t iov_base; uint64_t iov_len; };
struct wl_msghdr { uint64_t msg_name; uint32_t msg_namelen; uint32_t _p0;
                   uint64_t msg_iov;  uint64_t msg_iovlen;
                   uint64_t msg_control; uint64_t msg_controllen;
                   int32_t  msg_flags; uint32_t _p1; };
struct wl_cmsghdr { uint64_t cmsg_len; int32_t cmsg_level; int32_t cmsg_type; };  /* 16B */
#define WL_IOV_MAX     1024
#define WL_SOL_SOCKET  1
#define WL_SCM_RIGHTS  1

/* ====================================================================== */
/* v2.7 · live wl_pointer input  (virtio-tablet → honest GTK client)      */
/* ====================================================================== */
/* The sotOs wayland transport is synchronous (client request → compositor
 * reply); there is no async push.  So input rides the client's next poll/read
 * of the wayland fd: when the cursor changes we synthesize REAL wl_pointer wire
 * events into wl_rx (iomux then reports the fd readable → libwayland reads +
 * dispatches them).  Pointer-only — keyboard needs a keymap fd we cannot pass
 * over seL4_Call.  Events are committed at POLL time (lucas_wl_try_stage_input
 * is called from iomux_fd_ready), so a polled-readable fd always has bytes to
 * read — no read()==0 EOF/disconnect race. */

extern int      mouse_state(int *x, int *y, int *btn);     /* orch virtio-tablet  */
extern uint8_t *gpu_fb(int *w, int *h, int *stride);       /* orch scanout dims   */

static uint32_t g_wl_input_serial = 0x5000;   /* monotonic event serial          */
static uint32_t g_wl_input_time   = 1;        /* monotonic ms-ish event timestamp */

/* Map the absolute screen cursor to this client's surface-local px (the window is
 * blitted CENTERED into the scanout).  Returns 1 + fills outs iff a pointer +
 * surface + window-dims + a live tablet are all known; else 0 (e.g. headless). */
static int wl_pointer_sample(lucas_fd_t *e, int *sx, int *sy, int *btn, int *inside)
{
    if (e->wl_pointer_obj_id == 0 || e->wl_surface_obj_id == 0
        || e->wl_win_w == 0 || e->wl_win_h == 0)
        return 0;
    int mx, my, mb;
    if (!mouse_state(&mx, &my, &mb)) return 0;     /* no virtio-tablet / headless */
    int gw = 0, gh = 0, gs = 0;
    if (!gpu_fb(&gw, &gh, &gs) || gw == 0 || gh == 0) return 0;
    int ox = (gw - (int)e->wl_win_w) / 2; if (ox < 0) ox = 0;
    int oy = (gh - (int)e->wl_win_h) / 2; if (oy < 0) oy = 0;
    int x = mx - ox, y = my - oy;
    *sx = x; *sy = y; *btn = mb;
    *inside = (x >= 0 && y >= 0 && x < (int)e->wl_win_w && y < (int)e->wl_win_h);
    return 1;
}

/* True iff a fresh pointer event is pending AND the input buffer is free to take
 * it.  Side-effect-free (the readiness predicate).  Staged input goes to wl_in,
 * but we only stage when wl_rx is ALSO empty so input is never spliced into the
 * middle of a partially-read compositor reply.  Honest clients only (tier < 2):
 * a Tier-2 canary client must never receive live host-pointer input. */
int lucas_wl_input_pending(lucas_state_t *st, lucas_fd_t *e)
{
    if (st->tier >= 2) return 0;                       /* live input · honest clients only */
    if (!e->wayland_connected) return 0;
    if (e->wl_in_cursor < e->wl_in_len) return 0;      /* staged input not yet drained   */
    if (e->wl_rx_cursor < e->wl_rx_len) return 0;      /* a compositor reply pending     */
    int sx, sy, btn, inside;
    if (!wl_pointer_sample(e, &sx, &sy, &btn, &inside)) return 0;
    if (inside != e->wl_ptr_entered) return 1;                  /* enter / leave  */
    if (inside && (sx != e->wl_ptr_x || sy != e->wl_ptr_y
                   || btn != e->wl_ptr_btn)) return 1;          /* motion / button */
    return 0;
}

/* Build the pending wl_pointer events into wl_in (real Wayland wire framing:
 * [obj][size_bytes<<16|opcode][args…], coords in wl_fixed 24.8).  Idempotent:
 * only fills when wl_in is empty + a change exists (so repeated poll-scan calls
 * stage at most one batch).  Returns 1 if it staged. */
int lucas_wl_try_stage_input(lucas_state_t *st, lucas_fd_t *e)
{
    if (!lucas_wl_input_pending(st, e)) return 0;
    int sx, sy, btn, inside;
    if (!wl_pointer_sample(e, &sx, &sy, &btn, &inside)) return 0;

    uint32_t w[24]; size_t n = 0;
    uint32_t ptr = e->wl_pointer_obj_id, surf = e->wl_surface_obj_id;
    uint32_t fxx = (uint32_t)((sx < 0 ? 0 : sx) << 8);   /* wl_fixed 24.8 */
    uint32_t fxy = (uint32_t)((sy < 0 ? 0 : sy) << 8);
    uint32_t t   = (g_wl_input_time += 16);

    if (inside && !e->wl_ptr_entered) {
        uint32_t s = ++g_wl_input_serial;
        w[n++]=ptr; w[n++]=(6u*4u<<16)|0; w[n++]=s; w[n++]=surf; w[n++]=fxx; w[n++]=fxy; /* enter  */
        w[n++]=ptr; w[n++]=(5u*4u<<16)|2; w[n++]=t; w[n++]=fxx; w[n++]=fxy;              /* motion */
        e->wl_ptr_entered = 1;
    } else if (!inside && e->wl_ptr_entered) {
        uint32_t s = ++g_wl_input_serial;
        w[n++]=ptr; w[n++]=(4u*4u<<16)|1; w[n++]=s; w[n++]=surf;                          /* leave  */
        e->wl_ptr_entered = 0;
    } else if (inside) {
        if (sx != e->wl_ptr_x || sy != e->wl_ptr_y) {
            w[n++]=ptr; w[n++]=(5u*4u<<16)|2; w[n++]=t; w[n++]=fxx; w[n++]=fxy;           /* motion */
        }
        if (btn != e->wl_ptr_btn) {
            uint32_t s = ++g_wl_input_serial;
            w[n++]=ptr; w[n++]=(6u*4u<<16)|3; w[n++]=s; w[n++]=t;
            w[n++]=0x110u /* BTN_LEFT */; w[n++]=(btn ? 1u : 0u);                          /* button */
        }
    }
    if (n == 0) return 0;
    w[n++]=ptr; w[n++]=(2u*4u<<16)|5;   /* wl_pointer.frame · ends the event group */

    e->wl_ptr_x = (int16_t)sx; e->wl_ptr_y = (int16_t)sy; e->wl_ptr_btn = (uint8_t)btn;

    size_t bytes = n * 4;
    if (bytes > sizeof e->wl_in) bytes = sizeof e->wl_in;   /* guard · real max 52B */
    memcpy(e->wl_in, w, bytes);
    e->wl_in_len    = (uint16_t)bytes;
    e->wl_in_cursor = 0;
    return 1;
}

int64_t lucas_wayland_drain(lucas_state_t *st, uint64_t fd,
                            uint64_t buf_vaddr, uint64_t count)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET
        || !st->fds[fd].wayland_connected)
        return -(int64_t)LX_EBADF;

    lucas_fd_t *e = &st->fds[fd];
    /* Compositor replies (wl_rx) take priority and are read to completion before
     * any synthesized input (wl_in) — input is never spliced into a partial reply.
     * When wl_rx is drained, deliver staged input (staging fresh if none pending). */
    const uint8_t *src; size_t avail;
    if (e->wl_rx_cursor < e->wl_rx_len) {
        src = &e->wl_rx[e->wl_rx_cursor];
        avail = (size_t)(e->wl_rx_len - e->wl_rx_cursor);
    } else {
        if (e->wl_in_cursor >= e->wl_in_len)
            lucas_wl_try_stage_input(st, e);   /* v2.7 · pull pending pointer input */
        if (e->wl_in_cursor >= e->wl_in_len)
            return 0;   /* EOF · nothing pending */
        src = &e->wl_in[e->wl_in_cursor];
        avail = (size_t)(e->wl_in_len - e->wl_in_cursor);
    }
    size_t n = (count < avail) ? (size_t)count : avail;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, src, n) != 0)
        return -(int64_t)LX_EFAULT;
    if (e->wl_rx_cursor < e->wl_rx_len) e->wl_rx_cursor += (uint16_t)n;
    else                                e->wl_in_cursor += (uint16_t)n;
    return (int64_t)n;
}

/* ------------------------------------------------------------------ */
/* sendto() · sotNet-β-4 · routes UDP through the sotnet stack.        */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_sendto(lucas_state_t *st,
                          uint64_t fd, uint64_t buf_vaddr, uint64_t len,
                          uint64_t flags, uint64_t dest_vaddr, uint64_t dest_len)
{
    (void)flags; (void)dest_len;

    /* Silenced Connection · sotNet-γ Phase 1.  Bytes never reach wire.
     * TIER1-REVOKE-GATES · also bump cap_revoke_count so the operator
     * counter reflects this denial; the silent-drop semantics + the
     * silenced_drops anomaly are preserved for backward compat. */
    if (st->functor && st->functor->writes_silenced) {
        extern void sotnet_record_silenced_drop(uint32_t pid, uint32_t len);
        sotnet_record_silenced_drop(st->synthetic_pid, (uint32_t)len);
        st->cap_revoke_count++;
        printf("[silenced-net] pid=%d tier=1 · sendto fd=%lu len=%lu silently dropped (Silenced Connection · cap_revokes=%u)\n",
               st->synthetic_pid, (unsigned long)fd, (unsigned long)len,
               (unsigned int)st->cap_revoke_count);
        return (int64_t)len;   /* synthetic success */
    }

    if (st->functor && st->functor->is_isolated) {
        /* Peek at the destination port early · DNS UDP queries (dest
         * port 53) must NOT be synth-redirected.  sotnet's DNS
         * subsystem (sotNet-ε) intercepts them downstream and returns
         * the canary IP for known domains, which is the operator-visible
         * narrative for Stage 5.  Synth redirect is the wrong layer
         * for DNS because the synth server doesn't parse the DNS
         * query · it would just synthesize an opaque ACK that gives the
         * malware "Try again" (no response packet on the read side).
         * Let DNS fall through to the real sotnet path. */
        uint32_t dst_ip_be   = 0;
        uint16_t dst_port_be = 0;
        if (dest_vaddr != 0) {
            struct sockaddr_in_min {
                uint16_t family, port_be;
                uint32_t addr_be;
            } __attribute__((packed)) sa;
            memset(&sa, 0, sizeof(sa));
            if (lucas_copy_from_client(st, (uintptr_t)dest_vaddr,
                                       &sa, sizeof(sa)) == 0) {
                dst_ip_be   = sa.addr_be;
                dst_port_be = sa.port_be;
            }
        } else if (fd < LUCAS_MAX_FDS) {
            /* γ-3-γ-2b · connected send() (no dest) · use the connect() peer
             * cached on the fd, so a TLS client's stream send routes to c2p. */
            dst_ip_be   = st->fds[fd].connect_peer_ip_be;
            dst_port_be = (uint16_t)st->fds[fd].connect_peer_port_be;
        }
        uint16_t dst_port_h = (uint16_t)(((dst_port_be & 0xFF) << 8) |
                                         ((dst_port_be >> 8) & 0xFF));
        if (dst_port_h != 53) {
            /* isolated-write path · sotNet-γ Phase 2/3 · N-SYNTH.
             * Bytes are diverted to the synth server.  Return
             * synthetic full-byte-count success without wire egress. */
            /* γ-3-γ-1 · copy the real payload and push it into the c2p ring so
             * the responder sees the exact bytes (not just the length).  Falls
             * back silently to the metadata-only doorbell when the byte channel
             * is disabled. */
            if (orch_bytepipe_ready()) {
                static uint8_t redir_payload[BYTEPIPE_DATA_BYTES];
                uint32_t plen = (uint32_t)len;
                if (plen > BYTEPIPE_DATA_BYTES) plen = BYTEPIPE_DATA_BYTES;
                if (plen && buf_vaddr &&
                    lucas_copy_from_client(st, (uintptr_t)buf_vaddr,
                                           redir_payload, plen) == 0) {
                    bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
                    uint32_t pushed = bytepipe_push(c2p, redir_payload, plen);
                    printf("[sotnet-γ] c2p tx · pid=%d pushed=%u bytes\n",
                           st->synthetic_pid, pushed);
                }
            }

            extern void synth_record_redirect(uint32_t, uint32_t,
                                                uint16_t, uint32_t);
            synth_record_redirect((uint32_t)st->synthetic_pid,
                                    dst_ip_be, dst_port_be, (uint32_t)len);
            printf("[synth-srv] pid=%d sendto fd=%lu len=%lu (synthetic ack · no wire egress)\n",
                   st->synthetic_pid, (unsigned long)fd, (unsigned long)len);

            /* α · PR 4 · mirror the synth redirect to the sotfs WAL
             * so a simreboot can replay the deception event timeline.
             * Direct in-process call · gated by orch's g_wal_attached.
             * src_slot uses procd_slot when bound (PR 10 path) and
             * falls back to synthetic_pid when procd hasn't seen this sotbox
             * yet · keeps the WAL evidence usable on either path. */
            if (g_wal_attached) {
                sotfs_wal_payload_sotnet_synth_t rec = {
                    .src_slot         = (st->procd_slot != 0)
                                          ? st->procd_slot
                                          : (uint32_t)st->synthetic_pid,
                    .dst_ip_be        = dst_ip_be,
                    .dst_port_be      = dst_port_be,
                    .bytes_redirected = (uint32_t)len,
                };
                (void)sotfs_wal_log_sotnet_synth(&rec);
            }
            return (int64_t)len;
        }
        /* else: DNS · fall through to sotnet UDP / DNS subsystem. */
    }

    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    /* If no dest address provided (connected socket path), drop gracefully. */
    if (dest_vaddr == 0) {
        printf("[sotnet-β] pid=%d sendto(fd=%lu, len=%lu) · no dest addr · drop\n",
               st->synthetic_pid, (unsigned long)fd, (unsigned long)len);
        return (int64_t)len;
    }

    /* Copy dest sockaddr_in from client.  sockaddr_in layout:
     *   uint16_t sin_family;   (2 = AF_INET)
     *   uint16_t sin_port;     (BE)
     *   uint32_t sin_addr;     (BE)
     *   uint8_t  pad[8];
     */
    struct {
        uint16_t family;
        uint16_t port_be;
        uint32_t addr_be;
    } __attribute__((packed)) sa;

    if (lucas_copy_from_client(st, (uintptr_t)dest_vaddr, &sa, sizeof(sa)) != 0)
        return -(int64_t)LX_EFAULT;

    if (sa.family != 2 /* AF_INET */) {
        printf("[sotnet-β] pid=%d sendto(fd=%lu) · non-INET family=%u · drop\n",
               st->synthetic_pid, (unsigned long)fd, (unsigned int)sa.family);
        return (int64_t)len;
    }

    /* Copy payload from client (cap at 1400 bytes). */
    if (len > 1400) len = 1400;
    static uint8_t udp_payload[1400];
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, udp_payload, (size_t)len) != 0)
        return -(int64_t)LX_EFAULT;

    /* DNS-SOTBOX-INTERCEPT · UDP:53 hook · parse the query, look up the
     * canary table, synthesize a synth DNS A-record reply, and inject it
     * into the sotbox's recvfrom queue.  Malware sees a normal DNS
     * response · the operator sees the ANOMALY_EV_DNS_HIT event which
     * (via the v0.16.0 dormant rule with pid>=1 gate) auto-promotes the
     * caller to Tier-2.  Subsequent traffic to the answered IP routes to
     * synth.  Non-canary domain / parse failure: fall through to
     * sotnet_send_udp (anomaly pre-commit may still fire).
     *
     * Min DNS query = 12-byte header + 1-byte qname (root) + 4-byte
     * QTYPE+QCLASS = 17 bytes. */
    if (sa.port_be == net_htons(53) && len >= 17) {
        char domain[64];
        int qname_consumed = dns_parse_qname(udp_payload, (size_t)len,
                                              12, domain, sizeof(domain));
        if (qname_consumed > 0) {
            uint32_t answer_ip_be = 0;
            if (dns_lookup((uint32_t)st->synthetic_pid, domain,
                           &answer_ip_be) == 0) {
                static uint8_t resp_buf[256];
                size_t rlen = dns_synth_a_response(
                    udp_payload, (size_t)len, answer_ip_be,
                    resp_buf, sizeof(resp_buf));
                if (rlen > 0) {
                    uint8_t src_ip[4];
                    memcpy(src_ip, &sa.addr_be, 4);
                    sotnet_recv_enqueue((uint32_t)st->synthetic_pid,
                                         src_ip, net_htons(53),
                                         resp_buf, rlen);
                    printf("[dns-intercept] pid=%d · %s -> 0x%08x (synthetic, %zu B)\n",
                           st->synthetic_pid, domain,
                           (unsigned int)net_ntohl(answer_ip_be), rlen);
                    return (int64_t)len;
                }
            }
        }
        /* Non-canary domain or parse failure: fall through to
         * sotnet_send_udp (anomaly pre-commit may still fire). */
    }

    sotnet_send_udp(sa.addr_be, sa.port_be,
                    net_htons(1024), udp_payload, (size_t)len,
                    (uint32_t)st->synthetic_pid);
    return (int64_t)len;
}

/* ------------------------------------------------------------------ */
/* recvfrom() · sotNet-δ-1 · consume sotnet_recv_dequeue (synth RX). */
/* Linux signature:                                                    */
/*   ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,    */
/*                   struct sockaddr *src_addr, socklen_t *addrlen);   */
/*                                                                     */
/* BG2 · blocking semantics: when no payload is queued for this pid    */
/* and the caller did NOT pass MSG_DONTWAIT, we SaveCaller and park    */
/* the sotbox in SOTBOX_STATE_WAITING_FOR_RECV.  The wake-up hook      */
/* below (lucas_recv_wake_waiter) is called from sotnet_recv_enqueue   */
/* when a synth response lands · it drains the queue into the parked */
/* sotbox's vspace and Sends to the saved reply cap.                   */
/* ------------------------------------------------------------------ */

/* recvfrom_deliver: shared between the in-syscall fast path and the
 * deferred wake-up.  Drains one pending entry for `st->synthetic_pid` into
 * the caller's user buffer + src sockaddr.  Returns:
 *   >=0  · bytes delivered (success)
 *   -1   · no pending entry for this pid (caller should retry / park)
 *   -EFAULT/-EBADF style negative errno on copy failure
 *
 * On a -EFAULT path the queue slot has already been consumed (matches
 * existing pre-BG2 behaviour); we surface the errno so the caller can
 * still return a coherent syscall result. */
static int64_t recvfrom_deliver(lucas_state_t *st,
                                 uintptr_t buf_vaddr, size_t buf_size,
                                 uintptr_t addr_vaddr,
                                 uintptr_t addrlen_vaddr)
{
    /* γ-3-γ-2b · TLS/stream mode: a Tier-2 (shadow) sotbox's recv drains the
     * p2c ring directly — multi-KB, partial reads, no 256-byte queue cap, no
     * one-shot EOF.  When the ring is momentarily empty we SPIN-WITH-YIELD:
     * seL4_Yield() lets the equal-priority responder run (it processes the
     * client's flight and fills p2c), then we re-drain.  This is required
     * because orch services this recv inside orch_fault_loop (blocking on the
     * fault EP) — it would NOT reach its main loop to drain p2c / wake a parked
     * waiter, so a classic park here would deadlock.  Yield is cooperative (no
     * busy-spin · returns to us once the responder blocks again).  Bounded:
     * on timeout we return 0 (EOF) so the client fails gracefully, never hangs
     * the boot. */
    {
        extern int      orch_bytepipe_ready(void);
        extern uint32_t orch_bytepipe_p2c_pull(uint8_t *dst, uint32_t max);
        if (st->functor && st->functor->is_isolated && orch_bytepipe_ready()) {
            static uint8_t sbuf[8192];
            uint32_t scap = (buf_size < sizeof(sbuf)) ? (uint32_t)buf_size
                                                      : (uint32_t)sizeof(sbuf);
            uint32_t got = 0;
            for (int spin = 0; spin < 1000000; spin++) {
                got = orch_bytepipe_p2c_pull(sbuf, scap);
                if (got > 0) break;
                seL4_Yield();  /* let the responder run + fill p2c */
            }
            if (got == 0) {
                printf("[tls-net] pid=%d recv · p2c idle after spin · EOF\n",
                       st->synthetic_pid);
                return 0;      /* graceful EOF · client fails, no boot hang */
            }
            if (buf_vaddr && lucas_copy_to_client(st, buf_vaddr, sbuf, got) != 0)
                return -(int64_t)LX_EFAULT;
            if (addr_vaddr && addrlen_vaddr) {
                struct { uint16_t family, port_be; uint32_t addr_be; uint8_t pad[8]; }
                    __attribute__((packed)) sa;
                memset(&sa, 0, sizeof sa); sa.family = 2;
                uint32_t ualen = sizeof sa;
                (void)lucas_copy_from_client(st, addrlen_vaddr, &ualen, sizeof ualen);
                uint32_t wl = ualen < sizeof sa ? ualen : sizeof sa;
                if (wl) (void)lucas_copy_to_client(st, addr_vaddr, &sa, wl);
                uint32_t act = sizeof sa;
                (void)lucas_copy_to_client(st, addrlen_vaddr, &act, sizeof act);
            }
            printf("[tls-net] pid=%d recv · %u B from p2c (stream)\n",
                   st->synthetic_pid, got);
            return (int64_t)got;
        }
    }

    /* Bounded kernel scratch buffer · 512B is enough for synth-tier
     * synthetic UDP replies (SOTNET_RECV_BODY_MAX = 256 currently). */
    uint8_t kbuf[512];
    size_t cap = buf_size;
    if (cap > sizeof(kbuf)) cap = sizeof(kbuf);

    uint8_t  src_ip[4]   = { 0, 0, 0, 0 };
    uint16_t src_port_be = 0;

    int got = sotnet_recv_dequeue(st->synthetic_pid, kbuf, cap, src_ip, &src_port_be);
    if (got < 0) {
        return -1;  /* no pending */
    }

    /* Body length actually delivered is min(orig_len, cap).  dequeue
     * returns the original body length, so clamp to cap for copy-out. */
    size_t out_len = (size_t)got;
    if (out_len > cap) out_len = cap;

    if (out_len && buf_vaddr) {
        if (lucas_copy_to_client(st, buf_vaddr, kbuf, out_len) != 0)
            return -(int64_t)LX_EFAULT;
    }

    /* Fill src sockaddr_in if caller asked for it. */
    if (addr_vaddr && addrlen_vaddr) {
        struct {
            uint16_t family;
            uint16_t port_be;
            uint32_t addr_be;
            uint8_t  pad[8];
        } __attribute__((packed)) sa;
        memset(&sa, 0, sizeof(sa));
        sa.family  = 2;  /* AF_INET */
        sa.port_be = src_port_be;
        sa.addr_be = ((uint32_t)src_ip[0]      ) |
                     ((uint32_t)src_ip[1] <<  8) |
                     ((uint32_t)src_ip[2] << 16) |
                     ((uint32_t)src_ip[3] << 24);

        /* Read caller-provided buffer capacity; clamp our write. */
        uint32_t user_alen = sizeof(sa);
        (void)lucas_copy_from_client(st, addrlen_vaddr,
                                     &user_alen, sizeof(user_alen));
        uint32_t write_len = user_alen < sizeof(sa) ? user_alen : sizeof(sa);
        if (write_len && lucas_copy_to_client(st, addr_vaddr,
                                              &sa, write_len) != 0)
            return -(int64_t)LX_EFAULT;
        uint32_t actual = sizeof(sa);
        (void)lucas_copy_to_client(st, addrlen_vaddr,
                                   &actual, sizeof(actual));
    }

    uint16_t port_host = (uint16_t)(((src_port_be & 0xFF) << 8) |
                                    ((src_port_be >> 8) & 0xFF));
    printf("[recvfrom] pid=%d delivered %zu bytes from %u.%u.%u.%u:%u\n",
           st->synthetic_pid, out_len,
           src_ip[0], src_ip[1], src_ip[2], src_ip[3], port_host);
    return (int64_t)out_len;
}

int64_t lucas_sys_recvfrom(lucas_state_t *st,
                            uint64_t fd, uint64_t buf_vaddr, uint64_t buf_size,
                            uint64_t flags, uint64_t addr_vaddr,
                            uint64_t addrlen_vaddr)
{
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    /* MSG_DONTWAIT = 0x40 on Linux x86_64. */
    const uint64_t MSG_DONTWAIT = 0x40;
    int nonblock = (flags & MSG_DONTWAIT) ? 1 : 0;

    /* N-SYNTH · synth-redirected fd · synthesize an HTTP 200 OK
     * reply on the FIRST recv, then return 0 (EOF) on subsequent calls so
     * Python's recv-loop terminates cleanly.  Bypasses the recvfrom_deliver
     * queue and the BG2 park path entirely · the synthesized reply lives
     * in a static const ROM string with no IPC round-trip required.
     *
     * Bounded by buf_size (caller's buffer capacity).  Source address is
     * not filled when caller passes addr_vaddr=0 (Python's `recv` always
     * does); if non-zero we synthesize a plausible peer sockaddr_in
     * (the connect-time peer · zeroed for now since N-CONNECT owns the
     * fd↔peer mapping). */
    /* POSIX · recv with a 0-size buffer returns 0 without consuming. */
    if (is_synth_redirected(st, fd) && buf_size == 0) {
        return 0;
    }
    /* γ-3-γ-2b · STREAM MODE (byte-pipe on): skip the legacy one-shot
     * HTTP-stub / 256-queue / EOF path entirely and fall through to the
     * normal recvfrom_deliver→park flow below, which drains the p2c ring as a
     * stream (multi-KB · partial reads · no one-shot EOF · block-on-empty).
     * The legacy block runs ONLY when the byte channel is disabled. */
    if (is_synth_redirected(st, fd) && !orch_bytepipe_ready()) {
        if (st->fds[fd].synth_recv_consumed) {
            /* Subsequent recv → 0 (EOF).  Lets `c2.recv(1024)` loops
             * terminate after the single ACK without spinning. */
            printf("[synth-srv] pid=%d recv fd=%lu · EOF (already consumed)\n",
                   st->synthetic_pid, (unsigned long)fd);
            return 0;
        }
        /* γ-3-γ-1 · prefer a real ring-fed reply if the responder pushed one
         * for this pid (delivered into the pending_recv queue via the p2c
         * drain).  Falls through to the static stub when the queue is empty,
         * preserving the existing single-ACK demo behavior. */
        {
            int64_t qr = recvfrom_deliver(st, (uintptr_t)buf_vaddr,
                                          (size_t)buf_size,
                                          (uintptr_t)addr_vaddr,
                                          (uintptr_t)addrlen_vaddr);
            if (qr != -1) {
                st->fds[fd].synth_recv_consumed = 1;
                printf("[synth-srv] pid=%d recv fd=%lu · %lld B (ring-fed reply)\n",
                       st->synthetic_pid, (unsigned long)fd, (long long)qr);
                return qr;
            }
        }
        size_t reply_len = sizeof(SYNTH_HTTP_REPLY) - 1;  /* strip NUL */
        size_t out_len   = (buf_size < reply_len) ? (size_t)buf_size : reply_len;
        if (out_len && buf_vaddr) {
            if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr,
                                     SYNTH_HTTP_REPLY, out_len) != 0)
                return -(int64_t)LX_EFAULT;
        }
        /* Fill peer sockaddr_in (0.0.0.0:0 placeholder) if caller asked. */
        if (addr_vaddr && addrlen_vaddr) {
            struct {
                uint16_t family;
                uint16_t port_be;
                uint32_t addr_be;
                uint8_t  pad[8];
            } __attribute__((packed)) sa;
            memset(&sa, 0, sizeof(sa));
            sa.family = 2;  /* AF_INET */
            uint32_t user_alen = sizeof(sa);
            (void)lucas_copy_from_client(st, (uintptr_t)addrlen_vaddr,
                                         &user_alen, sizeof(user_alen));
            uint32_t write_len = user_alen < sizeof(sa) ? user_alen : sizeof(sa);
            if (write_len && lucas_copy_to_client(st, (uintptr_t)addr_vaddr,
                                                  &sa, write_len) != 0)
                return -(int64_t)LX_EFAULT;
            uint32_t actual = sizeof(sa);
            (void)lucas_copy_to_client(st, (uintptr_t)addrlen_vaddr,
                                       &actual, sizeof(actual));
        }
        st->fds[fd].synth_recv_consumed = 1;
        printf("[synth-srv] pid=%d recv fd=%lu · HTTP/1.1 200 OK (%zu B synthetic)\n",
               st->synthetic_pid, (unsigned long)fd, out_len);
        return (int64_t)out_len;
    }

    int64_t r = recvfrom_deliver(st,
                                  (uintptr_t)buf_vaddr, (size_t)buf_size,
                                  (uintptr_t)addr_vaddr,
                                  (uintptr_t)addrlen_vaddr);
    if (r != -1) {
        /* Fast path: either delivered bytes or a copy-fault errno. */
        return r;
    }

    /* No pending recv for this pid. */
    if (nonblock) {
        printf("[sotnet-δ] pid=%d recvfrom(fd=%lu) · no pending · -EAGAIN\n",
               st->synthetic_pid, (unsigned long)fd);
        return -(int64_t)11;  /* EAGAIN */
    }

    /* BG2 · blocking recvfrom: park the sotbox.  SaveCaller mirrors the
     * pattern in src/orch/pipe.c (pipe_read parking) · the wake-up path
     * Sends to this cap once a synth response lands. */
    seL4_CPtr cslot;
    if (vka_cspace_alloc(st->vka, &cslot) != 0) {
        printf("[sotnet-δ] pid=%d recvfrom park · vka_cspace_alloc FAILED · -EAGAIN\n",
               st->synthetic_pid);
        return -(int64_t)11;  /* EAGAIN · best-effort fall back */
    }
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    int err = seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth);
    if (err) {
        vka_cspace_free(st->vka, cslot);
        printf("[sotnet-δ] pid=%d recvfrom park · SaveCaller FAILED (err=%d) · -EAGAIN\n",
               st->synthetic_pid, err);
        return -(int64_t)11;
    }

    st->waiting_reply_cap         = cslot;
    st->waiting_recv_fd           = (int)fd;
    st->waiting_recv_buf_vaddr    = (uintptr_t)buf_vaddr;
    st->waiting_recv_buf_size     = (size_t)buf_size;
    st->waiting_recv_addr_vaddr   = (uintptr_t)addr_vaddr;
    st->waiting_recv_addrlen_vaddr = (uintptr_t)addrlen_vaddr;
    st->state                     = SOTBOX_STATE_WAITING_FOR_RECV;
    printf("[sotnet-δ] PARK recvfrom pid=%d fd=%lu buf_size=%lu cslot=%lu\n",
           st->synthetic_pid, (unsigned long)fd, (unsigned long)buf_size,
           (unsigned long)cslot);
    return LUCAS_WAIT4_DEFERRED;
}

/* ------------------------------------------------------------------ */
/* BG2 · wake-up hook · called by sotnet_recv_enqueue when a payload   */
/* lands for `pid`.  If a sotbox is parked in WAITING_FOR_RECV with    */
/* matching synthetic_pid, drain one queue entry into its vspace and Send   */
/* to the saved reply cap.  No-op if no parked waiter matches.         */
/*                                                                     */
/* Returns 1 if a waiter was woken, 0 otherwise.                       */
/* ------------------------------------------------------------------ */
extern lucas_state_t *sotbox_get_slot(int i);
#ifndef SOTBOX_MAX_SLOTS
#define SOTBOX_MAX_SLOTS 8  /* fall-back · matches include/orch/sotbox.h */
#endif

int lucas_recv_wake_waiter(uint32_t pid)
{
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        if (st->state != SOTBOX_STATE_WAITING_FOR_RECV) continue;
        if ((uint32_t)st->synthetic_pid != pid) continue;

        /* Drain one queued entry into the parked sotbox's vspace.  The
         * deliver helper returns -1 only when the queue is empty for this
         * pid · since this wake hook is called immediately after enqueue,
         * a -1 here would mean a race with another consumer · safely
         * leave the sotbox parked for the next enqueue. */
        int64_t r = recvfrom_deliver(st,
                                      st->waiting_recv_buf_vaddr,
                                      st->waiting_recv_buf_size,
                                      st->waiting_recv_addr_vaddr,
                                      st->waiting_recv_addrlen_vaddr);
        if (r == -1) {
            printf("[sotnet-δ] WAKE recv pid=%u · queue empty (race) · stay parked\n",
                   pid);
            return 0;
        }

        /* Unblock: rewrite RAX/RIP and Send to the saved reply cap.
         * Same epilogue as pipe_resume_sotbox / epoll_resume_sotbox. */
        seL4_UserContext regs;
        if (seL4_TCB_ReadRegisters(st->client_tcb, false, 0, 18, &regs) == 0) {
            regs.rax = (uint64_t)r;
            regs.rip += 2;          /* advance past syscall instruction */
            regs.rcx  = regs.rip;
            regs.r11  = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
            printf("[l:wr-handlers_net:553] tcb=%lu rax=0x%lx rip=0x%lx (recvfrom_wake)\n",
                   (unsigned long)st->client_tcb,
                   (unsigned long)regs.rax,
                   (unsigned long)regs.rip);
#endif
            seL4_TCB_WriteRegisters(st->client_tcb, false, 0, 18, &regs);
        }
        seL4_Send(st->waiting_reply_cap, seL4_MessageInfo_new(0, 0, 0, 0));
        vka_cspace_free(st->vka, st->waiting_reply_cap);

        st->waiting_reply_cap          = 0;
        st->waiting_recv_fd            = 0;
        st->waiting_recv_buf_vaddr     = 0;
        st->waiting_recv_buf_size      = 0;
        st->waiting_recv_addr_vaddr    = 0;
        st->waiting_recv_addrlen_vaddr = 0;
        st->state                      = SOTBOX_STATE_RUNNING;
        printf("[sotnet-δ] WAKE recvfrom pid=%u · %lld bytes delivered\n",
               pid, (long long)r);
        return 1;
    }
    return 0;
}

/* γ-3-γ-2b · is a sotbox parked in recvfrom for `pid`?  Used by orch's p2c
 * drain to decide whether to wake the waiter (stream delivery) vs leave the
 * bytes in p2c for its next recvfrom.  Mirrors the wake scan. */
int lucas_recv_waiter_present(uint32_t pid)
{
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        if (st->state != SOTBOX_STATE_WAITING_FOR_RECV) continue;
        if ((uint32_t)st->synthetic_pid == pid) return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* sottrace v1 · accept wake-up hook · called by tcp_server_on_ack     */
/* when a handshake reaches ESTABLISHED (a conn becomes accept-ready). */
/* If a sotbox is parked in WAITING_FOR_ACCEPT, dequeue the conn via   */
/* do_accept, rewrite RAX=new_fd and Send to the saved reply cap.      */
/* No-op (returns 0) when no box is parked or the queue is still empty */
/* (race · stay parked for the next ESTABLISHED).                      */
/*                                                                     */
/* Returns 1 if a waiter was woken, 0 otherwise.                       */
/* ------------------------------------------------------------------ */
int lucas_accept_wake_waiter(void)
{
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        if (st->state != SOTBOX_STATE_WAITING_FOR_ACCEPT) continue;

        /* Dequeue one completed conn into a fresh fd.  do_accept returns the
         * EAGAIN anomaly when the queue is still empty (race with another
         * consumer) · safely leave the sotbox parked for the next wake. */
        int64_t r = do_accept(st, st->waiting_accept_fd,
                              st->waiting_accept_addr_vaddr,
                              st->waiting_accept_addrlen_vaddr);
        if (r == -(int64_t)11) {
            printf("[sotnet] WAKE accept pid=%d · queue empty (race) · stay parked\n",
                   st->synthetic_pid);
            return 0;
        }

        /* Unblock: rewrite RAX/RIP and Send to the saved reply cap.
         * Same epilogue as recvfrom_wake (rip+=2, rcx, r11, WriteRegisters). */
        seL4_UserContext regs;
        if (seL4_TCB_ReadRegisters(st->client_tcb, false, 0, 18, &regs) == 0) {
            regs.rax = (uint64_t)r;
            regs.rip += 2;          /* advance past syscall instruction */
            regs.rcx  = regs.rip;
            regs.r11  = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
            printf("[l:wr-handlers_net] tcb=%lu rax=0x%lx rip=0x%lx (accept_wake)\n",
                   (unsigned long)st->client_tcb,
                   (unsigned long)regs.rax,
                   (unsigned long)regs.rip);
#endif
            seL4_TCB_WriteRegisters(st->client_tcb, false, 0, 18, &regs);
        }
        seL4_Send(st->waiting_reply_cap, seL4_MessageInfo_new(0, 0, 0, 0));
        vka_cspace_free(st->vka, st->waiting_reply_cap);

        st->waiting_reply_cap            = 0;
        st->waiting_accept_fd            = 0;
        st->waiting_accept_addr_vaddr    = 0;
        st->waiting_accept_addrlen_vaddr = 0;
        st->state                        = SOTBOX_STATE_RUNNING;
        printf("[sotnet] WAKE accept pid=%d · fd=%lld delivered\n",
               st->synthetic_pid, (long long)r);
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* sendmsg() · no-op success.                                          */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_sendmsg(lucas_state_t *st,
                           uint64_t fd, uint64_t msg_vaddr, uint64_t _2,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    struct wl_msghdr mh;
    if (lucas_copy_from_client(st, (uintptr_t)msg_vaddr, &mh, sizeof(mh)) != 0)
        return -(int64_t)LX_EFAULT;
    if ((int64_t)mh.msg_iovlen < 0 || mh.msg_iovlen > WL_IOV_MAX)
        return -(int64_t)22;   /* EINVAL */

    /* Non-Wayland sockets: preserve the legacy no-op-success (claim sent). */
    if (!st->fds[fd].wayland_connected) {
        int64_t tot = 0;
        for (uint64_t i = 0; i < mh.msg_iovlen; ++i) {
            struct wl_iovec iov;
            if (lucas_copy_from_client(st, (uintptr_t)(mh.msg_iov + i * sizeof(iov)),
                                       &iov, sizeof(iov)) != 0) break;
            tot += (int64_t)iov.iov_len;
        }
        printf("[sotnet-α] pid=%d sendmsg(fd=%lu) → %lld (non-wl stub)\n",
               st->synthetic_pid, (unsigned long)fd, (long long)tot);
        return tot;
    }

    /* Wayland: gather iovecs, split into wire messages, forward each, then
     * publish the accumulated compositor replies into wl_rx for the next
     * recvmsg/read.  SCM_RIGHTS (msg_control): wl_shm.create_pool passes the
     * pool memfd here — extract the first SCM_RIGHTS fd and hand it to the
     * forwarder, which maps the pool into the compositor (the real-libwayland
     * analogue of the hand-rolled 5-word create_pool). */
    int scm_fd = -1;
    if (mh.msg_control != 0 && mh.msg_controllen >= sizeof(struct wl_cmsghdr) + 4) {
        struct wl_cmsghdr ch;
        if (lucas_copy_from_client(st, (uintptr_t)mh.msg_control, &ch, sizeof(ch)) == 0
            && ch.cmsg_level == WL_SOL_SOCKET && ch.cmsg_type == WL_SCM_RIGHTS) {
            uint32_t f;
            if (lucas_copy_from_client(st, (uintptr_t)(mh.msg_control + sizeof(ch)),
                                       &f, 4) == 0) {
                scm_fd = (int)f;
                printf("[wayland] pid=%d sendmsg · SCM_RIGHTS fd=%d (pool memfd)\n",
                       st->synthetic_pid, scm_fd);
            }
        }
    }
    uint8_t acc[256]; size_t acc_len = 0;
    int64_t total = 0;
    for (uint64_t i = 0; i < mh.msg_iovlen; ++i) {
        struct wl_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(mh.msg_iov + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return (total > 0) ? total : -(int64_t)LX_EFAULT;
        if (iov.iov_len == 0) continue;
        int64_t rc = lucas_wayland_forward_stream(st, fd, iov.iov_base, iov.iov_len,
                                                  acc, sizeof(acc), &acc_len, scm_fd);
        if (rc < 0) return (total > 0) ? total : rc;
        total += rc;
    }
    if (acc_len > sizeof(st->fds[fd].wl_rx)) acc_len = sizeof(st->fds[fd].wl_rx);
    memcpy(st->fds[fd].wl_rx, acc, acc_len);
    st->fds[fd].wl_rx_len    = (uint16_t)acc_len;
    st->fds[fd].wl_rx_cursor = 0;
    printf("[wayland] pid=%d sendmsg fd=%lu · %lld bytes forwarded · reply %zu bytes buffered\n",
           st->synthetic_pid, (unsigned long)fd, (long long)total, acc_len);
    return total;
}

/* ------------------------------------------------------------------ */
/* recvmsg() · Wayland: drain buffered compositor reply (wl_rx) into the  */
/* iovecs; -EAGAIN when empty (libwayland sets the fd non-blocking).      */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_recvmsg(lucas_state_t *st,
                           uint64_t fd, uint64_t msg_vaddr, uint64_t _2,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    if (!st->fds[fd].wayland_connected) {
        printf("[sotnet-α] pid=%d recvmsg(fd=%lu) → 0 (EOF · non-wl stub)\n",
               st->synthetic_pid, (unsigned long)fd);
        return 0;
    }
    struct wl_msghdr mh;
    if (lucas_copy_from_client(st, (uintptr_t)msg_vaddr, &mh, sizeof(mh)) != 0)
        return -(int64_t)LX_EFAULT;
    if ((int64_t)mh.msg_iovlen < 0 || mh.msg_iovlen > WL_IOV_MAX)
        return -(int64_t)22;   /* EINVAL */
    int64_t total = 0;
    for (uint64_t i = 0; i < mh.msg_iovlen; ++i) {
        struct wl_iovec iov;
        if (lucas_copy_from_client(st, (uintptr_t)(mh.msg_iov + i * sizeof(iov)),
                                   &iov, sizeof(iov)) != 0)
            return (total > 0) ? total : -(int64_t)LX_EFAULT;
        if (iov.iov_len == 0) continue;
        int64_t n = lucas_wayland_drain(st, fd, iov.iov_base, iov.iov_len);
        if (n < 0) return (total > 0) ? total : n;
        total += n;
        if ((uint64_t)n < iov.iov_len) break;   /* wl_rx exhausted */
    }
    /* Clear msg_controllen (offset 40) + msg_flags (offset 48) so libwayland
     * does not see a stale MSG_CTRUNC. */
    uint64_t z64 = 0; uint32_t z32 = 0;
    lucas_copy_to_client(st, (uintptr_t)(msg_vaddr + 40), &z64, 8);
    lucas_copy_to_client(st, (uintptr_t)(msg_vaddr + 48), &z32, 4);
    if (total == 0) return -(int64_t)11;   /* EAGAIN · non-blocking, no data yet */
    return total;
}

/* ------------------------------------------------------------------ */
/* shutdown() · no-op success.                                         */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_shutdown(lucas_state_t *st,
                            uint64_t fd, uint64_t how,
                            uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)how; (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d shutdown(fd=%lu, how=%lu) → 0 (stub)\n",
           st->synthetic_pid, (unsigned long)fd, (unsigned long)how);
    return 0;
}

/* ------------------------------------------------------------------ */
/* getsockname() · stub: no address filled in.                         */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_getsockname(lucas_state_t *st,
                               uint64_t fd, uint64_t _1, uint64_t _2,
                               uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d getsockname(fd=%lu) → 0 (stub · no addr filled)\n",
           st->synthetic_pid, (unsigned long)fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* getpeername() · -ENOTCONN; no connection in Phase α.               */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_getpeername(lucas_state_t *st,
                               uint64_t fd, uint64_t _1, uint64_t _2,
                               uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d getpeername(fd=%lu) → -ENOTCONN (Phase α stub)\n",
           st->synthetic_pid, (unsigned long)fd);
    return -(int64_t)107;  /* ENOTCONN */
}

/* ------------------------------------------------------------------ */
/* setsockopt() · no-op success; options silently accepted.            */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_setsockopt(lucas_state_t *st,
                              uint64_t fd, uint64_t level, uint64_t optname,
                              uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d setsockopt(fd=%lu, level=%lu, opt=%lu) → 0 (stub)\n",
           st->synthetic_pid, (unsigned long)fd,
           (unsigned long)level, (unsigned long)optname);
    return 0;
}

/* ------------------------------------------------------------------ */
/* getsockopt() · no-op success; no option values written.            */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_getsockopt(lucas_state_t *st,
                              uint64_t fd, uint64_t level, uint64_t optname,
                              uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d getsockopt(fd=%lu, level=%lu, opt=%lu) → 0 (stub)\n",
           st->synthetic_pid, (unsigned long)fd,
           (unsigned long)level, (unsigned long)optname);
    return 0;
}

/* ------------------------------------------------------------------ */
/* socketpair() · allocate two connected stub fds and write to client. */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_socketpair(lucas_state_t *st,
                              uint64_t family, uint64_t type, uint64_t protocol,
                              uint64_t fds_vaddr, uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    int fd1 = alloc_sotnet_fd(st, (int)family, (int)type, (int)protocol);
    if (fd1 < 0) return (int64_t)fd1;
    int fd2 = alloc_sotnet_fd(st, (int)family, (int)type, (int)protocol);
    if (fd2 < 0) {
        st->fds[fd1].kind = LUCAS_FD_INVALID;
        return (int64_t)fd2;
    }
    int32_t pair[2] = { fd1, fd2 };
    if (lucas_copy_to_client(st, (uintptr_t)fds_vaddr,
                              pair, sizeof(pair)) != 0) {
        st->fds[fd1].kind = LUCAS_FD_INVALID;
        st->fds[fd2].kind = LUCAS_FD_INVALID;
        return -(int64_t)LX_EFAULT;
    }
    printf("[sotnet-α] pid=%d socketpair(family=%lu, type=%lu) → fds=[%d, %d] (stub)\n",
           st->synthetic_pid,
           (unsigned long)family, (unsigned long)type, fd1, fd2);
    return 0;
}
