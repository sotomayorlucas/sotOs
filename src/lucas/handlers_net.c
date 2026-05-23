/*
 * sotOs · LUCAS · sotNet-α · socket syscall ABI stubs (spec §12.8.4).
 *
 * No actual network operations yet · these handlers return coherent
 * values so binaries calling socket() don't crash on ENOSYS.  Phase
 * β wires the IPC channel to sotOs-net-stack; Phase γ adds the STAR
 * tiers (Ghost Connection / Phantom Internet).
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

/* Byte-swap helper (no <arpa/inet.h> in seL4 muslc env). */
static inline uint16_t net_htons(uint16_t v) {
    return (uint16_t)((v << 8) | (v >> 8));
}

/* δ-1 default local port (BE) used until lucas_sys_bind stores a real port.
 * 80 → BE = 0x5000 = 20480. */
static inline uint16_t lucas_default_local_port_be(void) {
    return net_htons(80);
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
    int fd = alloc_sotnet_fd(st, (int)family, (int)type, (int)protocol);
    printf("[sotnet-α] pid=%d socket(family=%lu, type=%lu, protocol=%lu) → fd=%d\n",
           st->fake_pid,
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
           st->fake_pid, (unsigned long)fd, (unsigned long)addrlen);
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
               st->fake_pid, (unsigned long)backlog);
        return -(int64_t)98;   /* EADDRINUSE · all TCP conn slots taken or port already LISTEN */
    }
    printf("[listen] pid=%d port=%u backlog=%d\n",
           st->fake_pid, 80, (int)backlog);
    return 0;
}

/* ------------------------------------------------------------------ */
/* accept() · sotNet-δ-1 · dequeue an ESTABLISHED conn from the LISTEN  */
/* slot.  Returns -EAGAIN if no completed handshakes are pending.       */
/* On success, allocates a fresh LUCAS_FD_SOCKET fd for the new conn    */
/* and fills *addr_out / *addrlen_out (when non-NULL) with the peer.    */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_accept(lucas_state_t *st,
                          uint64_t fd, uint64_t addr_vaddr,
                          uint64_t addrlen_vaddr,
                          uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    uint16_t local_port_be = lucas_default_local_port_be();
    struct tcp_conn *conn = tcp_accept_dequeue(local_port_be);
    if (!conn) {
        return -(int64_t)11;  /* EAGAIN */
    }

    /* Allocate a new fd for the accepted connection.  Inherit family/type
     * from the listening socket's flags stash (high/low 16 bits). */
    int family = (int)((st->fds[fd].flags >> 16) & 0xFFFF);
    int type   = (int)( st->fds[fd].flags        & 0xFFFF);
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
            return -(int64_t)LX_EFAULT;
        }
        uint32_t actual = sizeof(sa);
        (void)lucas_copy_to_client(st, (uintptr_t)addrlen_vaddr,
                                   &actual, sizeof(actual));
    }

    uint32_t rip = conn->remote_ip_be;
    uint16_t rport_host = (uint16_t)(((conn->remote_port_be & 0xFF) << 8) |
                                     ((conn->remote_port_be >> 8) & 0xFF));
    printf("[accept] pid=%d new conn from %u.%u.%u.%u:%u fd=%d\n",
           st->fake_pid,
           (unsigned)( rip        & 0xFF),
           (unsigned)((rip >>  8) & 0xFF),
           (unsigned)((rip >> 16) & 0xFF),
           (unsigned)((rip >> 24) & 0xFF),
           (unsigned)rport_host, new_fd);
    return (int64_t)new_fd;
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
    (void)addrlen; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    /* Parse sockaddr_in from client. */
    struct {
        uint16_t family;
        uint16_t port_be;
        uint32_t addr_be;
    } __attribute__((packed)) sa;

    if (lucas_copy_from_client(st, (uintptr_t)addr_vaddr, &sa, sizeof(sa)) != 0)
        return -(int64_t)LX_EFAULT;

    if (sa.family != 2 /* AF_INET */) {
        printf("[connect] pid=%d non-INET family=%u · -ECONNREFUSED\n",
               st->fake_pid, (unsigned int)sa.family);
        return -(int64_t)111;  /* ECONNREFUSED */
    }

    /* Pretty-print dotted quad + host-order port for logs. */
    uint8_t  a = (uint8_t)(sa.addr_be      );
    uint8_t  b = (uint8_t)(sa.addr_be >>  8);
    uint8_t  c = (uint8_t)(sa.addr_be >> 16);
    uint8_t  d = (uint8_t)(sa.addr_be >> 24);
    uint16_t port_host = (uint16_t)(((sa.port_be & 0xFF) << 8) |
                                    ((sa.port_be >> 8) & 0xFF));

    struct tcp_conn *conn = tcp_active_open(sa.addr_be, sa.port_be);
    if (!conn) {
        printf("[connect] pid=%d → %u.%u.%u.%u:%u no conn slot · -ENOBUFS\n",
               st->fake_pid, a, b, c, d, port_host);
        return -(int64_t)105;  /* ENOBUFS */
    }

    /* Synchronous poll · drive RX + timer for up to 100 ticks. */
    for (int i = 0; i < 100; ++i) {
        (void)sotnet_poll();
        tcp_timer_tick();

        /* conn struct may be cleared by tcp_conn_free on RST · state
         * field then reads as 0 = TCP_STATE_CLOSED, which is what we
         * want for the refused branch. */
        if (conn->state == TCP_STATE_ESTABLISHED) {
            printf("[connect] pid=%d → %u.%u.%u.%u:%u ESTABLISHED\n",
                   st->fake_pid, a, b, c, d, port_host);
            return 0;
        }
        if (conn->state == TCP_STATE_CLOSED) {
            printf("[connect] pid=%d → %u.%u.%u.%u:%u REFUSED\n",
                   st->fake_pid, a, b, c, d, port_host);
            return -(int64_t)111;  /* ECONNREFUSED */
        }
        /* else still SYN_SENT · continue spinning. */
    }

    printf("[connect] pid=%d → %u.%u.%u.%u:%u TIMEOUT\n",
           st->fake_pid, a, b, c, d, port_host);
    /* Free the still-pending conn so we don't leak the slot. */
    tcp_close(conn);
    return -(int64_t)110;  /* ETIMEDOUT */
}

/* ------------------------------------------------------------------ */
/* sendto() · sotNet-β-4 · routes UDP through the sotnet stack.        */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_sendto(lucas_state_t *st,
                          uint64_t fd, uint64_t buf_vaddr, uint64_t len,
                          uint64_t flags, uint64_t dest_vaddr, uint64_t dest_len)
{
    (void)flags; (void)dest_len;

    /* Ghost Connection · sotNet-γ Phase 1.  Bytes never reach wire. */
    if (st->functor && st->functor->is_ghost) {
        extern void sotnet_record_ghost_drop(uint32_t pid, uint32_t len);
        sotnet_record_ghost_drop(st->fake_pid, (uint32_t)len);
        printf("[gnet] pid=%d tier=1 · sendto fd=%lu len=%lu silently dropped (Ghost Connection)\n",
               st->fake_pid, (unsigned long)fd, (unsigned long)len);
        return (int64_t)len;   /* synthetic success */
    }

    if (st->functor && st->functor->is_shadow) {
        /* Mirror Phantom · sotNet-γ Phase 2 scaffold.  Bytes would be
         * diverted to sotOs-net-phantom · Phase 3 implements that. */
        extern void phantom_record_redirect(uint32_t, uint32_t, uint16_t, uint32_t);
        /* Quick read of dst sockaddr_in for the log · best-effort. */
        struct sockaddr_in_min { uint16_t family, port_be; uint32_t addr_be; } __attribute__((packed)) sa;
        memset(&sa, 0, sizeof(sa));
        lucas_copy_from_client(st, dest_vaddr, &sa, sizeof(sa));
        phantom_record_redirect(st->fake_pid, sa.addr_be, sa.port_be, (uint32_t)len);
        return (int64_t)len;
    }

    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;

    /* If no dest address provided (connected socket path), drop gracefully. */
    if (dest_vaddr == 0) {
        printf("[sotnet-β] pid=%d sendto(fd=%lu, len=%lu) · no dest addr · drop\n",
               st->fake_pid, (unsigned long)fd, (unsigned long)len);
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
               st->fake_pid, (unsigned long)fd, (unsigned int)sa.family);
        return (int64_t)len;
    }

    /* Copy payload from client (cap at 1400 bytes). */
    if (len > 1400) len = 1400;
    static uint8_t udp_payload[1400];
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, udp_payload, (size_t)len) != 0)
        return -(int64_t)LX_EFAULT;

    sotnet_send_udp(sa.addr_be, sa.port_be,
                    net_htons(1024), udp_payload, (size_t)len);
    return (int64_t)len;
}

/* ------------------------------------------------------------------ */
/* recvfrom() · sotNet-δ-1 · consume sotnet_recv_dequeue (phantom RX). */
/* Linux signature:                                                    */
/*   ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,    */
/*                   struct sockaddr *src_addr, socklen_t *addrlen);   */
/* ------------------------------------------------------------------ */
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

    /* Bounded kernel scratch buffer · 512B is enough for phantom-tier
     * synthetic UDP replies (SOTNET_RECV_BODY_MAX = 256 currently). */
    uint8_t kbuf[512];
    size_t cap = (size_t)buf_size;
    if (cap > sizeof(kbuf)) cap = sizeof(kbuf);

    uint8_t  src_ip[4]   = { 0, 0, 0, 0 };
    uint16_t src_port_be = 0;

    int got = sotnet_recv_dequeue(st->fake_pid, kbuf, cap, src_ip, &src_port_be);
    if (got < 0) {
        /* No pending recv for this pid.
         * TODO(δ-2): for blocking sockets, park sotbox in
         * SOTBOX_STATE_WAITING_FOR_RECV instead of returning -EAGAIN. */
        (void)nonblock;
        printf("[sotnet-δ] pid=%d recvfrom(fd=%lu) · no pending · -EAGAIN\n",
               st->fake_pid, (unsigned long)fd);
        return -(int64_t)11;  /* EAGAIN */
    }

    /* Body length actually delivered is min(orig_len, cap).  dequeue
     * returns the original body length, so clamp to cap for copy-out. */
    size_t out_len = (size_t)got;
    if (out_len > cap) out_len = cap;

    if (out_len && buf_vaddr) {
        if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr,
                                  kbuf, out_len) != 0)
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

    uint16_t port_host = (uint16_t)(((src_port_be & 0xFF) << 8) |
                                    ((src_port_be >> 8) & 0xFF));
    printf("[recvfrom] pid=%d delivered %zu bytes from %u.%u.%u.%u:%u\n",
           st->fake_pid, out_len,
           src_ip[0], src_ip[1], src_ip[2], src_ip[3], port_host);
    return (int64_t)out_len;
}

/* ------------------------------------------------------------------ */
/* sendmsg() · no-op success.                                          */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_sendmsg(lucas_state_t *st,
                           uint64_t fd, uint64_t _1, uint64_t _2,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d sendmsg(fd=%lu) → 0 (stub)\n",
           st->fake_pid, (unsigned long)fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* recvmsg() · return 0 (EOF).                                         */
/* ------------------------------------------------------------------ */
int64_t lucas_sys_recvmsg(lucas_state_t *st,
                           uint64_t fd, uint64_t _1, uint64_t _2,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS || st->fds[fd].kind != LUCAS_FD_SOCKET)
        return -(int64_t)LX_EBADF;
    printf("[sotnet-α] pid=%d recvmsg(fd=%lu) → 0 (EOF · Phase α stub)\n",
           st->fake_pid, (unsigned long)fd);
    return 0;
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
           st->fake_pid, (unsigned long)fd, (unsigned long)how);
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
           st->fake_pid, (unsigned long)fd);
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
           st->fake_pid, (unsigned long)fd);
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
           st->fake_pid, (unsigned long)fd,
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
           st->fake_pid, (unsigned long)fd,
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
           st->fake_pid,
           (unsigned long)family, (unsigned long)type, fd1, fd2);
    return 0;
}
