#pragma once
#include <stdint.h>

/* ── LOS SOCKETS DE LA CAJA, EN UN SOLO SITIO ─────────────────────────────
 *
 * `netstat` los lee por /proc/net/tcp y `ss` por un socket netlink
 * (NETLINK_SOCK_DIAG).  Son DOS PUERTAS A LA MISMA VERDAD, y por eso la verdad
 * se escribe una vez: la tabla de abajo la renderiza backends_proc.c como el
 * texto de /proc/net/tcp y handlers_net.c como registros inet_diag_msg.
 *
 * Escribirlas por separado es el defecto que este arco viene sacando de todos
 * lados — y aca seria especialmente barato de notar, porque un atacante corre
 * los dos comandos seguidos y compara.
 *
 * Los valores son los que ya servia /proc/net/tcp: sshd escuchando en :22
 * (uid 0), postgres en :5432 en todas y en loopback (uid 70), y la sesion SSH
 * del propio atacante establecida contra 10.0.2.2. */

#define LUCAS_TCP_LISTEN       10   /* TCP_LISTEN      · 0x0A en /proc */
#define LUCAS_TCP_ESTABLISHED   1   /* TCP_ESTABLISHED · 0x01 en /proc */

typedef struct {
    uint8_t  family;      /* 4 = AF_INET · 6 = AF_INET6            */
    uint8_t  state;       /* LUCAS_TCP_*                            */
    uint32_t local_ip;    /* orden de red (big endian), como en el socket */
    uint16_t local_port;  /* orden de host                          */
    uint32_t remote_ip;
    uint16_t remote_port;
    uint32_t uid;
    uint32_t inode;
} lucas_net_sock_t;

/* 10.0.2.15 y 10.0.2.2 en orden de red · el guest y su gateway. */
#define LUCAS_IP_GUEST   0x0A00020FU
#define LUCAS_IP_GW      0x0A000202U
#define LUCAS_IP_LOOP    0x7F000001U

static const lucas_net_sock_t lucas_net_socks[] = {
    /* sshd · 0.0.0.0:22 */
    { 4, LUCAS_TCP_LISTEN,      0U,             22,   0U,          0,     0, 14501 },
    /* postgres · 0.0.0.0:5432 y 127.0.0.1:5432 */
    { 4, LUCAS_TCP_LISTEN,      0U,           5432,   0U,          0,    70, 14622 },
    { 4, LUCAS_TCP_LISTEN,      LUCAS_IP_LOOP, 5432,  0U,          0,    70, 14623 },
    /* la sesion SSH del atacante · establecida */
    { 4, LUCAS_TCP_ESTABLISHED, LUCAS_IP_GUEST,  22, LUCAS_IP_GW, 54606,  0, 31204 },
    /* sshd sobre IPv6 · [::]:22 */
    { 6, LUCAS_TCP_LISTEN,      0U,             22,   0U,          0,     0, 14502 },
};
#define LUCAS_NET_SOCKS_N \
    ((int)(sizeof(lucas_net_socks)/sizeof(lucas_net_socks[0])))
