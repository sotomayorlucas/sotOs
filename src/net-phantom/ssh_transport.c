/* sotOs · net-phantom · SSH-2.0 transport — arc-ζ1 cleartext KEX.
 *
 * Replaces the banner-only :22 persona with a REAL SSH key exchange:
 * version exchange + concrete KEXINIT + curve25519-sha256 ECDH + an
 * rsa-sha2-256 host-key signature over the exchange hash + KEX_ECDH_REPLY +
 * NEWKEYS, built on BearSSL primitives (X25519, SHA-256, RSA PKCS#1 sign).
 * The host key reuses the honeypot's existing RSA-2048 credential. ζ2 will add
 * the AES-CTR/HMAC encrypted layer + userauth. NOT a security boundary — a
 * deception responder; entropy is honeypot-grade (rdtsc).
 *
 * Implements ssh_respond() (declared in inbound_ssh.h) — the :22 dispatch ABI
 * called from main.c; this TU supersedes inbound_ssh.c. */
#include <net-phantom/inbound_ssh.h>
#include <net-phantom/ssh_transport.h>
#include <net-phantom/ssh_wire.h>
#include <net-phantom/tls_cert.h>   /* SERVER_KEY (RSA), TA0_RSA_N, TA0_RSA_E */
#include "tls_rng.h"                /* tls_rng_fill (local header in src/net-phantom/) */
#include <bearssl.h>
#include <string.h>
#include <stdio.h>

#define SSH_SESS_MAX 8
static ssh_conn_t g_ssh[SSH_SESS_MAX];

static const char SSH_ID[]   = "SSH-2.0-OpenSSH_9.6\r\n";  /* sent on the wire (with CRLF) */
static const char SSH_VS[]   = "SSH-2.0-OpenSSH_9.6";       /* V_S for H (CRLF stripped, 19B) */

static void ssh_slot_init(ssh_conn_t *c, uint16_t conn_id) {
    memset(c, 0, sizeof *c);
    c->used = 1; c->conn_id = conn_id; c->phase = SSH_PHASE_FRESH;
}

/* Find-or-allocate the slot for conn_id. `fresh_connect` (the len==0 ESTABLISHED
 * greet) means a NEW TCP connection — reset any stale slot for this conn_id so a
 * reused conn_id (the 16-bit counter wraps) starts clean and re-greets. With no
 * CONN_CLOSE hook in ζ1, slot reclamation relies on (a) fresh-reset on reuse and
 * (b) evicting a TERMINAL slot (aborted or completed KEX) before any in-flight
 * one when the pool is full — so a flood of malformed handshakes cannot wedge an
 * active session (a CONN_CLOSE-driven free is a ζ2 follow-up). */
static ssh_conn_t *ssh_slot(uint16_t conn_id, int fresh_connect) {
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].used && g_ssh[i].conn_id == conn_id) {
            if (fresh_connect) ssh_slot_init(&g_ssh[i], conn_id);
            return &g_ssh[i];
        }
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (!g_ssh[i].used) { ssh_slot_init(&g_ssh[i], conn_id); return &g_ssh[i]; }
    /* pool full → evict a terminal slot (aborted/KEXED) before an in-flight one */
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].aborted || g_ssh[i].phase == SSH_PHASE_KEXED) {
            ssh_slot_init(&g_ssh[i], conn_id); return &g_ssh[i];
        }
    ssh_slot_init(&g_ssh[0], conn_id);   /* all 8 in-flight (rare) → recycle slot 0 */
    return &g_ssh[0];
}

/* Emit our ID line + the server KEXINIT; capture I_S into c->is (pre-frame). */
static uint32_t emit_id_kexinit(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint32_t off = 0;
    uint32_t idl = (uint32_t)(sizeof SSH_ID - 1);   /* 21, includes CRLF */
    if (idl > outmax) { c->aborted = 1; return 0; }
    memcpy(out, SSH_ID, idl); off = idl;

    /* Build the KEXINIT payload (msg 20 .. reserved) into c->is = I_S. */
    uint8_t cookie[16]; tls_rng_fill(cookie, 16);
    uint32_t p = 0, cap = sizeof c->is;
    p = ssh_put_byte (c->is, p, cap, SSH_MSG_KEXINIT);
    p = ssh_put_bytes(c->is, p, cap, cookie, 16);
    p = ssh_put_cstr (c->is, p, cap, "curve25519-sha256");   /* kex_algorithms        */
    p = ssh_put_cstr (c->is, p, cap, "rsa-sha2-256");        /* server_host_key (ONLY)*/
    p = ssh_put_cstr (c->is, p, cap, "aes128-ctr");          /* encryption_c2s        */
    p = ssh_put_cstr (c->is, p, cap, "aes128-ctr");          /* encryption_s2c        */
    p = ssh_put_cstr (c->is, p, cap, "hmac-sha2-256");       /* mac_c2s               */
    p = ssh_put_cstr (c->is, p, cap, "hmac-sha2-256");       /* mac_s2c               */
    p = ssh_put_cstr (c->is, p, cap, "none");                /* compression_c2s       */
    p = ssh_put_cstr (c->is, p, cap, "none");                /* compression_s2c       */
    p = ssh_put_cstr (c->is, p, cap, "");                    /* languages_c2s         */
    p = ssh_put_cstr (c->is, p, cap, "");                    /* languages_s2c         */
    p = ssh_put_byte (c->is, p, cap, 0);                     /* first_kex_packet_follows */
    p = ssh_put_u32  (c->is, p, cap, 0);                     /* reserved              */
    if (p == SSH_WIRE_ERR) { c->aborted = 1; return off; }
    c->is_len = p;

    uint32_t n = ssh_pkt_frame(out + off, outmax - off, c->is, p);
    if (!n) { c->aborted = 1; return off; }
    off += n;
    c->phase = SSH_PHASE_IDSENT;
    return off;
}

/* curve25519 KEX → KEX_ECDH_REPLY + NEWKEYS. Returns bytes written to out. */
static uint32_t do_kex(ssh_conn_t *c, const uint8_t *qc, uint8_t *out, uint32_t outmax) {
    /* 1. ephemeral X25519 (no byte-swap; BearSSL c25519 wire form == SSH). */
    tls_rng_fill(c->scalar, 32);
    (void)br_ec_c25519_m31.mulgen(c->qs, c->scalar, 32, BR_EC_curve25519);  /* Q_S */
    uint8_t k[32]; memcpy(k, qc, 32);
    uint32_t ok = br_ec_c25519_m31.mul(k, 32, c->scalar, 32, BR_EC_curve25519);
    uint8_t z = 0; for (int i = 0; i < 32; ++i) z |= k[i];
    if (!ok || z == 0) { c->aborted = 1; return 0; }   /* all-zero K is the mandatory guard */

    /* 2. host-key blob K_S = string"ssh-rsa" || mpint e || mpint n (one buffer, hashed AND sent). */
    uint8_t ks[320]; uint32_t kso = 0;
    kso = ssh_put_cstr (ks, kso, sizeof ks, "ssh-rsa");
    kso = ssh_put_mpint(ks, kso, sizeof ks, TA0_RSA_E, (uint32_t)sizeof TA0_RSA_E);
    kso = ssh_put_mpint(ks, kso, sizeof ks, TA0_RSA_N, (uint32_t)sizeof TA0_RSA_N);
    if (kso == SSH_WIRE_ERR) { c->aborted = 1; return 0; }

    /* 3. exchange hash H = SHA256(str V_C, str V_S, str I_C, str I_S, str K_S, str Q_C, str Q_S, mpint K). */
    static uint8_t hb[4096];   /* static: avoid a large stack frame */
    uint32_t ho = 0;
    ho = ssh_put_string(hb, ho, sizeof hb, c->vc, c->vc_len);
    ho = ssh_put_string(hb, ho, sizeof hb, (const uint8_t *)SSH_VS, (uint32_t)(sizeof SSH_VS - 1));
    ho = ssh_put_string(hb, ho, sizeof hb, c->ic, c->ic_len);
    ho = ssh_put_string(hb, ho, sizeof hb, c->is, c->is_len);
    ho = ssh_put_string(hb, ho, sizeof hb, ks, kso);
    ho = ssh_put_string(hb, ho, sizeof hb, qc, 32);
    ho = ssh_put_string(hb, ho, sizeof hb, c->qs, 32);
    ho = ssh_put_mpint (hb, ho, sizeof hb, k, 32);
    if (ho == SSH_WIRE_ERR) { c->aborted = 1; return 0; }
    uint8_t H[32];
    br_sha256_context sh; br_sha256_init(&sh); br_sha256_update(&sh, hb, ho); br_sha256_out(&sh, H);
    memcpy(c->session_id, H, 32);

    /* 4. sign H (rsa-sha2-256 = PKCS#1 v1.5 over the SHA-256 digest H). */
    uint8_t sig[256];
    if (!br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, H, 32, &SERVER_KEY, sig)) { c->aborted = 1; return 0; }
    uint8_t sb[320]; uint32_t sbo = 0;
    sbo = ssh_put_cstr  (sb, sbo, sizeof sb, "rsa-sha2-256");
    sbo = ssh_put_string(sb, sbo, sizeof sb, sig, 256);
    if (sbo == SSH_WIRE_ERR) { c->aborted = 1; return 0; }

    /* 5. KEX_ECDH_REPLY = byte 31 || string K_S || string Q_S || string sig_blob. */
    uint8_t rep[800]; uint32_t ro = 0;
    ro = ssh_put_byte  (rep, ro, sizeof rep, SSH_MSG_KEX_ECDH_REPLY);
    ro = ssh_put_string(rep, ro, sizeof rep, ks, kso);
    ro = ssh_put_string(rep, ro, sizeof rep, c->qs, 32);
    ro = ssh_put_string(rep, ro, sizeof rep, sb, sbo);
    if (ro == SSH_WIRE_ERR) { c->aborted = 1; return 0; }

    uint32_t off = 0, n;
    n = ssh_pkt_frame(out + off, outmax - off, rep, ro);
    if (!n) { c->aborted = 1; return off; } off += n;
    uint8_t nk = SSH_MSG_NEWKEYS;
    n = ssh_pkt_frame(out + off, outmax - off, &nk, 1);
    if (!n) { c->aborted = 1; return off; } off += n;

    c->phase = SSH_PHASE_KEXED;
    printf("[phantom-srv] inbound SSH KEX complete · conn=%u\n", (unsigned)c->conn_id);
    return off;
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Drain c->rx: parse the client ID line then complete binary packets; emit a
 * KEX reply when KEX_ECDH_INIT completes. Returns bytes written to out. */
static uint32_t consume(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint32_t off = 0;

    /* (1) client ID line: first '\n'-terminated line beginning "SSH-". */
    while (!c->id_done && c->rxlen > 0) {
        uint32_t nl = 0; int found = 0;
        for (; nl < c->rxlen; ++nl) if (c->rx[nl] == '\n') { found = 1; break; }
        if (!found) { if (c->rxlen >= SSH_VC_MAX) { c->aborted = 1; } return off; }  /* wait / overflow */
        uint32_t linelen = nl;                       /* bytes before '\n' */
        if (linelen > 0 && c->rx[linelen - 1] == '\r') linelen--;  /* strip CR */
        if (linelen >= 4 && memcmp(c->rx, "SSH-", 4) == 0) {
            if (linelen >= SSH_VC_MAX) { c->aborted = 1; return off; }  /* over-long ID → never hash a truncated V_C */
            memcpy(c->vc, c->rx, linelen); c->vc_len = linelen; c->id_done = 1;
        }
        /* shift the line (incl '\n') out of rx; non-SSH preamble lines are skipped */
        uint32_t adv = nl + 1;
        memmove(c->rx, c->rx + adv, c->rxlen - adv); c->rxlen -= adv;
    }
    if (!c->id_done) return off;

    /* (2) binary packets */
    while (c->rxlen >= 4) {
        uint32_t pktlen = be32(c->rx);
        /* No-wrap bound: SSH_RX_MAX-4 is a positive compile-time constant, so this
         * rejects every pktlen that would overflow `4 + pktlen` (the old `pktlen+4
         * > SSH_RX_MAX` wrapped → total could be 0 → infinite loop wedging the
         * single-threaded phantom drain loop on a ~6-byte hostile frame). */
        if (pktlen < 2 || pktlen > (uint32_t)(SSH_RX_MAX - 4)) { c->aborted = 1; return off; }
        uint32_t total = 4 + pktlen;                 /* guaranteed 6..SSH_RX_MAX → loop always advances */
        if (c->rxlen < total) break;                 /* wait for the rest of the packet */
        uint8_t padlen = c->rx[4];
        if ((uint32_t)padlen + 1 > pktlen) { c->aborted = 1; return off; }
        uint32_t plen = pktlen - padlen - 1;          /* payload length */
        const uint8_t *payload = c->rx + 5;
        if (plen >= 1) {
            uint8_t msg = payload[0];
            if (msg == SSH_MSG_KEXINIT) {
                if (plen > SSH_IC_MAX) { c->aborted = 1; return off; }  /* never hash a truncated I_C */
                memcpy(c->ic, payload, plen); c->ic_len = plen;
            } else if (msg == SSH_MSG_KEX_ECDH_INIT) {
                /* Reject a repeated KEX (post-NEWKEYS rekey / flood) — without this
                 * an attacker can pack many KEX_ECDH_INITs into one buffer and force
                 * an RSA-2048 sign per packet (CPU-amplification DoS). */
                if (c->phase == SSH_PHASE_KEXED) { c->aborted = 1; return off; }
                /* payload = byte 30 || string Q_C (32 bytes) */
                if (plen >= 1 + 4) {
                    uint32_t qclen = be32(payload + 1);
                    if (qclen == 32 && plen >= 1 + 4 + 32) {
                        off += do_kex(c, payload + 5, out + off, outmax - off);
                    } else { c->aborted = 1; }
                } else { c->aborted = 1; }
            }
        }
        memmove(c->rx, c->rx + total, c->rxlen - total); c->rxlen -= total;
        if (c->aborted) return off;
    }
    return off;
}

/* :22 dispatch entry (called per inbound frame from main.c). */
uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax) {
    ssh_conn_t *c = ssh_slot(conn_id, reqlen == 0);   /* len==0 greet = a new TCP connection */
    if (c->aborted) return 0;
    uint32_t off = 0;

    if (c->phase == SSH_PHASE_FRESH)
        off += emit_id_kexinit(c, out, outmax);       /* server-speaks-first: ID + KEXINIT */

    if (reqlen > 0 && !c->aborted) {
        if (c->rxlen + reqlen > SSH_RX_MAX) { c->aborted = 1; return off; }
        memcpy(c->rx + c->rxlen, req, reqlen); c->rxlen += reqlen;
        off += consume(c, out + off, outmax - off);
    }
    return off;
}
