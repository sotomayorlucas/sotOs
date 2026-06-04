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
#include <sotnet/bytepipe.h>   /* Phase B · SHELL_IN/OUT rings */

#define SSH_SESS_MAX 8
static ssh_conn_t g_ssh[SSH_SESS_MAX];

/* Phase B · 1 if root mapped the shell rings (set from main.c).  When 0 the
 * CHANNEL_DATA handler keeps the Phase A echo (R7 · graceful fallback). */
static int g_ssh_shell_rings_ready = 0;
void ssh_shell_rings_set_ready(int ready) { g_ssh_shell_rings_ready = ready ? 1 : 0; }

/* Phase B · R2 · 1 while a busybox shell is live (set by main.c when it pushes
 * SHELL_START, cleared on SHELL_EOF/CLOSE).  A 2nd concurrent shell-request is
 * refused with CHANNEL_FAILURE — one attacker shell at a time for v1. */
static int g_ssh_shell_busy = 0;
void ssh_shell_set_busy(int busy) { g_ssh_shell_busy = busy ? 1 : 0; }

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
    /* all 8 in-flight (rare) → sacrifice a pre-KEX (IDSENT) slot before an
     * active authenticated one; only clobber slot 0 as an absolute last resort. */
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].phase == SSH_PHASE_IDSENT) { ssh_slot_init(&g_ssh[i], conn_id); return &g_ssh[i]; }
    ssh_slot_init(&g_ssh[0], conn_id);
    return &g_ssh[0];
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Bounded SSH-wire readers over pl[0..pllen). Each advances *off and returns 0,
 * or -1 if the field would read past pllen (wrap-safe). */
static int ssh_rd_u32(const uint8_t *pl, uint32_t pllen, uint32_t *off, uint32_t *v) {
    uint32_t o = *off;
    if (o > pllen || pllen - o < 4) return -1;       /* o<=pllen first, so pllen-o can't wrap */
    *v = be32(pl + o); *off = o + 4; return 0;
}
static int ssh_rd_byte(const uint8_t *pl, uint32_t pllen, uint32_t *off, uint8_t *v) {
    uint32_t o = *off;
    if (o >= pllen) return -1;
    *v = pl[o]; *off = o + 1; return 0;
}
/* string = u32 len + len bytes. Sets *ptr/*len, advances *off past the body. */
static int ssh_rd_str(const uint8_t *pl, uint32_t pllen, uint32_t *off,
                      const uint8_t **ptr, uint32_t *len) {
    uint32_t o = *off, n;
    if (ssh_rd_u32(pl, pllen, &o, &n) != 0) return -1;
    if (n > pllen - o) return -1;                    /* o<=pllen (rd_u32 advanced ≤pllen) → no wrap */
    *ptr = pl + o; *len = n; *off = o + n; return 0;
}

/* Frame + (post-NEWKEYS) encrypt-and-MAC one binary packet; counts seq_out.
 * Returns bytes written to out, or 0 on overflow (caller aborts). */
static uint32_t ssh_emit(ssh_conn_t *c, uint8_t *out, uint32_t outmax,
                         const uint8_t *payload, uint32_t plen) {
    if (!c->send_enc) {
        uint32_t n = ssh_pkt_frame(out, outmax, payload, plen);  /* cleartext, mult-of-8 */
        if (n) c->seq_out++;
        return n;
    }
    /* encrypted: pad so the whole 4+packet_length region is a multiple of 16
     * (RFC 4253 §6: 4 length + 1 padlen + payload + padding ≡ 0 mod block). */
    uint32_t pad = (16u - ((plen + 5u) % 16u)) % 16u;
    if (pad < 4) pad += 16;
    uint32_t pktlen = 1u + plen + pad;
    uint32_t total = 4u + pktlen;                 /* multiple of 16 */
    if (total + 32u > outmax) return 0;
    out[0] = (uint8_t)(pktlen >> 24); out[1] = (uint8_t)(pktlen >> 16);
    out[2] = (uint8_t)(pktlen >> 8);  out[3] = (uint8_t)pktlen;
    out[4] = (uint8_t)pad;
    if (plen) memcpy(out + 5, payload, plen);
    tls_rng_fill(out + 5 + plen, pad);            /* random padding */
    /* MAC = HMAC-SHA256(Int_s2c, seq_be32 || cleartext_packet), computed BEFORE encrypt. */
    uint8_t seqb[4] = { (uint8_t)(c->seq_out>>24),(uint8_t)(c->seq_out>>16),
                        (uint8_t)(c->seq_out>>8),(uint8_t)c->seq_out };
    br_hmac_key_context kc; br_hmac_key_init(&kc, &br_sha256_vtable, c->mac_out, 32);
    br_hmac_context hc;     br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, seqb, 4); br_hmac_update(&hc, out, total);
    uint8_t mac[32]; br_hmac_out(&hc, mac);
    /* encrypt packet_length..padding in place, then append the MAC in clear. */
    c->cc_out = br_aes_ct64_ctr_run(&c->cout, c->iv_out, c->cc_out, out, total);
    memcpy(out + total, mac, 32);
    c->seq_out++;
    return total + 32;
}

/* RFC 4253 §7.2 key derivation: key = SHA256( mpint(K) || H || 'X' || session_id ). */
static void ssh_kdf_one(ssh_conn_t *c, char label, uint8_t *out, uint32_t outlen) {
    uint8_t kmp[40]; uint32_t kl = ssh_put_mpint(kmp, 0, sizeof kmp, c->k_raw, 32);
    if (kl == SSH_WIRE_ERR) { c->aborted = 1; return; }   /* unreachable for a 32B K; guards a giant br_sha256_update */
    uint8_t lb = (uint8_t)label;
    br_sha256_context sh; br_sha256_init(&sh);
    br_sha256_update(&sh, kmp, kl);
    br_sha256_update(&sh, c->session_id, 32);   /* H (== session_id for the first/only KEX) */
    br_sha256_update(&sh, &lb, 1);
    br_sha256_update(&sh, c->session_id, 32);   /* session_id */
    uint8_t d[32]; br_sha256_out(&sh, d);
    memcpy(out, d, outlen <= 32 ? outlen : 32);  /* IV/enc take first 16; integrity takes 32 */
}

static void ssh_kdf(ssh_conn_t *c) {
    uint8_t iv[16], enc_c2s[16], enc_s2c[16];
    ssh_kdf_one(c, 'A', iv, 16);      memcpy(c->iv_in,  iv, 12); c->cc_in  = be32(iv + 12);
    ssh_kdf_one(c, 'B', iv, 16);      memcpy(c->iv_out, iv, 12); c->cc_out = be32(iv + 12);
    ssh_kdf_one(c, 'C', enc_c2s, 16); br_aes_ct64_ctr_init(&c->cin,  enc_c2s, 16);
    ssh_kdf_one(c, 'D', enc_s2c, 16); br_aes_ct64_ctr_init(&c->cout, enc_s2c, 16);
    ssh_kdf_one(c, 'E', c->mac_in, 32);
    ssh_kdf_one(c, 'F', c->mac_out, 32);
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

    uint32_t n = ssh_emit(c, out + off, outmax - off, c->is, p);  /* seq_out = 0 (cleartext) */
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
    memcpy(c->k_raw, k, 32);                            /* shared secret for the §7.2 KDF (post-guard) */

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
    memcpy(c->session_id, H, 32);   /* session_id = the exchange hash H (KDF input) */

    /* 4. sign the host-key signature. RSASSA-PKCS1-v1.5 signs H as a MESSAGE:
     * it hashes H with SHA-256, so the embedded digest is SHA256(H), NOT H.
     * (Signing H directly as the digest is silently accepted by ssh-keyscan but
     * REJECTED by every verifying SSH client — the ζ1 interop bug.) */
    uint8_t HH[32];
    br_sha256_context sh2; br_sha256_init(&sh2); br_sha256_update(&sh2, H, 32); br_sha256_out(&sh2, HH);
    uint8_t sig[256];
    if (!br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, HH, 32, &SERVER_KEY, sig)) { c->aborted = 1; return 0; }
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
    n = ssh_emit(c, out + off, outmax - off, rep, ro);     /* seq_out = 1 (cleartext) */
    if (!n) { c->aborted = 1; return off; } off += n;
    uint8_t nk = SSH_MSG_NEWKEYS;
    n = ssh_emit(c, out + off, outmax - off, &nk, 1);      /* seq_out = 2 (cleartext) */
    if (!n) { c->aborted = 1; return off; } off += n;

    /* Our NEWKEYS is sent in clear; everything we send AFTER it is encrypted. */
    ssh_kdf(c);
    c->send_enc = 1;
    c->phase = SSH_PHASE_KEXED;
    printf("[phantom-srv] inbound SSH KEX complete · conn=%u\n", (unsigned)c->conn_id);
    return off;
}

/* Pull the next complete binary packet from c->rx into c->pl (decrypting +
 * MAC-verifying when recv_enc). Returns 1 if a packet is ready (rx advanced,
 * seq_in++), 0 if more bytes are needed; sets c->aborted on a protocol error. */
static int ssh_next_packet(ssh_conn_t *c) {
    if (!c->recv_enc) {
        if (c->rxlen < 4) return 0;
        uint32_t pktlen = be32(c->rx);
        if (pktlen < 2 || pktlen > (uint32_t)(SSH_RX_MAX - 4)) { c->aborted = 1; return 0; }
        uint32_t total = 4 + pktlen;
        if (c->rxlen < total) return 0;
        uint8_t padlen = c->rx[4];
        if ((uint32_t)padlen + 1 > pktlen) { c->aborted = 1; return 0; }
        uint32_t pl = pktlen - padlen - 1;
        if (pl > SSH_PL_MAX) { c->aborted = 1; return 0; }
        memcpy(c->pl, c->rx + 5, pl); c->pllen = pl;
        memmove(c->rx, c->rx + total, c->rxlen - total); c->rxlen -= total;
        c->seq_in++;
        return 1;
    }
    /* encrypted: peek packet_length from a decrypted CLONE of the first block
     * (do NOT advance cc_in), then one contiguous decrypt of the whole packet. */
    if (c->rxlen < 16) return 0;
    uint8_t blk[16]; memcpy(blk, c->rx, 16);
    uint32_t cc_clone = c->cc_in;
    (void)br_aes_ct64_ctr_run(&c->cin, c->iv_in, cc_clone, blk, 16);
    uint32_t pktlen = be32(blk);
    if (pktlen < 12 || pktlen > (uint32_t)(SSH_RX_MAX - 4 - 32) || ((4 + pktlen) & 15)) {
        c->aborted = 1; return 0;
    }
    uint32_t total = 4 + pktlen;
    if (c->rxlen < total + 32) return 0;             /* full packet + MAC not buffered yet */
    uint32_t cc_saved = c->cc_in;                    /* advance the cipher counter only on MAC success */
    c->cc_in = br_aes_ct64_ctr_run(&c->cin, c->iv_in, c->cc_in, c->rx, total);
    uint8_t seqb[4] = { (uint8_t)(c->seq_in>>24),(uint8_t)(c->seq_in>>16),
                        (uint8_t)(c->seq_in>>8),(uint8_t)c->seq_in };
    br_hmac_key_context kc; br_hmac_key_init(&kc, &br_sha256_vtable, c->mac_in, 32);
    br_hmac_context hc;     br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, seqb, 4); br_hmac_update(&hc, c->rx, total);
    uint8_t mac[32]; br_hmac_out(&hc, mac);
    if (memcmp(mac, c->rx + total, 32) != 0) { c->cc_in = cc_saved; c->aborted = 1; return 0; }  /* Corrupted MAC → keep cipher state clean */
    uint8_t padlen = c->rx[4];
    if ((uint32_t)padlen + 1 > pktlen) { c->aborted = 1; return 0; }
    uint32_t pl = pktlen - padlen - 1;
    if (pl > SSH_PL_MAX) { c->aborted = 1; return 0; }
    memcpy(c->pl, c->rx + 5, pl); c->pllen = pl;
    memmove(c->rx, c->rx + total + 32, c->rxlen - (total + 32)); c->rxlen -= (total + 32);
    c->seq_in++;
    return 1;
}

/* USERAUTH_FAILURE = byte 51 || name-list "password" || boolean 0 (always fail). */
static uint32_t emit_userauth_failure(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint8_t pl[32]; uint32_t p = 0;
    p = ssh_put_byte(pl, p, sizeof pl, SSH_MSG_USERAUTH_FAILURE);
    p = ssh_put_cstr(pl, p, sizeof pl, "password");
    p = ssh_put_byte(pl, p, sizeof pl, 0);
    if (p == SSH_WIRE_ERR) { c->aborted = 1; return 0; }
    return ssh_emit(c, out, outmax, pl, p);
}

/* USERAUTH_SUCCESS = byte 52 (no fields). */
static uint32_t emit_userauth_success(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint8_t pl[4]; uint32_t p = 0;
    p = ssh_put_byte(pl, p, sizeof pl, SSH_MSG_USERAUTH_SUCCESS);
    if (p == SSH_WIRE_ERR) { c->aborted = 1; return 0; }
    return ssh_emit(c, out, outmax, pl, p);
}

/* Drain c->rx: client ID line, then each complete binary packet (decrypted
 * after NEWKEYS). Returns bytes written to out. */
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

    /* (2) binary packets — ssh_next_packet re-checks recv_enc each iteration, so a
     * coalesced NEWKEYS(cleartext)+SERVICE_REQUEST(encrypted) both drain in one pass. */
    while (ssh_next_packet(c) == 1) {
        uint8_t msg = c->pllen >= 1 ? c->pl[0] : 0;
        if (msg == SSH_MSG_KEXINIT) {
            /* Only the client's initial KEXINIT (during our IDSENT phase) is valid;
             * a later one is an unsupported rekey / a flood that would overwrite I_C. */
            if (c->phase > SSH_PHASE_IDSENT) { c->aborted = 1; return off; }
            if (c->pllen > SSH_IC_MAX) { c->aborted = 1; return off; }  /* never hash a truncated I_C */
            memcpy(c->ic, c->pl, c->pllen); c->ic_len = c->pllen;
        } else if (msg == SSH_MSG_KEX_ECDH_INIT) {
            if (c->phase >= SSH_PHASE_KEXED) { c->aborted = 1; return off; }  /* no rekey / RSA-amp flood */
            if (c->pllen >= 1 + 4 && be32(c->pl + 1) == 32 && c->pllen >= 1 + 4 + 32) {
                off += do_kex(c, c->pl + 5, out + off, outmax - off);
            } else { c->aborted = 1; }
        } else if (msg == SSH_MSG_NEWKEYS) {
            c->recv_enc = 1;                          /* the NEXT packet from the client is encrypted */
        } else if (msg == SSH_MSG_SERVICE_REQUEST && c->recv_enc) {
            /* (must be encrypted — a pre-NEWKEYS SERVICE_REQUEST is a protocol violation)
             * byte 5 || string service-name → SERVICE_ACCEPT echoing the name. */
            uint32_t snlen = c->pllen >= 5 ? be32(c->pl + 1) : 0;
            if (snlen > 40 || (uint32_t)5 + snlen > c->pllen) snlen = 0;
            uint8_t rep[64]; uint32_t r = 0;
            r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_SERVICE_ACCEPT);
            r = ssh_put_string(rep, r, sizeof rep, c->pl + 5, snlen);
            if (r != SSH_WIRE_ERR) {
                uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (!n) { c->aborted = 1; return off; } off += n;
            }
        } else if (msg == SSH_MSG_USERAUTH_REQUEST && c->recv_enc) {
            if (c->phase != SSH_PHASE_AUTH) {
                c->phase = SSH_PHASE_AUTH;
                printf("[phantom-srv] inbound SSH userauth · conn=%u\n", (unsigned)c->conn_id);
            }
            /* byte 50 || string user || string service || string method [|| bool || string pw].
             * All reads via the bounded helpers (wrap-safe). */
            uint32_t q = 1;
            const uint8_t *user = NULL, *method = NULL, *pw = NULL;
            uint32_t ulen = 0, svlen = 0, mlen = 0, pwlen = 0; uint8_t pwbool = 0;
            const uint8_t *svc = NULL;
            int is_password = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &user, &ulen) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &svc, &svlen) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &method, &mlen) == 0) {
                is_password = (mlen == 8 && memcmp(method, "password", 8) == 0);
                /* honeypot credential capture: bounded user + (password only) cleartext pw. */
                if (is_password &&
                    ssh_rd_byte(c->pl, c->pllen, &q, &pwbool) == 0 &&
                    ssh_rd_str (c->pl, c->pllen, &q, &pw, &pwlen) == 0) {
                    int ul = ulen > 64 ? 64 : (int)ulen;
                    int pl_ = pwlen > 64 ? 64 : (int)pwlen;
                    printf("[phantom-srv] SSH cred conn=%u user=%.*s pass=%.*s\n",
                           (unsigned)c->conn_id, ul, user, pl_, pw);
                }
            }
            if (is_password && c->auth_fails >= 2) {
                off += emit_userauth_success(c, out + off, outmax - off);  /* 3rd attempt → in */
            } else {
                if (is_password) c->auth_fails++;
                off += emit_userauth_failure(c, out + off, outmax - off);   /* none/early → fail */
            }
        } else if (msg == SSH_MSG_GLOBAL_REQUEST && c->recv_enc) {
            /* byte 80 || string request-name || bool want_reply [|| ...] · we want no globals. */
            uint32_t q = 1; const uint8_t *rn; uint32_t rnlen; uint8_t want = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &rn, &rnlen) == 0)
                (void)ssh_rd_byte(c->pl, c->pllen, &q, &want);
            if (want) {
                uint8_t rep[4]; uint32_t r = ssh_put_byte(rep, 0, sizeof rep, SSH_MSG_REQUEST_FAILURE);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_OPEN && c->recv_enc) {
            /* byte 90 || string chan-type || u32 sender-chan || u32 init-window || u32 max-pkt */
            uint32_t q = 1; const uint8_t *ct; uint32_t ctlen, sender = 0, win = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &ct, &ctlen) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &sender) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &win) == 0) {
                c->peer_chan = sender; c->peer_window = win;
                /* CONFIRMATION: recipient=peer, sender=0, our window 1 MiB, max packet 32 KiB */
                uint8_t rep[20]; uint32_t r = 0;
                r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_OPEN_CONFIRM);
                r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                r = ssh_put_u32 (rep, r, sizeof rep, 0);
                r = ssh_put_u32 (rep, r, sizeof rep, 0x00100000);
                r = ssh_put_u32 (rep, r, sizeof rep, 0x00008000);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { c->aborted = 1; return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_REQUEST && c->recv_enc) {
            /* byte 98 || u32 recipient || string req-type || bool want_reply [|| type-specific] */
            uint32_t q = 1, recip = 0; const uint8_t *rtype; uint32_t rtlen; uint8_t want = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &rtype, &rtlen) == 0) {
                (void)ssh_rd_byte(c->pl, c->pllen, &q, &want);
                int is_shell = (rtlen == 5 && memcmp(rtype, "shell", 5) == 0) ||
                               (rtlen == 4 && memcmp(rtype, "exec", 4) == 0);
                /* Phase B · R2 · refuse a 2nd concurrent shell while one is live
                 * (rings up): reply CHANNEL_FAILURE, never signal SHELL_START. */
                if (is_shell && g_ssh_shell_rings_ready && g_ssh_shell_busy) {
                    if (want) {
                        uint8_t rep[8]; uint32_t r = 0;
                        r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_FAILURE);
                        r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                        if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                            if (!n) { c->aborted = 1; return off; } off += n; }
                    }
                    if (c->aborted) return off;
                    continue;
                }
                if (is_shell) {
                    c->shell_active = 1;
                    /* Phase B · ask main.c to spawn busybox (once) when rings are up. */
                    if (g_ssh_shell_rings_ready) c->shell_start_pending = 1;
                }
                if (want) {  /* pty-req / shell / exec / env / window-change → SUCCESS */
                    uint8_t rep[8]; uint32_t r = 0;
                    r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_SUCCESS);
                    r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                    if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                        if (!n) { c->aborted = 1; return off; } off += n; }
                }
            }
        } else if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST && c->recv_enc) {
            uint32_t q = 1, recip = 0, add = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &add) == 0)
                c->peer_window += add;   /* client granted us more send room */
        } else if (msg == SSH_MSG_CHANNEL_DATA && c->recv_enc) {
            /* byte 94 || u32 recipient || string data.  Phase B: when the busybox
             * shell is live (rings up), write the decrypted keystrokes to SHELL_IN
             * (orch/busybox stdin).  The shell's stdout returns via the SHELL_OUT
             * pump in main.c as a separate CHANNEL_DATA.  Phase A fallback (rings
             * absent · R7): echo `data` back so the attacker still gets feedback. */
            uint32_t q = 1, recip = 0; const uint8_t *data = NULL; uint32_t dlen = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &data, &dlen) == 0 &&
                dlen > 0 && dlen <= 1024) {
                if (g_ssh_shell_rings_ready && c->shell_active) {
                    bytepipe_push((bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR, data, dlen);
                } else {
                    uint8_t rep[1024 + 16]; uint32_t r = 0;
                    r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_CHANNEL_DATA);
                    r = ssh_put_u32   (rep, r, sizeof rep, c->peer_chan);
                    r = ssh_put_string(rep, r, sizeof rep, data, dlen);
                    if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                        if (!n) { c->aborted = 1; return off; } off += n; }
                }
            }
        } else if (msg == SSH_MSG_CHANNEL_EOF && c->recv_enc) {
            /* client signalled no-more-INPUT (stdin closed) — the channel is still
             * OPEN and busybox keeps running the already-buffered commands (incl its
             * own `exit`). Do NOT reap on EOF: an automated/heredoc client sends all
             * commands then EOF immediately, and killing here would reap busybox
             * before it runs them. Only CHANNEL_CLOSE / TCP-RST reaps. */
        } else if (msg == SSH_MSG_CHANNEL_CLOSE && c->recv_enc) {
            uint8_t rep[8]; uint32_t r = 0;
            r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_CLOSE);
            r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
            if (r != SSH_WIRE_ERR) {
                uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (!n) { c->aborted = 1; return off; } off += n;
            }
            /* Phase B · R4 · attacker closed the channel → reap busybox. */
            if (g_ssh_shell_rings_ready && c->shell_active) c->client_eof = 1;
            c->shell_active = 0;
        }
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

/* Phase B · find an EXISTING slot for conn_id (no allocation). NULL if none. */
static ssh_conn_t *ssh_find(uint16_t conn_id) {
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].used && g_ssh[i].conn_id == conn_id) return &g_ssh[i];
    return NULL;
}

int ssh_take_shell_start(uint16_t conn_id) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (c && c->shell_start_pending) { c->shell_start_pending = 0; return 1; }
    return 0;
}

int ssh_take_client_eof(uint16_t conn_id) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (c && c->client_eof) { c->client_eof = 0; return 1; }
    return 0;
}

uint32_t ssh_emit_channel_data(uint16_t conn_id, const uint8_t *data, uint32_t len,
                               uint8_t *out, uint32_t outmax) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || c->aborted || !c->send_enc) return 0;
    if (len == 0 || len > 1024) return 0;
    uint8_t rep[1024 + 16]; uint32_t r = 0;
    r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_CHANNEL_DATA);
    r = ssh_put_u32   (rep, r, sizeof rep, c->peer_chan);
    r = ssh_put_string(rep, r, sizeof rep, data, len);
    if (r == SSH_WIRE_ERR) return 0;
    return ssh_emit(c, out, outmax, rep, r);
}

uint32_t ssh_emit_channel_close(uint16_t conn_id, uint8_t *out, uint32_t outmax) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || c->aborted || !c->send_enc) return 0;
    uint32_t off = 0;
    /* CHANNEL_EOF then CHANNEL_CLOSE on the attacker's channel. */
    { uint8_t rep[8]; uint32_t r = 0;
      r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_EOF);
      r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
      if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
          if (!n) return off; off += n; } }
    { uint8_t rep[8]; uint32_t r = 0;
      r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_CLOSE);
      r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
      if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
          if (!n) return off; off += n; } }
    c->shell_active = 0;
    return off;
}
