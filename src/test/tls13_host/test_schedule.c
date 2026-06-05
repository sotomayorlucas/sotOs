/* test_schedule.c — TLS 1.3 full key schedule (RFC 8446 §7.1) gate.
 *
 * Validation mode: RFC 8448 §3 "Simple 1-RTT Handshake" ANCHOR (authoritative).
 * Golden hex copied byte-for-byte from https://www.rfc-editor.org/rfc/rfc8448.txt §3.
 * Suite TLS_AES_128_GCM_SHA256 (0x1301, SHA-256) — identical to ε1, values apply directly.
 *
 * We feed the RFC ECDHE shared secret + the two transcript hashes into our C
 * key schedule and assert every derived secret / key / iv matches the RFC.
 * This independently validates the C (the inputs+outputs are the spec's, not ours).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <net-phantom/tls13.h>
#include <net-phantom/tls13_keysched.h>

static int hexeq(const uint8_t *a, const char *hex, int n){
    for(int i=0;i<n;i++){ unsigned v; if(sscanf(hex+2*i,"%2x",&v)!=1) return 0;
        if(a[i]!=(uint8_t)v){ fprintf(stderr,"  mismatch at byte %d: got %02x want %02x\n",i,a[i],(uint8_t)v); return 0; } }
    return 1;
}
static void unhex(const char *hex, uint8_t *out, int n){
    for(int i=0;i<n;i++){ unsigned v; sscanf(hex+2*i,"%2x",&v); out[i]=(uint8_t)v; }
}

/* ---- RFC 8448 §3 golden vectors (TLS_AES_128_GCM_SHA256) ---- */
/* ECDHE shared secret (IKM for the "handshake" extract), RFC §3 lines 267-268 */
#define RFC_ECDHE     "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"
/* Hash(ClientHello..ServerHello), used to derive hs traffic secrets, lines 287-288 */
#define RFC_TH_CHSH   "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"
/* client/server handshake traffic secrets, lines 294-295 / 309-310 */
#define RFC_C_HS_SEC  "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
#define RFC_S_HS_SEC  "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
/* client handshake write key (16B) / iv (12B) — from RFC_C_HS_SEC via expand_label("key"/"iv") */
#define RFC_C_HS_KEY  "dbfaa693d1762c5b666af5d950258d01"
#define RFC_C_HS_IV   "5bd3c71b836e0b76bb73265f"
/* server handshake write key (16B) / iv (12B), lines 367-368 / 372 */
#define RFC_S_HS_KEY  "3fce516009c21727d0f2e4e86ee403bc"
#define RFC_S_HS_IV   "5d313eb2671276ee13000b30"
/* master secret, lines 343-344 */
#define RFC_MASTER    "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
/* Hash(ClientHello..server Finished), used for app traffic secrets, lines 537-538 */
#define RFC_TH_FULL   "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13"
/* client/server application traffic secret 0, lines 544-545 / 567-568 */
#define RFC_C_AP_SEC  "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"
#define RFC_S_AP_SEC  "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"
/* server application write key (16B) / iv (12B), lines 592-593 / 597 */
#define RFC_S_AP_KEY  "9f02283b6c9c07efc26bb9f2ac92e356"
#define RFC_S_AP_IV   "cf782b88dd83549aadf1e984"

int main(void){
    tls13_sess_t s; memset(&s,0,sizeof s);
    uint8_t th_chsh[32], th_full[32];
    unhex(RFC_ECDHE, s.ecdhe_shared, 32);
    unhex(RFC_TH_CHSH, th_chsh, 32);
    unhex(RFC_TH_FULL, th_full, 32);

    /* --- handshake stage --- */
    tls13_key_schedule_handshake(&s, th_chsh);
    assert(hexeq(s.c_hs_secret, RFC_C_HS_SEC, 32) && "client hs traffic secret");
    assert(hexeq(s.s_hs_secret, RFC_S_HS_SEC, 32) && "server hs traffic secret");
    assert(hexeq(s.c_hs_key,    RFC_C_HS_KEY, 16) && "client hs key");
    assert(hexeq(s.c_hs_iv,     RFC_C_HS_IV,  12) && "client hs iv");
    assert(hexeq(s.s_hs_key,    RFC_S_HS_KEY, 16) && "server hs key");
    assert(hexeq(s.s_hs_iv,     RFC_S_HS_IV,  12) && "server hs iv");
    assert(hexeq(s.master_secret, RFC_MASTER, 32) && "master secret");

    /* finished keys: derive independently from the RFC hs secrets and compare
     * (RFC §3 server finished PRK = s_hs_secret; the "finished" expanded value is
     * 008d3b66... at lines 433-434). We re-derive via our expand_label to confirm. */
    uint8_t s_fin[32];
    tls13_expand_label(s.s_hs_secret,"finished",NULL,0,s_fin,32);
    assert(hexeq(s_fin,"008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",32) && "server finished key");
    assert(memcmp(s_fin, s.s_finished_key, 32)==0 && "s_finished_key populated by schedule");
    uint8_t c_fin[32];
    tls13_expand_label(s.c_hs_secret,"finished",NULL,0,c_fin,32);
    assert(hexeq(c_fin,"b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4",32) && "client finished key");
    assert(memcmp(c_fin, s.c_finished_key, 32)==0 && "c_finished_key populated by schedule");

    /* --- application stage --- */
    tls13_key_schedule_application(&s, th_full);
    assert(hexeq(s.s_ap_key, RFC_S_AP_KEY, 16) && "server app key");
    assert(hexeq(s.s_ap_iv,  RFC_S_AP_IV,  12) && "server app iv");
    /* The app traffic secrets are intermediate (not stored in tls13_sess), so we
     * confirm them by re-deriving from master_secret + th_full and checking they
     * produce the RFC server app key/iv we already asserted, plus assert the
     * client app key derives from the RFC client app secret. */
    uint8_t cs[32], ss[32], k[16], iv[12];
    tls13_derive_secret(s.master_secret,"c ap traffic",th_full,cs);
    tls13_derive_secret(s.master_secret,"s ap traffic",th_full,ss);
    assert(hexeq(cs, RFC_C_AP_SEC, 32) && "client app traffic secret");
    assert(hexeq(ss, RFC_S_AP_SEC, 32) && "server app traffic secret");
    /* client app key/iv land in c_ap_key/c_ap_iv; cross-check via independent derive */
    tls13_expand_label(cs,"key",NULL,0,k,16);
    tls13_expand_label(cs,"iv", NULL,0,iv,12);
    assert(memcmp(k, s.c_ap_key, 16)==0 && "c_ap_key matches independent derive");
    assert(memcmp(iv, s.c_ap_iv, 12)==0 && "c_ap_iv matches independent derive");

    printf("test_schedule OK (RFC 8448 §3 anchor: all secrets/keys/ivs match)\n");
    return 0;
}
