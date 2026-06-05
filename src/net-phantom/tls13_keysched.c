#include <string.h>
#include <net-phantom/tls13_keysched.h>
#include "tls13_wire.h"
#include <bearssl.h>

void tls13_transcript_hash(const uint8_t *msgs, size_t len, uint8_t out[32]){
    br_sha256_context c; br_sha256_init(&c); br_sha256_update(&c,msgs,len); br_sha256_out(&c,out);
}
void tls13_hkdf_extract(const uint8_t *salt,size_t sl,const uint8_t *ikm,size_t il,uint8_t out[32]){
    br_hmac_key_context kc; br_hmac_context hc;
    static const uint8_t zeros[32] = {0};
    if(!salt || sl==0){ salt=zeros; sl=32; }   /* HKDF salt default = HashLen zero bytes */
    br_hmac_key_init(&kc,&br_sha256_vtable,salt,sl);
    br_hmac_init(&hc,&kc,0); br_hmac_update(&hc,ikm,il); br_hmac_out(&hc,out);
}
static void hkdf_expand(const uint8_t secret[32],const uint8_t *info,size_t il,uint8_t *out,size_t ol){
    br_hmac_key_context kc; br_hmac_key_init(&kc,&br_sha256_vtable,secret,32);
    uint8_t t[32]; size_t tn=0,done=0; uint8_t ctr=1;
    while(done<ol){
        br_hmac_context hc; br_hmac_init(&hc,&kc,0);
        if(tn) br_hmac_update(&hc,t,tn);
        br_hmac_update(&hc,info,il); br_hmac_update(&hc,&ctr,1);
        br_hmac_out(&hc,t); tn=32; ctr++;
        size_t k=(ol-done<32)?(ol-done):32; memcpy(out+done,t,k); done+=k;
    }
}
void tls13_expand_label(const uint8_t secret[32],const char *label,
                        const uint8_t *ctx,size_t cl,uint8_t *out,size_t ol){
    uint8_t info[520]; size_t p=0; char full[64]; int fl=0;
    const char *pre="tls13 ";
    for(const char*q=pre;*q;q++) full[fl++]=*q;
    for(const char*q=label;*q;q++) full[fl++]=*q;
    if(fl > 60){ memset(out,0,ol); return; }   /* defensive: no RFC 8446 label is this long */
    p+=tls13_wr16(info+p,(uint16_t)ol);
    info[p++]=(uint8_t)fl; memcpy(info+p,full,(size_t)fl); p+=(size_t)fl;
    info[p++]=(uint8_t)cl; if(cl){memcpy(info+p,ctx,cl); p+=cl;}
    hkdf_expand(secret,info,p,out,ol);
}
void tls13_derive_secret(const uint8_t secret[32],const char *label,
                         const uint8_t *th,uint8_t out[32]){
    tls13_expand_label(secret,label,th,32,out,32);
}
