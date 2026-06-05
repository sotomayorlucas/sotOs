#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <net-phantom/tls13_keysched.h>
static int eq(const uint8_t*a,const char*hex){
    for(int i=0;i<32;i++){ unsigned v; sscanf(hex+2*i,"%2x",&v); if(a[i]!=(uint8_t)v) return 0; } return 1; }
int main(void){
    uint8_t emptyhash[32]; tls13_transcript_hash((const uint8_t*)"",0,emptyhash);
    assert(eq(emptyhash,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    uint8_t secret[32]={0}, out[32];
    tls13_derive_secret(secret,"derived",emptyhash,out);
    assert(eq(out,"70735bf7c7bab21c1f802d8eab67e6fac3c48974f1c9caf8c99962acd585bbd8"));
    printf("test_keysched OK\n");
    return 0;
}
