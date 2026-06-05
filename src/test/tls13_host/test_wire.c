#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "tls13_wire.h"
int main(void){
    uint8_t b[4];
    tls13_wr16(b, 0x0304); assert(b[0]==0x03 && b[1]==0x04);
    tls13_wr24(b, 0x010203); assert(b[0]==1 && b[1]==2 && b[2]==3);
    uint8_t x[2]={0x13,0x01}; assert(tls13_rd16(x)==0x1301);
    return 0;
}
