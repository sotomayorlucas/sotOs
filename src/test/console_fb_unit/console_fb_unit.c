/* Host test for the pure console_fb renderer.
 *   cc -DCONSOLE_FB_HOST_TEST -I include src/test/console_fb_unit/console_fb_unit.c \
 *      src/orch/console_fb.c -o /tmp/cfb && /tmp/cfb
 * seL4/gpu calls are #ifdef-guarded out; the test installs a fake fb. */
#include <orch/console_fb.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
void console_fb_test_install(uint8_t *fb, int w, int h, int stride);
static int fails = 0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)
int main(void) {
    int W=64,H=32,stride=W*4;
    uint8_t *fb = calloc((size_t)stride*H,1);
    console_fb_test_install(fb, W, H, stride);
    console_fb_init();
    console_fb_putc('A');                          /* 'A' row0=0x0C -> cols 2,3 set */
    uint8_t *p_on  = fb + 0*stride + 2*4;          /* col2 row0 = foreground */
    uint8_t *p_off = fb + 0*stride + 0*4;          /* col0 row0 = background */
    CHECK(p_on[0]||p_on[1]||p_on[2]);
    CHECK(!(p_off[0]||p_off[1]||p_off[2]));
    console_fb_putc('B');                           /* cursor advanced; cell 1 has fg pixels */
    int any=0; for(int yy=0;yy<8;++yy) for(int xx=8;xx<16;++xx){uint8_t*q=fb+yy*stride+xx*4; if(q[0]||q[1]||q[2])any=1;}
    CHECK(any);
    if (!fails) printf("console_fb_unit: ALL PASS\n");
    return fails?1:0;
}
