#!/usr/bin/env python3
"""Run the actual virtio completion loop with deterministic fake DMA progress.

M-BLK: the slow path's diagnostics are checked too.  A device that takes long
and a guest that was not running both cross the budget; the lines must tell
them apart (many turns and small steps, against few turns and one long jump).
"""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]
source = (root / "src/sotfs/storage_virtio_blk.c").read_text()
match = re.search(r"static int blk_wait_used\([^;]*?\)\n\{.*?\n}\n", source, re.S)
assert match
ready = re.search(r"int sotfs_storage_virtio_blk_ready\(void\)\n\{.*?\n}\n", source, re.S)
assert ready
header = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
typedef struct { uint64_t addr; uint32_t len; uint16_t flags, next; } virtq_desc_t;
static uint8_t queue[12288];
static void *g_queue_vbase=queue;
static uint16_t g_queue_size=256, g_last_used;
static int g_virtio_inited=1, s_blk_slow_budget=8, notifications, mode;
static uint8_t status;
static uint64_t ticks, jump_at_call, rdtsc_calls;
static char said[4096];
static int virtio_blk_present(void) { return 1; }
/* One sample of the clock is one "Mciclo": the budget is 5 of them, the hard limit 10. */
#define BLK_BUDGET_CYCLES 5000000ULL
#define BLK_HARD_CYCLES 10000000ULL
static uint64_t blk_rdtsc(void) {
    ticks += ++rdtsc_calls == jump_at_call ? 7000000ULL : 1000000ULL;   /* a 7-Mciclo jump: the guest did not run */
    return ticks;
}
static int capture_printf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    size_t used_len = strlen(said);
    int n = vsnprintf(said + used_len, sizeof(said) - used_len, fmt, ap);
    va_end(ap);
    fputs(said + used_len, stdout);
    return n;
}
#define printf capture_printf
static void io_out16(uint16_t off, uint16_t val) {
    assert(off==0x10 && val==0); ++notifications;
    /* Status is written first; used publication happens one notification later. */
    if (mode != 2) status=0;
    if (notifications>=(mode==4 ? 8 : 2) && mode!=1) {
        uint16_t *u=(uint16_t *)(queue+8192);
        uint32_t *e=(uint32_t *)(queue+8196+(g_last_used%256)*8);
        e[0]=mode==3 ? 7 : 0;
        u[1]=(uint16_t)(g_last_used+1);
    }
}
static void reset(uint16_t last, int scenario) {
    memset(queue,0,sizeof(queue)); g_last_used=last;
    ((uint16_t *)(queue+8192))[1]=last;
    status=0xff; ticks=0; notifications=0; mode=scenario; g_virtio_inited=1;
    rdtsc_calls=0; jump_at_call=0; said[0]=0; s_blk_slow_budget=8;
}
'''
tests = r'''
int main(void) {
    reset(0,0); assert(blk_wait_used(&status,"write",524288)==0);
    assert(notifications==2 && g_last_used==1 && sotfs_storage_virtio_blk_ready());
    reset(65535,0); assert(blk_wait_used(&status,"read",0)==0);
    assert(notifications==2 && g_last_used==0); /* uint16 wrap */
    reset(0,1); assert(blk_wait_used(&status,"write",524288)==-1);
    assert(!sotfs_storage_virtio_blk_ready() && g_last_used==0 && status==0);
    reset(0,2); assert(blk_wait_used(&status,"read",0)==-1);
    assert(!g_virtio_inited && status==0xff); /* malformed completion */
    reset(0,3); assert(blk_wait_used(&status,"read",0)==-1);
    assert(!g_virtio_inited); /* device returned an unexpected chain id */
    /* A slow device: the loop turned all the while, every step between samples was short. */
    reset(0,4); assert(blk_wait_used(&status,"write",524288)==0);
    assert(strstr(said,"lento") && strstr(said,"completo igual"));
    assert(strstr(said,"sigo esperando · vueltas=24576 salto_max=1 Mciclos"));
    assert(strstr(said,"completo igual · 9 Mciclos · vueltas=32768 salto_max=1 Mciclos"));
    /* A guest that did not run: the same budget crossed in one jump, after a single round of turns. */
    reset(0,0); jump_at_call=2; assert(blk_wait_used(&status,"write",524288)==0);
    assert(strstr(said,"sigo esperando · vueltas=4096 salto_max=7 Mciclos"));
    assert(strstr(said,"completo igual") && strstr(said,"vueltas=8192 salto_max=7 Mciclos"));
    /* A device that never answers: the hard limit, with the same two numbers. */
    reset(0,1); assert(blk_wait_used(&status,"write",524288)==-1);
    assert(strstr(said,"COLGADO") && strstr(said,"vueltas=45056 salto_max=1 Mciclos"));
    /* The guest was stopped and the request was complete when it came back: the loop never turns, so no sample is
     * taken inside it.  The time is still measured, on the way out, and the line says where it went. */
    reset(0,0); status=0; ((uint16_t *)(queue+8192))[1]=1; jump_at_call=2;
    assert(blk_wait_used(&status,"write",524288)==0);
    assert(notifications==0 && g_last_used==1);
    assert(!strstr(said,"lento"));
    assert(strstr(said,"completo igual · 7 Mciclos · vueltas=0 salto_max=7 Mciclos"));
    assert(s_blk_slow_budget==7);
    /* ...and a fast request says nothing and spends none of the line budget. */
    reset(0,0); status=0; ((uint16_t *)(queue+8192))[1]=1;
    assert(blk_wait_used(&status,"read",0)==0 && said[0]==0 && s_blk_slow_budget==8);
    puts("virtio-blk completion: 10 scenarios PASS");
}
'''
with tempfile.TemporaryDirectory(prefix="sotos-virtio-completion-") as temp:
    src, exe = Path(temp)/"test.c", Path(temp)/"test"
    src.write_text(header + match.group() + ready.group() + tests)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
    # The mutant drops the sample on the way out: the stopped-guest scenario must then fail.
    mut = Path(temp)/"mut"
    subprocess.run(["cc", "-std=c11", "-DMUT_BLK_NO_EXIT_SAMPLE", str(src), "-o", str(mut)], check=True)
    r = subprocess.run([str(mut)], capture_output=True)
    if r.returncode == 0:
        raise SystemExit("virtio-blk completion: FAIL · mutant MUT_BLK_NO_EXIT_SAMPLE not detected")
    print("virtio-blk completion: mutant MUT_BLK_NO_EXIT_SAMPLE detected")
