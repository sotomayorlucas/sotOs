#!/usr/bin/env python3
"""Run the actual virtio completion loop with deterministic fake DMA progress."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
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
typedef struct { uint64_t addr; uint32_t len; uint16_t flags, next; } virtq_desc_t;
static uint8_t queue[12288];
static void *g_queue_vbase=queue;
static uint16_t g_queue_size=256, g_last_used;
static int g_virtio_inited=1, s_blk_slow_budget=8, notifications, mode;
static uint8_t status;
static uint64_t ticks;
static int virtio_blk_present(void) { return 1; }
#define BLK_BUDGET_CYCLES 5
#define BLK_HARD_CYCLES 10
static uint64_t blk_rdtsc(void) { return ++ticks; }
static void io_out16(uint16_t off, uint16_t val) {
    assert(off==0x10 && val==0); ++notifications;
    /* Status is written first; used publication happens one notification later. */
    if (mode != 2) status=0;
    if (notifications>=2 && mode!=1) {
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
    puts("virtio-blk completion: 5 scenarios PASS");
}
'''
with tempfile.TemporaryDirectory(prefix="sotos-virtio-completion-") as temp:
    src, exe = Path(temp)/"test.c", Path(temp)/"test"
    src.write_text(header + match.group() + ready.group() + tests)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
