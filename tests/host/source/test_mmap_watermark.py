#!/usr/bin/env python3
"""Exercise production mmap tail reclaim with mapped-frame mocks and the real VA-reservation types."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]
source = (root / "src/lucas/handlers_mem.c").read_text()
match = re.search(r"static void lucas_mmap_trim_tail\([^;]*?\)\n\{.*?\n}\n", source, re.S)
assert match
header = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sot/vareserve.h>
#define LUCAS_MMAP_BASE 0x40000000UL
#define LUCAS_SHM_POOL_BASE 0x200000000UL
#define LUCAS_MAX_LAZY_REGIONS 2
#define LUCAS_MAX_RESV_REGIONS 2
#define sot_CapNull 0
typedef unsigned long sot_cap_t;
/* Only the path trim_tail walks: st->arena->guest.space->va. */
struct sotbox_arena { struct { struct { sot_vareserve_t va; } *space; } guest; };
typedef struct { bool in_use; uintptr_t vstart, vend; } lucas_lazy_region_t;
typedef struct {
    struct sotbox_arena *arena;
    uintptr_t mmap_high_water;
    lucas_lazy_region_t lazy_regions[LUCAS_MAX_LAZY_REGIONS];
    struct lucas_resv_region { bool in_use; uintptr_t vstart, vend; }
        resv_regions[LUCAS_MAX_RESV_REGIONS];
} lucas_state_t;
static uintptr_t live[3];
static unsigned lookups;
static sot_cap_t gm_frame(lucas_state_t *st, uintptr_t va) {
    (void)st; ++lookups;
    for (int i=0; i<3; ++i) if (live[i] && live[i] == va) return 1;
    return 0;
}
'''
tests = r'''
int main(void) {
    const uintptr_t b=LUCAS_MMAP_BASE, p=4096;
    sot_va_range_t r={0};
    struct { sot_vareserve_t va; } space={{&r,0,1,0}};
    struct sotbox_arena arena={{(void *)&space}};
    sot_vareserve_t *d=&space.va;
    lucas_state_t s={.arena=&arena, .mmap_high_water=b+100*p};
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b);
    /* A forked child has live mappings whose reservations were already freed. */
    live[0]=b+6*p; s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+8*p);
    /* MAP_FIXED may populate the former guard, which is still live. */
    live[1]=b+99*p; s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+100*p);
    live[1]=0;
    /* Neither uncommitted reservations nor lazy spans may disappear. */
    r=(sot_va_range_t){b+20*p,b+30*p,0}; d->n=1;
    s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+31*p);
    d->n=0;
    s.lazy_regions[0]=(lucas_lazy_region_t){true,b+40*p,b+50*p};
    s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+51*p);
    s.resv_regions[0]=(struct lucas_resv_region){true,b+60*p,b+70*p};
    s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+71*p);
    /* A reservation spanning the cursor prevents shrinking. */
    s.resv_regions[0].vend=b+110*p; s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+100*p);
    /* Unrelated image/stack reservations above this allocator do not pin it. */
    memset(s.lazy_regions,0,sizeof(s.lazy_regions));
    memset(s.resv_regions,0,sizeof(s.resv_regions));
    r=(sot_va_range_t){b+200*p,b+300*p,0}; d->n=1;
    s.mmap_high_water=b+100*p;
    lucas_mmap_trim_tail(&s); assert(s.mmap_high_water==b+8*p);
    /* Sparse malicious windows have a fixed lookup budget, and converge. */
    d->n=0; live[0]=0; s.mmap_high_water=b+10000*p; lookups=0;
    lucas_mmap_trim_tail(&s);
    assert(lookups==4096 && s.mmap_high_water==b+5905*p);
    lucas_mmap_trim_tail(&s); lucas_mmap_trim_tail(&s);
    assert(s.mmap_high_water==b);
    puts("mmap watermark: 9 scenarios PASS");
}
'''
with tempfile.TemporaryDirectory(prefix="sotos-mmap-watermark-") as temp:
    src, exe = Path(temp)/"test.c", Path(temp)/"test"
    src.write_text(header + match.group() + tests)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-I" + str(root / "sotkernel/include"), str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
