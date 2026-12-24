/* Host unit · `cc -I include src/test/blkdev_unit/blkdev_unit.c src/sotfs/blkdev.c -o /tmp/blkdev_unit && /tmp/blkdev_unit`
 * A malloc'd fake backend implements sotfs_storage_ops_t so the bitmap +
 * LRU logic runs with no seL4/virtio.  Ops member names/signatures match the
 * real `sotfs_storage_ops_t` in include/sotfs/wal.h:
 *   write_block(backend, off, buf, len) / read_block(backend, off, buf, len)
 *   flush(backend) / capacity_bytes(backend). */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sotfs/blkdev.h"

static uint8_t *g_disk; static uint64_t g_disk_bytes;
static int fake_w(void *b,uint64_t off,const void *p,size_t n){ (void)b; if(off+n>g_disk_bytes) return -28; memcpy(g_disk+off,p,n); return (int)n; }
static int fake_r(void *b,uint64_t off,void *p,size_t n){ (void)b; if(off+n>g_disk_bytes) return -22; memcpy(p,g_disk+off,n); return (int)n; }
static int fake_f(void *b){ (void)b; return 0; }
static uint64_t fake_c(void *b){ (void)b; return g_disk_bytes; }
static const sotfs_storage_ops_t FAKE = {
    .write_block = fake_w, .read_block = fake_r, .flush = fake_f, .capacity_bytes = fake_c,
};

int main(void){
    g_disk_bytes = 16u*1024u*1024u;          /* 16 MiB fake region = ~4096 blocks */
    g_disk = calloc(1, g_disk_bytes); assert(g_disk);
    sotfs_storage_t st = { &FAKE, NULL };

    /* fresh format */
    assert(sotfs_blkdev_init(&st, 0, g_disk_bytes, 1) == 0);
    assert(sotfs_blk_used() == 0);

    /* alloc returns distinct, non-zero ids; used count tracks */
    int a = sotfs_blk_alloc(), b = sotfs_blk_alloc();
    assert(a > 0 && b > 0 && a != b);
    assert(sotfs_blk_used() == 2);

    /* write-then-read round-trips through the cache */
    uint8_t out[4096], in[4096];
    memset(in, 0xAB, sizeof(in)); in[0] = 0x42;
    assert(sotfs_blk_write(a, in) == 0);
    memset(out, 0, sizeof(out));
    assert(sotfs_blk_read(a, out) == 0);
    assert(memcmp(in, out, 4096) == 0);

    /* free reclaims · a re-alloc reuses the slot, used count drops then rises */
    sotfs_blk_free(a);
    assert(sotfs_blk_used() == 1);
    int c = sotfs_blk_alloc();
    assert(c == a);                          /* lowest-free reuse */

    /* flush + re-init (fresh=0) must read the persisted bitmap back */
    sotfs_blk_write(b, in);
    sotfs_blk_flush();
    assert(sotfs_blkdev_init(&st, 0, g_disk_bytes, 0) == 0);
    assert(sotfs_blk_used() == 2);           /* a(reused as c) + b survive */
    memset(out, 0, sizeof(out));
    assert(sotfs_blk_read(b, out) == 0 && memcmp(in, out, 4096) == 0);

    /* eviction: force more distinct blocks than cache slots, read the first back */
    int first = sotfs_blk_alloc();
    sotfs_blk_write(first, in);
    for (int i = 0; i < SOTFS_BLKDEV_CACHE_SLOTS + 4; ++i){
        int x = sotfs_blk_alloc(); if (x <= 0) break;
        uint8_t t[4096]; memset(t, i & 0xFF, sizeof(t));
        sotfs_blk_write(x, t);               /* evicts `first` from cache → must write-back */
    }
    memset(out, 0, sizeof(out));
    assert(sotfs_blk_read(first, out) == 0 && memcmp(in, out, 4096) == 0);

    /* Phase 1b · self-format-on-fresh: a zeroed region (magic absent) with the
     * caller passing fresh=0 must self-format (NOT reject), so a brand-new image
     * comes up writable on first boot.  Wipe the disk and init with fresh=0. */
    memset(g_disk, 0, g_disk_bytes);
    assert(sotfs_blkdev_init(&st, 0, g_disk_bytes, 0) == 0);  /* forced format */
    assert(sotfs_blk_used() == 0);                            /* empty bitmap */
    assert(sotfs_blk_total() > 0);
    int z = sotfs_blk_alloc();
    assert(z > 0);
    /* re-attach (fresh=0) over the now-formatted region must read the bitmap */
    sotfs_blk_flush();
    assert(sotfs_blkdev_init(&st, 0, g_disk_bytes, 0) == 0);
    assert(sotfs_blk_used() == 1);                            /* the z alloc persisted */

    /* AUDIT · a set bit nobody claims is an orphan; a claimed one is not; a
     * clear bit is never one, claimed or not.  State here: only z is set. */
    {
        int a = sotfs_blk_alloc(), b = sotfs_blk_alloc(), c = sotfs_blk_alloc();
        assert(a > 0 && b > 0 && c > 0 && sotfs_blk_used() == 4);
        int sample[8]; memset(sample, 0, sizeof(sample));

        sotfs_blk_audit_begin();
        assert(sotfs_blk_audit_orphans(sample, 8) == 4);        /* nothing claimed: all four */
        assert(sample[0] == z && sample[3] == c);

        sotfs_blk_audit_begin();
        assert(sotfs_blk_audit_claim(z) == 0 && sotfs_blk_audit_claim(b) == 0);
        memset(sample, 0, sizeof(sample));
        assert(sotfs_blk_audit_orphans(sample, 8) == 2);
        assert(sample[0] == a && sample[1] == c && sample[2] == 0);

        assert(sotfs_blk_audit_orphans(sample, 1) == 2);        /* the count is not capped by the sample */
        assert(sotfs_blk_audit_orphans(NULL, 0) == 2);

        sotfs_blk_free(a);                                      /* a clear bit is not an orphan... */
        assert(sotfs_blk_audit_orphans(NULL, 0) == 1);
        int never = (int)sotfs_blk_total();                     /* ...even if somebody claims it */
        assert(sotfs_blk_audit_claim(never) == 0);
        assert(sotfs_blk_audit_orphans(NULL, 0) == 1);

        assert(sotfs_blk_audit_claim(0) < 0 && sotfs_blk_audit_claim(-3) < 0);
        assert(sotfs_blk_audit_claim((int)sotfs_blk_total() + 1) < 0);

        sotfs_blk_audit_begin();                                /* begin forgets the claims */
        assert(sotfs_blk_audit_orphans(NULL, 0) == 3);
        assert(sotfs_blk_used() == 3);                          /* and none of it moved the bitmap */
    }

    /* AUDIT, the two kinds of orphan · named by the WAL, or named by nobody.
     * State here: z, b and c are set; a is free. */
    {
        int a = sotfs_blk_alloc(), d = sotfs_blk_alloc(), e = sotfs_blk_alloc();
        assert(a > 0 && d > 0 && e > 0 && sotfs_blk_used() == 6);
        uint64_t named = 99, nobody = 99;
        int ns[8], os[8];
        memset(ns, 0, sizeof(ns)); memset(os, 0, sizeof(os));

        sotfs_blk_audit_begin();                                /* nothing claimed, nothing named: all six are nobody's */
        sotfs_blk_audit_split(&named, &nobody, ns, os, 8);
        assert(named == 0 && nobody == 6 && ns[0] == 0 && os[5] != 0);

        assert(sotfs_blk_audit_claim(a) == 0 && sotfs_blk_audit_name(a) == 0);   /* claimed AND named: not an orphan at all */
        assert(sotfs_blk_audit_name(d) == 0);                   /* named, unclaimed: the log may bring its owner back */
        memset(ns, 0, sizeof(ns)); memset(os, 0, sizeof(os));   /* e and the rest: set, and nobody names or claims them */
        sotfs_blk_audit_split(&named, &nobody, ns, os, 8);
        assert(named == 1 && nobody == 4);
        assert(ns[0] == d && ns[1] == 0);
        for (int i = 0; i < 4; i++) assert(os[i] != a && os[i] != d && os[i] != 0);
        assert(os[4] == 0);
        assert(sotfs_blk_audit_orphans(NULL, 0) == named + nobody);   /* the old figure is the sum, as before */

        assert(sotfs_blk_audit_name(0) < 0 && sotfs_blk_audit_name(-1) < 0);     /* out of range: refused, and no figure moves */
        assert(sotfs_blk_audit_name((int)sotfs_blk_total() + 1) < 0);
        int never = (int)sotfs_blk_total();                     /* in range but not set in the bitmap: accepted, counts nowhere */
        assert(sotfs_blk_audit_name(never) == 0);
        sotfs_blk_audit_split(&named, &nobody, NULL, NULL, 0);
        assert(named == 1 && nobody == 4);

        memset(ns, 0, sizeof(ns));                              /* the counts are not capped by the samples */
        assert(sotfs_blk_audit_name(e) == 0);
        sotfs_blk_audit_split(&named, &nobody, ns, os, 1);
        assert(named == 2 && nobody == 3 && ns[0] == d && ns[1] == 0);
        sotfs_blk_audit_split(NULL, NULL, NULL, NULL, 8);       /* every output is optional */

        sotfs_blk_audit_begin();                                /* begin forgets the names too */
        sotfs_blk_audit_split(&named, &nobody, NULL, NULL, 0);
        assert(named == 0 && nobody == 6);
        assert(sotfs_blk_used() == 6);                          /* and none of it moved the bitmap */
        sotfs_blk_free(a); sotfs_blk_free(d); sotfs_blk_free(e);
        assert(sotfs_blk_used() == 3);
    }

    printf("[blkdev-unit] ALL PASS\n");
    return 0;
}
