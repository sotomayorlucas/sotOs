#include "smbios.h"

#include <string.h>

/* One structure being written: the formatted area, then its strings (each NUL-terminated), then a final NUL. */
struct w { uint8_t *p; size_t cap, n; int ok; };

static void put(struct w *w, const void *d, size_t n)
{
    if (!w->ok) return;                              /* after a failed write nothing more is written: n does not advance, a smaller piece would land in the wrong place */
    if (w->n + n > w->cap) { w->ok = 0; return; }
    memcpy(w->p + w->n, d, n);
    w->n += n;
}

static void put8(struct w *w, uint8_t v) { put(w, &v, 1); }
static void put16(struct w *w, uint16_t v) { uint8_t b[2] = { (uint8_t)v, (uint8_t)(v >> 8) }; put(w, b, 2); }
static void put32(struct w *w, uint32_t v) { put16(w, (uint16_t)v); put16(w, (uint16_t)(v >> 16)); }

/* The strings of a structure: index (1-based) of each, in order of first use. */
struct strs { const char *s[8]; unsigned n; };
static uint8_t sidx(struct strs *t, const char *s)
{
    if (!s || !s[0]) return 0;                       /* 0 = "no string" */
    t->s[t->n] = s;
    return (uint8_t)++t->n;
}

static void begin(struct w *w, uint8_t type, uint8_t len, uint16_t handle, size_t *start)
{
    *start = w->n;
    put8(w, type); put8(w, len); put16(w, handle);
}

static void finish(struct w *w, size_t start, uint8_t len, const struct strs *t)
{
    while (w->ok && w->n - start < len) put8(w, 0); /* pad a formatted area that was filled short (not once a write has failed: n no longer advances) */
    if (t->n == 0) { put8(w, 0); put8(w, 0); return; }
    for (unsigned i = 0; i < t->n; i++) put(w, t->s[i], strlen(t->s[i]) + 1);
    put8(w, 0);
}

/* Which slots hold a module: the last slot of each channel · one slot: that one; two of four: indexes 1 and 3; one of several: index 1. */
static int slot_on(unsigned slots, unsigned pop, unsigned i)
{
    return (slots == 1) ? 1 : (pop == 2 ? (i % 2 == 1) : (i == 1));
}

size_t smbios_build_table(const struct smbios_id *id, uint8_t *out, size_t cap)
{
    struct w w = { out, cap, 0, 1 };
    struct strs t;
    size_t st;

    /* Type 0 · BIOS information (0x18 bytes) */
    t.n = 0; begin(&w, 0, 0x18, 0x0000, &st);
    put8(&w, sidx(&t, id->bios_vendor)); put8(&w, sidx(&t, id->bios_version));
    put16(&w, 0xE800);                                /* starting address segment */
    put8(&w, sidx(&t, id->bios_date));
    put8(&w, 0x0F);                                   /* ROM size: (n+1)*64K = 1 MiB */
    { uint64_t chars = 0x0000000008099880ULL; put(&w, &chars, 8); }   /* PCI, PnP, upgradeable, shadowing, boot from CD, ... */
    put8(&w, 0x01); put8(&w, 0x00);                   /* extension bytes: ACPI supported */
    put8(&w, 0); put8(&w, 0); put8(&w, 0xFF); put8(&w, 0xFF);   /* BIOS and EC release: unknown */
    finish(&w, st, 0x18, &t);

    /* Type 1 · System information (0x1B bytes) */
    t.n = 0; begin(&w, 1, 0x1B, 0x0100, &st);
    put8(&w, sidx(&t, id->sys_manufacturer)); put8(&w, sidx(&t, id->sys_product));
    put8(&w, sidx(&t, id->sys_version)); put8(&w, sidx(&t, id->sys_serial));
    put(&w, id->sys_uuid, 16);
    put8(&w, 0x06);                                   /* wake-up type: power switch */
    put8(&w, 0); put8(&w, 0);                         /* SKU, family: none */
    finish(&w, st, 0x1B, &t);

    /* Type 2 · Base board (0x0F bytes) */
    t.n = 0; begin(&w, 2, 0x0F, 0x0200, &st);
    put8(&w, sidx(&t, id->board_manufacturer)); put8(&w, sidx(&t, id->board_product));
    put8(&w, sidx(&t, id->board_version)); put8(&w, sidx(&t, id->board_serial));
    put8(&w, 0);                                      /* asset tag */
    put8(&w, 0x09);                                   /* features: hosting board, replaceable */
    put8(&w, 0);                                      /* location */
    put16(&w, 0x0300);                                /* chassis handle */
    put8(&w, 0x0A);                                   /* board type: motherboard */
    put8(&w, 0);                                      /* contained objects */
    finish(&w, st, 0x0F, &t);

    /* Type 3 · System enclosure (0x15 bytes) */
    t.n = 0; begin(&w, 3, 0x15, 0x0300, &st);
    put8(&w, sidx(&t, id->chassis_manufacturer));
    put8(&w, id->chassis_type);
    put8(&w, 0); put8(&w, 0); put8(&w, 0);            /* version, serial, asset tag: none */
    put8(&w, 0x03); put8(&w, 0x03); put8(&w, 0x03);   /* boot-up, power supply and thermal state: safe */
    put8(&w, 0x03);                                   /* security status: none */
    put32(&w, 0);                                     /* OEM-defined */
    put8(&w, 0); put8(&w, 0);                         /* height, power cords */
    put8(&w, 0); put8(&w, 0);                         /* contained elements */
    finish(&w, st, 0x15, &t);

    /* Type 4 · Processor (0x2A bytes) */
    t.n = 0; begin(&w, 4, 0x2A, 0x0400, &st);
    put8(&w, sidx(&t, "CPU 0"));                      /* socket designation */
    put8(&w, 0x03);                                   /* central processor */
    put8(&w, id->cpu_family ? id->cpu_family : 0xB3); /* family: Xeon unless the identity says otherwise (an i7 sold as a Xeon is a tell) */
    put8(&w, sidx(&t, id->cpu_manufacturer ? id->cpu_manufacturer : "Intel(R) Corporation"));
    put32(&w, id->cpu_signature); put32(&w, id->cpu_features);   /* processor ID: CPUID.1 EAX, EDX */
    put8(&w, sidx(&t, id->cpu_version));
    put8(&w, 0x8B);                                   /* voltage */
    put16(&w, 100);                                   /* external clock */
    put16(&w, id->cpu_mhz); put16(&w, id->cpu_mhz);   /* max, current speed */
    put8(&w, 0x41);                                   /* status: populated, enabled */
    put8(&w, 0x01);                                   /* upgrade: other */
    for (unsigned i = 0; i < 3; i++)                  /* L1/L2/L3 cache handles: the type 7 structures below, or none */
        put16(&w, id->cache_kb[i] ? (uint16_t)(0x0700 + i) : 0xFFFF);
    put8(&w, 0); put8(&w, 0); put8(&w, 0);            /* serial, asset tag, part number */
    put8(&w, id->cpu_cores); put8(&w, id->cpu_cores); put8(&w, id->cpu_threads);
    put16(&w, 0x003C);                                /* characteristics: 64-bit, multi-core, hardware thread, execute protection */
    finish(&w, st, 0x2A, &t);

    /* Type 7 · Cache information (0x13 bytes), one per level the identity gives a size for */
    for (unsigned i = 0; i < 3; i++) {
        static const char *const name[3] = { "L1 Cache", "L2 Cache", "L3 Cache" };
        uint32_t kb = id->cache_kb[i];
        /* the size: in kilobytes below 32 MiB; from there in 64 KiB units, with bit 15 saying so */
        uint16_t sz = kb < 0x8000 ? (uint16_t)kb : (uint16_t)(0x8000 | ((kb >> 6) > 0x7FFF ? 0x7FFF : (kb >> 6)));
        if (!kb) continue;
        t.n = 0; begin(&w, 7, 0x13, (uint16_t)(0x0700 + i), &st);
        put8(&w, sidx(&t, name[i]));
        put16(&w, (uint16_t)(0x0180 | i));            /* level i+1, internal, not socketed, enabled, write-back */
        put16(&w, sz); put16(&w, sz);                 /* maximum and installed size */
        put16(&w, 0x0002); put16(&w, 0x0002);         /* supported and current SRAM type: unknown */
        put8(&w, 0);                                  /* speed: unknown */
        put8(&w, 0x02);                               /* error correction: unknown */
        put8(&w, i ? 0x05 : 0x04);                    /* level 1 is the data cache; the others are unified */
        put8(&w, id->cache_assoc[i] ? id->cache_assoc[i] : 0x02);
        finish(&w, st, 0x13, &t);
    }

    if (id->ram_bytes) {
        unsigned slots = id->mem_slots ? id->mem_slots : 1;
        if (slots > 4) slots = 4;
        /* one module, or a dual-channel pair from 8 GiB up when the board has the slots */
        unsigned pop = (slots >= 2 && id->ram_bytes >= (8ull << 30)) ? 2 : 1;
        uint64_t mod_mb = (id->ram_bytes / pop) >> 20;
        uint64_t tot_kb = id->ram_bytes >> 10;

        /* Type 16 · Physical memory array (0x17 bytes) */
        t.n = 0; begin(&w, 16, 0x17, 0x1000, &st);
        put8(&w, 0x03);                               /* location: system board */
        put8(&w, 0x03);                               /* use: system memory */
        put8(&w, 0x03);                               /* error correction: none */
        { uint64_t maxkb = (uint64_t)slots * (32ull << 20);   /* 32 GiB per slot */
          put32(&w, maxkb < 0x80000000ull ? (uint32_t)maxkb : 0x80000000u);
          put16(&w, 0xFFFE);                          /* memory error information: not provided */
          put16(&w, (uint16_t)slots);
          uint64_t ext = maxkb < 0x80000000ull ? 0 : maxkb * 1024; put(&w, &ext, 8); }
        finish(&w, st, 0x17, &t);

        /* Type 17 · Memory device (0x28 bytes), one per slot */
        for (unsigned i = 0; i < slots; ++i) {
            /* populated: the last slot of each channel · one slot: that one; two of four: indexes 1 and 3 */
            int on = slot_on(slots, pop, i);
            t.n = 0; begin(&w, 17, 0x28, (uint16_t)(0x1100 + i), &st);
            put16(&w, 0x1000);                        /* the array */
            put16(&w, 0xFFFE);
            put16(&w, on ? 64 : 0xFFFF); put16(&w, on ? 64 : 0xFFFF);   /* total and data width */
            uint16_t sz = !on ? 0 : (mod_mb < 0x7FFF ? (uint16_t)mod_mb : 0x7FFF);
            put16(&w, sz);
            put8(&w, 0x09);                           /* form factor: DIMM */
            put8(&w, 0);                              /* device set */
            put8(&w, sidx(&t, id->mem_locator[i] ? id->mem_locator[i] : "DIMM 0"));
            put8(&w, sidx(&t, id->mem_bank[i]));
            put8(&w, on ? (id->mem_type ? id->mem_type : 0x07) : 0x02);   /* empty slot: type unknown */
            put16(&w, on ? (id->mem_speed ? 0x0080 : 0x0002) : 0x0000);  /* type detail: synchronous / unknown */
            put16(&w, on ? id->mem_speed : 0);
            put8(&w, on ? sidx(&t, id->mem_manufacturer) : 0);
            put8(&w, on ? sidx(&t, id->mem_serial[i]) : 0);
            put8(&w, 0);                              /* asset tag */
            put8(&w, on ? sidx(&t, id->mem_part) : 0);
            put8(&w, on ? 0x01 : 0);                  /* attributes: rank 1 */
            put32(&w, (on && mod_mb >= 0x7FFF) ? (uint32_t)mod_mb : 0);   /* extended size (MB) */
            put16(&w, on ? id->mem_speed : 0);        /* configured speed */
            uint16_t mv = (on && id->mem_type == 0x1A) ? 1200 : 0;      /* DDR4: 1.2 V */
            put16(&w, mv); put16(&w, mv); put16(&w, mv);
            finish(&w, st, 0x28, &t);
        }

        /* Type 19 · Memory array mapped address (0x1F bytes) */
        t.n = 0; begin(&w, 19, 0x1F, 0x1300, &st);
        { int ext = tot_kb > 0xFFFFFFFFull;
          put32(&w, ext ? 0xFFFFFFFFu : 0); put32(&w, ext ? 0xFFFFFFFFu : (uint32_t)(tot_kb - 1));
          put16(&w, 0x1000);
          put8(&w, (uint8_t)pop);                     /* partition width: the modules that make it up */
          uint64_t es = 0, ee = ext ? id->ram_bytes - 1 : 0; put(&w, &es, 8); put(&w, &ee, 8); }
        finish(&w, st, 0x1F, &t);

        /* Type 20 · Memory device mapped address (0x23 bytes), one per populated module: which part of the array's range it is */
        if (id->mem_mapped) {
            uint64_t mod_kb = tot_kb / pop;
            unsigned j = 0;
            for (unsigned i = 0; i < slots; ++i) {
                if (!slot_on(slots, pop, i)) continue;
                uint64_t s_kb = j * mod_kb, e_kb = s_kb + mod_kb - 1;
                int ext = e_kb >= 0xFFFFFFFFull;
                t.n = 0; begin(&w, 20, 0x23, (uint16_t)(0x1400 + i), &st);
                put32(&w, ext ? 0xFFFFFFFFu : (uint32_t)s_kb); put32(&w, ext ? 0xFFFFFFFFu : (uint32_t)e_kb);
                put16(&w, (uint16_t)(0x1100 + i));    /* the module */
                put16(&w, 0x1300);                    /* the array's mapped address */
                if (pop == 1) { put8(&w, 1); put8(&w, 0); put8(&w, 0); }   /* the only one of its row, not interleaved */
                else { put8(&w, 0xFF); put8(&w, 0xFF); put8(&w, 0xFF); }   /* a pair: row and interleave unknown */
                { uint64_t es = ext ? s_kb << 10 : 0, ee = ext ? (e_kb << 10) + 1023 : 0; put(&w, &es, 8); put(&w, &ee, 8); }
                finish(&w, st, 0x23, &t);
                j++;
            }
        }
    }

    /* Type 127 · End of table */
    t.n = 0; begin(&w, 127, 4, 0x7F00, &st);
    finish(&w, st, 4, &t);

    return w.ok ? w.n : 0;
}

void smbios_build_entry3(uint8_t out[24], uint32_t table_len, uint64_t table_addr)
{
    uint8_t sum = 0;

    memset(out, 0, 24);
    memcpy(out, "_SM3_", 5);
    out[6] = 24;                                      /* entry point length */
    out[7] = 3; out[8] = 0; out[9] = 0;               /* SMBIOS 3.0.0 */
    out[10] = 1;                                      /* entry point revision */
    memcpy(out + 12, &table_len, 4);                  /* structure table maximum size */
    memcpy(out + 16, &table_addr, 8);
    for (int i = 0; i < 24; i++) sum = (uint8_t)(sum + out[i]);
    out[5] = (uint8_t)(0 - sum);                      /* the whole entry point sums to 0 */
}

static int hex(char c) { return c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1; }

int smbios_uuid_parse(const char *s, uint8_t out[16])
{
    uint8_t b[16]; unsigned n = 0;
    for (unsigned i = 0; s[i] && n < 16; i++) {
        if (s[i] == '-') continue;
        int h = hex(s[i]), l = hex(s[i + 1]);
        if (h < 0 || l < 0) return 0;
        b[n++] = (uint8_t)(h << 4 | l); i++;
    }
    if (n != 16) return 0;
    /* RFC 4122 text order -> SMBIOS order: the first three fields are little-endian */
    out[0] = b[3]; out[1] = b[2]; out[2] = b[1]; out[3] = b[0];
    out[4] = b[5]; out[5] = b[4];
    out[6] = b[7]; out[7] = b[6];
    memcpy(out + 8, b + 8, 8);
    return 1;
}
