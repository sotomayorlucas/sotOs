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
    put8(&w, 0xB3);                                   /* family: Xeon */
    put8(&w, sidx(&t, "Intel(R) Corporation"));
    put32(&w, id->cpu_signature); put32(&w, id->cpu_features);   /* processor ID: CPUID.1 EAX, EDX */
    put8(&w, sidx(&t, id->cpu_version));
    put8(&w, 0x8B);                                   /* voltage */
    put16(&w, 100);                                   /* external clock */
    put16(&w, id->cpu_mhz); put16(&w, id->cpu_mhz);   /* max, current speed */
    put8(&w, 0x41);                                   /* status: populated, enabled */
    put8(&w, 0x01);                                   /* upgrade: other */
    put16(&w, 0xFFFF); put16(&w, 0xFFFF); put16(&w, 0xFFFF);   /* L1/L2/L3 cache handles: none */
    put8(&w, 0); put8(&w, 0); put8(&w, 0);            /* serial, asset tag, part number */
    put8(&w, id->cpu_cores); put8(&w, id->cpu_cores); put8(&w, id->cpu_threads);
    put16(&w, 0x003C);                                /* characteristics: 64-bit, multi-core, hardware thread, execute protection */
    finish(&w, st, 0x2A, &t);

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
