/* L0: dave/deception/smbios.c -- the table walks, the strings are where the structures say, the entry point checksums, the UUID is in SMBIOS order. */
#include <stdio.h>
#include <string.h>
#include "../../../dave/deception/smbios.h"

static int fails;
#define CHK(c, w) do { if (!(c)) { printf("FALLA · %s\n", w); fails++; } } while (0)

/* the string number `n` of the structure at `p` (header length `len`) */
static const char *str_of(const uint8_t *p, int n)
{
    const char *s = (const char *)p + p[1];
    for (int i = 1; i < n; i++) s += strlen(s) + 1;
    return s;
}

int main(void)
{
    struct smbios_id id = { "AcmeBIOS", "1.2.3", "01/02/2019", "Acme Corp", "Model One", "v7", "SN-0042", { 0 }, "Acme Corp", "BoardX", "r2", "BSN-9",
                            "Acme Corp", 3, "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz", 2500, 2, 4, 0x00050657, 0xBFEBFBFFu };
    static uint8_t t[1024];
    size_t n = smbios_build_table(&id, t, sizeof t);

    CHK(n > 200 && n < 600, "the table has a plausible size");
    CHK(smbios_build_table(&id, t, 100) == 0, "a buffer that is too small is refused, not overrun");

    /* walk: every structure's formatted area, then strings up to a double NUL; must end with type 127 exactly at n */
    size_t off = 0; int types[8], nt = 0; const uint8_t *by_type[256] = { 0 };
    while (off < n && nt < 8) {
        const uint8_t *p = t + off;
        types[nt++] = p[0]; by_type[p[0]] = p;
        size_t q = off + p[1];
        while (!(t[q] == 0 && t[q + 1] == 0)) q++;
        off = q + 2;
        if (p[0] == 127) break;
    }
    CHK(off == n, "the structures end exactly at the table length, last one type 127");
    CHK(nt == 6 && types[0] == 0 && types[1] == 1 && types[2] == 2 && types[3] == 3 && types[4] == 4 && types[5] == 127, "types 0,1,2,3,4,127 in order");

    CHK(!strcmp(str_of(by_type[0], by_type[0][4]), "AcmeBIOS") && !strcmp(str_of(by_type[0], by_type[0][5]), "1.2.3") &&
        !strcmp(str_of(by_type[0], by_type[0][8]), "01/02/2019"), "BIOS vendor, version and date");
    CHK(!strcmp(str_of(by_type[1], by_type[1][4]), "Acme Corp") && !strcmp(str_of(by_type[1], by_type[1][5]), "Model One") &&
        !strcmp(str_of(by_type[1], by_type[1][7]), "SN-0042"), "system manufacturer, product and serial");
    CHK(!strcmp(str_of(by_type[2], by_type[2][5]), "BoardX"), "board product");
    CHK(by_type[3][5] == 3, "chassis type");
    CHK(!strcmp(str_of(by_type[4], by_type[4][16]), "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz"), "processor version string");
    CHK(by_type[4][8] == 0x57 && by_type[4][9] == 0x06 && by_type[4][10] == 0x05 && by_type[4][12] == 0xFF, "the processor ID is CPUID.1 EAX/EDX, not zeros");

    uint8_t e[24]; smbios_build_entry3(e, (uint32_t)n, 0);
    unsigned sum = 0; for (int i = 0; i < 24; i++) sum += e[i];
    CHK(!memcmp(e, "_SM3_", 5) && (sum & 0xFF) == 0 && e[6] == 24, "the 3.0 entry point has its anchor, length and checksum");
    uint32_t tl; memcpy(&tl, e + 12, 4); CHK(tl == n, "the entry point carries the table length");

    /* THE MEMORY · with ram_bytes the table gains 16, one 17 per slot and 19; the populated modules add up to the RAM, the empty
     * slots say size 0, and the mapped range covers exactly the RAM.  And the processor family follows the identity. */
    {
        struct smbios_id m = id;
        static uint8_t mt[2048];
        const char *loc[4] = { "A1", "A2", "B1", "B2" };
        m.cpu_family = 0xC6; m.ram_bytes = 16ull << 30; m.mem_slots = 4; m.mem_type = 0x1A; m.mem_speed = 2666;
        m.mem_manufacturer = "Samsung"; m.mem_part = "M378A1K43CB2-CTD";
        for (int k = 0; k < 4; ++k) m.mem_locator[k] = loc[k];
        size_t mn = smbios_build_table(&m, mt, sizeof mt);
        size_t o = 0; int n16 = 0, n17 = 0, n19 = 0, fam = 0; uint64_t sum_mb = 0, empty = 0, end_kb = 0;
        while (o < mn) {
            const uint8_t *p = mt + o;
            if (p[0] == 4) fam = p[6];
            if (p[0] == 16) { n16++; CHK(p[1] == 0x17 && (p[13] | p[14] << 8) == 4, "type 16: 23 bytes, four devices"); }
            if (p[0] == 17) { n17++; CHK(p[1] == 0x28, "type 17: 40 bytes");
                              uint16_t sz = (uint16_t)(p[12] | p[13] << 8); sum_mb += sz; if (!sz) empty++;
                              else CHK(p[18] == 0x1A && (p[21] | p[22] << 8) == 2666 && !strcmp(str_of(p, p[23]), "Samsung"), "a populated module: DDR4-2666 Samsung"); }
            if (p[0] == 19) { n19++; uint32_t e; memcpy(&e, p + 8, 4); end_kb = (uint64_t)e + 1; }
            size_t q = o + p[1];
            while (!(mt[q] == 0 && mt[q + 1] == 0)) q++;
            o = q + 2;
            if (p[0] == 127) break;
        }
        CHK(o == mn, "with memory the structures still end exactly at the table length");
        CHK(n16 == 1 && n17 == 4 && n19 == 1, "one array, one device per slot, one mapped range");
        CHK(sum_mb == 16384 && empty == 2, "two 8 GB modules add up to the RAM, the other two slots are empty");
        CHK(end_kb == (16ull << 20), "the mapped range covers exactly the RAM");
        CHK(fam == 0xC6, "the processor family is the identity's (Core i7), not a fixed Xeon");
        CHK(n == smbios_build_table(&id, t, sizeof t) && t[0] == 0, "without ram_bytes the table is the one it always was");
    }

    uint8_t u[16];
    CHK(smbios_uuid_parse("7b3d5a1e-6c42-4f08-9c1a-2e8d4b0f6a93", u) == 1, "a UUID parses");
    CHK(u[0] == 0x1e && u[1] == 0x5a && u[2] == 0x3d && u[3] == 0x7b && u[4] == 0x42 && u[5] == 0x6c && u[6] == 0x08 && u[7] == 0x4f && u[8] == 0x9c, "the first three fields come out little-endian, the rest in order");
    CHK(smbios_uuid_parse("not-a-uuid", u) == 0 && smbios_uuid_parse("7b3d5a1e-6c42-4f08-9c1a-2e8d4b0f6a9", u) == 0, "malformed UUIDs are refused");

    printf(fails ? "dave_smbios_unit · %d FALLOS\n" : "dave_smbios_unit · OK\n", fails);
    return fails != 0;
}
