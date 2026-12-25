/*
 * smbios.h -- build an SMBIOS table (DMI) for a given machine identity.  Pure C: no allocation, no I/O, host-testable.
 *
 * What serves it: the Linux personas expose it at /sys/firmware/dmi/tables/{smbios_entry_point,DMI} (the files a real `dmidecode`
 * reads), and daVE answers NtQuerySystemInformation(SystemFirmwareTableInformation, 'RSMB') with it (what GetSystemFirmwareTable,
 * WMI and every "which hardware is this?" tool read on Windows).  Both come from the SAME builder and the SAME identity struct, so
 * the strings a program reads through DMI agree with the ones in /sys/class/dmi/id, in the registry, and with each other.
 *
 * Structures emitted (SMBIOS 3.0): 0 BIOS, 1 System, 2 Base Board, 3 Chassis, 4 Processor, 127 End-of-table.  No memory structures:
 * a guest VM table often has none, and an invented DIMM list is more to keep coherent with /proc/meminfo than it is worth.
 * (Since then: 16, 17 and 19 when the identity gives a memory size, and 7 and 20 when it asks for them.  See the struct.)
 */
#ifndef DAVE_SMBIOS_H
#define DAVE_SMBIOS_H

#include <stddef.h>
#include <stdint.h>

struct smbios_id {
    const char *bios_vendor, *bios_version, *bios_date;           /* date as mm/dd/yyyy */
    const char *sys_manufacturer, *sys_product, *sys_version, *sys_serial;
    uint8_t     sys_uuid[16];                                      /* in SMBIOS byte order (the first three fields little-endian) */
    const char *board_manufacturer, *board_product, *board_version, *board_serial;
    const char *chassis_manufacturer;
    uint8_t     chassis_type;                                      /* 1 other, 3 desktop, 7 tower, 23 rack mount server ... */
    const char *cpu_version;                                       /* the model-name string */
    uint16_t    cpu_mhz;
    uint8_t     cpu_cores, cpu_threads;
    uint32_t    cpu_signature, cpu_features;                      /* CPUID.1:EAX and :EDX, the "processor ID" of the processor structure (all zero is a tell) */
    uint8_t     cpu_family;                                        /* SMBIOS processor family · 0 = Xeon (0xB3); 0xC6 = Core i7 */
    /* THE MEMORY (types 16, 17, 19) · without them Win32_PhysicalMemory and `dmidecode -t memory` come back empty on a machine that
     * reports gigabytes elsewhere.  ram_bytes = 0 emits none.  The modules are populated from the END of each channel (A2/B2 on a
     * four-slot board, as a dual-channel pair is installed), the rest of the slots are listed empty like a real table does. */
    uint64_t    ram_bytes;
    uint8_t     mem_slots;                                         /* slots on the board · 0 = 1 */
    uint8_t     mem_type;                                          /* 0x1A DDR4 · 0 = 0x07 "RAM" (what a VM reports) */
    uint16_t    mem_speed;                                         /* MT/s · 0 = unknown */
    const char *mem_manufacturer, *mem_part;                       /* NULL = not specified */
    const char *mem_locator[4], *mem_bank[4], *mem_serial[4];      /* per slot */
    /* WHAT A FIRMWARE'S TABLE ALSO HAS (the monitor's guest, sotkernel/root/vmm_smbios.c) · all of it zero emits none of it, and the
     * table is then byte for byte what it was. */
    const char *cpu_manufacturer;                                  /* NULL = "Intel(R) Corporation" */
    uint32_t    cache_kb[3];                                       /* L1 (data), L2, L3 · 0 = that level is not listed (type 7; the processor structure names the ones that are) */
    uint8_t     cache_assoc[3];                                    /* the SMBIOS associativity code · 0 = 0x02 "unknown" */
    uint8_t     mem_mapped;                                        /* 1 = a type 20 (memory device mapped address) for each populated module */
};

/* The structure table.  Returns its length, or 0 if `cap` is too small. */
size_t smbios_build_table(const struct smbios_id *id, uint8_t *out, size_t cap);

/* The 24-byte SMBIOS 3.0 entry point for a table of `table_len` bytes at physical address `table_addr` (0 where it is only a file). */
void smbios_build_entry3(uint8_t out[24], uint32_t table_len, uint64_t table_addr);

/* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (as /sys/class/dmi/id/product_uuid prints it) -> the 16 bytes in SMBIOS order. 0 if malformed. */
int smbios_uuid_parse(const char *s, uint8_t out[16]);

#endif
