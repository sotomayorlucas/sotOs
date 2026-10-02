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
};

/* The structure table.  Returns its length, or 0 if `cap` is too small. */
size_t smbios_build_table(const struct smbios_id *id, uint8_t *out, size_t cap);

/* The 24-byte SMBIOS 3.0 entry point for a table of `table_len` bytes at physical address `table_addr` (0 where it is only a file). */
void smbios_build_entry3(uint8_t out[24], uint32_t table_len, uint64_t table_addr);

/* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (as /sys/class/dmi/id/product_uuid prints it) -> the 16 bytes in SMBIOS order. 0 if malformed. */
int smbios_uuid_parse(const char *s, uint8_t out[16]);

#endif
