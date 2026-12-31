/* SPDX-License-Identifier: MIT */
#include "crc64.h"

#define CRC64_POLY_REFLECTED 0xC96C5795D7870F42ull

/* El aporte de un byte al CRC, bit a bit. Sin tabla: son ocho vueltas por
 * byte, el código entra en una pantalla y no hay estado global que inicializar.
 * sotFS escribe poco; si alguna vez pesa, acá va una tabla. */
static uint64_t crc64_byte(uint64_t crc, uint8_t byte)
{
    crc ^= byte;
    for (int bit = 0; bit < 8; bit++) {
        uint64_t mask = (uint64_t)0 - (crc & 1u);
        crc = (crc >> 1) ^ (CRC64_POLY_REFLECTED & mask);
    }
    return crc;
}

uint64_t sotfs_crc64_init(void)
{
    return ~(uint64_t)0;
}

uint64_t sotfs_crc64_update(uint64_t crc, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        crc = crc64_byte(crc, p[i]);
    }
    return crc;
}

uint64_t sotfs_crc64_final(uint64_t crc)
{
    return ~crc;
}

uint64_t sotfs_crc64(const void *data, size_t len)
{
    return sotfs_crc64_final(sotfs_crc64_update(sotfs_crc64_init(), data, len));
}
