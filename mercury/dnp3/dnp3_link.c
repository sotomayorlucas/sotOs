/* SPDX-License-Identifier: MIT */
#include "dnp3_link.h"

#define CRC_POLY_REFLECTED 0xA6BCu      /* 0x3D65 con los bits invertidos */

uint16_t dnp3_crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = 0;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; bit++) {
            crc = (crc & 1u) ? (uint16_t)((crc >> 1) ^ CRC_POLY_REFLECTED) : (uint16_t)(crc >> 1);
        }
    }
    return (uint16_t)~crc;
}

static void put_crc(uint8_t *at, const uint8_t *data, uint32_t len)
{
    uint16_t crc = dnp3_crc16(data, len);
    at[0] = (uint8_t)crc;
    at[1] = (uint8_t)(crc >> 8);
}

static int crc_matches(const uint8_t *data, uint32_t len)
{
    uint16_t crc = dnp3_crc16(data, len);
    return data[len] == (uint8_t)crc && data[len + 1] == (uint8_t)(crc >> 8);
}

uint32_t dnp3_wire_size(uint32_t user_len)
{
    uint32_t blocks = (user_len + DNP3_BLOCK - 1) / DNP3_BLOCK;
    return DNP3_LINK_HEADER + DNP3_CRC + user_len + blocks * DNP3_CRC;
}

int dnp3_frame_size(const uint8_t *b, uint32_t n)
{
    if (n < 3) return 0;
    if (b[2] < DNP3_LINK_LEN_MIN) return -1;
    uint32_t total = dnp3_wire_size((uint32_t)b[2] - DNP3_LINK_LEN_MIN);
    return n >= total ? (int)total : 0;
}

dnp3_link_status_t dnp3_deblock(const uint8_t *frame, uint32_t len, uint32_t fixed, uint8_t *record, uint32_t cap,
                                uint32_t *record_len, uint32_t *err_at)
{
    *record_len = 0;
    *err_at = 2;
    if (len < DNP3_LINK_HEADER + DNP3_CRC || frame[2] < DNP3_LINK_LEN_MIN) return DNP3_LINK_E_SIZE;
    uint32_t user_len = (uint32_t)frame[2] - DNP3_LINK_LEN_MIN;
    if (len != dnp3_wire_size(user_len)) return DNP3_LINK_E_SIZE;
    if (1 + DNP3_LINK_HEADER + user_len > cap) return DNP3_LINK_E_CAP;
    *err_at = DNP3_LINK_HEADER;
    if (!crc_matches(frame, DNP3_LINK_HEADER)) return DNP3_LINK_E_HEADER_CRC;

    record[0] = (uint8_t)(user_len >= fixed ? user_len - fixed : 0);
    for (uint32_t i = 0; i < DNP3_LINK_HEADER; i++) {
        record[1 + i] = frame[i];
    }
    uint32_t in = DNP3_LINK_HEADER + DNP3_CRC;      /* dónde se lee en la trama */
    uint32_t out = 1 + DNP3_LINK_HEADER;            /* dónde se escribe en el registro */
    uint32_t left = user_len;
    while (left > 0) {
        uint32_t take = left < DNP3_BLOCK ? left : DNP3_BLOCK;
        *err_at = in + take;
        if (!crc_matches(frame + in, take)) return DNP3_LINK_E_BLOCK_CRC;
        for (uint32_t i = 0; i < take; i++) {
            record[out + i] = frame[in + i];
        }
        in += take + DNP3_CRC;
        out += take;
        left -= take;
    }
    *record_len = out;
    *err_at = 0;
    return DNP3_LINK_OK;
}

uint32_t dnp3_enblock(const uint8_t *record, uint32_t record_len, uint8_t *frame, uint32_t cap)
{
    if (record_len < 1 + DNP3_LINK_HEADER || record_len > DNP3_RECORD_MAX) return 0;
    uint32_t user_len = record_len - 1 - DNP3_LINK_HEADER;
    uint32_t total = dnp3_wire_size(user_len);
    if (total > cap) return 0;
    for (uint32_t i = 0; i < DNP3_LINK_HEADER; i++) {
        frame[i] = record[1 + i];
    }
    put_crc(frame + DNP3_LINK_HEADER, frame, DNP3_LINK_HEADER);
    uint32_t in = 1 + DNP3_LINK_HEADER;
    uint32_t out = DNP3_LINK_HEADER + DNP3_CRC;
    uint32_t left = user_len;
    while (left > 0) {
        uint32_t take = left < DNP3_BLOCK ? left : DNP3_BLOCK;
        for (uint32_t i = 0; i < take; i++) {
            frame[out + i] = record[in + i];
        }
        put_crc(frame + out + take, frame + out, take);
        in += take;
        out += take + DNP3_CRC;
        left -= take;
    }
    return total;
}
