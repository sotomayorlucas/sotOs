/* SPDX-License-Identifier: MIT
 * Offsets del encabezado MCP1. Los fija la gramática. El emisor los usa para
 * armar el sobre; el receptor NO decide nada con ellos: lee los campos de la
 * cinta de eventos del reconocedor generado. */
#pragma once

enum {
    MC_OFF_MAGIC = 0, MC_OFF_VERSION = 4, MC_OFF_FLAGS = 5, MC_OFF_HOPS = 6, MC_OFF_RESERVED = 7,
    MC_OFF_CREATED = 8, MC_OFF_TTL = 16, MC_OFF_PAYLOAD_LEN = 20, MC_OFF_SEQ = 24,
    MC_OFF_SRC = 32, MC_OFF_DST = 64, MC_OFF_GRAMMAR = 96, MC_OFF_PAYLOAD_HASH = 128, MC_OFF_SIGNATURE = 160,
};
