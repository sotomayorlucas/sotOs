/* SPDX-License-Identifier: MIT
 * crc64 · CRC-64/XZ (polinomio ECMA-182 reflejado, valor inicial y final todo unos).
 *
 * Es el código de integridad de sotFS: detecta registros cortados y bloques
 * alterados por accidente. NO es criptográfico: quien pueda escribir el disco
 * puede recalcularlo. Valor de control: crc64("123456789") = 0x995DC9BBDF1939FA
 * (tests/host/sotfs_test.c).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

/* Uso incremental: c = sotfs_crc64_init(); c = sotfs_crc64_update(c, p, n); ... ; sotfs_crc64_final(c). */
uint64_t sotfs_crc64_init(void);
uint64_t sotfs_crc64_update(uint64_t crc, const void *data, size_t len);
uint64_t sotfs_crc64_final(uint64_t crc);
uint64_t sotfs_crc64(const void *data, size_t len);
