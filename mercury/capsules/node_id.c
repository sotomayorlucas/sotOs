/* SPDX-License-Identifier: MIT
 * Identidad de un extremo de un enlace: SHA-256 de su nombre. La usan tanto
 * quien emite cápsulas como quien las abre. */
#include <string.h>
#include "capsule.h"
#include "sha256.h"

void mc_node_id(const char *name, uint8_t out[32])
{
    mc_sha256(name, strlen(name), out);
}
