/* SPDX-License-Identifier: MIT */
/* Stub de host para mkcfg: las barreras de memoria son del target; acá solo importan los layouts. */
#pragma once
#define THREAD_MEMORY_RELEASE() do { } while (0)
#define THREAD_MEMORY_ACQUIRE() do { } while (0)
