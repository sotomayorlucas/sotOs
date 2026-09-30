/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <sotapi/sotapi.h>

/* A counter is an index to a performance counter on a platform.
 * The max counter index is sizeof(sot_word_t) */
typedef sot_word_t counter_t;
/* A counter_bitfield is used to select multiple counters.
 * Each bit corresponds to a counter id */
typedef sot_word_t counter_bitfield_t;

/* An event id is the hardware id of an event.
 * See the events.h for your architecture for specific events, caveats,
 * gotchas, and other trickery. */
typedef sot_word_t event_id_t;
