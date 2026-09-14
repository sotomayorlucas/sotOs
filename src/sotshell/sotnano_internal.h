/* Shared implementation helpers; not part of the console's public API. */
#ifndef SOTNANO_INTERNAL_H
#define SOTNANO_INTERNAL_H

#include "sotnano.h"
#include <limits.h>

/* Logical rows are zero-based. Missing rows and row ends resolve to EOF. */
int sotnano_total_rows(const sotnano_gap_t *gap);
uint32_t sotnano_row_start(const sotnano_gap_t *gap, int row);
uint32_t sotnano_row_end(const sotnano_gap_t *gap, uint32_t start);

/* Borrowed, non-NULL arguments; capacity >= 1. Enter returns 1 with a
 * terminated string; Escape returns 0 and output may be partial. */
int sotnano_prompt(const sotnano_editor_t *editor,
    const char *label,
    char *out,
    uint32_t capacity,
    int (*getch)(void));

/* Append a validated digit to a nonnegative CSI parameter. Saturation keeps
 * oversized values invalid without signed overflow or wrap into a valid key. */
static inline int
sotnano_decimal_digit(int value, int digit)
{
	return value > (INT_MAX - digit) / 10 ? INT_MAX : value * 10 + digit;
}

#endif
