/* SPDX-License-Identifier: MIT
 * Lo único de <math.h> que usa opendnp3 (el valor absoluto de una diferencia entre
 * dos mediciones), resuelto con la primitiva del compilador: no hay libm. */
#pragma once
#define fabs(x) __builtin_fabs(x)
#define INFINITY __builtin_inf()
