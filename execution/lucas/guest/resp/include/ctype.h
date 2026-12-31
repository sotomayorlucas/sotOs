/* SPDX-License-Identifier: MIT
 * Lo que read.c y sds.c de hiredis nombran de <ctype.h>, para ASCII. */
#pragma once
static inline int isdigit(int c)  { return c >= '0' && c <= '9'; }
static inline int isprint(int c)  { return c >= 0x20 && c < 0x7f; }
static inline int isspace(int c)  { return c == ' ' || (c >= '\t' && c <= '\r'); }
static inline int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
static inline int tolower(int c)  { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static inline int toupper(int c)  { return c >= 'a' && c <= 'z' ? c - 32 : c; }
