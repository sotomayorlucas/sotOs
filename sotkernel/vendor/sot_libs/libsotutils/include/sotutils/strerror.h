/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#define	sot_error(e, str)	((e == sot_NoError) ? (void)0 : __sot_error(e, __FILE__, __func__, __LINE__, str))

void __sot_error(int, const char *, const char *, int, char *);

const char *sot_strerror(int errcode);
const char *sot_strfault(int errcode);
extern char *sot_errlist[];
extern char *sot_faultlist[];
