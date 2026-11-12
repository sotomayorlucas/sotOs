/* Registra NtInitializeNlsFiles, NtGetNlsSectionPtr y las consultas de
 * idioma/locale · dave/nt/nls.c.  Los archivos los mapea la caja al arrancar. */
#ifndef DAVE_NT_NLS_H
#define DAVE_NT_NLS_H
int dave_nls_register(void);
#endif
