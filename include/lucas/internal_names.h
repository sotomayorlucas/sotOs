/*
 * internal_names.h -- entradas del binstore que son del SISTEMA, no del invitado.
 *
 * El binstore (la region de sotfs.img con los binarios) es UNO solo: ahi conviven los programas que un atacante puede correr (busybox, apt, curl,
 * los binarios por distro) y los nativos de sotOs (sotOs-shell, sotOs-sto, sotOs-mgmtd).  Las rutas que resuelven un nombre contra el binstore
 * (execve de lucAs, stat/access/which de la persona) buscaban por nombre pelado en TODO el binstore, asi que un atacante que escribiera
 * `sotOs-mgmtd` (a) hacia aparecer un archivo con tamaño real en `/bin` de una persona glibc y (b) lograba que execve CARGARA el ELF nativo como
 * un proceso Linux.  Es un oraculo de existencia del plano de gestion -- justo lo que R1 (docs/management-plane.md) prohibe -- y lo encontro leer
 * el codigo, no ningun test.  Esta funcion es el unico lugar que dice que nombres no son del invitado; tools/mgmt-invisibility-gate.py lo prueba
 * de punta a punta (el nombre real contra uno inventado tienen que dar la misma respuesta).
 */
#ifndef LUCAS_INTERNAL_NAMES_H
#define LUCAS_INTERNAL_NAMES_H

#include <string.h>

static inline int lucas_binstore_name_is_internal(const char *base)
{
	return base != NULL && strncmp(base, "sotOs-", 6) == 0;
}

#endif /* LUCAS_INTERNAL_NAMES_H */
