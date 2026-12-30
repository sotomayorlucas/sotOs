/* sotOs · F_persistence path matcher · .
 *
 * Heuristic detector for "persistence install" sensitive paths.
 * Used by lucas to flag Tier-2 sotbox writes to crontab / unit files / rc files.
 *
 * Pure C, no malloc, bounded scan.
 */
#ifndef SOTOS_PATH_MATCHER_H
#define SOTOS_PATH_MATCHER_H

#include <stdbool.h>

bool sotos_path_is_persistence_sensitive(const char *path);

/* ¿Escribir aca es quedarse en la maquina?  Lo de arriba, y ademas la clave propia en authorized_keys, el cron de cada
 * usuario, los scripts de arranque, los de cada login y ld.so.preload.  Es para AVISAR.  La de arriba tambien decide a que
 * almacen va el archivo, por eso son dos (S-048). */
bool sotos_path_is_foothold(const char *path);

/* Spec B · credential-bearing path classifier.  True for paths whose
 * READ is a credential-recon signal (drives the anomaly suspicion
 * score independent of tier).  Distinct from canary_read_count, which
 * only counts at Tier 2. */
bool sotos_path_is_cred_sensitive(const char *path);

/* La credencial TRAMPA que instala la decepcion (backends_sotfs.c).
 *
 * Vive aca, y no como literal en dos archivos, porque la ultima vez que el
 * nombre y el clasificador se separaron nadie se entero: el clasificador
 * afirmaba en un comentario que la regla de prefijo /canary- cubria este
 * archivo, y no lo cubre. Resultado medido: cero eventos cred-access en un
 * arranque completo. Si el nombre cambia, que rompa la compilacion del otro
 * lado en vez de apagar la senal en silencio. */
#define SOTOS_BAIT_AWS_CREDS "/honey-aws-creds"

/* Helpers exposed for testing. */
bool sotos_path_has_suffix(const char *path, const char *suffix);
bool sotos_path_starts_with(const char *path, const char *prefix);

#endif
