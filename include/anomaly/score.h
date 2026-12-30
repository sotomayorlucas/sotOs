/*
 * sotOs · cuanto sospecha el motor de cada caja, y que nivel le toca.
 *
 * Es la parte de src/anomaly/main.c que no necesita IPC: el proceso recibe el evento y pregunta aca.
 * Un registro por CAJA, indexado por synthetic_pid, que es la ranura mas uno: con 16 ranuras los pids
 * son 1..16.  Antes eran ocho tablas de 16 y cada cuenta exigia `pid < 16`, asi que la ultima caja no
 * sumaba puntos, no tenia tope de bytes y no subia de nivel nunca (S-028).
 *
 * just test-anomaly-score-unit recorre todas las ranuras.
 */
#ifndef SOTOS_ANOMALY_SCORE_H
#define SOTOS_ANOMALY_SCORE_H

#include <stdint.h>
#include <stdbool.h>

/* score[pid] acumula peso(evento) mas el recargo por rafaga de borrados.  T1=20 deja que unas 20
 * escrituras corrientes (peso 1) crucen a Tier 1; un solo aporte de 40 cruza a Tier 2 de una vez. */
#define ANOMALY_T1_THRESHOLD 20u
#define ANOMALY_T2_THRESHOLD 40u

/* Decision sobre un paquete antes de que salga. */
#define ANOMALY_NET_COMMIT 0
#define ANOMALY_NET_ABORT  1
#define ANOMALY_NET_SYNTH  2

/* ¿Es una caja?  El 0 es el operador o el arranque: se audita y no se puntua. */
bool     anomaly_tracked(int pid);
uint32_t anomaly_weight(int kind);

/* Un evento que llega dentro de una llamada de lucas.  `lucas_count` y `procd_slot` dicen si la caja es
 * la misma de antes.  Devuelve el nivel al que tiene que ir, o 0 si no cambia. */
int  anomaly_sync(int pid, int kind, bool cred, uint32_t lucas_count, uint32_t procd_slot);

/* Una firma que alcanza sola (dominio señuelo, codigo inyectado, ransomware…): true la PRIMERA vez que
 * la da esta caja, y desde ahi le corresponde Tier 2. */
bool anomaly_escalate_once(int pid, int kind);

/* Un paquete de `len` bytes hacia `dst_ip_be`.  *promote queda en 2 si ademas hay que subir la caja. */
int  anomaly_net(int pid, uint32_t dst_ip_be, uint32_t len, bool can_promote, int *promote, const char **why);
uint32_t anomaly_bytes_out(int pid);

#endif
