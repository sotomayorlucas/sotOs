/*
 * sotOs · STO transaction registry (stub interface)
 *
 * Full implementation comes in deepen-1 iteration. Para el scaffold solo
 * declaramos el shape de la API; los handlers en ipc.c no la usan todavía.
 */

#ifndef SOTOS_STO_REGISTRY_H
#define SOTOS_STO_REGISTRY_H

#include <stdint.h>
#include <stdbool.h>

typedef struct sto_transaction sto_transaction_t;
typedef struct sto_registry    sto_registry_t;

sto_registry_t *sto_registry_create(void);
void            sto_registry_destroy(sto_registry_t *r);

sto_transaction_t *sto_registry_begin (sto_registry_t *r, uint64_t owner_badge);
sto_transaction_t *sto_registry_find  (sto_registry_t *r, uint64_t tx_id,
                                        uint64_t owner_badge);
void               sto_registry_commit(sto_registry_t *r, sto_transaction_t *tx);
void               sto_registry_abort (sto_registry_t *r, sto_transaction_t *tx);

#endif /* SOTOS_STO_REGISTRY_H */
