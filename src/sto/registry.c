#include "registry.h"
#include <stdio.h>

/* Stubs: real implementation in deepen-1. */

struct sto_registry { int placeholder; };

sto_registry_t *sto_registry_create(void) {
    printf("[sto] registry_create · STUB\n");
    return NULL;
}

void sto_registry_destroy(sto_registry_t *r) { (void)r; }

sto_transaction_t *sto_registry_begin(sto_registry_t *r, uint64_t owner_badge) {
    (void)r; (void)owner_badge;
    return NULL;
}

sto_transaction_t *sto_registry_find(sto_registry_t *r, uint64_t tx_id,
                                      uint64_t owner_badge) {
    (void)r; (void)tx_id; (void)owner_badge;
    return NULL;
}

void sto_registry_commit(sto_registry_t *r, sto_transaction_t *tx) {
    (void)r; (void)tx;
}

void sto_registry_abort(sto_registry_t *r, sto_transaction_t *tx) {
    (void)r; (void)tx;
}
