/*
 * sotOs · orch · el registro de un cambio de tier en procd (ley 4 y decision 4 del ADR 0013).
 *
 * Muchas cajas nunca se anuncian a procd: las demos, y python, apt y apk de una sesion.  Para
 * registrarlas hace falta una ranura, y dársela en `procd_slot` les cambiaria respuestas ya
 * dadas: getpgrp, setsid y setpgid contestan otra cosa con ranura que sin ella.  Por eso va
 * aparte, en `tier_slot`: es una entrada de procd que solo guarda el tier de la caja.  La caja
 * no la usa para nada, y no tiene sesion, asi que el `ps` de un atacante no la muestra.
 */
#include <stdio.h>
#include <string.h>
#include <orch/sotbox.h>
#include <procd/proto.h>
#include <procd/proc.h>
#include "../lucas/state.h"

extern int orch_procd_spawn(uint64_t elf_offset, uint32_t elf_size, int argc, const char *const argv[],
                            proc_tier_t initial_tier, uint64_t pledge, uint32_t caller_slot, const char *comm,
                            uint32_t *out_slot, uint32_t *out_synthetic_pid);
extern int orch_procd_set_tier(uint32_t target_slot, uint32_t new_tier);
extern int orch_procd_exit(uint32_t caller_slot, int32_t exit_status);

#define NO_SUCH_SLOT (-3)       /* -ESRCH */

static uint32_t announce(const lucas_state_t *st)
{
    const char *base = strrchr(st->exe_path, '/');
    uint32_t slot = 0, pid = 0;
    /* La que nacio en Tier 1 o 2 se anuncia en 0: asi su tier queda como un cambio, con su evento y su acuse. */
    int rc = orch_procd_spawn(0, 0, 0, NULL, st->tier_unrecorded ? PROC_TIER_0 : (proc_tier_t)st->tier, st->pledge, 0,
                              base ? base + 1 : st->exe_path, &slot, &pid);
    /* el acuse de SPAWN es la ranura, dos veces */
    if (rc <= 0 || (uint32_t)rc != slot) return 0;
    printf("[tier] pid=%d sin ranura en procd · se registra en la %u\n", st->synthetic_pid, slot);
    return slot;
}

/* 0 = procd lo registro.  Otra cosa = no hay registro. */
int orch_procd_record_tier(lucas_state_t *st, int tier)
{
    if (st->procd_slot != 0) {
        int rc = orch_procd_set_tier(st->procd_slot, (uint32_t)tier);
        if (rc != NO_SUCH_SLOT) return rc;
    }
    if (st->tier_slot == 0 && (st->tier_slot = announce(st)) == 0) return -1;
    int rc = orch_procd_set_tier(st->tier_slot, (uint32_t)tier);
    if (rc == NO_SUCH_SLOT) st->tier_slot = 0;      /* el proximo intento pide otra */
    return rc;
}

/* La caja dejo su ranura: procd puede reciclar la entrada. */
void orch_tier_record_closed(uint32_t tier_slot, int exit_code)
{
    if (tier_slot != 0) (void)orch_procd_exit(tier_slot, exit_code);
}
