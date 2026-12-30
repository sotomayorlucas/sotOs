/*
 * sotOs · orch · apagar: guardar lo que hay que guardar y cortar la corriente (ACPI S5).
 *
 * Lo pide la consola del operador y lo atienden los dos bucles de orch (operator_watch.c).  Hasta el 2026-12-30
 * solo el de la ventana de comandos: con un atacante adentro `poweroff` no apagaba, decia que faltaba el puerto
 * de ACPI y cerraba la consola (S-059).
 */
#include <stdio.h>
#include <string.h>
#include <sot/types.h>
#include <sot/io.h>
#include <sot/ipc.h>
#include <sotfs/wal.h>
#include "poweroff.h"

extern int       procd_wal_snapshot(void);
extern sot_cap_t orch_io_cap_for_port(uint16_t port);

void orch_poweroff(sot_msg_t *msg)
{
    printf("[orch] POWEROFF · clean shutdown requested\n");
    /* procd-authoritative-GC · final durable snapshot of procd's authoritative table before the
     * checkpoint, so any runtime mutation not yet drained is persisted at the shutdown boundary. */
    (void)procd_wal_snapshot();
    {
        sotfs_wal_payload_checkpoint_t ck;
        memset(&ck, 0, sizeof ck);
        ck.shutdown_reason = 2;                  /* POWEROFF (vs SIMREBOOT=1) */
        ck.total_records   = sotfs_wal_cursor();
        int wrc = sotfs_wal_log_checkpoint(&ck);
        sotfs_wal_flush();                       /* durability boundary */
        printf("[orch] POWEROFF · WAL checkpoint+flush · rc=%d · records=%lu\n",
               wrc, (unsigned long)ck.total_records);
    }
    /* Reply so the caller's Call returns before the VM dies. */
    sot_msg_init(msg, 0);
    msg->label = 0;
    msg->len = 0;
    sot_msg_reply(msg);
    printf("[orch] POWEROFF · powering off VM (ACPI S5 · port 0x604)\n");
    {
        /* §5a · both ACPI ports are above the cut, so both resolve to the hi fragment · looked up per
         * port anyway, because that is now the only way to name authority over a port.
         * Modern QEMU (PIIX4/Q35, PMBA=0x600): PM1a_CNT=0x604 · 0x2000 = SLP_EN|S5 → exit.  The older
         * 0xB004 base goes after it as a fallback. */
        sot_cap_t c604  = orch_io_cap_for_port(0x604);
        sot_cap_t cB004 = orch_io_cap_for_port(0xB004);
        if (c604  != 0) sot_io_out16(c604,  0x604,  0x2000);
        if (cB004 != 0) sot_io_out16(cB004, 0xB004, 0x2000);
    }
    /* If still alive (port unavailable) halt the CPU so we don't busy-spin · QEMU's timeout then reaps it. */
    printf("[orch] POWEROFF · ACPI write returned · halting CPU\n");
    for (;;) sot_yield();
}
