/* SPDX-License-Identifier: MIT
 * guest_vtimer · ver guest_vtimer.h.
 */
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/aarch64/vgic/vgic.h>
#include <libvmm/arch/aarch64/vgic/virq.h>
#include <libvmm/arch/aarch64/vgic/vgic_v2.h>
#include <libvmm/arch/aarch64/vgic/vdist.h>
#include "guest_vtimer.h"

#define VTIMER_PPI 27u

extern vgic_t vgic;             /* estado del GIC virtual, de libvmm; acá solo se lee */

static bool parked;
static uint64_t parked_total;

/* ¿El invitado tiene el distribuidor encendido y esta interrupción habilitada? */
static bool deliverable(size_t vcpu_id)
{
    struct gic_dist_map *dist = vgic_get_dist(vgic.registers);
    return vgic_dist_is_enabled(dist) && is_enabled(&vgic, VTIMER_PPI, (int)vcpu_id);
}

bool guest_vtimer_park(size_t vcpu_id, uint64_t irq)
{
    if (irq != VTIMER_PPI || deliverable(vcpu_id)) return false;
    parked = true;
    parked_total++;
    return true;
}

void guest_vtimer_unpark(size_t vcpu_id)
{
    if (!parked || !deliverable(vcpu_id)) return;
    parked = false;
    microkit_vcpu_arm_ack_vppi(vcpu_id, VTIMER_PPI);
}

uint64_t guest_vtimer_parked_total(void)
{
    return parked_total;
}

guest_irq_diag_t guest_irq_diag(size_t vcpu_id)
{
    guest_irq_diag_t d = { 0 };
    for (unsigned i = 0; i < NUM_LIST_REGS && d.count < GUEST_IRQ_DIAG_MAX; i++) {
        int irq = vgic.vgic_vcpu[vcpu_id].lr_shadow[i].virq;
        if (irq != VIRQ_INVALID) {
            d.irq[d.count++] = irq;
        }
    }
    return d;
}
