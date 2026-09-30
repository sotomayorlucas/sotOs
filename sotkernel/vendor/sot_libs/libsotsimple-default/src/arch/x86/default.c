/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

#include <sotapi/sotapi.h>

#include <simple-default/simple-default.h>
#include <utils/util.h>
#include <vspace/page.h>

sot_err_t
simple_default_get_ioapic(void *data, sot_CNode root, sot_word_t index, uint8_t depth,
                          sot_word_t ioapic, sot_word_t pin, sot_word_t level, sot_word_t polarity,
                          sot_word_t vector)
{
    return sot_IRQControl_GetIOAPIC(sot_CapIRQControl, root, index, depth, ioapic, pin, level,
                                     polarity, vector);
}

sot_err_t
simple_default_get_irq(void *data, int irq, sot_CNode root, sot_word_t index, uint8_t depth) {

    if (config_set(CONFIG_IRQ_IOAPIC)) {
        /* we need to try and guess how to map a requested IRQ to an IOAPIC
         * pin, as well as what the edge and polarity detection mode is.
         * Without any way to inspect the ACPI tables here we make the following
         * assumptions
         *   + There is an override for ISA-IRQ-0 -> GSI 2
         *   + Only one IOAPIC and error on IRQs >= 24
         *   + IRQs below 16 are ISA and edge detected polarity high
         *   + IRQs 16 and above are PCI and level detected polarity low
         */
        int vector = irq;
        if (irq == 0) {
            irq = 2;
        }
        int level;
        int low_polarity;
        if (irq >= 16) {
            level = 1;
            low_polarity = 1;
        } else {
            level = 0;
            low_polarity = 0;
        }
        return simple_default_get_ioapic(data, root, index, depth, 0, irq, level, low_polarity, vector);
    } else {
        return sot_IRQControl_Get(sot_CapIRQControl, irq, root, index, depth);
    }
}

sot_err_t
simple_default_get_msi(void *data, sot_CNode root, sot_word_t index, uint8_t depth,
                       sot_word_t pci_bus, sot_word_t pci_dev, sot_word_t pci_func, sot_word_t handle,
                       sot_word_t vector)
{
    return sot_IRQControl_GetMSI(sot_CapIRQControl, root, index, depth, pci_bus, pci_dev,
                                  pci_func, handle, vector);
}

sot_err_t
simple_default_get_IOPort_cap(void *data, uint16_t start_port, uint16_t end_port, sot_word_t root, sot_word_t dest, sot_word_t depth) {
    return sot_X86_IOPortControl_Issue(sot_CapIOPortControl, start_port, end_port, root, dest, depth);
}

void
simple_default_init_arch_simple(arch_simple_t *simple, void *data)
{
    simple->data = data;
    simple->msi = simple_default_get_msi;
    simple->irq = simple_default_get_irq;
    simple->ioapic = simple_default_get_ioapic;
    simple->IOPort_cap = simple_default_get_IOPort_cap;
}
