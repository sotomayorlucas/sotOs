/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <autoconf.h>

#include <assert.h>
#include <sotapi/sotapi.h>
#include <stdlib.h>
#include <utils/util.h>
#include <vka/cspacepath_t.h>

/* Simple does not address initial null caps, including sot_CapNull
 * sot_CapSMMUSIDControl, sot_CapSMMUCBControl, sot_CapSMC are null on x86 */
#ifdef CONFIG_IOMMU
#define SIMPLE_SKIP_IOSPACE 0
#else
/* sot_CapIOSpace is null if IOMMU isn't supported */
#define SIMPLE_SKIP_IOSPACE 1
#endif

#ifdef CONFIG_KERNEL_MCS
#define SIMPLE_SKIP_THREADSC 0
#else
#define SIMPLE_SKIP_THREADSC 1
#endif

#define SIMPLE_SKIPPED_INIT_CAPS (4 + SIMPLE_SKIP_IOSPACE + SIMPLE_SKIP_THREADSC)

/**
 * Request a cap to the IOPorts
 *
 * @param data cookie for the underlying implementation
 * @param start port number that a cap is needed to
 * @param end port number that a cap is needed to
 * @param root The CNode in which to put this cap
 * @param dest The index within the CNode to put the cap
 * @param depth of index
 */
typedef sot_err_t(*arch_simple_get_IOPort_cap_fn)(void *data, uint16_t start_port, uint16_t end_port, sot_word_t root,
                                                   sot_word_t dest, sot_word_t depth);

/**
 * Request a cap to a specific MSI IRQ number on the system
 *
 * @param irq the msi irq number to get the cap for
 * @param data cookie for the underlying implementation
 * @param the CNode in which to put this cap
 * @param the index within the CNode to put cap
 * @param Depth of index
 */
typedef sot_err_t(*arch_simple_get_msi_fn)(void *data, sot_CNode root, sot_word_t index,
                                            uint8_t depth, sot_word_t pci_bus, sot_word_t pci_dev,
                                            sot_word_t pci_func, sot_word_t handle,
                                            sot_word_t vector);

typedef sot_err_t(*arch_simple_get_ioapic_fn)(void *data, sot_CNode root, sot_word_t index,
                                               uint8_t depth, sot_word_t ioapic, sot_word_t pin,
                                               sot_word_t level, sot_word_t polarity,
                                               sot_word_t vector);

/**
 * Request a cap to a specific IRQ number on the system
 *
 * @param irq the irq number to get the cap for
 * @param data cookie for the underlying implementation
 * @param the CNode in which to put this cap
 * @param the index within the CNode to put cap
 * @param Depth of index
 */
typedef sot_err_t(*arch_simple_get_IRQ_handler_fn)(void *data, int irq, sot_CNode cnode, sot_word_t index,
                                                    uint8_t depth);

#ifdef CONFIG_IOMMU
/**
 * Get the IO space capability for the specified PCI device and domain ID
 *
 * @param data cookie for the underlying implementation
 * @param domainID domain ID to request
 * @param deviceID PCI device ID
 * @param path Path to where to put this cap
 *
*/
typedef sot_err_t(*arch_simple_get_iospace_fn)(void *data, uint16_t domainID, uint16_t deviceID,
                                                cspacepath_t *path);

#endif

typedef struct arch_simple {
    void *data;
    arch_simple_get_IOPort_cap_fn IOPort_cap;
#ifdef CONFIG_IOMMU
    arch_simple_get_iospace_fn iospace;
#endif
    arch_simple_get_msi_fn msi;
    arch_simple_get_IRQ_handler_fn irq;
    arch_simple_get_ioapic_fn ioapic;
} arch_simple_t;

static inline sot_err_t arch_simple_get_IOPort_cap(arch_simple_t *arch_simple, uint16_t start_port, uint16_t end_port,
                                                    sot_word_t root, sot_word_t dest, sot_word_t depth)
{
    if (!arch_simple) {
        ZF_LOGE("Arch-simple is NULL");
        return sot_InvalidArgument;
    }

    if (!arch_simple->IOPort_cap) {
        ZF_LOGE("%s not implemented", __FUNCTION__);
        return sot_InvalidArgument;
    }

    return arch_simple->IOPort_cap(arch_simple->data, start_port, end_port, root, dest, depth);
}

static inline sot_err_t arch_simple_get_msi(arch_simple_t *arch_simple, cspacepath_t path, sot_word_t pci_bus,
                                             sot_word_t pci_dev, sot_word_t pci_func, sot_word_t handle,
                                             sot_word_t vector)
{
    if (!arch_simple) {
        ZF_LOGE("Arch-simple is NULL");
        return sot_InvalidArgument;
    }

    if (!arch_simple->msi) {
        ZF_LOGE("%s not implemented", __FUNCTION__);
    }

    return arch_simple->msi(arch_simple->data, path.root, path.capPtr, path.capDepth, pci_bus,
                            pci_dev, pci_func, handle, vector);
}

static inline sot_err_t arch_simple_get_ioapic(arch_simple_t *arch_simple, cspacepath_t path, sot_word_t ioapic,
                                                sot_word_t pin, sot_word_t level, sot_word_t polarity,
                                                sot_word_t vector)
{
    if (!arch_simple) {
        ZF_LOGE("Arch-simple is NULL");
        return sot_InvalidArgument;
    }

    if (!arch_simple->ioapic) {
        ZF_LOGE("%s not implemented", __FUNCTION__);
    }

    return arch_simple->ioapic(arch_simple->data, path.root, path.capPtr, path.capDepth, ioapic,
                               pin, level, polarity, vector);
}

#ifdef CONFIG_IOMMU
static inline sot_cap_t arch_simple_get_iospace(arch_simple_t *arch_simple, uint16_t domainID, uint16_t deviceID,
                                                cspacepath_t *path)
{
    if (!arch_simple) {
        ZF_LOGE("Arch-simple is NULL");
        return sot_CapNull;
    }
    if (!arch_simple->iospace) {
        ZF_LOGE("%s not implemented", __FUNCTION__);
        return sot_CapNull;
    }

    return arch_simple->iospace(arch_simple->data, domainID, deviceID, path);
}
#endif

