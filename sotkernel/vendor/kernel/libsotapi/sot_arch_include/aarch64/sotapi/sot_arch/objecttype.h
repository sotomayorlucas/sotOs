/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

typedef enum _mode_object {
    sot_ARM_HugePageObject = sot_NonArchObjectTypeCount,
    sot_ARM_VSpaceObject,
    sot_ModeObjectTypeCount
} sot_ModeObjectType;
