/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* this file is shared between the kernel and libsotapi */

typedef struct sot_IPCBuffer_ {
    sot_MessageInfo_t tag;
    sot_word_t msg[sot_MsgMaxLength];
    sot_word_t userData;
    sot_word_t caps_or_badges[sot_MsgMaxExtraCaps];
    sot_cap_t receiveCNode;
    sot_cap_t receiveIndex;
    sot_word_t receiveDepth;
} sot_IPCBuffer __attribute__((__aligned__(sizeof(struct sot_IPCBuffer_))));

typedef enum {
    sot_CapFault_IP,
    sot_CapFault_Addr,
    sot_CapFault_InRecvPhase,
    sot_CapFault_LookupFailureType,
    sot_CapFault_BitsLeft,
    sot_CapFault_DepthMismatch_BitsFound,
    sot_CapFault_GuardMismatch_GuardFound = sot_CapFault_DepthMismatch_BitsFound,
    sot_CapFault_GuardMismatch_BitsFound,
    SOT_FORCE_LONG_ENUM(sot_CapFault_Msg),
} sot_CapFault_Msg;

#define sot_ReadWrite     sot_CapRights_new(0, 0, 1, 1)
#define sot_AllRights     sot_CapRights_new(1, 1, 1, 1)
#define sot_CanRead       sot_CapRights_new(0, 0, 1, 0)
#define sot_CanWrite      sot_CapRights_new(0, 0, 0, 1)
#define sot_CanGrant      sot_CapRights_new(0, 1, 0, 0)
#define sot_CanGrantReply sot_CapRights_new(1, 0, 0, 0)
#define sot_NoWrite       sot_CapRights_new(1, 1, 1, 0)
#define sot_NoRead        sot_CapRights_new(1, 1, 0, 1)
#define sot_NoRights      sot_CapRights_new(0, 0, 0, 0)

