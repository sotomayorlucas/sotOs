/* SPDX-License-Identifier: MIT */
#include "dnp3_app.h"

static const dnp3_function_t functions[] = {
    /* código                       lee    contesta */
    { DNP3_FC_CONFIRM,              true,  false },
    { DNP3_FC_READ,                 true,  true },
    { DNP3_FC_WRITE,                false, true },
    { DNP3_FC_SELECT,               false, true },
    { DNP3_FC_OPERATE,              false, true },
    { DNP3_FC_DIRECT_OPERATE,       false, true },
    { DNP3_FC_DIRECT_OPERATE_NR,    false, false },
    { DNP3_FC_IMMED_FREEZE,         false, true },
    { DNP3_FC_IMMED_FREEZE_NR,      false, false },
    { DNP3_FC_FREEZE_CLEAR,         false, true },
    { DNP3_FC_FREEZE_CLEAR_NR,      false, false },
    { DNP3_FC_FREEZE_AT_TIME,       false, true },
    { DNP3_FC_FREEZE_AT_TIME_NR,    false, false },
    { DNP3_FC_COLD_RESTART,         false, true },
    { DNP3_FC_WARM_RESTART,         false, true },
    { DNP3_FC_ASSIGN_CLASS,         false, true },
    { DNP3_FC_DELAY_MEASURE,        false, true },
    { DNP3_FC_RECORD_CURRENT_TIME,  false, true },
};

dnp3_function_t dnp3_function(uint8_t code)
{
    for (unsigned i = 0; i < sizeof functions / sizeof functions[0]; i++) {
        if (functions[i].code == code) return functions[i];
    }
    return (dnp3_function_t){ .code = code, .reads = false, .has_response = true };
}
