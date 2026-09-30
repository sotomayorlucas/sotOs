#include <sel4/sel4.h>
seL4_Error f(void) { return seL4_CNode_Copy(2, 5, 64, 2, 6, 64, seL4_AllRights); }
