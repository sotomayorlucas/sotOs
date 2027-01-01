/* SPDX-License-Identifier: MIT */
/* Los contenedores .cvm1 de los contratos de pedidos, embebidos para comic-vm: uno por
 * protocolo auditado. Los genera comic-rs en el build (build/gen/NOMBRE.cvm1). */
    .section .rodata
    .global modbus_request_cvm1
    .global modbus_request_cvm1_end
    .balign 16
modbus_request_cvm1:
    .incbin MODBUS_CVM1_PATH
modbus_request_cvm1_end:

    .global dnp3_request_cvm1
    .global dnp3_request_cvm1_end
    .balign 16
dnp3_request_cvm1:
    .incbin DNP3_CVM1_PATH
dnp3_request_cvm1_end:

    .global resp_request_cvm1
    .global resp_request_cvm1_end
    .balign 16
resp_request_cvm1:
    .incbin RESP_CVM1_PATH
resp_request_cvm1_end:

    .global http_request_cvm1
    .global http_request_cvm1_end
    .balign 16
http_request_cvm1:
    .incbin HTTP_CVM1_PATH
http_request_cvm1_end:
