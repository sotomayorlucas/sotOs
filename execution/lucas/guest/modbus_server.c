/* SPDX-License-Identifier: MIT
 * modbus_server · el "código legado" del corte vertical.
 *
 * Un servidor Modbus/TCP común y corriente sobre libmodbus 3.1.10 sin
 * modificar: escucha, acepta una conexión, contesta pedidos sobre un mapa en
 * memoria y registra lo que hace por stdout. No sabe que existe Mercury ni
 * seL4. Es un proceso Linux: se puede correr en el host con
 *     qemu-aarch64 build/guest/modbus_server.elf 1502
 * y es exactamente el mismo archivo que corre dentro del sotBox.
 *
 * Lo que este programa imprime es lo que el operador ve en la ventana del
 * sotBox: si acá aparece una escritura, el legado la ejecutó.
 */
#include <mlibc.h>
#include <modbus.h>

#define MAP_SIZE 65536

static int parse_port(const char *s)
{
    int port = 0;
    for (; *s >= '0' && *s <= '9'; s++) {
        port = port * 10 + (*s - '0');
    }
    return port;
}

/* Describe el pedido tal como lo entendió libmodbus: función, dirección, cantidad. */
static void log_request(unsigned long count, const uint8_t *req, int len)
{
    int fc = req[7];
    int addr = (req[8] << 8) | req[9];
    int value = (req[10] << 8) | req[11];
    const char *what = "lee";
    if (fc == 5 || fc == 6 || fc == 15 || fc == 16) {
        what = "ESCRIBE";
    }
    printf("#%lu fc=%02d %s dir=%d n/valor=%d (%d bytes)\n", count, fc, what, addr, value, len);
}

static void serve(modbus_t *ctx, modbus_mapping_t *map)
{
    static unsigned long count;
    uint8_t req[MODBUS_TCP_MAX_ADU_LENGTH];
    for (;;) {
        int len = modbus_receive(ctx, req);
        if (len < 0) {
            return;                     /* el cliente cerró o mandó basura */
        }
        if (len == 0) {
            continue;                   /* pedido para otra unidad */
        }
        log_request(++count, req, len);
        if (modbus_reply(ctx, req, len, map) < 0) {
            return;
        }
    }
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? parse_port(argv[1]) : 502;
    modbus_t *ctx = modbus_new_tcp("0.0.0.0", port);
    modbus_mapping_t *map = modbus_mapping_new(MAP_SIZE, MAP_SIZE, MAP_SIZE, MAP_SIZE);
    if (!ctx || !map) {
        printf("modbus_server: sin memoria\n");
        return 1;
    }
    for (int i = 0; i < MAP_SIZE; i++) {
        map->tab_registers[i] = (uint16_t)i;        /* contenido inicial reconocible */
        map->tab_input_registers[i] = (uint16_t)i;
    }
    int listener = modbus_tcp_listen(ctx, 1);
    if (listener < 0) {
        printf("modbus_server: no pude escuchar en %d (errno %d)\n", port, errno);
        return 1;
    }
    printf("modbus_server: libmodbus %s escuchando en :%d\n", LIBMODBUS_VERSION_STRING, port);
    for (;;) {
        if (modbus_tcp_accept(ctx, &listener) < 0) {
            printf("modbus_server: accept fallo (errno %d)\n", errno);
            return 1;
        }
        printf("cliente conectado\n");
        serve(ctx, map);
        printf("cliente desconectado\n");
        modbus_close(ctx);
    }
}
