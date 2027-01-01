/* SPDX-License-Identifier: MIT
 * kv_server · el "código legado" del slot 3: un almacén clave-valor que habla RESP.
 *
 * Quien lee el protocolo es hiredis 0.14.1 SIN MODIFICAR (read.c y sds.c): su
 * lector incremental, alimentado con lo que llega por el socket. Este archivo
 * pone lo que falta para que sea un servidor: los comandos, la tabla en memoria
 * y el lazo de conexiones. No sabe que existe Mercury ni seL4. Es un proceso
 * Linux y se puede correr en el host:
 *
 *     qemu-aarch64 build/guest/kv_server.elf 6379
 *
 * hiredis es la biblioteca de CLIENTE de Redis: su lector está escrito para
 * respuestas, y un pedido es, en RESP, un arreglo como cualquier otro. Usarlo de
 * los dos lados es lo que hacen varios proxys y servidores de juguete, y trae la
 * laxitud que se quiere confinar: le entrega a su usuario una cadena simple
 * ("+GET") y una con largo ("$3 GET") por la misma función, así que un servidor
 * hecho encima acepta pedidos que Redis rechaza. Lo mismo con el tamaño de las
 * claves. No es un defecto de hiredis, que no se escribió para esto.
 *
 * Límites: un cliente por vez, 64 claves de hasta 127 bytes, valores de hasta 511.
 */
#include <mlibc.h>
#include <linux_extra.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "read.h"

#define ARGS_MAX 16
#define KEY_MAX 128
#define VALUE_MAX 512
#define ENTRIES 64

/* ------------------------------------------------------------------ */
/* Lo que hiredis entrega, en memoria fija                             */
/* ------------------------------------------------------------------ */

typedef struct arg {
    int type;                       /* REDIS_REPLY_* */
    int len;
    char text[VALUE_MAX];
} arg_t;

typedef struct command {
    int is_array;
    int count;
    arg_t args[ARGS_MAX];
} command_t;

static command_t cmd;
static arg_t loose;                 /* lo que llega fuera de un arreglo, o demasiado adentro */

static arg_t *slot_for(const redisReadTask *task)
{
    if (task->parent && !task->parent->parent && task->idx < ARGS_MAX) return &cmd.args[task->idx];
    return &loose;
}

static void *on_string(const redisReadTask *task, char *text, size_t len)
{
    arg_t *a = slot_for(task);
    if (len >= sizeof a->text) return NULL;     /* hiredis lo informa como falta de memoria */
    a->type = task->type;
    a->len = (int)len;
    memcpy(a->text, text, len);
    a->text[len] = 0;
    return a;
}

static void *on_array(const redisReadTask *task, int elements)
{
    if (task->parent) {
        arg_t *a = slot_for(task);
        a->type = REDIS_REPLY_ARRAY;
        a->len = 0;
        a->text[0] = 0;
        return a;
    }
    cmd.is_array = 1;
    cmd.count = elements;
    return &cmd;
}

static void *on_integer(const redisReadTask *task, long long value)
{
    (void)value;
    arg_t *a = slot_for(task);
    a->type = REDIS_REPLY_INTEGER;
    a->len = 0;
    a->text[0] = 0;
    return a;
}

static void *on_nil(const redisReadTask *task)
{
    return on_integer(task, 0);
}

static void on_free(void *object)
{
    (void)object;
}

static redisReplyObjectFunctions into_command = { on_string, on_array, on_integer, on_nil, on_free };

/* ------------------------------------------------------------------ */
/* El almacén                                                          */
/* ------------------------------------------------------------------ */

typedef struct entry {
    int used, len;
    char key[KEY_MAX];
    char value[VALUE_MAX];
} entry_t;
static entry_t entries[ENTRIES];

static entry_t *find(const arg_t *key)
{
    for (int i = 0; i < ENTRIES; i++) {
        if (entries[i].used && !strcmp(entries[i].key, key->text)) return &entries[i];
    }
    return NULL;
}

static entry_t *find_or_add(const arg_t *key)
{
    entry_t *e = find(key);
    for (int i = 0; !e && i < ENTRIES; i++) {
        if (entries[i].used) continue;
        e = &entries[i];
        e->used = 1;
        e->len = 0;
        strcpy(e->key, key->text);
    }
    return e;
}

/* La clave "version" de la imagen con la que se prueba cargar desde sotDB (Makefile). La del
 * sistema no la define y arranca vacía. */
static void preload(void)
{
#ifdef KV_IMAGE_VERSION
    static const arg_t key = { .type = REDIS_REPLY_STRING, .len = 7, .text = "version" };
    entry_t *e = find_or_add(&key);
    strcpy(e->value, KV_IMAGE_VERSION);
    e->len = (int)strlen(KV_IMAGE_VERSION);
#endif
}

/* ------------------------------------------------------------------ */
/* Comandos                                                            */
/* ------------------------------------------------------------------ */

static void reply(int s, const char *text, int len)
{
    send(s, text, (size_t)len, 0);
}

static void reply_line(int s, const char *line)
{
    char out[160];
    reply(s, out, snprintf(out, sizeof out, "%s\r\n", line));
}

static void reply_integer(int s, long v)
{
    char out[32];
    reply(s, out, snprintf(out, sizeof out, ":%ld\r\n", v));
}

static void do_ping(int s) { reply_line(s, "+PONG"); }

static void do_get(int s)
{
    char out[VALUE_MAX + 16];
    const entry_t *e = find(&cmd.args[1]);
    if (!e) { reply_line(s, "$-1"); return; }
    int n = snprintf(out, sizeof out, "$%d\r\n", e->len);
    memcpy(out + n, e->value, (size_t)e->len);
    memcpy(out + n + e->len, "\r\n", 2);
    reply(s, out, n + e->len + 2);
}

static void do_set(int s)
{
    entry_t *e = find_or_add(&cmd.args[1]);
    if (!e) { reply_line(s, "-OOM command not allowed when used memory > 'maxmemory'."); return; }
    memcpy(e->value, cmd.args[2].text, (size_t)cmd.args[2].len);
    e->len = cmd.args[2].len;
    reply_line(s, "+OK");
}

static void do_exists(int s) { reply_integer(s, find(&cmd.args[1]) != NULL); }

static void do_strlen(int s)
{
    const entry_t *e = find(&cmd.args[1]);
    reply_integer(s, e ? e->len : 0);
}

static void do_del(int s)
{
    entry_t *e = find(&cmd.args[1]);
    if (e) e->used = 0;
    reply_integer(s, e != NULL);
}

static void do_incr(int s)
{
    entry_t *e = find_or_add(&cmd.args[1]);
    long v = 0;
    if (!e) { reply_line(s, "-OOM command not allowed when used memory > 'maxmemory'."); return; }
    for (int i = 0; i < e->len; i++) {
        if (e->value[i] < '0' || e->value[i] > '9' || e->len > 9) {
            reply_line(s, "-ERR value is not an integer or out of range");
            return;
        }
        v = v * 10 + (e->value[i] - '0');
    }
    e->len = snprintf(e->value, sizeof e->value, "%ld", v + 1);
    reply_integer(s, v + 1);
}

static const struct { const char *name; int argc; void (*run)(int s); } table[] = {
    { "ping", 1, do_ping }, { "get", 2, do_get }, { "set", 3, do_set }, { "exists", 2, do_exists },
    { "strlen", 2, do_strlen }, { "del", 2, do_del }, { "incr", 2, do_incr },
};

static int same_command(const char *text, const char *name)
{
    while (*text && *name) {
        char c = *text++;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (c != *name++) return 0;
    }
    return !*text && !*name;
}

static void run_command(int s)
{
    char error[160];
    if (!cmd.is_array || cmd.count < 1 || cmd.count > ARGS_MAX) {
        reply_line(s, "-ERR Protocol error: expected a command");
        return;
    }
    for (unsigned i = 0; i < sizeof table / sizeof table[0]; i++) {
        if (!same_command(cmd.args[0].text, table[i].name)) continue;
        if (table[i].argc != cmd.count) {
            snprintf(error, sizeof error, "-ERR wrong number of arguments for '%s' command", table[i].name);
            reply_line(s, error);
            return;
        }
        if (cmd.count > 1 && (cmd.args[1].len == 0 || cmd.args[1].len >= KEY_MAX)) {
            reply_line(s, "-ERR invalid key");
            return;
        }
        printf("%s %s\n", table[i].name, cmd.count > 1 ? cmd.args[1].text : "");
        table[i].run(s);
        return;
    }
    reply_line(s, "-ERR unknown command");
}

/* ------------------------------------------------------------------ */
/* Conexiones                                                          */
/* ------------------------------------------------------------------ */

static void serve(int s)
{
    char in[1024];
    redisReader *reader = redisReaderCreateWithFunctions(&into_command);
    ssize_t n;
    memset(&cmd, 0, sizeof cmd);
    while (reader && (n = recv(s, in, sizeof in, 0)) > 0) {
        if (redisReaderFeed(reader, in, (size_t)n) != REDIS_OK) break;
        for (;;) {
            void *done = NULL;
            if (redisReaderGetReply(reader, &done) != REDIS_OK) {
                snprintf(in, sizeof in, "-ERR %s", reader->errstr);
                reply_line(s, in);
                redisReaderFree(reader);
                return;
            }
            if (!done) break;           /* falta el resto: lo leído hasta acá queda en cmd */
            run_command(s);
            memset(&cmd, 0, sizeof cmd);
        }
    }
    if (reader) redisReaderFree(reader);
}

static int parse_port(const char *s)
{
    int port = 0;
    for (; *s >= '0' && *s <= '9'; s++) {
        port = port * 10 + (*s - '0');
    }
    return port;
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? parse_port(argv[1]) : 6379;
    struct sockaddr_in at;
    memset(&at, 0, sizeof at);
    at.sin_family = AF_INET;
    at.sin_port = htons((uint16_t)port);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&at, sizeof at) < 0 || listen(listener, 4) < 0) {
        printf("kv_server: no pude escuchar en %d (errno %d)\n", port, errno);
        return 1;
    }
    preload();
    printf("kv_server: hiredis 0.14.1, escuchando en :%d\n", port);
    for (;;) {
        int s = accept(listener, NULL, NULL);
        if (s < 0) return 1;
        serve(s);
        close(s);
    }
}
