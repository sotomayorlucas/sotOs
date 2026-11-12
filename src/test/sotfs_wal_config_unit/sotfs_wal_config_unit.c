/*
 * Host unit · el registro CONFIG del WAL (Fase 6): la configuracion PERSISTENTE del engano (persona, politica de egreso) sobrevive al reinicio y a la compactacion.
 *
 * Lo que tiene que cumplirse, y que este programa guarda:
 *   1. sin ninguna, `sotfs_wal_last_config` dice que no hay (-2): un arranque sin configuracion previa no inventa una;
 *   2. la ULTIMA gana, aunque haya otros registros (archivos, eventos de anomalia) en el medio;
 *   3. un registro con el CRC malo (una escritura cortada) NO se restaura: gana el anterior valido;
 *   4. LA COMPACTACION LA CONSERVA aunque la historia sea tanta que no entre en el presupuesto.  Con los demas registros no-FS (eventos de anomalia, mutaciones de procd)
 *      se llevan "los mas nuevos que entren en la mitad del espacio"; una persona fijada hace dias es la mas VIEJA de todas y habria caido ahi, y el siguiente reinicio
 *      habria vuelto a la de fabrica sin avisar;
 *   5. los registros CONFIG no tocan el replay de archivos.
 */
#include <sotfs/wal.h>
#include <sotfs/graph.h>
#include <sotfs/rewrite.h>
#include <sotfs/blkdev.h>
#include <sotfs/layout.h>
#include <sotfs/crc64.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define CHECK(cond, ...) do {                                   \
    if (!(cond)) { failures++; printf("FAIL · "); printf(__VA_ARGS__); printf("\n"); } \
    else         { printf("ok   · "); printf(__VA_ARGS__); printf("\n"); }             \
} while (0)

static uint8_t *g_img;
static int img_write(void *b, uint64_t off, const void *buf, size_t len) { (void)b; if (off + len > SOTFS_IMG_TOTAL_BYTES) return -28; memcpy(g_img + off, buf, len); return (int)len; }
static int img_read(void *b, uint64_t off, void *buf, size_t len) { (void)b; if (off + len > SOTFS_IMG_TOTAL_BYTES) return -22; memcpy(buf, g_img + off, len); return (int)len; }
static int img_flush(void *b) { (void)b; return 0; }
static uint64_t img_capacity(void *b) { (void)b; return SOTFS_IMG_TOTAL_BYTES; }
static const sotfs_storage_ops_t img_ops = { .write_block = img_write, .read_block = img_read, .flush = img_flush, .capacity_bytes = img_capacity };

static sotfs_graph_t g_graph;
static sotfs_graph_t *graph_source(void) { return &g_graph; }

static sotfs_wal_payload_config_t cfg(uint64_t id, uint64_t persona, uint64_t egress)
{
    sotfs_wal_payload_config_t p;
    memset(&p, 0, sizeof p);
    p.cfg_id = id; p.sto_seq = id + 100; p.persona = persona; p.egress = egress;
    return p;
}

int main(void)
{
    g_img = calloc(1, SOTFS_IMG_TOTAL_BYTES);
    if (!g_img) { printf("FAIL · no hay memoria para la imagen\n"); return 1; }
    sotfs_storage_t st = { .ops = &img_ops, .backend_state = NULL };
    sotfs_wal_init(&st);
    sotfs_wal_set_graph_source(graph_source);
    if (sotfs_blkdev_init(&st, SOTFS_DATA_OFFSET, SOTFS_DATA_REGION_BYTES, 1) != 0) { printf("FAIL · blkdev\n"); return 1; }
    sotfs_graph_init(&g_graph);
    const int root = g_graph.root_id;

    sotfs_wal_payload_config_t out;
    uint32_t total = 99;
    CHECK(sotfs_wal_last_config(&out, &total) == -2 && total == 0, "sin ninguna configuracion registrada: -2 y total 0");

    /* 2 · la ultima gana, con otros registros en el medio */
    sotfs_wal_payload_config_t a = cfg(1, 1, 0), b = cfg(2, 2, 3), c = cfg(3, 0xFFFF, 0);
    CHECK(sotfs_wal_log_config(&a) == 0, "se registra la primera");
    sotfs_wal_log_mkdir(0, root, "d1", 0755);
    CHECK(sotfs_wal_log_config(&b) == 0, "y la segunda");
    sotfs_wal_payload_anomaly_ev_t ev = { .timestamp = 1, .pid = 7, .kind = 3, .arg0 = 1, .arg1 = 2 };
    sotfs_wal_log_anomaly_ev(&ev);
    CHECK(sotfs_wal_log_config(&c) == 0, "y la tercera, con un evento de anomalia y un mkdir en el medio");
    CHECK(sotfs_wal_last_config(&out, &total) == 0 && out.cfg_id == 3 && out.persona == 0xFFFF && out.egress == 0 && total == 3,
          "la ULTIMA gana (id %lu, persona %lu, egreso %lu, de %u)", (unsigned long)out.cfg_id, (unsigned long)out.persona, (unsigned long)out.egress, total);

    /* 3 · una escritura cortada no se restaura */
    {
        sotfs_wal_payload_config_t d = cfg(4, 3, 3);
        const uint64_t before = sotfs_wal_cursor();
        CHECK(sotfs_wal_log_config(&d) == 0, "se registra una cuarta");
        /* se rompe el CRC: se cambia un byte del payload ya escrito (el encabezado queda igual, asi que el CRC del encabezado ya no corresponde) */
        const uint64_t payload_off = before + sizeof(sotfs_wal_v2_header_t);
        g_img[payload_off + 24] ^= 0xFF;
        CHECK(sotfs_wal_last_config(&out, &total) == 0 && out.cfg_id == 3 && total == 3,
              "con la cuarta CORTADA (CRC malo) se restaura la tercera, no la dañada (id %lu, %u validas)", (unsigned long)out.cfg_id, total);
        g_img[payload_off + 24] ^= 0xFF;            /* se repara para seguir */
        CHECK(sotfs_wal_last_config(&out, &total) == 0 && out.cfg_id == 4 && total == 4, "reparada, vuelve a ser la cuarta");
    }

    /* 5 · los CONFIG no tocan el replay de archivos */
    {
        static sotfs_graph_t rep;
        sotfs_graph_init(&rep);
        sotfs_wal_replay_files(&rep);
        CHECK(sotfs_resolve_path(&rep, "/d1") > 0, "el replay de archivos sigue viendo /d1 con registros CONFIG en el log");
    }

    /* 4 · LA COMPACTACION LA CONSERVA aunque la historia no entre en el presupuesto */
    sotfs_wal_payload_config_t last = cfg(5, 2, 0);
    CHECK(sotfs_wal_log_config(&last) == 0, "se registra la quinta (la que tiene que sobrevivir)");
    /* inundacion de eventos de anomalia, TODOS mas nuevos que la configuracion: sin la regla aparte, la configuracion es lo primero que se pierde */
    const uint32_t flood = 30000;
    for (uint32_t i = 0; i < flood; ++i) { ev.pid = i; sotfs_wal_log_anomaly_ev(&ev); }
    /* y churn de archivos hasta que la compactacion corra */
    const uint32_t frame = 24 + (uint32_t)sizeof(sotfs_wal_record_t);
    const int churn = (int)((SOTFS_WAL_REGION_BYTES / frame) * 2);
    for (int i = 0; i < churn; ++i) {
        char name[64];
        snprintf(name, sizeof name, "t%d", i);
        int id = sotfs_rewrite_create_file(&g_graph, root, name, 0644);
        if (id > 0) sotfs_wal_log_create_file(0, root, name, 0644);
        sotfs_rewrite_unlink(&g_graph, root, name);
        sotfs_wal_log_unlink(0, root, name);
    }
    CHECK((uint64_t)sotfs_wal_cursor() - SOTFS_WAL_OFFSET < (uint64_t)churn * frame, "la compactacion corrio (el log es mas corto que la historia)");
    CHECK(sotfs_wal_last_config(&out, &total) == 0 && out.cfg_id == 5 && out.persona == 2 && out.egress == 0,
          "TRAS LA COMPACTACION la ultima configuracion sigue ahi (id %lu, persona %lu): no compite con la historia por el presupuesto", (unsigned long)out.cfg_id, (unsigned long)out.persona);
    CHECK(total >= 1 && total <= 4, "y se conservan solo los ultimos (%u <= 4): el registro lleva el estado ENTERO, no hace falta mas", total);

    printf(failures ? "\nFAILED · %d comprobacion(es)\n" : "\nPASS\n", failures);
    return failures ? 1 : 0;
}
