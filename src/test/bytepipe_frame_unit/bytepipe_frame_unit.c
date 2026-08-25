/* Host test: cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf && /tmp/bpf */
#include <sotnet/bytepipe_frame.h>
#include <stdio.h>
#include <assert.h>
int main(void) {
    static bytepipe_ring_t ring;
    bytepipe_producer_init(&ring);
    uint32_t rd = 0;
    bytepipe_frame_hdr_t h; uint8_t buf[256];
    /* interleave two conns */
    /* Contra BYTEPIPE_FRAME_HDR_SZ y no contra un literal: la cabecera crecio de
     * 8 a 16 bytes al ganar magic+CRC, y un 12 escrito a mano habria hecho
     * fallar el test por el tamano en vez de por el comportamiento. */
    assert(bytepipe_push_frame(&ring, 7, 80, (const uint8_t*)"AAAA", 4) == BYTEPIPE_FRAME_HDR_SZ + 4);
    assert(bytepipe_push_frame(&ring, 9, 22, (const uint8_t*)"BBBBBB", 6) == BYTEPIPE_FRAME_HDR_SZ + 6);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 7 && h.local_port == 80 && h.len == 4 && memcmp(buf,"AAAA",4)==0);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 9 && h.local_port == 22 && h.len == 6 && memcmp(buf,"BBBBBB",6)==0);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);   /* empty */
    /* partial frame: push a header claiming 100 payload, expect 0 until complete */
    uint32_t w_save = ring.w;
    bytepipe_frame_hdr_t ph = { BYTEPIPE_FRAME_MAGIC, 0, 5, 80, 0, 100 };
    ph.hcrc = bytepipe_hdr_crc(&ph);   /* cabecera VALIDA · el payload aun no llego */
    bytepipe_push(&ring, (const uint8_t*)&ph, BYTEPIPE_FRAME_HDR_SZ);    /* header only */
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);   /* incomplete */
    assert(rd == w_save);                               /* cursor NOT advanced */

    /* --- known-gaps §5m · a header we cannot use must RESYNC, not wedge. ---
     *
     * Both of these used to `return 0` without touching the cursor, so the
     * same unusable header was re-read on every future call and the ring
     * stopped delivering frames for the rest of the boot, silently. It is
     * reachable straight from the lap handler above: a lap resets the cursor
     * to an arbitrary byte offset, which will almost never be a frame
     * boundary, so the next header is whatever bytes are there.
     *
     * The assertion that matters is not "returns 0" — it did that before. It
     * is that the ring is USABLE AFTERWARDS. */
    bytepipe_producer_init(&ring); rd = 0;
    bytepipe_frame_hdr_t bad = { BYTEPIPE_FRAME_MAGIC, 0, 3, 22, 0,
                                 BYTEPIPE_DATA_BYTES + 1 };              /* impossible length */
    bad.hcrc = bytepipe_hdr_crc(&bad);   /* valida como cabecera · falla por len */
    bytepipe_push(&ring, (const uint8_t*)&bad, BYTEPIPE_FRAME_HDR_SZ);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);
    assert(rd == ring.w);                               /* resynchronised, not parked */
    assert(bytepipe_push_frame(&ring, 11, 22, (const uint8_t*)"CCCC", 4) == BYTEPIPE_FRAME_HDR_SZ + 4);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);   /* ring still works */
    assert(h.conn_id == 11 && h.len == 4 && memcmp(buf, "CCCC", 4) == 0);

    /* Same shape when the frame is simply too big for THIS caller's buffer. */
    bytepipe_producer_init(&ring); rd = 0;
    assert(bytepipe_push_frame(&ring, 12, 22, (const uint8_t*)"DDDDDDDD", 8) == BYTEPIPE_FRAME_HDR_SZ + 8);
    uint8_t tiny[4];
    assert(bytepipe_pull_frame(&ring, &rd, &h, tiny, sizeof tiny) == 0);
    assert(rd == ring.w);                               /* resynchronised */
    assert(bytepipe_push_frame(&ring, 13, 22, (const uint8_t*)"EE", 2) == BYTEPIPE_FRAME_HDR_SZ + 2);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 13 && h.len == 2);

    /* ---- BASURA NO PUEDE PARECER UN FRAME ---------------------------------
     *
     * Éste es el caso que el árbol viejo NO cubría y que la resincronización de
     * §5m no alcanzaba a cerrar: el manejador de lap ponía el cursor en
     * `w - BYTEPIPE_DATA_BYTES`, un offset arbitrario, así que la cabecera
     * siguiente era lo que hubiera ahí. El único filtro era `len <=
     * BYTEPIPE_DATA_BYTES`, que deja pasar 1 de cada ~65500 valores de 32 bits.
     * Cuando pasaba, salía un frame INVENTADO con el conn_id que esos bytes
     * contuvieran -- bytes de otra conexión entregados como si fueran de ésta.
     *
     * Se prueba a lo bruto: 4096 cabeceras pseudoaleatorias distintas. Contra
     * el árbol viejo alguna valida y entrega un frame; contra éste ninguna,
     * porque el magic de 32 bits más el CRC16 de la cabecera dan 2^-48. */
    {
        unsigned entregados = 0;
        uint32_t x = 0x12345678u;
        for (unsigned t = 0; t < 4096u; ++t) {
            bytepipe_producer_init(&ring); rd = 0;
            uint8_t junk[BYTEPIPE_FRAME_HDR_SZ + 64];
            for (unsigned i = 0; i < sizeof junk; ++i) {
                x ^= x << 13; x ^= x >> 17; x ^= x << 5;   /* xorshift · determinista */
                junk[i] = (uint8_t)(x >> 24);
            }
            /* Una longitud PLAUSIBLE a propósito, que es el caso peligroso:
             * con el filtro viejo esto pasaba y entregaba un frame. */
            uint32_t plausible = 32u;
            memcpy(junk + BYTEPIPE_FRAME_HDR_SZ - 4, &plausible, 4);
            bytepipe_push(&ring, junk, sizeof junk);
            if (bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1) ++entregados;
        }
        if (entregados) {
            fprintf(stderr, "FALLA: %u de 4096 cabeceras BASURA se entregaron "
                            "como frames\n", entregados);
            return 1;
        }
    }

    /* El lap tiene que resincronizar a un BORDE DE FRAME, no a un offset
     * arbitrario. Es la causa raíz de todo lo anterior y cuesta una línea:
     * en estos anillos `w` es siempre suma de frames enteros, porque el único
     * escritor es bytepipe_push_frame y publica con un solo push. */
    {
        bytepipe_producer_init(&ring); rd = 0;
        /* Hay que lapear DE VERDAD, y el numero se deriva en vez de elegirse:
         * 200 tramas de HDR+10 no llegaban ni a 6 KiB contra un anillo de 64,
         * asi que el pull tenia exito y el assert fallaba por la sonda, no por
         * el codigo. */
        const uint32_t fsz   = BYTEPIPE_FRAME_HDR_SZ + 10u;
        const unsigned nlap  = (unsigned)(BYTEPIPE_DATA_BYTES / fsz) + 8u;
        for (unsigned i = 0; i < nlap; ++i)
            bytepipe_push_frame(&ring, (uint16_t)(100u + (i & 0xFFu)), 22,
                                (const uint8_t*)"0123456789", 10);
        rd = 0;                                             /* consumidor muy atrasado */
        assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);
        assert(rd == ring.w);           /* saltó al borde, no a w - DATA_BYTES */
        /* y el anillo sigue sirviendo */
        assert(bytepipe_push_frame(&ring, 77, 22, (const uint8_t*)"FF", 2)
               == BYTEPIPE_FRAME_HDR_SZ + 2);
        assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
        assert(h.conn_id == 77 && h.len == 2);
    }

    fprintf(stderr, "bytepipe_frame_unit OK\n");
    return 0;
}
