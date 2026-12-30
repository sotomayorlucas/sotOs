/* SPDX-License-Identifier: MIT */
#include "ed25519.h"

/* ------------------------------------------------------------------ */
/* SHA-512                                                             */
/* ------------------------------------------------------------------ */

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull,
    0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull, 0x12835b0145706fbeull,
    0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull, 0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull, 0x983e5152ee66dfabull,
    0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull,
    0x53380d139d95b3dfull, 0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull, 0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull,
    0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull,
    0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull, 0xca273eceea26619cull,
    0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull,
    0x113f9804bef90daeull, 0x1b710b35131c471bull, 0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_block(mc_sha512_t *s, const uint8_t *p)
{
    uint64_t w[80], v[8];
    for (int i = 0; i < 16; i++) {
        w[i] = 0;
        for (int j = 0; j < 8; j++) {
            w[i] = (w[i] << 8) | p[8 * i + j];
        }
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    for (int i = 0; i < 8; i++) {
        v[i] = s->h[i];
    }
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ROR64(v[4], 14) ^ ROR64(v[4], 18) ^ ROR64(v[4], 41);
        uint64_t t1 = v[7] + S1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K512[i] + w[i];
        uint64_t S0 = ROR64(v[0], 28) ^ ROR64(v[0], 34) ^ ROR64(v[0], 39);
        uint64_t t2 = S0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3] + t1;
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) {
        s->h[i] += v[i];
    }
}

void mc_sha512_init(mc_sha512_t *s)
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
        0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull,
    };
    for (int i = 0; i < 8; i++) {
        s->h[i] = iv[i];
    }
    s->len = 0;
    s->n = 0;
}

void mc_sha512_update(mc_sha512_t *s, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    s->len += len;
    while (len) {
        if (s->n == 0 && len >= 128) {
            sha512_block(s, p);
            p += 128;
            len -= 128;
            continue;
        }
        s->buf[s->n++] = *p++;
        len--;
        if (s->n == 128) {
            sha512_block(s, s->buf);
            s->n = 0;
        }
    }
}

void mc_sha512_final(mc_sha512_t *s, uint8_t out[64])
{
    uint64_t bits = s->len * 8;
    uint8_t pad = 0x80;
    mc_sha512_update(s, &pad, 1);
    pad = 0;
    while (s->n != 112) {
        mc_sha512_update(s, &pad, 1);
    }
    uint8_t length[16] = { 0 };
    for (int i = 0; i < 8; i++) {
        length[8 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    mc_sha512_update(s, length, 16);
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            out[8 * i + j] = (uint8_t)(s->h[i] >> (56 - 8 * j));
        }
    }
}

/* ------------------------------------------------------------------ */
/* Aritmética en GF(2^255 - 19): 16 limbs de 16 bits en int64          */
/* ------------------------------------------------------------------ */

typedef int64_t fe[16];

static const fe FE_ZERO = { 0 };
static const fe FE_ONE = { 1 };
static const fe CURVE_D = { 0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                            0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203 };
static const fe CURVE_2D = { 0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                             0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406 };
static const fe BASE_X = { 0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                           0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169 };
static const fe BASE_Y = { 0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                           0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 };
static const fe SQRT_M1 = { 0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                            0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83 };

static void fe_copy(fe out, const fe a)
{
    for (int i = 0; i < 16; i++) {
        out[i] = a[i];
    }
}

/* Propaga acarreos; el que sale del limb 15 vuelve multiplicado por 38 (2^256 = 38 mod p). */
static void fe_carry(fe a)
{
    for (int i = 0; i < 16; i++) {
        a[i] += (int64_t)1 << 16;
        int64_t c = a[i] >> 16;
        a[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        a[i] -= c << 16;
    }
}

/* Intercambia a y b si bit == 1, sin ramas. */
static void fe_cswap(fe a, fe b, int bit)
{
    int64_t mask = ~((int64_t)bit - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/* Serializa en forma canónica (reducción completa módulo p). */
static void fe_pack(uint8_t out[32], const fe a)
{
    fe t, m;
    fe_copy(t, a);
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for (int round = 0; round < 2; round++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int borrow = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - borrow);
    }
    for (int i = 0; i < 16; i++) {
        out[2 * i] = (uint8_t)(t[i] & 0xff);
        out[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void fe_unpack(fe out, const uint8_t in[32])
{
    for (int i = 0; i < 16; i++) {
        out[i] = in[2 * i] + ((int64_t)in[2 * i + 1] << 8);
    }
    out[15] &= 0x7fff;
}

static void fe_add(fe out, const fe a, const fe b)
{
    for (int i = 0; i < 16; i++) {
        out[i] = a[i] + b[i];
    }
}

static void fe_sub(fe out, const fe a, const fe b)
{
    for (int i = 0; i < 16; i++) {
        out[i] = a[i] - b[i];
    }
}

static void fe_mul(fe out, const fe a, const fe b)
{
    int64_t t[31] = { 0 };
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; i++) {
        out[i] = t[i];
    }
    fe_carry(out);
    fe_carry(out);
}

static void fe_sq(fe out, const fe a)
{
    fe_mul(out, a, a);
}

/* a^(p-2): el inverso. El exponente es público, así que el lazo no filtra nada. */
static void fe_invert(fe out, const fe a)
{
    fe c;
    fe_copy(c, a);
    for (int i = 253; i >= 0; i--) {
        fe_sq(c, c);
        if (i != 2 && i != 4) {
            fe_mul(c, c, a);
        }
    }
    fe_copy(out, c);
}

/* a^((p-5)/8), para la raíz cuadrada al descomprimir un punto. */
static void fe_pow2523(fe out, const fe a)
{
    fe c;
    fe_copy(c, a);
    for (int i = 250; i >= 0; i--) {
        fe_sq(c, c);
        if (i != 1) {
            fe_mul(c, c, a);
        }
    }
    fe_copy(out, c);
}

static int bytes_differ(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        d |= (uint8_t)(a[i] ^ b[i]);
    }
    return d != 0;
}

static int fe_differ(const fe a, const fe b)
{
    uint8_t x[32], y[32];
    fe_pack(x, a);
    fe_pack(y, b);
    return bytes_differ(x, y, 32);
}

static int fe_parity(const fe a)
{
    uint8_t x[32];
    fe_pack(x, a);
    return x[0] & 1;
}

/* ------------------------------------------------------------------ */
/* Puntos de la curva en coordenadas extendidas (X, Y, Z, T)           */
/* ------------------------------------------------------------------ */

typedef fe point[4];

static void point_add(point p, const point q)
{
    fe a, b, c, d, t, e, f, g, h;
    fe_sub(a, p[1], p[0]);
    fe_sub(t, q[1], q[0]);
    fe_mul(a, a, t);
    fe_add(b, p[0], p[1]);
    fe_add(t, q[0], q[1]);
    fe_mul(b, b, t);
    fe_mul(c, p[3], q[3]);
    fe_mul(c, c, CURVE_2D);
    fe_mul(d, p[2], q[2]);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(p[0], e, f);
    fe_mul(p[1], h, g);
    fe_mul(p[2], g, f);
    fe_mul(p[3], e, h);
}

static void point_cswap(point p, point q, int bit)
{
    for (int i = 0; i < 4; i++) {
        fe_cswap(p[i], q[i], bit);
    }
}

static void point_pack(uint8_t out[32], const point p)
{
    fe tx, ty, zi;
    fe_invert(zi, p[2]);
    fe_mul(tx, p[0], zi);
    fe_mul(ty, p[1], zi);
    fe_pack(out, ty);
    out[31] ^= (uint8_t)(fe_parity(tx) << 7);
}

/* out = scalar * q, con una escalera de tiempo constante sobre los 256 bits. */
static void point_scalarmult(point out, point q, const uint8_t scalar[32])
{
    fe_copy(out[0], FE_ZERO);
    fe_copy(out[1], FE_ONE);
    fe_copy(out[2], FE_ONE);
    fe_copy(out[3], FE_ZERO);
    for (int i = 255; i >= 0; i--) {
        int bit = (scalar[i / 8] >> (i & 7)) & 1;
        point_cswap(out, q, bit);
        point_add(q, out);
        point_add(out, out);
        point_cswap(out, q, bit);
    }
}

static void point_scalarbase(point out, const uint8_t scalar[32])
{
    point base;
    fe_copy(base[0], BASE_X);
    fe_copy(base[1], BASE_Y);
    fe_copy(base[2], FE_ONE);
    fe_mul(base[3], BASE_X, BASE_Y);
    point_scalarmult(out, base, scalar);
}

/* Descomprime un punto y lo niega (lo que necesita la verificación).
 * Devuelve 0 si los bytes son un punto de la curva, -1 si no. */
static int point_unpack_negated(point r, const uint8_t in[32])
{
    fe t, chk, num, den, den2, den4, den6;
    fe_copy(r[2], FE_ONE);
    fe_unpack(r[1], in);
    fe_sq(num, r[1]);
    fe_mul(den, num, CURVE_D);
    fe_sub(num, num, r[2]);
    fe_add(den, r[2], den);

    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);

    fe_pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(r[0], t, den);

    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (fe_differ(chk, num)) {
        fe_mul(r[0], r[0], SQRT_M1);
    }
    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (fe_differ(chk, num)) return -1;

    if (fe_parity(r[0]) == (in[31] >> 7)) {
        fe_sub(r[0], FE_ZERO, r[0]);
    }
    fe_mul(r[3], r[0], r[1]);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Escalares módulo el orden del grupo L                               */
/* ------------------------------------------------------------------ */

static const int64_t GROUP_ORDER[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
};

/* Reduce un entero de 512 bits (x, un byte por elemento) módulo L. */
static void scalar_reduce_wide(uint8_t out[32], int64_t x[64])
{
    int64_t carry;
    for (int i = 63; i >= 32; i--) {
        carry = 0;
        int j;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * GROUP_ORDER[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * GROUP_ORDER[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) {
        x[j] -= carry * GROUP_ORDER[j];
    }
    for (int i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        out[i] = (uint8_t)(x[i] & 255);
    }
}

static void scalar_from_hash(uint8_t out[32], const uint8_t hash[64])
{
    int64_t x[64];
    for (int i = 0; i < 64; i++) {
        x[i] = hash[i];
    }
    scalar_reduce_wide(out, x);
}

/* ------------------------------------------------------------------ */
/* Ed25519                                                             */
/* ------------------------------------------------------------------ */

/* De la semilla salen el escalar secreto `a` (32 bytes, recortado) y el prefijo del nonce. */
static void expand_seed(const uint8_t seed[32], uint8_t a[32], uint8_t prefix[32])
{
    uint8_t h[64];
    mc_sha512_t s;
    mc_sha512_init(&s);
    mc_sha512_update(&s, seed, 32);
    mc_sha512_final(&s, h);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    for (int i = 0; i < 32; i++) {
        a[i] = h[i];
        prefix[i] = h[32 + i];
    }
}

void mc_ed25519_public_key(const uint8_t seed[32], uint8_t pk[32])
{
    uint8_t a[32], prefix[32];
    point A;
    expand_seed(seed, a, prefix);
    point_scalarbase(A, a);
    point_pack(pk, A);
}

void mc_ed25519_sign(const uint8_t seed[32], const uint8_t pk[32], const void *msg, size_t len, uint8_t sig[64])
{
    uint8_t a[32], prefix[32], hash[64], r[32], k[32];
    mc_sha512_t s;
    point R;
    expand_seed(seed, a, prefix);

    /* r = H(prefix || msg) mod L;  R = r·B */
    mc_sha512_init(&s);
    mc_sha512_update(&s, prefix, 32);
    mc_sha512_update(&s, msg, len);
    mc_sha512_final(&s, hash);
    scalar_from_hash(r, hash);
    point_scalarbase(R, r);
    point_pack(sig, R);

    /* k = H(R || pk || msg) mod L */
    mc_sha512_init(&s);
    mc_sha512_update(&s, sig, 32);
    mc_sha512_update(&s, pk, 32);
    mc_sha512_update(&s, msg, len);
    mc_sha512_final(&s, hash);
    scalar_from_hash(k, hash);

    /* S = (r + k·a) mod L */
    int64_t x[64] = { 0 };
    for (int i = 0; i < 32; i++) {
        x[i] = r[i];
    }
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 32; j++) {
            x[i + j] += (int64_t)k[i] * (int64_t)a[j];
        }
    }
    scalar_reduce_wide(sig + 32, x);
}

/* ¿S < L? Una S no reducida permitiría una segunda firma válida del mismo mensaje. */
static int scalar_is_canonical(const uint8_t s[32])
{
    for (int i = 31; i >= 0; i--) {
        if (s[i] < GROUP_ORDER[i]) return 1;
        if (s[i] > GROUP_ORDER[i]) return 0;
    }
    return 0;
}

int mc_ed25519_verify(const uint8_t pk[32], const void *msg, size_t len, const uint8_t sig[64])
{
    uint8_t hash[64], k[32], check[32];
    mc_sha512_t s;
    point negA, kA, sB;

    if (!scalar_is_canonical(sig + 32)) return 0;
    if (point_unpack_negated(negA, pk) != 0) return 0;

    mc_sha512_init(&s);
    mc_sha512_update(&s, sig, 32);
    mc_sha512_update(&s, pk, 32);
    mc_sha512_update(&s, msg, len);
    mc_sha512_final(&s, hash);
    scalar_from_hash(k, hash);

    /* S·B - k·A tiene que ser R. Acá todo es público: no hace falta tiempo constante. */
    point_scalarmult(kA, negA, k);
    point_scalarbase(sB, sig + 32);
    point_add(kA, sB);
    point_pack(check, kA);
    return !bytes_differ(check, sig, 32);
}
