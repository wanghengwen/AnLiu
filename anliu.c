/*
 * anliu.c - AnLiu（暗流）: encrypted, multi-stream, semi-reliable ARQ over UDP.
 *
 * Implementation of docs/DESIGN.md. Structure of this file:
 *
 *   1. utilities: byte order, varint, intrusive list
 *   2. crypto: ChaCha20 (RFC 8439), SipHash-2-4-128, SIV seal/open, KDF
 *   3. data structures: constants, segment, stream, connection; the stream
 *      table and sid records, PRNG
 *   4. datagram builder: packing segments, padding, sealing; the control
 *      segments (REPORT, ACK) and their handling; pacing tokens
 *   5. receive path: stream buffers, delay measurement, FEC decoder, DATA,
 *      ACK (RACK; BBR congestion control and policer detection), FWD / CTRL,
 *      the replay window, datagram parsing, anl_input
 *   6. send path: FEC encoder, sender-side dropping, control output, flush
 *      (retransmissions, weighted round robin), the rate interface
 *   7. public API: connection, streams, send / receive
 */
#include "anliu.h"

#include <stdlib.h>
#include <string.h>

/* internal trace points for the bench tools (bench/anl_trace.h lists them):
   a tool that includes this file defines ANL_TRACE first; off, nothing */
#ifndef ANL_TRACE
#define ANL_TRACE(kind, ...) ((void)0)
#endif

/*=====================================================================
 * 1. utilities
 *====================================================================*/
static int32_t tdiff(uint32_t a, uint32_t b) { return (int32_t)(a - b); }
static uint32_t tmin(uint32_t a, uint32_t b) { return tdiff(a, b) < 0 ? a : b; }     /* the earlier time */
/* the caller's clock moved 10 s or more since the flush timer was set: start the timer over */
static int clock_jumped(int32_t d) { return d >= 10000 || d < -10000; }
static uint32_t umin32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static uint32_t umax32(uint32_t a, uint32_t b) { return a > b ? a : b; }
static uint32_t sat32(uint64_t v) { return v > 0xffffffffu ? 0xffffffffu : (uint32_t)v; }
static uint32_t ubound32(uint32_t lo, uint32_t v, uint32_t hi)
{
    return umin32(umax32(lo, v), hi);
}

/* 16-bit wire value -> 32-bit, relative to ref (frame numbers, DESIGN 7.1) */
static uint32_t extend16(uint16_t v, uint32_t ref)
{
    int16_t d = (int16_t)(uint16_t)(v - (uint16_t)ref);
    return ref + (uint32_t)(int32_t)d;
}

/* a 16-bit echo of our own clock -> the newest time with these low bits */
static uint32_t ts16_back(uint32_t now, uint16_t v) { return now - (uint16_t)((uint16_t)now - v); }

/* 24-bit wire sn / una -> 32-bit, relative to ref (DESIGN 5.1) */
#define SN_MASK 0xffffffu
static uint32_t extend24(uint32_t v, uint32_t ref)
{
    int32_t d = (int32_t)(((v - ref) & SN_MASK) << 8) >> 8;
    return ref + (uint32_t)d;
}

static char *enc8(char *p, uint8_t v) { *(uint8_t *)p = v; return p + 1; }
static char *enc16(char *p, uint16_t v)
{
    p = enc8(p, (uint8_t)(v & 0xff));
    return enc8(p, (uint8_t)(v >> 8));
}
static char *enc32(char *p, uint32_t v)
{
    p = enc16(p, (uint16_t)(v & 0xffff));
    return enc16(p, (uint16_t)(v >> 16));
}
static uint8_t dec8(const char **p) { uint8_t v = *(const uint8_t *)*p; (*p)++; return v; }
static uint16_t dec16(const char **p)
{
    uint16_t lo = dec8(p);
    uint16_t hi = dec8(p);
    return (uint16_t)(lo | (hi << 8));
}
static uint32_t dec32(const char **p)
{
    uint32_t lo = dec16(p);
    uint32_t hi = dec16(p);
    return lo | (hi << 16);
}
static char *enc24(char *p, uint32_t v)
{
    p = enc16(p, (uint16_t)(v & 0xffff));
    return enc8(p, (uint8_t)(v >> 16));
}
static uint32_t dec24(const char **p)
{
    uint32_t lo = dec16(p);
    uint32_t hi = dec8(p);
    return lo | (hi << 16);
}

/* LEB128 varint, at most 3 bytes (values < 2^21) */
#define VARINT_MAX ((1u << 21) - 1)

static int varint_size(uint32_t v)
{
    return v < 0x80u ? 1 : v < 0x4000u ? 2 : 3;
}

static char *enc_varint(char *p, uint32_t v)
{
    while (v >= 0x80u) {
        p = enc8(p, (uint8_t)(0x80u | (v & 0x7fu)));
        v >>= 7;
    }
    return enc8(p, (uint8_t)v);
}

static int dec_varint(const char **p, const char *end, uint32_t *out)
{
    uint32_t v = 0;
    int i;
    for (i = 0; i < 3; i++) {
        uint8_t b;
        if (*p >= end) return -1;
        b = dec8(p);
        v |= (uint32_t)(b & 0x7fu) << (7 * i);
        if (!(b & 0x80u)) { *out = v; return 0; }
    }
    return -1;
}

/* intrusive doubly linked list, ikcp style */
typedef struct anl_node {
    struct anl_node *next, *prev;
} anl_node;

#define QINIT(q)       do { (q)->next = (q)->prev = (q); } while (0)
#define QEMPTY(q)      ((q)->next == (q))
#define QENTRY(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

static void qdel(anl_node *n)
{
    n->prev->next = n->next;
    n->next->prev = n->prev;
    n->next = n->prev = NULL;
}

static void qadd_tail(anl_node *n, anl_node *head)
{
    n->prev = head->prev;
    n->next = head;
    head->prev->next = n;
    head->prev = n;
}

static void qadd_after(anl_node *n, anl_node *pos)
{
    n->prev = pos;
    n->next = pos->next;
    pos->next->prev = n;
    pos->next = n;
}

/*=====================================================================
 * 2. crypto
 *====================================================================*/
#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

#define CHACHA_QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);

/* the RFC 8439 initial state: constants, 32-byte key, 32-bit counter, 96-bit nonce */
static void chacha20_init(uint32_t s[16], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = ld32(key + 4 * i);
    s[12] = counter;
    s[13] = ld32(nonce); s[14] = ld32(nonce + 4); s[15] = ld32(nonce + 8);
}

/* RFC 8439 block function */
static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t s[16], x[16];
    int i;
    chacha20_init(s, key, counter, nonce);
    memcpy(x, s, sizeof(x));
    for (i = 0; i < 10; i++) {
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }
    for (i = 0; i < 16; i++) st32(out + 4 * i, x[i] + s[i]);
}

/* Four blocks at once where the compiler has 128-bit vectors (SSE2 on x86,
 * NEON on little-endian ARM): lane j of every state word is block
 * counter + j, the quarter rounds run on the four lanes together, the words
 * are transposed back into blocks in registers; a datagram of 1200 bytes is
 * 19 blocks, 5 passes instead of 19. The single block above stays for the
 * KDF, the PRNG and other targets. */
#if defined(__SSE2__)
#include <emmintrin.h>
#define CHACHA_X4 1
typedef __m128i cc_v;
#define CC_ADD(a, b)  _mm_add_epi32(a, b)
#define CC_XOR(a, b)  _mm_xor_si128(a, b)
#define CC_ROTL(x, n) _mm_or_si128(_mm_slli_epi32(x, n), _mm_srli_epi32(x, 32 - (n)))
#define CC_ROTL16(x)  _mm_shufflehi_epi16(_mm_shufflelo_epi16(x, 0xb1), 0xb1)
#define CC_SET1(x)    _mm_set1_epi32((int)(x))
#define CC_LOAD(p)    _mm_loadu_si128((const __m128i *)(p))
#define CC_STORE(p, v) _mm_storeu_si128((__m128i *)(p), v)
/* a, b, c, d (word i of blocks 0..3) -> r0..r3 (words i..i+3 of block 0..3) */
#define CC_TRANSPOSE(a, b, c, d, r0, r1, r2, r3) do {                      \
    cc_v t0_ = _mm_unpacklo_epi32(a, b), t1_ = _mm_unpacklo_epi32(c, d);   \
    cc_v t2_ = _mm_unpackhi_epi32(a, b), t3_ = _mm_unpackhi_epi32(c, d);   \
    r0 = _mm_unpacklo_epi64(t0_, t1_); r1 = _mm_unpackhi_epi64(t0_, t1_);  \
    r2 = _mm_unpacklo_epi64(t2_, t3_); r3 = _mm_unpackhi_epi64(t2_, t3_);  \
} while (0)
#elif (defined(__ARM_NEON) || defined(__ARM_NEON__)) && defined(__BYTE_ORDER__) \
      && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include <arm_neon.h>
#define CHACHA_X4 1
typedef uint32x4_t cc_v;
#define CC_ADD(a, b)  vaddq_u32(a, b)
#define CC_XOR(a, b)  veorq_u32(a, b)
#define CC_ROTL(x, n) vsliq_n_u32(vshrq_n_u32(x, 32 - (n)), x, n)
#define CC_ROTL16(x)  vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)))
#define CC_SET1(x)    vdupq_n_u32(x)
#define CC_LOAD(p)    vld1q_u32((const uint32_t *)(p))
#define CC_STORE(p, v) vst1q_u32((uint32_t *)(p), v)
#define CC_TRANSPOSE(a, b, c, d, r0, r1, r2, r3) do {                                  \
    uint32x4x2_t p_ = vtrnq_u32(a, b), q_ = vtrnq_u32(c, d);                           \
    r0 = vcombine_u32(vget_low_u32(p_.val[0]), vget_low_u32(q_.val[0]));               \
    r1 = vcombine_u32(vget_low_u32(p_.val[1]), vget_low_u32(q_.val[1]));               \
    r2 = vcombine_u32(vget_high_u32(p_.val[0]), vget_high_u32(q_.val[0]));             \
    r3 = vcombine_u32(vget_high_u32(p_.val[1]), vget_high_u32(q_.val[1]));             \
} while (0)
#endif

#ifdef CHACHA_X4
#define CC_QR(a, b, c, d) \
    a = CC_ADD(a, b); d = CC_XOR(d, a); d = CC_ROTL16(d);   \
    c = CC_ADD(c, d); b = CC_XOR(b, c); b = CC_ROTL(b, 12); \
    a = CC_ADD(a, b); d = CC_XOR(d, a); d = CC_ROTL(d, 8);  \
    c = CC_ADD(c, d); b = CC_XOR(b, c); b = CC_ROTL(b, 7);

/* the keystream of blocks counter .. counter + 3 xored into buf (len <= 256) */
static void chacha20_x4(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t *buf, const uint8_t *src, size_t len)
{
    uint32_t s[16], ctr[4];
    cc_v v[16];
    size_t i, k;
    chacha20_init(s, key, counter, nonce);
    for (i = 0; i < 4; i++) ctr[i] = counter + (uint32_t)i;
    for (i = 0; i < 16; i++) v[i] = CC_SET1(s[i]);
    v[12] = CC_LOAD(ctr);
    for (i = 0; i < 10; i++) {
        CC_QR(v[0], v[4], v[8],  v[12]);
        CC_QR(v[1], v[5], v[9],  v[13]);
        CC_QR(v[2], v[6], v[10], v[14]);
        CC_QR(v[3], v[7], v[11], v[15]);
        CC_QR(v[0], v[5], v[10], v[15]);
        CC_QR(v[1], v[6], v[11], v[12]);
        CC_QR(v[2], v[7], v[8],  v[13]);
        CC_QR(v[3], v[4], v[9],  v[14]);
    }
    for (i = 0; i < 16; i++) v[i] = CC_ADD(v[i], i == 12 ? CC_LOAD(ctr) : CC_SET1(s[i]));
    for (k = 0; k < 4; k++) {               /* words 4k..4k+3 of each block: bytes 16k..16k+15 */
        cc_v r[4];
        size_t j;
        CC_TRANSPOSE(v[4 * k], v[4 * k + 1], v[4 * k + 2], v[4 * k + 3], r[0], r[1], r[2], r[3]);
        for (j = 0; j < 4; j++) {
            size_t off = 64 * j + 16 * k;
            if (off + 16 <= len) {
                CC_STORE(buf + off, CC_XOR(CC_LOAD(src + off), r[j]));
            } else if (off < len) {         /* the last bytes: not a whole 16 */
                uint8_t t[16];
                CC_STORE(t, r[j]);
                for (i = 0; off + i < len; i++) buf[off + i] = src[off + i] ^ t[i];
            }
        }
    }
}
#endif

static void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t counter, uint8_t *buf, const uint8_t *src, size_t len)
{
    uint8_t ks[64];
#ifdef CHACHA_X4
    while (len > 64) {                      /* more than a block: four at a time (a partial last pass too) */
        size_t n = len < 256 ? len : 256;
        chacha20_x4(key, counter, nonce, buf, src, n);
        counter += 4;
        buf += n;
        src += n;
        len -= n;
    }
#endif
    while (len > 0) {
        size_t n = len < 64 ? len : 64, i;
        chacha20_block(key, counter++, nonce, ks);
        for (i = 0; i < n; i++) buf[i] = src[i] ^ ks[i];
        buf += n;
        src += n;
        len -= n;
    }
}

#define ROTL64(v, n) (((v) << (n)) | ((v) >> (64 - (n))))
#define SIPROUND \
    v0 += v1; v1 = ROTL64(v1, 13); v1 ^= v0; v0 = ROTL64(v0, 32); \
    v2 += v3; v3 = ROTL64(v3, 16); v3 ^= v2;                      \
    v0 += v3; v3 = ROTL64(v3, 21); v3 ^= v0;                      \
    v2 += v1; v1 = ROTL64(v1, 17); v1 ^= v2; v2 = ROTL64(v2, 32);

static uint64_t ld64(const uint8_t *p)
{
    return (uint64_t)ld32(p) | ((uint64_t)ld32(p + 4) << 32);
}

static void st64(uint8_t *p, uint64_t v)
{
    st32(p, (uint32_t)v);
    st32(p + 4, (uint32_t)(v >> 32));
}

/* SipHash-2-4 with 128-bit output (reference construction) */
static void siphash128(const uint8_t key[16], const uint8_t *in, size_t len, uint8_t out[16])
{
    uint64_t k0 = ld64(key), k1 = ld64(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xeeULL;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b = (uint64_t)len << 56;
    const uint8_t *end = in + (len & ~(size_t)7);
    int left = (int)(len & 7);

    for (; in != end; in += 8) {
        uint64_t m = ld64(in);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }
    switch (left) {
    case 7: b |= (uint64_t)in[6] << 48; /* fallthrough */
    case 6: b |= (uint64_t)in[5] << 40; /* fallthrough */
    case 5: b |= (uint64_t)in[4] << 32; /* fallthrough */
    case 4: b |= (uint64_t)in[3] << 24; /* fallthrough */
    case 3: b |= (uint64_t)in[2] << 16; /* fallthrough */
    case 2: b |= (uint64_t)in[1] << 8;  /* fallthrough */
    case 1: b |= (uint64_t)in[0];       /* fallthrough */
    default: break;
    }
    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;
    v2 ^= 0xeeULL;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    st64(out, v0 ^ v1 ^ v2 ^ v3);
    v1 ^= 0xddULL;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    st64(out + 8, v0 ^ v1 ^ v2 ^ v3);
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/* DESIGN 3.1: per-direction keys; index = sender role */
typedef struct anl_keys {
    uint8_t enc[2][32];         /* ChaCha20 key */
    uint8_t mac[2][16];         /* SipHash key */
} anl_keys;

static const uint8_t kdf_nonce[12] = { 'A','n','L','i','u','-','K','D','F','-','v','1' };

/* per direction, one ChaCha20 block of the PSK: enc key, mac key, and the
 * built-in PRNG's seed key (anl_rng_seed: read once, at anl_create) */
static void anl_keys_derive(anl_keys *keys, const uint8_t psk[ANL_PSK_SIZE])
{
    int dir;
    for (dir = 0; dir < 2; dir++) {
        uint8_t blk[64];
        chacha20_block(psk, (uint32_t)dir, kdf_nonce, blk);
        memcpy(keys->enc[dir], blk, 32);
        memcpy(keys->mac[dir], blk + 32, 16);
    }
}

static void anl_rng_seed(const uint8_t psk[ANL_PSK_SIZE], int dir, uint8_t seed[16])
{
    uint8_t blk[64];
    chacha20_block(psk, (uint32_t)dir, kdf_nonce, blk);
    memcpy(seed, blk + 48, 16);
}

/* conv goes out in the clear right after the tag (DESIGN 3.2, 4), XOR-masked
 * with the 4 tag bytes at (tag[0] & 7) + 1: not a secret - anyone with the
 * algorithm undoes it - only no constant on the wire. It stays part of P and
 * so under the tag. The mask is its own inverse. */
static void conv_mask(const uint8_t *tag, uint8_t *conv)
{
    const uint8_t *m = tag + 1 + (tag[0] & 7);
    int i;
    for (i = 0; i < 4; i++) conv[i] ^= m[i];
}

/* Seal P in place. buf points at the tag slot; P starts at buf + ANL_TAG_SIZE
 * and is plen bytes long: the tag covers all of P, the encryption P after conv. */
static void siv_seal(const anl_keys *keys, int dir, uint8_t *buf, size_t plen)
{
    uint8_t tag[16];
    siphash128(keys->mac[dir], buf + ANL_TAG_SIZE, plen, tag);
    memcpy(buf, tag, ANL_TAG_SIZE);
    chacha20_xor(keys->enc[dir], buf, 0, buf + ANL_TAG_SIZE + 4, buf + ANL_TAG_SIZE + 4, plen - 4);
    conv_mask(buf, buf + ANL_TAG_SIZE);
}

/* Open a datagram: decrypt into plain, verify. Returns plaintext length or error. */
static int siv_open(const anl_keys *keys, int dir, const uint8_t *wire, size_t size, uint8_t *plain)
{
    uint8_t tag[16];
    size_t plen;
    if (size < (size_t)ANL_OVERHEAD) return ANL_EFORMAT;
    plen = size - ANL_TAG_SIZE;
    memcpy(plain, wire + ANL_TAG_SIZE, 4);          /* conv; the rest is decrypted straight from the wire */
    conv_mask(wire, plain);
    chacha20_xor(keys->enc[dir], wire, 0, plain + 4, wire + ANL_TAG_SIZE + 4, plen - 4);
    siphash128(keys->mac[dir], plain, plen, tag);
    if (!ct_equal(tag, wire, ANL_TAG_SIZE)) return ANL_EAUTH;
    return (int)plen;
}

/*=====================================================================
 * 3. data structures
 *====================================================================*/
#define ANL_VERSION     1       /* wire version, flg bit7-6 (DESIGN 4.1) */
#define ANL_MAX_SID     ((1 << 25) - 1) /* 4 bits in the segment's first byte, 25 with the varint extension
                                           (DESIGN 5); each side's sids go up by 2 from its first one, none is
                                           used twice on a connection (DESIGN 6.1) */
#define ANL_FEC_OVERHEAD 12     /* mss reduction for FEC streams: the parity header and the canonical
                                   encoding's extra fields fit beside a full segment (DESIGN 8.3) */

#define SEG_DATA        0
#define SEG_ACK         1
#define SEG_FWD         2
#define SEG_CTRL        3

#define CTRL_PARITY     0x01
#define CTRL_OPEN       0x02    /* announcement only, body = open body (DESIGN 6.1) */
#define CTRL_RST        0x03    /* the stream is not here (any more): the peer drops it; no body (DESIGN 6.1) */
#define CTRL_REPORT     0x04    /* receiver's delay report (DESIGN 6.9) */
#define CTRL_RCV_SKIP   0x05    /* receiver retired a prefix; not delivery credit */
#define CTRL_ECHO       0x06    /* the peer's datagram ts back: its RTT where it gets no ACK echo */
#define CTRL_CLOSE      0x07    /* closed here: drop the stream and answer RST; no body (DESIGN 6.1) */
#define REPORT_BODY     22      /* eight u16 delay/FEC fields, rx_bytes (u32), sender ts echo (u16) */
#define REPORT_MIN_MS   100     /* reports every max(srtt, this) while data arrives */
#define DELAY_WIN_MS    5000    /* base transit: min over two such windows */
#define RATE_STEP_MS    200     /* target_rate update period (DESIGN 6.10) */
#define RATE_MARGIN     10      /* % of the estimate left for bitrate spikes */
#define RATE_GROWTH     25      /* %/s: target_rate rises at most this fast */
#define RATE_DECREASE   15      /* % per RATE_STEP_MS while the queue grows */
#define RATE_RTT_WIN    15000   /* minimum RTT for the queue estimate: two such windows */
#define RATE_SHARE_INIT 230     /* payload share of the wire bytes (1/256) until measured: 0.9 */

#define F_OPEN          0x80    /* DATA carries the stream parameters (DESIGN 5.2) */
#define F_HAS_FRAME     0x40
#define F_KEY           0x20
#define F_FRG_MASK      0x1f

/* stream parameters carried by DATA (F_OPEN) and CTRL_OPEN */
#define OPEN_BODY       5       /* ob(1) rcv_wnd(2) tag(2) */
#define OB_SEMI         0x01
#define OB_STREAM       0x02    /* ob bits 7-2 are reserved (ignored on arrival) */

#define FLG_PAD         0x01
#define FLG_VER_MASK    0xc0
#define FLG_RSV_MASK    0x3e

/* anl_config defaults (anl_config_default); a 0 in the config means the same */
#define CFG_INTERVAL    20
#define CFG_INIT_CWND   16
#define CFG_DEAD_LINK   20
#define CFG_TS_WINDOW   1000
#define CFG_DEFAULT_WND 4096    /* the default stream's windows */

#define RTO_MIN         30
#define STREAM_RTO_MIN  1000    /* RTO floor on a stream carrier: its own timers and queues are the delay */
#define RTO_DEF         200
#define RTO_MAX         60000
#define HOLD_PROBE_MS   250     /* no ACK at all for this long (and half the RTO): the path holds, RTOs send one probe */
#define PROBE_LIMIT     60000
#define OPEN_RTO_MAX    5000
#define KEEPALIVE_PAD   16

/* a segment's first byte (DESIGN 5): type(2) | 0 | F(1) | sid[3:0](4), then
   if F the rest of the sid, sid >> 4, as a minimal non-zero varint */
#define SID_LO_BITS     4
#define SID_LO_MASK     0x0f
#define SID_F           0x10    /* b0: the sid's varint extension follows */
#define SEG_RSV         0x20    /* b0: reserved, zero */
#define DATA_HDR_MAX    13      /* type|sid(1) b1 frg_ext(3) sn(3) frame(2) len(3: mss >= 16384); + OPEN_BODY until the peer is
                                   heard; a sid >= 16 takes its extension off its stream's mss (stream_mss) */
#define MTU_MIN         ANL_MTU_MIN     /* the smallest mtu (anliu.h): one segment with the largest header
                                           and OPEN body, a 2-byte length and 64 bytes of data */
typedef char mtu_min_check[ANL_MTU_MIN == ANL_OVERHEAD + DATA_HDR_MAX + 2 + OPEN_BODY + 64 ? 1 : -1];
#define ACK_FIX         8       /* after type|sid: b1 una(3) wnd(2) ts_echo(2) */
#define SKIP_BODY       4       /* CTRL_RCV_SKIP body: the retired una, 32 bits */
#define ECHO_BODY       3       /* CTRL_ECHO body: the peer's ts (16 bits), held here this long (ms, 8 bits) */
#define ECHO_MS         100     /* at most this often, and only while our ACKs give the peer no echo */
#define ECHO_RTT_WIN    10000   /* echo_rtt: a windowed minimum, like min_rtt (BBR_MIN_RTT_WIN) */
#define TS_AHEAD_MAX    1000    /* a peer ts may pass ref by this much (current lags between updates, clock
                                   rates differ); a replay that extends into the future is 33..65 s ahead */
#define ACK_F_WASK      0x80    /* window probe: please answer with an ACK */
#define ACK_F_FRESH     0x40    /* data arrived since the last ACK: ts_echo is an RTT sample */
#define ACK_F_DUP       0x20    /* a segment arrived that was here already (in the last SACK_REPEAT ACKs):
                                   the sender's RTO resend of it was spurious - the ACKs were lost or late */
#define RTX_RTO         2       /* why a segment is retransmitted (anl_seg.rack_rtx, the rtx trace) */
#define RTX_RACK        3
#define SACK_REPEAT     3       /* every received segment is reported in at least 3 ACKs */
#define RUN_MAX         1024    /* receive runs (holes) per stream; a segment that would start one more
                                   is dropped, except at rcv_nxt. Bounds the per-ACK walk */
#define RUN_WALK_MAX    4096    /* run lookup steps per datagram; once spent, its later segments are
                                   dropped (a datagram of small segments must not cost a walk each) */
#define REO_DIV         16      /* RACK reordering window starts at min_rtt / 16 */
#define RCV_WAIT_PCT    60      /* rcv_deadline_ms -1: a gap is waited for this % of the local max_age
                                   (DESIGN 7.5); all of it held the frames behind an unfillable gap past
                                   any playout budget shorter than max_age */
#define REO_MULT_MAX    16      /* and grows up to min_rtt */
#define REO_DECAY       16      /* round trips without a spurious retransmission before it shrinks */
#define PARITY_HDR      6       /* base(3) k(1) m(1) j(1), after type|sid sub len */

#define PN_WIN          4096    /* datagram pns below the largest seen that are remembered (DESIGN 4.3); a power of 2 */
#define SID_HOLD_MS     2000    /* a sid of the peer's whose stream is gone is not accepted again for this long,
                                   at least: a datagram late by more than ts_window is dropped, so the hold is
                                   ts_window + SID_HOLD_MARGIN when that is longer (sid_hold_ms, DESIGN 6.1) */
#define SID_HOLD_MARGIN 1000
#define PN_AHEAD        (1u << 24)  /* a pn at most this far above the largest taken is ahead (DESIGN 4.3):
                                   that many datagrams lost in a row is a dead path; anything further
                                   is behind - a replay from 2^31 datagrams back is not "ahead" */
#define SREC_MAX        (2 * ANL_MAX_STREAMS)   /* sids closed here awaiting the peer's RST, or held after the peer's
                                                   stream went (sid_rec); beyond, a hold is cut short or a close given up */
#define SREC_INIT       8       /* sid_rec slots allocated first, doubled up to SREC_MAX */
#define RSTQ_MAX        (2 * ANL_MAX_STREAMS)   /* stateless RSTs per flush; more wait for the peer's next segment */
#define CANON_HDR_MAX   10      /* b1 frg_ext(varint, up to 5) frame(2) plen(2); the parser bounds
                                   frg below ANL_MAX_WND (a 3-byte extension), the size is defensive */
#define BBR_UNIT            256
#define BBR_STARTUP_GAIN    739     /* 2.885 = 2 / ln 2 */
#define BBR_DRAIN_GAIN      88      /* 1 / 2.885 */
#define BBR_DOWN_GAIN       230     /* 0.9: PROBE_BW drains the probe's queue (BBRv3) */
#define BBR_UP_GAIN         320     /* 1.25: PROBE_BW probes for bandwidth */
#define BBR_PROBE_WAIT_MS   2000    /* PROBE_BW probes every 2..3 s of wall clock (random) */
#define BBR_CWND_GAIN       512     /* 2 */
#define BBR_BW_ROUNDS       10
#define BBR_PROBE_RTT_MS    200
#define BBR_MIN_RTT_WIN     10000
#define BBR_AGG_ROUNDS      5       /* ACK aggregation (extra_acked): a max over 5..10 rounds (BBRv2) */
#define BBR_AGG_MAX_MS      100     /* ... adds at most this long at the model's rate to cwnd */
#define BBR_JITTER_MS       50      /* the window follows the smoothed round trip this far above the model's (bbr_set_cwnd) */
#define IDLE_GAP_MS         300     /* data sent after this long without any wakes the path (wake_ts): a
                                       radio's RTT then includes its wake-up, for about as long again */
#define BBR_LOSS_THRESH     2       /* % of a round's data lost: congestion, if a queue shows */
#define BBR_LOSS_BLIND      50      /* % lost in PROBE_BW: congestion even without a queue (policer) */
#define BBR_PATH_ROUNDS     3       /* rounds a queue outlives our cuts before it counts as the path RTT */
#define BBR_BETA            179     /* 0.7: inflight_hi after congestive loss */
#define BBR_APP_LOSS_MAX    32      /* 1/8 (of 256): smoothed loss above which an app-limited round's loss is overload, not the path's random loss */
#define BBR_MIN_CWND        4
#define BBR_DW_SLOTS        16      /* delivered-bytes checkpoints spanning at least the sampling window */
#define BBR_DW_MIN_MS       10      /* smooth millisecond clock quantization even with 1 ms updates */
#define BBR_LT_SPAN         8       /* policed intervals before the first probe above the rate; doubles up to BBR_LT_SPAN_MAX */
#define BBR_LT_SPAN_MAX     64
#define BBR_LT_PROBE_MAX    16      /* probe steps of 1/4 lt.rate without finding the ceiling: the policer is gone */
#define BBR_LT_ROUNDS       4       /* rounds per policer-detection interval (and >= BBR_LT_MS) */
#define BBR_LT_MS           300
#define BBR_LT_HOLD         48      /* intervals a failed test or a queued probe holds the detector off */
#define LT_GAP_MS           5000    /* after an input gap: its losses and backlog are no policer evidence */
#define SEG_WIRE_OVH        34      /* per-segment share of datagram / segment headers (ANL_OVERHEAD 23 + a DATA header) */
#define START_WND_MS    300     /* cfg.start_rate: initial window of this long at that rate */
#define START_IPUDP     28      /* ... a wire rate: each datagram's IPv4 + UDP header counts against it */
#define START_BURST_MTU 1       /* ... and pace_burst (unless set) in datagrams */
#define FEC_K_MAX       64      /* data packets per Reed-Solomon block */
#define FEC_M_MAX       16      /* parities per block */
#define FEC_BLOCK_MS    100     /* fixed block length; adaptive blocks may collect longer */
#define FEC_BLOCK_MAX_MS 400    /* adaptive: longer while fec_deadline leaves room, up to this (fec_block_ms) */
#define FEC_GAP         5       /* ms between the parities of a block (loss bursts) */
#define FEC_AUTO_START  25      /* fec_ratio 0 (auto, DESIGN 8.5): the ratio it starts from, */
#define FEC_AUTO_MIN    10      /* its floor (small blocks get no parity at all), */
#define FEC_AUTO_MAX    100     /* its ceiling, */
#define FEC_AUTO_MISS   1       /* % of first transmissions lost despite FEC that raises it, */
#define FEC_AUTO_CLEAN  200     /* first transmissions without such a loss that lower it */
#define FEC_CREDIT_FREE 25      /* % of parities not counted as delivered (fec_share) */
#define FEC_LOSS_PKTS   200     /* connection loss estimate: window of FEC first transmissions */
#define FEC_LOSS_FIRST  50      /* ... its first window: the RTT gate waits for it (1 s of audio) */
#define FEC_LOSS_WARM   3       /* ... windows over which a higher measurement replaces the estimate */
#define FEC_BLOCK_FAIL  10      /* auto: parities so that a block fails with at most this per mille */
#define FEC_SMALL_FAIL  1       /* ... a small block (audio, cheap to protect) or any block of a
                                   drop_until_key stream (a failure a retransmission cannot repair in
                                   time costs the rest of the GOP: 15 frames): per mille */
#define FEC_HOLD_FAIL   30      /* a large block's RTO is held while it fails with at most this per
                                   10000 (fec_rto_hold) */
#define FEC_GATE_LOSS_ON  655   /* RTT auto (DESIGN 8.6): opens at this raw loss (1%, 1/65536), */
#define FEC_GATE_LOSS_OFF 164   /* closes below this (0.25%) */
#define FEC_GATE_HOLD_MS  2000  /* ... and switches at most this often (and stays closed this long after a
                                   capacity shortage ended, DESIGN 8.6) */
#define FEC_LOSS_RECENT_MS 30000 /* ... and only while the path lost a packet within this long (DESIGN 8.6):
                                   outside recent loss, only bounded startup/key protection may apply */
#define FEC_AUDIO_START_MAX_MS 1000 /* one bounded audio startup allowance; never renewed */
#define FEC_REC_RING      16    /* receiver: recently rebuilt sn, to tell a rebuild whose original arrives after all */
#define FEC_REC_GRACE_MS  200   /* ... a rebuild younger than this is not reported yet (the original may still come) */
#define FEC_START_RATIO   25    /* RTT auto: key frames while the loss is unknown (the first one) */
#define FEC_BUDGET_MS     500   /* parity budget: the bucket holds this long at the budget rate */
#define PAR_RATE_NONE     0xffffffffu   /* par_rate: no estimate yet */
#define FEC_FLOOR_CAP     30    /* adaptive: parities of a large non-key block, at most this % of k; the
                                   auto ratio's ceiling while the budget's bucket is short */
#define FEC_SMALL_BLOCK   2048  /* data bytes up to which a block counts as small (audio) */
#define FEC_SMALL_RATIO   100   /* adaptive, a retransmission too late: parities of a small block, % */
#define FEC_RIDE_MS       25    /* a small block's parity waits this long for the stream's next first
                                   transmission to ride with (fec_ride), then goes alone */
#define FEC_RIDE_LOSS     6554  /* ... below this loss estimate (10%, 1/65536) */
#define FEC_RIDE_MAX      512   /* ... and only parities up to this long (Lmax: one k = 1 block of
                                   1300 bytes is small too, and would not fit beside a data segment) */

static const uint32_t prio_weight[ANL_MAX_PRIO] = { 8, 4, 2, 1 };

typedef struct anl_seg {
    anl_node node;
    anl_node tnode;         /* sender: st->snd_time, in the order of the last transmission */
    uint32_t sn;
    uint32_t frg;
    uint32_t frame_no;      /* semi: 32-bit frame number (all fragments) */
    uint32_t ts_enq;        /* semi: enqueue time */
    uint32_t ts_age;        /* semi: max_age counts from here - the frame's first send (enqueue until then) */
    uint32_t ts_sent;       /* time of the last transmission (RACK); receiver: the peer's send time */
    uint32_t resendts;
    uint32_t rto;
    uint32_t lost;          /* RACK declared it lost: retransmit at the next flush */
    uint32_t xmit;          /* transmissions so far */
    uint32_t burst_id;      /* first sent in this app-limited burst (0: none; burst_on_acked) */
    uint64_t rs_delivered;  /* connection's delivered bytes when it was sent */
    uint64_t rs_fec;        /* ... and delivered_fec */
    uint32_t rs_ts;         /* ... and the time of that delivery */
    uint32_t rs_first;      /* send time of the first packet of the sampling interval */
    uint32_t rs_sent, rs_sent_first;    /* sent_wire after this packet / at rs_first */
    uint32_t rs_par, rs_par_first;      /* ... and sent_par (the parity part of sent_wire) */
    uint32_t len;
    uint32_t fec_ts;        /* its FEC block's last parity goes out (first transmission only) */
    uint32_t fec_base;      /* its FEC block: first sn, data packets, parities (fec_rto_hold;
                               m = 0: none, or the RTO was held once) */
    uint16_t fec_share;     /* its share of the block's parity bytes (delivery rate) */
    uint16_t room;          /* byte stream: bytes allocated behind len, for appends to the unsent tail */
    uint8_t  fec_k, fec_m;
    uint8_t  fec_small;     /* ... a small block (k x Lmax <= FEC_SMALL_BLOCK) */
    uint8_t  lost_cnt;      /* counted in lost_bytes (RACK marked it; undone if the original arrives) */
    uint8_t  flags;         /* F_HAS_FRAME | F_KEY (wire: first fragment only) */
    uint8_t  fkey;          /* semi: the frame is a key frame (every fragment) */
    uint8_t  rack_rtx;      /* the last transmission was a retransmission: RTX_RTO / RTX_RACK (spurious check) */
    uint8_t  rs_app;        /* delivery rate sample (BBR): sent while app-limited */
    char     data[];        /* len bytes (seg_new) */
} anl_seg;

/* receiver: a run of consecutive sn in rcv_buf (DESIGN 5.3) - what an ACK
 * reports as one SACK range; the runs are what holes leave, not the window */
typedef struct rcv_run {
    anl_node node;
    uint32_t start, end;        /* [start, end) */
    uint32_t rep;               /* ACKs it went out in since it last changed */
    anl_seg *first, *last;      /* its segments in rcv_buf */
} rcv_run;

#define RUN_OF(n) QENTRY(n, rcv_run, node)

/* a buffer that grows on demand (fbuf_reserve): audio needs 170 bytes, not
 * an mss. Its length is below the mtu (at most 65535, anl_create) */
typedef struct fec_buf {
    uint8_t *p;
    uint16_t cap, len;
} fec_buf;

/* the cache entries carry the buffer's fields themselves: a fec_buf member
 * would be padded to the pointer's alignment. len != 0: the entry is valid */
typedef struct fec_centry {     /* receiver: canonical encoding of a received DATA segment */
    uint8_t *p;
    uint16_t cap, len;
    uint32_t sn;
} fec_centry;

typedef struct fec_pentry {     /* receiver: a parity waiting for its block to become decodable */
    uint8_t *p;
    uint16_t cap, len;
    uint32_t base, ts;
    uint8_t  k, j;
} fec_pentry;

typedef struct fec_rec {         /* receiver: a rebuilt segment (spurious when the original follows) */
    uint32_t sn;
    uint32_t ts;                    /* when (| 1; 0: spurious): a report counts a rebuild only once it is FEC_REC_GRACE_MS old */
    uint32_t pts;                   /* the parity's send time: an original sent no later than it was reordered (the block's
                                       last packet may share the parity's flush), one sent after it is a retransmission */
} fec_rec;

/* delay measurement (DESIGN 6.9), receiver: allocated at the first data
 * packet - a stream that only sends has none */
typedef struct stream_rpm {
    int32_t rp_prev, rp_min_cur, rp_min_old;    /* transit (local - peer ts): last, window minima */
    uint32_t rp_win_ts, rp_jit16;       /* window start; jitter x 16 */
    uint32_t rp_frm_ts;                 /* peer ts of the earliest fragment of the frame being completed */
    uint32_t rp_qsum, rp_qn, rp_qmax, rp_fsum, rp_fn, rp_fmax;  /* the current interval */
    uint32_t rp_next;                   /* next report */
    anl_delay_report rp_last;           /* the last interval, measured here */
    uint32_t rp_last_ts;
} stream_rpm;

/* the peer's delay reports, sender: allocated at the first one - a stream
 * that only receives has none */
typedef struct stream_rpp {
    anl_delay_report peer_rp;           /* the peer's latest report */
    uint32_t peer_rp_wire_ts;           /* newest report's peer clock; reject reordered / replayed reports */
    uint32_t peer_rp_ts;
} stream_rpp;

/* the state only a semi-reliable stream has (DESIGN 7) */
typedef struct stream_semi {
    int max_age_ms, max_bytes, rcv_deadline_ms;
    uint32_t frame_next;
    uint32_t key_bytes;     /* the last key frame given, bytes */
    uint32_t fwd_una, fwd_ts, fwd_xmit, fwd_peer_una, fwd_rto;
    uint32_t fwd_sent;      /* the una the last FWD carried */
    uint32_t frame_max;           /* the newest frame number seen (STT_FRAME_SEEN) */
    uint32_t last_delivered;      /* the last frame read; 0xffffffff before the first (stream_create) */
    uint32_t block_since;         /* STT_BLOCKED: since when the hole at rcv_nxt has held the queue */
    uint32_t rcv_skip_una;        /* latest local deadline skip, repeated with ACKs */
} stream_semi;

/* the FEC state of a stream (DESIGN 8): allocated when FEC is first turned
 * on (stream_apply_local) and kept until the stream goes - STC_FEC says
 * whether it is on. The encoder's arrays and the receive cache come with
 * their first use and go with their buffers (fec_release_tx / _rx, DESIGN 8.7).
 * tx_f: the sender's flags */
#define FCT_AUTO          0x01  /* fec_ratio follows the residual loss (DESIGN 8.5) */
#define FCT_RTT_AUTO      0x02  /* reserve FEC from open, gate new parity blocks by RTT */
#define FCT_GATE          0x04  /* RTT auto: parity for the stream's blocks (DESIGN 8.6) */
#define FCT_GATE_WAS      0x08  /* ... ever opened on hard loss (the first opening skips the hold) */
#define FCT_BLK_KEY       0x10  /* the open block has key-frame fragments */
#define FCT_PAUSED        0x40  /* anl_stream_fec_pause: no parity is collected or sent */
#define FCT_OUT_SMALL     0x20  /* the last block was small (k x Lmax <= FEC_SMALL_BLOCK): fec_ride */
/* rx_f: the receiver's */
#define FCR_IN_RETRY      0x01  /* fec_retry_pending runs (a rebuild it delivers comes back to it) */
/* fec_start_state: the audio startup allowance (fec_audio_startup) */
enum { FEC_START_NONE, FEC_START_ALLOW, FEC_START_SPENT };  /* not sent; running; permanently spent */

typedef struct stream_fec {
    fec_buf *fec_slot;                  /* sender: canonical encodings of the open block (FEC_K_MAX) */
    fec_buf *fec_out;                   /* sender: parities of the last block (FEC_M_MAX), FEC_GAP apart */
    fec_centry *cache;                  /* receiver: two blocks of received data (cache_n) */
    fec_pentry *pcache;                 /* receiver: two blocks of parities (pcache_n) */
    fec_rec *fec_rec;                   /* receiver: the last FEC_REC_RING rebuilds, allocated at the first one */
    int fec_ratio;                      /* parities per 100 data packets */
    uint32_t fec_deadline;              /* auto: a retransmission arriving within this (ms from
                                           enqueue) is fine, FEC is not needed for it; 0 = none */
    uint32_t fec_deadline_cfg;          /* ... as configured; latency_rtt raises fec_deadline above it */
    uint32_t latency_rtt;               /* fec_deadline follows N x min_rtt (0: off, fec_deadline_follow) */
    uint32_t fec_sent, fec_miss, fec_adj_ts;    /* auto: first transmissions, lost ones, last raise */
    uint32_t fec_start_ts;              /* first transmission, not the latest frame/block */
    uint32_t fec_gate_ts;               /* FCT_GATE's last switch (0: never) */
    uint32_t fec_frame_avg, fec_key_bytes;  /* average non-key frame, last key frame (bytes) */
    uint32_t fec_carry;                 /* ratio rounding carried to the next block, 1/100 parity */
    uint32_t fl_prov, fl_prov_win;      /* before the peer's first report: losses counted from ACK order
                                           (a rebuild, or reordering) and the estimate window they are in */
    uint32_t fec_base, fec_first_ts, fec_n, fec_blk_ms;  /* the open block; fec_blk_ms: it collects this long */
    uint32_t fec_out_base, fec_out_k, fec_out_m, fec_out_i, fec_out_ts;     /* the last block */
    uint32_t cache_n, pcache_n;         /* entries in cache / pcache (0: not allocated) */
    uint32_t par_rx_ts;                 /* receiver: the last parity arrived (| 1; 0: none) */
    uint32_t fec_rx_ts;                 /* receiver: the first data (| 1; 0: none yet) - the cache runs from it */
    uint32_t fec_rec_i;                 /* rebuilds recorded in fec_rec (fec_rec != NULL once it is not 0) */
    uint32_t fec_spurious;              /* receiver: rebuilds whose original arrived after all (reordering) */
    uint8_t tx_f, rx_f;                 /* FCT_*, FCR_* */
    uint8_t fec_start_state;            /* FEC_START_* */
} stream_fec;

/* the flag words of a stream: each flag is a bit (ST_ON / ST_SET / ST_CLR).
 * cfg: settings, fixed from open / accept on */
#define STC_STREAM        0x01  /* reliable byte stream (opt.stream) */
#define STC_FLUSH         0x02  /* flush inside the send calls (opt.flush_on_send) */
#define STC_STRICT        0x04  /* the default stream: strict priority over every other stream */
#define STC_REPORT        0x08  /* receiver: send delay reports (opt.report) */
#define STC_DROP_KEY      0x10  /* semi: after a dropped frame, refuse frames until a key frame (opt.drop_until_key) */
#define STC_RCV_DROP_KEY  0x20  /* semi: the receiver discards frames it cannot decode (opt.rcv_drop_until_key) */
#define STC_FEC           0x40  /* FEC is on (opt.fec; fc holds its state) */
/* out: control output pending */
#define STO_CTL           0x01  /* marked for the immediate control flush (flush_control) */
#define STO_ACK           0x02  /* an ACK is due */
#define STO_FRESH         0x04  /* data arrived since the last ACK: its ts_echo is an RTT sample */
#define STO_TELL          0x08  /* answer a window probe, or tell the opener we have the stream */
#define STO_FWD           0x10  /* semi: a FWD is outstanding (sm->fwd_*); only drop_frame sets it */
/* trk: what has been seen - each bit says its value holds */
#define STT_RACK          0x01  /* rack_ts / rack_hi: a datagram the peer is known to have */
#define STT_DROPPING      0x02  /* semi sender: frames are refused until a key frame */
#define STT_FRAME_SEEN    0x04  /* semi receiver: sm->frame_max holds a frame number */
#define STT_BLOCKED       0x08  /* semi receiver: a hole at rcv_nxt, the deadline clock (sm->block_since) runs */
#define STT_SKIP          0x10  /* semi receiver: repeat the RCV_SKIP marker (sm->rcv_skip_una) with ACKs */
#define STT_IN_FRAME      0x20  /* receiver: a frame is being completed (rpm->rp_frm_ts) */
#define STT_RP_NEW        0x40  /* receiver: the base transit starts again at the next datagram (another path) */
#define ST_ON(word, bits)   (((word) & (bits)) != 0)
#define ST_SET(word, bits)  ((word) = (uint8_t)((word) | (bits)))
#define ST_CLR(word, bits)  ((word) = (uint8_t)((word) & ~(bits)))
#define ST_PUT(word, bits, on)  ((on) ? ST_SET(word, bits) : ST_CLR(word, bits))

typedef struct anl_stream {
    anl_node lnode;         /* w->slist */
    uint8_t state;          /* ANL_STREAM_OPENING (nothing heard from the peer yet: the data carries
                               the parameters), ANL_STREAM_OPEN, ANL_STREAM_CLOSED */
    uint8_t mode;           /* ANL_RELIABLE, ANL_SEMI */
    uint8_t prio;           /* 0 .. ANL_MAX_PRIO - 1 */
    uint8_t cfg, out, trk;  /* flag words: STC_*, STO_*, STT_* */
    uint16_t rcv_off;       /* byte stream: bytes of the first rcv_queue segment the application has read */
    anl_t *w;
    void *user;
    stream_semi *sm;        /* ANL_SEMI streams only (stream_create); NULL on a reliable stream */
    stream_rpm *rpm;        /* receiver: the delay measurement, from the first data (rp_packet) */
    stream_rpp *rpp;        /* sender: the peer's delay reports, from the first one (handle_report) */
    stream_fec *fc;         /* FEC, from when it is first turned on (stream_apply_local); NULL: never on */
    int sid, tag;
    uint32_t sched_left;    /* remaining DATA quota this weighted round, across flushes */
    uint32_t snd_wnd, rcv_wnd, rmt_wnd;
    uint32_t snd_una, snd_nxt, rcv_nxt;
    uint32_t mss;

    anl_node snd_queue, snd_buf, rcv_buf, rcv_queue;
    uint32_t nsnd_que, nsnd_buf, nrcv_buf, nrcv_que;
    /* the cost of a large window (DESIGN 6.3): what the per-ACK and per-flush
       work needs without walking the whole of snd_buf */
    anl_node snd_time;      /* snd_buf by last transmission: RACK stops at the newest delivered */
    anl_node rcv_runs;      /* rcv_buf as runs of consecutive sn: SACK ranges, insertion */
    uint32_t nruns;         /* runs in rcv_runs, at most RUN_MAX + 1 (the one at rcv_nxt) */
    uint32_t nlost;         /* segments in snd_buf RACK marked lost, not resent yet */
    uint32_t rto_next;      /* no RTO is due before this (a lower bound; exact after a full walk) */

    uint32_t ack_ts;
    uint32_t ack_rep_ts;    /* receiver: repeat the last ACK then unless another goes out first (| 1; 0: none) */
    uint8_t dup_rep;        /* receiver: ACKs still to carry ACK_F_DUP */
    /* RACK (DESIGN 6.3): the newest datagram with data of this stream the peer
       is known to have - orders segments sent in the same millisecond */
    uint32_t rack_ts;       /* its send time (ts_echo) */
    uint32_t rack_hi;       /* highest sn the peer has reported + 1 */
    uint32_t probe_wait, ts_probe;

    /* open (ANL_STREAM_OPENING) */
    uint32_t open_ts, open_rto;

    uint32_t backlog_bytes;     /* payload bytes queued or in flight (max_bytes, stats) */

    /* stats */
    uint32_t retrans, frames_dropped, frames_skipped, fec_recovered;
    uint32_t frames_discarded;
    uint32_t frames_out, wait_out_ms;   /* frames whose first segment went out, their waits (stats) */
    uint32_t out_frame_ts;              /* when the frame going out now sent its first segment */
} anl_stream;

/* the flag words of a connection: each flag is a bit (ST_ON / ST_SET / ST_CLR).
 * in_f: what has been heard from the peer */
#define IN_F_PEER_TS      0x01  /* peer_ts / peer_ts_at, and the pn window (rx_pn_max), hold a datagram */
#define IN_F_RACK         0x02  /* rack_ts / rack_rtt: a datagram the peer is known to have */
#define IN_F_PRX          0x04  /* prx_*: a report from the peer counted */
#define IN_F_RTT_RESUME   0x08  /* resumed after an RTO without input: drain old ACK echoes */
/* out_f: the send path */
#define OUT_F_PACE_BLOCKED 0x01 /* pacing stopped the last flush */
#define OUT_F_DG_DATA     0x02  /* the datagram being built carries data */
#define OUT_F_DRY         0x04  /* the last flush left nothing waiting (flush_mark_app_limited) */
#define OUT_F_WAITING     0x08  /* the last flush left data waiting in a send queue */
/* bbr_f: the congestion control */
#define BBR_F_FULL_BW     0x01  /* STARTUP found the bandwidth plateau */
#define BBR_F_ROUND_NET   0x02  /* the current round had a sample that was not app-limited */
#define BBR_F_LAST_APP    0x04  /* the latest sample was app-limited */
#define BBR_F_BURST_DONE  0x08  /* the last app-limited burst's measurement is over */
#define BBR_F_QFLAT_PROBE 0x10  /* path: the current PROBE_RTT was asked for by qflat: its RTT becomes min_rtt */
#define BBR_F_RTT_PROBED  0x20  /* path: a PROBE_RTT has run since min_rtt last took a lower value */
#define BBR_F_PATH_NET    0x40  /* path: the filter has taken a sample the network limited (no small one) */
/* lt.f: the policer detection */
#define LT_F_QUEUE        0x01  /* a confirmed ceiling's previous probe interval had a queue signal */
#define LT_F_RETEST       0x02  /* the initial test was repeated at what it delivered (once) */
#define LT_F_FEED_WAIT    0x04  /* one extra interval for an underfed initial test */
#define LT_F_TAIL         0x08  /* probe tail, or first clean residual-loss check interval */
#define LT_BAD_APP        1     /* lt.bad */
#define LT_BAD_QUEUE      2
#define LT_F_SKIP         0x10  /* the pace just changed: the next round is the transition, not measured */
#define LT_F_RES_CHECKED  0x20  /* the current residual has already had a low-rate check */
#define LT_F_PRX          0x40  /* prx_b0 / prx_ms0 hold a report of this pace phase */
/* rate.f: the rate interface */
#define CS_F_SHORT        0x01  /* capacity short: the bottleneck is slower than the media - the path delivers
                                   well under what is sent, or frames expire unsent (DESIGN 8.6); no adaptive
                                   parity, not app-limited */
#define CS_F_BY_UNSENT    0x02  /* ... entered on expiring frames alone (the path delivered what was sent) */
#define CS_F_LOSS         0x04  /* ... the network shows it by loss (a sixteenth of the payload): app-limited
                                   marking is suppressed only then */
#define CS_F_PROBE        0x08  /* ... a state entered on expiry (or within 5 s of leaving it) with 3 calm steps:
                                   bw_lo released, PROBE_BW probes at once and UP goes on while the estimate grows */
#define RATE_F_REPORT     0x10  /* the receiver-report snapshot is initialized (not that report_rate is fresh) */
#define RATE_F_MEASURED   0x20  /* a step has seen the model measured (bbr_unmeasured false): the targets before were
                                   of app-limited samples only, the first measured step starts afresh (rate_update) */
#define RATE_F_KEPT       0x40  /* the target is another path's (path_switch), kept until STARTUP has found this
                                   one's rate from samples the network limited (BBR_F_PATH_NET, BBR_F_FULL_BW) */
#define RATE_F_BACK       0x80  /* a step has raised the target towards the one before a stall (rate_restore) */

/* lt.state: the policer detection (lt_policer) */
enum {
    LT_WATCH,           /* watching for a policer's signature */
    LT_TESTING,         /* an interval paced at lt.rate tests it */
    LT_POLICED,         /* policed at lt.rate */
    LT_PROBING          /* probing above lt.rate, step lt.k */
};
/* lt.from: what the test in LT_TESTING is for */
enum {
    LT_FROM_NONE,       /* no test yet */
    LT_FROM_INITIAL,    /* the initial confirmation of a suspected policer */
    LT_FROM_RETEST,     /* a capacity retest of a confirmed rate, or a probe that found the ceiling */
    LT_FROM_RESIDUAL    /* a residual-loss check at the confirmed rate */
};

enum { ANL_LIFE_NEW, ANL_LIFE_LIVE, ANL_LIFE_DEAD };    /* anl_t.life: before the first anl_update, running, dead */

struct anl_s {
    uint32_t conv;
    uint8_t role;
    uint8_t life;                       /* ANL_LIFE_NEW -> LIVE (the first anl_update) -> DEAD (mark_dead) */
    uint8_t in_f, out_f, bbr_f;         /* flag words: IN_F_*, OUT_F_*, BBR_F_* */
    uint8_t bbr_state;                  /* ANL_BBR_STARTUP .. ANL_BBR_PROBE_RTT */
    uint8_t probe_phase;                /* PROBE_BW: BBR_DOWN .. BBR_UP */
    uint8_t reo_mult;                   /* RACK reordering window = reo_mult * min_rtt / 16, 1 .. REO_MULT_MAX */
    uint8_t rx_data_since_ack;          /* data datagrams since our last ACK (flush_control at 2) */
    anl_keys keys;
    void *user;
    anl_output_fn output;

    uint32_t mtu, mss;
    uint32_t mtu_max;                   /* buffer size, receive limit */
    uint32_t dg_lim;                    /* the size limit of the datagram being built: mtu, raised by
                                           write_data_seg for a segment cut under a larger one */
    struct recovery { uint32_t rto_min; uint8_t fast_retrans, cc_ignore_loss; } rec, rec_dgram;
                                        /* loss recovery policy now / on the datagram carrier (anl_create's) */
    uint8_t pace_burst_auto;
    uint8_t carrier;                    /* ANL_CARRIER_* */
    int pad_max;
    int interval;
    anl_rng_fn rng;
    anl_malloc_fn malloc_fn;            /* the allocator (anl_config); NULL: malloc / free */
    anl_free_fn free_fn;
    void *alloc_user;
    uint32_t init_cwnd, dead_link, ts_window, keepalive_ms, idle_timeout_ms;
    int pace_rate_cfg;
    uint32_t start_cap;                 /* cfg.start_rate: pacing ceiling, raised by delivery (DESIGN 6.8); 0 = none */
    uint32_t pace_burst;

    int32_t rx_rttval, rx_srtt, rx_rto;
    int32_t rx_late;                    /* how much longer than rx_srtt datagrams repaired on the way take (late_ack; 0: none) */
    uint32_t rx_late_ts;                /* the last of them (| 1) */
    uint32_t ackprog_ts;                /* the last ACK that acknowledged data (| 1): the path still delivers (rto_queued_hold) */
    uint32_t path_ts;                   /* the last path switch (nz; 0: none, or long ago): echoes of datagrams sent before it
                                           are the old path's (echo_old_path) */
    uint32_t acked_sent_max;            /* the latest send time among the segments acknowledged so far
                                           (since ackprog_ts != 0) */
    uint32_t reo_inc_ts;                /* last reo_mult change: at most one per round trip */
    uint32_t reo_spur_ts;               /* last spurious RACK retransmission */
    uint32_t min_rtt, min_rtt_ts;       /* windowed minimum RTT (BBR_MIN_RTT_WIN) */
    uint8_t  min_rtt_kept;              /* an expiry kept it against a sample over twice it */
    uint8_t  q_rounds;                  /* rounds in a row whose every RTT sample stood behind a queue (bbr_standing_queue) */
    uint8_t  qsig_rounds;               /* loaded rounds in a row with bbr_queue_signal, each within the last's
                                           lifetime (rate_queue_lasting) */
    uint32_t qsig_ts, qsig_first;       /* ... the last one's end and the first one's (ts_mark) */
    uint32_t wake_ts;                   /* the last data sent after IDLE_GAP_MS without: the busy period's start (| 1; 0: none) */
    uint32_t data_tx_ts;                /* the last datagram with data (| 1; 0: none) */
    uint32_t rack_ts, rack_rtt;         /* RACK: newest datagram the peer is known to have (any stream; IN_F_RACK) */
    uint32_t cwnd;                      /* segments */
    uint32_t rx_net;                    /* receiver: data and parity bytes (seg_wire) arrived from the network,
                                           mod 2^32 - whatever became of them (REPORT rx_bytes, DESIGN 6.9) */
    uint32_t rx_hole_ts;                /* the last datagram that showed a hole in a stream here (| 1; 0: none):
                                           the peer may be about to open its FEC gate (fec_rx_wanted) */

    /* BBRv2 (DESIGN 6.8): delivery rate sampling, bandwidth / min_rtt model */
    uint64_t delivered;                 /* data bytes (wire estimate) acknowledged so far */
    uint64_t prx_bytes, prx_ms;         /* sender: what arrived at the peer by its reports, and over how
                                           much of its time (ms) - deltas of the newest reports */
    uint32_t prx_last, prx_ts, prx_at, prx_echo;  /* count, peer time, local arrival, echoed local time (IN_F_PRX) */
    uint64_t delivered_fec;             /* parity bytes counted with them (fec_share): rate samples only */
    uint32_t delivered_ts;              /* time of the last acknowledgement */
    uint32_t first_sent_ts;             /* send time of the packet starting the sampling interval */
    uint32_t sent_wire, first_sent_wire; /* wire bytes sent (data, retransmissions, parity; wraps) */
    uint32_t vq_bytes, vq_ts;           /* our own backlog at the bottleneck if it drains at the estimate (vq_ms) */
    uint32_t sent_par, first_sent_par;  /* ... of which parity (wraps) */
    uint64_t app_limited;               /* != 0: samples are app-limited until delivered passes it */
    uint64_t lost_bytes;                /* RACK-marked bytes (spurious marks undone); RTO losses counted at ACK */
    uint32_t inflight_segs;             /* segments in flight (exact at each flush) */
    uint32_t avg_seg;                   /* average wire size of a data segment, bytes */
    uint64_t next_round_delivered;
    uint64_t round_delivered0, round_lost0;
    uint32_t round_count;
    uint32_t bw_round[BBR_BW_ROUNDS];   /* max delivery rate per round, bytes/s */
    uint32_t btl_bw;                    /* bottleneck bandwidth: max over the last 10 rounds */
    uint32_t net_round;                 /* round of the last network-limited or queued sample (| 1); 0 = none */
    uint32_t net_sample_ts;             /* ... its time (| 1); 0 = none (stats.bw_estimate_age_ms) */
    uint32_t bw_lo;                     /* BBRv2 lower bound after congestive loss, until the next probe; 0 = none */
    struct {                            /* the last sample the filter took under 1/8 of btl_bw (diagnostics) */
        uint32_t n, bw, delivered, sent, inflight;
        int32_t send_el, ack_el, rtt;
    } low;
    uint32_t n_est_reset, n_est_trim, n_est_lo, n_est_policed, n_est_expire, n_est_measured, n_est_small, n_est_small_q;  /* what
                                           lowered the estimate, counted (stats est_*): filter restarts, trims,
                                           bw_lo cuts, policer verdicts, a filter advance that halved it;
                                           app-limited samples behind a queue taken as measuring the path;
                                           samples under the smallest window kept out of the filter */
    struct {                            /* ACK aggregation (bbr_update_aggregation, DESIGN 6.8) */
        uint64_t epoch_acked;           /* bytes acknowledged since epoch_ts */
        uint64_t last;                  /* delivered + delivered_fec at the previous ACK */
        uint32_t epoch_ts;              /* (| 1; 0: none) */
        uint32_t extra[2];              /* the largest excess over the model's rate, this and the last window */
        uint8_t idx, rounds;
    } agg;
    uint32_t bw_idx;                    /* filter slot of the current round */
    /* token-bucket policer detection (DESIGN 6.8): intervals of >= BBR_LT_ROUNDS rounds and 300 ms.
       Its own state, kept by lt_policer; the rest reads state and rate: bbr_bw (the confirmed
       rate), compute_pace_rate (the probing rate), and the rules a policer suspends (bbr_burst,
       the send-rate credit in bbr_on_ack, the capacity test in rate_update) */
    struct {
        uint8_t  state;                  /* LT_WATCH .. LT_PROBING */
        uint8_t  bad;                    /* the interval had app-limited (LT_BAD_APP) or queued
                                            (LT_BAD_QUEUE) rounds */
        uint8_t  f;                      /* LT_F_* */
        uint32_t ts, rounds, left, hold; /* hold: watch delay or failed capacity-retest cooldown */
        uint32_t sent0;                  /* sent_wire at the start of the interval */
        uint8_t  post_startup;              /* rounds after STARTUP in which heavy loss can trim stale bandwidth peaks */
        uint8_t  k;                      /* probing: the step above rate, pace = rate * (4 + k) / 4 */
        uint8_t  from;                   /* what the test is for: LT_FROM_* */
        uint8_t  res_low;                /* consecutive steady intervals below 7/8 of the residual */
        uint32_t span;                   /* policed intervals before the next probe (doubles while confirmed) */
        uint32_t res;                    /* residual (random) loss at rate, per mille, from the test */
        uint64_t infl0;                  /* inflight bytes at the start of the interval */
        uint64_t rd, lost;
        uint64_t prx_b0, prx_ms0;        /* recent report in this pace phase, or the first new eligible report (LT_F_PRX) */
        uint32_t pace_ts;               /* local time of the latest policer pace change */
        uint32_t rate, prev_rate, prev_loss, ref_loss;  /* prev_rate: prior watch/probe/drop sample; loss per mille */
        uint32_t save_btl;               /* initial test: btl_bw; retest: confirmed rate, restored on failure */
        uint32_t recover_rate;           /* ceiling before a verified fall; faster probes until recovered */
        uint32_t gap_ts;                /* input resumed after a gap longer than the RTO (| 1): no policer evidence for LT_GAP_MS */
    } lt;
    /* delivered-byte checkpoints spanning max(update interval, 10 ms)
       for bbr_window_bw, even when updates arrive every millisecond */
    uint32_t dw_ts[BBR_DW_SLOTS];
    uint64_t dw_bytes[BBR_DW_SLOTS];
    uint32_t dw_idx, dw_n;              /* newest slot; slots filled */
    uint32_t burst_id;                  /* the last app-limited burst (a key frame); its segments carry it */
    uint32_t burst_left;                /* segments of it not sent yet (queued when it opened); != 0: its
                                           segments are being sent. Its measurement over: BBR_F_BURST_DONE */
    uint32_t burst_t0, burst_t1;        /* first / last send of its segments */
    uint32_t burst_sw0, burst_sw1;      /* sent_wire before its first / after its last segment */
    uint32_t disp_ts, disp_bytes;       /* its first ACK (0: none yet); bytes acknowledged since */
    uint32_t disp_hi;                   /* sent_wire before the last of its segments acknowledged in the order sent (rs_sent) */
    uint32_t burst_rtt0;                /* the RTT at its first ACK (at least bbr_rtt) */
    uint32_t burst_bw;                  /* the rate the last measured burst went through at (ACK dispersion), bytes/s */
    uint32_t burst_cur;                 /* ... the current one so far (0: none), taken over by the next burst */
    uint32_t round_bw;                  /* largest sample of the current round (the slot keeps the
                                           peak of earlier rounds while app-limited rounds do not rotate) */
    uint32_t pacing_gain, cwnd_gain;    /* BBR_UNIT = 1.0 */
    uint32_t full_bw, full_bw_cnt;
    uint32_t phase_ts, phase_round;     /* start of the phase; REFILL: the round it ends */
    uint32_t probe_ts, probe_round;     /* the last probe ended: wall clock (+ 2..3 s), round */
    uint32_t up_bw, up_stall;           /* UP: btl_bw at the last 12.5% growth; rounds since */
    uint32_t probe_rtt_done_ts, probe_rtt_round;
    uint64_t inflight_hi;               /* BBRv2 loss bound on inflight, bytes; 0 = none */
    uint32_t loss_rate;                 /* smoothed per-round loss fraction, 1/256 */
    /* the path's propagation delay changing under a standing queue (bbr_path_rtt): told
       from a queue by how delivery moves with our cuts, or by a PROBE_RTT asked for */
    struct {
        uint32_t qfall;                     /* consecutive congestive rounds whose delivery rate fell with our cuts */
        uint32_t qflat, qflat_rtt;          /* consecutive loss-free rounds at gain <= 1 whose RTT stayed above min_rtt, and that RTT */
        uint32_t probed_rtt;                /* the lowest min_rtt a PROBE_RTT has seen, before or after it (0: none) */
        uint32_t qfall_rtt, qfall_rate;     /* ... the round min RTT and delivery rate of the last one counted */
    } path;
    uint32_t round_ts, last_round_rate; /* start of the round; delivery rate of the last round, bytes/s */
    uint32_t round_sent0;               /* sent_wire at the start of the round (its send rate: what the sender needed) */
    uint32_t clean_rounds;              /* rounds without congestive loss since inflight_hi was set */
    uint32_t rto_round, rto_inflight;   /* after an RTO: packet conservation for a round */
    int32_t last_rtt;                   /* latest RTT sample */
    uint32_t round_min_rtt;             /* smallest RTT sample of the current round (0: none yet) */
    uint32_t prev_round_min_rtt;        /* ... of the last completed round */
    uint32_t current, ts_flush;

    uint32_t peer_ts;                   /* the peer's ts, extended from 16 bits (DESIGN 4.2) */
    uint32_t peer_ts_at;                /* our time when peer_ts was taken */
    uint32_t echo_tx_ts;                /* the last CTRL_ECHO went out (| 1; 0: none) */
    uint32_t echo_rtt, echo_rtt_ts;     /* the lowest RTT a CTRL_ECHO gave within ECHO_RTT_WIN, and when */
    uint32_t ack_rx_ts;                 /* the last ACK segment arrived (| 1; 0: none) */
    uint32_t ack_echo_tx_ts;            /* the last ACK with a ts echo went out (| 1; 0: none) */
    uint32_t last_rx, last_tx;
    uint32_t sid_next;                  /* our next sid (client 2,4,6.. server 1,3,5..): none is used twice */

    int64_t pace_tokens;
    uint32_t pace_last, pace_rate;

    uint32_t rcv_bytes;
    uint32_t rx_walk;                   /* run lookup steps left for the datagram being parsed */

    uint32_t nstab;                     /* streams that hold a sid (sput, not closed) */
    uint32_t nhandle;                   /* streams in slist: nstab plus the closed ones the application has
                                           not released; at most ANL_MAX_STREAMS (DESIGN 6.1) */
    anl_node slist;                     /* every stream struct */
    anl_accept_fn accept_cb;
    anl_rate_fn rate_cb;
    anl_report_fn report_cb;
    uint64_t tx_payload;                /* first-transmission payload bytes (target_rate) */
    uint32_t fl_sent, fl_lost;          /* FEC streams: first transmissions, lost ones (repaired
                                           by the peer's FEC or not) in the current window */
    uint32_t fl_win;                    /* windows closed so far */
    uint32_t fec_loss;                  /* raw loss of the connection before FEC, 1/65536 (DESIGN 8.5) */
    int fec_loss_valid;                 /* windows fec_loss has had, up to FEC_LOSS_WARM (0: none yet) */
    uint32_t fec_loss_ts;               /* the last loss with hard evidence (| 1; 0: none yet): a confirmed retry,
                                           RTO, expiry or reported rebuild - not "acknowledged after a higher sn",
                                           which reordering does too (DESIGN 8.6) */
    int64_t par_tokens;                 /* parity budget (DESIGN 8.6), bytes */
    uint32_t par_rate, par_ts;          /* its rate (PAR_RATE_NONE: no estimate yet), last refill */
    /* the rate interface (DESIGN 6.10): target_rate for the application and the
       capacity-short state, stepped by rate_update every RATE_STEP_MS from the
       payload accounting below; read elsewhere as capacity_short, target,
       par_queue_ts and the smoothed averages */
    struct {
        uint32_t par_queue_ts;              /* recent queue evidence: limit RTT-auto parity bursts */
        uint32_t pay_avg, dlv_avg;          /* ... payload sent / delivered, bytes/s, smoothed over rate steps */
        uint32_t pay_hist[8];               /* pay_avg before each of the last steps (rate_pay_sent) */
        uint32_t n_step, n_why[ANL_RATE_WHYS];  /* steps so far; with each ANL_RATE_* bit (stats) */
        uint32_t pre_cut, pre_cut_ts;       /* the target before a stall's first cut, when (0: none) */
        uint32_t q_dlv, q_old, q_prev, q_ts; /* payload a queue of ours was delivered at, bytes/s: the most in this half second and
                                               the one before, the last step's (0: no queue), the half second's start (0: none;
                                               rate_queue_dlv) */
        uint32_t drain_ts, drain_rtt;       /* a queue cut's round trip: since when (ts_mark; 0: none), how long, ms (rate_drained) */
        uint8_t pre_dlv;                    /* pre_cut is that delivery, no target from before (rate_restore) */
        uint32_t restore_ts;                /* the last return to it (ts_mark) */
        uint32_t step_ts;                   /* the last step up towards it, a target from before the stall (rate_stepping) */
        uint32_t kept;                      /* the target the path started with (RATE_F_KEPT) */
        uint32_t ceil, ceil_ts, ceil_ms;    /* the ceiling a cap left (payload bytes/s), since when (ts_mark), for how long (rate_cap) */
        uint32_t silent_ts, back_ts;        /* nothing acknowledged with segments in flight since; the path back since (rate_gone) */
        uint32_t out_ts;                    /* ... back into the capacity-short state its silence left (0: not, or over) */
        uint32_t silent;                    /* what the application is told while the path is gone and silent: the floor (0: the target) */
        uint8_t backlog;                    /* data has waited in a send queue since the last step boundary (rate_backlog) */
        uint8_t short_steps;                /* steps in a row with delivery short, the application not idle (rate_evidence) */
        uint8_t lossy_steps;                /* ... with over a quarter lost */
        anl_rate_drop drops[ANL_RATE_DROPS]; /* the last steps that set the target under 3/4 of the one before */
        uint32_t n_drops;
        uint32_t queue_ms;                  /* srtt above its minimum at the last step */
        uint32_t off_avg, unsent_avg;       /* ... semi-reliable payload offered / of it expired unsent, bytes/s */
        uint32_t steps;                /* rate_update steps so far (the averages need a few) */
        uint32_t cs_retry;                 /* steps without queueing before a recovery probe */
        uint32_t cs_recover;               /* successful probe: observation deadline (| 1), 0 otherwise */
        uint32_t cs_test_ts, cs_test_dlv;   /* bounded probe: start time and prior delivered payload rate */
        uint32_t cs_cnt, cs_clear, cs_ts;   /* consecutive short steps / clear-window ms; last change or failed recovery probe (| 1) */
        uint64_t cs_sent, cs_delivered, cs_unsent; /* clear-window payload totals, scaled by 1000 */
        uint32_t cs_calm;                   /* consecutive steps without CS_F_LOSS: 5 of them end a state entered on expiry alone */
        uint32_t exp_last, exp_prev;        /* the last two expiry events (steps with unsent frames expired, >= 1 s apart; | 1) */
        uint32_t par0;                 /* sent_par at the last rate_update */
        uint64_t tx_unsent, unsent0;   /* semi-reliable payload dropped before its first send (max_age) */
        uint64_t delivered_pay, dpay0; /* payload bytes acknowledged (repaired ones included) */
        uint64_t purged_unsent;             /* purge_frame: payload bytes taken out of snd_queue, ever */
        uint64_t payload0, wire0, deliv0, lost0;
        uint32_t lost_avg, wire_avg;        /* wire bytes declared lost / acknowledged, bytes/s, smoothed over rate steps (rate_lossy) */
        uint32_t ts, share;       /* payload share of the wire bytes, 1/256 */
        uint32_t target, told;    /* target_rate; the value last given to rate_cb */
        uint32_t path, evid_ts;   /* path_rate; the last step a queue's cut or a cap set (rate_path) */
        uint32_t rtt_min, rtt_old, rtt_ts;  /* min srtt over 15..30 s (two windows) */
        uint8_t f;                          /* CS_F_*, RATE_F_* */
        uint64_t report_bytes, report_ms; /* receiver-report snapshot: includes data retired before its ACK */
        uint32_t report_ts, report_wire, report_rate, report_at; /* local time / sent_wire at snapshot; wire rate and its sample time */
    } rate;
    anl_stream *dflt;                   /* default stream, sid 0 */
    uint32_t *rstq;                     /* pending RSTs for sids without any state, distinct (RSTQ_MAX;
                                           allocated at the first one, freed by the flush that sends them; nrstq) */
    /* sids with a life past their stream (DESIGN 6.1): closed here, CLOSE
       until the peer's RST (closing: the place still counts against our
       opens); or the peer's, whose stream went, kept out of use a while
       (a late first segment of it gets RST, not a new stream) */
    struct sid_rec { uint32_t sid, ts, rto, xmit; int closing; } *srec;   /* ts: next CLOSE / end of the hold;
                                           srec_cap slots, grown up to SREC_MAX, freed when empty */
    uint32_t nsrec, srec_cap;

    /* datagram builder (mtu bytes); between flushes, anl_input decrypts into it */
    char *buf;
    uint32_t ptr;
    int nrstq;                          /* RSTs in rstq */
    char *scratch;      /* mtu bytes: SACK range bytes (write_ack_segs) and a parity body (fec_write_parity)
                           while flushing, a rebuilt packet (fec_block_decode) while parsing - never two at once */
    int64_t flush_budget;

    /* PRNG */
    uint8_t prng_key[32], prng_nonce[12], prng_buf[64];
    uint32_t prng_ctr;
    int prng_pos;

    /* stats */
    uint32_t retrans_total;
    uint32_t rto_spurious;              /* RTO resends the peer had already (ACK_F_DUP): stats */
    uint64_t tx_dg, rx_dg, rx_auth_fail, rx_stale, rx_replay;
    uint32_t tx_pn;                     /* the next datagram's pn (DESIGN 4.3) */
    uint32_t rx_pn_max;                 /* the largest pn authenticated and taken, and the PN_WIN below it (IN_F_PEER_TS) */
    uint8_t rx_pn_seen[PN_WIN / 8];
};

/* the connection's allocator (anl_config.malloc_fn / free_fn), malloc / free
 * without one; free_fn never sees NULL */
static void *anl_malloc(const anl_t *w, size_t n)
{
    return w->malloc_fn ? w->malloc_fn(w->alloc_user, n) : malloc(n);
}

static void *anl_zalloc(const anl_t *w, size_t n)
{
    void *p = anl_malloc(w, n);
    if (p != NULL) memset(p, 0, n);
    return p;
}

static void anl_free(const anl_t *w, void *p)
{
    if (p == NULL) return;
    if (w->free_fn) w->free_fn(w->alloc_user, p); else free(p);
}

/* a < num/den of b, a > num/den of b: thresholds on rates and counts, in 64 bits */
static int below(uint64_t a, uint64_t b, uint32_t num, uint32_t den) { return a * den < b * num; }
static int above(uint64_t a, uint64_t b, uint32_t num, uint32_t den) { return a * den > b * num; }

/* moving average: avg moves 1/div of the way to x */
static uint32_t ewma(uint32_t avg, uint32_t x, int div) { return (uint32_t)((int64_t)avg + ((int64_t)x - (int64_t)avg) / div); }

/* Event times kept as "0 = never": the clock read made odd, so it is never 0 */
static uint32_t ts_mark(const anl_t *w) { return w->current | 1; }
/* a time made non-zero, exact where it is not 0 (ts_mark: a ms early half the time) */
static uint32_t nz(uint32_t t) { return t ? t : 1; }
/* a ts_mark less than ms ago */
static int ts_within(const anl_t *w, uint32_t ts, int32_t ms) { return ts != 0 && tdiff(w->current, ts) < ms; }

/* the smoothed RTT, RTO_DEF before the first sample */
static uint32_t srtt_or_def(const anl_t *w) { return w->rx_srtt > 0 ? (uint32_t)w->rx_srtt : RTO_DEF; }

/* from a send to its ACK's arrival, beyond the round trip: the peer's ACK
 * delay and our flush (an update interval each) and the jitter */
static uint32_t ack_jitter_ms(const anl_t *w) { return 2u * (uint32_t)w->interval + 4u * (uint32_t)w->rx_rttval; }

/* the send window (ours and the peer's) has room for the next segment */
static int wnd_open(const anl_stream *st)
{
    return tdiff(st->snd_nxt, st->snd_una + umin32(st->snd_wnd, st->rmt_wnd)) < 0;
}

static anl_seg *seg_new(const anl_t *w, uint32_t len)
{
    anl_seg *s = (anl_seg *)anl_malloc(w, sizeof(anl_seg) + len);
    if (s == NULL) return NULL;
    memset(s, 0, sizeof(anl_seg));
    s->len = len;
    return s;
}

static void seg_free(const anl_t *w, anl_seg *s) { anl_free(w, s); }

static anl_seg *qfirst_seg(anl_node *head)
{
    return QEMPTY(head) ? NULL : QENTRY(head->next, anl_seg, node);
}

static anl_seg *qlast_seg(anl_node *head)
{
    return QEMPTY(head) ? NULL : QENTRY(head->prev, anl_seg, node);
}

static void free_seg_list(const anl_t *w, anl_node *head)
{
    while (!QEMPTY(head)) {
        anl_seg *s = qfirst_seg(head);
        qdel(&s->node);
        seg_free(w, s);
    }
}

/*--------------------------------------------------------------------
 * stream table
 *-------------------------------------------------------------------*/
#define STREAM_OF(n) QENTRY(n, anl_stream, lnode)
/* iterate w->slist (nothing unlinks a stream inside the body: only the
   application's close and anl_release do, and callbacks may not call anl_*) */
#define FOR_EACH_STREAM(w, st, n, nx) \
    for ((n) = (w)->slist.next; (n) != &(w)->slist && ((st) = STREAM_OF(n), (nx) = (n)->next, 1); (n) = (nx))
/* stream table: a stream is in slist from sput on and holds its sid until
   stream_free_ex closes it; slist also has the closed ones the application
   has not let go of yet. So a scan of slist for a stream not closed is the
   lookup. At most ANL_MAX_STREAMS are in slist, closed ones included: a
   closed handle still holds what arrived before the close, and a peer that
   opens and closes streams the application never looks at must not grow
   slist for good */
static anl_stream *sget(const anl_t *w, int sid)
{
    const anl_node *n;
    for (n = w->slist.next; n != &w->slist; n = n->next) {
        anl_stream *st = STREAM_OF(n);
        if (st->state != ANL_STREAM_CLOSED && st->sid == sid) return st;
    }
    return NULL;
}

/* slist is in scheduling order: the default stream (strict), then by
 * priority, streams of one priority in the order they were opened - one
 * pass over it is a flush's priority order (DESIGN 6.4) */
static int slist_key(const anl_stream *st) { return ST_ON(st->cfg, STC_STRICT) ? -1 : st->prio; }

static void slist_place(anl_t *w, anl_stream *st)
{
    anl_node *pos;
    if (st->lnode.next) qdel(&st->lnode);
    for (pos = w->slist.next; pos != &w->slist && slist_key(STREAM_OF(pos)) <= slist_key(st); pos = pos->next) ;
    qadd_after(&st->lnode, pos->prev);
}

static int sput(anl_t *w, anl_stream *st)
{
    if (w->nhandle == ANL_MAX_STREAMS) return ANL_EBUSY;
    w->nstab++;
    w->nhandle++;
    slist_place(w, st);
    return 0;
}

/* sids (DESIGN 6.1): client even from 2, server odd from 1, each the next
 * one up - no sid is used twice on a connection */
static uint32_t sid_first(int role) { return role == ANL_ROLE_CLIENT ? 2u : 1u; }
static int sid_ours(const anl_t *w, int sid) { return sid > 0 && ((uint32_t)sid & 1) == (sid_first(w->role) & 1); }

typedef struct sid_rec sid_rec;

static sid_rec *srec_find(const anl_t *w, int sid)
{
    uint32_t i;
    for (i = 0; i < w->nsrec; i++)
        if (w->srec[i].sid == (uint32_t)sid) return (sid_rec *)&w->srec[i];
    return NULL;
}

static void srec_drop(anl_t *w, sid_rec *r) { *r = w->srec[--w->nsrec]; }

/* the record of sid, made if there is none. A full table lets a hold go
 * (the one ending first), else gives up on the close sent most often: the
 * peer may keep its end for good, the sid is not used again anyway. The
 * table grows to SREC_MAX; NULL only when it is empty and cannot be made */
static sid_rec *srec_get(anl_t *w, int sid)
{
    sid_rec *r = srec_find(w, sid);
    if (r != NULL) return r;
    if (w->nsrec == w->srec_cap && w->srec_cap < SREC_MAX) {
        uint32_t cap = w->srec_cap ? 2 * w->srec_cap : SREC_INIT;
        sid_rec *t = (sid_rec *)anl_malloc(w, cap * sizeof(sid_rec));
        if (t != NULL) {
            if (w->nsrec) memcpy(t, w->srec, w->nsrec * sizeof(sid_rec));
            anl_free(w, w->srec);
            w->srec = t;
            w->srec_cap = cap;
        } else if (w->nsrec == 0) return NULL;          /* out of memory, nothing to make room from */
    }
    if (w->nsrec == w->srec_cap) {
        uint32_t i;
        sid_rec *old = &w->srec[0];
        for (i = 1; i < w->nsrec; i++) {
            sid_rec *c = &w->srec[i];
            if (c->closing != old->closing) { if (!c->closing) old = c; }
            else if (c->closing ? c->xmit > old->xmit : tdiff(c->ts, old->ts) < 0) old = c;
        }
        srec_drop(w, old);
    }
    r = &w->srec[w->nsrec++];
    memset(r, 0, sizeof(*r));
    r->sid = (uint32_t)sid;
    return r;
}

/* the hold: a late datagram the ts window lets through must find it (DESIGN 6.1) */
static uint32_t sid_hold_ms(const anl_t *w) { return umax32(SID_HOLD_MS, w->ts_window + SID_HOLD_MARGIN); }

/* a stream of the peer's went (or its sid is refused): the sid rests, from
 * now; a close of ours of it rests once the peer has answered */
static void sid_hold(anl_t *w, int sid)
{
    sid_rec *r;
    if (sid <= 0 || sid_ours(w, sid)) return;          /* ours are never used again: nothing to keep out */
    r = srec_get(w, sid);
    if (r == NULL || r->closing) return;
    r->ts = w->current + sid_hold_ms(w);
}

/* closed here: CLOSE at the next flush, then with backoff until the peer's RST */
static void sid_closing(anl_t *w, int sid)
{
    sid_rec *r = srec_get(w, sid);
    if (r == NULL) return;          /* out of memory: no CLOSE; the peer's next DATA gets RST */
    r->closing = 1;
    r->ts = w->current;
    r->rto = r->xmit = 0;
}

/* the peer has dropped its end (its RST, or a CLOSE of its own) */
static void sid_close_done(anl_t *w, int sid)
{
    sid_rec *r = srec_find(w, sid);
    if (r == NULL || !r->closing) return;
    r->closing = 0;
    if (sid_ours(w, sid)) srec_drop(w, r);
    else r->ts = w->current + sid_hold_ms(w);
}

static uint32_t sid_closing_count(const anl_t *w)
{
    uint32_t i, n = 0;
    for (i = 0; i < w->nsrec; i++) n += w->srec[i].closing != 0;
    return n;
}

static uint32_t sid_bytes(int sid)
{
    uint32_t hi = (uint32_t)sid >> SID_LO_BITS;
    return hi ? 1u + (uint32_t)varint_size(hi) : 1u;
}

/* a stream's payload per segment: the connection's, less the sid extension */
static uint32_t stream_mss_for(uint32_t mss, int sid) { return mss + 1 - sid_bytes(sid); }
/* the connection's payload per segment at an mtu */
static uint32_t mtu_mss(uint32_t mtu) { return mtu - ANL_OVERHEAD - DATA_HDR_MAX; }
static uint32_t stream_mss(const anl_t *w, int sid) { return stream_mss_for(w->mss, sid); }
/* the most data a datagram from the peer can carry: its mtu may exceed ours, up to mtu_max */
static uint32_t rx_payload_max(const anl_t *w) { return w->mtu_max - ANL_OVERHEAD; }

/* wire size of a CTRL segment with a body of blen bytes */
static uint32_t ctrl_seg_size(int sid, uint32_t blen)
{
    return sid_bytes(sid) + 1 + (uint32_t)varint_size(blen) + blen;
}

/* schedule control output (ACK / OPEN / probe) for the next flush_control */
static void ctl_mark(anl_stream *st) { ST_SET(st->out, STO_CTL); }

static char *enc_sid(char *p, int type, int sid)
{
    uint32_t hi = (uint32_t)sid >> SID_LO_BITS;
    p = enc8(p, (uint8_t)((type << 6) | (hi ? SID_F : 0) | (sid & SID_LO_MASK)));
    return hi ? enc_varint(p, hi) : p;
}

/* stream parameters chosen by the opener (DESIGN 5.2 / 6.1) */
static char *enc_open_body(char *p, const anl_stream *st)
{
    p = enc8(p, (uint8_t)((st->mode == ANL_SEMI ? OB_SEMI : 0) | (ST_ON(st->cfg, STC_STREAM) ? OB_STREAM : 0)));
    p = enc16(p, (uint16_t)st->rcv_wnd);
    return enc16(p, (uint16_t)st->tag);
}

typedef struct open_info {
    int mode, stream, tag;
    uint32_t rcv_wnd;
} open_info;

static void dec_open_body(const char **p, open_info *oi)
{
    uint8_t ob = dec8(p);
    oi->mode = (ob & OB_SEMI) ? ANL_SEMI : ANL_RELIABLE;
    oi->stream = oi->mode == ANL_RELIABLE && (ob & OB_STREAM);
    oi->rcv_wnd = dec16(p);
    oi->tag = dec16(p);
}

/* DATA's first byte - F_OPEN | F_HAS_FRAME | F_KEY | frg, where F_FRG_MASK
 * means the rest of frg follows in a varint - with that extension; the
 * canonical encoding for FEC starts the same way (DESIGN 5.2, 8.3) */
static uint32_t b1_size(uint32_t frg) { return frg >= F_FRG_MASK ? 1u + (uint32_t)varint_size(frg - F_FRG_MASK) : 1u; }

static char *enc_b1(char *p, uint8_t flags, uint32_t frg)
{
    p = enc8(p, (uint8_t)(flags | (frg >= F_FRG_MASK ? F_FRG_MASK : frg)));
    return frg >= F_FRG_MASK ? enc_varint(p, frg - F_FRG_MASK) : p;
}

/* at least one byte at *p; -1 if the extension is cut off, or frg is a
 * window or more - garbage (ANL_ETOOBIG at the sender), whose canonical
 * encoding would overrun the FEC receive cache slot (HISTORY 2) */
static int dec_b1(const char **p, const char *end, uint8_t *b1, uint32_t *frg)
{
    uint32_t ext;
    *b1 = dec8(p);
    *frg = *b1 & F_FRG_MASK;
    if (*frg != F_FRG_MASK) return 0;
    if (dec_varint(p, end, &ext) < 0) return -1;
    *frg += ext;
    return *frg < ANL_MAX_WND ? 0 : -1;
}

/* wire size of a DATA segment of st */
static uint32_t data_seg_size(const anl_stream *st, const anl_seg *seg)
{
    uint32_t n = sid_bytes(st->sid) + b1_size(seg->frg) + 3 + (uint32_t)varint_size(seg->len) + seg->len;
    if (seg->flags & F_HAS_FRAME) n += 2;
    if (st->state == ANL_STREAM_OPENING) n += OPEN_BODY;
    return n;
}

/* data bytes a segment puts on the wire, as BBR counts them */
static uint32_t seg_wire(const anl_seg *s) { return s->len + SEG_WIRE_OVH; }

/* canonical encoding for FEC (DESIGN 8.3) */
static uint32_t canon_build(uint8_t *out, uint32_t frg, uint8_t flags, uint16_t frame16,
                            const char *data, uint32_t len)
{
    char *p = enc_b1((char *)out, (uint8_t)(flags & (F_HAS_FRAME | F_KEY)), frg);
    if (flags & F_HAS_FRAME) p = enc16(p, frame16);
    p = enc16(p, (uint16_t)len);
    memcpy(p, data, len);
    return (uint32_t)(p - (char *)out) + len;
}

/* Optional diagnostic hook for the first transition to a dead connection.
 * Timestamps for control-only failures are zero; enqueued is not first sent. */
static void mark_dead(anl_t *w, const char *reason, int sid, uint32_t sn,
                      uint32_t xmit, uint32_t enqueued, uint32_t last_sent)
{
    if (w->life != ANL_LIFE_DEAD) ANL_TRACE(dead, w, reason, sid, sn, xmit, enqueued, last_sent);
    (void)reason; (void)sid; (void)sn; (void)xmit; (void)enqueued; (void)last_sent;
    w->life = ANL_LIFE_DEAD;
}

/*--------------------------------------------------------------------
 * PRNG (DESIGN 3.5)
 *-------------------------------------------------------------------*/
static void prng_init(anl_t *w, const uint8_t seed[16])
{
    uintptr_t a = (uintptr_t)w;
    uint32_t i;
    memcpy(w->prng_key, seed, 16);
    memcpy(w->prng_key + 16, seed, 16);
    memset(w->prng_nonce, 0, 12);
    for (i = 0; i < sizeof(a) && i < 8; i++) w->prng_nonce[i] = (uint8_t)(a >> (8 * i));
    w->prng_nonce[8] ^= (uint8_t)w->conv;
    w->prng_nonce[9] ^= (uint8_t)(w->conv >> 8);
    w->prng_nonce[10] ^= (uint8_t)(w->conv >> 16);
    w->prng_nonce[11] ^= (uint8_t)(w->conv >> 24);
    w->prng_ctr = 0;
    w->prng_pos = 64;
}

static void prng_mix(anl_t *w, uint32_t v)
{
    w->prng_nonce[4] ^= (uint8_t)v;
    w->prng_nonce[5] ^= (uint8_t)(v >> 8);
    w->prng_nonce[6] ^= (uint8_t)(v >> 16);
    w->prng_nonce[7] ^= (uint8_t)(v >> 24);
    w->prng_pos = 64;
}

static void prng_bytes(anl_t *w, uint8_t *out, size_t n)
{
    if (w->rng) { w->rng(w->user, out, n); return; }
    while (n > 0) {
        size_t take;
        if (w->prng_pos >= 64) {
            chacha20_block(w->prng_key, w->prng_ctr++, w->prng_nonce, w->prng_buf);
            w->prng_pos = 0;
        }
        take = 64 - (size_t)w->prng_pos;
        if (take > n) take = n;
        memcpy(out, w->prng_buf + w->prng_pos, take);
        w->prng_pos += (int)take;
        out += take;
        n -= take;
    }
}

/*=====================================================================
 * 4. datagram builder
 *====================================================================*/

static void dg_begin(anl_t *w)
{
    w->ptr = ANL_OVERHEAD;
    w->dg_lim = w->mtu;
    ST_CLR(w->out_f, OUT_F_DG_DATA);
}

static uint32_t dg_room(const anl_t *w) { return w->dg_lim - w->ptr; }

/* CTRL_ECHO (DESIGN 5.5): a peer that only receives - it sends ACKs, which
 * nobody acknowledges - has no RTT sample, and its receiver deadline cannot
 * tell a hole a retransmission will still fill from one it will not
 * (rcv_hole_hopeless). Like SRT's ACKACK: send back the ts of its latest
 * datagram and how long it waited here, at most every ECHO_MS, while our
 * own ACKs (which echo its data) do not already give it samples. Rides at
 * the end of a datagram that carries data and has room for it, never alone
 * (alone, ~10 more datagrams a second changed the sending) */
static void write_ctrl_seg(anl_t *w, int sid, uint8_t subtype, const uint8_t *body, uint32_t blen);
static void echo_ride(anl_t *w)
{
    char body[ECHO_BODY], *p = body;
    uint32_t hold;
    if (!ST_ON(w->out_f, OUT_F_DG_DATA) || dg_room(w) < ctrl_seg_size(0, ECHO_BODY)) return;
    /* only for a peer that acknowledges our data (an echo never asks for
       one: two peers would echo each other for ever) */
    if (!ST_ON(w->in_f, IN_F_PEER_TS) || !w->ack_rx_ts || (w->echo_tx_ts && tdiff(w->ack_rx_ts, w->echo_tx_ts) <= 0)) return;
    if (ts_within(w, w->ack_echo_tx_ts, ECHO_MS)) return;
    if (ts_within(w, w->echo_tx_ts, ECHO_MS)) return;
    hold = (uint32_t)tdiff(w->current, w->peer_ts_at);
    if (hold > 0xff) return;                        /* stale: wait for a fresh datagram */
    p = enc16(p, (uint16_t)w->peer_ts);
    (void)enc8(p, (uint8_t)hold);
    write_ctrl_seg(w, 0, CTRL_ECHO, (const uint8_t *)body, sizeof(body));
    w->echo_tx_ts = ts_mark(w);
}

static void dg_output(anl_t *w, int force_pad)
{
    uint8_t flg = (uint8_t)(ANL_VERSION << 6);
    uint32_t room;
    char *p;

    if (w->output == NULL) { dg_begin(w); return; }
    echo_ride(w);

    /* random padding of datagrams without data (DESIGN 3.5): an ACK's length is
       otherwise a fixed fingerprint, a data datagram's length is the media's */
    room = dg_room(w);
    if (((w->pad_max > 0 && !ST_ON(w->out_f, OUT_F_DG_DATA)) || force_pad) && room >= 1) {
        uint8_t r;
        uint32_t pm = w->pad_max > 0 ? (uint32_t)w->pad_max : KEEPALIVE_PAD;
        uint32_t n;
        prng_bytes(w, &r, 1);
        n = 1 + (r % pm);
        if (n > room) n = room;
        if (n > 1) prng_bytes(w, (uint8_t *)w->buf + w->ptr, n - 1);
        w->buf[w->ptr + n - 1] = (char)(uint8_t)n;
        w->ptr += n;
        flg |= FLG_PAD;
    }

    p = w->buf + ANL_TAG_SIZE;
    p = enc32(p, w->conv);
    p = enc8(p, flg);
    p = enc16(p, (uint16_t)w->current);
    (void)enc32(p, w->tx_pn++);             /* every datagram its own, retransmissions too (DESIGN 4.3) */

    siv_seal(&w->keys, w->role, (uint8_t *)w->buf, w->ptr - ANL_TAG_SIZE);
    w->output(w->buf, (int)w->ptr, w, w->user);
    if (ST_ON(w->out_f, OUT_F_DG_DATA)) {
        /* ACKs and reports between still frames do not keep a radio awake
           (a still screen: one data datagram a second, two others) */
        if (w->data_tx_ts == 0 || tdiff(w->current, w->data_tx_ts) >= IDLE_GAP_MS) w->wake_ts = ts_mark(w);
        w->data_tx_ts = ts_mark(w);
    }
    w->tx_dg++;
    w->last_tx = w->current;
    ANL_TRACE(tx_output, w, w->ptr, ST_ON(w->out_f, OUT_F_DG_DATA));
    /* paced at a start_rate hint, the hint is the path's rate: the IP/UDP
       header counts too, or datagrams without the padding they used to carry
       overran the bottleneck */
    if (ST_ON(w->out_f, OUT_F_DG_DATA)) w->pace_tokens -= (int64_t)w->ptr + (w->start_cap != 0 ? START_IPUDP : 0);
    dg_begin(w);
}

/* flush the current datagram if it carries anything */
static void dg_seal(anl_t *w)
{
    if (w->ptr > (uint32_t)ANL_OVERHEAD) dg_output(w, 0);
}

static void dg_need(anl_t *w, uint32_t size)
{
    if (dg_room(w) < size) dg_seal(w);
}

static char *dg_ptr(anl_t *w) { return w->buf + w->ptr; }

static void dg_commit(anl_t *w, uint32_t size, int is_data)
{
    w->ptr += size;
    if (is_data) ST_SET(w->out_f, OUT_F_DG_DATA);
    ANL_TRACE(seg_commit, w, size, is_data);
}

/* DATA segment; carries the stream parameters until the peer has been heard (DESIGN 5.2) */
static void write_data_seg(anl_t *w, const anl_stream *st, const anl_seg *seg)
{
    uint32_t size = data_seg_size(st, seg);
    char *p;

    dg_need(w, size);
    /* cut under a larger mtu (anl_set_option): alone in the datagram, which
       takes the size it needs (dg_begin ends it) */
    if (dg_room(w) < size) w->dg_lim = w->ptr + size;
    p = dg_ptr(w);
    p = enc_sid(p, SEG_DATA, st->sid);
    p = enc_b1(p, (uint8_t)((st->state == ANL_STREAM_OPENING ? F_OPEN : 0) | (seg->flags & (F_HAS_FRAME | F_KEY))), seg->frg);
    p = enc24(p, seg->sn & SN_MASK);
    if (seg->flags & F_HAS_FRAME) p = enc16(p, (uint16_t)seg->frame_no);
    if (st->state == ANL_STREAM_OPENING) p = enc_open_body(p, st);
    p = enc_varint(p, seg->len);
    memcpy(p, seg->data, seg->len);
    dg_commit(w, size, 1);
    ANL_TRACE(data_seg, w, st, seg, size, seg->xmit == 0);
}

static void write_fwd_seg(anl_t *w, const anl_stream *st, uint32_t new_una)
{
    uint32_t size = sid_bytes(st->sid) + 3;
    char *p;
    dg_need(w, size);
    p = dg_ptr(w);
    p = enc_sid(p, SEG_FWD, st->sid);
    (void)enc24(p, new_una & SN_MASK);
    dg_commit(w, size, 0);
}

/* a CTRL segment is written in two steps: the header, which returns where the
   body of blen bytes goes, and the commit once the body is in */
static char *ctrl_seg_begin(anl_t *w, int sid, uint8_t subtype, uint32_t blen)
{
    char *p;
    dg_need(w, ctrl_seg_size(sid, blen));
    p = dg_ptr(w);
    p = enc_sid(p, SEG_CTRL, sid);
    p = enc8(p, subtype);
    return enc_varint(p, blen);
}

static void ctrl_seg_end(anl_t *w, int sid, uint8_t subtype, uint32_t blen)
{
    uint32_t size = ctrl_seg_size(sid, blen);
    dg_commit(w, size, subtype == CTRL_PARITY);
    if (subtype == CTRL_PARITY) ANL_TRACE(parity_seg, w, sid, size);
}

static void write_ctrl_seg(anl_t *w, int sid, uint8_t subtype, const uint8_t *body, uint32_t blen)
{
    char *p = ctrl_seg_begin(w, sid, subtype, blen);
    if (blen) memcpy(p, body, blen);
    ctrl_seg_end(w, sid, subtype, blen);
}

static void write_report_seg(anl_t *w, anl_stream *st)
{
    const anl_delay_report *r = &st->rpm->rp_last;
    uint8_t body[REPORT_BODY];
    char *p = (char *)body;
    uint32_t i, net = r->fec_recovered;
    p = enc16(p, (uint16_t)umin32(r->jitter_ms, 0xffff));
    p = enc16(p, (uint16_t)umin32(r->qdelay_avg_ms, 0xffff));
    p = enc16(p, (uint16_t)umin32(r->qdelay_max_ms, 0xffff));
    p = enc16(p, (uint16_t)umin32(r->frame_delay_avg_ms, 0xffff));
    p = enc16(p, (uint16_t)umin32(r->frame_delay_max_ms, 0xffff));
    p = enc16(p, (uint16_t)umin32(r->frames, 0xffff));
    p = enc16(p, (uint16_t)r->frames_skipped);
    /* rebuilds net of the ones whose original arrived after all (reordering,
       not loss) and of the ones too young for the original to have come yet */
    if (st->fc != NULL) {
        net -= st->fc->fec_spurious;
        for (i = 0; i < FEC_REC_RING && i < st->fc->fec_rec_i; i++)
            if (st->fc->fec_rec[i].ts != 0 && tdiff(w->current, st->fc->fec_rec[i].ts) < FEC_REC_GRACE_MS) net--;
    }
    p = enc16(p, (uint16_t)net);
    p = enc32(p, w->rx_net);              /* count and timestamps refer to this snapshot */
    (void)enc16(p, (uint16_t)w->peer_ts);
    write_ctrl_seg(w, st->sid, CTRL_REPORT, body, REPORT_BODY);
}

/* OPEN announcement: lets the peer create the stream before any data flows */
static void write_open_seg(anl_t *w, const anl_stream *st)
{
    uint8_t body[OPEN_BODY];
    (void)enc_open_body((char *)body, st);
    write_ctrl_seg(w, st->sid, CTRL_OPEN, body, OPEN_BODY);
}

/* RST: we have no stream for the sid (DESIGN 6.1) */
static void write_rst_seg(anl_t *w, int sid) { write_ctrl_seg(w, sid, CTRL_RST, NULL, 0); }

static uint32_t wnd_unused(const anl_stream *st)
{
    return st->nrcv_que >= st->rcv_wnd ? 0 : st->rcv_wnd - st->nrcv_que;
}

/* ACK: una + SACK ranges of rcv_buf (DESIGN 5.3). A range (a run) is reported
 * until it has gone out in SACK_REPEAT ACKs since it last changed, so a lost
 * ACK costs nothing as long as one of the next ones gets through. The first
 * range starts at una (gap 0) when the queue is full and rcv_nxt is held. */
static void write_ack_segs(anl_t *w, anl_stream *st, int ask)
{
    uint32_t maxroom = w->mtu - ANL_OVERHEAD;
    uint8_t b1 = (uint8_t)((ask ? ACK_F_WASK : 0) | (ST_ON(st->out, STO_FRESH) ? ACK_F_FRESH : 0) | (st->dup_rep ? ACK_F_DUP : 0));
    anl_node *pos = st->rcv_runs.next;
    char *rb = w->scratch;                  /* range bytes, copied behind the segment header */
    int skip;
    /* Progress by a full sending window proves the peer retired this prefix,
       even if the first ACK carrying it was lost. Use the full 32-bit value. */
    if (ST_ON(st->trk, STT_SKIP) && tdiff(st->rcv_nxt, st->sm->rcv_skip_una) >= ANL_MAX_WND)
        ST_CLR(st->trk, STT_SKIP);
    skip = ST_ON(st->trk, STT_SKIP);
    if (skip) maxroom -= ctrl_seg_size(st->sid, SKIP_BODY);

    do {
        char *p;
        uint32_t cnt = 0, prev = st->rcv_nxt, rlen = 0, seglen;
        while (pos != &st->rcv_runs) {
            rcv_run *r = RUN_OF(pos);
            if (r->rep < SACK_REPEAT) {
                uint32_t bytes = (uint32_t)varint_size(r->start - prev) + (uint32_t)varint_size(r->end - r->start);
                if (sid_bytes(st->sid) + ACK_FIX + (uint32_t)varint_size(cnt + 1) + rlen + bytes > maxroom) break;  /* next ACK segment */
                (void)enc_varint(enc_varint(rb + rlen, r->start - prev), r->end - r->start);
                rlen += bytes;
                cnt++;
                prev = r->end;
                r->rep++;
            }
            pos = pos->next;
        }
        seglen = sid_bytes(st->sid) + ACK_FIX + (uint32_t)varint_size(cnt) + rlen;    /* at most */
        /* Keep the retirement marker and its ACK in the same datagram:
           losing the marker alone would turn a skipped prefix into credit. */
        dg_need(w, seglen + (skip ? ctrl_seg_size(st->sid, SKIP_BODY) : 0));
        if (skip) {
            uint8_t body[SKIP_BODY];
            (void)enc32((char *)body, st->sm->rcv_skip_una);
            write_ctrl_seg(w, st->sid, CTRL_RCV_SKIP, body, sizeof(body));
        }
        p = dg_ptr(w);
        p = enc_sid(p, SEG_ACK, st->sid);
        p = enc8(p, b1);
        p = enc24(p, st->rcv_nxt & SN_MASK);
        p = enc16(p, (uint16_t)wnd_unused(st));
        p = enc16(p, (uint16_t)st->ack_ts);
        p = enc_varint(p, cnt);
        memcpy(p, rb, rlen);
        p += rlen;
        dg_commit(w, (uint32_t)(p - dg_ptr(w)), 0);
        w->ack_echo_tx_ts = ts_mark(w);
    } while (pos != &st->rcv_runs);

    /* An ACK that carried news is sent once more an update interval later
       unless another one goes out first: the receiver of a frame-paced
       stream sends nothing between frames, so losing a frame's last ACK left
       its segments to the sender's RTO before the next frame's ACK came. The
       repeat is not FRESH: no RTT sample, no RACK time. */
    st->ack_rep_ts = ST_ON(st->out, STO_FRESH) ? (w->current + (uint32_t)w->interval) | 1 : 0;
    ST_CLR(st->out, STO_ACK | STO_FRESH | STO_TELL);
    /* in SACK_REPEAT ACKs, as a range: one of them gets through the loss
       that took the ACKs before the resend */
    if (st->dup_rep) st->dup_rep--;
}

static void ack_schedule(anl_stream *st)
{
    ST_SET(st->out, STO_ACK);
    ctl_mark(st);
}

/* answer a window probe, or tell the opener we have the stream: an ACK at
 * the next control flush */
static void probe_tell_schedule(anl_stream *st)
{
    ST_SET(st->out, STO_TELL);
    ctl_mark(st);
}

/*--------------------------------------------------------------------
 * pacing (DESIGN 6.7)
 *-------------------------------------------------------------------*/
static uint32_t bbr_bw(const anl_t *w);
static uint32_t bbr_rtt(const anl_t *w);
static uint32_t lt_pace(const anl_t *w);
static int bbr_queue_signal(const anl_t *w);
static uint64_t bbr_inflight_bytes(const anl_t *w);

/* No sample has measured the path yet: every one was app-limited (login
 * messages, a still desktop), and the model is what the application sent -
 * a few bytes a round, far below what the first flight of a new connection
 * may send. Its pace and window are not below that first flight's
 * (compute_pace_rate, bbr_set_cwnd), and a lost message on such a round is
 * no congestion (bbr_round_end): a round of one or two sparse segments, its
 * one RTT sample above min_rtt on a jittery path, read as congestive -
 * STARTUP ended, the model was cut, and the first key frame (221 KB) went
 * out at 4 segments per RTT, 3..4 s (RustDesk over 4G). */
static int bbr_unmeasured(const anl_t *w)
{
    return w->net_sample_ts == 0;
}

/* Loaded rounds with a queue (qsig_rounds), the last within twice the round
 * trip - srtt, which a real queue raises, or the model's: a round itself may
 * last that long - from now; at least `rounds` of them */
static int rate_queue_lasting(const anl_t *w, uint32_t rounds)
{
    uint32_t life = 2 * umax32(srtt_or_def(w), bbr_rtt(w));
    return w->qsig_rounds >= rounds && ts_within(w, w->qsig_ts, (int32_t)life);
}

/* Burst headroom for an app-limited sender whose bandwidth estimate only
 * shows what the application offered: a key frame goes out at the STARTUP
 * gain and its samples find the path. Not when the path was measured (or a
 * burst came back queued) in the last BBR_BW_ROUNDS rounds: then the
 * estimate is the path, and a burst above it would only move the queue from
 * the sender - where a control stream overtakes it - into the network,
 * where nothing can. A bounded capacity-recovery probe also gets headroom:
 * its old model is precisely what it is testing (rate_update); adaptive
 * parity stays off meanwhile. */
static int bbr_headroom(const anl_t *w)
{
    return w->rate.cs_test_ts != 0 || (w->app_limited != 0 &&
           (w->net_round == 0 || tdiff(w->round_count, w->net_round) > BBR_BW_ROUNDS));
}

/* An app-limited sender whose bursts go through much faster than its
   average rate (the model's bandwidth): pace and window for the burst rate
   (burst_bw). Not when they are about as fast - the application sends
   about what the path takes, and bursts at 1.25x the path's rate only
   queue (priority test: control p99 215 -> 350 ms). Nor while the path
   shows a queue or a policer. */
static int bbr_burst(const anl_t *w)
{
    return (w->app_limited != 0 || w->burst_left != 0) && above(w->burst_bw, bbr_bw(w), 3, 2) &&
           w->lt.state == LT_WATCH && !bbr_queue_signal(w);
}

static uint32_t compute_pace_rate(const anl_t *w)
{
    /* gain * bottleneck bandwidth; before the first sample the initial window
       per RTT, at the STARTUP gain. The normal floor is BBR_MIN_CWND segments
       per RTT, bounded by a policer test/confirmed/probe target when active;
       never above cfg.pace_rate when that is set. */
    /* not below the update interval (as bbr_rtt): at 1 ms srtt the floor was
       4 segments per ms, 44 Mbps, over a 28 Mbps policer - 40% of what was
       sent was lost (real network) */
    uint32_t srtt = umax32(srtt_or_def(w), (uint32_t)w->interval);
    uint64_t rate = 0, floor = (uint64_t)BBR_MIN_CWND * w->mss * 1000u / srtt;
    uint32_t gain = w->pacing_gain;
    /* app-limited (audio, video between key frames): btl_bw only shows
       what the application sent. Its bursts - a key frame - go out at the
       STARTUP gain; if the path takes them, their samples raise btl_bw */
    if (bbr_headroom(w) && gain < BBR_STARTUP_GAIN) gain = BBR_STARTUP_GAIN;
    /* policed (or testing for it): the rate is known, probing above it is
       only loss - 6% of what was sent at 1 ms RTT (BBRv1 does the same) */
    if (w->lt.state != LT_WATCH && gain > BBR_UNIT) gain = BBR_UNIT;
    if (w->btl_bw != 0) rate = (uint64_t)bbr_bw(w) * gain / BBR_UNIT;
    /* not measured yet (only app-limited samples): at least as the first
       flight goes, before any sample - not a policer's test rate */
    if (w->btl_bw == 0 || (bbr_unmeasured(w) && w->lt.state == LT_WATCH)) {
        uint64_t init = (uint64_t)w->init_cwnd * w->mss * 1000u / srtt * BBR_STARTUP_GAIN / BBR_UNIT;
        if (rate < init) rate = init;
    }
    /* A lower-rate trial must be executable: the floor stays outside policer
       control, explicit up-probes are allowed */
    {
        uint32_t target = lt_pace(w);
        if (target != 0 && floor > target) floor = target;
    }
    if (rate < floor) rate = floor;
    /* app-limited: bursts (key frames) at the rate the last ones went through
       at, x 1.25 to find more (burst_bw, burst_on_acked) - to their end, when
       the ACKs of their first segments ended the app-limited period */
    if (bbr_burst(w) && (uint64_t)w->burst_bw * 5 / 4 > rate) rate = (uint64_t)w->burst_bw * 5 / 4;
    if (w->start_cap != 0 && rate > w->start_cap) rate = w->start_cap;
    if (w->pace_rate_cfg > 0 && rate > (uint64_t)w->pace_rate_cfg) rate = (uint64_t)w->pace_rate_cfg;
    return sat32(rate);
}

static void pace_refill(anl_t *w)
{
    int32_t dt;
    w->pace_rate = compute_pace_rate(w);
    dt = tdiff(w->current, w->pace_last);
    if (dt > 0) {
        /* idle time accumulates at most pace_burst; but while data waits for
           tokens (the last flush was pace-blocked) what the rate earns over one
           update step (at most one interval) must not be cut off, or the rate
           is capped at about pace_burst per update (~7 MB/s at a 1 ms clock)
           whatever it is */
        int64_t earned = (int64_t)w->pace_rate * dt / 1000;
        int64_t step = (int64_t)w->pace_rate * (int64_t)umin32((uint32_t)dt, w->interval) / 1000;
        int64_t cap = ST_ON(w->out_f, OUT_F_PACE_BLOCKED) && step > (int64_t)w->pace_burst ? step : (int64_t)w->pace_burst;
        w->pace_tokens += earned;
        ANL_TRACE(pace_refill, w, (uint32_t)dt, (uint64_t)earned, w->pace_tokens > cap ? (uint64_t)(w->pace_tokens - cap) : 0);
        if (w->pace_tokens > cap) w->pace_tokens = cap;
    }
    w->pace_last = w->current;
}

/* tokens left after the datagram being built: checking the bucket alone let
 * a segment that seals the previous datagram (spending its tokens) open the
 * next one regardless - two datagrams over the budget instead of one */
static int pace_can_send(const anl_t *w)
{
    return w->pace_tokens - (ST_ON(w->out_f, OUT_F_DG_DATA) ? (int64_t)w->ptr : 0) > 0;
}

/* milliseconds until the bucket becomes positive again */
static uint32_t pace_wait_ms(const anl_t *w)
{
    int64_t need;
    if (w->pace_tokens > 0) return 0;
    need = 1 - w->pace_tokens;
    return (uint32_t)((need * 1000 + w->pace_rate - 1) / w->pace_rate);
}

/*=====================================================================
 * 5. stream helpers and receive path
 *====================================================================*/
static void flush_control(anl_t *w);
static void anl_flush_internal(anl_t *w);
static int has_new_data(const anl_t *w);
static int stream_opt_check(const anl_stream_opt *opt);
static anl_stream *stream_create(anl_t *w, int sid, const anl_stream_opt *opt);
static int stream_apply_local(anl_t *w, anl_stream *st, const anl_stream_opt *opt);
static int frame_peeksize(anl_t *w, anl_stream *st);
enum { FEC_SENT, FEC_LOST, FEC_LATE, FEC_SLOW };  /* fec_auto_count; SLOW: late, already in the loss estimate */
static void fec_auto_count(anl_t *w, anl_stream *st, int lost);
static void fec_loss_add(anl_t *w, uint32_t sent, uint32_t lost, int hard);
static uint32_t fec_repair_ms(const anl_t *w, const anl_stream *st, uint32_t bytes, int key, int single);
static int fec_active(const anl_stream *st);

/* a report from the peer has arrived */
static int peer_rp_valid(const anl_stream *st) { return st->rpp != NULL && st->rpp->peer_rp.valid; }

/* semi-reliable settings as the shared code reads them: 0 on a reliable stream */
static int semi_max_age(const anl_stream *st) { return st->sm ? st->sm->max_age_ms : 0; }
static int semi_drop_until_key(const anl_stream *st) { return ST_ON(st->cfg, STC_DROP_KEY); }

/* data may go out only while the stream is open */
static int stream_sendable(const anl_stream *st)
{
    return st->state != ANL_STREAM_CLOSED;
}

/* the stream could send a new segment now: open, data queued, window room */
static int stream_has_data(const anl_stream *st)
{
    return stream_sendable(st) && st->nsnd_que > 0 && wnd_open(st);
}

static void rcv_bytes_add(anl_t *w, uint32_t n) { w->rcv_bytes += n; }
static void rcv_bytes_sub(anl_t *w, uint32_t n) { w->rcv_bytes = w->rcv_bytes >= n ? w->rcv_bytes - n : 0; }

static void backlog_sub(anl_stream *st, uint32_t n)
{
    st->backlog_bytes = st->backlog_bytes >= n ? st->backlog_bytes - n : 0;
}

/* a segment leaves rcv_queue (read, or discarded) */
static void rcv_queue_drop(anl_t *w, anl_stream *st, anl_seg *s)
{
    qdel(&s->node);
    st->nrcv_que--;
    rcv_bytes_sub(w, s->len);
    seg_free(w, s);
}

static void shrink_buf(anl_stream *st)
{
    anl_seg *s = qfirst_seg(&st->snd_buf);
    st->snd_una = s ? s->sn : st->snd_nxt;
}

/* take a segment out of snd_buf (acknowledged or abandoned); the caller frees it */
static void snd_unlink(anl_stream *st, anl_seg *s)
{
    qdel(&s->node);
    if (s->tnode.next) qdel(&s->tnode);
    st->nsnd_buf--;
    if (s->lost) st->nlost--;
    backlog_sub(st, s->len);
}

/* the buffer of a fec_buf, fec_centry or fec_pentry (its p, cap, len) */
static void buf_free(const anl_t *w, uint8_t **p, uint16_t *cap, uint16_t *len)
{
    anl_free(w, *p);
    *p = NULL;
    *cap = *len = 0;
}

/* capacity for n bytes; the content is not kept */
static int buf_reserve(const anl_t *w, uint8_t **p, uint16_t *cap, uint32_t n)
{
    uint8_t *np;
    if (n <= *cap) return 0;
    if (n > 0xffff) return -1;
    np = (uint8_t *)anl_malloc(w, n);
    if (np == NULL) return -1;
    anl_free(w, *p);
    *p = np;
    *cap = (uint16_t)n;
    return 0;
}

#define fbuf_free(w, b)         buf_free(w, &(b)->p, &(b)->cap, &(b)->len)
#define fbuf_reserve(w, b, n)   buf_reserve(w, &(b)->p, &(b)->cap, n)

static void fbufs_free(const anl_t *w, fec_buf *b, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) fbuf_free(w, &b[i]);
}

/* the encoder's arrays, at the first block it collects (fec_add) */
static int fec_tx_alloc(anl_stream *st)
{
    stream_fec *fc = st->fc;
    if (fc->fec_slot != NULL) return 0;
    fc->fec_slot = (fec_buf *)anl_malloc(st->w, sizeof(fec_buf) * FEC_K_MAX);
    fc->fec_out = (fec_buf *)anl_malloc(st->w, sizeof(fec_buf) * FEC_M_MAX);
    if (fc->fec_slot == NULL || fc->fec_out == NULL) {
        anl_free(st->w, fc->fec_slot);
        anl_free(st->w, fc->fec_out);
        fc->fec_slot = fc->fec_out = NULL;
        return -1;
    }
    memset(fc->fec_slot, 0, sizeof(fec_buf) * FEC_K_MAX);
    memset(fc->fec_out, 0, sizeof(fec_buf) * FEC_M_MAX);
    return 0;
}

/* the receive cache, at the first data it keeps or parity (fec_cache_add,
 * handle_parity): two blocks of data packets and of parities */
static int fec_rx_alloc(anl_stream *st)
{
    stream_fec *fc = st->fc;
    if (fc->cache != NULL) return 0;
    fc->cache = (fec_centry *)anl_zalloc(st->w, sizeof(fec_centry) * 2u * FEC_K_MAX);
    fc->pcache = (fec_pentry *)anl_zalloc(st->w, sizeof(fec_pentry) * 2u * FEC_M_MAX);
    if (fc->cache == NULL || fc->pcache == NULL) {
        anl_free(st->w, fc->cache);
        anl_free(st->w, fc->pcache);
        fc->cache = NULL; fc->pcache = NULL;
        return -1;
    }
    fc->cache_n = 2u * FEC_K_MAX;
    fc->pcache_n = 2u * FEC_M_MAX;
    return 0;
}

static void fec_tx_free(anl_stream *st)
{
    stream_fec *fc = st->fc;
    if (fc->fec_slot == NULL) return;
    fbufs_free(st->w, fc->fec_slot, FEC_K_MAX);
    fbufs_free(st->w, fc->fec_out, FEC_M_MAX);
    anl_free(st->w, fc->fec_slot);
    anl_free(st->w, fc->fec_out);
    fc->fec_slot = fc->fec_out = NULL;
}

static void fec_rx_free(anl_stream *st)
{
    stream_fec *fc = st->fc;
    uint32_t i;
    if (fc->cache == NULL) return;
    for (i = 0; i < fc->cache_n; i++) fbuf_free(st->w, &fc->cache[i]);
    for (i = 0; i < fc->pcache_n; i++) fbuf_free(st->w, &fc->pcache[i]);
    anl_free(st->w, fc->cache);
    anl_free(st->w, fc->pcache);
    fc->cache = NULL; fc->pcache = NULL;
    fc->cache_n = fc->pcache_n = 0;
}

/* FEC buffers out of use (DESIGN 8.7): the encoder's copies of the open
 * block, and the parities once sent; the receive cache and the parities
 * waiting in it (fec_rx_free). The arrays go with them, and come again on use */
static void fec_release_tx(anl_stream *st)
{
    if (st->fc->fec_slot == NULL || st->fc->fec_n > 0) return;
    fbufs_free(st->w, st->fc->fec_slot, FEC_K_MAX);
    if (st->fc->fec_out_i < st->fc->fec_out_m) return;      /* parities still to go: next time */
    fec_tx_free(st);
    st->fc->fec_out_m = st->fc->fec_out_i = 0;
}

static void fec_free(anl_stream *st)
{
    if (st->fc == NULL) return;
    st->fc->fec_n = 0;                  /* an open block would be closed later on freed buffers */
    st->fc->fec_out_i = st->fc->fec_out_m = 0;
    fec_tx_free(st);
    fec_rx_free(st);
}

/* the last run starting at or below sn (sn >= rcv_nxt) into *out, NULL if
 * none. The walk starts at the nearer end: new data arrives at the top,
 * retransmissions fill the oldest holes. Its steps come from *budget (the
 * datagram's, w->rx_walk): -1 once that is spent */
static int run_find(const anl_stream *st, uint32_t sn, uint32_t *budget, rcv_run **out)
{
    const anl_node *head = &st->rcv_runs, *pos;
    *out = NULL;
    if (QEMPTY(head) || tdiff(sn, RUN_OF(head->next)->start) < 0) return 0;
    if (tdiff(sn, RUN_OF(head->prev)->start) >= 0) { *out = RUN_OF(head->prev); return 0; }
    /* first->start <= sn < last->start: there is a next run on either walk */
    if (tdiff(sn, RUN_OF(head->next)->start) <= tdiff(RUN_OF(head->prev)->start, sn)) {
        for (pos = head->next; tdiff(sn, RUN_OF(pos->next)->start) >= 0; pos = pos->next)
            if (*budget == 0) return -1; else --*budget;
    } else {
        for (pos = head->prev->prev; tdiff(sn, RUN_OF(pos)->start) < 0; pos = pos->prev)
            if (*budget == 0) return -1; else --*budget;
    }
    *out = RUN_OF(pos);
    return 0;
}

/* link a new segment (not in any run, r from run_find) into rcv_buf and the
 * runs; 0 if it would start a run beyond RUN_MAX or there was no memory for
 * one (the caller frees seg) */
static int rcv_link(anl_stream *st, anl_seg *seg, rcv_run *r)
{
    anl_node *np = r ? r->node.next : st->rcv_runs.next;
    rcv_run *next = np != &st->rcv_runs ? RUN_OF(np) : NULL;
    uint32_t sn = seg->sn;
    if (r && r->end == sn) {
        qadd_after(&seg->node, &r->last->node);
        r->last = seg;
        r->end++;
        r->rep = 0;
        if (next && next->start == r->end) {        /* the hole between them is filled */
            r->end = next->end;
            r->last = next->last;
            qdel(&next->node);
            anl_free(st->w, next);
            st->nruns--;
        }
    } else if (next && next->start == sn + 1) {
        qadd_after(&seg->node, next->first->node.prev);
        next->first = seg;
        next->start = sn;
        next->rep = 0;
    } else {
        rcv_run *nr;
        if (st->nruns >= RUN_MAX && sn != st->rcv_nxt) return 0;   /* the one at rcv_nxt goes on at once */
        nr = (rcv_run *)anl_malloc(st->w, sizeof(rcv_run));
        if (nr == NULL) return 0;
        st->nruns++;
        nr->start = sn;
        nr->end = sn + 1;
        nr->rep = 0;
        nr->first = nr->last = seg;
        qadd_after(&seg->node, r ? &r->last->node : &st->rcv_buf);
        qadd_after(&nr->node, r ? &r->node : &st->rcv_runs);
    }
    st->nrcv_buf++;
    return 1;
}

/* unlink the lowest segment of rcv_buf (the caller queues or frees it) */
static anl_seg *rcv_pop_first(anl_stream *st)
{
    rcv_run *r = RUN_OF(st->rcv_runs.next);
    anl_seg *s = r->first;
    if (s == r->last) {
        qdel(&r->node);
        anl_free(st->w, r);
        st->nruns--;
    } else {
        r->first = QENTRY(s->node.next, anl_seg, node);
        r->start++;
    }
    qdel(&s->node);
    st->nrcv_buf--;
    return s;
}

static void free_runs(anl_stream *st)
{
    while (!QEMPTY(&st->rcv_runs)) {
        rcv_run *r = RUN_OF(st->rcv_runs.next);
        qdel(&r->node);
        anl_free(st->w, r);
    }
    st->nruns = 0;
}

static void free_rcv_list(anl_t *w, anl_node *head, uint32_t *count)
{
    while (!QEMPTY(head)) {
        anl_seg *s = qfirst_seg(head);
        qdel(&s->node);
        rcv_bytes_sub(w, s->len);
        seg_free(w, s);
    }
    *count = 0;
}

/* RST for a sid without stream state (stateless, deduped per flush) */
static void rstq_push(anl_t *w, int sid)
{
    int i;
    if (sid <= 0) return;                   /* the default stream always has state */
    for (i = 0; i < w->nrstq; i++)
        if (w->rstq[i] == (uint32_t)sid) return;
    if (w->rstq == NULL && (w->rstq = (uint32_t *)anl_malloc(w, RSTQ_MAX * sizeof(uint32_t))) == NULL) return;
    if (w->nrstq < RSTQ_MAX) w->rstq[w->nrstq++] = (uint32_t)sid;
}

/* drop an incomplete frame at the tail of rcv_queue (semi) */
static void drop_tail_incomplete(anl_t *w, anl_stream *st)
{
    anl_seg *last = qlast_seg(&st->rcv_queue);
    if (last == NULL || last->frg == 0) return;
    for (;;) {
        anl_seg *s = qlast_seg(&st->rcv_queue);
        int first;
        if (s == NULL) break;
        first = (s->flags & F_HAS_FRAME) != 0;
        rcv_queue_drop(w, st, s);
        if (first) break;
    }
}

/* The stream is over here (closed by either side, reset, or refused):
 * release its buffers and its place in the sid table. The struct itself
 * lives on while the application still holds the handle (DESIGN 6.1).
 * keep_read: the peer closed it - what arrived in order stays readable. */
static void stream_free_ex(anl_t *w, anl_stream *st, int keep_read)
{
    if (st->state == ANL_STREAM_CLOSED) return;     /* reset earlier: nothing left to release */
    free_runs(st);
    free_rcv_list(w, &st->rcv_buf, &st->nrcv_buf);
    if (keep_read && st->mode == ANL_SEMI) drop_tail_incomplete(w, st);
    if (!keep_read) { free_rcv_list(w, &st->rcv_queue, &st->nrcv_que); st->rcv_off = 0; }
    free_seg_list(w, &st->snd_queue);
    free_seg_list(w, &st->snd_buf);
    QINIT(&st->snd_time);
    st->nsnd_que = st->nsnd_buf = st->nlost = 0;
    st->backlog_bytes = 0;
    ST_CLR(st->out, STO_FWD);
    st->snd_una = st->snd_nxt;
    fec_free(st);
    ST_CLR(st->out, STO_ACK | STO_TELL | STO_CTL);
    st->state = ANL_STREAM_CLOSED;
    w->nstab--;                                     /* out of the sid table (sget), still in slist */
    sid_hold(w, st->sid);
}

static void stream_free(anl_t *w, anl_stream *st) { stream_free_ex(w, st, 0); }

/* the struct goes with the handle (anl_stream_close, a refused accept,
 * anl_release): its buffers and sid place (stream_free), what the peer's
 * CLOSE had left readable, its place in slist */
static void stream_destroy(anl_t *w, anl_stream *st)
{
    stream_free(w, st);
    free_rcv_list(w, &st->rcv_queue, &st->nrcv_que);
    qdel(&st->lnode);
    w->nhandle--;
    if (st->fc != NULL) anl_free(w, st->fc->fec_rec);
    anl_free(w, st->fc);
    anl_free(w, st->sm);
    anl_free(w, st->rpm);
    anl_free(w, st->rpp);
    anl_free(w, st);
}

/* the peer broke the stream's rules (wrong segment type for the mode,
 * parameter mismatch): drop it here and tell the peer. The default stream
 * cannot be closed by either side, as CLOSE / RST for sid 0 are ignored:
 * there the offending segment alone is dropped (every caller returns right
 * after), or one datagram from the peer would end sid 0 for good while the
 * connection looked alive (DESIGN 6.1) */
static void stream_reset(anl_t *w, anl_stream *st)
{
    if (st == w->dflt) return;
    rstq_push(w, st->sid);
    stream_free(w, st);
}

/* Delay measurement (DESIGN 6.9). transit = local time - the peer's send
 * time: unknown clock offset plus the one-way delay; its minimum over
 * 5..10 s is the propagation time, anything above it is queueing,
 * retransmission or reassembly. */
static int32_t rp_base(const anl_stream *st)
{
    return (int32_t)(st->rpm->rp_min_old - st->rpm->rp_min_cur) < 0 ? st->rpm->rp_min_old : st->rpm->rp_min_cur;
}

static void rp_packet(anl_t *w, anl_stream *st, uint32_t ts)
{
    int32_t transit = tdiff(w->current, ts), d;
    uint32_t q;
    if (st->rpm == NULL) {
        if ((st->rpm = (stream_rpm *)anl_zalloc(w, sizeof(stream_rpm))) == NULL) return;    /* not measured */
        st->rpm->rp_prev = st->rpm->rp_min_cur = st->rpm->rp_min_old = transit;
        st->rpm->rp_win_ts = w->current;
        /* the first interval starts now: from 0 it "started" 24.8 days
           ago or, on a host whose millisecond clock has passed 2^31, in the
           future - no interval ever closed, the peer never got a report
           (real network, every batch on that host) */
        st->rpm->rp_next = w->current;
    }
    if (ST_ON(st->trk, STT_RP_NEW)) {
        /* another path: its propagation time is no queueing above the old
           one's. With the base left to its window a session that went from
           its direct path to a relay 195 ms further reported every frame
           that much late for 5..10 s (2026-12-09) */
        ST_CLR(st->trk, STT_RP_NEW);
        st->rpm->rp_prev = st->rpm->rp_min_cur = st->rpm->rp_min_old = transit;
        st->rpm->rp_win_ts = w->current;
    }
    d = transit - st->rpm->rp_prev;
    if (d < 0) d = -d;
    st->rpm->rp_jit16 += (uint32_t)d - st->rpm->rp_jit16 / 16;    /* J += (|D| - J) / 16 */
    st->rpm->rp_prev = transit;
    if (tdiff(w->current, st->rpm->rp_win_ts) >= DELAY_WIN_MS) {
        st->rpm->rp_min_old = st->rpm->rp_min_cur;
        st->rpm->rp_min_cur = transit;
        st->rpm->rp_win_ts = w->current;
    } else if (transit - st->rpm->rp_min_cur < 0) {
        st->rpm->rp_min_cur = transit;
    }
    q = (uint32_t)(transit - rp_base(st));          /* >= 0: the base is a minimum */
    st->rpm->rp_qsum += q;
    st->rpm->rp_qn++;
    st->rpm->rp_qmax = umax32(st->rpm->rp_qmax, q);
}

/* a segment reached rcv_queue in order: frames (messages) complete here */
static void rp_segment(anl_t *w, anl_stream *st, const anl_seg *s)
{
    uint32_t d;
    if (st->rpm == NULL) return;
    if (!ST_ON(st->trk, STT_IN_FRAME) || tdiff(s->ts_sent, st->rpm->rp_frm_ts) < 0) st->rpm->rp_frm_ts = s->ts_sent;
    ST_SET(st->trk, STT_IN_FRAME);
    if (s->frg != 0) return;
    ST_CLR(st->trk, STT_IN_FRAME);
    d = (uint32_t)(tdiff(w->current, st->rpm->rp_frm_ts) - rp_base(st));
    if ((int32_t)d < 0) d = 0;
    st->rpm->rp_fsum += d;
    st->rpm->rp_fn++;
    st->rpm->rp_fmax = umax32(st->rpm->rp_fmax, d);
}

/* close the measurement interval: rp_last is what stats and the report show */
static void rp_close_interval(anl_t *w, anl_stream *st)
{
    anl_delay_report *r = &st->rpm->rp_last;
    r->valid = 1;
    r->jitter_ms = st->rpm->rp_jit16 / 16;
    r->qdelay_avg_ms = st->rpm->rp_qn ? st->rpm->rp_qsum / st->rpm->rp_qn : 0;
    r->qdelay_max_ms = st->rpm->rp_qmax;
    r->frame_delay_avg_ms = st->rpm->rp_fn ? st->rpm->rp_fsum / st->rpm->rp_fn : 0;
    r->frame_delay_max_ms = st->rpm->rp_fmax;
    r->frames = st->rpm->rp_fn;
    r->frames_skipped = st->frames_skipped;
    r->fec_recovered = st->fec_recovered;
    r->rx_bytes = w->rx_net;
    st->rpm->rp_last_ts = w->current;
    st->rpm->rp_qsum = st->rpm->rp_qn = st->rpm->rp_qmax = st->rpm->rp_fsum = st->rpm->rp_fn = st->rpm->rp_fmax = 0;
}

/* move contiguous segments from rcv_buf to rcv_queue (ikcp) */
static void move_to_queue(anl_t *w, anl_stream *st)
{
    int moved = 0;
    while (!QEMPTY(&st->rcv_runs)) {
        anl_seg *s;
        if (RUN_OF(st->rcv_runs.next)->start != st->rcv_nxt || st->nrcv_que >= st->rcv_wnd) break;
        s = rcv_pop_first(st);
        qadd_tail(&s->node, &st->rcv_queue);
        st->nrcv_que++;
        st->rcv_nxt++;
        rp_segment(w, st, s);
        moved = 1;
    }
    /* the rcv_deadline clock measures how long the hole at rcv_nxt has existed:
       restart it only when rcv_nxt moves, not on every arriving segment */
    if (moved) ST_CLR(st->trk, STT_BLOCKED);
}

/* receiver jumps to new_una (FWD or deadline), DESIGN 7.5 */
static void skip_to(anl_t *w, anl_stream *st, uint32_t new_una)
{
    while (!QEMPTY(&st->rcv_runs) && tdiff(RUN_OF(st->rcv_runs.next)->start, new_una) < 0) {
        anl_seg *s = rcv_pop_first(st);
        rcv_bytes_sub(w, s->len);
        seg_free(w, s);
    }
    drop_tail_incomplete(w, st);
    st->rcv_nxt = new_una;
    st->frames_skipped++;
    ST_CLR(st->trk, STT_IN_FRAME);               /* the partial frame was dropped */
    move_to_queue(w, st);
    st->sm->block_since = 0;
    ST_CLR(st->trk, STT_BLOCKED);
    ack_schedule(st);
}

/* the stream a segment without stream parameters belongs to; any segment from
 * the peer is taken for proof that it has the stream (DESIGN 6.1) */
static anl_stream *stream_for_input(anl_t *w, int sid)
{
    anl_stream *st = sget(w, sid);
    if (st) st->state = ANL_STREAM_OPEN;     /* sget: not closed */
    return st;
}

/*--------------------------------------------------------------------
 * FEC decoder (DESIGN 8.4)
 *-------------------------------------------------------------------*/
static void handle_data(anl_t *w, anl_stream *st, uint32_t sn, uint32_t frg, uint8_t flags,
                        uint16_t frame16, const char *data, uint32_t len, uint32_t ts, int recovered);

/* GF(2^8), polynomial 0x11d, generator 2. Immutable tables allow
 * independent connections to be created concurrently, including first use. */
static const uint8_t gf_exp[512] = {
    1, 2, 4, 8, 16, 32, 64, 128, 29, 58, 116, 232, 205, 135, 19, 38,
    76, 152, 45, 90, 180, 117, 234, 201, 143, 3, 6, 12, 24, 48, 96, 192,
    157, 39, 78, 156, 37, 74, 148, 53, 106, 212, 181, 119, 238, 193, 159, 35,
    70, 140, 5, 10, 20, 40, 80, 160, 93, 186, 105, 210, 185, 111, 222, 161,
    95, 190, 97, 194, 153, 47, 94, 188, 101, 202, 137, 15, 30, 60, 120, 240,
    253, 231, 211, 187, 107, 214, 177, 127, 254, 225, 223, 163, 91, 182, 113, 226,
    217, 175, 67, 134, 17, 34, 68, 136, 13, 26, 52, 104, 208, 189, 103, 206,
    129, 31, 62, 124, 248, 237, 199, 147, 59, 118, 236, 197, 151, 51, 102, 204,
    133, 23, 46, 92, 184, 109, 218, 169, 79, 158, 33, 66, 132, 21, 42, 84,
    168, 77, 154, 41, 82, 164, 85, 170, 73, 146, 57, 114, 228, 213, 183, 115,
    230, 209, 191, 99, 198, 145, 63, 126, 252, 229, 215, 179, 123, 246, 241, 255,
    227, 219, 171, 75, 150, 49, 98, 196, 149, 55, 110, 220, 165, 87, 174, 65,
    130, 25, 50, 100, 200, 141, 7, 14, 28, 56, 112, 224, 221, 167, 83, 166,
    81, 162, 89, 178, 121, 242, 249, 239, 195, 155, 43, 86, 172, 69, 138, 9,
    18, 36, 72, 144, 61, 122, 244, 245, 247, 243, 251, 235, 203, 139, 11, 22,
    44, 88, 176, 125, 250, 233, 207, 131, 27, 54, 108, 216, 173, 71, 142, 1,
    2, 4, 8, 16, 32, 64, 128, 29, 58, 116, 232, 205, 135, 19, 38, 76,
    152, 45, 90, 180, 117, 234, 201, 143, 3, 6, 12, 24, 48, 96, 192, 157,
    39, 78, 156, 37, 74, 148, 53, 106, 212, 181, 119, 238, 193, 159, 35, 70,
    140, 5, 10, 20, 40, 80, 160, 93, 186, 105, 210, 185, 111, 222, 161, 95,
    190, 97, 194, 153, 47, 94, 188, 101, 202, 137, 15, 30, 60, 120, 240, 253,
    231, 211, 187, 107, 214, 177, 127, 254, 225, 223, 163, 91, 182, 113, 226, 217,
    175, 67, 134, 17, 34, 68, 136, 13, 26, 52, 104, 208, 189, 103, 206, 129,
    31, 62, 124, 248, 237, 199, 147, 59, 118, 236, 197, 151, 51, 102, 204, 133,
    23, 46, 92, 184, 109, 218, 169, 79, 158, 33, 66, 132, 21, 42, 84, 168,
    77, 154, 41, 82, 164, 85, 170, 73, 146, 57, 114, 228, 213, 183, 115, 230,
    209, 191, 99, 198, 145, 63, 126, 252, 229, 215, 179, 123, 246, 241, 255, 227,
    219, 171, 75, 150, 49, 98, 196, 149, 55, 110, 220, 165, 87, 174, 65, 130,
    25, 50, 100, 200, 141, 7, 14, 28, 56, 112, 224, 221, 167, 83, 166, 81,
    162, 89, 178, 121, 242, 249, 239, 195, 155, 43, 86, 172, 69, 138, 9, 18,
    36, 72, 144, 61, 122, 244, 245, 247, 243, 251, 235, 203, 139, 11, 22, 44,
    88, 176, 125, 250, 233, 207, 131, 27, 54, 108, 216, 173, 71, 142, 1, 2,
};

static const uint8_t gf_log[256] = {
    0, 0, 1, 25, 2, 50, 26, 198, 3, 223, 51, 238, 27, 104, 199, 75,
    4, 100, 224, 14, 52, 141, 239, 129, 28, 193, 105, 248, 200, 8, 76, 113,
    5, 138, 101, 47, 225, 36, 15, 33, 53, 147, 142, 218, 240, 18, 130, 69,
    29, 181, 194, 125, 106, 39, 249, 185, 201, 154, 9, 120, 77, 228, 114, 166,
    6, 191, 139, 98, 102, 221, 48, 253, 226, 152, 37, 179, 16, 145, 34, 136,
    54, 208, 148, 206, 143, 150, 219, 189, 241, 210, 19, 92, 131, 56, 70, 64,
    30, 66, 182, 163, 195, 72, 126, 110, 107, 58, 40, 84, 250, 133, 186, 61,
    202, 94, 155, 159, 10, 21, 121, 43, 78, 212, 229, 172, 115, 243, 167, 87,
    7, 112, 192, 247, 140, 128, 99, 13, 103, 74, 222, 237, 49, 197, 254, 24,
    227, 165, 153, 119, 38, 184, 180, 124, 17, 68, 146, 217, 35, 32, 137, 46,
    55, 63, 209, 91, 149, 188, 207, 205, 144, 135, 151, 178, 220, 252, 190, 97,
    242, 86, 211, 171, 20, 42, 93, 158, 132, 60, 57, 83, 71, 109, 65, 162,
    31, 45, 67, 216, 183, 123, 164, 118, 196, 23, 73, 236, 127, 12, 111, 246,
    108, 161, 59, 82, 41, 157, 85, 170, 251, 96, 134, 177, 187, 204, 62, 90,
    203, 89, 95, 176, 156, 169, 160, 81, 11, 245, 22, 235, 122, 117, 44, 215,
    79, 174, 213, 233, 230, 231, 173, 232, 116, 214, 244, 234, 168, 80, 88, 175,
};

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    return (a && b) ? gf_exp[gf_log[a] + gf_log[b]] : 0;
}

static uint8_t gf_inv(uint8_t a) { return gf_exp[255 - gf_log[a]]; }

/* dst ^= c * src */
static void gf_addmul(uint8_t *dst, const uint8_t *src, uint32_t len, uint8_t c)
{
    uint32_t i, lc;
    if (c == 0) return;
    if (c == 1) { for (i = 0; i < len; i++) dst[i] ^= src[i]; return; }
    lc = gf_log[c];
    for (i = 0; i < len; i++) if (src[i]) dst[i] ^= gf_exp[lc + gf_log[src[i]]];
}

/* Cauchy matrix: parity j of a block is sum_i C(j, i) * data_i with
 * C(j, i) = 1 / (x_j + y_i), x_j = FEC_K_MAX + j, y_i = i. All x and y are
 * distinct, so every square submatrix is invertible: any m of the k + m
 * packets that are lost can be rebuilt (DESIGN 8.3). */
static uint8_t fec_coef(uint32_t j, uint32_t i)
{
    return gf_inv((uint8_t)((FEC_K_MAX + j) ^ i));
}

/* invert the t x t matrix a (row-major) into inv; 0 on success */
static int gf_invert(uint8_t *a, uint8_t *inv, uint32_t t)
{
    uint32_t r, c, k;
    memset(inv, 0, t * t);
    for (r = 0; r < t; r++) inv[r * t + r] = 1;
    for (c = 0; c < t; c++) {
        uint8_t f;
        for (r = c; r < t && a[r * t + c] == 0; r++) ;
        if (r == t) return -1;
        if (r != c) {
            for (k = 0; k < t; k++) {
                uint8_t x = a[r * t + k]; a[r * t + k] = a[c * t + k]; a[c * t + k] = x;
                x = inv[r * t + k]; inv[r * t + k] = inv[c * t + k]; inv[c * t + k] = x;
            }
        }
        f = gf_inv(a[c * t + c]);
        for (k = 0; k < t; k++) { a[c * t + k] = gf_mul(a[c * t + k], f); inv[c * t + k] = gf_mul(inv[c * t + k], f); }
        for (r = 0; r < t; r++) {
            if (r == c || a[r * t + c] == 0) continue;
            f = a[r * t + c];
            for (k = 0; k < t; k++) {
                a[r * t + k] ^= gf_mul(f, a[c * t + k]);
                inv[r * t + k] ^= gf_mul(f, inv[c * t + k]);
            }
        }
    }
    return 0;
}

static void fec_cache_add(anl_stream *st, uint32_t sn, uint32_t frg, uint8_t flags,
                          uint16_t frame16, const char *data, uint32_t len)
{
    fec_centry *e;
    if (len > rx_payload_max(st->w) || fec_rx_alloc(st) < 0) return;
    e = &st->fc->cache[sn % st->fc->cache_n];
    if (fbuf_reserve(st->w, e, len + CANON_HDR_MAX) < 0) { e->len = 0; return; }
    e->sn = sn;
    e->len = (uint16_t)canon_build(e->p, frg, flags, frame16, data, len);
}

/* deliver a rebuilt canonical encoding as the DATA segment sn */
static void fec_deliver(anl_t *w, anl_stream *st, uint32_t sn, const uint8_t *c, uint32_t clen, uint32_t ts)
{
    const char *p = (const char *)c, *end = p + clen;
    uint32_t frg, plen;
    uint16_t frame16 = 0;
    uint8_t b1, flags;
    if (tdiff(sn, st->rcv_nxt) < 0 || tdiff(sn, st->rcv_nxt + st->rcv_wnd) >= 0 || clen < 3) return;
    if (dec_b1(&p, end, &b1, &frg) < 0) return;
    flags = (uint8_t)(b1 & (F_HAS_FRAME | F_KEY));
    if (flags & F_HAS_FRAME) {
        if (end - p < 2) return;
        frame16 = dec16(&p);
    }
    if (end - p < 2) return;
    plen = dec16(&p);
    if ((uint32_t)(end - p) < plen) return;
    st->fec_recovered++;
    if (st->fc->fec_rec == NULL)    /* zeroed: the lookup reads every slot */
        st->fc->fec_rec = (fec_rec *)anl_zalloc(w, FEC_REC_RING * sizeof(fec_rec));
    if (st->fc->fec_rec != NULL) {      /* out of memory: not recorded, counted as a repair of a loss */
        fec_rec *r = &st->fc->fec_rec[st->fc->fec_rec_i++ % FEC_REC_RING];
        r->sn = sn;
        r->ts = ts_mark(w);
        r->pts = ts;
    }
    handle_data(w, st, sn, frg, flags, frame16, p, plen, ts, 1);
}

/* Try to decode the block (base, k) from the cached data packets and the
 * parities waiting in pcache. Returns 0 when done with the block (decoded,
 * nothing missing, or nothing left worth rebuilding), 1 to keep waiting. */
static int fec_block_decode(anl_t *w, anl_stream *st, uint32_t base, uint32_t k, uint32_t ts)
{
    uint32_t miss[FEC_M_MAX], row[FEC_M_MAX], known[FEC_K_MAX];
    uint8_t a[FEC_M_MAX * FEC_M_MAX], inv[FEC_M_MAX * FEC_M_MAX];
    uint32_t i, t = 0, nk = 0, np = 0, useful = 0, lmax = 0, x, y;
    uint8_t *out = (uint8_t *)w->scratch;

    for (i = 0; i < k; i++) {
        uint32_t sn = base + i;
        fec_centry *e = &st->fc->cache[sn % st->fc->cache_n];
        if (e->len != 0 && e->sn == sn) { known[nk++] = i; continue; }
        if (t == FEC_M_MAX) return 1;               /* more missing than any block can repair: wait */
        miss[t++] = i;
        if (tdiff(sn, st->rcv_nxt) >= 0) useful = 1;
    }
    if (t == 0 || !useful) return 0;
    for (i = 0; i < st->fc->pcache_n && np < t; i++) {
        fec_pentry *e = &st->fc->pcache[i];
        if (e->len == 0 || e->base != base || e->k != k) continue;
        if (np == 0) lmax = e->len;
        else if (e->len != lmax) continue;
        row[np++] = i;
    }
    if (np < t) return 1;                           /* too few parities so far */
    if (lmax > w->mtu_max) return 0;

    /* A[x][y] = C(j of parity x, missing y); missing_y = sum_x inv[y][x] * (P_x - known part) */
    for (x = 0; x < t; x++)
        for (y = 0; y < t; y++) a[x * t + y] = fec_coef(st->fc->pcache[row[x]].j, miss[y]);
    if (gf_invert(a, inv, t) < 0) return 0;
    for (y = 0; y < t; y++) {
        uint32_t sn = base + miss[y];
        if (tdiff(sn, st->rcv_nxt) < 0) continue;   /* skipped meanwhile: no use */
        memset(out, 0, lmax);
        for (x = 0; x < t; x++) gf_addmul(out, st->fc->pcache[row[x]].p, lmax, inv[y * t + x]);
        for (i = 0; i < nk; i++) {
            fec_centry *e = &st->fc->cache[(base + known[i]) % st->fc->cache_n];
            uint8_t c = 0;
            for (x = 0; x < t; x++) c ^= gf_mul(inv[y * t + x], fec_coef(st->fc->pcache[row[x]].j, known[i]));
            gf_addmul(out, e->p, umin32(e->len, lmax), c);
        }
        fec_deliver(w, st, sn, out, lmax, ts);
        /* the rebuild can take the cache with it: a frame flag on a reliable
           stream resets it (handle_data), or the cache is no longer wanted */
        if (st->fc->cache == NULL) return 0;
    }
    return 0;
}

static void fec_drop_block(anl_stream *st, uint32_t base, uint32_t k)
{
    uint32_t i;
    for (i = 0; i < st->fc->pcache_n; i++)
        if (st->fc->pcache[i].len != 0 && st->fc->pcache[i].base == base && st->fc->pcache[i].k == k) st->fc->pcache[i].len = 0;
}

/* The receive cache (DESIGN 8.7): kept while the peer may send parities -
 * the stream's first FEC_LOSS_RECENT_MS (the first key frame, audio startup),
 * a parity within that long, or a hole in any stream here within that long:
 * the peer opens its gate only on a loss with hard evidence that recent
 * (fec_gate_update), which its receiver sees first as a hole. A lossless
 * path drops it; a lossy one with a gate shut by a short RTT keeps it */
static int fec_rx_wanted(anl_t *w, anl_stream *st)
{
    if (st->fc->fec_rx_ts == 0) st->fc->fec_rx_ts = ts_mark(w);
    if (tdiff(w->current, st->fc->fec_rx_ts) < FEC_LOSS_RECENT_MS) return 1;
    if (ts_within(w, st->fc->par_rx_ts, FEC_LOSS_RECENT_MS)) return 1;
    return ts_within(w, w->rx_hole_ts, FEC_LOSS_RECENT_MS);
}

/* a parity waits for at most this long for the rest of its block */
static uint32_t fec_parity_ttl(const anl_t *w)
{
    return umax32(2u * (uint32_t)w->rx_rto, 2u * FEC_BLOCK_MS);
}

/* parities whose block can no longer complete go */
static void fec_pcache_expire(anl_t *w, anl_stream *st)
{
    uint32_t j;
    if (st->fc->pcache == NULL) return;
    for (j = 0; j < st->fc->pcache_n; j++)
        if (st->fc->pcache[j].len != 0 && tdiff(w->current, st->fc->pcache[j].ts) > (int32_t)fec_parity_ttl(w)) st->fc->pcache[j].len = 0;
}

/* a DATA segment arrived: blocks that were waiting for it may decode now */
static void fec_retry_pending(anl_t *w, anl_stream *st)
{
    uint32_t i, j, base, k;
    if (st->fc->pcache == NULL || ST_ON(st->fc->rx_f, FCR_IN_RETRY)) return;
    ST_SET(st->fc->rx_f, FCR_IN_RETRY);
    fec_pcache_expire(w, st);
    for (i = 0; i < st->fc->pcache_n; i++) {
        fec_pentry *e = &st->fc->pcache[i];
        int seen = 0;
        if (e->len == 0) continue;
        for (j = 0; j < i && !seen; j++)
            seen = st->fc->pcache[j].len != 0 && st->fc->pcache[j].base == e->base && st->fc->pcache[j].k == e->k;
        if (seen) continue;                         /* block already tried */
        base = e->base; k = e->k;                   /* the decode may free pcache (fec_block_decode) */
        if (fec_block_decode(w, st, base, k, e->ts) == 0) fec_drop_block(st, base, k);
    }
    ST_CLR(st->fc->rx_f, FCR_IN_RETRY);
}

static void handle_parity(anl_t *w, anl_stream *st, const char *body, uint32_t blen, uint32_t ts)
{
    const char *p = body;
    uint32_t base, k, m, jj, lmax, i, slot = 0;
    fec_pentry *e;
    if (!ST_ON(st->cfg, STC_FEC) || blen < PARITY_HDR || fec_rx_alloc(st) < 0) return;
    st->fc->par_rx_ts = ts_mark(w);                 /* rcv_hole_hopeless: FEC is at work */
    base = extend24(dec24(&p), st->rcv_nxt);
    k = dec8(&p);
    m = dec8(&p);
    jj = dec8(&p);
    lmax = blen - PARITY_HDR;
    if (k < 1 || k > FEC_K_MAX || m < 1 || m > FEC_M_MAX || jj >= m) return;
    if (lmax == 0 || lmax > rx_payload_max(w) + CANON_HDR_MAX) return;
    if (tdiff(base + k, st->rcv_nxt) <= 0) return;  /* the whole block is behind us */
    for (i = 0; i < st->fc->pcache_n; i++) {
        fec_pentry *q = &st->fc->pcache[i];
        if (q->len != 0 && q->base == base && q->k == k && q->j == jj) return;     /* duplicate */
        if (q->len == 0) { slot = i; break; }
        if (tdiff(q->ts, st->fc->pcache[slot].ts) < 0) slot = i;
    }
    e = &st->fc->pcache[slot];
    if (fbuf_reserve(w, e, lmax) < 0) return;
    e->base = base;
    e->k = (uint8_t)k;
    e->j = (uint8_t)jj;
    e->ts = w->current;
    e->len = (uint16_t)lmax;
    memcpy(e->p, p, lmax);
    if (fec_block_decode(w, st, base, k, ts) == 0) fec_drop_block(st, base, k);
}

/*--------------------------------------------------------------------
 * DATA
 *-------------------------------------------------------------------*/
static void handle_data(anl_t *w, anl_stream *st, uint32_t sn, uint32_t frg, uint8_t flags,
                        uint16_t frame16, const char *data, uint32_t len, uint32_t ts, int recovered)
{
    anl_seg *seg;
    rcv_run *r;

    if (st->mode == ANL_RELIABLE && (flags & F_HAS_FRAME)) { stream_reset(w, st); return; }
    /* a frame has fewer fragments than the window (ANL_ETOOBIG at the sender):
       one that claims more could never be completed and would hold the stream */
    if (frg >= st->rcv_wnd) return;

    if (!recovered) {
        uint32_t i;
        st->ack_ts = ts; ST_SET(st->out, STO_FRESH);
        /* the original of a packet FEC rebuilt, sent before the parity it
           was rebuilt from: it was reordered, not lost - the rebuild is
           taken out of the loss evidence (report). Sent after the parity
           it is a retransmission of a real loss (RACK fired before the
           rebuild's ACK arrived) */
        for (i = 0; i < FEC_REC_RING && st->fc != NULL && st->fc->fec_rec_i != 0; i++)
            if (st->fc->fec_rec[i].sn == sn && st->fc->fec_rec[i].ts != 0 && tdiff(ts, st->fc->fec_rec[i].pts) <= 0) {
                st->fc->fec_rec[i].ts = 0; st->fc->fec_spurious++; break;
            }
    }
    if (tdiff(sn, st->rcv_nxt + st->rcv_wnd) >= 0) {
        /* beyond the window. On a semi-reliable stream the sender has moved
           on: it abandoned everything below sn - rcv_wnd while we heard no
           FWD (the peer was unreachable for longer than a window of frames:
           a receiver started 25 s after the sender, or an outage). Nothing
           can be stored, but the ACK tells the sender we are alive and where
           we stand, so that it repeats the FWD now instead of at the end of
           its backoff (handle_ack; HISTORY 7). */
        if (st->mode == ANL_SEMI) ack_schedule(st);
        return;
    }
    ack_schedule(st);
    ANL_TRACE(dup, w, st, sn, recovered);
    if (tdiff(sn, st->rcv_nxt) < 0) {
        /* here already - the sender resent it without our ACKs (ACK_F_DUP).
           Or skipped: a late resend of a hole a semi stream gave up on reads
           the same, a loss the sender then does not count */
        if (!recovered) st->dup_rep = SACK_REPEAT;
        return;
    }
    if (!recovered && tdiff(sn, st->rcv_nxt) > 0) w->rx_hole_ts = ts_mark(w);  /* behind a hole: loss (or reordering) */

    if (run_find(st, sn, &w->rx_walk, &r) < 0) return;    /* the datagram's lookup budget is spent: as if lost */
    if (r && tdiff(sn, r->end) < 0) {
        /* the sender retransmitted it: it may not have heard of it, report again */
        r->rep = 0;
        if (!recovered) st->dup_rep = SACK_REPEAT;
        return;
    }

    seg = seg_new(w, len);
    if (seg == NULL) return;
    seg->sn = sn;
    seg->frg = frg;
    seg->flags = flags;
    seg->ts_sent = ts;                      /* receiver: the peer's send time (rp_segment) */
    if (!recovered) rp_packet(w, st, ts);
    if (flags & F_HAS_FRAME) {
        uint32_t ref = ST_ON(st->trk, STT_FRAME_SEEN) ? st->sm->frame_max : 0;
        seg->frame_no = extend16(frame16, ref);
        if (!ST_ON(st->trk, STT_FRAME_SEEN) || tdiff(seg->frame_no, st->sm->frame_max) > 0) st->sm->frame_max = seg->frame_no;
        ST_SET(st->trk, STT_FRAME_SEEN);
    }
    memcpy(seg->data, data, len);
    if (!rcv_link(st, seg, r)) { seg_free(w, seg); return; }
    rcv_bytes_add(w, len);

    /* a recovered fragment is cached too: a parity of its block arriving
       later must find it present, or the block is decoded again and counted
       twice in fec_recovered */
    if (ST_ON(st->cfg, STC_FEC)) {
        if (fec_rx_wanted(w, st)) fec_cache_add(st, sn, frg, flags, frame16, data, len);
        else fec_rx_free(st);
    }
    move_to_queue(w, st);
    if (ST_ON(st->cfg, STC_FEC) && !recovered) fec_retry_pending(w, st);
}

/*--------------------------------------------------------------------
 * ACK
 *-------------------------------------------------------------------*/
static int parse_una(anl_stream *st, uint32_t una)
{
    int n = 0;
    while (!QEMPTY(&st->snd_buf)) {
        anl_seg *s = qfirst_seg(&st->snd_buf);
        if (tdiff(una, s->sn) <= 0) break;
        snd_unlink(st, s);
        seg_free(st->w, s);
        n++;
    }
    return n;
}

/* RACK reordering window (DESIGN 6.3): min_rtt / 16 - queueing delay must not
 * widen it - times reo_mult, which grows after spurious RACK retransmissions;
 * at most srtt. Semi-reliable streams always use the narrowest window: a late
 * frame is as bad as a lost one, a spurious retransmission only costs bytes. */
static uint32_t reo_wnd(const anl_t *w, const anl_stream *st)
{
    uint32_t srtt = srtt_or_def(w);
    uint32_t base = w->min_rtt > 0 ? w->min_rtt : srtt;
    uint32_t mult = st->mode == ANL_SEMI ? 1u : (uint32_t)w->reo_mult;
    uint32_t r = base * mult / REO_DIV;
    return umax32(umin32(r, srtt), 1);
}

/* the time RACK measures from: the last transmission, or - for a first
 * transmission covered by FEC - the parity of its group, which the peer can
 * rebuild it from. Otherwise RACK declares it lost (and a semi-reliable
 * stream may abandon it and send FWD) while the recovery is on its way. */
static uint32_t rack_sent(const anl_seg *seg)
{
    if (seg->xmit == 1 && seg->fec_ts != 0 && tdiff(seg->fec_ts, seg->ts_sent) > 0) return seg->fec_ts;
    return seg->ts_sent;
}

/* Is there evidence against seg: a datagram sent after it has reached the
 * peer? Any stream counts - all share one datagram sequence, and the peer
 * acknowledges every stream in the same flush - so a low-rate stream is not
 * left to RTO while a busy one keeps delivering. Within the stream, segments
 * sent in the same millisecond are ordered by sn. */
static int rack_candidate(const anl_t *w, const anl_stream *st, const anl_seg *seg)
{
    uint32_t ts = rack_sent(seg);
    if (seg->xmit == 0 || seg->lost) return 0;
    /* A repeated reliable retransmission must not stay phase-locked to the
       empty part of a policer's token cycle: repeated fast retries are spaced
       by 4, 8, 16 ... ms, capped by the segment's RTO - which a lost
       retransmission backs off (flush, as for a timeout). The first fast
       retry and semi deadlines keep their original timing */
    if (st->mode == ANL_RELIABLE && seg->xmit > 1) {
        uint32_t shift = seg->xmit > 16 ? 16 : seg->xmit;
        uint32_t pause = umin32(seg->rto, 1u << shift);
        if (tdiff(w->current, seg->ts_sent) < (int32_t)pause) return 0;
    }
    if (ST_ON(w->in_f, IN_F_RACK) && tdiff(ts, w->rack_ts) < 0) return 1;
    return ST_ON(st->trk, STT_RACK) && tdiff(ts, st->rack_ts) <= 0 && tdiff(seg->sn, st->rack_hi) < 0;
}

/* RACK loss detection (RFC 8985): a segment sent before the newest delivered
 * datagram is lost once it has been outstanding for that one's RTT plus the
 * reordering window. Runs on every ACK and on every flush (the timer). The
 * walk is in the order of transmission (snd_time) and stops at the first
 * segment sent after the newest delivered one - everything later was sent
 * later still (rack_sent is never before ts_sent) - so that it costs the
 * suspects, not the window (DESIGN 6.3). */
static int rack_detect(anl_t *w, anl_stream *st)
{
    anl_node *pos;
    uint32_t wait, newest;
    int marked = 0;
    if (!w->rec.fast_retrans || !ST_ON(w->in_f, IN_F_RACK)) return 0;
    wait = w->rack_rtt + reo_wnd(w, st);
    newest = ST_ON(st->trk, STT_RACK) && tdiff(st->rack_ts, w->rack_ts) > 0 ? st->rack_ts : w->rack_ts;
    for (pos = st->snd_time.next; pos != &st->snd_time; pos = pos->next) {
        anl_seg *s = QENTRY(pos, anl_seg, tnode);
        if (tdiff(s->ts_sent, newest) > 0 || tdiff(w->current, s->ts_sent + wait) < 0) break;
        if (rack_candidate(w, st, s) && tdiff(w->current, rack_sent(s) + wait) >= 0) {
            s->lost = 1;
            st->nlost++;
            marked++;
            /* counted for congestion control now (Linux BBR does the same):
               waiting for the retransmission's ACK put the loss 1-2 RTTs
               late. Undone if the original turns up (handle_ack, Eifel). Not
               for a segment the RTO already retransmitted: after an outage
               the first ACK marks everything sent during it at once; those
               count when their recovery is acknowledged (handle_ack), spread
               over the rounds it takes */
            if (!s->lost_cnt && s->rack_rtx != RTX_RTO) {
                s->lost_cnt = 1;
                w->lost_bytes += seg_wire(s);
                /* the FEC loss estimate (DESIGN 8.5): a loss FEC did not
                   hide (or has not yet: undone if the original's ACK comes,
                   handle_ack) - whether or not the peer reports */
                if (s->xmit == 1 && ST_ON(st->cfg, STC_FEC)) fec_loss_add(w, 0, 1, 0);   /* hard only once the retransmission is confirmed (handle_ack) */
            }
        }
    }
    if (marked && w->reo_mult > 1) {
        /* shrink by one step per round trip once REO_DECAY round trips have
           passed without a spurious retransmission (RFC 8985 reo_wnd_persist) */
        uint32_t rtt = srtt_or_def(w);
        if (tdiff(w->current, w->reo_spur_ts) >= (int32_t)(REO_DECAY * rtt) && tdiff(w->current, w->reo_inc_ts) >= (int32_t)rtt) {
            w->reo_mult--;
            w->reo_inc_ts = nz(w->current);
        }
    }
    return marked;
}

/*--------------------------------------------------------------------
 * congestion control: BBRv2, PROBE_BW as in BBRv3 (DESIGN 6.8)
 *
 * Model: the bottleneck bandwidth btl_bw (max delivery rate over the last 10
 * round trips) and the round-trip propagation time min_rtt. Pacing rate =
 * pacing_gain * btl_bw, cwnd = cwnd_gain * BDP, bounded by inflight_hi after
 * congestive loss. btl_bw is also the bandwidth estimate handed to the
 * application (anl_get_stats), for example to set the encoder bitrate.
 *-------------------------------------------------------------------*/

enum { BBR_DOWN, BBR_CRUISE, BBR_REFILL, BBR_UP };    /* PROBE_BW phases (BBRv3) */

typedef struct bbr_sample {             /* the delivery rate sample of one ACK */
    int valid, app_limited;
    uint64_t prior_delivered, prior_fec;
    uint32_t prior_ts, send_ts, first_sent;
    uint32_t sent;                      /* wire bytes sent over the sample's send interval */
    uint32_t par;                       /* ... of which parity */
} bbr_sample;

/* the policer detector's pace while probing (lt_policer): a quarter above the rate per step */
static uint32_t lt_probe_rate(const anl_t *w)
{
    return sat32((uint64_t)w->lt.rate * (4u + w->lt.k) / 4u);
}

/* the model's bandwidth: btl_bw, held down by bw_lo after congestive loss -
   the max filter alone would remember a bandwidth that is gone for 10 rounds */
static uint32_t bbr_bw(const anl_t *w)
{
    uint32_t bw = w->bw_lo != 0 && w->bw_lo < w->btl_bw ? w->bw_lo : w->btl_bw;
    /* policed: the policer's rate itself - without probing
       (compute_pace_rate) the filter only saw its own pace minus the loss and
       ratcheted down; testing: at most that rate */
    if (w->lt.state == LT_POLICED) return w->lt.rate;
    /* probing above it: one step of a quarter per interval (lt_policer) */
    if (w->lt.state == LT_PROBING) return lt_probe_rate(w);
    return w->lt.state != LT_WATCH && w->lt.rate < bw ? w->lt.rate : bw;
}

/*--------------------------------------------------------------------
 * token-bucket policer detection (DESIGN 6.8)
 *
 * A token-bucket policer drops what exceeds its rate without queueing it:
 * loss without a queue, which BBR here does not take as congestion (random
 * loss on a radio link looks the same), and the send-rate credit then keeps
 * the sender above the rate with much of what it sends lost. Told apart by
 * the response (BBRv1's long-term sampling plus a test): two intervals
 * (>= BBR_LT_ROUNDS rounds and 300 ms) in a row, no queue, over 10% lost
 * (over 25% when app-limited), delivering the same rate within 1/4 - then
 * an interval paced at that rate. Halving the loss starts a probe for the
 * ceiling; a failed test holds off for 48 intervals.
 *
 * The test alone passes on any path whose capacity is above the rate: a
 * policer is a ceiling, so the test is followed by intervals paced a
 * quarter above the rate, then another quarter, and so on (LT_PROBING,
 * lt.k). Delivery stays at the rate and the excess is lost: the ceiling,
 * and the policed state starts there. Delivery follows the pace: the
 * ceiling, if there is one, is higher - the next step looks for it. After
 * BBR_LT_PROBE_MAX steps (5x the rate) the probe budget is exhausted; a
 * larger bucket or higher ceiling can still escape detection.
 *
 * The policed state does not simply expire: the same probe runs after
 * lt.span intervals. The ceiling shows again - lt.rate becomes what was
 * delivered (the policer's rate may have changed) and the policed state
 * resumes for twice as many intervals (up to BBR_LT_SPAN_MAX); after
 * BBR_LT_PROBE_MAX steps without a ceiling the policer is gone, and the
 * bandwidth filter restarts from what the last step delivered. A
 * persistent queue during a probe yields to ordinary congestion control.
 *
 * lt_policer runs at the end of every round (bbr_round_end) and keeps its
 * state in w->lt: lt.state LT_WATCH watching, LT_TESTING testing at lt.rate,
 * LT_POLICED policed at it, LT_PROBING probing above it (step lt.k). Each completed interval goes to the
 * handler of the current state (lt_watch, lt_test_verdict, lt_residual_recheck,
 * lt_policed_interval, lt_probe_step).
 *-------------------------------------------------------------------*/
/* wire bytes sent in the interval (wraps) */
static uint32_t lt_sent(const anl_t *w) { return w->sent_wire - w->lt.sent0; }

/* the interval was fed: it sent at least 7/8 of lt.rate (the byte budget divided
   first: no overflow for long intervals) */
static int lt_fed(const anl_t *w, uint64_t sent, uint32_t dur) { return sent * 8000 / 7 >= (uint64_t)w->lt.rate * dur; }

/* a rate with the residual (random) loss lt.res on top */
static uint32_t lt_comp(const anl_t *w, uint32_t rate) { return sat32((uint64_t)rate * 1000 / (1000 - w->lt.res)); }

/* the bandwidth filter restarts from a rate (the probe's delivery) */
static void bbr_reset_filter(anl_t *w, uint32_t rate)
{
    uint32_t k;
    w->n_est_reset++;
    for (k = 0; k < BBR_BW_ROUNDS; k++) w->bw_round[k] = rate;
    w->btl_bw = rate;
    w->bw_lo = 0;
}

/* the filter is trimmed to a rate: a bucket let STARTUP (or the rounds before
   a policer showed) measure a multiple of what the path carries */
static void bbr_trim_filter(anl_t *w, uint32_t rate)
{
    uint32_t k;
    w->n_est_trim++;
    for (k = 0; k < BBR_BW_ROUNDS; k++) w->bw_round[k] = umin32(w->bw_round[k], rate);
    w->btl_bw = rate;
    w->bw_lo = 0;
}

/* How old a report may be and still count as recent: its period is
   max(srtt, REPORT_MIN_MS), but a receive-only peer has no ACK RTT of its
   own and reports at RTO_DEF (200 ms), even when our RTT is much shorter */
static uint32_t bbr_report_age(const anl_t *w)
{
    return umax32(srtt_or_def(w), RTO_DEF);
}

/* the newest report arrived within that age */
static int bbr_report_fresh(const anl_t *w)
{
    return tdiff(w->current, w->prx_at) <= (int32_t)bbr_report_age(w);
}

/* the pace the policer detector sets (compute_pace_rate): the rate while
   testing or policed, the step while probing; 0 while only watching */
static uint32_t lt_pace(const anl_t *w)
{
    return w->lt.state == LT_PROBING ? lt_probe_rate(w) : w->lt.state != LT_WATCH ? w->lt.rate : 0;
}

static void lt_begin(anl_t *w, int transition)
{
    w->lt.rd = w->lt.lost = 0;
    w->lt.rounds = 0;
    w->lt.bad = 0;
    w->lt.ts = ts_mark(w);
    w->lt.sent0 = w->sent_wire;
    w->lt.infl0 = bbr_inflight_bytes(w);
    if (transition) w->lt.pace_ts = w->current;
    /* after a pace change no report has seen the new pace yet: the first
       one that has is the baseline (handle_report) */
    ST_PUT(w->lt.f, LT_F_PRX, !transition && ST_ON(w->in_f, IN_F_PRX) && tdiff(w->prx_echo, w->lt.pace_ts) >= 0 &&
        bbr_report_fresh(w));
    w->lt.prx_b0 = w->prx_bytes;
    w->lt.prx_ms0 = w->prx_ms;
    ANL_TRACE(policer_begin, w);
}

/* Just after STARTUP a round over 25% lost, delivering less than half the
   estimate, clears what the filter kept of STARTUP (a policer with a
   large bucket lets STARTUP measure a multiple of its rate). The round's
   delivery rate is where the model restarts; probing finds any more. Not
   the policer test itself: it passes whenever the rate is below the
   capacity */
/* more than pct % of what a round sent (delivered rd + lost) was lost */
static int loss_over(uint64_t rd, uint64_t lost, uint32_t pct) { return lost * 100 > (uint64_t)pct * (rd + lost); }

/* congestive loss: more than BBR_LOSS_THRESH lost while a queue stands */
static int bbr_congestive(const anl_t *w, uint64_t rd, uint64_t lost)
{
    return loss_over(rd, lost, BBR_LOSS_THRESH) && bbr_queue_signal(w);
}

static void lt_startup_trim(anl_t *w, uint64_t rd, uint64_t lost, int app_limited)
{
    if (w->lt.post_startup == 0) return;
    w->lt.post_startup--;
    /* a round of at least half the window: losses are counted when RACK
       marks them (rack_detect), and a short round of a random-loss path
       (a few segments delivered between two marks) reads far above the
       loss */
    if (!app_limited && rd > 0 && loss_over(rd, lost, 25) && rd + lost >= (uint64_t)w->cwnd * w->avg_seg / 2) {     /* over 25%: a burst or jitter makes 10% */
        uint32_t dur0 = (uint32_t)tdiff(w->current, w->round_ts);
        uint32_t r = dur0 > 0 ? sat32(rd * 1000 / dur0) : 0;
        if (r != 0 && (uint64_t)r * 2 < w->btl_bw) bbr_trim_filter(w, r);  /* random loss still delivers most of it */
        w->lt.post_startup = 0;
    }
}

/* The completed interval's delivery rate (bytes/s): the peer's reports, or
   the ACKs. Reuse a recent report only within the same pace phase; otherwise the
   first eligible report establishes a new baseline. Its echo must have
   seen the new pace, so delayed old snapshots cannot seed its samples.
   Require half an interval of receiver time, bounded span and a recent
   endpoint; a receive-only peer reports every RTO_DEF. ACKs miss what
   arrived of segments the sender had dropped meanwhile (purge_frame: a
   frame expired, drop_until_key took the rest of its GOP in flight),
   which reads the path too low (HISTORY 6). ACK-based
   without sufficient report coverage */
static uint32_t lt_interval_rate(const anl_t *w, uint32_t dur)
{
    uint32_t rate;
    uint64_t ms = w->prx_ms - w->lt.prx_ms0;
    int fresh = ST_ON(w->lt.f, LT_F_PRX) && ms * 2 >= dur && ms <= dur + bbr_report_age(w) && bbr_report_fresh(w);
    rate = fresh ? sat32((w->prx_bytes - w->lt.prx_b0) * 1000 / ms) : sat32(w->lt.rd * 1000 / dur);
    /* the peer's count is not checked against anything else: not above
       twice what was sent here meanwhile (a peer can only receive what
       was sent; twice leaves room for the reports' lag) */
    if (fresh) rate = umin32(rate, sat32((uint64_t)lt_sent(w) * 2000 / dur));
    return rate;
}

/* The interval's loss (per mille) from what it sent and what was delivered - what is
   still in flight at its end was sent but could not be delivered yet,
   what was in flight at its start is delivered in it but was sent before:
   both are taken out, or a 4-round interval is a quarter off. The losses
   counted (RACK) are mostly of what was sent before, found a round or
   more later */
static uint32_t lt_interval_loss(const anl_t *w)
{
    uint64_t sent = (uint64_t)lt_sent(w) + w->lt.infl0;
    uint64_t infl = bbr_inflight_bytes(w);
    sent = sent > infl ? sent - infl : 0;
    return sent > w->lt.rd ? (uint32_t)((sent - w->lt.rd) * 1000 / sent) : 0;
}

/* LT_TESTING from LT_FROM_RESIDUAL: a low-rate recheck of the residual loss */
static void lt_residual_recheck(anl_t *w, uint32_t dur, uint32_t loss, uint32_t counted)
{
    /* Recheck a material residual below the previously delivered rate.
       At the compensated ceiling, congestion loss and random loss are
       indistinguishable. Two well-fed, queue-free low-rate intervals
       must both halve it; a quiet interval alone must not erase real
       random loss. An inconclusive check keeps the previous estimate. */
    uint32_t residual = umin32(loss, counted);
    int valid = !w->lt.bad && lt_fed(w, lt_sent(w), dur);
    int clean = valid && loss * 2 < w->lt.res && counted * 2 < w->lt.res;
    if (clean && !ST_ON(w->lt.f, LT_F_TAIL)) {
        w->lt.prev_loss = residual;
        ST_SET(w->lt.f, LT_F_TAIL);
    } else {
        ST_PUT(w->lt.f, LT_F_RES_CHECKED, (uint8_t)valid);
        w->lt.rate = w->lt.save_btl;
        if (clean) {
            residual = umax32(residual, w->lt.prev_loss);
            w->lt.rate = sat32((uint64_t)w->lt.rate * (1000 - w->lt.res) / (1000 - residual));
            w->lt.res = residual;
        }
        w->lt.state = LT_PROBING;
        w->lt.from = LT_FROM_RETEST;
        w->lt.k = 1;
        ST_CLR(w->lt.f, LT_F_TAIL);
        ST_SET(w->lt.f, LT_F_SKIP);
    }
    w->lt.prev_rate = 0;
}

/* LT_TESTING: the capacity test interval, paced at lt.rate */
static void lt_test_verdict(anl_t *w, uint32_t dur, uint32_t rate, uint32_t loss, uint32_t counted)
{
    /* A capacity retest must actually offer >=7/8 of its requested rate,
       with no queue signal. Dividing the byte budget first avoids an
       overflow for long intervals. The initial test is app-limited for
       a media stream whose encoder follows the estimate (down to the
       test rate): it counts when at least half the test rate was sent -
       random loss does not halve at any rate, and the probe that
       follows measures the ceiling */
    uint64_t sent = lt_sent(w);
    /* supplied: enough was sent to judge the test - half its rate for
       the initial one (an app-limited encoder), 7/8 and no queue for a
       retest; a verdict needs a network-limited interval or a supplied
       one, a retest always a supplied one */
    int supplied = w->lt.from != LT_FROM_RETEST ? sent * 2000 >= (uint64_t)w->lt.rate * dur
                                   : !(w->lt.bad & LT_BAD_QUEUE) && lt_fed(w, sent, dur);
    int verdict_ok = w->lt.from == LT_FROM_RETEST ? supplied : !(w->lt.bad & LT_BAD_APP) || supplied;
    if (loss * 2 < w->lt.ref_loss && verdict_ok) {
        /* what is still lost at the policer's rate is random loss: send
           that much more, or random loss on top would pace below the
           rate. The smaller of the two measures: what was sent includes
           the retransmissions of the intervals before, what was counted
           includes their tail (RACK, a round late) */
        w->lt.res = umin32(umin32(loss, counted), 500);
        ST_CLR(w->lt.f, LT_F_RES_CHECKED);
        w->lt.rate = lt_comp(w, w->lt.rate);
        w->lt.state = LT_PROBING;                            /* look for the ceiling: a quarter above it */
        w->lt.k = 1;
        if (w->lt.from == LT_FROM_RETEST) {
            w->lt.span = BBR_LT_SPAN;
            w->lt.recover_rate = umax32(w->lt.recover_rate, w->lt.save_btl);
        } else w->lt.from = LT_FROM_INITIAL;
        w->lt.hold = 0;
        ST_CLR(w->lt.f, LT_F_TAIL);
        ST_SET(w->lt.f, LT_F_SKIP);
        if (w->lt.span == 0) w->lt.span = BBR_LT_SPAN;
    }
    else if (w->lt.from == LT_FROM_INITIAL && !supplied && (w->lt.bad & LT_BAD_APP) && !(w->lt.bad & LT_BAD_QUEUE) && !ST_ON(w->lt.f, LT_F_FEED_WAIT)) {
        /* A short test can fall between key frames after the encoder
           has cut back. Keep this same test pace for one more interval
           before giving it up; never extend an above-rate probe. */
        ST_SET(w->lt.f, LT_F_FEED_WAIT);
    }
    else if (w->lt.from == LT_FROM_INITIAL && !ST_ON(w->lt.f, LT_F_RETEST) && !(w->lt.bad & LT_BAD_QUEUE) &&
             lt_fed(w, sent, dur) &&
             below(rate, umin32(w->lt.rate, sat32(sent * 1000 / dur)), 7, 8)) {
        /* Paced at the rate and fed, it delivered under 7/8 of both the
           rate and what it sent: the ceiling is lower. The detection
           intervals had a draining bucket on top of it (HISTORY 5). Once
           more at what this interval delivered; random loss over an eighth
           fails again */
        ST_SET(w->lt.f, LT_F_RETEST);
        w->lt.rate = rate;
        ST_SET(w->lt.f, LT_F_SKIP);
    }
    else if (w->lt.from == LT_FROM_RETEST) {
        /* No valid evidence that slowing removed the excess loss.
           Restore the confirmed ceiling and keep the existing probe
           schedule; repeated failed trials also depress random-loss
           throughput even when each one restores the rate afterwards. */
        w->lt.rate = w->lt.save_btl;
        w->lt.state = LT_POLICED; w->n_est_policed++;
        w->lt.hold = w->lt.left;
        ST_SET(w->lt.f, LT_F_SKIP);
    }
    else {
        w->lt.state = LT_WATCH;
        /* an app-limited interval short of half the rate is no verdict:
           a short hold, not the 48 intervals of a random-loss verdict */
        w->lt.hold = (w->lt.bad & LT_BAD_APP) && !supplied ? BBR_LT_SPAN : BBR_LT_HOLD;
        /* the loss is random: the estimate from before the test stands
           for another filter window (the test's samples, paced at the
           rate, had taken the filter down to it - heavy20 video on time
           99 -> 96%) */
        w->bw_round[w->bw_idx] = umax32(w->bw_round[w->bw_idx], w->lt.save_btl);
        w->btl_bw = umax32(w->btl_bw, w->lt.save_btl);
    }
    w->lt.prev_rate = 0;
}

/* LT_PROBING: probing above the rate, step lt.k */
static void lt_probe_step(anl_t *w, uint32_t dur, uint32_t rate, uint32_t loss)
{
    /* Paced lt.rate * (4 + k) / 4, a share k / (4 + k) of what is sent is
       above the rate. A ceiling drops it: the loss rises by that much
       over the residual (lt.res). Random loss does not depend on the pace
       - it is the rise that tells. Half the share: a jittery ceiling
       drops less */
    uint32_t excess = 1000u * w->lt.k / (4u + w->lt.k);
    uint32_t sent_rate = sat32((uint64_t)lt_sent(w) * 1000 / dur);
    /* A window stall can leave a tail below the offered probe rate with
       little loss: its low delivery does not measure the ceiling. Keep
       the old rate without lengthening the retry interval. Still use a
       lossy tail when capacity really fell, even if sending slowed.
       Use the first step's loss margin at every k: a larger nominal
       probe must not make a 15% lossy, underfed tail look loss-free. */
    int tail_limited = ST_ON(w->lt.f, LT_F_TAIL) && loss < w->lt.res + 100 &&
        below(sent_rate, lt_probe_rate(w), 7, 8);
    /* At a newly higher ceiling delivery may flatten without a >1/32
       fall in any single step. Each nominal step grows by at least 1/20
       within the probe budget; <=1/32 delivery growth with rising excess
       loss is also a ceiling signal, but only with sufficient offered
       load. Otherwise a pacing/window stall could mimic the plateau. */
    int plateau = (uint64_t)rate <= (uint64_t)w->lt.prev_rate + w->lt.prev_rate / 32 &&
        !below(sent_rate, lt_probe_rate(w), 7, 8);
    /* Delivery collapsed under a quarter of the rate with a queue
       signal: a stall (the path or the provider dropped out for a few
       hundred ms), not a bottleneck's queue - a FIFO queues while it
       delivers its capacity. No verdict, as for too little offered
       load (HISTORY 4) */
    int stalled = (w->lt.bad & LT_BAD_QUEUE) && (uint64_t)rate * 4 < w->lt.rate;
    if ((w->lt.bad & LT_BAD_QUEUE) && !stalled) {
        /* A single queued round can taint a whole short-RTT interval.
           When the 300 ms floor dominates its duration, repeat this
           bounded step before discarding an established ceiling. Initial
           detection and RTT-paced intervals retain their queue response. */
        if (w->lt.from == LT_FROM_INITIAL || bbr_rtt(w) >= BBR_LT_MS / BBR_LT_ROUNDS || ST_ON(w->lt.f, LT_F_QUEUE)) {
            w->lt.state = LT_WATCH;
            w->lt.hold = BBR_LT_HOLD;
            w->lt.span = 0;
            ST_CLR(w->lt.f, LT_F_TAIL);
        }
        ST_SET(w->lt.f, LT_F_QUEUE);
        w->lt.prev_rate = 0;
    } else if ((w->lt.bad & LT_BAD_APP) || tail_limited || stalled) {  /* insufficient offered load: no verdict */
        /* The rate the test passed at stands as the ceiling until the
           next probe - the first confirmation too: giving it up left a
           media stream (its encoder cut back after the step's loss, so
           the tail was underfed) at 3-10x a 10 Mbit policer for minutes
           with most of what it sent lost */
        w->lt.state = LT_POLICED; w->lt.left = w->lt.span; w->n_est_policed++;
        ST_CLR(w->lt.f, LT_F_TAIL);
    } else if (ST_ON(w->lt.f, LT_F_TAIL)) {
        /* the tail: the same pace for an interval with the bucket empty
           (the interval that showed the ceiling delivered the bucket the
           policed state had refilled on top of the rate). Its delivery,
           plus the residual, is the policer's rate; not below 7/8 of the
           estimate - one tail can be unlucky, the next probe measures
           again */
        uint32_t r = lt_comp(w, rate);
        w->lt.rate = umax32(umin32(r, lt_probe_rate(w)), w->lt.rate / 8 * 7);
        w->lt.state = LT_POLICED; w->n_est_policed++;
        /* A recently lower ceiling needs timely recovery probes. Once
           it is back within 1/8 of the former value, normal backoff resumes. */
        if (w->lt.recover_rate && !below(w->lt.rate, w->lt.recover_rate, 7, 8))
            w->lt.recover_rate = 0;
        w->lt.left = w->lt.span;
        w->lt.span = umin32(w->lt.span * 2, w->lt.recover_rate ? BBR_LT_SPAN : BBR_LT_SPAN_MAX);
        ST_CLR(w->lt.f, LT_F_TAIL);
    } else if (loss >= w->lt.res + excess / 2 ||
               (w->lt.prev_rate != 0 && sent_rate >= w->lt.prev_rate &&
                (rate < w->lt.prev_rate - w->lt.prev_rate / 32 || plateau) &&
                loss >= w->lt.res + 100)) {
        /* A bucket can empty well above the old estimate: the larger
           k's loss threshold would keep rising while delivery falls.
           Stop also when offered load still covers the previous step's
           delivery, delivery falls >1/32 (or plateaus at sufficient
           load) and loss rises >=100 per mille above the residual
           (the first step's half-excess threshold).
           Neither a delivery dip nor residual random loss alone counts. */
        ST_SET(w->lt.f, LT_F_TAIL);                             /* the ceiling: measure it */
    } else if (++w->lt.k <= BBR_LT_PROBE_MAX) {
        w->lt.prev_rate = rate;
        ST_SET(w->lt.f, LT_F_SKIP);                             /* delivered: the ceiling, if any, is higher - the next step */
    } else {
        /* BBR_LT_PROBE_MAX steps (5x the rate) without a measured ceiling
           (confirming a test: none at the rate it passed at, 48
           intervals without suspicion; the policed state's: it is
           gone, the filter restarts from what the last step delivered) */
        w->lt.state = LT_WATCH;
        w->lt.hold = w->lt.from == LT_FROM_INITIAL ? BBR_LT_HOLD : 0;
        w->lt.span = 0;
        bbr_reset_filter(w, rate);
    }
    if (!(w->lt.bad & LT_BAD_QUEUE) || w->lt.state != LT_PROBING) ST_CLR(w->lt.f, LT_F_QUEUE);
    if (w->lt.state != LT_PROBING || ST_ON(w->lt.f, LT_F_TAIL)) w->lt.prev_rate = 0;
}

/* LT_POLICED: an interval paced at the confirmed rate */
static void lt_policed_interval(anl_t *w, uint32_t dur, uint32_t rate, uint32_t loss, uint32_t counted)
{
    uint32_t compensated = lt_comp(w, rate);
    int lower_residual = !w->lt.bad && !above(loss, w->lt.res, 7, 8) && !above(counted, w->lt.res, 7, 8) &&
                         lt_fed(w, lt_sent(w), dur);
    /* Two agreeing, network-limited intervals must show a substantial
       delivery fall and excess loss by both accounting methods. A mixed
       transition interval is not paired with the new steady rate. */
    int reduced = !w->lt.hold && !w->lt.bad &&
                  loss >= w->lt.res + 100 && counted >= w->lt.res + 100 &&
                  compensated > 0 && below(compensated, w->lt.rate, 3, 4);
    w->lt.res_low = lower_residual ? (uint8_t)umin32(w->lt.res_low + 1u, 2) : 0;
    if (w->lt.hold) w->lt.hold--;
    if (reduced && w->lt.prev_rate != 0 &&
        (uint64_t)umin32(compensated, w->lt.prev_rate) * 8 >=
        (uint64_t)umax32(compensated, w->lt.prev_rate) * 7) {
        /* Verify a capacity fall by its response to a lower sending rate,
           reusing the existing one-interval loss-halving test. Here the
           saved value is the confirmed rate, rather than the bw filter. */
        w->lt.save_btl = w->lt.rate;
        w->lt.rate = umax32(compensated, w->lt.prev_rate);
        w->lt.ref_loss = umin32(loss, counted);
        w->lt.state = LT_TESTING;
        w->lt.from = LT_FROM_RETEST;
        w->lt.prev_rate = 0;
        ST_SET(w->lt.f, LT_F_SKIP);
    } else {
        w->lt.prev_rate = reduced ? compensated : 0;
        if (--w->lt.left == 0) {
            if (w->lt.res >= 20 && (!ST_ON(w->lt.f, LT_F_RES_CHECKED) || w->lt.res_low >= 2)) {
                /* Below the old delivered rate, rather than its loss-
                   compensated rate. Reuse the periodic probe schedule:
                   check each new estimate once, and repeat only with
                   persistent evidence of lower loss. */
                w->lt.save_btl = w->lt.rate;
                w->lt.rate = umax32(1, sat32((uint64_t)w->lt.rate * (1000 - w->lt.res) * 7 / 8000));
                w->lt.state = LT_TESTING;
                w->lt.from = LT_FROM_RESIDUAL;
            } else {
                w->lt.state = LT_PROBING; w->lt.k = 1; w->lt.from = LT_FROM_RETEST;
            }
            ST_CLR(w->lt.f, LT_F_TAIL); ST_SET(w->lt.f, LT_F_SKIP);
            w->lt.prev_rate = 0;
        }
    }
}

/* LT_WATCH: watching for two intervals in a row that lose heavily and deliver
   the same rate - a policer's signature; the test follows */
static void lt_watch(anl_t *w, uint32_t rate, uint32_t counted)
{
    if (w->lt.hold > 0) { w->lt.hold--; return; }
    if (ST_ON(w->rate.f, CS_F_SHORT) || (w->lt.bad & LT_BAD_QUEUE) || counted <= ((w->lt.bad & LT_BAD_APP) ? 250u : 100u)) {
        w->lt.prev_rate = 0;
        return;
    }
    /* During capacity_short, expiring frames and the source cutting
       back contaminate the loss-halving test. A short FIFO can pass it
       at a tiny rate, then the shortage prevents feeding any recovery
       probe. Wait until media supply has recovered. */
    /* over 10% lost, rates within 1/4: a test costs one interval at the
       delivery rate, and the test itself tells a policer from random
       loss; stricter thresholds missed a jittery uplink.
       App-limited intervals count at over a quarter lost: what was
       delivered is then what the path took, whatever the sender had
       left over (a media stream is app-limited in nearly every interval
       while 3-10x a policer's rate is paced for its bursts), and no
       random loss does that - a small flow's 5% reads over 10% in an
       interval now and then, and the test's loss regresses to the mean */
    /* The test starts after STARTUP: a STARTUP interval is evidence, the
       second of the pair and the test are not. In STARTUP the encoder
       is still ramping and the losses are STARTUP's own overshoot, so a
       test there confirms a false ceiling. A policer's pair spans
       STARTUP's exit or follows it (HISTORY 3) */
    if (w->bbr_state != ANL_BBR_STARTUP && w->lt.prev_rate != 0 &&
        rate + w->lt.prev_rate / 4 >= w->lt.prev_rate && rate <= w->lt.prev_rate + w->lt.prev_rate / 4) {
        w->lt.state = LT_TESTING;
        w->lt.from = LT_FROM_INITIAL;
        ST_CLR(w->lt.f, LT_F_RETEST);
        ST_CLR(w->lt.f, LT_F_FEED_WAIT);
        ST_SET(w->lt.f, LT_F_SKIP);
        w->lt.rate = (uint32_t)(((uint64_t)rate + w->lt.prev_rate) / 2);
        w->lt.ref_loss = (counted + w->lt.prev_loss) / 2;
        w->lt.save_btl = w->btl_bw;
    } else {
        w->lt.prev_rate = rate;
        w->lt.prev_loss = counted;
    }
}

static void lt_policer(anl_t *w, uint64_t rd, uint64_t lost, int app_limited)
{
    uint32_t dur, rate, loss, counted, prior_pace;
    if (w->lt.ts == 0) lt_begin(w, 1);
    lt_startup_trim(w, rd, lost, app_limited);
    /* the first round at a new pace is the transition: what was in flight at
       the old pace is still being dropped and would be the new interval's
       loss; it is left out */
    if (ST_ON(w->lt.f, LT_F_SKIP)) {
        ST_CLR(w->lt.f, LT_F_SKIP);
        lt_begin(w, 0);
        return;
    }
    w->lt.rd += rd;
    w->lt.lost += lost;
    w->lt.rounds++;
    if (app_limited) w->lt.bad |= LT_BAD_APP;
    if (bbr_queue_signal(w)) w->lt.bad |= LT_BAD_QUEUE;
    dur = (uint32_t)tdiff(w->current, w->lt.ts);
    if (w->lt.rounds < BBR_LT_ROUNDS || dur < BBR_LT_MS) return;
    /* Intervals ending within LT_GAP_MS of a resumed input gap are dropped:
       the outage's losses, abandoned frames and backlog retransmissions read
       as a policer. A real policer is found that much later */
    if (ts_within(w, w->lt.gap_ts, LT_GAP_MS)) {
        w->lt.prev_rate = 0;
        lt_begin(w, 1);
        return;
    }
    rate = lt_interval_rate(w, dur);
    /* Two bases: the rate may be the reports' (what arrived), counted and
       loss below are ACK-based (what was acknowledged and marked lost), and
       the test's supply is what was sent here */
    counted = w->lt.rd + w->lt.lost > 0 ? (uint32_t)(w->lt.lost * 1000 / (w->lt.rd + w->lt.lost)) : 0;
    loss = lt_interval_loss(w);
    /* the completed interval before the decision, and (below) after it while
       its counters are still intact */
    prior_pace = lt_pace(w);
    ANL_TRACE(policer, w, dur, rate, loss, counted, 0);
    if (w->lt.state != LT_PROBING) ST_CLR(w->lt.f, LT_F_QUEUE);
    if (w->lt.state != LT_POLICED) w->lt.res_low = 0;
    if (w->lt.state == LT_TESTING && w->lt.from == LT_FROM_RESIDUAL) lt_residual_recheck(w, dur, loss, counted);
    else if (w->lt.state == LT_TESTING) lt_test_verdict(w, dur, rate, loss, counted);
    else if (w->lt.state == LT_PROBING) lt_probe_step(w, dur, rate, loss);
    else if (w->lt.state == LT_POLICED) lt_policed_interval(w, dur, rate, loss, counted);
    else lt_watch(w, rate, counted);
    ANL_TRACE(policer, w, dur, rate, loss, counted, 1);
    lt_begin(w, lt_pace(w) != prior_pace);
}

/* The RTT the model works with: min_rtt, but not below the update interval.
 * RTT samples are taken against the time of the last anl_update, up to an
 * interval old when a datagram arrives in between: on a path of a few ms a
 * too small sample collapsed cwnd (2 x bw x min_rtt) and the delivery rate
 * with it. The model also allows for the periodic flush interval. */
static uint32_t bbr_rtt(const anl_t *w)
{
    return umax32(w->min_rtt, (uint32_t)w->interval);
}

static uint64_t bbr_bdp(const anl_t *w)
{
    return (uint64_t)bbr_bw(w) * bbr_rtt(w) / 1000;
}

static uint64_t bbr_inflight_bytes(const anl_t *w)
{
    return (uint64_t)w->inflight_segs * w->avg_seg;
}

/* how far above the model's RTT a sample reads as queueing: a quarter, at least 5 ms */
static uint32_t bbr_queue_margin(const anl_t *w) { return umax32(bbr_rtt(w) / 4, 5); }

/* A queue has built up: even the smallest RTT sample of the last round is
 * well above min_rtt. Jitter makes single samples high, but some samples of
 * a round stay low; a standing queue raises all of them. Tells congestive
 * loss from random (radio) loss. */
static int bbr_queue_signal(const anl_t *w)
{
    return w->min_rtt > 0 && w->prev_round_min_rtt > bbr_rtt(w) + bbr_queue_margin(w);
}

/* a window in bytes, bounded by inflight_hi, as segments (at most ANL_MAX_WND) */
static uint32_t bbr_wnd_segs(const anl_t *w, uint64_t bytes)
{
    if (w->inflight_hi != 0 && bytes > w->inflight_hi) bytes = w->inflight_hi;
    return umin32(sat32(bytes / w->avg_seg), ANL_MAX_WND);
}

/* ACK aggregation (BBRv2 extra_acked): the bytes the ACKs bring beyond the
 * model's rate since an epoch began, the largest over the last
 * BBR_AGG_ROUNDS..2x rounds; at most cwnd (one window cannot come back
 * twice). On a radio uplink the ACKs come in bursts after stalls, most
 * round trips a multiple of min_rtt (4G: 150 ms on a minimum of 41): a window
 * of 2 x bw x min_rtt then delivered half the model's rate, each round's
 * sample lowered the model and the window with it, down to 4..7 segments
 * and 20 KB/s. Every datagram's ACKs (bbr_on_ack) */
static void bbr_update_aggregation(anl_t *w, int round_start)
{
    uint64_t now = w->delivered + w->delivered_fec, acked = now - w->agg.last, expected = 0;
    w->agg.last = now;
    if (round_start && ++w->agg.rounds >= BBR_AGG_ROUNDS) {
        w->agg.rounds = 0;
        w->agg.idx ^= 1;
        w->agg.extra[w->agg.idx] = 0;
    }
    if (acked == 0) return;
    if (w->agg.epoch_ts != 0) {
        int32_t el = tdiff(w->current, w->agg.epoch_ts);
        expected = (uint64_t)bbr_bw(w) * (uint32_t)(el > 0 ? el : 0) / 1000;
    }
    /* the ACKs kept up with no more than the model's rate: a new epoch here */
    if (w->agg.epoch_ts == 0 || w->agg.epoch_acked <= expected) {
        w->agg.epoch_acked = 0;
        w->agg.epoch_ts = ts_mark(w);
        expected = 0;
    }
    w->agg.epoch_acked += acked;
    if (w->agg.epoch_acked > expected) {
        uint64_t extra = w->agg.epoch_acked - expected, cap = (uint64_t)w->cwnd * w->avg_seg;
        if (extra > cap) extra = cap;
        if (extra > w->agg.extra[w->agg.idx]) w->agg.extra[w->agg.idx] = sat32(extra);
    }
}

/* the window's allowance for ACK aggregation, at most BBR_AGG_MAX_MS at the
 * model's rate. Less two update intervals: sending and ACKs go in interval
 * steps, which bbr_rtt's floor and the quanta already allow for. In full on
 * a path of a few ms the window, the queue and the audio's delay grew by 20
 * ms at 800 kbit (audio on time 97% -> 94%) */
static uint64_t bbr_agg_bytes(const anl_t *w)
{
    uint64_t e = umax32(w->agg.extra[0], w->agg.extra[1]), cap = (uint64_t)bbr_bw(w) * BBR_AGG_MAX_MS / 1000;
    uint64_t q = (uint64_t)bbr_bw(w) * w->interval * 2 / 1000;
    e = e > q ? e - q : 0;
    return e < cap ? e : cap;
}

static void bbr_set_cwnd(anl_t *w)
{
    uint32_t segs;
    if (w->btl_bw == 0 || w->min_rtt == 0) {
        segs = w->init_cwnd;
    } else {
        uint64_t bdp = bbr_bdp(w);
        segs = bbr_wnd_segs(w, bdp * w->cwnd_gain / BBR_UNIT + 3u * w->avg_seg + bbr_agg_bytes(w));  /* + send / ACK quanta */
        /* ... and not below what carries the model's rate over the smoothed
           round trip, as far as BBR_JITTER_MS above the model's. On a radio
           path most round trips are a multiple of min_rtt (Wi-Fi: srtt
           16..180 ms on a minimum of 8) with nothing queued - and whether
           something is, the smallest sample of a round does not tell there
           (bbr_queue_signal read true on 7 rounds of 10). At 2 x bw x min_rtt
           the window, not the path, set the delivery rate: 11..20 segments,
           the model at 4.4 Mbit/s where the path gave 7.7, a 400 kB frame
           2 s on the wire. The aggregation allowance does not reach that
           far: it is at most a window, less two intervals. Bounded, because
           over a real queue it is as much more of it; no difference at
           50 ms of min_rtt and up. */
        segs = umax32(segs, bbr_wnd_segs(w, (uint64_t)bbr_bw(w) * umin32((uint32_t)w->rx_srtt, bbr_rtt(w) + BBR_JITTER_MS) / 1000 +
                                            3u * w->avg_seg));
        if (w->bbr_state == ANL_BBR_PROBE_RTT)          /* BBRv2: half the BDP, not 4 packets */
            segs = umin32(segs, (uint32_t)(bdp / 2 / w->avg_seg));
    }
    if (bbr_headroom(w) || bbr_unmeasured(w)) segs = umax32(segs, w->init_cwnd);  /* room for an app-limited burst */
    /* ... and a window for the rate bursts go out at: on a short path the
       model's BDP (the application's average rate) held a key frame to 13
       segments per RTT, 20 ms instead of 5 */
    if (bbr_burst(w) && w->min_rtt != 0)
        segs = umax32(segs, bbr_wnd_segs(w, (uint64_t)w->burst_bw * bbr_rtt(w) / 1000u * 2u + 3u * w->avg_seg));
    if (tdiff(w->round_count, w->rto_round) < 0)        /* after an RTO: packet conservation */
        segs = umin32(segs, umax32(w->rto_inflight, BBR_MIN_CWND));
    w->cwnd = umax32(segs, BBR_MIN_CWND);
}

static void bbr_set_phase(anl_t *w, int phase)
{
    static const uint16_t gain[4] = { BBR_DOWN_GAIN, BBR_UNIT, BBR_UNIT, BBR_UP_GAIN };
    w->probe_phase = phase;
    w->phase_ts = w->current;
    w->pacing_gain = gain[phase];
    if (phase == BBR_DOWN) {                            /* schedule the next probe */
        uint8_t r[2];
        prng_bytes(w, r, 2);
        w->probe_ts = w->current + BBR_PROBE_WAIT_MS + (uint32_t)((r[0] << 8 | r[1]) % 1001);
        w->probe_round = w->round_count;
    } else if (phase == BBR_REFILL) {
        w->bw_lo = 0;                                   /* about to probe: forget the lower bound */
        w->phase_round = w->round_count + 1;
    } else if (phase == BBR_UP) {
        w->up_bw = w->btl_bw;
        w->up_stall = 0;
    }
}

/* BBRv3: probe after 2..3 s, or sooner at a small BDP - after as many
   rounds as the BDP has packets (at most 63), the pace at which Reno would
   grow cwnd by one BDP. Without it bw_lo, cut on every lossy round, would
   outlive the bandwidth filter on long lossy paths and the model would
   shrink to nothing between probes. */
static int bbr_probe_due(const anl_t *w)
{
    uint32_t pkts = umin32(umin32(sat32(bbr_bdp(w) / w->avg_seg), w->cwnd), 63);
    return ST_ON(w->rate.f, CS_F_PROBE) || tdiff(w->current, w->probe_ts) >= 0 || tdiff(w->round_count, w->probe_round) >= (int32_t)pkts;
}

static void bbr_enter_probe_bw(anl_t *w)
{
    w->bbr_state = ANL_BBR_PROBE_BW;
    w->cwnd_gain = BBR_CWND_GAIN;
    bbr_set_phase(w, BBR_DOWN);
}

/* PROBE_RTT: pace at the estimate, cwnd to half the BDP (bbr_set_cwnd) once
 * inflight is down to it, for BBR_PROBE_RTT_MS and a round (bbr_update_state) */
static void bbr_enter_probe_rtt(anl_t *w)
{
    w->bbr_state = ANL_BBR_PROBE_RTT;
    w->pacing_gain = BBR_UNIT;
    w->cwnd_gain = BBR_CWND_GAIN;
    w->probe_rtt_done_ts = 0;
}

/* min_rtt over BBR_MIN_RTT_WIN; when it expires, PROBE_RTT drains the queue */
/* rtt stood behind a standing queue, not a radio link's jitter: at least
 * twice the path's RTT and four margins above (RTT 40..180 ms without a
 * queue: a round of a few samples, a quarter of the ACKs lost, read all high
 * now and then). Three rounds of it in a row: q_rounds */
static int behind_queue(const anl_t *w, uint32_t rtt)
{
    return w->min_rtt > 0 && rtt > 2 * bbr_rtt(w) + 4 * bbr_queue_margin(w);
}

static void bbr_update_min_rtt(anl_t *w, int32_t rtt, int wake)
{
    int expired = w->min_rtt != 0 && tdiff(w->current, w->min_rtt_ts) > BBR_MIN_RTT_WIN;
    /* Behind a standing queue every sample is high: an expired minimum
       took the next one (880 ms over 5 on a Wi-Fi that slowed down, 1535 ms
       in PROBE_RTT), and the BDP - and the burst window over it - put cwnd
       at 5000..8000 segments. Behind a standing queue (q_rounds; on a 2 ms
       path any queue doubles the RTT) a sample over twice the minimum
       re-times it once instead; PROBE_RTT, when not app-limited, drains and may find a
       lower one meanwhile; the next expiry takes it (a longer path is real) */
    if (expired && w->q_rounds >= 3 && (uint32_t)rtt > 2 * w->min_rtt + bbr_queue_margin(w) && !w->min_rtt_kept) {
        w->min_rtt_ts = w->current;
        w->min_rtt_kept = 1;
        if (w->bbr_state != ANL_BBR_PROBE_RTT && w->app_limited == 0) bbr_enter_probe_rtt(w);
        return;
    }
    if (w->min_rtt == 0 || (uint32_t)rtt <= w->min_rtt || expired) w->min_rtt_kept = 0;
    /* a sample of what was sent on waking from silence does not replace an
       expired minimum: a radio link's wake-up is in it (4G with a still
       screen: min_rtt 855..1106 ms over 41, above srtt, cwnd 1700 and the
       RTO 2.4 s). Idle time does not age the minimum either: kept expired,
       the first sample of the traffic that follows took it and PROBE_RTT
       halved the window under a key frame. A lower sample still counts */
    if (expired && wake && (uint32_t)rtt > w->min_rtt) { w->min_rtt_ts = w->current; return; }
    if (w->min_rtt == 0 || (uint32_t)rtt <= w->min_rtt || expired) {
        /* a new value no PROBE_RTT has seen yet - below what the last one
           saw. Not merely below the current min_rtt: a flat-queue probe sets
           min_rtt to the drained round's RTT, a few ms above the path when
           the pipe does not fully drain, and the 10 s expiry takes any
           sample; the path's own RTT then read as new every few seconds and
           re-armed the probe against the same standing queue */
        if (w->min_rtt == 0 ||
            ((uint32_t)rtt < w->min_rtt && (w->path.probed_rtt == 0 || (uint32_t)rtt < w->path.probed_rtt)))
            ST_CLR(w->bbr_f, BBR_F_RTT_PROBED);
        w->min_rtt = umax32((uint32_t)rtt, 1);
        w->min_rtt_ts = w->current;
    }
    /* an app-limited sender keeps no queue: its samples are the propagation
       time already, and halving cwnd would only make frames wait */
    if (expired && w->bbr_state != ANL_BBR_PROBE_RTT && w->app_limited == 0) bbr_enter_probe_rtt(w);
}

/* The path's RTT went up (route change, new link): every round now looks
   queued against the old min_rtt for up to BBR_MIN_RTT_WIN, and random
   loss looks congestive - each round would cut the model by 0.7 until
   nothing is left. The two differ in the delivery rate while we cut: at a
   bottleneck that got slower it stays at the link rate (the queue stays
   full until we are below it), on a longer path it falls with each cut.
   BBR_PATH_ROUNDS congestive rounds, each delivering 15% less than the
   one before (or app-limited), while the queue signal stays (rounds
   without loss in between do not reset the count, only the queue going
   away does): take the round's RTT as min_rtt and undo the cuts (btl_bw
   still holds the rate). The rounds counted must also agree on the RTT
   (within a quarter): a longer path's RTT stays put while we cut, a
   queue's moves with the cuts. And each counted round must deliver less
   than the last one counted */
static void bbr_path_rtt(anl_t *w, uint64_t rd, uint64_t lost, uint32_t rate, int app_limited)
{
    int cong = bbr_congestive(w, rd, lost);
    /* an app-limited sender builds no queue at all: counts too */
    if (cong && (app_limited || (w->last_round_rate != 0 && below(rate, w->last_round_rate, 85, 100)))) {
        /* "less than the one before" is the last round counted, not the
           last round: between them a bursty sender's rate goes up and
           down (video), and a slower bottleneck's would pass on the way
           down (5000 -> 1000 kbps: 75, 62, 70 KB/s counted 3) */
        uint32_t r = w->prev_round_min_rtt;
        int same_path = r + r / 4 >= w->path.qfall_rtt && w->path.qfall_rtt + w->path.qfall_rtt / 4 >= r;
        int falling = app_limited || below(rate, w->path.qfall_rate, 85, 100);
        if (w->path.qfall == 0 || (same_path && falling)) w->path.qfall++;
        else w->path.qfall = 1;
        w->path.qfall_rtt = r;
        w->path.qfall_rate = rate;
    }
    else if (!bbr_queue_signal(w)) w->path.qfall = 0;
    if (w->path.qfall >= BBR_PATH_ROUNDS) {
        w->min_rtt = w->prev_round_min_rtt;
        w->min_rtt_ts = w->current;
        w->bw_lo = 0;
        w->inflight_hi = 0;
        w->path.qfall = 0;
    }
    /* The same without loss: the round RTT sits above 1.25x min_rtt while
       we pace at or below the estimate (DOWN, CRUISE) and does not move
       from one round to the next. Either a standing queue or the path -
       passively the two look alike, so ask the network: PROBE_RTT now
       instead of at the 10 s expiry, and take the drained RTT as min_rtt
       (bbr_update_state). A queue drains and the old min_rtt comes back;
       the path does not. Once per min_rtt value (min_rtt_probed): a
       sender whose bursts keep a standing queue at the bottleneck would
       otherwise drain it every few seconds, each drain holding the
       control stream behind the minimum cwnd */
    if (!cong && bbr_queue_signal(w) && w->bbr_state == ANL_BBR_PROBE_BW && w->probe_phase <= BBR_CRUISE) {
        uint32_t r = w->prev_round_min_rtt;
        int flat = r + r / 16 >= w->path.qflat_rtt && w->path.qflat_rtt + w->path.qflat_rtt / 16 >= r;
        if (w->path.qflat == 0 || flat) w->path.qflat++;
        else w->path.qflat = 1;
        w->path.qflat_rtt = r;
        if (w->path.qflat > BBR_PATH_ROUNDS && !app_limited && !ST_ON(w->bbr_f, BBR_F_RTT_PROBED) &&
            tdiff(w->current, w->min_rtt_ts) >= 1000) {
            w->path.qflat = 0;
            ST_SET(w->bbr_f, BBR_F_QFLAT_PROBE);
            bbr_enter_probe_rtt(w);
        }
    } else w->path.qflat = 0;
}

/* a new round trip begins: bandwidth filter slot, loss bounds, STARTUP exit */
static void bbr_check_full_bw(anl_t *w, uint64_t rd, uint64_t lost, uint32_t rrate, int app_limited)
{
    if (w->bbr_state != ANL_BBR_STARTUP || ST_ON(w->bbr_f, BBR_F_FULL_BW)) return;
    /* STARTUP ends when the bandwidth stops growing by 25% for 3 rounds - or
       when a round lost over 40% of what it sent: a policer's bucket lets the
       doubling run far past its rate. Only once the model has grown to 4x the
       initial rate: a path that dropped everything in its first second
       otherwise left STARTUP at almost nothing. No inflight bound: the loss
       may be random */
    if (w->min_rtt != 0 &&
        (uint64_t)w->btl_bw * w->min_rtt >= 4000ull * w->init_cwnd * w->mss &&
        lost > 8u * w->avg_seg && loss_over(rd, lost, 40)) {
        ST_SET(w->bbr_f, BBR_F_FULL_BW);
        /* ... and the round's delivery rate, well below the estimate, is
           where the model restarts (as lt_policer does after STARTUP):
           RACK's marks put the bucket's whole overshoot into this round, the
           rounds after it saw little and kept the peak for a filter window */
        if (rrate != 0 && (uint64_t)rrate * 2 < w->btl_bw) bbr_trim_filter(w, rrate);
        return;
    }
    if (!app_limited && w->btl_bw != 0) {
        if (w->btl_bw >= w->full_bw + w->full_bw / 4) { w->full_bw = w->btl_bw; w->full_bw_cnt = 0; }
        else if (++w->full_bw_cnt >= 3) ST_SET(w->bbr_f, BBR_F_FULL_BW);
    }
}

static void bbr_advance_filter(anl_t *w)
{
    uint32_t i, old = w->btl_bw;
    /* The filter window advances only over rounds that measured the network:
       a round of app-limited samples (video between key frames) shows what
       the application sent, not that the path got slower - the peak of the
       last key frame is kept for the next one. */
    if (!ST_ON(w->bbr_f, BBR_F_ROUND_NET)) return;
    w->bw_idx = (w->bw_idx + 1) % BBR_BW_ROUNDS;
    w->bw_round[w->bw_idx] = 0;
    w->btl_bw = 0;
    for (i = 0; i < BBR_BW_ROUNDS; i++) w->btl_bw = umax32(w->btl_bw, w->bw_round[i]);
    if (w->btl_bw < old / 2) w->n_est_expire++;
}

static void bbr_round_end(anl_t *w, int app_limited)
{
    uint64_t rd = w->delivered - w->round_delivered0;
    uint64_t lost = w->lost_bytes > w->round_lost0 ? w->lost_bytes - w->round_lost0 : 0;   /* undone losses (handle_ack) */
    uint32_t rdur = (uint32_t)tdiff(w->current, w->round_ts);   /* the round's duration and delivery rate */
    uint32_t rrate = rdur > 0 ? sat32(rd * 1000 / rdur) : 0;
    uint32_t rsent = w->sent_wire - w->round_sent0;             /* wire bytes sent in the round (wraps) */
    w->prev_round_min_rtt = w->round_min_rtt;
    /* A loaded round (4 segments sent or delivered, an RTT sample) whose
       smallest RTT stood above the model's: a queue, if the last one did too
       not long ago (rate_queue_lasting). A light round clears the count: a
       sparse round's one delayed ACK (a dozing radio) raises its minimum,
       and two such rounds around a doze are no standing queue */
    if (w->prev_round_min_rtt != 0 && bbr_queue_signal(w) &&
        (rd >= (uint64_t)BBR_MIN_CWND * w->mss || rsent >= (uint32_t)BBR_MIN_CWND * w->mss)) {
        w->qsig_rounds = rate_queue_lasting(w, 1) ? (uint8_t)umin32(w->qsig_rounds + 1u, 255) : 1;
        w->qsig_ts = ts_mark(w);
        if (w->qsig_rounds == 1) w->qsig_first = w->qsig_ts;
    } else {
        w->qsig_rounds = 0;
    }
    if (behind_queue(w, w->round_min_rtt)) {         /* every sample of the round */
        if (w->q_rounds < 255) w->q_rounds++;
    } else {
        w->q_rounds = 0;
    }
    w->round_min_rtt = 0;
    if (w->rec.cc_ignore_loss) lost = 0;                    /* the carrier loses nothing: what the timers call loss is queueing */
    else lt_policer(w, rd, lost, app_limited);
    bbr_path_rtt(w, rd, lost, rrate, app_limited);
    w->last_round_rate = rrate;
    w->round_ts = w->current;
    w->round_sent0 = w->sent_wire;
    /* BBRv2: congestive loss bounds inflight - loss while a queue stands.
       Loss without a queue (radio, random) does not: on lossy links it would
       throttle to nothing. Heavy loss without a queue (a policer) counts only
       in PROBE_BW: in STARTUP the first RTOs, before any RTT sample, are
       often spurious (initial RTO below the path RTT). */
    /* ... nor on an app-limited round before any sample measured the path:
       a segment or two a round, the loss of one is half the round, and the
       round's one RTT sample is the queue signal (bbr_unmeasured) */
    if (app_limited && bbr_unmeasured(w)) {
        /* no congestion response */
    } else if (bbr_congestive(w, rd, lost) || (w->bbr_state == ANL_BBR_PROBE_BW && loss_over(rd, lost, BBR_LOSS_BLIND))) {
        uint64_t cur = (uint64_t)w->cwnd * w->avg_seg;
        uint64_t hi = cur * BBR_BETA / BBR_UNIT;
        /* the round's delivery rate is what the path has now (not below 0.7x
           per round: one lossy round must not wipe the model out) */
        uint32_t lo = umax32(w->round_bw, (uint32_t)((uint64_t)bbr_bw(w) * BBR_BETA / BBR_UNIT));
        /* An app-limited round delivered what the application sent, not what
           the path carries: its delivery rate is the application's own rate.
           Cutting the model to it leaves nothing for retransmissions,
           parities and key frames - they queue at the sender, where frames
           expire whole. The round's send rate - retransmissions and parities
           included - is what the sender needed, and the path carried it:
           bw_lo does not go below it. Not when the smoothed loss (this round
           included) exceeds 1/8: an app-limited sender offering more than a
           slower bottleneck loses the excess every round, the path's random
           loss averages a few percent even though a single short round can
           show more. inflight_hi is not bounded by an app-limited round at
           all (BBRv2: an app-limited sample does not probe the volume the
           path takes): the window is what keeps the sender app-limited */
        if (app_limited && rdur > 0) {
            uint32_t frac = (uint32_t)(lost * 256 / (rd + lost));
            uint32_t smoothed = ewma(w->loss_rate, frac, 4);
            if (smoothed < BBR_APP_LOSS_MAX)
                lo = umax32(lo, sat32((uint64_t)rsent * 1000 / rdur));
        }
        if (lo < bbr_bw(w)) w->n_est_lo++;
        w->bw_lo = lo;                                  /* before the BDP below: it is of the cut model */
        if (!app_limited) w->inflight_hi = hi > bbr_bdp(w) ? hi : bbr_bdp(w);
        w->clean_rounds = 0;
        if (w->bbr_state == ANL_BBR_STARTUP) ST_SET(w->bbr_f, BBR_F_FULL_BW);
        if (w->bbr_state == ANL_BBR_PROBE_BW && w->probe_phase >= BBR_REFILL)
            bbr_set_phase(w, BBR_DOWN);                 /* the probe found the limit */
    } else if (w->inflight_hi != 0 && w->bbr_state == ANL_BBR_PROBE_BW && ++w->clean_rounds >= 2) {
        w->inflight_hi += w->inflight_hi / 4;           /* probe the bound upwards again */
        if (w->inflight_hi > 4 * bbr_bdp(w) + 8u * w->avg_seg) w->inflight_hi = 0;
    }
    if (rd + lost > 0) {
        uint32_t frac = (uint32_t)(lost * 256 / (rd + lost));
        w->loss_rate = ewma(w->loss_rate, frac, 4);
    }
    w->round_delivered0 = w->delivered;
    w->round_lost0 = w->lost_bytes;
    bbr_check_full_bw(w, rd, lost, rrate, app_limited);
    bbr_advance_filter(w);
    ST_CLR(w->bbr_f, BBR_F_ROUND_NET);
    w->round_bw = 0;
    if (w->bbr_state == ANL_BBR_PROBE_BW && w->probe_phase == BBR_UP) {
        /* growing by an eighth per round keeps the probe going: the pace is
           1.25x, so a quarter - the most a round can show - failed on any
           noise and every probe ended after two rounds */
        if (w->btl_bw >= w->up_bw + w->up_bw / 8) { w->up_bw = w->btl_bw; w->up_stall = 0; }
        else w->up_stall++;
    }
}

static void bbr_update_state(anl_t *w)
{
    uint32_t rtt = w->min_rtt ? w->min_rtt : RTO_DEF;
    switch (w->bbr_state) {
    case ANL_BBR_STARTUP:
        if (ST_ON(w->bbr_f, BBR_F_FULL_BW)) {
            w->bbr_state = ANL_BBR_DRAIN;
            w->pacing_gain = BBR_DRAIN_GAIN;
            w->lt.post_startup = 8;
        }
        break;
    case ANL_BBR_DRAIN:
        if (bbr_inflight_bytes(w) <= bbr_bdp(w)) bbr_enter_probe_bw(w);
        break;
    case ANL_BBR_PROBE_BW:
        /* BBRv3: DOWN (0.9) drains the probe's queue down to the BDP,
           CRUISE (1.0) holds until the next probe, 2..3 s later - probing
           every few rounds would put a queue spike into every audio stream
           (sooner at a small BDP, bbr_probe_due); REFILL (1.0) refills the
           pipe for a round, UP (1.25) probes and keeps going while btl_bw
           grows, until the pipe is full (inflight 1.25 BDP), loss
           (bbr_round_end) or two rounds without growth by an eighth */
        switch (w->probe_phase) {
        case BBR_DOWN:
            if (bbr_probe_due(w)) bbr_set_phase(w, BBR_REFILL);
            else if (bbr_inflight_bytes(w) <= bbr_bdp(w)) bbr_set_phase(w, BBR_CRUISE);
            break;
        case BBR_CRUISE:
            if (bbr_probe_due(w)) bbr_set_phase(w, BBR_REFILL);
            break;
        case BBR_REFILL:
            if (tdiff(w->round_count, w->phase_round) >= 0) bbr_set_phase(w, BBR_UP);
            break;
        case BBR_UP:
            /* after a shortage the network no longer shows (cs_probe): the
               full pipe is the stale estimate's, keep going while it grows */
            if (tdiff(w->current, w->phase_ts) >= (int32_t)rtt &&
                ((bbr_inflight_bytes(w) >= bbr_bdp(w) * BBR_UP_GAIN / BBR_UNIT && !(ST_ON(w->rate.f, CS_F_PROBE) && w->up_stall == 0)) ||
                 w->up_stall >= 2))
                bbr_set_phase(w, BBR_DOWN);
            break;
        }
        break;
    case ANL_BBR_PROBE_RTT:
        if (w->probe_rtt_done_ts == 0) {
            if (w->inflight_segs <= w->cwnd) {
                w->probe_rtt_done_ts = (w->current + BBR_PROBE_RTT_MS) | 1;
                w->probe_rtt_round = w->round_count + 1;
            }
        } else if (tdiff(w->current, w->probe_rtt_done_ts) >= 0 && tdiff(w->round_count, w->probe_rtt_round) >= 0) {
            /* a probe the flat queue signal asked for: the RTT of the drained
               pipe is the path's, above the old min_rtt or not (bbr_round_end) */
            w->path.probed_rtt = w->min_rtt;
            if (ST_ON(w->bbr_f, BBR_F_QFLAT_PROBE)) {
                uint32_t m = w->round_min_rtt ? w->round_min_rtt : w->prev_round_min_rtt;
                if (m != 0) w->min_rtt = m;
                ST_CLR(w->bbr_f, BBR_F_QFLAT_PROBE);
            }
            ST_SET(w->bbr_f, BBR_F_RTT_PROBED);
            if (w->min_rtt < w->path.probed_rtt) w->path.probed_rtt = w->min_rtt;
            w->min_rtt_ts = w->current;
            if (ST_ON(w->bbr_f, BBR_F_FULL_BW)) bbr_enter_probe_bw(w);
            else { w->bbr_state = ANL_BBR_STARTUP; w->pacing_gain = BBR_STARTUP_GAIN; }
        }
        break;
    }
}

/* Our own backlog at the bottleneck: every wire byte sent, drained at the
 * bandwidth estimate or the rate the last burst went through (vq_ms) */
static uint32_t vq_left(const anl_t *w)
{
    uint32_t rate = umax32(bbr_bw(w), w->burst_bw);
    int32_t dt = tdiff(w->current, w->vq_ts);
    uint64_t drained = dt > 0 ? (uint64_t)rate * (uint32_t)dt / 1000 : 0;
    return drained >= w->vq_bytes ? 0 : w->vq_bytes - (uint32_t)drained;
}

static void vq_add(anl_t *w, uint32_t wire)
{
    uint64_t left = (uint64_t)vq_left(w) + wire;
    w->vq_bytes = sat32(left);
    w->vq_ts = w->current;
}

/* The time a segment just sent waits behind that backlog: its RTO waits as
 * much longer: a key frame's burst, paced above the bottleneck, delays its
 * last segments and the frames after it, and their RTOs retransmitted what
 * the peer already had. Drained at the faster of the estimate and the rate
 * bursts went through, at most one srtt, and not while capacity is short: an
 * app-limited or collapsed estimate read a backlog the link did not have. */
static uint32_t vq_ms(const anl_t *w)
{
    uint32_t rate = umax32(bbr_bw(w), w->burst_bw);
    uint32_t srtt = srtt_or_def(w);
    if (ST_ON(w->rate.f, CS_F_SHORT) || rate == 0) return 0;
    return umin32(sat32((uint64_t)vq_left(w) * 1000 / rate), srtt);
}

/* A segment's RTO has run out while the path is still delivering what was
 * sent before it: the last ACK acknowledged data sent before the segment,
 * less than the RTO's margin ago, and nothing sent after it has been
 * acknowledged. It waits in a queue the backlog estimate (vq_ms) did not
 * see - a token bucket's burst inflates the rate it drains at - not lost:
 * its RTO moves to that ACK plus the margin. An ACK of anything sent after
 * it makes it a hole - the RTO (or RACK) fires as before, so a lost frame
 * tail waits no longer than it did. Returns the new deadline, 0 to fire
 * (DESIGN 6.3). */
static uint32_t rto_queued_hold(const anl_t *w, const anl_seg *seg)
{
    uint32_t margin = w->rx_rto > w->rx_srtt ? (uint32_t)(w->rx_rto - w->rx_srtt) : 0;
    if (w->ackprog_ts == 0 || margin == 0 || seg->lost) return 0;
    if (tdiff(w->acked_sent_max, seg->ts_sent) > 0) return 0;   /* a hole: newer data arrived (ackprog_ts != 0: it is set) */
    if (tdiff(w->ackprog_ts, seg->ts_sent) <= 0) return 0;                            /* nothing heard since it went out */
    if (tdiff(w->current, w->ackprog_ts) >= (int32_t)margin) return 0;                 /* the ACKs stopped: fire */
    return w->ackprog_ts + margin;
}

/* a data segment was sent: remember the delivery state for its rate sample */
static void bbr_on_send(anl_t *w, anl_seg *seg)
{
    uint32_t wire = seg_wire(seg);
    if (w->inflight_segs == 0) {
        w->first_sent_ts = w->delivered_ts = w->current;
        w->first_sent_wire = w->sent_wire;
        w->first_sent_par = w->sent_par;
    }
    seg->burst_id = 0;
    if (w->burst_left != 0 && seg->xmit == 1) {
        if (w->burst_t0 == 0) { w->burst_t0 = ts_mark(w); w->burst_sw0 = w->sent_wire; }
        seg->burst_id = w->burst_id;
        w->burst_t1 = ts_mark(w);
        w->burst_sw1 = w->sent_wire + wire;
        --w->burst_left;                            /* all sent: later data is not part of it */
    }
    w->sent_wire += wire;
    vq_add(w, wire);
    seg->rs_sent = w->sent_wire;
    seg->rs_sent_first = w->first_sent_wire;
    seg->rs_par = w->sent_par;
    seg->rs_par_first = w->first_sent_par;
    seg->rs_delivered = w->delivered;
    seg->rs_fec = w->delivered_fec;
    seg->rs_ts = w->delivered_ts;
    seg->rs_first = w->first_sent_ts;
    /* held down by cfg.start_rate: the sample shows the ceiling, not the
       path - like an app-limited one it must not end STARTUP or become the
       model's full bandwidth (the model then paced at the ceiling for good) */
    seg->rs_app = w->app_limited != 0 || (w->start_cap != 0 && w->pace_rate >= w->start_cap);
    if (seg->xmit == 1) w->inflight_segs++;
    w->avg_seg = umax32(ewma(w->avg_seg, wire, 8), 32);
}

/* A burst of an app-limited sender (a key frame) on a path whose RTT is
   longer than the burst: every rate sample spans burst plus RTT, a fraction
   of the rate the burst went through at. The spacing of its ACKs shows the
   rate (packet-train dispersion): bytes of its segments acknowledged after
   the first one over the time since, capped at the rate it was sent at (ACK
   compression cannot raise it above that). Its own segments, tagged when
   sent: other traffic in flight (audio) does not matter. Not for the model -
   an estimate that full at once filled bottleneck queues - but burst_bw, the
   rate an app-limited sender paces at (compute_pace_rate): 1.25x of it, so
   that the next burst can find more; less by a fifth when the burst queued. */
static void burst_on_acked(anl_t *w, const anl_seg *s)
{
    uint32_t el;
    uint64_t disp;
    if (s->burst_id == 0 || s->burst_id != w->burst_id || ST_ON(w->bbr_f, BBR_F_BURST_DONE) || s->xmit != 1) return;
    /* a queue the burst added beyond what it built itself: over the RTT
       its first segment saw (a home downlink jitters by 10 ms and more
       without any queue of ours: against min_rtt that halved burst_bw
       again and again); its segments wait behind each other
       at most the time its ACKs have taken so far (a burst sent at the
       bottleneck rate queues too). A queue already there is the model's
       (bbr_queue_signal stops burst pacing). */
    if (w->disp_ts == 0) {
        w->disp_ts = ts_mark(w);
        w->disp_bytes = 0;
        w->disp_hi = s->rs_sent;
        w->burst_rtt0 = umax32(w->last_rtt > 0 ? (uint32_t)w->last_rtt : 0, bbr_rtt(w));
        return;
    }
    /* acknowledged behind a segment sent after it - reordered, or repaired
       on the way (a relay's hop repair, a hop's round trip late): that says
       when the repair came, not how fast the burst went through */
    if (tdiff(s->rs_sent, w->disp_hi) < 0) return;
    w->disp_hi = s->rs_sent;
    el = (uint32_t)tdiff(w->current, w->disp_ts);
    if (w->last_rtt > 0 && (uint32_t)w->last_rtt > w->burst_rtt0 + bbr_queue_margin(w) + el) {
        /* what it went through at so far, at most 4/5 of the last; half
           without a measurement (a link that slowed down: soak bw2m) */
        w->burst_bw = w->burst_cur != 0 ? umin32(w->burst_cur, w->burst_bw / 5 * 4) : w->burst_bw / 2;
        w->burst_cur = 0;
        ST_SET(w->bbr_f, BBR_F_BURST_DONE);
        return;
    }
    w->disp_bytes += seg_wire(s) + s->fec_share;
    if (w->disp_bytes < 8u * w->avg_seg || el < 4) return;
    disp = (uint64_t)w->disp_bytes * 1000 / el;
    if (tdiff(w->burst_t1, w->burst_t0) > 0) {
        uint64_t sr = (uint64_t)(w->burst_sw1 - w->burst_sw0) * 1000 / (uint32_t)tdiff(w->burst_t1, w->burst_t0);
        if (disp > sr) disp = sr;
    }
    w->burst_cur = sat32(disp);
}

/* A flush while app-limited finds 8 or more segments queued (a key frame): a
 * burst begins. Its segments are tagged as they go out (bbr_on_send) and the
 * rate they went through at is measured from their ACKs (burst_on_acked);
 * the previous burst's measurement becomes burst_bw. */
static void burst_begin(anl_t *w)
{
    anl_node *n, *nx;
    anl_stream *st;
    uint32_t q = 0;
    FOR_EACH_STREAM(w, st, n, nx) {
        if (stream_sendable(st)) q += st->nsnd_que;
    }
    if (q < 8) return;
    if (++w->burst_id == 0) w->burst_id = 1;
    /* the fastest burst so far; behind a standing queue (q_rounds) the
       last one, lower too: the max kept a LAN burst rate (808 KB/s) after
       the path slowed to 31 KB/s and every key frame went out at 1 MB/s
       into the queue. Not otherwise: a lossy burst reads low (15% loss,
       180 ms: video -3..-6 points, and the capacity recovery stalled) */
    if (w->burst_cur > w->burst_bw || (w->burst_cur != 0 && w->q_rounds >= 3)) w->burst_bw = w->burst_cur;
    w->burst_cur = 0;
    w->burst_left = q;                      /* >= 8: open */
    ST_CLR(w->bbr_f, BBR_F_BURST_DONE);
    w->burst_t0 = w->disp_ts = 0;
}

/* a data segment was acknowledged */
static void bbr_on_acked(anl_t *w, const anl_seg *s, bbr_sample *rs)
{
    burst_on_acked(w, s);
    w->delivered += seg_wire(s);
    w->delivered_fec += s->fec_share;
    w->rate.delivered_pay += s->len;
    w->delivered_ts = w->current;
    if (w->inflight_segs > 0) w->inflight_segs--;
    if (rs == NULL) return;
    if (!rs->valid || s->rs_delivered > rs->prior_delivered ||
        (s->rs_delivered == rs->prior_delivered && tdiff(s->ts_sent, rs->send_ts) > 0)) {
        rs->valid = 1;
        rs->prior_delivered = s->rs_delivered;
        rs->prior_fec = s->rs_fec;
        rs->prior_ts = s->rs_ts;
        rs->send_ts = s->ts_sent;
        rs->first_sent = s->rs_first;
        rs->app_limited = s->rs_app;
        rs->sent = s->rs_sent - s->rs_sent_first;
        rs->par = s->rs_par - s->rs_par_first;
        w->first_sent_ts = s->ts_sent;
        w->first_sent_wire = s->rs_sent;
        w->first_sent_par = s->rs_par;
    }
}

static uint32_t bbr_window_ms(const anl_t *w)
{
    return umax32((uint32_t)w->interval, BBR_DW_MIN_MS);
}

/* Delivered bytes sampled from ACKs and updates (a ring of BBR_DW_SLOTS),
 * for the delivery rate over a window of at least span ms: bbr_window_bw. A
 * rate sample spans about one RTT; when that is below the clock's resolution
 * the sample's interval is truncated - up to twice the rate, and the pace set
 * from it doubled the next sample too. Over 10 ms the truncation is 10% at
 * most. */
static void bbr_dw_checkpoint(anl_t *w)
{
    /* One entry per ms retained only 15 ms: with the default 20 ms update
       interval the requested window never existed. Space checkpoints so
       even a full ring always retains at least one complete window. */
    uint32_t step = (bbr_window_ms(w) + BBR_DW_SLOTS - 2) / (BBR_DW_SLOTS - 1);
    if (w->dw_n != 0 && tdiff(w->current, w->dw_ts[w->dw_idx]) < (int32_t)step) return;
    w->dw_idx = w->dw_n == 0 ? 0 : (w->dw_idx + 1) % BBR_DW_SLOTS;
    w->dw_ts[w->dw_idx] = w->current;
    w->dw_bytes[w->dw_idx] = w->delivered + w->delivered_fec;
    if (w->dw_n < BBR_DW_SLOTS) w->dw_n++;
}

/* the delivery rate over the last span ms at least; 0 without enough history */
static uint32_t bbr_window_bw(const anl_t *w, uint32_t span)
{
    uint32_t i;
    for (i = 0; i < w->dw_n; i++) {                     /* newest to oldest */
        uint32_t k = (w->dw_idx + BBR_DW_SLOTS - i) % BBR_DW_SLOTS;
        int32_t el = tdiff(w->current, w->dw_ts[k]);
        if (el >= (int32_t)span) {
            uint64_t d = w->delivered + w->delivered_fec - w->dw_bytes[k];
            return sat32(d * 1000 / (uint32_t)el);
        }
    }
    return 0;
}

/* all segments of an input datagram are processed: one rate sample */
static void bbr_on_ack(anl_t *w, const bbr_sample *rs)
{
    uint64_t delivered;
    int32_t send_el, ack_el;
    uint32_t interval;
    int queued, measured, net, small;
    int round_start;
    /* The app-limited mark is passed. Not the end of it while the sender
       has had nothing waiting since the flush that set it (OUT_F_DRY): what
       it sends next starts on an idle path, as what the mark covered. The
       mark counts what is in flight by the average segment, and a still
       desktop's repeated frames (70..700 B) take that far under a full one:
       a frame of 20 segments passed its mark half delivered, the next frame
       sent in the same update went out unmarked, and its sample - 6..28 kB
       over a round trip, 1..5 Mbit/s - counted as the network's. 20..110 of
       them in 10 s aged the peak of a 25..45 Mbit/s path out, the target
       followed (23.5 -> 1.9 Mbit/s in 3 s, no queue, no loss, 2026-12-06)
       and over a still desktop stayed there. */
    if (w->app_limited != 0 && w->delivered > w->app_limited)
        w->app_limited = ST_ON(w->out_f, OUT_F_DRY) ? (w->delivered + bbr_inflight_bytes(w)) | 1 : 0;
    round_start = rs->prior_delivered >= w->next_round_delivered;
    if (round_start) {
        w->next_round_delivered = w->delivered;
        w->round_count++;
        bbr_round_end(w, rs->app_limited);
    }
    bbr_update_aggregation(w, round_start);
    delivered = w->delivered - rs->prior_delivered + (w->delivered_fec - rs->prior_fec);
    send_el = tdiff(rs->send_ts, rs->first_sent);
    ack_el = tdiff(w->delivered_ts, rs->prior_ts);
    interval = (uint32_t)(send_el > ack_el ? send_el : ack_el);
    /* an interval shorter than min_rtt comes from ACK compression: no sample */
    if (interval > 0 && delivered > 0 && (w->min_rtt == 0 || interval >= w->min_rtt)) {
        uint64_t bw = delivered * 1000 / interval;
        uint32_t *slot = &w->bw_round[w->bw_idx];
        /* cfg.start_rate: the ceiling follows what was delivered, 9/8 above
           the fastest delivery so far - a burst through a slower bottleneck
           comes back at the bottleneck's rate and holds it there */
        if (w->start_cap != 0 && bw * 9 / 8 > w->start_cap)
            w->start_cap = sat32(bw * 9 / 8);
        /* Without a queue the path carried everything sent - lost bytes,
           parities, abandoned frames too - not only what was acknowledged.
           On a lossy link delivered-only samples fall by the loss rate plus
           the FEC overhead, and the 1.25 probe cannot win that back. The
           send rate counts, at most 1.5x the delivery rate, while the sample
           saw no queue at all: on a full link the probe builds one, so
           overflow loss never counts. (The round's smallest sample would
           let jittery paths qualify too, but it lags a building queue by a
           round: measured worse on shared bottlenecks.) */
        if (w->min_rtt > 0 && w->lt.state == LT_WATCH && send_el > 0 && send_el >= (int32_t)(w->min_rtt / 2) && w->last_rtt > 0 &&
            (uint32_t)w->last_rtt <= bbr_rtt(w) + umax32(bbr_rtt(w) / 16, 3)) {
            /* What was lost is the bytes sent over the sample's send interval
               less those delivered, not the send rate over the delivery rate:
               a burst (a key frame) leaves at up to the STARTUP gain and the
               bottleneck spreads it out, so its send interval is a fraction
               of its ACKs' - the rates differed by 2.9x without any loss, its
               first ACKs came back before the queue it built, and the credit
               put the estimate at 1.1..1.4x the link at 200..300 ms
               (closed-loop encoder, no random loss), which the STARTUP gain
               then tripled.
               data against data: the parities are in the send rate in full
               but in the delivery rate only as their fec_share credit - at a
               high ratio the difference alone passed for loss, and on a
               shallow queue (overflow shows no queue) the estimate rose
               above the link, 323..362 KB/s on 250 (real network) */
            uint64_t dd = w->delivered - rs->prior_delivered;
            uint64_t sb = rs->sent - umin32(rs->par, rs->sent);
            if (dd > 0 && sb > dd) {
                uint64_t credit = bw * sb / dd;
                if (credit > bw * 3 / 2) credit = bw * 3 / 2;
                bw = credit;
            }
        }
        /* an RTT below the smoothing window: the sample's interval is a
           few clock ticks and its truncation up to 2x - at most 9/8 of the
           delivery rate over max(update interval, 10 ms). Network-
           limited samples only: an app-limited burst is meant to stand out
           of its window. */
        if (!rs->app_limited && w->min_rtt != 0 && w->min_rtt < bbr_window_ms(w)) {
            uint64_t win = bbr_window_bw(w, bbr_window_ms(w));
            if (win != 0 && bw > win * 9 / 8) bw = win * 9 / 8;
        }
        bw = sat32(bw);
        if (bw > w->round_bw) w->round_bw = (uint32_t)bw;
        ST_PUT(w->bbr_f, BBR_F_LAST_APP, rs->app_limited);
        /* An app-limited burst that came back queued (RTT as
           bbr_queue_signal) filled the path: the estimate is the path, as
           after a network-limited sample - no STARTUP-gain headroom for
           BBR_BW_ROUNDS (bbr_headroom) */
        queued = rs->app_limited && w->min_rtt > 0 && w->last_rtt > 0 &&
                 (uint32_t)w->last_rtt > bbr_rtt(w) + bbr_queue_margin(w);
        if (queued) {
            w->net_round = w->round_count | 1;
            /* ... and ends STARTUP: an encoder following target_rate keeps
               the sender app-limited, and the bandwidth plateau counts only
               network-limited rounds - STARTUP never ended, every key frame
               went out at 2.9x the path into its queue (closed loop 2 Mbit
               200 ms: video on time 70%, key frames 24%). Once a
               network-limited sample has been seen (test_pacing: not on the
               initial window's own queue) */
            if (w->bbr_state == ANL_BBR_STARTUP && !ST_ON(w->bbr_f, BBR_F_FULL_BW) && w->net_sample_ts != 0)
                ST_SET(w->bbr_f, BBR_F_FULL_BW);
        }
        /* The network limits a sample when the window or the pacing did -
           then at least BBR's smallest window goes out over it. A sample
           that sent and delivered less had the path idle: a still desktop's
           control message or cursor update, one packet a round trip, read
           size / RTT (41..783 B: 17..139 kbit/s on a 6..20 ms path) and
           counted as network-limited whenever it went out unmarked; ten
           such rounds aged a 13..48 Mbit/s peak out within 10 s (2026-12-05,
           the record of low samples), the target followed, and the slow pacing
           made each still frame 0.4..0.8 s late. It does not move the filter;
           it still counts as a sample of the path otherwise (bbr_unmeasured):
           taken for app-limited, or for no sample at all, it changed the
           loss response and the target's rules, and a 1.2 Mbit/s policer
           under a still desktop went from 70% of frames on time to 59..61% */
        small = rs->sent < (uint32_t)BBR_MIN_CWND * w->mss && delivered < (uint64_t)BBR_MIN_CWND * w->mss;
        /* ... while nothing waits in a send queue (the last flush's
           OUT_F_WAITING). With data waiting the pacing holds the sender,
           and what goes out under it is the path's rate however little: on
           an 800 kbit/s link each frame of a 350 kbit/s video is under the
           smallest window, the filter was left with the key frames'
           samples, and 64% of the video was on time - 87% with its own
           samples taken (2 ms, 15% loss, an encoder following the target;
           2026-12-12). A still desktop has nothing waiting, nor has a
           sender back from a blackout - what it retransmits is not in the
           queue - and there the rule keeps the estimate (40 Mbit/s, 1.2 s
           blackouts every 5 s: at its lowest 12.4 Mbit/s, 0.64 without
           the rule) */
        net = !rs->app_limited;
        if (net) {
            w->net_round = w->round_count | 1; w->net_sample_ts = ts_mark(w);
            if (small && !ST_ON(w->out_f, OUT_F_WAITING)) { net = 0; w->n_est_small++; }
            else ST_SET(w->bbr_f, BBR_F_ROUND_NET | BBR_F_PATH_NET);
            if (net && bw * 8 < w->btl_bw) {    /* a low one the filter took: what it was made of (stats low_*) */
                w->low.n++;
                w->low.bw = (uint32_t)bw;
                w->low.delivered = sat32(delivered);
                w->low.sent = rs->sent;
                w->low.send_el = send_el;
                w->low.ack_el = ack_el;
                w->low.rtt = w->last_rtt;
                w->low.inflight = w->inflight_segs;
            }
        }
        /* An app-limited sample behind a standing queue (q_rounds; not an
           encoder's frames queueing a little each: the samples then read
           the encoder's rate and the model sank with it, test_target_rate;
           nor radio jitter, test_cc_radio_jitter) measured the bottleneck,
           busy all along: the filter advances over its round and it counts
           as a network-limited sample. Otherwise an encoder following
           target_rate keeps every sample app-limited and the peak from
           before the path slowed down stays */
        /* ... not a small one either: under the smallest window it shows our
           own few bytes, and the "queue" in front of them, when we send a
           still desktop's 1 kB/s, is a dozing radio's - 98 such samples in
           10 s took a 4.1 Mbit/s estimate to 18 kbit/s (2026-12-05) */
        measured = queued && w->q_rounds >= 3 && behind_queue(w, w->round_min_rtt);
        if (measured && small) { measured = 0; w->n_est_small_q++; }
        if (measured) { ST_SET(w->bbr_f, BBR_F_ROUND_NET | BBR_F_PATH_NET); w->n_est_measured++; }
        if (net || measured || bw >= w->btl_bw) {
            if (bw > *slot) *slot = (uint32_t)bw;
            if (bw > w->btl_bw) w->btl_bw = (uint32_t)bw;
        }
    }
    bbr_update_state(w);
    bbr_set_cwnd(w);
}

#define LATE_KEEP_MS 10000      /* rx_late without a late datagram this long: over */
static void rto_set(anl_t *w)
{
    /* + srtt / 4 at least: a BBR probe (gain 1.25 for a round trip) queues up
       to a quarter of the RTT at once, faster than rttval follows; losses are
       RACK's job, the RTO is the fallback for tails. Two update intervals at
       least: the peer's ACK waits up to one for its flush, and a lost ACK's
       repeat comes one later (write_ack_segs) - with one, the RTO raced both.
       And as long as a datagram repaired on the way takes (rx_late): its
       ACK is on the way */
    uint32_t more = umax32(umax32(2u * (uint32_t)w->interval, 4u * (uint32_t)w->rx_rttval), (uint32_t)w->rx_srtt / 4);
    if (w->rx_late != 0 && tdiff(w->current, w->rx_late_ts) > LATE_KEEP_MS) w->rx_late = 0;
    if (w->rx_late != 0) more = umax32(more, (uint32_t)w->rx_late + 2u * (uint32_t)w->interval);
    w->rx_rto = (int32_t)ubound32(w->rec.rto_min, (uint32_t)w->rx_srtt + more, RTO_MAX);
}

/* The echo of a datagram that arrived behind one sent after it, rtt after it
 * was sent: reordered, or repaired on the way (a relay's hop repair resends
 * what its hop lost, a hop's round trip later, and once more after that).
 * Not a sample of the path's round trip (rx_ack_seg), but the next such
 * datagram will take as long, and the RTO waits for it: the longest of the
 * last ones, an eighth down with each shorter one. Without it the RTO of
 * the path's round trip fired while the repair was on the way - and an RTO,
 * unlike RACK, holds the window to what is in flight for a round: 7 such
 * episodes a minute on a relayed path of 430 ms and 12% loss, key frames
 * waiting through each. */
static void late_ack(anl_t *w, int32_t rtt)
{
    int32_t extra = rtt - w->rx_srtt;
    if (w->rx_srtt == 0 || rtt > (int32_t)RTO_MAX || extra <= 0) return;
    w->rx_late = extra >= w->rx_late ? extra : (7 * w->rx_late + extra) / 8;
    w->rx_late_ts = nz(w->current);
    rto_set(w);
}

/* The echo of a datagram sent before the path was switched (path_switch):
 * the old path's round trip, not this one's. What sat in the old path's
 * queue arrives after the switch - 600 ms late on a path of 20 - and as
 * samples of the new path that put srtt at a second and the RTO at two to
 * three: the tail of the flight the old path lost waited that long for its
 * retransmission (1.6..2.2 s on 5 seeds of 40, test_carrier_switch). No
 * sample, and no late one either (late_ack): nothing repaired it on the way.
 * An echo older than RTO_MAX is taken for neither, so the mark goes after
 * that long - kept, the clock would wrap it into the future. */
static int echo_old_path(anl_t *w, uint32_t ts_echo)
{
    if (w->path_ts == 0) return 0;
    if (tdiff(w->current, w->path_ts) > (int32_t)RTO_MAX) { w->path_ts = 0; return 0; }
    return tdiff(ts_echo, w->path_ts) < 0;
}

static void update_ack(anl_t *w, int32_t rtt, int wake)
{
    w->last_rtt = rtt;
    if (w->round_min_rtt == 0 || (uint32_t)rtt < w->round_min_rtt) w->round_min_rtt = umax32((uint32_t)rtt, 1);
    bbr_update_min_rtt(w, rtt, wake);
    if (w->rx_srtt == 0) {
        w->rx_srtt = rtt;
        w->rx_rttval = rtt / 2;
    } else {
        int32_t delta = rtt - w->rx_srtt;
        if (delta < 0) delta = -delta;
        w->rx_rttval = (3 * w->rx_rttval + delta) / 4;
        w->rx_srtt = (7 * w->rx_srtt + rtt) / 8;
        if (w->rx_srtt < 1) w->rx_srtt = 1;
    }
    rto_set(w);
}

/* a loss counted from ACK order before the peer's first report: provisional
   for the estimate window it is in (handle_report) */
static void fl_prov_add(anl_t *w, anl_stream *st)
{
    if (st->fc->fl_prov_win != w->fl_win) st->fc->fl_prov = 0;
    st->fc->fl_prov++;
    st->fc->fl_prov_win = w->fl_win;
}

/* a spurious RACK retransmission (Eifel, handle_ack): tolerate more reordering
 * - double reo_mult (1 2 4 .. 16), at most once per round trip, as one
 * reordering episode causes many spurious ones; rack_detect shrinks it again */
static void reo_grow(anl_t *w)
{
    w->reo_spur_ts = w->current;
    if (w->reo_mult < REO_MULT_MAX &&
        !ts_within(w, w->reo_inc_ts, (int32_t)srtt_or_def(w))) {
        w->reo_mult = w->reo_mult * 2 > REO_MULT_MAX ? REO_MULT_MAX : w->reo_mult * 2;
        w->reo_inc_ts = nz(w->current);
    }
}

/* the peer's una against a pending FWD (DESIGN 7.4): answered, progressing,
 * or stuck behind it */
static void fwd_on_ack(anl_t *w, anl_stream *st, uint32_t una)
{
    if (st->sm == NULL) return;                     /* a reliable stream sends no FWD */
    if (ST_ON(st->out, STO_FWD)) {
        if (tdiff(una, st->sm->fwd_una) >= 0) ST_CLR(st->out, STO_FWD);
        else if (tdiff(una, st->sm->fwd_peer_una) > 0) {
            /* Progress clears backoff, including its scheduled deadline.
               Keeping that old deadline after zeroing fwd_rto made the next
               liveness check treat a future retry as the last send time. */
            uint32_t retry = w->current + (uint32_t)w->rx_rto;
            st->sm->fwd_xmit = 0; st->sm->fwd_rto = 0;
            if (tdiff(st->sm->fwd_ts, retry) > 0) st->sm->fwd_ts = retry;
        }
        else if (tdiff(w->current, st->sm->fwd_ts - st->sm->fwd_rto + (uint32_t)w->rx_rto) >= 0 &&
                 tdiff(st->sm->fwd_ts, w->current) > 0) {
            /* The peer answers but stays behind our new_una: the FWD was lost
               (or the peer never heard from us for longer than a window of
               frames and now drops everything as beyond its window - it ACKs
               that, handle_data). The backoff is for dead-link detection while
               nothing comes back; a live peer gets the FWD again one RTO after
               the last one, at once, without the backoff (a 25 s absent
               receiver waited 6..20 s more before the first frame). */
            st->sm->fwd_ts = w->current;
            st->sm->fwd_rto = 0;
        }
    }
    st->sm->fwd_peer_una = una;
}

/* A segment the peer acknowledges: the loss accounting (what RACK and the
 * RTO counted is undone or confirmed), the FEC loss estimate, and the rate
 * sample. Returns 1 when it shows a spurious RACK retransmission (Eifel). */
static int ack_account(anl_t *w, anl_stream *st, anl_seg *s, uint8_t b1, uint32_t ts_echo, bbr_sample *rs)
{
    int spurious, fec = ST_ON(st->cfg, STC_FEC) != 0;
    /* Eifel (RFC 3522): acknowledged by a peer whose newest datagram
       was sent before our RACK retransmission - the original made it,
       the retransmission was spurious (only reordered) */
    int orig = s->xmit > 1 && (b1 & ACK_F_FRESH) && tdiff(ts_echo, s->ts_sent) < 0;
    spurious = orig && s->rack_rtx == RTX_RACK;
    /* F-RTO by the peer's word: it had the segment when our one RTO resend
       came (ACK_F_DUP) - its ACKs were lost or late (a 4G uplink lost a
       quarter of them: 174 RTOs in 50 s for about 30 lost packets, each
       counted as congestion). No loss, and the RTO's packet conservation
       ends. The flag covers the ACKs around the duplicate, not one sn: a
       real loss resent in the same few ACKs passes as spurious too */
    if (!orig && s->xmit == 2 && s->rack_rtx == RTX_RTO && (b1 & ACK_F_DUP)) {
        orig = 1;
        w->rto_spurious++;
        if (tdiff(w->round_count, w->rto_round) < 0) w->rto_round = w->round_count;
    }
    if (orig || s->xmit <= 1) {
        /* never lost (reordering, a late ACK under heavy jitter;
           or RACK marked it and it arrived before the flush
           resent it): take it out of the loss count */
        if (s->lost_cnt) {
            uint32_t wire = seg_wire(s);
            w->lost_bytes -= (uint64_t)wire < w->lost_bytes ? wire : w->lost_bytes;
            /* out of the FEC loss estimate too when the peer
               reports: its report counts the repair (a peer
               that does not report leaves the mark as the
               only evidence of a repaired loss) */
            if (fec && peer_rp_valid(st) && w->fl_lost) w->fl_lost--;
            /* before the first report the mark stays, until the
               report says whether it was rebuilt (handle_report) */
            else if (fec && !peer_rp_valid(st)) fl_prov_add(w, st);
        }
        /* acknowledged after a higher sn was (the last ACK's high
           mark): lost and rebuilt from parity - or reordered. The
           estimate's only view of repaired losses from a peer
           that does not report (the rebuilt packet's ACK beats
           RACK's mark) */
        else if (s->xmit == 1 && fec && !peer_rp_valid(st) && ST_ON(st->trk, STT_RACK) &&
                 tdiff(s->sn, st->rack_hi) < 0) {
            /* until a first report says otherwise (handle_report) */
            fl_prov_add(w, st);
            fec_loss_add(w, 0, 1, 0);
        }
    }
    /* an RTO retransmission's loss counts only now, when it is
       known not to be a late ACK (RACK's is counted when it is
       marked, rack_detect) */
    else if (s->rack_rtx) {
        if (!s->lost_cnt) {
            w->lost_bytes += seg_wire(s);
            /* an RTO loss: not marked. Not into the estimate for
               a segment its block covered while the peer reports:
               its rebuild is in that report, and the RTO usually
               fires before the rebuild's ACK (counted twice);
               still the gate's hard evidence */
            if (fec && !(peer_rp_valid(st) && s->fec_ts)) fec_loss_add(w, 0, 1, 1);
            else if (fec) w->fec_loss_ts = ts_mark(w);
        }
        /* the retransmission, not the original, was acknowledged:
           the loss is confirmed (a RACK mark alone can be
           reordering, undone above) - the gate's hard evidence */
        else if (fec) w->fec_loss_ts = ts_mark(w);
        /* FEC did not repair it either - known only from a FRESH ACK;
           late if it reached the peer (half an RTT before this ACK)
           after the deadline (DESIGN 8.5) */
        if (b1 & ACK_F_FRESH) {
            int32_t at = tdiff(w->current - srtt_or_def(w) / 2, s->ts_age);
            fec_auto_count(w, st, st->fc && st->fc->fec_deadline && at <= (int32_t)st->fc->fec_deadline ? FEC_LOST : FEC_LATE);
        }
    }
    /* the path delivers what was sent up to here (rto_queued_hold) */
    if (w->ackprog_ts == 0 || tdiff(s->ts_sent, w->acked_sent_max) > 0) w->acked_sent_max = s->ts_sent;
    w->ackprog_ts = ts_mark(w);
    /* the original was acknowledged: the send state recorded for
       the retransmission would give a false rate sample and end
       the round early */
    bbr_on_acked(w, s, orig ? NULL : rs);
    return spurious;
}

/* una + SACK ranges (DESIGN 5.3), then RACK loss detection (DESIGN 6.3).
 * rng holds n (gap, len) pairs. Returns the number of segments acknowledged;
 * *lost counts the segments newly declared lost. */
static int handle_ack(anl_t *w, anl_stream *st, uint8_t b1, uint32_t una24, uint16_t wnd,
                      uint32_t ts_echo, const char *rng, const char *rng_end, uint32_t n, int *lost, bbr_sample *rs)
{
    uint32_t una, i, hi;
    anl_node *pos;
    int acked = 0, spurious = 0;
    st->rmt_wnd = wnd;
    if (w->life != ANL_LIFE_NEW) bbr_dw_checkpoint(w);                 /* delivered before this tick's ACKs */
    if (b1 & ACK_F_WASK) probe_tell_schedule(st);
    una = extend24(una24, st->snd_una);
    if (tdiff(una, st->snd_nxt) > 0) una = st->snd_una;         /* garbage: ignore */

    /* una, then the ranges (ascending): one walk over snd_buf */
    hi = una;
    pos = st->snd_buf.next;
    for (i = 0; i <= n; i++) {
        uint32_t start, end;
        if (i == 0) { start = st->snd_una - (SN_MASK >> 1); end = una; }   /* everything below una */
        else {
            uint32_t gap = 0, len = 0;
            (void)dec_varint(&rng, rng_end, &gap);              /* checked by the parser */
            (void)dec_varint(&rng, rng_end, &len);
            start = hi + gap;
            end = start + len;
            if (tdiff(end, st->snd_nxt) > 0) break;               /* beyond what was sent: garbage */
            hi = end;
        }
        while (pos != &st->snd_buf) {
            anl_seg *s = QENTRY(pos, anl_seg, node);
            anl_node *next = pos->next;
            if (tdiff(s->sn, end) >= 0) break;
            if (tdiff(s->sn, start) >= 0) {
                if (ack_account(w, st, s, b1, ts_echo, rs)) spurious = 1;
                snd_unlink(st, s);
                seg_free(w, s);
                acked++;
            }
            pos = next;
        }
    }
    shrink_buf(st);

    if (spurious) reo_grow(w);
    /* RACK: remember the newest datagram the peer has, then look for losses */
    if (b1 & ACK_F_FRESH) {
        if (!ST_ON(w->in_f, IN_F_RACK) || tdiff(ts_echo, w->rack_ts) >= 0) {
            int32_t rtt = tdiff(w->current, ts_echo);
            w->rack_ts = ts_echo;
            w->rack_rtt = rtt > 0 ? (uint32_t)rtt : 0;
            ST_SET(w->in_f, IN_F_RACK);
        }
        if (!ST_ON(st->trk, STT_RACK) || tdiff(ts_echo, st->rack_ts) >= 0) st->rack_ts = ts_echo;
        if (!ST_ON(st->trk, STT_RACK) || tdiff(hi, st->rack_hi) > 0) st->rack_hi = hi;
        ST_SET(st->trk, STT_RACK);
        *lost += rack_detect(w, st);
    }

    fwd_on_ack(w, st, una);
    return acked;
}

/*--------------------------------------------------------------------
 * FWD / CTRL
 *-------------------------------------------------------------------*/
static void handle_fwd(anl_t *w, anl_stream *st, uint32_t una24)
{
    uint32_t new_una;
    if (st->mode != ANL_SEMI) { stream_reset(w, st); return; }
    new_una = extend24(una24, st->rcv_nxt);
    ack_schedule(st);
    if (tdiff(new_una, st->rcv_nxt) <= 0) return;
    skip_to(w, st, new_una);
}

/* CTRL_ECHO: our datagram's ts back, less the time it waited at the peer: an
 * RTT sample where we only receive (echo_ride). Kept apart from srtt /
 * min_rtt: they pace and time what we send, and a receiver's report
 * interval follows srtt - the media tuning saw receivers without samples
 * (RTO_DEF). A windowed minimum, like min_rtt (ECHO_RTT_WIN). */
static void handle_echo(anl_t *w, const char *p)
{
    uint16_t e16 = dec16(&p);
    uint32_t sent = ts16_back(w->current, e16);
    int32_t rtt = tdiff(w->current, sent) - (int32_t)(uint8_t)*p;
    if (rtt >= 0 && rtt <= (int32_t)RTO_MAX &&
        (w->echo_rtt == 0 || (uint32_t)rtt <= w->echo_rtt || tdiff(w->current, w->echo_rtt_ts) > ECHO_RTT_WIN)) {
        w->echo_rtt = umax32((uint32_t)rtt, 1);
        w->echo_rtt_ts = w->current;
    }
}

/* CTRL_REPORT (DESIGN 6.9): the peer's receiver on what we send. What it
 * counts as arrived feeds the policer detection; its rebuilds and skips the
 * FEC loss estimate and the adaptive ratio */
static void handle_report(anl_t *w, anl_stream *st, const char *p, uint32_t ts)
{
    anl_delay_report *r;
    uint32_t rec0, skip0, echo;
    int had_report;
    if (st->rpp == NULL) {
        if ((st->rpp = (stream_rpp *)anl_zalloc(w, sizeof(stream_rpp))) == NULL) return;   /* dropped */
    }
    r = &st->rpp->peer_rp;
    rec0 = r->fec_recovered;
    skip0 = r->frames_skipped;
    had_report = r->valid;
    /* Reports contain cumulative 16-bit counters. A delayed older report
       would look like a wrap and invent up to 65535 recovered losses. */
    if (had_report && tdiff(ts, st->rpp->peer_rp_wire_ts) <= 0) return;
    r->valid = 1;
    r->jitter_ms = dec16(&p);
    r->qdelay_avg_ms = dec16(&p);
    r->qdelay_max_ms = dec16(&p);
    r->frame_delay_avg_ms = dec16(&p);
    r->frame_delay_max_ms = dec16(&p);
    r->frames = dec16(&p);
    r->frames_skipped = dec16(&p);
    r->fec_recovered = dec16(&p);
    r->rx_bytes = dec32(&p);
    echo = extend16(dec16(&p), w->current);
    if (!ST_ON(w->in_f, IN_F_PRX) || tdiff(ts, w->prx_ts) > 0) {
        /* the connection's count, in every stream's reports: the newest by
           the peer's clock moves it on; an older one (another stream's,
           reordered) is already covered */
        if (ST_ON(w->in_f, IN_F_PRX)) {
            w->prx_bytes += (uint32_t)(r->rx_bytes - w->prx_last);
            w->prx_ms += (uint32_t)tdiff(ts, w->prx_ts);
        }
        w->prx_last = r->rx_bytes;
        w->prx_ts = ts;
        w->prx_at = w->current;
        w->prx_echo = echo;
        ST_SET(w->in_f, IN_F_PRX);
        if (w->lt.ts && !ST_ON(w->lt.f, LT_F_PRX) && tdiff(echo, w->lt.pace_ts) >= 0) {
            w->lt.prx_b0 = w->prx_bytes;
            w->lt.prx_ms0 = w->prx_ms;
            ST_SET(w->lt.f, LT_F_PRX);
        }
    }
    r->age_ms = 0;
    st->rpp->peer_rp_ts = w->current;
    st->rpp->peer_rp_wire_ts = ts;
    /* The first report: the losses counted from ACK order before it were
       rebuilds or reordering, which the sender cannot tell apart (a rebuilt
       packet's ACK also follows a higher sn's). While their estimate window
       is open, no more of them stay than the report's rebuilds - its count
       leaves out those whose original came after all. One reordered packet
       in the first second, taken as 2% while the estimate warms up, held a
       reordering path without loss above the gate's threshold for 30 s
       (testcases/, test_fec_spurious_repair). The report itself is the
       baseline: nothing is added from it */
    if (ST_ON(st->cfg, STC_FEC) && !had_report) {
        if (st->fc->fl_prov_win == w->fl_win) {
            uint32_t drop = st->fc->fl_prov - umin32(st->fc->fl_prov, r->fec_recovered);
            w->fl_lost -= umin32(drop, w->fl_lost);
        }
        st->fc->fl_prov = 0;
    } else if (ST_ON(st->cfg, STC_FEC)) {
        /* the repairs it reports are losses FEC hid from RACK (the rebuilt
           packet's ACK usually beats the mark; a mark that lost the race is
           undone at that ACK); each skip is a frame FEC and retransmission
           did not bring in time (DESIGN 8.5); both bounded against garbage */
        uint32_t skips = umin32((uint16_t)(r->frames_skipped - skip0), 64), i;
        uint32_t rec = (uint16_t)(r->fec_recovered - rec0);
        if (rec > 0x8000) rec = 0;          /* the count went down: rebuilds turned out spurious */
        fec_loss_add(w, 0, umin32(rec, 256), 1);
        for (i = 0; i < skips; i++) fec_auto_count(w, st, FEC_LATE);
        /* a frame took 3/4 of a round trip beyond its packets' queueing: a
           retransmission (at least a round trip) completed it - late where
           one cannot make the deadline. Its loss is counted already. A
           rebuild waits for its block's parity, up to fec_blk_ms after the
           frame: beyond that as well */
        if (r->frames > 0 && w->rx_srtt > 0 &&
            r->frame_delay_max_ms > r->qdelay_max_ms + (uint32_t)w->rx_srtt * 3 / 4 +
                                    (fec_active(st) ? umax32(st->fc->fec_blk_ms, FEC_BLOCK_MS) : 0) &&
            fec_repair_ms(w, st, st->fc->fec_frame_avg, 0, 0) > st->fc->fec_deadline)
            fec_auto_count(w, st, FEC_SLOW);
    }
    if (w->report_cb) w->report_cb(w, st, r, w->user);
}

/* The peer opened a sid unknown here: auto-accept (DESIGN 6.1). The stream is
 * created first so that the callback gets its handle; the local options the
 * callback returns are applied afterwards. mode / stream / tag / rcv_wnd are
 * the opener's and cannot be changed. */
static anl_stream *accept_stream(anl_t *w, int sid, const open_info *oi)
{
    anl_stream_opt opt;
    anl_stream *st;
    if (sid == ANL_SID_DEFAULT || w->nhandle == ANL_MAX_STREAMS) return NULL;
    anl_stream_opt_default(&opt, oi->mode);
    opt.stream = oi->stream;
    opt.tag = oi->tag;
    opt.rcv_wnd = (int)ubound32(1, oi->rcv_wnd, ANL_MAX_WND);
    st = stream_create(w, sid, &opt);
    if (st == NULL) return NULL;
    st->state = ANL_STREAM_OPEN;
    if (w->accept_cb) {
        if (w->accept_cb(w, st, &opt, w->user) < 0) goto refuse;
        opt.mode = oi->mode;
        opt.stream = oi->stream;
        opt.tag = oi->tag;
        opt.rcv_wnd = (int)st->rcv_wnd;
        if (stream_opt_check(&opt) != 0 || stream_apply_local(w, st, &opt) != 0) goto refuse;
        slist_place(w, st);                     /* the callback may have set the priority */
    }
    return st;
refuse:
    stream_destroy(w, st);
    return NULL;
}

/* the stream a DATA / OPEN carrying the stream parameters belongs to; created
 * on first sight (DESIGN 6.1). RST instead for a sid of our own parity that
 * we do not have (one of ours that is gone), for one of the peer's that
 * rests (a late first segment of the stream that went, or a close of ours
 * the peer has not answered), and for one not accepted here; the sid rests
 * either way, so the opener's retries get RST until it hears */
static anl_stream *stream_for_open(anl_t *w, int sid, const open_info *oi)
{
    anl_stream *st = sget(w, sid);
    if (st == NULL) {
        if (w->life == ANL_LIFE_DEAD || sid_ours(w, sid) || srec_find(w, sid) != NULL || (st = accept_stream(w, sid, oi)) == NULL) {
            rstq_push(w, sid);
            sid_hold(w, sid);
        }
        return st;
    }
    st->state = ANL_STREAM_OPEN;
    if (oi->mode != st->mode || (oi->mode == ANL_RELIABLE && oi->stream != ST_ON(st->cfg, STC_STREAM))) {
        stream_reset(w, st);
        return NULL;
    }
    return st;
}

/*--------------------------------------------------------------------
 * datagram pn: the replay window (DESIGN 4.3)
 *-------------------------------------------------------------------*/
#define PN_BIT(w, pn)   ((w)->rx_pn_seen[((pn) % PN_WIN) >> 3] & (1u << ((pn) & 7)))

/* ahead of the largest taken: by 1 .. PN_AHEAD, unsigned - not half the
   circle, which after 2^31 datagrams took a replay of the first ones, or a
   restart's pn 0, for new */
static int pn_ahead(const anl_t *w, uint32_t pn) { return pn - w->rx_pn_max - 1 < PN_AHEAD; }

/* 1: taken already, or more than PN_WIN below the largest taken */
static int pn_seen(const anl_t *w, uint32_t pn)
{
    if (!ST_ON(w->in_f, IN_F_PEER_TS) || pn_ahead(w, pn)) return 0;
    if (w->rx_pn_max - pn >= PN_WIN) return 1;          /* unsigned: far ahead is behind too */
    return PN_BIT(w, pn) != 0;
}

/* the datagram is taken: remember its pn; a larger one moves the window up */
static void pn_take(anl_t *w, uint32_t pn)
{
    if (!ST_ON(w->in_f, IN_F_PEER_TS)) {     /* the first datagram: the caller sets the flag after this */
        memset(w->rx_pn_seen, 0, sizeof(w->rx_pn_seen));
        w->rx_pn_max = pn;
    } else if (pn_ahead(w, pn)) {
        if (pn - w->rx_pn_max >= PN_WIN) memset(w->rx_pn_seen, 0, sizeof(w->rx_pn_seen));
        else {
            uint32_t i;
            for (i = w->rx_pn_max + 1; i != pn; i++) w->rx_pn_seen[(i % PN_WIN) >> 3] &= (uint8_t)~(1u << (i & 7));
        }
        w->rx_pn_max = pn;
    }
    w->rx_pn_seen[(pn % PN_WIN) >> 3] |= (uint8_t)(1u << (pn & 7));
}

/*--------------------------------------------------------------------
 * datagram parsing (DESIGN 3.3 step 5 onwards)
 *-------------------------------------------------------------------*/
/* what a datagram's segments add up to, for the actions after the last one */
typedef struct rx_ctx {
    uint32_t ts;            /* the datagram's extended send time */
    uint32_t max_echo;      /* the newest FRESH echo among its ACKs */
    uint32_t late_echo;     /* the oldest FRESH echo older than the newest seen before, of an ACK with news (have_late) */
    int had_data, urgent, have_echo, have_late, acked, lost;
    bbr_sample rs;
} rx_ctx;

/* the datagram header: conv, version, replay and time window checks, the
   padding off the end. p and end are left on the segments. */
static int rx_header(anl_t *w, const char *plain, int size, const char **pp, const char **endp, uint32_t *tsp)
{
    const char *p = plain, *end = plain + size;
    uint32_t conv, ts, ref, pn;
    uint16_t ts16;
    uint8_t flg;
    conv = dec32(&p);
    flg = dec8(&p);
    ts16 = dec16(&p);
    pn = dec32(&p);
    if ((flg & FLG_VER_MASK) != (ANL_VERSION << 6) || (flg & FLG_RSV_MASK)) return ANL_EFORMAT;
    if (conv != w->conv) return ANL_ECONV;
    /* a pn taken already, or below the window of the last PN_WIN: a replay or
       a datagram that late (DESIGN 4.3); nothing of it is looked at */
    if (pn_seen(w, pn)) {
        w->rx_replay++;
        return ANL_EREPLAY;
    }
    /* the 16-bit ts, extended around where the peer's clock should be now:
       the last ts plus the time since here - a pause longer than the 65 s wrap
       does not make every later datagram look old (DESIGN 4.2) */
    if (!ST_ON(w->in_f, IN_F_PEER_TS)) ts = ref = ts16;
    else {
        int32_t since = tdiff(w->current, w->peer_ts_at);
        ref = w->peer_ts + (uint32_t)(since > 0 ? since : 0);
        ts = extend16(ts16, ref);
    }
    if (ST_ON(w->in_f, IN_F_PEER_TS) && tdiff(ts, w->peer_ts) < -(int32_t)w->ts_window) {
        w->rx_stale++;
        return ANL_ESTALE;
    }
    /* peer_ts passes ref by at most TS_AHEAD_MAX: a replayed old datagram
       extends to a ts in the future and must not pull peer_ts ahead. A
       genuine one is ahead of ref by a few ms (current is the time of the
       last update, and the clocks' rates differ), so ref is not a clamp
       (HISTORY 1) */
    if (!ST_ON(w->in_f, IN_F_PEER_TS) || tdiff(ts, w->peer_ts) > 0) {
        w->peer_ts = ST_ON(w->in_f, IN_F_PEER_TS) && tdiff(ts, ref) > TS_AHEAD_MAX ? ref : ts;
        w->peer_ts_at = w->current;
    }
    pn_take(w, pn);
    ST_SET(w->in_f, IN_F_PEER_TS);
    /* A delivery gap can release buffered ACKs together on resumption.
       Ordinary, continuously arriving ACKs must still measure queue delay. */
    if (w->rx_srtt > 0 && tdiff(w->current, w->last_rx) > w->rx_rto) { ST_SET(w->in_f, IN_F_RTT_RESUME); w->lt.gap_ts = ts_mark(w); }
    w->last_rx = w->current;
    w->rx_dg++;

    if (flg & FLG_PAD) {
        uint32_t n = (uint8_t)end[-1];
        if (n == 0 || n > (uint32_t)(end - p)) return ANL_EFORMAT;
        end -= n;
    }

    *pp = p;
    *endp = end;
    *tsp = ts;
    return ANL_OK;
}

/* DATA: p is behind the sid */
static int rx_data_seg(anl_t *w, rx_ctx *c, const char **pp, const char *end, int sid)
{
    const char *p = *pp;
    anl_stream *st;
    uint8_t b1, flags;
    uint32_t frg, len;
    uint32_t sn24;
    uint16_t frame16 = 0;
    open_info oi;
    if (end - p < 4 || dec_b1(&p, end, &b1, &frg) < 0) return ANL_EFORMAT;
    flags = (uint8_t)(b1 & (F_HAS_FRAME | F_KEY));
    if (end - p < 3) return ANL_EFORMAT;
    sn24 = dec24(&p);
    if (flags & F_HAS_FRAME) {
        if (end - p < 2) return ANL_EFORMAT;
        frame16 = dec16(&p);
    }
    if (b1 & F_OPEN) {
        if (end - p < OPEN_BODY) return ANL_EFORMAT;
        dec_open_body(&p, &oi);
    }
    if (dec_varint(&p, end, &len) < 0) return ANL_EFORMAT;
    if ((uint32_t)(end - p) < len) return ANL_EFORMAT;
    c->had_data = 1;
    w->rx_net += len + SEG_WIRE_OVH;    /* arrived, whatever becomes of it (as sent_wire counts it) */
    if (b1 & F_OPEN) {
        c->urgent = 1;                 /* let the opener learn quickly that we have the stream */
        st = stream_for_open(w, sid, &oi);
    } else if ((st = stream_for_input(w, sid)) == NULL) {
        /* data for a stream that is not here (any more): the sender
           still waits for an ACK, tell it to give up */
        rstq_push(w, sid);
        c->urgent = 1;
    }
    if (st) handle_data(w, st, extend24(sn24, st->rcv_nxt), frg, flags, frame16, p, len, c->ts, 0);
    p += len;
    *pp = p;
    return ANL_OK;
}

/* ACK: the ranges are checked here and read in place by handle_ack */
static int rx_ack_seg(anl_t *w, rx_ctx *c, const char **pp, const char *end, int sid)
{
    const char *p = *pp;
    anl_stream *st;
    uint8_t b1;
    uint16_t wnd;
    uint32_t una24, ts_echo, n, i, span = 0;
    const char *rng;
    uint16_t echo16;
    if (end - p < ACK_FIX) return ANL_EFORMAT;
    w->ack_rx_ts = ts_mark(w);          /* the peer receives from us: echo_ride */
    b1 = dec8(&p);
    una24 = dec24(&p);
    wnd = dec16(&p);
    echo16 = dec16(&p);
    /* our own clock, 16 bits back: the newest time with these low bits */
    ts_echo = ts16_back(w->current, echo16);
    if (dec_varint(&p, end, &n) < 0) return ANL_EFORMAT;
    rng = p;                                /* the ranges: checked here, read in place by handle_ack */
    for (i = 0; i < n; i++) {
        uint32_t gap, len;
        if (dec_varint(&p, end, &gap) < 0 || dec_varint(&p, end, &len) < 0) return ANL_EFORMAT;
        span += gap + len;
        if ((gap == 0 && i > 0) || len == 0 || span > ANL_MAX_WND) return ANL_EFORMAT;
    }
    if (b1 & ACK_F_WASK) c->urgent = 1;
    st = stream_for_input(w, sid);
    if (st) {
        /* an echo older than the newest one so far: of a datagram that
           arrived behind one sent after it - reordered, or repaired on the
           way (a relay's hop repair resends what its hop lost, a hop's round
           trip later). Its age is not the path's round trip: as a sample it
           raised srtt by 50 ms and more, and read as a queue to a burst being
           measured (burst_on_acked), whose rate was cut a fifth each time -
           key frames then went out at the average rate. The RTO's alone
           (late_ack) */
        int late = ST_ON(w->in_f, IN_F_RACK) && tdiff(ts_echo, w->rack_ts) < 0;
        int old = echo_old_path(w, ts_echo);                    /* the path before a switch: neither */
        int fresh_acked = handle_ack(w, st, b1, una24, wnd, ts_echo, rng, p, n, &c->lost, &c->rs);
        c->acked += fresh_acked;
        if ((b1 & ACK_F_FRESH) && late && !old && fresh_acked > 0 && (!c->have_late || tdiff(ts_echo, c->late_echo) < 0)) {
            c->late_echo = ts_echo;
            c->have_late = 1;
        }
        /* After an input gap, an old buffered ACK with no new
           confirmation cannot restart RTT from a retired flight.
           Keep ordinary and in-window media echoes: retirement
           alone does not make queue delay stale. A new confirmation
           still learns a genuine RTT increase without a fixed cap. */
        if ((b1 & ACK_F_FRESH) && !late && !old && (fresh_acked > 0 || !ST_ON(w->in_f, IN_F_RTT_RESUME) || tdiff(w->current, ts_echo) <= w->rx_rto) &&
            (!c->have_echo || tdiff(ts_echo, c->max_echo) > 0)) {
            c->max_echo = ts_echo;
            c->have_echo = 1;
        }
    }
    *pp = p;
    return ANL_OK;
}

/* FWD */
static int rx_fwd_seg(anl_t *w, rx_ctx *c, const char **pp, const char *end, int sid)
{
    const char *p = *pp;
    anl_stream *st;
    uint32_t una24;
    if (end - p < 3) return ANL_EFORMAT;
    una24 = dec24(&p);
    c->urgent = 1;
    st = stream_for_input(w, sid);
    if (st) handle_fwd(w, st, una24);
    *pp = p;
    return ANL_OK;
}

/* CTRL: unknown subtypes are skipped */
static int rx_ctrl_seg(anl_t *w, rx_ctx *c, const char **pp, const char *end, int sid)
{
    const char *p = *pp;
    anl_stream *st;
    uint8_t sub;
    uint32_t blen;
    if (end - p < 1) return ANL_EFORMAT;
    sub = dec8(&p);
    if (dec_varint(&p, end, &blen) < 0) return ANL_EFORMAT;
    if ((uint32_t)(end - p) < blen) return ANL_EFORMAT;
    if (sub == CTRL_PARITY) {
        w->rx_net += blen + SEG_WIRE_OVH;
        st = stream_for_input(w, sid);
        if (st) handle_parity(w, st, p, blen, c->ts);
    } else if (sub == CTRL_RCV_SKIP && blen >= SKIP_BODY) {
        const char *q = p;
        uint32_t retired = dec32(&q);
        st = stream_for_input(w, sid);
        if (st && st->mode == ANL_SEMI && tdiff(retired, st->snd_una) > 0 &&
            tdiff(retired, st->snd_nxt) <= 0) {
            int freed = parse_una(st, retired);
            shrink_buf(st);
            w->inflight_segs -= umin32(w->inflight_segs, (uint32_t)freed);
            c->acked += freed; /* opens the window, without a delivery sample */
            /* the peer is past the point a pending FWD asks it to skip to:
               as for an ACK's una, the FWD is answered */
            if (ST_ON(st->out, STO_FWD) && tdiff(retired, st->sm->fwd_una) >= 0) ST_CLR(st->out, STO_FWD);
        }
    } else if (sub == CTRL_OPEN && blen >= OPEN_BODY) {
        open_info oi;
        const char *q = p;
        dec_open_body(&q, &oi);
        c->urgent = 1;
        st = stream_for_open(w, sid, &oi);
        if (st) probe_tell_schedule(st);        /* a window ACK tells the opener we have it */
    } else if (sub == CTRL_RST && sid != ANL_SID_DEFAULT) {
        /* the peer has no stream for the sid (any more): nor do we,
           a CLOSE of ours is answered, and a sid of the peer's rests
           a while */
        if ((st = sget(w, sid)) != NULL) stream_free(w, st);
        sid_close_done(w, sid);
        sid_hold(w, sid);
    } else if (sub == CTRL_CLOSE && sid != ANL_SID_DEFAULT) {
        /* the peer closed the stream and dropped its end: we drop
           ours (what arrived in order stays readable) and answer RST,
           every time - an answer may be lost. Both closed: ours is
           answered too. Not heard of yet: the sid rests all the same */
        if ((st = sget(w, sid)) != NULL) stream_free_ex(w, st, 1);
        sid_close_done(w, sid);
        sid_hold(w, sid);
        rstq_push(w, sid);
        c->urgent = 1;
    } else if (sub == CTRL_REPORT && blen >= REPORT_BODY) {
        st = stream_for_input(w, sid);
        if (st) handle_report(w, st, p, c->ts);
    } else if (sub == CTRL_ECHO && blen >= ECHO_BODY && (w->life != ANL_LIFE_NEW)) {
        handle_echo(w, p);
    }
    p += blen;                      /* unknown subtypes are skipped */
    *pp = p;
    return ANL_OK;
}

/* plaintext P that siv_open verified (testcases/ feeds crafted ones) */
static int anl_input_plain(anl_t *w, const char *plain, int size)
{
    const char *p, *end;
    rx_ctx c;
    int r;

    if (w == NULL || plain == NULL) return ANL_EINVAL;
    if (size < ANL_HDR_SIZE || size > (int)w->mtu_max) return ANL_EFORMAT;
    memset(&c, 0, sizeof(c));
    w->rx_walk = RUN_WALK_MAX;
    r = rx_header(w, plain, size, &p, &end, &c.ts);
    if (r) return r;

    while (p < end) {
        uint8_t b0;
        int type, sid;
        b0 = dec8(&p);
        if (b0 & SEG_RSV) return ANL_EFORMAT;
        type = b0 >> 6;
        sid = b0 & SID_LO_MASK;
        if (b0 & SID_F) {
            const char *q = p;
            uint32_t hi;
            /* one encoding per sid: a minimal, non-zero extension */
            if (dec_varint(&p, end, &hi) < 0 || hi == 0 || varint_size(hi) != (int)(p - q)) return ANL_EFORMAT;
            sid |= (int)(hi << SID_LO_BITS);
        }
        if (type == SEG_DATA) r = rx_data_seg(w, &c, &p, end, sid);
        else if (type == SEG_ACK) r = rx_ack_seg(w, &c, &p, end, sid);
        else if (type == SEG_FWD) r = rx_fwd_seg(w, &c, &p, end, sid);
        else r = rx_ctrl_seg(w, &c, &p, end, sid);
        if (r) return r;
    }

    if (c.have_echo && (w->life != ANL_LIFE_NEW)) {
        int32_t rtt = tdiff(w->current, c.max_echo);
        /* the echoed datagram went out before the path had been busy for
           IDLE_GAP_MS: on waking it, or earlier (a still screen's frames
           a second apart, each RTT as long: the next wake comes first) */
        int wake = w->wake_ts != 0 && tdiff(c.max_echo, w->wake_ts + IDLE_GAP_MS) < 0;
        if (rtt >= 0 && rtt <= w->rx_rto) ST_CLR(w->in_f, IN_F_RTT_RESUME);
        if (rtt >= 0 && rtt <= (int32_t)RTO_MAX) update_ack(w, rtt, wake);   /* ignore garbage echoes */
    }
    if (c.have_late && (w->life != ANL_LIFE_NEW)) late_ack(w, tdiff(w->current, c.late_echo));
    if (c.rs.valid && (w->life != ANL_LIFE_NEW)) bbr_on_ack(w, &c.rs);

    /* ACK clocking (DESIGN 6.4): the window just opened or RACK found a loss -
       send now instead of at the next interval (still within cwnd and pacing) */
    if (w->life == ANL_LIFE_LIVE && (c.lost > 0 || (c.acked > 0 && has_new_data(w)))) anl_flush_internal(w);

    if (w->life != ANL_LIFE_NEW) {
        if (c.had_data) w->rx_data_since_ack++;
        if (w->rx_data_since_ack >= 2 || c.urgent) flush_control(w);
    }
    return ANL_OK;
}

int anl_peek_conv(const char *data, int size, uint32_t *conv)
{
    uint8_t c[4];
    if (data == NULL || conv == NULL) return ANL_EINVAL;
    if (size < ANL_OVERHEAD || size > 65535) return ANL_EFORMAT;
    memcpy(c, data + ANL_TAG_SIZE, 4);
    conv_mask((const uint8_t *)data, c);
    *conv = ld32(c);
    return ANL_OK;
}

int anl_input(anl_t *w, const char *data, int size)
{
    int r;
    if (w == NULL || data == NULL) return ANL_EINVAL;
    if (size < ANL_OVERHEAD || size > (int)w->mtu_max) return ANL_EFORMAT;
    /* decrypted into the datagram builder: it is empty outside a flush, and
       parsing writes nothing to it - only the flushes after the parse do,
       when the plaintext has been read */
    r = siv_open(&w->keys, 1 - w->role, (const uint8_t *)data, (size_t)size, (uint8_t *)w->buf);
    if (r < 0) {
        if (r == ANL_EAUTH) w->rx_auth_fail++;
        return r;
    }
    return anl_input_plain(w, w->buf, r);
}

/*=====================================================================
 * 6. send path
 *====================================================================*/

/*--------------------------------------------------------------------
 * FEC encoder (DESIGN 8.2 / 8.3)
 *-------------------------------------------------------------------*/
/* Write the next parity of the last closed block. Never with a member:
 * losing that datagram would take the member and a repair with it. Alone, a
 * datagram of its own FEC_GAP after the previous one, so that one loss burst
 * does not take all of them; riding (fec_ride), into the datagram that just
 * took the stream's next first transmission - of a later block. */
static void fec_write_parity(anl_t *w, anl_stream *st, int alone)
{
    const fec_buf *b = &st->fc->fec_out[st->fc->fec_out_i];
    uint32_t blen = PARITY_HDR + b->len;
    uint32_t wire = blen + SEG_WIRE_OVH;
    char *p;
    if (alone) dg_seal(w);
    p = ctrl_seg_begin(w, st->sid, CTRL_PARITY, blen);      /* built in the datagram: no copy through scratch */
    p = enc24(p, st->fc->fec_out_base & SN_MASK);
    p = enc8(p, (uint8_t)st->fc->fec_out_k);
    p = enc8(p, (uint8_t)st->fc->fec_out_m);
    p = enc8(p, (uint8_t)st->fc->fec_out_i);
    memcpy(p, b->p, b->len);
    ctrl_seg_end(w, st->sid, CTRL_PARITY, blen);
    if (alone) dg_seal(w);
    w->sent_wire += wire;
    vq_add(w, wire);
    w->sent_par += wire;
    w->flush_budget--;
    st->fc->fec_out_i++;
    st->fc->fec_out_ts = w->current + FEC_GAP;
}

/* A small block's parities ride with the stream's following first
 * transmissions, one each, instead of datagrams of their own: a datagram
 * header and tag (about 65 bytes with IP/UDP) on a 176-byte audio parity.
 * Judged by the block's size alone - audio, or video at a low rate. Not
 * while a queue shows: the wait adds to the queue's. Not from FEC_RIDE_LOSS
 * on either: a block that needs several parities waits for each. */
static int fec_ride(const anl_t *w, const anl_stream *st)
{
    if (!ST_ON(st->fc->tx_f, FCT_OUT_SMALL) || st->fc->fec_out_m == 0 || st->fc->fec_out[0].len > FEC_RIDE_MAX) return 0;
    if (ts_within(w, w->rate.par_queue_ts, RATE_RTT_WIN)) return 0;
    return w->fec_loss < FEC_RIDE_LOSS;
}

/* a first transmission of a later block went into the datagram: a pending
   parity of the last one rides along */
static void fec_ride_parity(anl_t *w, anl_stream *st, const anl_seg *seg)
{
    if (st->fc->fec_out_i >= st->fc->fec_out_m || !fec_ride(w, st)) return;
    if (tdiff(seg->sn, st->fc->fec_out_base + st->fc->fec_out_k) < 0) return;  /* a member */
    /* not if it does not fit: it would seal the data and start a datagram of
       its own - it waits for the next one, or goes alone after FEC_RIDE_MS */
    if (dg_room(w) < ctrl_seg_size(st->sid, PARITY_HDR + st->fc->fec_out[st->fc->fec_out_i].len)) return;
    fec_write_parity(w, st, 0);
}

/* the parity that is due, if pacing allows - in the stream's turn of the
 * priority schedule (DESIGN 8.2); all of them with flush_all (a new block
 * closes and needs the buffers) */
static void fec_pump(anl_t *w, anl_stream *st, int flush_all)
{
    while (st->fc->fec_out_i < st->fc->fec_out_m && (flush_all ||
           tdiff(w->current, st->fc->fec_out_ts + (fec_ride(w, st) ? FEC_RIDE_MS : 0)) >= 0)) {
        if (!flush_all && !pace_can_send(w)) { ST_SET(w->out_f, OUT_F_PACE_BLOCKED); break; }
        fec_write_parity(w, st, 1);
        if (!flush_all) break;
    }
}

/* paused by the application, or the connection is on a stream carrier */
static int fec_paused(const anl_stream *st)
{
    return ST_ON(st->fc->tx_f, FCT_PAUSED) || st->w->carrier == ANL_CARRIER_STREAM;
}

/* the open block and the parities still to go are dropped; segments already
   sent stay as they are, without repair */
static void fec_pause_drop(anl_stream *st)
{
    st->fc->fec_n = 0;
    ST_CLR(st->fc->tx_f, FCT_BLK_KEY);
    st->fc->fec_out_i = st->fc->fec_out_m;
    fec_release_tx(st);
}

static int fec_active(const anl_stream *st)
{
    return ST_ON(st->cfg, STC_FEC) && !fec_paused(st) && (!ST_ON(st->fc->tx_f, FCT_RTT_AUTO) || ST_ON(st->fc->tx_f, FCT_GATE));
}

/* a typical frame of a small-block stream (audio): FEC_SMALL_BLOCK holds 8 of them */
static int fec_small_frame(uint32_t bytes) { return bytes <= FEC_SMALL_BLOCK / 8; }

/* Time from enqueue until a lost packet of a frame of `bytes` is back by one
 * retransmission (DESIGN 8.6): the frame leaves at the current pace, the loss
 * shows a round trip after it plus RACK's reordering window and the peer's
 * ACK delay (an update interval), the retransmission takes half a round trip.
 * RTT-auto large frames also reserve a second retry when measured random
 * loss makes failure of the first retry exceed the parity failure target. */
static uint32_t fec_repair_ms(const anl_t *w, const anl_stream *st, uint32_t bytes, int key, int single)
{
    uint32_t srtt = srtt_or_def(w);
    uint32_t pace = w->pace_rate ? w->pace_rate : compute_pace_rate(w);
    uint32_t ser = pace ? umin32(sat32((uint64_t)bytes * 1000 / pace), 10000) : 0;
    uint32_t detect = reo_wnd(w, st) + (uint32_t)w->interval;
    uint32_t need = ser + srtt * 3 / 2 + detect;
    /* A large frame needs every fragment. Even when one retry fits, losing
     * that retry can leave the frame (and a key frame's GOP) unrecoverable.
     * n*p*p bounds the chance that some fragment loses both its original
     * and first retry. If it exceeds the parity floor's failure target,
     * reserve one more detection/round trip instead of assuming that retry
     * surely works. Small audio keeps its bounded startup and one-repair
     * policy; explicit FEC modes keep their existing estimate. The stricter
     * target of a drop_until_key stream is for its key frames: a non-key
     * frame whose second retry still beats max_age comes late, not lost -
     * its GOP survives - and takes the looser one. */
    if (!single && ST_ON(st->fc->tx_f, FCT_RTT_AUTO) && !fec_small_frame(bytes) &&
        w->fec_loss_valid && w->fec_loss) {
        uint32_t n = bytes / st->mss + (bytes % st->mss != 0);
        int strict = semi_drop_until_key(st) &&
                     (key || !st->sm->max_age_ms || need + srtt + detect > (uint32_t)st->sm->max_age_ms);
        uint32_t target = strict ? FEC_SMALL_FAIL : FEC_BLOCK_FAIL;
        uint64_t risk = (uint64_t)n * w->fec_loss * w->fec_loss / 65536;
        if (risk * 1000 > (uint64_t)target * 65536)
            need += srtt + detect;
    }
    return need;
}

/* A long-RTT audio loss expires before its first hard evidence comes
 * back. Protect that first flight once, for at most two RTTs and 1 s.
 * Spending the allowance is permanent, including across clock wrap. */
static int fec_audio_startup(anl_t *w, anl_stream *st)
{
    int32_t age;
    if (st->fc->fec_start_state != FEC_START_ALLOW) return 0;
    age = tdiff(w->current, st->fc->fec_start_ts);
    if (age >= FEC_AUDIO_START_MAX_MS ||
        (w->rx_srtt > 0 && age >= (int64_t)w->rx_srtt * 2)) {
        st->fc->fec_start_state = FEC_START_SPENT;
        return 0;
    }
    return w->rx_srtt > 0 && st->fc->fec_frame_avg != 0 && fec_small_frame(st->fc->fec_frame_avg);
}

/* RTT auto (ANL_FEC_RTT_AUTO, DESIGN 8.6): parity for the stream while the
 * estimated recovery of a typical frame cannot make fec_deadline and the path
 * loses packets. Large frames: opens at repair > deadline and loss >= 1%,
 * closes at repair < 3/4 deadline or loss < 0.25%. Small frames (audio):
 * opens at repair > deadline during bounded startup or recent hard loss. Both
 * kinds close after 30 s without hard loss evidence. Changes are held
 * for 2 s, except the first opening on loss and expiry of the allowance. */
static void fec_gate_update(anl_t *w, anl_stream *st)
{
    int on = 0;
    int recent = ts_within(w, w->fec_loss_ts, FEC_LOSS_RECENT_MS);
    int startup = fec_audio_startup(w, st);
    uint32_t d = st->fc->fec_deadline;
    if (w->rx_srtt > 0 && d != 0) {
        uint32_t need = fec_repair_ms(w, st, st->fc->fec_frame_avg, 0, 0);
        int small = st->fc->fec_frame_avg != 0 && fec_small_frame(st->fc->fec_frame_avg);
        /* Beyond bounded audio startup, only while the path has lost a
           packet, with hard evidence, in the last FEC_LOSS_RECENT_MS:
           otherwise parity ran at a good share of the media on lossless
           paths. Small frames (audio) then on the repair time alone (the
           estimate dips between windows); large frames need 1% as well */
        if (ST_ON(st->fc->tx_f, FCT_GATE))
            on = (recent || startup) && !(below(need, d, 3, 4) ||
                             (!small && w->fec_loss_valid >= 2 && w->fec_loss < FEC_GATE_LOSS_OFF));
        else if (small)
            on = need > d && (recent || startup);
        else
            on = need > d && recent && w->fec_loss_valid && w->fec_loss >= FEC_GATE_LOSS_ON;
    }
    /* A startup allowance never overrides known capacity shortage or
       its reopening hold; failed delivery probes keep all adaptive FEC off.
       No hold after the state an outage left (rate_gone: out_ts): that was
       the silence, no bottleneck to probe with care, and the frames of the
       two seconds after it are the first the peer sees again. */
    if (ST_ON(w->rate.f, CS_F_SHORT) || (ts_within(w, w->rate.cs_ts, FEC_GATE_HOLD_MS) && w->rate.out_ts == 0)) on = 0;
    /* Opening on the first loss is not held back; subsequent changes
       retain the hold to avoid toggling around the thresholds. */
    if (on != ST_ON(st->fc->tx_f, FCT_GATE) && (st->fc->fec_gate_ts == 0 || (!on && (ST_ON(w->rate.f, CS_F_SHORT) || (!recent && !startup))) ||
                               (on && !ST_ON(st->fc->tx_f, FCT_GATE_WAS)) ||
                               tdiff(w->current, st->fc->fec_gate_ts) >= FEC_GATE_HOLD_MS)) {
        ST_PUT(st->fc->tx_f, FCT_GATE, on);
        st->fc->fec_gate_ts = ts_mark(w);
        if (on) st->fc->fec_sent = st->fc->fec_miss = 0;
    }
    if (on && recent) ST_SET(st->fc->tx_f, FCT_GATE_WAS);
}

/* RTT auto with drop_until_key: a lost key frame takes its whole GOP with
 * it, so key-frame blocks are judged by themselves - by the key frame's own
 * send time - and protected while the loss is not known yet (the first key
 * frame) unless a retransmission surely makes the deadline. */
static int fec_key_gate(anl_t *w, anl_stream *st)
{
    if (!semi_drop_until_key(st) || st->fc->fec_deadline == 0) return 0;
    if (w->rx_srtt > 0 && fec_repair_ms(w, st, st->fc->fec_key_bytes, 1, 0) <= st->fc->fec_deadline) return 0;
    /* before anything is known (the first key frame), or a recent loss and 1% */
    if (!w->fec_loss_valid && w->fec_loss_ts == 0) return 1;
    return ts_within(w, w->fec_loss_ts, FEC_LOSS_RECENT_MS) && w->fec_loss >= FEC_GATE_LOSS_ON;
}

/* the parity budget (DESIGN 8.6): what the bandwidth estimate leaves beside
 * everything else sent (rate_update); refilled here into a bucket of
 * FEC_BUDGET_MS at that rate */
static int64_t par_bucket(const anl_t *w)
{
    return (int64_t)umax32((uint32_t)((uint64_t)w->par_rate * FEC_BUDGET_MS / 1000), 8u * w->mss);
}

static void fec_budget_refill(anl_t *w)
{
    int32_t dt = w->par_ts ? tdiff(w->current, w->par_ts) : 0;
    int64_t cap;
    w->par_ts = ts_mark(w);
    if (w->par_rate == PAR_RATE_NONE) return;
    cap = par_bucket(w);
    if (dt > 0) w->par_tokens += (int64_t)w->par_rate * umin32((uint32_t)dt, FEC_BUDGET_MS) / 1000;
    if (w->par_tokens > cap) w->par_tokens = cap;
    if (w->par_tokens < -cap) w->par_tokens = -cap;
}

/* one retransmission of a typical frame's loss makes fec_deadline
   (fec_repair_ms without the second retry it may reserve) */
static int fec_one_retry(const anl_t *w, const anl_stream *st)
{
    return st->fc->fec_deadline != 0 && w->rx_srtt > 0 && fec_repair_ms(w, st, st->fc->fec_frame_avg, 0, 1) <= st->fc->fec_deadline;
}

/* P(at most m of n packets lost) at loss p (1/65536), in 1/2^32: a block of
 * n = k + m survives up to m losses */
static uint64_t fec_ok_prob(uint32_t n, uint32_t m, uint32_t p)
{
    const uint64_t one = 1ull << 32;
    uint64_t q = 65536u - umin32(p, 65535), pmf = one, cdf;
    uint32_t i;
    for (i = 0; i < n; i++) pmf = pmf * q >> 16;                /* (1 - p)^n */
    cdf = pmf;
    for (i = 0; i < m && i < n; i++) {                          /* P(X = i + 1) */
        pmf = pmf * (n - i) / (i + 1) * p / q;
        cdf += pmf;
    }
    return cdf;
}

/* the fewest parities for k data packets at raw loss p (1/65536) so that a
 * block fails - more than m of its k + m packets lost - with at most
 * `fail` per mille: binomial tail in 32.32 fixed point; at most k (100%) */
static uint32_t fec_parities_for(uint32_t k, uint32_t p, uint32_t fail)
{
    const uint64_t one = 1ull << 32;
    uint32_t m;
    if (p == 0) return 0;
    for (m = 0; m < FEC_M_MAX && m < k; m++) {
        uint64_t cdf = fec_ok_prob(k + m, m, p);
        if (cdf >= one || (one - cdf) * 1000 <= one * fail) return m;
    }
    return m;
}

/* Close the open block (DESIGN 8.2): k data packets get m Reed-Solomon
 * parities (up to FEC_M_MAX); any m of the k + m can be lost. m follows the
 * ratio exactly over blocks, not per block: the fraction left over is
 * carried to the next one (5 audio packets at 10% get 1 parity every other
 * block - rounded per block, 10% and 20% were the same). */
/* the number of parities for the block closing, k packets of at most lmax
 * bytes: the ratio (its remainder carried), adaptive - what the loss needs
 * within the parity budget (DESIGN 8.5, 8.6) */
static uint32_t fec_block_parities(anl_t *w, anl_stream *st, uint32_t k, uint32_t lmax, int key, int small)
{
    stream_fec *fc = st->fc;
    uint32_t pwire = lmax + PARITY_HDR + SEG_WIRE_OVH;  /* a parity on the wire */
    uint32_t x, m;
    x = k * (uint32_t)fc->fec_ratio + fc->fec_carry;
    m = x / 100;
    fc->fec_carry = x % 100;
    if (ST_ON(fc->tx_f, FCT_AUTO)) {
        uint32_t need = fec_repair_ms(w, st, key ? fc->fec_key_bytes : fc->fec_frame_avg, key, 0);
        if (ST_ON(fc->tx_f, FCT_RTT_AUTO) && key && !w->fec_loss_valid) {
            m = umax32(m, umax32((k * FEC_START_RATIO + 50) / 100, 1));
        } else if (!(fc->fec_deadline && need <= fc->fec_deadline)) {
            /* at least what the loss needs - unless a retransmission makes
               the deadline anyway */
            /* a non-key block of a drop_until_key stream fails at the
               looser target while one retransmission still makes the
               deadline: the early RTO repairs what FEC does not */
            m = umax32(m, fec_parities_for(k, w->fec_loss,
                                          !small && !key && (!semi_drop_until_key(st) || fec_one_retry(w, st))
                                              ? FEC_BLOCK_FAIL : FEC_SMALL_FAIL));
            /* a small block (audio) as many parities as packets while the
               loss estimate settles: its bytes are few, and nothing else kept
               long-RTT audio on time. Once it has, the binomial floor above */
            if (small && (w->fec_loss >= FEC_GATE_LOSS_ON ||
                ST_ON(fc->tx_f, FCT_RTT_AUTO)) && w->fec_loss_valid < FEC_LOSS_WARM) m = umax32(m, k * FEC_SMALL_RATIO / 100);
        }
        /* the parity budget (DESIGN 8.6): small blocks (audio) outside it;
           a large block gets, beyond the FEC_AUTO_MIN share, what the budget
           holds - a key frame's may borrow up to the bucket size, a non-key
           block's at most FEC_FLOOR_CAP % */
        if (!small) {
            uint32_t base = (k * FEC_AUTO_MIN + 50) / 100;
            fec_budget_refill(w);
            if (!key) {
                m = umin32(m, umax32((k * FEC_FLOOR_CAP + 99) / 100, base));
            }
            if (w->par_rate != PAR_RATE_NONE && m > base) {
                /* a key frame may borrow up to the bucket's size */
                int64_t tok = w->par_tokens + (key ? (int64_t)par_bucket(w) : 0);
                uint32_t room = tok > 0 ? umin32((uint32_t)(tok / pwire), FEC_M_MAX) : 0;
                /* After queueing, RTT-auto may use retries as well as
                 * parity. Do not turn
                 * half a second of saved (or borrowed) budget into one
                 * block's burst: after that burst enters the link queue,
                 * higher-priority audio cannot overtake it. Bound each
                 * block by one collection interval of the budget rate,
                 * retaining the evidence for one RTT-estimation window so
                 * gaps between key frames do not restore the burst. A
                 * larger recovered budget naturally releases this cap.
                 * The small mandatory floor remains available. */
                if (ST_ON(fc->tx_f, FCT_RTT_AUTO) && ts_within(w, w->rate.par_queue_ts, RATE_RTT_WIN)) {
                    uint32_t burst = (uint32_t)((uint64_t)w->par_rate * FEC_BLOCK_MS / 1000 / pwire);
                    room = umin32(room, burst);
                }
                m = umin32(m, umax32(base, room));
            }
        }
    }
    return m;
}

/* The block's members still unacknowledged, sent once, are covered from
 * now on (fec_ts, its parities' share, the deferred RTO) */
static void fec_mark_members(anl_t *w, anl_stream *st, uint32_t k, uint32_t m, uint32_t pwire, int small)
{
    stream_fec *fc = st->fc;
    uint32_t j, share, reach, last;
    anl_node *pos;
    /* the members still unacknowledged are covered from now on: RACK
       (rack_sent) counts from the last parity, a repair may need it -
       otherwise it resends what the peer is rebuilding (not the RTO: when
       FEC fails, that would only delay the retransmission further). Each
       carries a share of the parity bytes into the rate samples (not the
       round's loss fraction): parities are never acknowledged, and at a
       high ratio the rate of the data alone would pace the stream down step
       by step. Only the parities beyond FEC_CREDIT_FREE %: up to that the
       samples of the data alone reach the link already (the max filter picks
       the bursts) - crediting all unused parities overestimates (HISTORY 8). */
    j = (k * FEC_CREDIT_FREE + 50) / 100;
    share = m > j ? (m - j) * pwire / k : 0;
    /* parities are lost like data: credit what is expected to arrive, not
       all that was sent (with the loss the credit exceeded the link) */
    share = (uint32_t)((uint64_t)share * (65536u - umin32(w->fec_loss, 65536u)) >> 16);
    /* from a retransmission until its ACK shows it made fec_deadline: half
       a round trip, the peer's ACK delay and our flush (an update interval
       each) and the jitter */
    reach = srtt_or_def(w) / 2 + ack_jitter_ms(w);
    last = w->current + (m - 1) * FEC_GAP;          /* the block's last parity goes out */
    for (pos = st->snd_buf.next; pos != &st->snd_buf; pos = pos->next) {
        anl_seg *s = QENTRY(pos, anl_seg, node);
        if (tdiff(s->sn, fc->fec_base + k) >= 0) break;
        if (tdiff(s->sn, fc->fec_base) < 0 || s->xmit != 1) continue;
        s->fec_ts = nz(last);
        s->fec_share = (uint16_t)umin32(share, 0xffff);
        s->fec_base = fc->fec_base; s->fec_k = (uint8_t)k;
        s->fec_m = (uint8_t)m; s->fec_small = (uint8_t)small;   /* fec_rto_hold */
        /* the RTO counts from the last parity too, as far as a retransmission
           then still makes fec_deadline (reach): a block collects up to
           fec_blk_ms, and timed from the send the RTO beat the rebuild's ACK.
           Not beyond: where FEC fails, that early retransmission is what
           keeps the frame on time, and one that only just arrives counts as
           late - the ratio ran to its ceiling where retransmissions are in
           time */
        if (fc->fec_deadline > reach) {
            uint32_t defer = last + s->rto, latest = s->ts_age + fc->fec_deadline - reach;
            if (tdiff(defer, latest) > 0) defer = latest;
            if (tdiff(defer, s->resendts) > 0) s->resendts = defer;
        }
    }
}

static void fec_close_block(anl_t *w, anl_stream *st)
{
    stream_fec *fc = st->fc;
    uint32_t k = fc->fec_n, m, j, i, lmax = 0, pwire;
    int key = ST_ON(fc->tx_f, FCT_BLK_KEY), small;
    if (k == 0 || fc->fec_slot == NULL) return;
    fc->fec_n = 0;
    ST_CLR(fc->tx_f, FCT_BLK_KEY);
    fec_pump(w, st, 1);                             /* the previous block's parities first */
    if (ST_ON(fc->tx_f, FCT_RTT_AUTO)) {
        fec_gate_update(w, st);
        if (!ST_ON(fc->tx_f, FCT_GATE) && !(key && fec_key_gate(w, st))) return;
    }
    /* adaptive parity while capacity is short (rate_update, DESIGN 8.6):
       none, key frames included - a key frame's 16 parities are the burst
       that overflows the queue; a fixed ratio stays as configured */
    if (ST_ON(fc->tx_f, FCT_AUTO) && ST_ON(w->rate.f, CS_F_SHORT)) return;
    for (i = 0; i < k; i++) lmax = umax32(lmax, fc->fec_slot[i].len);
    small = k * lmax <= FEC_SMALL_BLOCK;
    pwire = lmax + PARITY_HDR + SEG_WIRE_OVH;
    m = fec_block_parities(w, st, k, lmax, key, small);
    if (m == 0) return;                             /* this block's share of the ratio was below one */
    m = umin32(m, FEC_M_MAX);
    for (j = 0; j < m; j++) {
        fec_buf *o = &fc->fec_out[j];
        if (fbuf_reserve(w, o, lmax) < 0) { m = j; break; }
        memset(o->p, 0, lmax);
        o->len = (uint16_t)lmax;
        for (i = 0; i < k; i++) gf_addmul(o->p, fc->fec_slot[i].p, fc->fec_slot[i].len, fec_coef(j, i));
    }
    fc->fec_out_base = fc->fec_base;
    fc->fec_out_k = k;
    fc->fec_out_m = m;
    fc->fec_out_i = 0;
    fc->fec_out_ts = w->current;
    ST_PUT(fc->tx_f, FCT_OUT_SMALL, small);
    fec_budget_refill(w);
    w->par_tokens -= (int64_t)m * pwire;
    ANL_TRACE(fec_block, w, st, k, m, lmax, key);
    fec_mark_members(w, st, k, m, pwire, small);
    fec_pump(w, st, 0);
}

/* The connection's loss before FEC (DESIGN 8.5): first transmissions of
 * all FEC streams against what the peer's FEC repaired (its delay reports,
 * 6.9) plus what it did not (fec_auto_count). One estimate for all streams:
 * audio alone takes seconds to see a few losses. */
static void fec_loss_add(anl_t *w, uint32_t sent, uint32_t lost, int hard)
{
    ANL_TRACE(fec_loss, w, sent, lost);
    w->fl_sent += sent;
    w->fl_lost += lost;
    if (lost && hard) w->fec_loss_ts = ts_mark(w);
    if (w->fl_sent >= (w->fec_loss_valid ? FEC_LOSS_PKTS : FEC_LOSS_FIRST)) {
        int32_t x = (int32_t)((uint64_t)umin32(w->fl_lost, w->fl_sent) * 65536 / w->fl_sent);
        /* the first windows take a higher measurement as it is: the first
           one closes before most of its losses are detected, and smoothed
           from that near-zero start the estimate sat below the gate's
           thresholds for seconds (real network: audio unprotected 2.5..5 s) */
        if (w->fec_loss_valid < FEC_LOSS_WARM && x > (int32_t)w->fec_loss) w->fec_loss = (uint32_t)x;
        else w->fec_loss = ewma(w->fec_loss, (uint32_t)x, 4);
        if (w->fec_loss_valid < FEC_LOSS_WARM) w->fec_loss_valid++;
        w->fl_sent = w->fl_lost = 0;
        w->fl_win++;
    }
}

/* Adaptive redundancy (DESIGN 8.5), from what the sender sees anyway: data
 * that was resent and whose retransmission (not the original, Eifel; only a
 * FRESH ACK tells) was acknowledged, or that was abandoned - FEC did not
 * repair it. A RACK retransmission alone is no evidence: the ACK of an FEC
 * repair often comes after RACK fired, the more parities the later (FEC_GAP
 * apart). The ratio is raised by half when more than FEC_AUTO_MISS % of the
 * first transmissions are lost like that (at most once per 2 RTT + a block:
 * the effect of a raise shows that late), lowered by a fifth after
 * FEC_AUTO_CLEAN first transmissions without one.
 * FEC_SENT: a first transmission; FEC_LOST: FEC did not repair it but the
 * retransmission made the deadline; FEC_LATE: it did not */
static void fec_auto_count(anl_t *w, anl_stream *st, int lost)
{
    uint32_t srtt = srtt_or_def(w);
    ANL_TRACE(fec_count, w, st, lost);
    if (ST_ON(st->cfg, STC_FEC) && lost == FEC_SENT) fec_loss_add(w, 1, 0, 0); /* losses: RACK marks, RTO ACKs */
    if (st->fc == NULL || !ST_ON(st->fc->tx_f, FCT_AUTO) || !fec_active(st) || lost == FEC_LOST) return; /* the loss estimate only */
    if (lost == FEC_SENT) {
        if (++st->fc->fec_sent < FEC_AUTO_CLEAN) return;
        if (st->fc->fec_miss == 0) st->fc->fec_ratio = (int)umax32((uint32_t)st->fc->fec_ratio * 4 / 5, FEC_AUTO_MIN);
    } else {
        st->fc->fec_miss++;
        if (st->fc->fec_miss < 2 || st->fc->fec_miss * 100 <= st->fc->fec_sent * FEC_AUTO_MISS ||
            ts_within(w, st->fc->fec_adj_ts, (int32_t)(2 * srtt + st->fc->fec_blk_ms))) return;
        /* not while large frames are short of parity budget (the bucket below
           half): those losses are likely our own congestion, more parity
           would add to it. Only while network-limited or queueing: app-
           limited, the budget follows an estimate that shows only what was
           sent, and the losses are not ours */
        if (ST_ON(w->rate.f, CS_F_SHORT) || (!fec_small_frame(st->fc->fec_frame_avg) && w->par_rate != PAR_RATE_NONE &&
                                  w->par_tokens * 2 < (int64_t)par_bucket(w) &&
                                  (w->app_limited == 0 || bbr_queue_signal(w)))) {
            if (st->fc->fec_ratio > FEC_FLOOR_CAP) st->fc->fec_ratio = FEC_FLOOR_CAP;
            st->fc->fec_adj_ts = ts_mark(w);
            st->fc->fec_sent = st->fc->fec_miss = 0;
            return;
        }
        st->fc->fec_ratio = (int)umin32((uint32_t)st->fc->fec_ratio * 3 / 2 + 5, FEC_AUTO_MAX);
        st->fc->fec_adj_ts = ts_mark(w);
    }
    st->fc->fec_sent = st->fc->fec_miss = 0;
}

/* A block opening now (with seg) could get parities (DESIGN 8.7): a fixed
 * ratio or adaptive without the RTT gate always; the RTT gate only while it
 * is open, in audio startup, before anything is known (the first key frame),
 * or with a loss of hard evidence within FEC_LOSS_RECENT_MS (what opens it,
 * fec_gate_update / fec_key_gate, needs that too) and then for a key frame
 * of a drop_until_key stream, or a typical frame whose repair is past half
 * of fec_deadline. The gate is judged when the block closes, with the RTT
 * of then: a key frame's own queue raises it within the frame - hence the
 * margin, and key frames whatever their repair. Otherwise the
 * block's copies are not made and the buffers go; the first block collected
 * again is the one that can open the gate */
static int fec_collect(anl_t *w, anl_stream *st, const anl_seg *seg)
{
    uint32_t d = st->fc->fec_deadline;
    if (!ST_ON(st->fc->tx_f, FCT_RTT_AUTO) || ST_ON(st->fc->tx_f, FCT_GATE) || fec_audio_startup(w, st)) return 1;
    if (!w->fec_loss_valid && w->fec_loss_ts == 0) return 1;
    if (!ts_within(w, w->fec_loss_ts, FEC_LOSS_RECENT_MS)) return 0;
    if (w->rx_srtt <= 0 || d == 0 || (seg->fkey && semi_drop_until_key(st))) return 1;
    return fec_repair_ms(w, st, st->fc->fec_frame_avg, 0, 0) * 2 > d;
}

/* How long the block opening now collects (DESIGN 8.2). Adaptive parity: as
 * long as fec_deadline leaves after the trip (srtt / 2), the last block's
 * parities FEC_GAP apart and the jitter (two update intervals, 4 rttvar) -
 * a longer block needs fewer parities for the same failure target. At least
 * FEC_BLOCK_MS: below that the parities would cost more than a late frame;
 * a fixed ratio keeps it. */
static uint32_t fec_block_ms(const anl_t *w, const anl_stream *st)
{
    uint32_t tail;
    if (!ST_ON(st->fc->tx_f, FCT_AUTO) || st->fc->fec_deadline == 0 || w->rx_srtt <= 0) return FEC_BLOCK_MS;
    tail = (uint32_t)w->rx_srtt / 2 + (st->fc->fec_out_m > 1 ? (st->fc->fec_out_m - 1) * FEC_GAP : 0) + ack_jitter_ms(w);
    if (st->fc->fec_deadline <= tail + FEC_BLOCK_MS) return FEC_BLOCK_MS;
    return umin32(st->fc->fec_deadline - tail, FEC_BLOCK_MAX_MS);
}

static void fec_add(anl_t *w, anl_stream *st, const anl_seg *seg)
{
    fec_buf *b;
    if (fec_paused(st)) return;                     /* nothing collected while paused (anl_stream_fec_pause) */
    if (ST_ON(st->fc->tx_f, FCT_RTT_AUTO) && st->fc->fec_start_state == FEC_START_NONE) {
        st->fc->fec_start_ts = w->current;
        st->fc->fec_start_state = FEC_START_ALLOW;
    }
    if (st->fc->fec_n > 0 && seg->sn != st->fc->fec_base + st->fc->fec_n) fec_close_block(w, st);
    if (st->fc->fec_n == 0 && !fec_collect(w, st, seg)) {
        fec_release_tx(st);
        return;
    }
    if (st->fc->fec_n == 0) {
        st->fc->fec_base = seg->sn;
        st->fc->fec_first_ts = w->current;
        st->fc->fec_blk_ms = fec_block_ms(w, st);
    }
    if (fec_tx_alloc(st) < 0) return;              /* no block: nothing was collected */
    b = &st->fc->fec_slot[st->fc->fec_n];
    if (fbuf_reserve(w, b, seg->len + CANON_HDR_MAX) < 0) { fec_close_block(w, st); return; }
    b->len = (uint16_t)canon_build(b->p, seg->frg, seg->flags, (uint16_t)seg->frame_no, seg->data, seg->len);
    st->fc->fec_n++;
    if (seg->fkey) ST_SET(st->fc->tx_f, FCT_BLK_KEY);
    /* not closed at the end of a key frame: its parities right behind it
       made one larger burst - on a 2 Mbps / 280 ms path with a shallow
       queue video on time fell from 94 to 77% (simulation) */
    if (st->fc->fec_n >= FEC_K_MAX) fec_close_block(w, st);
}

/* transmit a segment (first time or retransmission) */
static void send_seg(anl_t *w, anl_stream *st, anl_seg *seg)
{
    int first = seg->xmit == 0;
    write_data_seg(w, st, seg);
    seg->xmit++;
    seg->ts_sent = w->current;
    if (seg->tnode.next) qdel(&seg->tnode);
    qadd_tail(&seg->tnode, &st->snd_time);
    if (st->nsnd_buf == 1 || tdiff(seg->resendts, st->rto_next) < 0) st->rto_next = seg->resendts;
    bbr_on_send(w, seg);
    if (first) {
        w->tx_payload += seg->len;
        if (ST_ON(st->cfg, STC_FEC)) fec_ride_parity(w, st, seg);
        if (ST_ON(st->cfg, STC_FEC)) fec_add(w, st, seg);
        fec_auto_count(w, st, FEC_SENT);
    } else {
        st->retrans++;
        w->retrans_total++;
    }
}

/*--------------------------------------------------------------------
 * semi-reliable sender-side dropping (DESIGN 7.3)
 *-------------------------------------------------------------------*/
#define PURGED_ANY  1
#define PURGED_SENT 2   /* some segment already had a sn: FWD needed */

/* remove every segment of frame_no from snd_buf and snd_queue; *end is
 * raised past the highest sn removed (the FWD must not skip further) */
static int purge_frame(anl_stream *st, uint32_t frame_no, uint32_t *end)
{
    anl_node *pos, *next;
    int sent = 0, in_buf = 0, first = 1;
    for (pos = st->snd_buf.next; pos != &st->snd_buf; pos = next) {
        anl_seg *s = QENTRY(pos, anl_seg, node);
        next = pos->next;
        if (s->frame_no != frame_no) { if (in_buf) break; else continue; }
        in_buf = sent = 1;
        if (tdiff(s->sn + 1, *end) > 0) *end = s->sn + 1;
        snd_unlink(st, s);
        seg_free(st->w, s);
    }
    for (pos = st->snd_queue.next; pos != &st->snd_queue; pos = next) {
        anl_seg *s = QENTRY(pos, anl_seg, node);
        next = pos->next;
        if (s->frame_no != frame_no) break;
        if (first && !(s->flags & F_HAS_FRAME)) {
            sent = 1;                       /* head already sent (maybe acked) */
            *end = st->snd_nxt;             /* its sent part ends where sending stopped */
        }
        first = 0;
        in_buf = 1;
        st->w->rate.purged_unsent += s->len;
        qdel(&s->node);
        st->nsnd_que--;
        backlog_sub(st, s->len);
        seg_free(st->w, s);
    }
    return (in_buf ? PURGED_ANY : 0) | (sent ? PURGED_SENT : 0);
}

/* oldest frame newer than frame_no still waiting in snd_buf or snd_queue */
static anl_seg *next_frame_after(anl_stream *st, uint32_t frame_no)
{
    anl_node *pos;
    for (pos = st->snd_buf.next; pos != &st->snd_buf; pos = pos->next) {
        anl_seg *s = QENTRY(pos, anl_seg, node);
        if (tdiff(s->frame_no, frame_no) > 0) return s;
    }
    for (pos = st->snd_queue.next; pos != &st->snd_queue; pos = pos->next) {
        anl_seg *s = QENTRY(pos, anl_seg, node);
        if (tdiff(s->frame_no, frame_no) > 0) return s;
    }
    return NULL;
}

/* Drop a whole frame (DESIGN 7.3). With drop_until_key every later non-key
 * frame is useless too: those still queued AND those already in flight are
 * dropped up to the next key frame (DESIGN 7.6). One FWD then skips exactly
 * the dropped segments: up to the highest sn dropped. Not to the first frame
 * still in the send buffers - frames the peer acknowledged by SACK are gone
 * from them, and the peer would throw such a received frame away. */
static void drop_frame(anl_t *w, anl_stream *st, uint32_t frame_no)
{
    uint32_t end = st->snd_una;
    int r = purge_frame(st, frame_no, &end), sent = r & PURGED_SENT;
    if (!(r & PURGED_ANY)) return;          /* already dropped together with an older frame */
    st->frames_dropped++;
    if (ST_ON(st->cfg, STC_DROP_KEY)) {
        anl_seg *s;
        uint32_t last = frame_no;
        ST_SET(st->trk, STT_DROPPING);
        while ((s = next_frame_after(st, last)) != NULL) {
            if (s->fkey) { ST_CLR(st->trk, STT_DROPPING); break; }
            last = s->frame_no;
            sent |= purge_frame(st, last, &end) & PURGED_SENT;
            st->frames_dropped++;
        }
    }
    if (sent) {
        uint32_t new_una = end;
        if (!ST_ON(st->out, STO_FWD) || tdiff(new_una, st->sm->fwd_una) > 0) st->sm->fwd_una = new_una;
        if (!ST_ON(st->out, STO_FWD)) { st->sm->fwd_ts = w->current; st->sm->fwd_xmit = 0; st->sm->fwd_rto = 0; }
        ST_SET(st->out, STO_FWD);
        shrink_buf(st);
    }
}

/* abandon frame_no and every older frame still in snd_buf, oldest first, so
 * that abandoned sn always form a prefix (FWD skips everything below new_una) */
static void abandon_through(anl_t *w, anl_stream *st, uint32_t frame_no)
{
    anl_seg *h;
    while ((h = qfirst_seg(&st->snd_buf)) != NULL && tdiff(h->frame_no, frame_no) < 0)
        drop_frame(w, st, h->frame_no);
    drop_frame(w, st, frame_no);
}

/* drop_until_key: a key frame is not given up for its age, started or still
 * waiting (a newer key frame replaces a waiting one: semi_replace_queued), nor
 * a frame sent behind a key frame still out (FWD skips a prefix: abandoning it
 * would take the key frame too). Given up, a key frame took every frame up to
 * the next one, and on a path slower than a key frame per max_age the next
 * key frame went the same way: not one frame arrived (remote desktop over a
 * slow Wi-Fi path, 2026-11-16). Its receiver should wait for the repair too
 * (rcv_deadline_ms 0).
 * The other frames of such a stream cost as much to give up: every frame up
 * to the next key frame, and that key frame. So:
 *  - a frame waiting to go does not expire for its age: a newer key frame
 *    replaces it, or semi_drop_behind cuts the wait when a key frame would
 *    be less to send;
 *  - a frame sent once is sent again whatever its age: at a round trip near
 *    max_age the loss is known when the frame is already too old, and it
 *    was abandoned without one retransmission, with its GOP's rest (a
 *    relayed path of 390 ms, 2026-12-03: 6..30 times a minute). The
 *    retransmission arrives half a round trip later; a new key frame takes
 *    longer and is more to lose;
 *  - after that max_age counts from the frame's first send (ts_age), not
 *    from when it was given: the wait in the queue is not the path's;
 *  - and past it the frame is still sent again while all that waits behind
 *    it is less than the key frame giving it up would cost (key_bytes): on
 *    a radio gone for half a second a still desktop's 80-byte frames were
 *    given up one by one, each for a key frame of 140 KB (2026-12-07: 13
 *    in 33 s on 4G, 10 in 90 s on a Wi-Fi fading). Sent again they arrive
 *    when the path is back, sooner than a key frame would.
 * Not every frame that has started is kept for ever: when the pace runs
 * ahead of a path short of capacity, nearly all have, and keeping them all
 * resent them in a stream that looked like a policer to lt_policer, whose
 * ceiling then outlived the shortage (test_fec_capacity_recovery, 10% loss).
 * KEEP_MAX_MS bounds what is kept on a path that stopped (DESIGN 7.3). */
#define KEEP_MAX_MS 10000
/* a key frame older than frame_no is out, not yet acknowledged */
static int key_out_before(const anl_stream *st, uint32_t frame_no)
{
    anl_node *pos;
    for (pos = st->snd_buf.next; pos != &st->snd_buf; pos = pos->next) {
        const anl_seg *s = QENTRY(pos, anl_seg, node);
        if (tdiff(s->frame_no, frame_no) >= 0) return 0;
        if (s->fkey) return 1;
    }
    return 0;
}
static int semi_expired(const anl_t *w, const anl_stream *st, const anl_seg *seg)
{
    if (st->mode != ANL_SEMI || !st->sm->max_age_ms) return 0;
    if (!ST_ON(st->cfg, STC_DROP_KEY)) return tdiff(w->current, seg->ts_enq) > st->sm->max_age_ms;
    if (tdiff(w->current, seg->ts_enq) > KEEP_MAX_MS) return 1;
    if (seg->xmit < 2) return 0;
    if (tdiff(w->current, seg->ts_age) <= st->sm->max_age_ms) return 0;
    if (st->backlog_bytes < st->sm->key_bytes) return 0;
    return !seg->fkey && !key_out_before(st, seg->frame_no);
}

/* a segment of a frame waiting to go, out of snd_queue: no sn yet
 * (move_and_send), so the stream has no gap. Unsent for want of capacity,
 * like max_age's drops (semi_drop_check) */
static void cut_queued(anl_t *w, anl_stream *st, anl_seg *seg)
{
    w->rate.purged_unsent += seg->len;
    qdel(&seg->node);
    st->nsnd_que--;
    backlog_sub(st, seg->len);
    seg_free(w, seg);
}

/* drop_until_key, a key frame coming: what waits to go and has not started -
 * older key frames too - is superseded by it (semi_expired): the tail of
 * snd_queue behind the rest of the one that started */
static void semi_replace_queued(anl_t *w, anl_stream *st)
{
    anl_node *pos, *next;
    uint64_t unsent0 = w->rate.purged_unsent;
    int cut = 0;
    for (pos = st->snd_queue.next; pos != &st->snd_queue; pos = next) {
        anl_seg *seg = QENTRY(pos, anl_seg, node);
        next = pos->next;
        if (seg->flags & F_HAS_FRAME) { cut = 1; st->frames_dropped++; }
        if (cut) cut_queued(w, st, seg);    /* not the rest of the frame that started */
    }
    w->rate.tx_unsent += w->rate.purged_unsent - unsent0;
}

/* drop_until_key: frames waiting to start are kept whatever their age
 * (semi_expired) - until they have waited past max_age and are more to send
 * than a key frame: then a new key frame is the shorter way. They are cut
 * and frames are refused until it comes (a key frame waiting ahead of them
 * stays: the new one replaces it) */
static void semi_drop_behind(anl_t *w, anl_stream *st)
{
    anl_node *pos, *next;
    anl_seg *first = NULL;
    uint32_t bytes = 0;
    if (st->sm->key_bytes == 0 || st->backlog_bytes < st->sm->key_bytes) return;
    for (pos = st->snd_queue.next; pos != &st->snd_queue; pos = pos->next) {
        anl_seg *seg = QENTRY(pos, anl_seg, node);
        if (first == NULL && (seg->fkey || !(seg->flags & F_HAS_FRAME))) continue;
        if (first == NULL) first = seg;
        bytes += seg->len;
    }
    if (first == NULL || bytes < st->sm->key_bytes || tdiff(w->current, first->ts_enq) <= st->sm->max_age_ms) return;
    for (pos = &first->node; pos != &st->snd_queue; pos = next) {
        anl_seg *seg = QENTRY(pos, anl_seg, node);
        next = pos->next;
        if (seg->flags & F_HAS_FRAME) st->frames_dropped++;
        cut_queued(w, st, seg);
    }
    ST_SET(st->trk, STT_DROPPING);
}

/* DESIGN 7.3: max_bytes drops the oldest frame wherever it is; max_age only
 * drops frames that are not completely sent. A completely sent frame past
 * max_age is abandoned by the flush loop when it would need a retransmission. */
static void semi_drop_check(anl_t *w, anl_stream *st)
{
    /* what these drops take out of snd_queue was never sent: the sender
       could not send the media within max_age (or max_bytes) - the path is
       short of capacity for it (rate_update). A frame lost in flight is
       abandoned by the retransmission path instead, and what its GOP takes
       with it is the loss's doing, not counted here */
    uint64_t unsent0 = w->rate.purged_unsent;
    if (st->mode != ANL_SEMI) return;
    if (st->sm->max_age_ms == 0 && st->sm->max_bytes == 0) return;
    for (;;) {
        anl_seg *head;
        if (st->sm->max_bytes && st->backlog_bytes > (uint32_t)st->sm->max_bytes) {
            head = qfirst_seg(&st->snd_buf);
            if (head == NULL) head = qfirst_seg(&st->snd_queue);
            if (head == NULL) break;
            drop_frame(w, st, head->frame_no);
            continue;
        }
        head = qfirst_seg(&st->snd_queue);
        if (head == NULL) break;
        if (!semi_expired(w, st, head)) {
            if (ST_ON(st->cfg, STC_DROP_KEY) && st->sm->max_age_ms) semi_drop_behind(w, st);
            break;
        }
        if (head->flags & F_HAS_FRAME) drop_frame(w, st, head->frame_no);    /* never sent: no FWD */
        else abandon_through(w, st, head->frame_no);                         /* head already sent */
    }
    w->rate.tx_unsent += w->rate.purged_unsent - unsent0;
}

/* The hole at rcv_nxt is past saving: a retransmission of it - sent once our
 * ACK has shown the hole to the sender, about a round trip after the data was
 * sent, and half a round trip on its way - would arrive when the data is
 * older than its lifetime (max_age here). Waiting for it then only holds back
 * the frames behind it (head of line). From the path's RTT
 * (min_rtt, or what CTRL_ECHO gives a receive-only peer; not srtt: a noisy
 * one would skip holes a retransmission still fills). Not while parities
 * arrive: FEC may rebuild it sooner. rcv_deadline still bounds the wait as
 * before (DESIGN 7.5) */
static int rcv_hole_hopeless(const anl_t *w, const anl_stream *st)
{
    uint32_t rtt = w->min_rtt > 0 ? w->min_rtt : w->echo_rtt;   /* a receiver only: from CTRL_ECHO */
    if (rtt == 0 || st->sm->max_age_ms == 0) return 0;
    if (st->fc && ts_within(w, st->fc->par_rx_ts, (int32_t)(FEC_BLOCK_MAX_MS + rtt))) return 0;
    /* + the sender's RACK window (min_rtt / REO_DIV on a semi stream) and
       our ACK's wait for a flush; the sender resends as the ACK comes in */
    return rtt * 3 / 2 + rtt / REO_DIV + (uint32_t)w->interval > (uint32_t)st->sm->max_age_ms;
}

/* receiver-side deadline (DESIGN 7.5) */
static void semi_deadline_check(anl_t *w, anl_stream *st)
{
    anl_seg *head;
    anl_node *pos;
    if (st->mode != ANL_SEMI || st->sm->rcv_deadline_ms == 0) return;
    head = qfirst_seg(&st->rcv_buf);
    if (head == NULL || tdiff(head->sn, st->rcv_nxt) <= 0) { ST_CLR(st->trk, STT_BLOCKED); return; }
    if (!ST_ON(st->trk, STT_BLOCKED)) { ST_SET(st->trk, STT_BLOCKED); st->sm->block_since = w->current; return; }
    if (tdiff(w->current, st->sm->block_since) < st->sm->rcv_deadline_ms && !rcv_hole_hopeless(w, st)) return;
    /* give the hole up: skip to the first frame start waiting behind it */
    for (pos = st->rcv_buf.next; pos != &st->rcv_buf; pos = pos->next) {
        anl_seg *s = QENTRY(pos, anl_seg, node);
        if (s->flags & F_HAS_FRAME) {
            st->sm->rcv_skip_una = s->sn;
            ST_SET(st->trk, STT_SKIP);
            skip_to(w, st, s->sn);
            return;
        }
    }
}

/*--------------------------------------------------------------------
 * flush
 *-------------------------------------------------------------------*/
/* a stream could send new data now (its window is open) */
static int has_new_data(const anl_t *w)
{
    anl_node *n, *nx;
    anl_stream *st;
    FOR_EACH_STREAM(w, st, n, nx) {
        if (stream_has_data(st)) return 1;
    }
    return 0;
}

/* a data segment's timeout after another one: x1.5 */
static uint32_t rto_backoff(uint32_t rto) { return umin32(rto + rto / 2, RTO_MAX); }

/* retransmission interval of FWD: starts at RTO and backs off like a data
 * segment, so that dead_link means the same time span for both (a fixed RTO
 * period used up dead_link in ~2 s of outage) */
static uint32_t ctrl_backoff(const anl_t *w, uint32_t rto)
{
    return rto == 0 ? (uint32_t)w->rx_rto : rto_backoff(rto);
}

/* OPEN and CLOSE: before the first RTT sample from RTO_DEF, not the initial
 * RTO - that is long to spare the first flight of data spurious resends, an
 * OPEN is a few bytes (6.3); then doubling up to OPEN_RTO_MAX */
static uint32_t open_backoff(const anl_t *w, uint32_t rto)
{
    if (rto == 0) return w->rx_srtt > 0 ? (uint32_t)w->rx_rto : RTO_DEF;
    return umin32(rto * 2, OPEN_RTO_MAX);
}

/* DESIGN 6.4 step 1 for one stream: ACK, window probe, report, OPEN, FWD
 * (stateless RSTs go out of flush_rstq). A reset stream has nothing to send. */
static void control_stream(anl_t *w, anl_stream *st)
{
    uint32_t current = w->current;
    int ask = 0;                            /* a window probe: the ACK asks for an answer */
    ST_CLR(st->out, STO_CTL);
    if (st->state == ANL_STREAM_CLOSED) return;

    semi_deadline_check(w, st);
    if (st->mode == ANL_SEMI && ST_ON(st->cfg, STC_RCV_DROP_KEY)) (void)frame_peeksize(w, st);    /* discards undecodable frames now */

    /* Zero-window persistence follows the connection RTO (DESIGN 5.3). */
    if (st->rmt_wnd == 0 && (st->nsnd_que + st->nsnd_buf) > 0) {
        if (st->probe_wait == 0) {
            /* Losing a reopened-window ACK must not strand a live stream
               for seconds. Probe on the same RTT-aware clock as data loss. */
            st->probe_wait = (uint32_t)w->rx_rto;
            st->ts_probe = current + st->probe_wait;
        } else if (tdiff(current, st->ts_probe) >= 0) {
            if (st->probe_wait < (uint32_t)w->rx_rto) st->probe_wait = (uint32_t)w->rx_rto;
            st->probe_wait += st->probe_wait / 2;
            if (st->probe_wait > PROBE_LIMIT) st->probe_wait = PROBE_LIMIT;
            st->ts_probe = current + st->probe_wait;
            ask = 1;
        }
    } else {
        st->probe_wait = 0;
        st->ts_probe = 0;
    }
    if (st->ack_rep_ts != 0 && tdiff(current, st->ack_rep_ts) >= 0) ST_SET(st->out, STO_ACK);
    if (ask || ST_ON(st->out, STO_ACK | STO_TELL)) write_ack_segs(w, st, ask);

    /* delay measurement interval; the report to the peer (DESIGN 6.9) */
    if (st->rpm && (st->rpm->rp_qn > 0 || st->rpm->rp_fn > 0) && tdiff(current, st->rpm->rp_next) >= 0) {
        uint32_t srtt = srtt_or_def(w);
        rp_close_interval(w, st);
        if (ST_ON(st->cfg, STC_REPORT)) write_report_seg(w, st);
        st->rpm->rp_next = current + umax32(srtt, REPORT_MIN_MS);
    }

    /* OPEN announcement with exponential backoff until anything is heard from
       the peer; not counted towards dead_link (the peer may simply be idle) */
    if (st->state == ANL_STREAM_OPENING && tdiff(current, st->open_ts) >= 0) {
        write_open_seg(w, st);
        st->open_rto = open_backoff(w, st->open_rto);
        st->open_ts = current + st->open_rto;
    }

    /* FWD: on its timer, and at once for frames dropped since the last one -
       the peer waits on the hole meanwhile (waiting for the timer or the
       previous FWD's answer held audio up to 400 ms after each loss). The
       extra ones leave the timer and dead_link alone */
    if (ST_ON(st->out, STO_FWD) && tdiff(current, st->sm->fwd_ts) >= 0) {
        write_fwd_seg(w, st, st->sm->fwd_una);
        st->sm->fwd_sent = st->sm->fwd_una;
        st->sm->fwd_rto = ctrl_backoff(w, st->sm->fwd_rto);
        st->sm->fwd_ts = current + st->sm->fwd_rto;
        st->sm->fwd_xmit++;
        if (st->sm->fwd_xmit > w->dead_link)
            mark_dead(w, "fwd", st->sid, st->sm->fwd_una, st->sm->fwd_xmit, 0, current);
    } else if (ST_ON(st->out, STO_FWD) && tdiff(st->sm->fwd_una, st->sm->fwd_sent) > 0) {
        write_fwd_seg(w, st, st->sm->fwd_una);
        st->sm->fwd_sent = st->sm->fwd_una;
    }
}

/* CLOSE of the streams closed here, due ones, until the peer's RST; with
 * the STREAM_OPEN backoff, not counted towards dead_link (DESIGN 6.1). After
 * dead_link of them unanswered (about 80 s with the default 20) the
 * close is given up on: the peer may be gone, and with no idle timeout
 * nothing else would end them */
static void flush_closing(anl_t *w)
{
    uint32_t i;
    for (i = 0; i < w->nsrec; ) {
        sid_rec *r = &w->srec[i];
        if (tdiff(w->current, r->ts) < 0) { i++; continue; }
        if (!r->closing || r->xmit >= w->dead_link) { srec_drop(w, r); continue; }  /* a hold over; a close given up on */
        r->xmit++;
        write_ctrl_seg(w, (int)r->sid, CTRL_CLOSE, NULL, 0);
        r->rto = open_backoff(w, r->rto);
        r->ts = w->current + r->rto;
        i++;
    }
    if (w->nsrec == 0 && w->srec != NULL) {
        anl_free(w, w->srec);
        w->srec = NULL;
        w->srec_cap = 0;
    }
}

static void flush_rstq(anl_t *w)
{
    int i;
    for (i = 0; i < w->nrstq; i++) write_rst_seg(w, (int)w->rstq[i]);
    w->nrstq = 0;
    anl_free(w, w->rstq);
    w->rstq = NULL;
}

/* step 1 of DESIGN 6.4 (control): every stream in the periodic flush
 * (timers), or only the streams that asked (ctl) in an immediate one; then
 * the CLOSEs due and the stateless RSTs */
static void flush_control_segs(anl_t *w, int marked_only)
{
    anl_node *n, *nx;
    anl_stream *st;
    FOR_EACH_STREAM(w, st, n, nx) if (!marked_only || ST_ON(st->out, STO_CTL)) control_stream(w, st);
    flush_closing(w);
    flush_rstq(w);
}

/* Immediate control flush (ACK after 2 data datagrams, open): only the
 * streams that asked for it (ctl). Timers (FWD retransmission, probes) are
 * driven by the periodic full flush. */
static void flush_control(anl_t *w)
{
    if (w->life != ANL_LIFE_LIVE) return;
    dg_begin(w);
    flush_control_segs(w, 1);
    dg_seal(w);
    w->rx_data_since_ack = 0;
}

static void move_and_send(anl_t *w, anl_stream *st)
{
    anl_seg *seg = qfirst_seg(&st->snd_queue);
    qdel(&seg->node);
    st->nsnd_que--;
    qadd_tail(&seg->node, &st->snd_buf);
    st->nsnd_buf++;
    if (seg->flags & F_HAS_FRAME) {         /* a frame starts going out: how long it waited */
        st->frames_out++;
        st->wait_out_ms += (uint32_t)tdiff(w->current, seg->ts_enq);
        st->out_frame_ts = w->current;
    }
    if (ST_ON(st->cfg, STC_DROP_KEY)) seg->ts_age = st->out_frame_ts;  /* video: age from the frame's first send */
    seg->sn = st->snd_nxt++;
    seg->rto = (uint32_t)w->rx_rto;
    seg->resendts = w->current + seg->rto;
    seg->lost = 0;
    seg->xmit = 0;
    send_seg(w, st, seg);
    seg->resendts += vq_ms(w);
}

/* target_rate (DESIGN 6.10): the payload rate the application may send.
 * The estimate is in wire bytes; the payload share of what was sent lately
 * takes out headers, FEC parities and retransmissions, RATE_MARGIN leaves
 * room for bitrate spikes. Two cases the estimate alone gets wrong:
 * - app-limited, it only shows what the application sent: without a queue
 *   the target grows RATE_GROWTH %/s (at most 1.25 x what is actually sent),
 *   so an encoder that follows it probes upwards until the network pushes
 *   back; it never rises faster than that, whatever the estimate does;
 * - an application above the link: a semi-reliable stream abandons what
 *   waits longer than max_age, and once the bottleneck queue is longer than
 *   that nothing is acknowledged - no rate samples, no rounds, BBR keeps the
 *   old estimate for a while. The RTT still shows the queue (ACKs keep
 *   coming): while it is well above the minimum of the last 15..30 s the
 *   target is what the path delivers now, or RATE_DECREASE % less per step
 *   when nothing is delivered in time. */

/* Capacity short (DESIGN 8.6): the bottleneck is slower than the media.
   Two signs, each smoothed over about 4 steps (a key frame's step sends
   2x the average, its delivery shows a step later), each with its own
   hysteresis so that the state does not flap once the parity is gone
   and the ratio recovers a little:
   - the path delivers under half of the payload sent: strong initial
     evidence of overflow (recovery is retested below; retransmissions
     and abandoned frames can also depress this ratio). The queue is
     no criterion: a shaper caps it - leaves above three quarters;
   - a sixteenth or more of the semi-reliable payload expires at the
     sender before its first send (semi_drop_check): whatever the
     estimate says, the sender could not send the media in max_age.
     Losses on a good path never do this (a frame lost in flight is
     abandoned by the retransmission path, not here) - leaves below a
     sixty-fourth. Only once it has happened twice, at least 1 s apart,
     within 6 s: a bottleneck that is too slow expires frames every
     second or two for as long as it lasts, a one-off dip of the model
     (a route change, a burst of loss) flushes a backlog once, and one
     GOP is two seconds of the media - enough to read as a sixteenth
     for the next 3 s.
   Additional parity could deepen the apparent overflow: no adaptive
   parity (fec_close_block), gates closed (fec_gate_update), no budget;
   the estimate cannot tell, a token bucket's burst or a key frame
   measured it. Nor is the sender app-limited then (anl_flush_internal):
   its queue is empty because it discarded the application's data, not
   because the application had nothing to send. */
/* the payload in a wire rate or byte count: the measured share of it in what is sent */
static uint64_t rate_pay(const anl_t *w, uint64_t wire) { return wire * w->rate.share / 256; }
/* less the RATE_MARGIN the target keeps below the path */
static uint64_t rate_margin(uint64_t x) { return x * (100 - RATE_MARGIN) / 100; }
/* the capacity-short clear window starts over */
static void cs_window_clear(anl_t *w) { w->rate.cs_clear = 0; w->rate.cs_sent = w->rate.cs_delivered = w->rate.cs_unsent = 0; }
/* the next step's delivered and unsent payload count from here */
static void rate_rebase(anl_t *w) { w->rate.dpay0 = w->rate.delivered_pay; w->rate.unsent0 = w->rate.tx_unsent; }

/* pay_avg when the payload delivered now was sent: a round trip ago, in steps
   (at least one, at most seven). One step was assumed before: at a 400 ms
   round trip the first steps of a burst after a quiet spell read a quarter
   delivered and cut the target to the floor, every burst (2026-12-04) */
static uint32_t rate_pay_sent(const anl_t *w)
{
    uint32_t k = ubound32(1, ((uint32_t)w->rx_srtt + RATE_STEP_MS / 2) / RATE_STEP_MS, 7);
    return w->rate.pay_hist[(w->rate.steps - k) & 7];
}

static void rate_capacity_short(anl_t *w, int32_t dt, uint64_t pay_rate, uint32_t queue, uint32_t qthresh)
{
    uint64_t delivered = w->rate.delivered_pay - w->rate.dpay0;
    uint64_t dlv_pay = delivered * 1000 / (uint32_t)dt;
    uint64_t dun = w->rate.tx_unsent - w->rate.unsent0, un_rate = dun * 1000 / (uint32_t)dt, off_rate = pay_rate + un_rate;
    int enter, leave, repeated, retry_ok, grew, net;
    uint32_t sent;
    rate_rebase(w);
    if (dun > 0 && !ts_within(w, w->rate.exp_last, 1000)) {
        w->rate.exp_prev = w->rate.exp_last;
        w->rate.exp_last = ts_mark(w);
    }
    repeated = w->rate.exp_prev != 0 && tdiff(w->current, w->rate.exp_prev) <= 6000;
#define RATE_AVG(f, x) (w->rate.f = w->rate.f == 0 ? sat32(x) : ewma(w->rate.f, sat32(x), 4))
    w->rate.pay_hist[w->rate.steps & 7] = w->rate.pay_avg;
    RATE_AVG(pay_avg, pay_rate);
    RATE_AVG(dlv_avg, dlv_pay);
    RATE_AVG(off_avg, off_rate);
    RATE_AVG(unsent_avg, un_rate);
#undef RATE_AVG
    /* Not in the first second: delivery trails sending by a round trip,
       and the first steps' averages would read "half delivered" on any
       path (the first key frame went unprotected). Three steps in a
       row: a key frame's burst into a shallow queue reads the same for
       a step or two (start_rate's 4-datagram queue, every key frame),
       a slow bottleneck for as long as it lasts. Exit needs a complete
       two-second window and at least 3 s in the state: frames expire in
       bunches (a GOP at a time) and the sender backs off in between.
       Compare totals over that window, not ten consecutive instantaneous
       ratios: a key frame is sent before its ACK arrives, so its step
       could reset the old counter every two seconds on a recovered path. */
    if (w->rate.steps < 0xffffffffu) w->rate.steps++;
    retry_ok = w->lt.state == LT_WATCH && queue < qthresh;
    /* A failed retry is still the known shortage, not a new suspicion:
       restore suppression now instead of waiting three more steps. */
    if (w->rate.cs_recover && !retry_ok) {
        w->rate.cs_recover = 0;
        ST_SET(w->rate.f, CS_F_SHORT); w->rate.cs_ts = ts_mark(w);
        ST_CLR(w->rate.f, CS_F_BY_UNSENT);
    }
    if (w->rate.cs_recover && tdiff(w->current, w->rate.cs_recover) >= 0) w->rate.cs_recover = 0;
    if (w->rate.cs_test_ts && !retry_ok) {
        w->rate.cs_test_ts = 0;
        w->rate.cs_ts = ts_mark(w);
    }
    /* Delivery is held against what is sent now while a queue shows - the
       queue grows by the difference - and against what was sent a round
       trip earlier without one: there a burst after a quiet spell reads
       as nothing delivered until its ACKs are back, at 400 ms three steps
       in a row and every burst (2026-12-06: against what is sent now in
       both cases, as it was, the state came with each burst and outlasted
       it). */
    sent = queue > qthresh ? w->rate.pay_avg : rate_pay_sent(w);
    enter = w->rate.steps >= 5 && !w->rate.cs_recover && w->rate.dlv_avg != 0 &&
            ((uint64_t)w->rate.dlv_avg * 2 < sent || (repeated && (uint64_t)w->rate.unsent_avg * 16 > w->rate.off_avg));
    leave = 0;
    if (ST_ON(w->rate.f, CS_F_SHORT) && retry_ok) {
        w->rate.cs_sent += pay_rate * (uint32_t)dt;
        w->rate.cs_delivered += delivered * 1000;
        w->rate.cs_unsent += dun * 1000;
        w->rate.cs_clear += (uint32_t)dt;
        if (w->rate.cs_clear >= 2000) {
            leave = w->rate.cs_sent != 0 && above(w->rate.cs_delivered, w->rate.cs_sent, 3, 4) &&
                    w->rate.cs_unsent * 64 < w->rate.cs_sent + w->rate.cs_unsent;
            w->rate.cs_clear = 0;
        }
    } else w->rate.cs_clear = 0;
    if (!w->rate.cs_clear) w->rate.cs_sent = w->rate.cs_delivered = w->rate.cs_unsent = 0;
    /* Random loss can keep delivery below the 75% exit threshold even
       after capacity returns: retransmitted payload is counted in what
       we send, and abandoned frames never acknowledge their tail. With
       parity off and app-limited marking suppressed the model then
       follows its own low pace. After 5 s, a second without queueing
       that delivers the majority of payload permits a bounded test.
       Residual loss is required at its start: an already clean path
       uses the ordinary exit (rushing it reopened parity on a policer).
       Keep short/parity-off while testing, but release bw_lo and allow
       burst headroom/app-limited samples for at most 1.5 s. The absence
       of a queue alone is not proof of capacity: delivery must grow by
       a quarter after at least 1 s, or the test waits another 5 s.
       A successful test gets 4 s to flush old expiries and observe FEC
       after its usual 2 s gate hold. Queueing/policer feedback cancels
       that grace immediately; a low single-step delivery ratio does
       not, since a key-frame/ACK burst also causes it on a lossy path. */
    if (ST_ON(w->rate.f, CS_F_SHORT) && tdiff(w->current, w->rate.cs_ts) >= 5000 &&
        retry_ok && (uint64_t)w->rate.dlv_avg * 2 > w->rate.pay_avg)
        w->rate.cs_retry++;
    else w->rate.cs_retry = 0;
    if (ST_ON(w->rate.f, CS_F_SHORT) && w->rate.cs_retry >= 5 && !w->rate.cs_test_ts &&
        below(w->rate.dlv_avg, w->rate.pay_avg, 15, 16)) {
        w->rate.cs_test_ts = ts_mark(w);
        w->rate.cs_test_dlv = w->rate.dlv_avg;
        w->bw_lo = 0;
    }
    /* The network's own signs of the shortage: payload lost (over a
       sixteenth) or a queue. A state entered on expiring frames alone
       ends after five steps (1 s) without either, whatever the expiries
       say: when the bottleneck recovers the estimate is still the slow
       link's, the backlog keeps expiring frames, and held short and
       network-limited the model could only grow by PROBE_BW's quarter per
       2..3 s cycle. Not a state entered on loss (an outage, a policer):
       ending that one on calm alone let the RTT jump after an outage
       collapse the model */
    ST_PUT(w->rate.f, CS_F_LOSS, below(w->rate.dlv_avg, w->rate.pay_avg, 15, 16));
    net = ST_ON(w->rate.f, CS_F_LOSS) || queue > qthresh;
    w->rate.cs_calm = net ? 0 : w->rate.cs_calm + 1;
    /* ... and meanwhile the model grows a quarter per round instead of
       per probe cycle: bw_lo (cut on the lossy rounds of the shortage)
       released, PROBE_BW due now, UP not ended by "the pipe is full" -
       the pipe is the stale estimate's - but by a round without growth
       (bbr_probe_due, bbr_update_state) */
    {
        int probe = w->rate.cs_test_ts != 0 || (ST_ON(w->rate.f, CS_F_BY_UNSENT) && w->rate.cs_calm >= 3 &&
                    (ST_ON(w->rate.f, CS_F_SHORT) || ts_within(w, w->rate.cs_ts, 5000)));
        if (probe && !ST_ON(w->rate.f, CS_F_PROBE)) w->bw_lo = 0;
        ST_PUT(w->rate.f, CS_F_PROBE, probe);
    }
    grew = w->rate.cs_test_ts && tdiff(w->current, w->rate.cs_test_ts) >= 1000 &&
           above(w->rate.dlv_avg, w->rate.cs_test_dlv, 5, 4);
    w->rate.cs_cnt = enter ? w->rate.cs_cnt + 1 : 0;
    if (!ST_ON(w->rate.f, CS_F_SHORT) && w->rate.cs_cnt >= 3) {
        ST_SET(w->rate.f, CS_F_SHORT); w->rate.cs_ts = ts_mark(w);
        ST_PUT(w->rate.f, CS_F_BY_UNSENT, !((uint64_t)w->rate.dlv_avg * 2 < sent));
    } else if (ST_ON(w->rate.f, CS_F_SHORT) && (leave || grew || (ST_ON(w->rate.f, CS_F_BY_UNSENT) && w->rate.cs_calm >= 5)) &&
               tdiff(w->current, w->rate.cs_ts) >= 3000) {
        if (w->rate.cs_test_ts) w->rate.cs_recover = (w->current + 4000) | 1;
        ST_CLR(w->rate.f, CS_F_SHORT); w->rate.cs_ts = ts_mark(w);
        w->rate.cs_cnt = 0;
    }
    if (w->rate.cs_test_ts && (!ST_ON(w->rate.f, CS_F_SHORT) || w->lt.state != LT_WATCH ||
        queue > qthresh || tdiff(w->current, w->rate.cs_test_ts) >= 1500)) {
        w->rate.cs_test_ts = 0;
        w->rate.cs_retry = 0;
        if (ST_ON(w->rate.f, CS_F_SHORT)) w->rate.cs_ts = ts_mark(w);
    }
    if (!ST_ON(w->rate.f, CS_F_SHORT)) cs_window_clear(w);
    ANL_TRACE(capacity, w, enter, leave);
}

/* parity budget (DESIGN 8.6): 90% of the estimate less all else sent,
   smoothed over about 8 steps (1.6 s): a key frame fills a 200 ms step by
   itself, and a budget that read 0 for that step shrank the bucket and
   threw its tokens away. Nothing while capacity is short: the estimate
   itself is what a token bucket's burst or a key frame measured, not what
   the path sustains */
static void rate_par_budget(anl_t *w, int32_t dt, uint64_t dwire, uint64_t dpar)
{
    if (ST_ON(w->rate.f, CS_F_SHORT)) {
        w->par_rate = 0;
        if (w->par_tokens > 0) w->par_tokens = 0;
    } else {
        uint64_t other = (dwire > dpar ? dwire - dpar : 0) * 1000 / (uint32_t)dt;
        uint64_t avail = (uint64_t)bbr_bw(w) * 9 / 10;
        uint32_t now = avail > other ? (uint32_t)(avail - other) : 0;    /* < 0xffffffff: bw is 32-bit */
        w->par_rate = w->par_rate == PAR_RATE_NONE ? now
                    : ewma(w->par_rate, now, 8);
    }
}

/* ACK accounting stops at frame expiry, even while the bottleneck keeps
   delivering that frame. During a queue drain it can therefore report no
   delivery at all. The peer's cumulative wire count survives that expiry.
   Measure it over at least one rate step in the peer's clock, checking that
   this interval agrees with local elapsed time (not a compressed report
   burst). A report delivering over twice the recent sending is old backlog,
   not evidence for the current source rate: discard it rather than clamping
   it to an artificially low measurement when sending pauses. Keep a sample
   for at most one report period; after an idle or a stale report, take a new
   snapshot first. This only informs encoder rate:
   ACK-based capacity_short still controls parity and recovery probes. */
static uint32_t rate_report_pay(anl_t *w)
{
    uint64_t ms = w->prx_ms - w->rate.report_ms;
    uint32_t elapsed = (uint32_t)tdiff(w->current, w->rate.report_ts);
    if (!ST_ON(w->in_f, IN_F_PRX) || !bbr_report_fresh(w)) {
        ST_CLR(w->rate.f, RATE_F_REPORT);
        w->rate.report_rate = 0;
        return 0;
    }
    if (!ST_ON(w->rate.f, RATE_F_REPORT) || elapsed > 10 * RATE_STEP_MS) {
        ST_SET(w->rate.f, RATE_F_REPORT);
        w->rate.report_rate = 0;
    } else if (elapsed >= RATE_STEP_MS && ms >= RATE_STEP_MS && ms * 2 >= elapsed && ms <= elapsed + bbr_report_age(w)) {
        uint64_t wire = (w->prx_bytes - w->rate.report_bytes) * 1000 / ms;
        uint64_t sent = (uint32_t)(w->sent_wire - w->rate.report_wire);
        w->rate.report_rate = wire <= sent * 2000 / elapsed ? sat32(wire) : 0;
        w->rate.report_at = w->current;
    } else return w->rate.report_rate && tdiff(w->current, w->rate.report_at) <= (int32_t)bbr_report_age(w)
                 ? sat32(rate_pay(w, w->rate.report_rate)) : 0;
    w->rate.report_bytes = w->prx_bytes;
    w->rate.report_ms = w->prx_ms;
    w->rate.report_ts = w->current;
    w->rate.report_wire = w->sent_wire;
    return sat32(rate_pay(w, w->rate.report_rate));
}

/* ---- target_rate's step: rate_update and its parts ---- */
#define RATE_QUEUE_SPAN_MS  500     /* loaded queued rounds in a row over this long: evidence the queue is ours */
#define RATE_RESTORE_MS     30000   /* the target before a stall is kept this long to come back to */
#define RATE_RESTORE_GAP_MS 10000   /* no new one this soon after coming back */

/* what one step decides from */
typedef struct rate_step {
    uint32_t dt;                /* its length, ms */
    uint32_t last;              /* the target it starts from (0: none to limit the increase from) */
    uint32_t from;              /* ... or, with none, the model: what a cut in this step is a cut from (rate_note_cut) */
    uint32_t rmin, queue;       /* srtt's minimum of the last 15..30 s and srtt above it, ms */
    uint32_t reported;          /* payload the receiver reports arriving, bytes/s (0: nothing to go by) */
    uint32_t arrived;           /* ... whatever the model says of it (rate_queue_sample) */
    uint64_t pay_rate, dlv_rate;/* payload sent / wire bytes delivered as payload in the step, bytes/s */
    uint64_t floor;             /* what BBR keeps going at its smallest window, payload bytes/s */
    int queued;                 /* srtt well above its minimum */
    int idle;                   /* the application sent nothing to speak of: under a quarter of the target, now and of late */
    int app_limited;            /* the sender has nothing waiting, or its last sample was app-limited */
    int dlv_short;              /* delivery short of what was sent a round trip earlier, or capacity short */
    int lossy;                  /* over a quarter of what the path answered for was lost (rate_lossy) */
    int gone;                   /* the path was gone, its loss not shown yet (rate_gone) */
    int why;                    /* ANL_RATE_*: what set the target, the evidence (stats) */
} rate_step;

/* at most RATE_GROWTH %/s above `from` */
static uint64_t rate_grown(const rate_step *s, uint64_t from) { return from + from * RATE_GROWTH * s->dt / 100000; }

/* the smallest srtt of the last two RATE_RTT_WIN windows: what srtt is above
   it is the queue */
static uint32_t rate_rtt_min(anl_t *w)
{
    if (!ts_within(w, w->rate.rtt_ts, RATE_RTT_WIN)) {
        w->rate.rtt_old = w->rate.rtt_ts ? w->rate.rtt_min : (uint32_t)w->rx_srtt;
        w->rate.rtt_min = (uint32_t)w->rx_srtt;
        w->rate.rtt_ts = nz(w->current);
    }
    w->rate.rtt_min = umin32(w->rate.rtt_min, (uint32_t)w->rx_srtt);
    return umin32(w->rate.rtt_min, w->rate.rtt_old);
}

/* The sender has kept a backlog: data waited at this step boundary and the
 * last, and no flush emptied the queues in between (flush_mark_app_limited
 * clears rate.backlog) - two short bursts are no backlog. Advances the
 * sampling. */
static int rate_backlog(anl_t *w)
{
    int now = ST_ON(w->out_f, OUT_F_WAITING), kept = now && w->rate.backlog;
    w->rate.backlog = (uint8_t)now;
    return kept;
}

/* The path was gone: nothing acknowledged for a round trip and RATE_GONE_MS
   with segments in flight - a dead spot, a network left for another. (A
   burst after a quiet spell is silent for a round trip, a lost tail until
   its RTO.) What comes back may be another path, and what was sent into the
   dead one is declared lost in its first round trips:
   - that loss is the outage's, no policer's (rate_lossy): taken for one, it
     capped the target at the nothing that had arrived and left that as the
     ceiling - 454 kbit/s for 15 s after a phone went from Wi-Fi to 4G;
   - a ceiling learned before is dropped;
   - the target before it is kept to come back to (rate_restore) until that
     loss has shown, whatever lowers it meanwhile: the estimate, restarted
     from the first samples after the outage, took it to the floor with no
     cut to remember it by;
   - the RTT minimum is measured anew, from when srtt has settled: against
     the old one (8 ms, the new path 50) every step read as queued, the
     capacity-short state could not end and the target before the outage
     was not come back to for as long as the old minimum was kept;
   - a silence long enough leaves the capacity-short state (what was sent
     into it against nothing delivered), and the path is back in it: noted
     (out_ts) for as long as its loss shows - the application stays told
     the floor while that state lasts (rate_update), and the parity gates
     open with its end (fec_gate_update).
   True while the path is gone, and until its loss has shown. */
#define RATE_GONE_MS    1000
static int rate_silent(const anl_t *w)
{
    return w->rate.silent_ts != 0 && !ts_within(w, w->rate.silent_ts, (int32_t)w->rx_srtt + RATE_GONE_MS);
}

static int rate_gone(anl_t *w, uint64_t dd)
{
    int32_t settle = (int32_t)w->rx_srtt + RATE_GONE_MS;
    if (dd == 0) {
        if (w->rate.silent_ts == 0 && w->inflight_segs != 0) w->rate.silent_ts = ts_mark(w);
        return rate_silent(w);
    }
    if (rate_silent(w)) {
        w->rate.back_ts = ts_mark(w);
        w->rate.out_ts = ST_ON(w->rate.f, CS_F_SHORT) ? w->rate.back_ts : 0;
        w->rate.ceil_ts = 0;
        w->rate.ceil_ms = 0;
    }
    w->rate.silent_ts = 0;
    if (!ts_within(w, w->rate.back_ts, settle)) return 0;
    w->rate.rtt_min = w->rate.rtt_old = (uint32_t)w->rx_srtt;
    w->rate.rtt_ts = nz(w->current);
    return 1;
}

/* Of the wire bytes the path answered for over the last steps - acknowledged
   (dd, this step's), or declared lost (dlost; lost_bytes: RACK's marks, the
   spurious ones undone) - over a quarter was lost: no random loss does that,
   a policer or a bottleneck without a buffer does. Both are counted when
   their fate shows, so a burst after a quiet spell reads the same over any
   round trip - delivery short (payload delivered against payload sent) does
   not: the two are a round trip apart and averaged, good for telling whose
   a queue is, not for setting the target by. Under BBR's smallest window a
   step there is no telling, nor of a path that was gone (rate_gone).
   Advances the averages. */
static int rate_lossy(anl_t *w, uint64_t dd, uint64_t dlost, uint32_t dt, int gone)
{
    uint64_t all;
    if (gone) {
        w->rate.lost_avg = w->rate.wire_avg = 0;
        return 0;
    }
    w->rate.lost_avg = ewma(w->rate.lost_avg, sat32(dlost * 1000 / dt), 4);
    w->rate.wire_avg = ewma(w->rate.wire_avg, sat32(dd * 1000 / dt), 4);
    all = (uint64_t)w->rate.lost_avg + w->rate.wire_avg;
    return all * RATE_STEP_MS / 1000 >= (uint64_t)BBR_MIN_CWND * w->mss && (uint64_t)w->rate.lost_avg * 4 > all;
}

/* a step back up to the target before a stall (rate_restore) within a round trip and RATE_QUEUE_SPAN_MS */
static int rate_stepping(const anl_t *w)
{
    return w->rate.step_ts != 0 && ts_within(w, w->rate.step_ts, (int32_t)w->rx_srtt + RATE_QUEUE_SPAN_MS);
}

/* Evidence that our load made the queue (ANL_RATE_EV_*); without it, srtt
   above its minimum is the radio's - Wi-Fi jitter, a receiver dozing between
   a still desktop's packets - and says nothing of the path:
   - a backlog the sender kept;
   - loaded rounds with a queue in a row for RATE_QUEUE_SPAN_MS: on a short
     path a round is a frame, and a doze through two frames' ACKs passes.
     Neither is waited for behind a step back up to the target before a
     stall (rate_stepping), under an application that sends: the queue
     behind a doubling is the doubling's. Waited for, the target stood at
     twice a link that had got slower for 0.4..0.8 s more (a 3 Mbit/s link
     down to 1), until the sender's backlog said so. A still desktop's
     doubling sends nothing more, and its queue is the radio's as before;
     a step back to what a queue was delivered at (pre_dlv) is no doubling
     past what the path was seen to take;
   - delivery short on two steps in a row: one step's ACKs held back (a
     radio, ACK batching) catch up the next. Not while the application is
     idle: a packet or two a step, one of them late, reads as short;
   - or over a quarter lost on two steps in a row (rate_lossy).
   Advances the sampling. */
static int rate_evidence(anl_t *w, const rate_step *s)
{
    int ev = 0;
    if (rate_backlog(w)) ev |= ANL_RATE_EV_BACKLOG;
    if ((rate_queue_lasting(w, 2) && tdiff(w->qsig_ts, w->qsig_first) >= RATE_QUEUE_SPAN_MS) || (s->queued && !s->idle && rate_stepping(w)))
        ev |= ANL_RATE_EV_ROUNDS;
    w->rate.lossy_steps = s->lossy ? (uint8_t)umin32(w->rate.lossy_steps + 1u, 255) : 0;
    w->rate.short_steps = s->dlv_short && !s->idle ? (uint8_t)umin32(w->rate.short_steps + 1u, 255) : 0;
    if (w->rate.short_steps >= 2 || w->rate.lossy_steps >= 2) ev |= ANL_RATE_EV_SHORT;
    return ev;
}

/* What a queue of ours is delivered at is the path's rate: the queue feeds
   the bottleneck whatever we send behind it. The cut (rate_queue_cut) is
   taken from the step's delivery, and that falls with the cut:
   - frames expire in the queue and their ACKs count for nothing - 1.6 s
     with no payload acknowledged on a link that went from 3 to 1 Mbit/s
     and delivered 110 kB/s throughout (the receiver's report says so, but
     the model, stale at the old link, lets it count for nothing either);
   - the step the queue runs empty in delivers what the cut left to send.
   Each step's cut was a share of less, 14..25 kB/s reached there, and from
   it the 25%/s of rate_grow: 5..9 s under half the new link, where the code
   before the queue rule (2026-12-04) was back at 65..72 kB/s within a
   second. So the delivery is kept, by ACKs or by the receiver's report
   (whatever the model says: under a queue of ours arrivals are the
   bottleneck's rate):
   - of two steps in a row the lower - one step's is a burst of ACKs as
     well as a rate;
   - the most of this half second and the one before: the bottleneck may
     get slower again while the queue stands (kept over the whole queue, a
     sample from before the second drop sent the target back to 198 kB/s
     on a 125 kB/s link);
   - until the queue is gone, RATE_QDLV_KEEP_MS at most: srtt comes down
     over a second after the last cut, steps that hold (no evidence).
   The cut is not taken from less, and with the queue gone the target comes
   back to it (rate_restore). Only steps with evidence that the queue is
   ours count: behind a radio's delay what is delivered is what was sent. */
#define RATE_QDLV_MS       500
#define RATE_QDLV_KEEP_MS  5000
static uint32_t rate_queue_dlv(const anl_t *w)
{
    if (w->rate.q_ts == 0 || !ts_within(w, w->rate.q_ts, RATE_QDLV_KEEP_MS)) return 0;
    return umax32(w->rate.q_dlv, w->rate.q_old);
}

static void rate_queue_sample(anl_t *w, const rate_step *s)
{
    uint32_t now;
    if (!s->queued || !(s->why & ANL_RATE_EV) || s->gone) {
        w->rate.q_prev = 0;
        return;
    }
    now = umax32(sat32(rate_pay(w, s->dlv_rate)), s->arrived);
    if (w->rate.q_ts == 0 || !ts_within(w, w->rate.q_ts, RATE_QDLV_MS)) {
        w->rate.q_old = w->rate.q_ts != 0 && ts_within(w, w->rate.q_ts, 2 * RATE_QDLV_MS) ? w->rate.q_dlv : 0;
        w->rate.q_dlv = 0;
        w->rate.q_ts = ts_mark(w);
    }
    w->rate.q_dlv = umax32(w->rate.q_dlv, umin32(w->rate.q_prev, now));
    w->rate.q_prev = now;
}

/* The target before a stall's first cut, to come back to once the stall is
   over (rate_restore); not again soon after coming back: then the path
   itself got slower.
   A target kept from another path (RATE_F_KEPT) is one to come back to as
   well (2026-12-08). It was not, since this path may be a tenth of it - but
   under an encoder that sends less than the path takes no sample is the
   network's, STARTUP does not end and the target stays the kept one for the
   rest of the session: after a phone's first change of network no stall was
   come back from. Three slow seconds on 4G took 7 Mbit/s to the floor, and
   over a still desktop it stayed there - 136..415 kbit/s for 40 s, until the
   picture moved (rate_grow). A path that is a tenth of the kept target cuts
   it again when it is back, within the gap: once more, and no further.
   Noted is what the step starts from (s->from): on the step that takes the
   model for the target - the first one measured, or the one that ends a
   kept target - the model. STARTUP ends in a stall as well as anywhere (the
   stall's backlog makes the samples the network's): that step's target was
   the stall's delivery with nothing noted, 389..695 kbit/s over a still
   desktop where the model stood at 4.8..6.2 Mbit/s (emulated, 3 runs of 12) */
static void rate_note_cut(anl_t *w, const rate_step *s)
{
    if (w->rate.pre_cut == 0 && s->from != 0 && !ts_within(w, w->rate.restore_ts, RATE_RESTORE_GAP_MS)) {
        w->rate.pre_cut = s->from;
        w->rate.pre_cut_ts = ts_mark(w);
        w->rate.pre_dlv = 0;
    }
}

/* A queue our load made: the target is what the path delivers now, less the
   queue's share of the round trip (rmin / srtt, down to a quarter) - sending
   what the path delivers keeps the queue standing.
   - While the path delivers all it is sent (no CS_F_LOSS) the queue is our
     own burst draining: not below the payload delivered over the last steps
     (dlv_avg). A bottleneck that got slower loses what is sent and gets this
     step's rate.
   - The receiver's report, when there is one: arrivals follow a slower
     bottleneck promptly and do not collapse when queued frames expire.
   - Not from less than this queue was delivered at (rate_queue_dlv).
   - Nothing delivered in time: RATE_DECREASE % less per step; never below
     the floor, and by at most half a step - a second's stall is not the
     path, a queue that stays halves it again 200 ms on.
   - A burst draining into ACKs is no new capacity: up as without a queue,
     unless delivery is short.
   The cut is made to drain the queue in a round trip, and the round trips
   that show the queue are those of what was sent a round trip ago. So the
   cuts go on for the round trip the first was measured over (drain_rtt),
   and for as long again - until what was sent after them can show
   (rate_drained) - the target is what the queue was delivered at, less the
   margin, with evidence or none: the queue is gone or going, and that is
   the path's rate. Cut for as long as srtt said "queue", a queue of 95 ms
   on a 3 Mbit/s link took the target to 28% of the link (two halvings and
   three steps more on a queue that was gone); on the link down to 1 Mbit/s
   the target lay at 17..25 kB/s for 1.2..1.6 s each time, what the path
   delivered meanwhile was what was sent, and that was come back to
   (rate_queue_dlv) - 30 kB/s of 119. */
static int rate_drained(const anl_t *w)
{
    return w->rate.drain_ts != 0 && !ts_within(w, w->rate.drain_ts, (int32_t)w->rate.drain_rtt) &&
           ts_within(w, w->rate.drain_ts, 2 * (int32_t)w->rate.drain_rtt);
}

static uint64_t rate_queue_cut(anl_t *w, rate_step *s, uint64_t base)
{
    uint64_t now_pay = rate_pay(w, s->dlv_rate), cut;
    if (!ST_ON(w->rate.f, CS_F_LOSS) && now_pay < w->rate.dlv_avg) now_pay = w->rate.dlv_avg;
    if (s->reported) now_pay = s->reported;
    if (now_pay < rate_queue_dlv(w)) now_pay = rate_queue_dlv(w);
    cut = rate_margin(now_pay) * umax32(s->rmin, (uint32_t)w->rx_srtt / 4) / (uint32_t)w->rx_srtt;
    if (cut < s->floor) cut = (uint64_t)w->rate.target * (100 - RATE_DECREASE) / 100;
    if (cut < s->floor) cut = s->floor;
    if (cut < s->last / 2) cut = s->last / 2;
    if (cut < base) {
        base = cut;
        s->why |= ANL_RATE_CUT;
        rate_note_cut(w, s);
        if (w->rate.drain_ts == 0 || !ts_within(w, w->rate.drain_ts, 2 * (int32_t)w->rate.drain_rtt)) {
            w->rate.drain_ts = ts_mark(w);
            w->rate.drain_rtt = (uint32_t)w->rx_srtt;
        }
    }
    if (s->last != 0 && !s->dlv_short && base > rate_grown(s, s->last)) base = rate_grown(s, s->last);
    return base;
}

/* ... and the round trip after the cuts' (rate_drained) */
static uint64_t rate_queue_hold(anl_t *w, rate_step *s, uint64_t base)
{
    uint64_t hold = rate_margin(rate_queue_dlv(w));
    if (hold < s->floor) hold = s->last;        /* nothing measured: no further down, and no growth */
    if (base > hold) base = hold;
    s->why |= ANL_RATE_QUEUE;
    if (base < s->last) {
        s->why |= ANL_RATE_CUT;
        rate_note_cut(w, s);
    }
    return base;
}

/* No queue: up at most RATE_GROWTH %/s - after a bandwidth drop the estimate
   may return to the old peak (app-limited rounds do not age it out), and
   climbing, the queue shows first. App-limited, the estimate only shows what
   the application sent: up by as much, to at most 1.25 x what is sent, and
   not at all while the application sends under four fifths of the target -
   a still desktop between changes proves nothing, and its next change would
   go out at an estimate a token bucket's burst had made.
   The bounded capacity test (cs_test_ts) has to feed the path: it starts
   from the load the application already sends, if that is above the target. */
static uint64_t rate_grow(anl_t *w, rate_step *s, uint64_t base, uint32_t qthresh)
{
    uint64_t prev = s->last ? s->last : base, grow;
    if (w->rate.cs_test_ts && prev < w->rate.pay_avg) prev = w->rate.pay_avg;
    grow = rate_grown(s, prev);
    if (s->app_limited && s->queue < qthresh) {
        uint64_t cap = s->pay_rate * 5 / 4;
        if (base < cap) base = grow < cap ? grow : cap;
        else if (s->last != 0 && base > s->last && base > cap) { base = s->last > cap ? s->last : cap; s->why |= ANL_RATE_HOLD; }
    }
    return base > grow ? grow : base;
}

/* Back to the target before a stall once it is over - no queue, no evidence,
   delivery keeping up (of an idle application the capacity-short state does
   not say: it ends on what a loaded path delivers, and after a stall on 4G
   a still desktop kept it, and 117..300 kbit/s, for 35 s), no heavy loss:
   doubling a step, whatever the
   application sends and the estimate says (its samples from the stall pull
   it down too); at 25%/s, and not at all over a still desktop, a second's
   stall costs a minute. A step that delivered nothing neither restores nor
   ages what is kept: the path was gone (a phone in a dead spot), not slower.
   The gap before the next one (rate_note_cut) starts when the target did
   come back - a step raised it (RATE_F_BACK). What was noted and dropped
   unused starts none: the target noted over a path change's first second
   (rate_gone's window) never fell, and the gap it started left the stall
   3 s later with nothing to come back to */
static uint64_t rate_restore(anl_t *w, rate_step *s, uint64_t base)
{
    uint64_t back;
    int ev = s->why & ANL_RATE_EV;
    if (!s->queued && w->rate.q_ts != 0) {              /* the queue is gone: what it was delivered at, less the margin */
        uint32_t q = rate_queue_dlv(w);
        /* ... of the last queue: what one before it was delivered at is what the path took then (a link gone from 3
           to 1 Mbit/s in the middle of such a return: 285 kB/s was come back to, doubling a step, behind the queue
           the new link delivered at 82). A target from before a stall is another matter: it stays (rule 6) */
        if (q != 0 && (w->rate.pre_cut == 0 || w->rate.pre_dlv)) {
            w->rate.pre_cut = sat32(rate_margin(q));
            w->rate.pre_cut_ts = ts_mark(w);
            w->rate.pre_dlv = 1;
        }
        w->rate.q_ts = 0;
    }
    if (w->rate.pre_cut == 0) return base;
    if (s->dlv_rate == 0) w->rate.pre_cut_ts = nz(w->rate.pre_cut_ts + s->dt);
    if (!ts_within(w, w->rate.pre_cut_ts, RATE_RESTORE_MS)) w->rate.pre_cut = 0;
    if (w->rate.pre_cut == 0) ST_CLR(w->rate.f, RATE_F_BACK);
    /* this path's own delivery is come back to in the capacity-short state
       too (and with delivery short, the state's evidence): the state says
       the path took less than was sent, of a target from before that it
       may not take that either - not of what it did deliver. It held the
       target at 14..38 kB/s for the 4 s it lasted after the drop to 1 Mbit/s */
    if (w->rate.pre_dlv) ev &= ~ANL_RATE_EV_SHORT;
    if (w->rate.pre_cut == 0 || s->queued || ev || (s->dlv_short && !s->idle && !w->rate.pre_dlv) || s->lossy || s->last == 0 || s->dlv_rate == 0)
        return base;
    back = (uint64_t)s->last * 2 < w->rate.pre_cut ? (uint64_t)s->last * 2 : w->rate.pre_cut;
    if (base < back) {
        base = back;
        s->why |= ANL_RATE_RESTORE;
        ST_SET(w->rate.f, RATE_F_BACK);
        if (!w->rate.pre_dlv) w->rate.step_ts = ts_mark(w);
    }
    if (base >= w->rate.pre_cut && !s->gone) {
        w->rate.pre_cut = 0;
        if (ST_ON(w->rate.f, RATE_F_BACK)) w->rate.restore_ts = ts_mark(w);
        ST_CLR(w->rate.f, RATE_F_BACK);
    }
    return base;
}

/* Not above what the path delivers, less the margin - the payload
   acknowledged over the last steps, or the receiver's report when those
   bytes were retired from ACK accounting already, or what a queue of ours
   was delivered at (rate_queue_dlv): under such a queue the ACKs count what
   the cuts sent, and loss is the queue's overflow - a link that went from 3
   to 1 Mbit/s kept a ceiling of 44 kB/s for its 15 s, having delivered 95
   through the queue:
   - with a queue, delivery short on two steps in a row (rate_evidence): a
     bottleneck that got slower. The target before it is come back to as
     after a stall;
   - over a quarter lost on two steps in a row (rate_lossy), queue or none.
     A policer keeps no queue: the estimate (a token bucket's burst) and the
     target sit above it while a quarter of what is sent is dropped. There
     this step's delivery counts too (the average is still coming up when a
     burst's delivery starts), and what the cap leaves is the path's ceiling.
   Not by delivery short without a queue, as until 2026-12-06: a burst after
   a quiet spell reads short on a 400 ms path, the capacity-short state
   (entered on the same reading) made that permanent, and a cap a step took
   the target to the floor - 61 kbit/s for minutes on a path that carried
   843.
   The ceiling: back up at once (as after a stall) the
   target meets the policer again a second later, each time a second of
   heavy loss, the frames in it and a key frame.
   - It holds RATE_CEIL_MS, and twice as long (to RATE_CEIL_MAX_MS) each time
     the next cap comes within as long again of its end - the same limit;
   - met twice, it ages only while the application sends four fifths of it:
     a still desktop proves nothing about it, and its next change would meet
     the policer again. A first one ages by the clock: a burst of loss on a
     radio path is no limit, and costs its 15 s at most;
   - the next cap not before this one shows (a round trip and the average's
     second): loss that stays at the lower rate takes the target down a cap
     at a time, not a step at a time.
   The capacity test (8.6) is no exception, as it was while its ramp made
   delivery short: it starts from what the application sends, key frames
   after every dropped frame included. */
#define RATE_CEIL_MS      15000
#define RATE_CEIL_MAX_MS  240000
#define RATE_CEIL_SETTLE  1000
static uint64_t rate_cap(anl_t *w, rate_step *s, uint64_t base)
{
    uint64_t cap = rate_margin(umax32(umax32(w->rate.dlv_avg, s->reported), rate_queue_dlv(w))), now_cap = rate_margin(rate_pay(w, s->dlv_rate));
    if (cap < s->floor) cap = s->floor;
    if (w->rate.ceil_ms > RATE_CEIL_MS && s->pay_rate * 5 < (uint64_t)w->rate.ceil * 4 && !ts_within(w, w->rate.ceil_ts, (int32_t)s->dt))
        w->rate.ceil_ts = nz(w->rate.ceil_ts + s->dt);
    if (w->rate.lossy_steps >= 2 && base > cap && base > now_cap &&
        !ts_within(w, w->rate.ceil_ts, (int32_t)w->rx_srtt + RATE_CEIL_SETTLE)) {
        w->rate.ceil_ms = ts_within(w, w->rate.ceil_ts, 2 * (int32_t)w->rate.ceil_ms) ? umin32(2 * w->rate.ceil_ms, RATE_CEIL_MAX_MS) : RATE_CEIL_MS;
        w->rate.ceil = sat32(cap > now_cap ? cap : now_cap);
        w->rate.ceil_ts = ts_mark(w);
        s->why |= ANL_RATE_CAP;
        /* the path's own measure: a target kept from another path is none to
           come back to over it (rate_note_cut) - the ceiling ages in 15 s,
           what was noted in 30, and the direct path's target met a relay's
           policer a second time */
        if (ST_ON(w->rate.f, RATE_F_KEPT)) w->rate.pre_cut = 0;
    } else if (s->queued && w->rate.short_steps >= 2 && base > cap) {
        base = cap;
        s->why |= ANL_RATE_CAP;
        rate_note_cut(w, s);
    }
    if (ts_within(w, w->rate.ceil_ts, (int32_t)w->rate.ceil_ms) && base > w->rate.ceil) {
        base = w->rate.ceil;
        s->why |= ANL_RATE_CEIL;
    }
    return base;
}

/* path_rate: what the path is taken to carry. The target is no measure of it
   while the application sends less: it starts at the model of the first
   measured step - after a path change a young one - goes down with the
   model, and comes back up only as far as 1.25 x what is sent (rate_grow). A
   remote desktop under a 3.8 Mbit/s encoder had 2..4 Mbit/s for a minute on
   a 4G path that delivered its key frames at 18..30 Mbit/s (2026-12-06), and
   an encoder sizing its key frames by the target made them a third of what
   the path took. So: the model's rate, unless evidence holds the target
   under it - capacity short, a ceiling in force, a queue's cut or a cap at
   what is delivered within RATE_CEIL_MS. No longer than the evidence: 4G
   lost over a quarter of one key frame, the ceiling held its 15 s, and with
   path_rate at the target until the target was back at the model - under a
   still desktop, never - the key frames stayed at half their size for the
   70 s the session went on (2026-12-06). A policer met again holds its
   ceiling twice as long, and that one does not age while little is sent
   (rate_cap). A path that was gone is no such evidence: its steps say
   nothing of the path that came back (and the second after a path change
   counts as one, rate_gone). */
static void rate_path(anl_t *w, const rate_step *s, uint64_t model)
{
    if (s->why & (ANL_RATE_CUT | ANL_RATE_CAP)) w->rate.evid_ts = ts_mark(w);
    w->rate.path = ST_ON(w->rate.f, CS_F_SHORT) || ts_within(w, w->rate.ceil_ts, (int32_t)w->rate.ceil_ms) ||
                   ts_within(w, w->rate.evid_ts, RATE_CEIL_MS) || w->rate.target > model ? w->rate.target : sat32(model);
}

/* what set the step's target, counted; a step that took over a quarter off it, kept (stats) */
static void rate_note(anl_t *w, const rate_step *s, uint64_t model, uint64_t branch)
{
    uint32_t target = w->rate.target;
    int why = s->why | (target <= s->floor ? ANL_RATE_FLOOR : 0) | ((uint64_t)target * 2 < s->last ? ANL_RATE_DEEP : 0) |
              (ST_ON(w->rate.f, CS_F_SHORT) ? ANL_RATE_SHORT : 0), i;
    for (i = 0; i < ANL_RATE_WHYS; i++) w->rate.n_why[i] += why >> i & 1;
    w->rate.n_step++;
    w->rate.queue_ms = s->queue;
    if ((uint64_t)target * 4 < (uint64_t)s->last * 3) {
        anl_rate_drop *d = &w->rate.drops[w->rate.n_drops++ % ANL_RATE_DROPS];
        d->ts = w->current;
        d->last = s->last;
        d->target = target;
        d->model = sat32(model);
        d->branch = sat32(branch);
        d->srtt = (uint32_t)w->rx_srtt;
        d->rmin = s->rmin;
        d->why = (uint16_t)why;
    }
}

/* what the application is told */
static uint32_t rate_told(const anl_t *w) { return w->rate.silent ? w->rate.silent : w->rate.target; }

static void rate_update(anl_t *w)
{
    int32_t dt = tdiff(w->current, w->rate.ts);
    uint64_t dp, dwire, dd, dlost, dpar, base, model, branch;
    uint32_t qthresh;
    int found;
    rate_step s;
    if (w->rate.ts != 0 && dt < RATE_STEP_MS) return;
    dp = w->tx_payload - w->rate.payload0;
    dwire = (uint32_t)(w->sent_wire - (uint32_t)w->rate.wire0); /* sent_wire wraps at 32 bits */
    dd = w->delivered - w->rate.deliv0;
    dlost = w->lost_bytes > w->rate.lost0 ? w->lost_bytes - w->rate.lost0 : 0;    /* undone marks take it back */
    dpar = (uint32_t)(w->sent_par - w->rate.par0);
    w->rate.par0 = w->sent_par;
    w->rate.payload0 = w->tx_payload;
    w->rate.wire0 = w->sent_wire;
    w->rate.deliv0 = w->delivered;
    w->rate.lost0 = w->lost_bytes;
    w->rate.ts = nz(w->current);
    if (w->rate.share == 0) w->rate.share = RATE_SHARE_INIT;
    if (dt <= 0 || dt > 10 * RATE_STEP_MS) {                   /* first call, or after idling */
        cs_window_clear(w);
        rate_rebase(w);
        return;
    }
    if (dp >= 2u * w->mss && dwire >= 4u * w->mss) {            /* not from retransmissions alone */
        uint32_t sh = ubound32(128, (uint32_t)umin32((uint32_t)(dp * 256 / dwire), 256), 256);
        w->rate.share = ewma(w->rate.share, sh, 4);
    }
    /* A small packet acknowledged before the first media flight finishes
       measures its bytes over the whole RTT, not the path's capacity. Do
       not initialize encoder feedback or the send/delivery averages from
       that sample: the 25%/s growth limit would hold the source near zero,
       while the initial key burst makes delivery look capacity-limited
       and turns off audio repair. Wait once for the payload of a normal
       two-datagram ACK batch; BBR and pacing keep operating meanwhile. */
    if (w->btl_bw == 0 || w->rx_srtt <= 0) return;
    if (w->rate.target == 0 && w->rate.delivered_pay < 2u * w->mss) {
        rate_rebase(w);
        return;
    }
    memset(&s, 0, sizeof s);
    s.gone = rate_gone(w, dd);
    s.dt = (uint32_t)dt;
    s.pay_rate = dp * 1000 / s.dt;
    s.dlv_rate = dd * 1000 / s.dt;
    s.rmin = rate_rtt_min(w);
    s.queue = (uint32_t)w->rx_srtt - s.rmin;
    /* a queue shows: 25 ms at least - at a low rate srtt sits 10..20 ms above
       its minimum anyway (ACKs wait for the flush interval, key frames come
       in bursts); the target answers to one half of the minimum up, 30 ms */
    qthresh = umax32(s.rmin / 4, 25);
    if (s.queue > qthresh) w->rate.par_queue_ts = ts_mark(w);
    s.queued = s.queue > umax32(s.rmin / 2, 30);
    /* The receiver's report repairs ACK undercount during a queue drain, not
       the policer or app-limited ceiling. Require arrivals to sustain at
       least 80% of the model: a stale burst estimate or a propagation-delay
       jump must still use ACK feedback to reduce the source. BBR must first
       converge to the slower link; a raw arrival report alone cannot certify
       that model. */
    s.reported = s.arrived = rate_report_pay(w);
    if (!s.queued || rate_pay(w, bbr_bw(w)) > (uint64_t)s.reported * 5 / 4) s.reported = 0;
    /* The last target the increase is limited from. Not on the first step
       with the model measured: the targets before it followed app-limited
       samples only (bbr_unmeasured), a login's few bytes a round - from
       them 25%/s took the encoder from 92 kbit/s to a 1.1 Mbit/s path in
       9 s. That step starts from the model, as the first target does. */
    s.last = w->rate.target;
    if (!bbr_unmeasured(w) && !ST_ON(w->rate.f, RATE_F_MEASURED)) {
        ST_SET(w->rate.f, RATE_F_MEASURED);
        s.last = 0;
    }
    /* Likewise the first step with another path measured (path_switch): by
       samples the network limited, STARTUP over.
       - A small sample is no measure of it, though it ends bbr_unmeasured:
         over a still desktop the restarted filter holds a control message's
         bytes over a round trip, and the target went from 52.7 Mbit/s to
         269 kbit/s on a 50 Mbit/s Wi-Fi a second after the session took its
         direct path, 40 s for the encoder to come back from (2026-12-06).
       - Nor is STARTUP's first sample: the flight it measured was the
         restarted window's, 112..141 kbit/s on a path whose estimate stood
         at 9.5 Mbit/s 300 ms later - the target was that first sample's
         then, and from there the still desktop's rules held it (rate_grow)
         for 15 s. */
    if (ST_ON(w->rate.f, RATE_F_KEPT) && ST_ON(w->bbr_f, BBR_F_PATH_NET) && ST_ON(w->bbr_f, BBR_F_FULL_BW)) {
        ST_CLR(w->rate.f, RATE_F_KEPT);
        s.last = 0;
        w->rate.pre_cut = 0;        /* ... and the kept one is none to come back to any more: the model is (rate_note_cut) */
    }
    /* never below what BBR keeps going at its smallest window */
    s.floor = rate_pay(w, (uint64_t)BBR_MIN_CWND * w->mss * 1000 / (uint32_t)w->rx_srtt);
    s.app_limited = w->app_limited != 0 || ST_ON(w->bbr_f, BBR_F_LAST_APP);
    s.idle = s.last != 0 && s.pay_rate * 4 < s.last && (uint64_t)w->rate.pay_avg * 4 < s.last;
    /* the delivered payload against what was sent a round trip earlier
       (rate_pay_sent): a key frame's step sends 2x the average and its
       delivery shows a round trip later */
    s.dlv_short = w->rate.steps >= 5 && w->rate.dlv_avg != 0 &&
        (ST_ON(w->rate.f, CS_F_SHORT) || below(w->rate.dlv_avg, rate_pay_sent(w), 3, 4));
    s.lossy = rate_lossy(w, dd, dlost, s.dt, s.gone);
    s.why = rate_evidence(w, &s);
    if (s.dlv_short) s.why |= ANL_RATE_SHORT1;
    if (s.lossy) s.why |= ANL_RATE_LOSSY;
    model = base = rate_margin(rate_pay(w, bbr_bw(w)));
    s.from = s.last ? s.last : sat32(model);
    if (s.gone) { s.why |= ANL_RATE_GONE; rate_note_cut(w, &s); }
    rate_queue_sample(w, &s);
    /* ... until then the model does not take the kept target down (a queue
       that is ours and loss do), and takes it up as STARTUP finds the path:
       what the network limited is no old peak, nor the application's own
       rate (rate_grow) */
    found = ST_ON(w->rate.f, RATE_F_KEPT) && ST_ON(w->bbr_f, BBR_F_PATH_NET) && base > s.last;
    if (ST_ON(w->rate.f, RATE_F_KEPT) && base < s.last) base = s.last;
    if (!s.queued) {
        w->rate.drain_ts = 0;
        base = found ? base : rate_grow(w, &s, base, qthresh);
    } else if (s.last != 0 && rate_drained(w)) base = rate_queue_hold(w, &s, base);
    else if (s.last != 0 && !(s.why & ANL_RATE_EV)) {
        /* a queue without evidence that it is ours: nothing to learn from
           it. Hold - no cut, and no growth: cut to what was delivered, an
           encoder that follows the target and sends under it takes it down
           step by step */
        base = s.last;
        s.why |= ANL_RATE_NOEV;
    } else {
        base = rate_queue_cut(w, &s, base);
        s.why |= ANL_RATE_QUEUE;
    }
    branch = base = rate_restore(w, &s, base);
    base = rate_cap(w, &s, base);
    w->rate.target = sat32(base);
    /* While the path is gone and nothing comes back the application is told
       the floor; the target holds - nothing in a silence says "slower" - and
       is told again with the first delivery. Told the target, an encoder
       sent 20 s of frames at the full rate into a dead path: what the path
       kept met its return stale and in front of what was sent then, the
       capacity-short state outlasted the return by 3 s instead of 1, and the
       first key frame in time came 1.3..4.3 s after it. Not the target itself
       at the floor, to come back by rate_restore: that waits for the
       capacity-short state the outage left, 3..9 s on a 4G path after an
       outage of 1.2 s.
       Nor the target with the first delivery while that state lasts and the
       outage's loss shows (out_ts, a round trip and a second at most): the
       state sends no parity, and the key frame of the second after the
       return, at the full rate, met the path's loss with none - the first
       key frame in time 2.3..4.4 s after a 20 s outage on 4 seeds of 40
       (15% loss, 180 ms), 1.1..1.3 s on all 40 told the floor until then */
    if (!ts_within(w, w->rate.out_ts, (int32_t)w->rx_srtt + RATE_GONE_MS)) w->rate.out_ts = 0;
    w->rate.silent = ((s.gone && s.dlv_rate == 0) || (w->rate.out_ts != 0 && ST_ON(w->rate.f, CS_F_SHORT))) && s.floor < w->rate.target
                     ? sat32(s.floor) : 0;
    rate_path(w, &s, model);
    rate_note(w, &s, model, branch);
    if (w->rate_cb && (w->rate.told == 0 || !below(rate_told(w), w->rate.told, 21, 20) || !above(rate_told(w), w->rate.told, 19, 20))) {
        w->rate.told = rate_told(w);
        w->rate_cb(w, w->rate.told, w->user);
    }
    rate_capacity_short(w, dt, s.pay_rate, s.queue, qthresh);
    rate_par_budget(w, dt, dwire, dpar);
}

/* The RTO of a first transmission that the peer can almost surely rebuild.
 * Its retransmission is held back by the deadline (fec_close_block: it must
 * still make fec_deadline), which comes before the rebuild's ACK can: most of
 * these retransmissions reached a peer that already had the segment.
 * Small block (audio): the members still unacknowledged plus the parities
 * leave the block short only if more than m of them are lost: at twice the
 * measured loss, no more than a tenth of the small-block target - hold the
 * RTO for a round trip, once. Not near the link (a recent queue, capacity
 * short): there losses come together and the independent estimate is too low.
 * Large block (video): the members whose ACK is overdue count as lost, the
 * others and the parities as on their way; held until the rebuild's ACK is
 * due, once, while the block then fails at most FEC_HOLD_FAIL in 10000 (twice
 * the measured loss), and only while a retransmission after that still makes
 * max_age. The queue a key frame builds is no reason against it (it is there
 * all the time at a low rate); the losses already seen are.
 * Returns when to retransmit, 0: now. */
/* the other members of seg's block still unacknowledged: *gone those resent
 * or sent `due` ms ago or more (due 0: none), *u the rest */
static void fec_block_census(const anl_t *w, const anl_stream *st, const anl_seg *seg, uint32_t due,
                             uint32_t *u, uint32_t *gone)
{
    const anl_node *pos;
    int dir;
    for (dir = 0; dir < 2; dir++)
        for (pos = dir ? seg->node.next : seg->node.prev; pos != &st->snd_buf; pos = dir ? pos->next : pos->prev) {
            const anl_seg *s = QENTRY(pos, anl_seg, node);
            if (dir ? tdiff(s->sn, seg->fec_base + seg->fec_k) >= 0 : tdiff(s->sn, seg->fec_base) < 0) break;
            if (due != 0 && (s->xmit != 1 || tdiff(w->current, s->ts_sent) >= (int32_t)due)) ++*gone; else ++*u;
        }
}

static uint32_t fec_rto_hold(const anl_t *w, const anl_stream *st, const anl_seg *seg)
{
    const uint64_t one = 1ull << 32;
    uint32_t srtt = srtt_or_def(w);
    uint32_t u = 1, n, m = seg->fec_m, gone = 1, due, until;
    uint64_t cdf;
    if (seg->xmit != 1 || m == 0 || !w->fec_loss_valid || ST_ON(w->rate.f, CS_F_SHORT)) return 0;
    if (seg->fec_small && ts_within(w, w->rate.par_queue_ts, RATE_RTT_WIN)) return 0;
    if (seg->fec_small) {
        fec_block_census(w, st, seg, 0, &u, &gone);
        n = u + m;
        /* P(more than m of n lost) at twice the measured loss, as fec_parities_for */
        cdf = fec_ok_prob(n, m, umin32(2 * w->fec_loss, 32768));
        if (!(cdf < one && (one - cdf) * 10000 <= one * FEC_SMALL_FAIL)) return 0;
        until = w->current + srtt;
        return nz(until);
    }
    /* a large block: the members whose ACK is overdue are lost (this one
       among them, and one resent already), the rest and the parities are
       on their way - the block fails if more than m - gone of those are */
    due = srtt + ack_jitter_ms(w);
    until = seg->fec_ts + due;                      /* the rebuild's ACK */
    if (tdiff(until, w->current) <= 0) return 0;    /* overdue: FEC failed */
    /* if FEC fails after all, the retransmission still beats max_age:
       the frame comes late, its GOP is not lost (holding at 280 ms RTT
       without this cost 1..3 points of video) */
    if (semi_max_age(st) && tdiff(until + srtt / 2 + ack_jitter_ms(w), seg->ts_age + (uint32_t)semi_max_age(st)) > 0) return 0;
    u = 0;
    fec_block_census(w, st, seg, due, &u, &gone);
    if (gone > m) return 0;
    n = u + m;
    cdf = fec_ok_prob(n, m - gone, umin32(2 * w->fec_loss, 32768));
    if (cdf < one && (one - cdf) * 10000 > one * FEC_HOLD_FAIL) return 0;
    return nz(until);
}

/* latency_rtt (DESIGN 8.6): the application waits N path round trips for a
 * frame - FEC is needed only for what retransmission cannot repair within
 * them. The deadline follows the windowed minimum RTT (the path, not the
 * queue this stream builds), never below the configured one and never past
 * max_age, when the sender gives the frame up */
static void fec_deadline_follow(const anl_t *w, anl_stream *st)
{
    uint32_t d = st->fc->fec_deadline_cfg, r;
    if (w->min_rtt > 0) {
        r = st->fc->latency_rtt * w->min_rtt;
        if (semi_max_age(st) && r > (uint32_t)semi_max_age(st)) r = (uint32_t)semi_max_age(st);
        if (r > d) d = r;
    }
    st->fc->fec_deadline = d;
}

/* a stream the flush's passes in priority order have anything to do for */
static int flush_busy(const anl_stream *st)
{
    return st->nsnd_que || st->nsnd_buf || (ST_ON(st->cfg, STC_FEC) && (st->fc->fec_n > 0 || st->fc->fec_out_i < st->fc->fec_out_m));
}

/* DESIGN 6.4 step 2 for one stream: the segments whose RTO ran out or that
 * RACK marked are retransmitted (semi-reliable ones past max_age abandoned
 * instead), as far as pacing and the share left for new data allow;
 * retrans_spent, lost (an RTO fired) and rtx_capped (the share is used up)
 * are the flush's. The retransmission state (backoff, resendts, lost)
 * changes only when the segment is actually sent: a retransmission deferred
 * by pacing must not be pushed back by another RTO. */
static void flush_retransmit(anl_t *w, anl_stream *st, int64_t retrans_limit, int64_t *retrans_spent,
                             int *lost, int *rtx_capped)
{
    uint32_t current = w->current;
    anl_node *pos;
    uint32_t next_rto = current + RTO_MAX, want, found = 0, probe_at = 0;
    int rto_due, probed = 0;
    if (!flush_busy(st) || !stream_sendable(st)) return;
    /* The walk costs the window (DESIGN 6.3): only while something is
       lost or an RTO may be due (every segment in snd_buf has been sent
       - move_and_send - so there is no first transmission), and with no
       RTO due only as far as the last segment RACK marked: those are the
       old ones, below what is in flight */
    rto_due = tdiff(current, st->rto_next) >= 0;
    want = st->nlost;
    if (want == 0 && !rto_due) return;
    for (pos = st->snd_buf.next; pos != &st->snd_buf; pos = pos->next) {
        anl_seg *seg = QENTRY(pos, anl_seg, node);
        int why = 0;                            /* RTX_RTO / RTX_RACK */
        uint32_t hold;
        if (!rto_due && found == want) break;
        if (seg->lost) found++;
        if (tdiff(current, seg->resendts) >= 0) why = RTX_RTO;
        else if (seg->lost) why = RTX_RACK;
        if (!why) {
            next_rto = tmin(next_rto, seg->resendts);
            continue;
        }
        if (semi_expired(w, st, seg)) {
            /* past max_age: abandon instead of retransmitting (DESIGN
               7.3). Not an FEC failure: the peer may well have it
               (repaired, its ACK still on the way) - only the peer's
               skips tell (handle_report, DESIGN 8.5). But a loss with
               hard evidence for the gate: unacknowledged for max_age
               while higher sn were - no reordering lasts that long */
            if (ST_ON(st->cfg, STC_FEC) && ST_ON(st->trk, STT_RACK) && tdiff(seg->sn, st->rack_hi) < 0) w->fec_loss_ts = ts_mark(w);
            abandon_through(w, st, seg->frame_no);
            pos = &st->snd_buf;         /* a prefix was removed: restart at the new head */
            want = st->nlost;
            found = 0;
            continue;
        }
        if (!pace_can_send(w)) { ST_SET(w->out_f, OUT_F_PACE_BLOCKED); next_rto = current; break; }
        if (*retrans_spent >= retrans_limit) { *rtx_capped = 1; next_rto = current; break; }
        if (why == RTX_RTO) {
            /* not yet: its parity may still repair it, or it waits behind a queue */
            hold = fec_rto_hold(w, st, seg);
            if (hold != 0) seg->fec_m = 0;
            else hold = rto_queued_hold(w, seg);
            if (hold != 0) {
                seg->resendts = hold;
                next_rto = tmin(next_rto, hold);
                continue;
            }
            /* no ACK at all for half the RTO and HOLD_PROBE_MS (a Wi-Fi
               holding everything for seconds; not a slow, lossy link, where
               a datagram takes 12 ms at 800 kbit/s and half a 30 ms RTO
               passes without an ACK now and then): one probe per walk, the
               oldest; the rest wait for its deadline. Every segment's own timer resent
               the whole window at each backoff step, ~200 duplicates per 2 s
               hold, into the queue that held them */
            if (probed) {
                seg->resendts = probe_at;
                next_rto = tmin(next_rto, probe_at);
                continue;
            }
            *lost = 1;
            seg->rto = rto_backoff(seg->rto);
            seg->resendts = current + seg->rto;
        } else {
            /* a reliable retransmission lost again backs off as an RTO
               would (rack_candidate spaces the next one by it): the
               sends that count towards dead_link take minutes, not
               20 round trips, whether the timer or RACK finds them */
            if (st->mode == ANL_RELIABLE && seg->xmit > 1) seg->rto = rto_backoff(seg->rto);
            seg->resendts = current + seg->rto;
        }
        ANL_TRACE(rtx, w, st, seg, why);
        seg->rack_rtx = (uint8_t)why;
        if (seg->lost) st->nlost--;
        seg->lost = 0;
        send_seg(w, st, seg);
        seg->resendts += vq_ms(w);
        next_rto = tmin(next_rto, seg->resendts);
        if (why == RTX_RTO && w->ackprog_ts != 0 &&
            tdiff(current, w->ackprog_ts) >= (int32_t)umax32(seg->rto / 2, HOLD_PROBE_MS)) {
            probed = 1;                 /* (seg->rto is backed off already) */
            probe_at = seg->resendts;
        }
        *retrans_spent += data_seg_size(st, seg);
        if (st->mode == ANL_RELIABLE && seg->xmit >= w->dead_link)
            mark_dead(w, why == RTX_RACK ? "reliable_rack" : "reliable_rto",
                      st->sid, seg->sn, seg->xmit, seg->ts_enq, seg->ts_sent);
    }
    /* exact after a whole walk; now if it stopped for pacing; kept (a
       lower bound, send_seg lowers it) if it stopped at the last loss */
    if (pos == &st->snd_buf || ST_ON(w->out_f, OUT_F_PACE_BLOCKED) || *rtx_capped) st->rto_next = next_rto;
}

/* flush phase 3 (anl_flush_internal) */
/* one segment of st's new data, if pacing lets it go: 0 when it holds it */
static int flush_one(anl_t *w, anl_stream *st)
{
    if (!pace_can_send(w)) { ST_SET(w->out_f, OUT_F_PACE_BLOCKED); return 0; }
    move_and_send(w, st);
    w->flush_budget--;
    return 1;
}

static void flush_new_data(anl_t *w)
{
    anl_node *n, *nx;
    anl_stream *st;

    /* The default stream has strict priority, the others share by weighted
       round robin; a stream's due parity goes first in its turn: it repairs
       data already sent. */
    if (w->app_limited != 0 && w->burst_left == 0) burst_begin(w);
    st = w->dflt;
    if (ST_ON(st->cfg, STC_FEC) && !ST_ON(w->out_f, OUT_F_PACE_BLOCKED)) fec_pump(w, st, 0);
    while (!ST_ON(w->out_f, OUT_F_PACE_BLOCKED) && w->flush_budget > 0 && stream_has_data(st) && flush_one(w, st)) ;
    while (!ST_ON(w->out_f, OUT_F_PACE_BLOCKED) && w->flush_budget > 0) {
        int eligible = 0, credit = 0;
        /* Preserve unused quotas when pacing/cwnd interrupts a round. Starting
           fresh at priority 0 on each flush starves later streams when only
           one datagram earns tokens between flushes. Empty/window-blocked
           streams surrender their quota; they cannot hold up the next round. */
        FOR_EACH_STREAM(w, st, n, nx) {
            if (ST_ON(st->cfg, STC_STRICT) || !stream_has_data(st)) {
                st->sched_left = 0;
                continue;
            }
            eligible = 1;
            if (st->sched_left) credit = 1;
        }
        if (!eligible) break;
        if (!credit) {
            FOR_EACH_STREAM(w, st, n, nx)
                if (!ST_ON(st->cfg, STC_STRICT)) st->sched_left = prio_weight[st->prio];
        }
        FOR_EACH_STREAM(w, st, n, nx) {
            if (ST_ON(w->out_f, OUT_F_PACE_BLOCKED) || w->flush_budget <= 0) break;
            if (ST_ON(st->cfg, STC_STRICT) || !flush_busy(st) || !stream_sendable(st) || !st->sched_left) continue;
            if (ST_ON(st->cfg, STC_FEC)) fec_pump(w, st, 0);
            while (st->sched_left > 0 && !ST_ON(w->out_f, OUT_F_PACE_BLOCKED) && w->flush_budget > 0 && stream_has_data(st) &&
                   flush_one(w, st))
                st->sched_left--;
        }
    }
}

/* flush, after phase 3 */
static void flush_mark_app_limited(anl_t *w)
{
    anl_node *n, *nx;
    anl_stream *st;
    int queued = 0;

    /* the budget is not used up and nothing waits: the application is the
       limit, not the network - rate samples until the data now in flight is
       delivered do not show the path's bandwidth (BBR app-limited). Data
       held back by a stream window is not: that is the receiver's limit, and
       an app-limited sender gets burst headroom a window-limited one must not
       have (it would pace at the STARTUP gain for good) */
    /* Not while capacity is short and the path is losing what is sent
       (rate_update): the queues are empty because frames were discarded for
       age, not because the application had nothing to send - the network is
       the limit. With the path delivering everything the app-limited samples
       are what lets the model climb back; held network-limited it fell
       further */
    FOR_EACH_STREAM(w, st, n, nx) {
        if (stream_sendable(st) && st->nsnd_que > 0) { queued = 1; break; }
    }
    ST_PUT(w->out_f, OUT_F_WAITING, queued);
    if (!queued) w->rate.backlog = 0;
    ST_CLR(w->out_f, OUT_F_DRY);
    if (!ST_ON(w->out_f, OUT_F_PACE_BLOCKED) && w->flush_budget > 0 && !queued && !(ST_ON(w->rate.f, CS_F_SHORT) && ST_ON(w->rate.f, CS_F_LOSS) && !w->rate.cs_test_ts)) {
        w->app_limited = (w->delivered + bbr_inflight_bytes(w)) | 1;
        w->burst_left = 0;                  /* the burst is over */
        ST_SET(w->out_f, OUT_F_DRY);
    }
}

/* flush phase 4 */
static void flush_fec(anl_t *w)
{
    uint32_t current = w->current;
    anl_node *n, *nx;
    anl_stream *st;

    /* blocks that collected fec_blk_ms, parities still due (streams without
       new data), in priority order; stale parities */
    FOR_EACH_STREAM(w, st, n, nx) {
        if (!ST_ON(st->cfg, STC_FEC) || !flush_busy(st)) continue;
        if (st->fc->fec_n > 0 && tdiff(current, st->fc->fec_first_ts) >= (int32_t)st->fc->fec_blk_ms) fec_close_block(w, st);
        if (!ST_ON(w->out_f, OUT_F_PACE_BLOCKED)) fec_pump(w, st, 0);
    }
    FOR_EACH_STREAM(w, st, n, nx) {
        if (ST_ON(st->cfg, STC_FEC)) fec_pcache_expire(w, st);
    }
}

static void anl_flush_internal(anl_t *w)
{
    uint32_t inflight = 0;
    int lost = 0;
    int64_t retrans_limit, retrans_spent = 0;
    int rtx_capped = 0, new_data = 0;
    anl_node *n, *nx;
    anl_stream *st;

    if (w->life != ANL_LIFE_LIVE) return;
    pace_refill(w);
    ST_CLR(w->out_f, OUT_F_PACE_BLOCKED);
    dg_begin(w);

    /* 1: control */
    flush_control_segs(w, 0);
    w->rx_data_since_ack = 0;

    /* One walk of the list: sender-side dropping before computing budgets,
       then what is in flight - sent and not acknowledged, minus what RACK
       declared lost and is not resent yet (BBR's pipe): with the lost
       segments counted, a policer that dropped half of a STARTUP overshoot
       kept DRAIN from ever ending (DESIGN 6.8). Each stream's
       drop check and count concern that stream only. */
    FOR_EACH_STREAM(w, st, n, nx) {
        if (st->fc && st->fc->latency_rtt) fec_deadline_follow(w, st);
        if (stream_sendable(st) && (st->nsnd_que || st->nsnd_buf)) semi_drop_check(w, st);   /* nothing to drop otherwise */
        if (stream_has_data(st)) new_data = 1;
        inflight += st->nsnd_buf - umin32(st->nlost, st->nsnd_buf);
    }
    w->inflight_segs = inflight;
    w->flush_budget = (int64_t)w->cwnd - (int64_t)inflight;

    /* 2: retransmissions, not gated by cwnd, gated by pacing (3/4 if new data waits);
       streams are visited in priority order */
    retrans_limit = new_data ? (w->pace_tokens > 0 ? w->pace_tokens * 3 / 4 : 0)
                             : INT64_MAX;
    FOR_EACH_STREAM(w, st, n, nx) {
        if (stream_sendable(st)) (void)rack_detect(w, st);           /* RACK timer */
    }
    FOR_EACH_STREAM(w, st, n, nx) {
        if (ST_ON(w->out_f, OUT_F_PACE_BLOCKED) || rtx_capped) break;
        flush_retransmit(w, st, retrans_limit, &retrans_spent, &lost, &rtx_capped);
    }

    /* 3: new data, a stream's due parity first */
    flush_new_data(w);
    flush_mark_app_limited(w);

    /* 4: FEC */
    flush_fec(w);

    dg_seal(w);
    ANL_TRACE(flush, w, (int64_t)w->cwnd - (int64_t)inflight, retrans_spent, rtx_capped);

    /* BBR: an RTO means the model may be stale - the bandwidth dropped: keep
       inflight where it is for a round (packet conservation) instead of
       collapsing to one packet. Only while a queue shows (a bandwidth drop
       fills the bottleneck queue first) or with a policer's heavy loss:
       without a queue the RTOs are tail losses of a burst or reordering on
       a jittery link, and each would stall a round. Nor before a sample
       measured the path: there is no model to be stale, and the RTO of a
       lone login message held the first key frame to 4 segments a round. */
    if (lost && !w->rec.cc_ignore_loss && !bbr_unmeasured(w) &&
        (bbr_queue_signal(w) || w->loss_rate * 100 > BBR_LOSS_BLIND * 256u)) {
        w->rto_round = w->round_count + 1;
        w->rto_inflight = inflight;
        bbr_set_cwnd(w);
    }
    rate_update(w);
}

/*=====================================================================
 * 7. public API
 *====================================================================*/
void anl_config_default(anl_config *cfg, int role)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->role = role ? ANL_ROLE_SERVER : ANL_ROLE_CLIENT;
    cfg->mtu = 1400;
    cfg->rto_min_ms = RTO_MIN;
    cfg->fast_retrans = 1;
    cfg->pad_max = 32;
    cfg->interval = CFG_INTERVAL;
    cfg->init_cwnd = CFG_INIT_CWND;
    cfg->dead_link = CFG_DEAD_LINK;
    cfg->ts_window_ms = CFG_TS_WINDOW;
    cfg->idle_timeout_ms = cfg->role == ANL_ROLE_SERVER ? 30000 : 0;
    cfg->default_snd_wnd = CFG_DEFAULT_WND;
    cfg->default_rcv_wnd = CFG_DEFAULT_WND;
}

void anl_stream_opt_default(anl_stream_opt *opt, int mode)
{
    memset(opt, 0, sizeof(*opt));
    opt->mode = mode ? ANL_SEMI : ANL_RELIABLE;
    opt->prio = 2;
    opt->fec_ratio = 25;
    if (opt->mode == ANL_SEMI) {
        opt->snd_wnd = 512;
        opt->rcv_wnd = 512;
        opt->flush_on_send = 1;
        opt->max_age_ms = 500;
        opt->rcv_deadline_ms = -1;
        opt->fec = ANL_FEC_RTT_AUTO;
    } else {
        /* 10 MB/s at up to 500 ms (DESIGN 5.1); memory is taken as data arrives */
        opt->snd_wnd = 4096;
        opt->rcv_wnd = 4096;
    }
    /* both modes: the sender's policer detection takes what arrived from
       the reports (rx_bytes), whatever stream carries them */
    opt->report = 1;
}

/* What is known of the path - RTT, RTO, reordering, the bandwidth model, the
 * policer detection, RACK's evidence - as on a new connection (anl_create, a
 * carrier switch). Before the first sample the RTO is what a first sample of
 * RTO_DEF gives (srtt + 4 x srtt / 2): RTO_DEF alone is the RTT of many mobile
 * paths, and the whole first flight - the first key frame - was resent
 * spuriously. */
static void path_model_reset(anl_t *w)
{
    anl_stream *st;
    anl_node *n, *nx;
    w->rx_srtt = w->rx_rttval = w->last_rtt = 0;
    w->rx_late = 0;
    w->rx_rto = (int32_t)umax32(3 * RTO_DEF, w->rec.rto_min);
    w->reo_mult = 1;
    w->round_min_rtt = w->prev_round_min_rtt = 0;
    w->min_rtt = w->min_rtt_ts = 0;
    w->min_rtt_kept = w->q_rounds = 0;
    memset(w->bw_round, 0, sizeof(w->bw_round));
    w->btl_bw = w->bw_lo = w->round_bw = 0;
    w->net_round = w->net_sample_ts = 0;
    memset(&w->agg, 0, sizeof(w->agg));
    w->agg.last = w->delivered + w->delivered_fec;
    w->inflight_hi = 0;
    w->loss_rate = 0;
    w->full_bw = w->full_bw_cnt = 0;
    ST_CLR(w->bbr_f, BBR_F_FULL_BW | BBR_F_QFLAT_PROBE | BBR_F_RTT_PROBED | BBR_F_PATH_NET);
    ST_CLR(w->in_f, IN_F_RACK);
    memset(&w->path, 0, sizeof(w->path));
    memset(&w->lt, 0, sizeof(w->lt));
    w->bbr_state = ANL_BBR_STARTUP;
    w->pacing_gain = BBR_STARTUP_GAIN;
    w->cwnd_gain = BBR_CWND_GAIN;
    w->cwnd = w->init_cwnd;
    w->rto_round = 0;
    FOR_EACH_STREAM(w, st, n, nx) {
        ST_CLR(st->trk, STT_RACK);
        ST_SET(st->trk, STT_RP_NEW);    /* what comes in changes path with what goes out, near enough (rp_packet) */
    }
    /* ... and what the target rate learned of it: the RTT minimum, a ceiling,
       the target before a stall (the old path's: none for rate_restore to
       come back to against this one's model), the silence, capacity short,
       the averages of what was sent, delivered and lost - their first steps
       as on a new connection. The target itself stays (path_switch:
       RATE_F_KEPT) */
    w->rate.rtt_ts = 0;
    w->rate.ceil_ts = w->rate.ceil_ms = 0;
    w->rate.pre_cut = 0;
    w->rate.q_ts = w->rate.q_prev = w->rate.drain_ts = 0;
    w->rate.silent_ts = w->rate.back_ts = w->rate.out_ts = 0;
    w->rate.silent = 0;
    w->rate.steps = 0;
    w->rate.pay_avg = w->rate.dlv_avg = w->rate.off_avg = w->rate.unsent_avg = 0;
    w->rate.lost_avg = w->rate.wire_avg = 0;
    w->rate.short_steps = w->rate.lossy_steps = 0;
    ST_CLR(w->rate.f, CS_F_SHORT | CS_F_BY_UNSENT | CS_F_LOSS | CS_F_PROBE | RATE_F_BACK);
    w->rate.path = w->rate.evid_ts = 0;
    w->rate.cs_cnt = w->rate.cs_retry = w->rate.cs_calm = 0;
    w->rate.cs_test_ts = w->rate.cs_recover = w->rate.cs_ts = 0;
    cs_window_clear(w);
}

anl_t *anl_create(uint32_t conv, const anl_config *cfg, void *user)
{
    anl_t *w;
    if (conv == 0 || cfg == NULL) return NULL;
    if (cfg->role != ANL_ROLE_CLIENT && cfg->role != ANL_ROLE_SERVER) return NULL;
    if (cfg->mtu < MTU_MIN || cfg->mtu > 65535) return NULL;
    if (cfg->mtu_max != 0 && cfg->mtu_max < cfg->mtu) return NULL;
    if (cfg->mtu_max > 65535) return NULL;
    if (cfg->pad_max < 0 || cfg->pad_max > ANL_MAX_PAD) return NULL;
    if (cfg->ts_window_ms > 30000) return NULL;     /* a 16-bit ts: well inside half its range */
    if (cfg->default_snd_wnd < 0 || cfg->default_snd_wnd > ANL_MAX_WND) return NULL;
    if (cfg->default_rcv_wnd < 0 || cfg->default_rcv_wnd > ANL_MAX_WND) return NULL;
    if ((cfg->malloc_fn == NULL) != (cfg->free_fn == NULL)) return NULL;

    w = (anl_t *)(cfg->malloc_fn ? cfg->malloc_fn(cfg->alloc_user, sizeof(anl_t)) : malloc(sizeof(anl_t)));
    if (w == NULL) return NULL;
    memset(w, 0, sizeof(*w));
    w->malloc_fn = cfg->malloc_fn;
    w->free_fn = cfg->free_fn;
    w->alloc_user = cfg->alloc_user;
    w->conv = conv;
    w->role = cfg->role;
    w->user = user;
    anl_keys_derive(&w->keys, cfg->psk);
    w->mtu = (uint32_t)cfg->mtu;
    w->mtu_max = cfg->mtu_max > 0 ? (uint32_t)cfg->mtu_max : (uint32_t)cfg->mtu;
    w->mss = mtu_mss(w->mtu);
    w->rec.rto_min = cfg->rto_min_ms > 0 ? ubound32(1, (uint32_t)cfg->rto_min_ms, RTO_MAX) : RTO_MIN;
    w->rec.fast_retrans = cfg->fast_retrans != 0;
    w->rec.cc_ignore_loss = cfg->cc_ignore_loss != 0;
    w->rec_dgram = w->rec;
    w->pace_burst_auto = cfg->pace_burst <= 0;
    w->pad_max = cfg->pad_max;
    w->rng = cfg->rng;
    w->interval = cfg->interval > 0 ? ubound32(1, (uint32_t)cfg->interval, 5000) : CFG_INTERVAL;
    w->init_cwnd = cfg->init_cwnd > 0 ? (uint32_t)cfg->init_cwnd : CFG_INIT_CWND;
    w->dead_link = cfg->dead_link > 0 ? (uint32_t)cfg->dead_link : CFG_DEAD_LINK;
    w->ts_window = cfg->ts_window_ms > 0 ? (uint32_t)cfg->ts_window_ms : CFG_TS_WINDOW;
    w->keepalive_ms = cfg->keepalive_ms > 0 ? (uint32_t)cfg->keepalive_ms : 0;
    w->idle_timeout_ms = cfg->idle_timeout_ms > 0 ? (uint32_t)cfg->idle_timeout_ms : 0;
    w->pace_rate_cfg = cfg->pace_rate;
    w->pace_burst = cfg->pace_burst > 0 ? (uint32_t)cfg->pace_burst : 4 * w->mtu;
    if (cfg->start_rate > 0) {
        /* paced from the start, a window for START_WND_MS at that rate (a
           first key frame in one flight), smaller bursts (DESIGN 6.7, 6.8) */
        uint32_t segs = (uint32_t)((uint64_t)cfg->start_rate * START_WND_MS / 1000 / (w->mtu - ANL_OVERHEAD));
        w->start_cap = (uint32_t)cfg->start_rate;
        w->init_cwnd = ubound32(w->init_cwnd, segs, ANL_MAX_WND);
        if (cfg->pace_burst <= 0) w->pace_burst = START_BURST_MTU * w->mtu;
    }
    w->sid_next = sid_first(w->role);
    QINIT(&w->slist);

    path_model_reset(w);
    w->avg_seg = w->mss + SEG_WIRE_OVH;
    w->pace_tokens = (int64_t)w->pace_burst;
    w->par_rate = PAR_RATE_NONE;

    w->buf = (char *)anl_malloc(w, w->mtu_max);
    w->scratch = (char *)anl_malloc(w, w->mtu_max);
    if (w->buf == NULL || w->scratch == NULL) {
        anl_free(w, w->buf); anl_free(w, w->scratch); anl_free(w, w);
        return NULL;
    }
    {
        uint8_t seed[16];
        anl_rng_seed(cfg->psk, w->role, seed);
        prng_init(w, seed);
    }
    dg_begin(w);

    /* default stream: reliable byte stream, strict priority, open at once */
    {
        anl_stream_opt o;
        anl_stream_opt_default(&o, ANL_RELIABLE);
        o.stream = 1;
        o.prio = 0;
        o.flush_on_send = 1;
        o.snd_wnd = cfg->default_snd_wnd > 0 ? cfg->default_snd_wnd : CFG_DEFAULT_WND;
        o.rcv_wnd = cfg->default_rcv_wnd > 0 ? cfg->default_rcv_wnd : CFG_DEFAULT_WND;
        w->dflt = stream_create(w, ANL_SID_DEFAULT, &o);
        if (w->dflt == NULL) { anl_release(w); return NULL; }
        ST_SET(w->dflt->cfg, STC_STRICT);                    /* first in slist already: nothing else is there */
    }
    return w;
}

void anl_release(anl_t *w)
{
    if (w == NULL) return;
    while (!QEMPTY(&w->slist)) stream_destroy(w, STREAM_OF(w->slist.next));
    anl_free(w, w->buf);
    anl_free(w, w->scratch);
    anl_free(w, w->srec);
    anl_free(w, w->rstq);
    anl_free(w, w);                 /* the allocator is read before the call */
}

void anl_setoutput(anl_t *w, anl_output_fn output)
{
    if (w) w->output = output;
}

/* The path is another one (DESIGN 10.1: a carrier switch; ANL_OPT_PATH: a
 * relay for the direct path, another network), so nothing measured on the
 * old applies - RTT, RTO, the bandwidth model, the policer detection, RACK's
 * evidence and what the target rate learned start again as on a new
 * connection. What is in flight may have been lost on the old path (or still
 * sit in a queue of the new one): everything unacknowledged is retransmitted
 * once, at the new RTO's size; its echoes still on the way are no samples of
 * the new path (echo_old_path). What of it the old path did lose is declared
 * lost on the new one: the steps of the first round trip and a second are
 * not lossy (rate_gone's window). The gap after coming back to a target
 * (RATE_RESTORE_GAP_MS) is the old path's and ends with it: started here
 * too, as until 2026-12-08, a stall in the new path's first 10 s left
 * nothing to come back to - 4G found at 3.4 Mbit/s, slow for 3 s six
 * seconds later, and the target at the floor from then on */
/* What the path is left with, for the next time on one like it (ANL_OPT_PATH
   get): its target, the one before a stall it is in. Nothing while the
   target is still the one it started with - that is another path's. And
   nothing of a path that is gone with no target noted before: what the
   cuts left is its dying's - a Wi-Fi 30 s silent was left at 57 kbit/s
   (the gap after a return a few seconds earlier: no note), and the next
   direct path, mobile data, began with that (2026-12-09) */
static uint32_t rate_left(const anl_t *w)
{
    uint32_t before = ts_within(w, w->rate.pre_cut_ts, RATE_RESTORE_MS) ? w->rate.pre_cut : 0;
    int gone = rate_silent(w);
    if (ST_ON(w->rate.f, RATE_F_KEPT)) return w->rate.target != w->rate.kept && !gone ? w->rate.target : 0;
    return before || !gone ? umax32(w->rate.target, before) : 0;
}

static void path_switch(anl_t *w, uint32_t start)
{
    anl_stream *st;
    anl_node *n, *nx;
    uint32_t before = ts_within(w, w->rate.pre_cut_ts, RATE_RESTORE_MS) ? w->rate.pre_cut : 0;
    path_model_reset(w);
    w->rate.back_ts = ts_mark(w);
    w->rate.restore_ts = w->rate.step_ts = 0;
    w->path_ts = nz(w->current);    /* exact: what goes out in this same millisecond is the new path's */
    /* the target the application was told stays until the new path is
       measured, and is the model's then, up or down (rate_update). Of a
       path that ended in a stall, the target before it: what the stall's
       cuts left is the dying path's - a Wi-Fi faded out for 8 s before the
       phone left it, 49.8 Mbit/s cut 31 times to 197 kbit/s, and that was
       kept over the relay and on to 4G, the picture at a quantizer of 49..51
       for 16 s (2026-12-06).
       Or the one the application gives (start): what a path of the new
       one's kind was left with. The old path's is no guess at a path of
       another kind - a relay behind a policer at 1..2.6 Mbit/s got the
       direct path's 35 Mbit/s, each time a second's stall and a key frame;
       the direct path after it the relay's, and under a still desktop kept
       it (2026-12-08) */
    w->rate.target = start ? start : umax32(w->rate.target, before);
    w->rate.kept = w->rate.target;
    if (w->rate.target != 0) ST_SET(w->rate.f, RATE_F_KEPT);
    FOR_EACH_STREAM(w, st, n, nx) {
        anl_node *pos;
        for (pos = st->snd_buf.next; pos != &st->snd_buf; pos = pos->next) {
            anl_seg *seg = QENTRY(pos, anl_seg, node);
            seg->rto = (uint32_t)w->rx_rto;
            seg->resendts = w->current;
        }
        st->rto_next = w->current;
    }
}

static void carrier_switch(anl_t *w, int carrier)
{
    anl_stream *st;
    anl_node *n, *nx;
    w->carrier = (uint8_t)carrier;
    w->rec = w->rec_dgram;
    if (carrier == ANL_CARRIER_STREAM) {
        w->rec.fast_retrans = 0;
        w->rec.cc_ignore_loss = 1;
        w->rec.rto_min = umax32(w->rec.rto_min, STREAM_RTO_MIN);
    }
    path_switch(w, 0);
    if (carrier == ANL_CARRIER_STREAM)
        FOR_EACH_STREAM(w, st, n, nx) if (ST_ON(st->cfg, STC_FEC)) fec_pause_drop(st);
}

static int set_mtu(anl_t *w, int value)
{
    uint32_t mtu = (uint32_t)value, mss;
    anl_stream *st;
    anl_node *n, *nx;
    if (value < MTU_MIN || mtu > w->mtu_max) return ANL_EINVAL;
    mss = mtu_mss(mtu);
    /* an FEC stream's buffers are sized by its mss: it keeps it */
    FOR_EACH_STREAM(w, st, n, nx) {
        if (st->state != ANL_STREAM_CLOSED && ST_ON(st->cfg, STC_FEC) && stream_mss_for(mss, st->sid) - ANL_FEC_OVERHEAD < st->mss) return ANL_EBUSY;
    }
    if (w->ptr > (uint32_t)ANL_OVERHEAD) dg_seal(w);    /* the datagram in progress goes out at the old size */
    w->mtu = mtu;
    w->mss = mss;
    w->avg_seg = w->mss + SEG_WIRE_OVH;
    if (w->pace_burst_auto) w->pace_burst = (w->start_cap != 0 ? START_BURST_MTU : 4) * mtu;
    FOR_EACH_STREAM(w, st, n, nx) {
        if (!ST_ON(st->cfg, STC_FEC)) st->mss = stream_mss_for(mss, st->sid);
    }
    dg_begin(w);
    return 0;
}

int anl_set_option(anl_t *w, int opt, int value)
{
    if (w == NULL) return ANL_EINVAL;
    switch (opt) {
    case ANL_OPT_MTU: return set_mtu(w, value);
    case ANL_OPT_CARRIER:
        if (value != ANL_CARRIER_DGRAM && value != ANL_CARRIER_STREAM) return ANL_EINVAL;
        if (value != w->carrier) carrier_switch(w, value);
        return 0;
    case ANL_OPT_PATH:
        if (value < 0) return ANL_EINVAL;
        path_switch(w, (uint32_t)value);
        return 0;
    case ANL_OPT_RTO_MIN:
        if (value < 1 || value > (int)RTO_MAX) return ANL_EINVAL;
        w->rec.rto_min = (uint32_t)value;
        if ((uint32_t)w->rx_rto < w->rec.rto_min) w->rx_rto = (int32_t)w->rec.rto_min;
        return 0;
    case ANL_OPT_FAST_RETRANS:
        if (value != 0 && value != 1) return ANL_EINVAL;
        w->rec.fast_retrans = (uint8_t)value;
        return 0;
    case ANL_OPT_CC_IGNORE_LOSS:
        if (value != 0 && value != 1) return ANL_EINVAL;
        w->rec.cc_ignore_loss = (uint8_t)value;
        return 0;
    }
    return ANL_EINVAL;
}

int anl_get_option(const anl_t *w, int opt, int *value)
{
    if (w == NULL || value == NULL) return ANL_EINVAL;
    switch (opt) {
    case ANL_OPT_MTU: *value = (int)w->mtu; return 0;
    case ANL_OPT_CARRIER: *value = w->carrier; return 0;
    case ANL_OPT_RTO_MIN: *value = (int)w->rec.rto_min; return 0;
    case ANL_OPT_FAST_RETRANS: *value = w->rec.fast_retrans; return 0;
    case ANL_OPT_CC_IGNORE_LOSS: *value = w->rec.cc_ignore_loss; return 0;
    case ANL_OPT_PATH: *value = (int)umin32(rate_left(w), INT32_MAX); return 0;
    }
    return ANL_EINVAL;
}

void anl_set_rate_callback(anl_t *w, anl_rate_fn fn) { if (w) { w->rate_cb = fn; w->rate.told = 0; } }
void anl_set_report_callback(anl_t *w, anl_report_fn fn) { if (w) w->report_cb = fn; }

void anl_set_accept(anl_t *w, anl_accept_fn accept)
{
    if (w) w->accept_cb = accept;
}

void anl_update(anl_t *w, uint32_t current)
{
    int32_t slap;
    if (w == NULL) return;
    w->current = current;
    if (w->life == ANL_LIFE_NEW) {
        w->life = ANL_LIFE_LIVE;
        w->ts_flush = current;
        w->pace_last = current;
        w->last_rx = current;
        w->last_tx = current;
        prng_mix(w, current);
    }
    if (w->life != ANL_LIFE_DEAD && w->idle_timeout_ms && tdiff(current, w->last_rx) >= (int32_t)w->idle_timeout_ms)
        mark_dead(w, "idle", -1, 0, 0, 0, w->last_tx);
    bbr_dw_checkpoint(w);

    slap = tdiff(current, w->ts_flush);
    if (clock_jumped(slap)) { w->ts_flush = current; slap = 0; }
    if (slap >= 0) {
        w->ts_flush += w->interval;
        if (tdiff(current, w->ts_flush) >= 0) w->ts_flush = current + w->interval;
        anl_flush_internal(w);
    } else if (ST_ON(w->out_f, OUT_F_PACE_BLOCKED)) {
        anl_flush_internal(w);
    }

    if (w->life != ANL_LIFE_DEAD && w->keepalive_ms && tdiff(current, w->last_tx) >= (int32_t)w->keepalive_ms) {
        dg_begin(w);
        dg_output(w, 1);
    }
}

/* Nothing the periodic flush would do: no stream has data queued or in
 * flight (RTO, RACK, zero-window probes), no ACK, report, OPEN or FWD due,
 * no parity block open or parities left to send, no out-of-order frames
 * waiting for a semi-reliable stream's deadline, no CLOSE or RST to send,
 * no datagram held by pacing. Then the flush can wait for the next input
 * or send (both flush at once), the keepalive or the idle timeout:
 * an idle connection costs no wakeups (anl_check). */
static int conn_quiet(const anl_t *w)
{
    const anl_node *n;
    if (ST_ON(w->out_f, OUT_F_PACE_BLOCKED) || w->nrstq || w->nsrec) return 0;
    for (n = w->slist.next; n != &w->slist; n = n->next) {
        const anl_stream *st = STREAM_OF(n);
        if (st->state == ANL_STREAM_CLOSED) continue;
        if (st->nsnd_que || st->nsnd_buf || ST_ON(st->out, STO_CTL | STO_ACK | STO_TELL | STO_FWD) || st->ack_rep_ts
            || st->state == ANL_STREAM_OPENING
            || (st->rpm && (st->rpm->rp_qn || st->rpm->rp_fn)) || (st->fc && (st->fc->fec_n || st->fc->fec_out_i < st->fc->fec_out_m))
            || (st->mode == ANL_SEMI && st->nrcv_buf))
            return 0;
    }
    return 1;
}

#define QUIET_CHECK_MS 5000     /* a quiet connection is still looked at this often: a case conn_quiet misses waits that long, not for good */

uint32_t anl_check(const anl_t *w, uint32_t current)
{
    /* The next time anl_update acts: keepalive/idle expiry, periodic flush,
       or the pacing bucket holding the next datagram. Timers of streams
       (ACKs, block close, parities, RTO, RACK, FWD / OPEN retries)
       run in the periodic flush, or in a flush that input or a send triggers -
       reporting them here only made an application driven by anl_check call
       anl_update over and over in the same millisecond, with nothing sent
       (an ACK pending: 10^6 calls, no datagram). It also walked every
       segment in flight on each call. */
    uint32_t ts_flush, minimal;
    int32_t tm_flush, tm_min = 0x7fffffff;

    if (w == NULL || w->life == ANL_LIFE_NEW) return current;
    if (w->life == ANL_LIFE_DEAD) return current + (uint32_t)w->interval;
    ts_flush = w->ts_flush;
    if (clock_jumped(tdiff(current, ts_flush))) ts_flush = current;
    if (tdiff(current, ts_flush) >= 0) return current;
    tm_flush = tdiff(ts_flush, current);

    if (ST_ON(w->out_f, OUT_F_PACE_BLOCKED)) {
        uint32_t wait = pace_wait_ms(w);
        int32_t elapsed = tdiff(current, w->pace_last);
        int32_t d = (int32_t)wait - elapsed;
        if (d <= 0) return current;
        tm_min = d;
    }
    if (w->keepalive_ms && w->output) {
        int32_t d = tdiff(w->last_tx + w->keepalive_ms, current);
        if (d <= 0) return current;
        if (d < tm_min) tm_min = d;
    }
    if (w->idle_timeout_ms) {
        int32_t d = tdiff(w->last_rx + w->idle_timeout_ms, current);
        if (d <= 0) return current;
        if (d < tm_min) tm_min = d;
    }
    if (conn_quiet(w)) {
        /* the periodic flush has nothing to do: not every interval, only
           the keepalive, the idle timeout or the pacing bucket (tm_min) */
        minimal = (uint32_t)(tm_min < QUIET_CHECK_MS ? tm_min : QUIET_CHECK_MS);
        return current + minimal;
    }
    minimal = (uint32_t)(tm_min < tm_flush ? tm_min : tm_flush);
    if (minimal >= (uint32_t)w->interval) minimal = (uint32_t)w->interval;
    return current + minimal;
}

void anl_flush(anl_t *w)
{
    if (w) anl_flush_internal(w);
}

int anl_state(const anl_t *w)
{
    return w == NULL || w->life == ANL_LIFE_DEAD ? -1 : 0;
}

int anl_get_stats(const anl_t *w, anl_stats *out)
{
    anl_node *n, *nx;
    anl_stream *st;
    if (w == NULL || out == NULL) return ANL_EINVAL;
    memset(out, 0, sizeof(*out));
    out->srtt = (uint32_t)w->rx_srtt;
    out->rttval = (uint32_t)w->rx_rttval;
    out->rto = (uint32_t)w->rx_rto;
    out->cwnd = w->cwnd;
    out->bw_estimate = bbr_bw(w);
    out->bw_app_limited = ST_ON(w->bbr_f, BBR_F_LAST_APP);
    out->min_rtt = w->min_rtt;
    out->cc_state = w->bbr_state;
    FOR_EACH_STREAM(w, st, n, nx) out->inflight += st->nsnd_buf;
    out->retrans = w->retrans_total;
    out->rto_spurious = w->rto_spurious;
    out->pace_rate = w->pace_rate ? w->pace_rate : compute_pace_rate(w);
    out->target_rate = rate_told(w);
    out->path_rate = w->rate.path > w->rate.target ? w->rate.path : w->rate.target;
    out->capacity_short = ST_ON(w->rate.f, CS_F_SHORT);
    out->rate_steps = w->rate.n_step;
    memcpy(out->rate_why, w->rate.n_why, sizeof out->rate_why);
    out->drop_n = w->rate.n_drops;
    memcpy(out->drops, w->rate.drops, sizeof out->drops);
    out->rate_queue_ms = w->rate.queue_ms;
    out->rate_pay_avg = w->rate.pay_avg;
    out->rate_dlv_avg = w->rate.dlv_avg;
    if (ts_within(w, w->rate.ceil_ts, (int32_t)w->rate.ceil_ms)) { out->rate_ceil = w->rate.ceil; out->rate_ceil_ms = w->rate.ceil_ms; }
    out->est_btl = w->btl_bw;
    out->est_lo = w->bw_lo;
    out->est_lt_state = w->lt.state;
    out->est_lt_rate = w->lt.rate;
    out->est_loss = w->loss_rate;
    out->est_reset = w->n_est_reset;
    out->est_trim = w->n_est_trim;
    out->est_lo_cuts = w->n_est_lo;
    out->est_policed = w->n_est_policed;
    out->est_expire = w->n_est_expire;
    out->est_measured = w->n_est_measured;
    out->est_small = w->n_est_small;
    out->est_small_queued = w->n_est_small_q;
    out->low_n = w->low.n;
    out->low_bw = w->low.bw;
    out->low_delivered = w->low.delivered;
    out->low_sent = w->low.sent;
    out->low_send_el = w->low.send_el;
    out->low_ack_el = w->low.ack_el;
    out->low_rtt = w->low.rtt;
    out->low_inflight = w->low.inflight;
    out->streams = w->nstab;
    out->streams_held = w->nhandle - w->nstab;
    out->streams_closing = sid_closing_count(w);
    out->bw_estimate_age_ms = w->net_sample_ts ? (uint32_t)tdiff(w->current, w->net_sample_ts) : 0xffffffffu;
    out->rcv_bytes = w->rcv_bytes;
    out->tx_datagrams = w->tx_dg;
    out->rx_datagrams = w->rx_dg;
    out->rx_auth_fail = w->rx_auth_fail;
    out->rx_stale = w->rx_stale;
    out->rx_replay = w->rx_replay;
    return ANL_OK;
}

/*--------------------------------------------------------------------
 * streams
 *-------------------------------------------------------------------*/
/* the FEC state, when FEC is first turned on; the encoder's arrays and the
 * receive cache come on use (fec_tx_alloc, fec_rx_alloc), their buffers
 * grow on use (fbuf_reserve) */
static int fec_alloc(anl_stream *st)
{
    if (st->fc != NULL) return 0;
    st->fc = (stream_fec *)anl_zalloc(st->w, sizeof(stream_fec));
    if (st->fc == NULL) return -1;
    return 0;
}

static int stream_opt_check(const anl_stream_opt *opt)
{
    if (opt->mode != ANL_RELIABLE && opt->mode != ANL_SEMI) return ANL_EINVAL;
    if (opt->prio < 0 || opt->prio >= ANL_MAX_PRIO) return ANL_EINVAL;
    if (opt->snd_wnd < 1 || opt->snd_wnd > ANL_MAX_WND) return ANL_EINVAL;
    if (opt->rcv_wnd < 1 || opt->rcv_wnd > ANL_MAX_WND) return ANL_EINVAL;
    if (opt->fec && (opt->fec_ratio < 0 || opt->fec_ratio > 100)) return ANL_EINVAL;
    if (opt->fec < ANL_FEC_RTT_AUTO ||
        (opt->fec == ANL_FEC_RTT_AUTO && opt->mode != ANL_SEMI)) return ANL_EINVAL;
    if (opt->rcv_deadline_ms < -1) return ANL_EINVAL;
    if (opt->latency_rtt < 0 || opt->latency_rtt > 16 || (opt->latency_rtt && opt->mode != ANL_SEMI)) return ANL_EINVAL;
    if (opt->tag < 0 || opt->tag > 0xffff) return ANL_EINVAL;
    return 0;
}

/* local options that do not have to match the peer (DESIGN 6.1) */
static int stream_apply_local(anl_t *w, anl_stream *st, const anl_stream_opt *opt)
{
    st->prio = (uint8_t)opt->prio;
    ST_PUT(st->cfg, STC_FLUSH, opt->flush_on_send != 0);
    ST_PUT(st->cfg, STC_REPORT, opt->report != 0);
    st->snd_wnd = (uint32_t)opt->snd_wnd;
    if (st->mode == ANL_SEMI) {
        st->sm->max_age_ms = opt->max_age_ms > 0 ? opt->max_age_ms : 0;
        st->sm->max_bytes = opt->max_bytes > 0 ? opt->max_bytes : 0;
        ST_PUT(st->cfg, STC_DROP_KEY, opt->drop_until_key != 0);
        st->sm->rcv_deadline_ms = opt->rcv_deadline_ms == -1
                               ? (int)((int64_t)st->sm->max_age_ms * RCV_WAIT_PCT / 100) : opt->rcv_deadline_ms;
        ST_PUT(st->cfg, STC_RCV_DROP_KEY, opt->rcv_drop_until_key != 0);
    }
    /* FEC changes only before anything was segmented (mss depends on it) */
    if ((opt->fec != 0) != ST_ON(st->cfg, STC_FEC) && st->snd_nxt == 0 && st->nsnd_que == 0) {
        fec_free(st);
        ST_CLR(st->cfg, STC_FEC);
        st->mss = stream_mss(w, st->sid);
        if (opt->fec) {
            if (fec_alloc(st) < 0) return ANL_ENOMEM;
            ST_SET(st->cfg, STC_FEC);
            st->mss = stream_mss(w, st->sid) - ANL_FEC_OVERHEAD;
        }
    }
    if (st->fc != NULL) {           /* a stream FEC was never on for has none of this */
        stream_fec *fc = st->fc;
        int on = ST_ON(st->cfg, STC_FEC);
        fc->fec_deadline = opt->fec_deadline_ms > 0 ? (uint32_t)opt->fec_deadline_ms
                         : st->mode == ANL_SEMI && opt->max_age_ms > 0 ? (uint32_t)opt->max_age_ms / 2 : 0;
        fc->fec_deadline_cfg = fc->fec_deadline;
        fc->latency_rtt = st->mode == ANL_SEMI ? (uint32_t)opt->latency_rtt : 0;
        ST_PUT(fc->tx_f, FCT_RTT_AUTO, on && opt->fec == ANL_FEC_RTT_AUTO);
        if (on && (opt->fec_ratio == 0 || ST_ON(fc->tx_f, FCT_RTT_AUTO)) != ST_ON(fc->tx_f, FCT_AUTO)) {
            ST_PUT(fc->tx_f, FCT_AUTO, opt->fec_ratio == 0 || ST_ON(fc->tx_f, FCT_RTT_AUTO));
            fc->fec_sent = fc->fec_miss = 0;
            if (ST_ON(fc->tx_f, FCT_AUTO)) fc->fec_ratio = FEC_AUTO_START;
        }
        if (on && fc->fec_carry == 0) fc->fec_carry = 50;     /* the first block rounds */
        if (on && !ST_ON(fc->tx_f, FCT_AUTO)) fc->fec_ratio = opt->fec_ratio;
    }
    return 0;
}

static anl_stream *stream_create(anl_t *w, int sid, const anl_stream_opt *opt)
{
    anl_stream *st = (anl_stream *)anl_zalloc(w, sizeof(anl_stream));
    if (st == NULL) return NULL;
    st->w = w;
    st->sid = sid;
    st->tag = opt->tag;
    st->mode = (uint8_t)opt->mode;
    if (opt->mode == ANL_RELIABLE && opt->stream != 0) ST_SET(st->cfg, STC_STREAM);
    st->state = ANL_STREAM_OPENING;         /* until the peer is heard (stream_for_input / _open) */
    st->rcv_wnd = (uint32_t)opt->rcv_wnd;
    st->rmt_wnd = st->rcv_wnd;              /* the same on both ends (DESIGN 6.1) */
    st->mss = stream_mss(w, sid);
    st->open_ts = w->current;
    QINIT(&st->snd_queue); QINIT(&st->snd_buf); QINIT(&st->rcv_buf); QINIT(&st->rcv_queue);
    QINIT(&st->snd_time);
    QINIT(&st->rcv_runs);
    if (st->mode == ANL_SEMI) {
        st->sm = (stream_semi *)anl_zalloc(w, sizeof(stream_semi));
        if (st->sm == NULL) { anl_free(w, st); return NULL; }
        st->sm->last_delivered = 0xffffffffu;           /* the frame before frame 0 */
    }
    if (stream_apply_local(w, st, opt) != 0 || sput(w, st) != 0) {
        fec_free(st);
        anl_free(w, st->fc);
        anl_free(w, st->sm);
        anl_free(w, st);
        return NULL;
    }
    return st;
}

anl_stream_t *anl_stream_open(anl_t *w, const anl_stream_opt *opt, int *err)
{
    anl_stream *st;
    int r;
    if (err) *err = ANL_OK;
    if (w == NULL || opt == NULL) { r = ANL_EINVAL; goto fail; }
    if ((r = stream_opt_check(opt)) != 0) goto fail;
    if (w->life == ANL_LIFE_DEAD) { r = ANL_EDEAD; goto fail; }
    /* At most ANL_MAX_STREAMS streams, both sides', at once: those holding a
       sid, closed handles not released yet, and ones closed here until the
       peer has dropped its end too - or the open could reach a peer still
       full. The sid is the next one of our parity: none is used twice
       (DESIGN 6.1) */
    if (w->nhandle + sid_closing_count(w) >= ANL_MAX_STREAMS) { r = ANL_EBUSY; goto fail; }
    if (w->sid_next > (uint32_t)ANL_MAX_SID) { r = ANL_ENOSID; goto fail; }
    st = stream_create(w, (int)w->sid_next, opt);
    if (st == NULL) { r = ANL_ENOMEM; goto fail; }
    w->sid_next += 2;
    ctl_mark(st);
    flush_control(w);                       /* announce it at once */
    return st;
fail:
    if (err) *err = r;
    return NULL;
}

/* DESIGN 6.1: the buffers and the handle go at once; the peer is told with
 * CLOSE until its RST says it has dropped its end, and our opens count the
 * stream meanwhile. One the peer has dropped already (reset) is not told. */
int anl_stream_close(anl_stream_t *st)
{
    anl_t *w;
    int notify, sid;
    if (st == NULL) return ANL_EINVAL;
    w = st->w;
    if (st == w->dflt) return ANL_EINVAL;
    notify = st->state != ANL_STREAM_CLOSED && w->life != ANL_LIFE_DEAD;
    sid = st->sid;
    stream_destroy(w, st);
    if (notify) {
        sid_closing(w, sid);
        flush_control(w);                   /* tell the peer at once */
    }
    return ANL_OK;
}

static int reliable_peeksize(const anl_stream *st)
{
    const anl_seg *seg;
    anl_node *pos;
    uint32_t length = 0;
    if (QEMPTY(&st->rcv_queue)) return -1;
    if (ST_ON(st->cfg, STC_STREAM)) {       /* no message boundaries: everything in order is readable */
        uint64_t total = 0;
        for (pos = st->rcv_queue.next; pos != &st->rcv_queue; pos = pos->next) total += QENTRY(pos, anl_seg, node)->len;
        total -= st->rcv_off;
        return total > 0x7fffffffu ? 0x7fffffff : (int)total;
    }
    seg = QENTRY(st->rcv_queue.next, anl_seg, node);
    if (seg->frg == 0) return (int)seg->len;
    if (st->nrcv_que < seg->frg + 1) return -1;
    for (pos = st->rcv_queue.next; pos != &st->rcv_queue; pos = pos->next) {
        seg = QENTRY(pos, anl_seg, node);
        length += seg->len;
        if (seg->frg == 0) break;
    }
    return (int)length;
}

static int frame_peeksize(anl_t *w, anl_stream *st)
{
    anl_seg *head;
    anl_node *pos;
    uint32_t n, i, length = 0;
retry:
    length = 0;
    for (;;) {
        head = qfirst_seg(&st->rcv_queue);
        if (head == NULL) return -1;
        if (head->flags & F_HAS_FRAME) {
            uint32_t expect = st->sm->last_delivered + 1;        /* 0 before the first */
            if ((head->flags & F_KEY) || !ST_ON(st->cfg, STC_RCV_DROP_KEY) || head->frame_no == expect) break;
            /* DESIGN 7.6: a frame before this one is lost, so this non-key frame
               cannot be decoded; drop it (lost_before counts it) */
            st->frames_discarded++;
        }
        /* discarded frame head, or stray fragment without a frame start */
        rcv_queue_drop(w, st, head);
    }
    n = head->frg + 1;
    if (st->nrcv_que < n) return -1;
    for (pos = st->rcv_queue.next, i = 0; i < n; pos = pos->next, i++) {
        const anl_seg *s = QENTRY(pos, anl_seg, node);
        if (s->sn != head->sn + i || s->frg != head->frg - i || (i > 0 && (s->flags & F_HAS_FRAME))) {
            /* broken frame (its tail was abandoned): discard up to the next frame start */
            anl_seg *h;
            do {
                h = qfirst_seg(&st->rcv_queue);
                rcv_queue_drop(w, st, h);
                h = qfirst_seg(&st->rcv_queue);
            } while (h && !(h->flags & F_HAS_FRAME));
            st->frames_skipped++;
            goto retry;                    /* a full window of broken starts must not consume the stack */
        }
        length += s->len;
    }
    return (int)length;
}

static int stream_peeksize(anl_t *w, anl_stream *st)
{
    return st->mode == ANL_SEMI ? frame_peeksize(w, st) : reliable_peeksize(st);
}

/* anything to read: a byte stream need not add up its whole queue for that */
static int stream_readable(anl_t *w, anl_stream *st)
{
    if (st->mode == ANL_RELIABLE && ST_ON(st->cfg, STC_STREAM)) return !QEMPTY(&st->rcv_queue);
    return stream_peeksize(w, st) >= 0;
}


int anl_readable(anl_t *w, anl_stream_t **out, int max)
{
    anl_node *n, *nx;
    anl_stream *st;
    int cnt = 0;
    if (w == NULL || max < 0 || (out == NULL && max > 0)) return ANL_EINVAL;
    FOR_EACH_STREAM(w, st, n, nx) {
        if (!stream_readable(w, st) && st->state != ANL_STREAM_CLOSED) continue;
        if (cnt < max) out[cnt] = st;
        cnt++;
    }
    return cnt;
}

int anl_stream_peeksize(anl_stream_t *st)
{
    int n;
    if (st == NULL) return ANL_EINVAL;
    n = stream_peeksize(st->w, st);
    if (n >= 0) return n;
    return st->state == ANL_STREAM_CLOSED ? ANL_ECLOSED : ANL_EAGAIN;
}

int anl_stream_waitsnd(const anl_stream_t *st)
{
    if (st == NULL) return ANL_EINVAL;
    return (int)(st->nsnd_buf + st->nsnd_que);
}

int anl_stream_fec_pause(anl_stream_t *st, int paused)
{
    if (st == NULL) return ANL_EINVAL;
    if (!ST_ON(st->cfg, STC_FEC)) return ANL_EMODE;
    if (paused && !ST_ON(st->fc->tx_f, FCT_PAUSED)) {
        fec_pause_drop(st);
    }
    ST_PUT(st->fc->tx_f, FCT_PAUSED, paused != 0);
    return 0;
}

int anl_stream_get_stats(const anl_stream_t *st, anl_stream_stats *out)
{
    if (st == NULL || out == NULL) return ANL_EINVAL;
    memset(out, 0, sizeof(*out));
    out->state = st->state;
    out->wait_snd = st->nsnd_buf + st->nsnd_que;
    out->backlog_bytes = st->backlog_bytes;
    out->rmt_wnd = st->rmt_wnd;
    out->retrans = st->retrans;
    out->frames_dropped = st->frames_dropped;
    out->frames_skipped = st->frames_skipped;
    out->fec_recovered = st->fec_recovered;
    out->fec_ratio = fec_active(st) ? (uint32_t)st->fc->fec_ratio : 0;
    if (st->rpm) {                          /* else none yet: zero, valid 0 (the memset) */
        out->rx = st->rpm->rp_last;
        if (out->rx.valid) out->rx.age_ms = (uint32_t)tdiff(st->w->current, st->rpm->rp_last_ts);
    }
    if (st->rpp) {
        out->peer = st->rpp->peer_rp;
        if (out->peer.valid) out->peer.age_ms = (uint32_t)tdiff(st->w->current, st->rpp->peer_rp_ts);
    }
    out->frames_discarded = st->frames_discarded;
    out->frames_out = st->frames_out;
    out->wait_out_ms = st->wait_out_ms;
    return ANL_OK;
}

int anl_stream_id(const anl_stream_t *st) { return st ? st->sid : ANL_EINVAL; }
int anl_stream_tag(const anl_stream_t *st) { return st ? st->tag : ANL_EINVAL; }
anl_t *anl_stream_conn(const anl_stream_t *st) { return st ? st->w : NULL; }
void anl_stream_set_user(anl_stream_t *st, void *user) { if (st) st->user = user; }
void *anl_stream_get_user(const anl_stream_t *st) { return st ? st->user : NULL; }
int anl_stream_mode(const anl_stream_t *st) { return st ? st->mode : ANL_EINVAL; }
uint32_t anl_conv(const anl_t *w) { return w ? w->conv : 0; }
void anl_set_user(anl_t *w, void *user) { if (w) w->user = user; }
void *anl_get_user(const anl_t *w) { return w ? w->user : NULL; }

/* default stream (sid 0) */
anl_stream_t *anl_default_stream(anl_t *w) { return w ? w->dflt : NULL; }
int anl_send(anl_t *w, const char *buf, int len) { return w ? anl_stream_send(w->dflt, buf, len) : ANL_EINVAL; }
int anl_recv(anl_t *w, char *buf, int len) { return w ? anl_stream_recv(w->dflt, buf, len) : ANL_EINVAL; }
int anl_peeksize(anl_t *w) { return w ? anl_stream_peeksize(w->dflt) : ANL_EINVAL; }
int anl_waitsnd(const anl_t *w) { return w ? anl_stream_waitsnd(w->dflt) : ANL_EINVAL; }

/* common checks for send APIs; returns 0 or an error code */
static int send_precheck(const anl_t *w, const anl_stream *st, int mode)
{
    if (w->life == ANL_LIFE_DEAD) return ANL_EDEAD;
    if (st->mode != mode) return ANL_EMODE;
    if (st->state == ANL_STREAM_CLOSED) return ANL_ECLOSED;
    return 0;
}

/* after the application took something out of rcv_queue */
static void after_recv(anl_t *w, anl_stream *st, int recover)
{
    move_to_queue(w, st);
    if (recover && wnd_unused(st) > 0) probe_tell_schedule(st);
}

/* the message (frame) at the head of rcv_queue into buf, which peeksize has
 * shown to be complete and to fit; returns its length */
static int rcv_take_message(anl_t *w, anl_stream *st, char *buf)
{
    int total = 0;
    while (!QEMPTY(&st->rcv_queue)) {
        anl_seg *seg = qfirst_seg(&st->rcv_queue);
        uint32_t frg = seg->frg;
        memcpy(buf + total, seg->data, seg->len);
        total += (int)seg->len;
        rcv_queue_drop(w, st, seg);
        if (frg == 0) break;
    }
    return total;
}

/* byte stream: up to len bytes in order, across segments. A segment the
   application has read part of stays first in the queue (rcv_off) and holds
   its place in the window until it is read to the end */
static int rcv_take_bytes(anl_t *w, anl_stream *st, char *buf, int len)
{
    int total = 0;
    while (total < len && !QEMPTY(&st->rcv_queue)) {
        anl_seg *seg = qfirst_seg(&st->rcv_queue);
        uint32_t n = umin32(seg->len - st->rcv_off, (uint32_t)(len - total));
        memcpy(buf + total, seg->data + st->rcv_off, n);
        total += (int)n;
        st->rcv_off = (uint16_t)(st->rcv_off + n);
        if (st->rcv_off == seg->len) {
            st->rcv_off = 0;
            rcv_queue_drop(w, st, seg);
        }
    }
    return total;
}

/* payload size of a new segment: segments cut before the peer has been heard
 * may go out with the stream parameters (OPEN_BODY) and are made that much
 * smaller; a stream never goes back to OPENING, so a segment cut later is never
 * sent with them and the connection keeps the full mss (DESIGN 5.2) */
static uint32_t seg_limit(const anl_stream *st)
{
    return st->state == ANL_STREAM_OPENING ? st->mss - OPEN_BODY : st->mss;
}

/* Commit only after every allocation succeeds: returning ENOMEM must not
 * leave a partial message / frame queued for the peer. O(1) list splice. */
static void snd_commit(anl_stream *st, anl_node *pending, uint32_t count, uint32_t bytes)
{
    if (!QEMPTY(pending)) {
        pending->next->prev = st->snd_queue.prev;
        st->snd_queue.prev->next = pending->next;
        pending->prev->next = &st->snd_queue;
        st->snd_queue.prev = pending->prev;
    }
    st->nsnd_que += count;
    st->backlog_bytes += bytes;
}

/*--------------------------------------------------------------------
 * reliable stream
 *-------------------------------------------------------------------*/
/* len bytes cut into count segments of at most mss, in a private list: frg
   counts the fragments left (0 on every one when the stream has no message
   boundaries). On ANL_ENOMEM nothing is left allocated. */
static int cut_segments(anl_t *w, anl_node *pending, const char *buf, uint32_t len, uint32_t mss, uint32_t count, int fragments)
{
    uint32_t i;
    QINIT(pending);
    for (i = 0; i < count; i++) {
        uint32_t size = umin32(len, mss);
        anl_seg *seg = seg_new(w, size);
        if (seg == NULL) {
            free_seg_list(w, pending);
            return ANL_ENOMEM;
        }
        memcpy(seg->data, buf, size);
        seg->frg = fragments ? count - i - 1 : 0;
        seg->ts_enq = seg->ts_age = w->current;
        qadd_tail(&seg->node, pending);
        buf += size;
        len -= size;
    }
    return ANL_OK;
}

int anl_stream_send(anl_stream_t *st, const char *buf, int len)
{
    anl_t *w;
    uint32_t count, mss;
    uint32_t bytes = (uint32_t)len;
    anl_node pending;
    anl_seg *old = NULL, *replacement = NULL;
    uint32_t ext = 0;                       /* bytes going into the existing tail segment */
    const char *rest;                       /* the bytes after those, cut into new segments */
    int rest_len;
    int r;
    if (st == NULL || buf == NULL || len <= 0) return ANL_EINVAL;
    w = st->w;
    r = send_precheck(w, st, ANL_RELIABLE);
    if (r) return r;
    if (bytes > 0xffffffffu - st->backlog_bytes) return ANL_ETOOBIG;
    mss = seg_limit(st);

    /* byte-stream mode: append to the last queued segment (ikcp). It grows in
       place while it has room; when it has none it is replaced by one twice
       as long (up to mss), so k small writes cost log k allocations */
    if (ST_ON(st->cfg, STC_STREAM)) {
        old = qlast_seg(&st->snd_queue);
        if (old && old->len < mss) {
            ext = umin32((uint32_t)len, mss - old->len);
            if (ext > old->room) {
                uint32_t cap = umin32(mss, umax32(old->len + ext, 2 * old->len));
                replacement = seg_new(w, cap);
                if (replacement == NULL) return ANL_ENOMEM;
                replacement->len = old->len + ext;
                replacement->room = (uint16_t)(cap - replacement->len);
                memcpy(replacement->data, old->data, old->len);
                memcpy(replacement->data + old->len, buf, ext);
                replacement->ts_enq = replacement->ts_age = w->current;
            }
        }
    }
    rest = buf + ext;
    rest_len = len - (int)ext;

    count = ((uint32_t)rest_len + mss - 1) / mss;
    if ((!ST_ON(st->cfg, STC_STREAM) && count > st->rcv_wnd) || count > VARINT_MAX) {
        seg_free(w, replacement);
        return ANL_ETOOBIG;
    }

    r = cut_segments(w, &pending, rest, (uint32_t)rest_len, mss, count, !ST_ON(st->cfg, STC_STREAM));
    if (r) {
        seg_free(w, replacement);
        return r;
    }
    if (replacement) {
        qadd_after(&replacement->node, &old->node);
        qdel(&old->node);
        seg_free(w, old);
    } else if (ext) {
        memcpy(old->data + old->len, buf, ext);
        old->len += ext;
        old->room = (uint16_t)(old->room - ext);
        old->ts_enq = old->ts_age = w->current;           /* as a replacement would have it */
    }
    snd_commit(st, &pending, count, bytes);
    if (ST_ON(st->cfg, STC_FLUSH)) anl_flush_internal(w);
    return ANL_OK;
}

int anl_stream_recv(anl_stream_t *st, char *buf, int len)
{
    anl_t *w;
    int peek, recover, total;
    if (st == NULL || buf == NULL || len < 0) return ANL_EINVAL;
    w = st->w;
    if (st->mode != ANL_RELIABLE) return ANL_EMODE;
    /* a byte stream reads whatever is there; a message stream waits for the whole message */
    peek = ST_ON(st->cfg, STC_STREAM) ? (QEMPTY(&st->rcv_queue) ? -1 : 0) : reliable_peeksize(st);
    if (peek < 0) return st->state == ANL_STREAM_CLOSED ? ANL_ECLOSED : ANL_EAGAIN;
    if (peek > len) return ANL_EBUFSIZE;
    recover = wnd_unused(st) == 0;
    total = ST_ON(st->cfg, STC_STREAM) ? rcv_take_bytes(w, st, buf, len) : rcv_take_message(w, st, buf);
    after_recv(w, st, recover);
    return total;
}

/*--------------------------------------------------------------------
 * semi-reliable stream
 *-------------------------------------------------------------------*/
int anl_stream_send_frame(anl_stream_t *st, int flags, const char *buf, int len, uint32_t *frame_no)
{
    anl_t *w;
    uint32_t count, fno, mss;
    uint32_t bytes = (uint32_t)len;
    anl_node pending;
    anl_node *pos;
    int r, key = (flags & ANL_FRAME_KEY) != 0;
    if (st == NULL || buf == NULL || len <= 0) return ANL_EINVAL;
    w = st->w;
    r = send_precheck(w, st, ANL_SEMI);
    if (r) return r;
    if ((uint32_t)len > 0xffffffffu - st->backlog_bytes) return ANL_ETOOBIG;
    mss = seg_limit(st);

    count = ((uint32_t)len + mss - 1) / mss;
    fno = st->sm->frame_next;
    if (count > st->rcv_wnd) {                                      /* peer rcv_wnd == ours */
        /* drop_until_key: the frame cannot go and what depends on it is
         * useless - counted as dropped, the rest refused until a key frame
         * (frames queued before it stay); still ANL_ETOOBIG, for the reason */
        if (ST_ON(st->cfg, STC_DROP_KEY)) {
            st->sm->frame_next++;
            if (frame_no) *frame_no = fno;
            st->frames_dropped++;
            ST_SET(st->trk, STT_DROPPING);
        }
        return ANL_ETOOBIG;
    }
    if (key && ST_ON(st->cfg, STC_DROP_KEY)) semi_replace_queued(w, st);
    if (!key && ST_ON(st->trk, STT_DROPPING)) {
        st->sm->frame_next++;
        if (frame_no) *frame_no = fno;
        st->frames_dropped++;
        return ANL_EDROPPED;
    }
    r = cut_segments(w, &pending, buf, (uint32_t)len, mss, count, 1);
    if (r) return r;
    for (pos = pending.next; pos != &pending; pos = pos->next) {
        anl_seg *seg = QENTRY(pos, anl_seg, node);
        seg->frame_no = fno;
        seg->flags = pos == pending.next ? (uint8_t)(F_HAS_FRAME | (key ? F_KEY : 0)) : 0;
        seg->fkey = (uint8_t)key;
    }
    /* The list is still private here; publish metadata with the full frame. */
    st->sm->frame_next++;
    if (frame_no) *frame_no = fno;
    if (key) ST_CLR(st->trk, STT_DROPPING);
    if (key) st->sm->key_bytes = bytes;
    if (st->fc != NULL) {
        if (key) st->fc->fec_key_bytes = bytes;
        else st->fc->fec_frame_avg = st->fc->fec_frame_avg == 0 ? bytes
                 : ewma(st->fc->fec_frame_avg, bytes, 8);
    }
    snd_commit(st, &pending, count, bytes);
    semi_drop_check(w, st);
    if (ST_ON(st->cfg, STC_FLUSH)) anl_flush_internal(w);
    return ANL_OK;
}

int anl_stream_recv_frame(anl_stream_t *st, char *buf, int len, anl_frame_info *info)
{
    anl_t *w;
    anl_seg *head;
    int peek, recover, total;
    uint32_t fno;
    uint8_t fflags;
    if (st == NULL || buf == NULL || len < 0) return ANL_EINVAL;
    w = st->w;
    if (st->mode != ANL_SEMI) return ANL_EMODE;
    peek = frame_peeksize(w, st);
    if (peek < 0) return st->state == ANL_STREAM_CLOSED ? ANL_ECLOSED : ANL_EAGAIN;
    if (peek > len) return ANL_EBUFSIZE;
    recover = wnd_unused(st) == 0;
    head = qfirst_seg(&st->rcv_queue);
    fno = head->frame_no;
    fflags = head->flags;
    total = rcv_take_message(w, st, buf);
    if (info) {
        info->frame_no = fno;
        info->flags = (fflags & F_KEY) ? ANL_FRAME_KEY : 0;
        info->lost_before = fno - st->sm->last_delivered - 1;     /* fno before the first */
    }
    st->sm->last_delivered = fno;
    after_recv(w, st, recover);
    return total;
}
