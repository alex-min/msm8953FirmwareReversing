/*
 * MSM8953 Crypto Engine (CE), "qce v5", as the PBL's ROM driver drives it.
 * Ported from the Unicorn harness (harness/pbl/crypto.py).
 *
 * The PBL authenticates SBL1 by hashing it with the hardware CE (register block
 * at 0x0073a000). Without this device the crypto init at 0x100f40 reads
 * CRYPTO_VERSION as 0, fails the "major == 5" check, the hash routine 0x10b3d0
 * returns 6, pbl_auth.c logs 0x97, and the PBL drops to Sahara instead of
 * booting SBL1. This runs the real SHA-256 per segment into the AUTH_IV
 * registers, chaining state across GOs and padding on AUTH_LAST, so the digest
 * matches the signed image and the auth memcmp (0x10aaf0) succeeds.
 *
 * This header is #included by qemu/msm8953.c.
 */

#define CE_BASE          0x0073a000u
#define CE_WINDOW        0x1000
#define CE_R_VERSION     0x000
#define CE_R_DATA_IN     0x010
#define CE_R_STATUS      0x100
#define CE_R_GOPROC      0x120
#define CE_R_AUTH_SEG_CFG  0x300
#define CE_R_AUTH_SEG_SIZE 0x304
#define CE_R_AUTH_IV0    0x310
#define CE_AUTH_LAST     (1u << 16)
#define CE_VERSION_MAJOR5 0x05000000u
/* bit0 error (clear), bit1 op-done, bit2 FIFO-ready, bits13:10 GO-done. */
#define CE_STATUS_READY  0x00003c06u

static const uint32_t sha256_init[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static inline uint32_t sha_rotr(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

/* One SHA-256 compression: state[8] <- state, block is 64 bytes (big-endian). */
static void sha256_block(uint32_t *state, const uint8_t *block)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = sha_rotr(w[i - 15], 7) ^ sha_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = sha_rotr(w[i - 2], 17) ^ sha_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = sha_rotr(e, 6) ^ sha_rotr(e, 11) ^ sha_rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = sha_rotr(a, 2) ^ sha_rotr(a, 13) ^ sha_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

typedef struct {
    uint32_t regs[CE_WINDOW / 4];  /* RAM backing (shared with early init) */
    uint8_t *fifo;                 /* DATA_IN bytes since the current GO */
    uint32_t fifo_len, fifo_cap;
    uint32_t seg;                  /* bytes expected this segment */
    bool seg_active;
    bool last;                     /* AUTH_LAST set for this segment */
    uint32_t state[8];             /* running SHA-256 state */
    uint64_t total;                /* message bytes hashed so far */
} Crypto;

static void crypto_finish(Crypto *c)
{
    /* A segment's bytes are in: compress them into the running state. */
    uint32_t n = c->seg;
    uint8_t *data = c->fifo;
    uint32_t data_len = n;
    uint8_t *owned = NULL;

    c->total += n;
    if (c->last) {
        /* SHA-256 length padding on AUTH_LAST. */
        uint64_t total = c->total;
        uint32_t padlen = 1 + ((56 - (uint32_t)((total + 1) % 64)) % 64) + 8;
        owned = g_malloc(n + padlen);
        memcpy(owned, c->fifo, n);
        uint8_t *p = owned + n;
        *p++ = 0x80;
        uint32_t zeros = (56 - (uint32_t)((total + 1) % 64)) % 64;
        memset(p, 0, zeros);
        p += zeros;
        uint64_t bits = total * 8;
        for (int i = 0; i < 8; i++) {
            p[i] = (uint8_t)(bits >> (56 - 8 * i));  /* big-endian */
        }
        data = owned;
        data_len = n + padlen;
    }

    uint32_t full = data_len - (data_len % 64);
    for (uint32_t i = 0; i < full; i += 64) {
        sha256_block(c->state, data + i);
    }
    for (int i = 0; i < 8; i++) {
        c->regs[(CE_R_AUTH_IV0 + 4 * i) / 4] = bswap32(c->state[i]);
    }
    if (getenv("PBL_CE_TRACE")) {
        fprintf(stderr, "[CE] digest(seg=0x%x last=%d): "
                "%08x%08x%08x%08x%08x%08x%08x%08x\n", n, c->last,
                c->state[0], c->state[1], c->state[2], c->state[3],
                c->state[4], c->state[5], c->state[6], c->state[7]);
    }
    g_free(owned);
    c->seg_active = false;
}

static uint64_t crypto_read(void *opaque, hwaddr off, unsigned size)
{
    Crypto *c = opaque;
    if (off == CE_R_VERSION) {
        return CE_VERSION_MAJOR5;
    }
    if (off == CE_R_STATUS) {
        return CE_STATUS_READY;
    }
    if (off < CE_WINDOW) {
        return c->regs[off / 4];
    }
    return 0;
}

static void crypto_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    Crypto *c = opaque;
    uint32_t v = (uint32_t)val;
    if (off >= CE_WINDOW) {
        return;
    }
    if (getenv("PBL_CE_TRACE")) {
        fprintf(stderr, "[CE] wr +0x%03x <- 0x%08x\n", (unsigned)off, v);
    }
    c->regs[off / 4] = v;

    if (off == CE_R_GOPROC && (v & 1)) {
        uint32_t cfg = c->regs[CE_R_AUTH_SEG_CFG / 4];
        c->seg = c->regs[CE_R_AUTH_SEG_SIZE / 4];
        c->last = (cfg & CE_AUTH_LAST) != 0;
        for (int i = 0; i < 8; i++) {
            c->state[i] = bswap32(c->regs[(CE_R_AUTH_IV0 + 4 * i) / 4]);
        }
        if (memcmp(c->state, sha256_init, sizeof(sha256_init)) == 0) {
            c->total = 0;  /* AUTH_IV reset to the SHA-256 constants = new hash */
        }
        c->fifo_len = 0;
        c->seg_active = true;
    } else if (off == CE_R_DATA_IN && c->seg_active) {
        if (c->fifo_len + 4 > c->fifo_cap) {
            c->fifo_cap = c->fifo_cap ? c->fifo_cap * 2 : 1024;
            if (c->fifo_cap < c->seg + 4) {
                c->fifo_cap = c->seg + 4;
            }
            c->fifo = g_realloc(c->fifo, c->fifo_cap);
        }
        stl_le_p(c->fifo + c->fifo_len, v);  /* word stored little-endian */
        c->fifo_len += 4;
        if (c->fifo_len >= c->seg) {
            crypto_finish(c);
        }
    }
}

static const MemoryRegionOps crypto_ops = {
    .read = crypto_read,
    .write = crypto_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

/* The single CE instance, so the BAM engine (bam.h) can stream pipe data into
 * the hash path the way the DATA_IN FIFO does for the PBL. */
static Crypto *g_crypto;

/*
 * Feed `len` bytes delivered over BAM DMA into the CE's current segment. SBL1
 * programs the CE (AUTH_SEG_CFG/SIZE, AUTH_IV, GOPROC=1) by MMIO exactly as the
 * PBL does, but streams the data through the crypto BAM pipe instead of the
 * DATA_IN FIFO; this is the BAM-side equivalent of the DATA_IN branch of
 * crypto_write. Only the AUTH_SEG_SIZE bytes are authenticated (crypto_finish
 * hashes c->seg); any extra transfer/padding bytes are ignored.
 */
static void crypto_feed_bam(const uint8_t *data, uint32_t len)
{
    Crypto *c = g_crypto;
    if (!c || !c->seg_active) {
        return;
    }
    if (c->fifo_len + len > c->fifo_cap) {
        c->fifo_cap = c->fifo_len + len;
        if (c->fifo_cap < c->seg) {
            c->fifo_cap = c->seg;
        }
        c->fifo = g_realloc(c->fifo, c->fifo_cap);
    }
    memcpy(c->fifo + c->fifo_len, data, len);
    c->fifo_len += len;
    if (c->fifo_len >= c->seg) {
        crypto_finish(c);
    }
}

/* Copy the CE's 8 AUTH_IV result words (the SHA-256 digest, as the HW presents
 * them) into out[32], for a BAM consumer pipe that DMAs the hash to memory. */
static void crypto_read_digest(uint8_t out[32])
{
    Crypto *c = g_crypto;
    if (!c) {
        memset(out, 0, 32);
        return;
    }
    for (int i = 0; i < 8; i++) {
        stl_le_p(out + 4 * i, c->regs[(CE_R_AUTH_IV0 + 4 * i) / 4]);
    }
}

static void crypto_create(MemoryRegion *sysmem)
{
    Crypto *c = g_new0(Crypto, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &crypto_ops, c, "msm8953.crypto", CE_WINDOW);
    memory_region_add_subregion(sysmem, CE_BASE, mr);  /* over the catch-all */
    g_crypto = c;
}
