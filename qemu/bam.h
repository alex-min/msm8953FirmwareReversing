/*
 * MSM8953 crypto BAM (qcom,bam-v1.7.0, register block at 0x00704000), as SBL1's
 * crypto driver drives it to hash images with the CE.
 *
 * SBL1 does not stream data through the CE DATA_IN FIFO (the way the PBL does);
 * it programs the CE by MMIO (AUTH_SEG_CFG/SIZE, AUTH_IV, GOPROC=1) and then
 * delivers the bytes over BAM DMA. Each BAM pipe has an 8-byte-descriptor ring
 * in DDR; SBL1 writes a descriptor, bumps the pipe write-pointer (P+0x818) as a
 * doorbell, and polls the pipe read-pointer (P+0x800) until the hardware has
 * consumed the ring. Without a model the read-pointer never advances and SBL1
 * spins forever in the completion poll at 0x0801f726.
 *
 * This engine executes a pipe on the doorbell write: it walks the new
 * descriptors, and for the producer pipe (data -> CE) streams each buffer into
 * the CE hash path (crypto_feed_bam), then advances the read-pointer so the
 * poll completes. The CE's AUTH_SEG_SIZE still bounds what is authenticated, so
 * the real signed image is hashed with no bypass.
 *
 * Included by qemu/msm8953.c after mmio_raw() and crypto.h.
 */

/* Pipe register file: pipe N at BAM+0x15000 + N*0x1000 (0x00719000, stride
 * 0x1000); NUM_PIPES is reported as 16 (see stub_or). */
#define BAM_PIPE0_BASE    0x00719000u
#define BAM_PIPE_STRIDE   0x1000u
#define BAM_PIPE_COUNT    16u
#define BAM_P_CTRL        0x000u
#define BAM_P_RST         0x004u   /* pipe reset: clears the ring pointers */
#define BAM_P_SW_OFSTS    0x800u   /* read-pointer: HW-consumed byte offset */
#define BAM_P_DESC_WP     0x818u   /* write-pointer / doorbell (byte offset) */
#define BAM_P_DESC_FIFO   0x81cu   /* descriptor-ring base in DDR */
#define BAM_P_FIFO_SIZE   0x820u   /* descriptor-ring size in bytes */
#define BAM_P_CTRL_DIR    (1u << 3) /* 0 = producer (sys->CE), 1 = consumer */
#define BAM_DESC_SIZE     8u

static inline bool bam_in_pipe_region(uint32_t wa)
{
    return wa >= BAM_PIPE0_BASE &&
           wa < BAM_PIPE0_BASE + BAM_PIPE_COUNT * BAM_PIPE_STRIDE;
}

static inline bool bam_is_pipe_doorbell(uint32_t wa)
{
    return bam_in_pipe_region(wa) && (wa & 0xfffu) == BAM_P_DESC_WP;
}

static inline bool bam_is_pipe_reset(uint32_t wa)
{
    return bam_in_pipe_region(wa) && (wa & 0xfffu) == BAM_P_RST;
}

/* Pipe reset clears the hardware ring read-pointer; SBL1 re-arms the ring (new
 * descriptor FIFO, write-pointer back to 8) for each image segment it hashes. */
static void bam_pipe_reset(Msm8953Mmio *s, uint32_t pipe_base)
{
    g_hash_table_insert(s->store, GUINT_TO_POINTER(pipe_base + BAM_P_SW_OFSTS),
                        GUINT_TO_POINTER(0));
}

/*
 * Execute a pipe up to its new write-pointer. Called from msm8953_write32 after
 * the doorbell value has been stored.
 */
static void bam_pipe_doorbell(Msm8953Mmio *s, uint32_t pipe_base,
                              uint32_t write_ptr)
{
    uint32_t fifo  = mmio_raw(s, pipe_base + BAM_P_DESC_FIFO);
    uint32_t fsize = mmio_raw(s, pipe_base + BAM_P_FIFO_SIZE) & 0xffffu;
    uint32_t ctrl  = mmio_raw(s, pipe_base + BAM_P_CTRL);
    uint32_t rp    = mmio_raw(s, pipe_base + BAM_P_SW_OFSTS) & 0xffffu;
    uint32_t wp    = write_ptr & 0xffffu;
    bool producer  = !(ctrl & BAM_P_CTRL_DIR);
    bool trace     = getenv("PBL_BAM_TRACE") != NULL;

    if (!fifo || !fsize) {
        return;
    }

    while (rp != wp) {
        uint8_t d[BAM_DESC_SIZE];
        cpu_physical_memory_read(fifo + rp, d, sizeof(d));
        uint32_t buf  = ldl_le_p(d);
        uint16_t size = lduw_le_p(d + 4);
        uint16_t flags = lduw_le_p(d + 6);

        if (trace) {
            fprintf(stderr, "[BAM] pipe 0x%08x desc@+0x%x: buf=0x%08x size=0x%x "
                    "flags=0x%04x %s\n", pipe_base, rp, buf, size, flags,
                    producer ? "->CE" : "<-CE");
        }

        if (producer && size) {
            uint8_t *tmp = g_malloc(size);
            cpu_physical_memory_read(buf, tmp, size);
            crypto_feed_bam(tmp, size);
            g_free(tmp);
        } else if (!producer && size) {
            /* Consumer pipe: deliver the CE digest to the result buffer. */
            uint8_t digest[32];
            crypto_read_digest(digest);
            uint32_t n = size < sizeof(digest) ? size : (uint32_t)sizeof(digest);
            cpu_physical_memory_write(buf, digest, n);
        }

        rp += BAM_DESC_SIZE;
        if (rp >= fsize) {
            rp = 0;  /* ring wrap */
        }
    }

    /* The read-pointer catches up to the write-pointer: the poll at 0x0801f726
     * sees the ring drained and leaves the completion loop. */
    g_hash_table_insert(s->store, GUINT_TO_POINTER(pipe_base + BAM_P_SW_OFSTS),
                        GUINT_TO_POINTER(wp));
}
