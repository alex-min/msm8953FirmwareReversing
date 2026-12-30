/*
 * Qualcomm legacy SDC (eMMC) controller + card + synthesised GPT disk,
 * ported from the Unicorn harness (harness/pbl/sdc.py). The PBL drives the
 * controller through the register table at 0x10d29c (one 0x3c-byte table per
 * controller); this is the ARM PL180 "MMCI" layout with Qualcomm's later regs.
 *
 * QEMU gives us real MMIO read/write callbacks (value returned directly on
 * read, writes applied immediately), so this is simpler than the Unicorn
 * staged-at-boundary model: no before_instruction dance.
 *
 * Only the registers the PBL's driver (command 0x108d74, data 0x1099ec) relies
 * on are modelled; everything else reads back what was written.
 *
 * This header is #included by qemu/msm8953.c.
 */

/* --- register offsets ---------------------------------------------------- */
#define SDC_CLK        0x00  /* MCICLOCK: bit7 self-clears */
#define SDC_ARG        0x08
#define SDC_CMD        0x0c
#define SDC_RESP0      0x14  /* response FIFO: one address, re-read word by word */
#define SDC_DATATIMER  0x24
#define SDC_DATALEN    0x28
#define SDC_DATACTRL   0x2c  /* bit0 = transfer enabled */
#define SDC_STATUS     0x34
#define SDC_CLEAR      0x38  /* write-1-to-clear STATUS bits */
#define SDC_FIFO       0x400
#define SDC_FIFO_WIN   0x200
#define SDC_FIFO_ALT   0x80   /* PL180 MCIFIFO window; SBL1 PIO reads data here */
#define SDC_FIFO_ALT_WIN 0x40
#define SDC_WINDOW     0x1000

#define MCI_CPSM_ENABLE (1u << 10)  /* MCI_CMD bit10: issue command (mmci.h) */

/* STATUS bits (PL180 / Linux mmci names). */
#define ST_CMDTIMEOUT     (1u << 2)
#define ST_CMDREND        (1u << 6)
#define ST_CMDSENT        (1u << 7)
#define ST_RXFIFOHALFFULL (1u << 21)
#define ST_BUSY           (1u << 23)  /* R1b card-busy line */

/* --- card constants (EmmcCard) ------------------------------------------- */
#define EMMC_OCR  0xc0ff8080u  /* CMD1: power-up done | sector addr | 2.7-3.6V */
#define READY_FOR_DATA (1u << 8)
#define CARD_ST_STDBY (3u << 9)
#define CARD_ST_TRAN  (4u << 9)
#define SDC_BLOCK 512

static const uint32_t emmc_cid[4] = { 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00 };
static const uint32_t emmc_csd[4] = { 0x90010e32, 0x0f0f00aa, 0x10204080, 0x8000a000 };

/* --- GPT disk (EmmcImage) ------------------------------------------------ */
#define GPT_SECTORS    0x1000000u
#define GPT_FIRST_LBA  0x8000u    /* xbl partition start (SBL1) */
#define GPT_LAST_LBA   0x80ffu
#define GPT_NENTRIES   128
#define GPT_ENTRY_SIZE 128
/* 128 * 128 / 512 = 32 blocks of entries. */
#define GPT_ENTRY_BLOCKS 32

static const uint8_t xbl_type_guid[16] = {
    0x2c, 0xba, 0xa0, 0xde, 0xdd, 0xcb, 0x05, 0x48,
    0xb4, 0xf9, 0xf4, 0x28, 0x25, 0x1c, 0x3e, 0x98,
};

static uint32_t sdc_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c >> 1) ^ (0xedb88320u & (~(c & 1) + 1));
        }
    }
    return ~c;
}

typedef struct {
    /* File-backed mode: a complete raw GPT disk image served block-for-block.
     * When disk != NULL the synthesised GPT below is unused. */
    uint8_t *disk;
    uint64_t disk_len;

    bool has_xbl;       /* synthesise an xbl partition entry */
    uint8_t *raw;       /* the SBL1 blob, placed at GPT_FIRST_LBA */
    size_t raw_len;
    uint8_t entries[GPT_NENTRIES * GPT_ENTRY_SIZE];
    uint8_t prim_hdr[SDC_BLOCK];
    uint8_t back_hdr[SDC_BLOCK];
    uint32_t prim_entries_lba, back_entries_lba, last_lba;
} Emmc;

static void emmc_build_header(Emmc *d, uint8_t *out, uint64_t my_lba,
                              uint64_t alt_lba, uint64_t entries_lba,
                              uint64_t first_usable, uint64_t last_usable,
                              uint32_t entries_crc)
{
    uint8_t h[92];
    memset(h, 0, sizeof(h));
    memcpy(h, "EFI PART", 8);
    stl_le_p(h + 8, 0x00010000);   /* revision */
    stl_le_p(h + 12, 92);          /* header size */
    /* h[16:20] header crc, filled last; h[20:24] reserved = 0 */
    stq_le_p(h + 24, my_lba);
    stq_le_p(h + 32, alt_lba);
    stq_le_p(h + 40, first_usable);
    stq_le_p(h + 48, last_usable);
    static const uint8_t disk_guid[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    memcpy(h + 56, disk_guid, 16);
    stq_le_p(h + 72, entries_lba);
    stl_le_p(h + 80, GPT_NENTRIES);
    stl_le_p(h + 84, GPT_ENTRY_SIZE);
    stl_le_p(h + 88, entries_crc);
    stl_le_p(h + 16, sdc_crc32(h, 92));
    memset(out, 0, SDC_BLOCK);
    memcpy(out, h, 92);
}

static void emmc_init(Emmc *d, bool has_xbl, uint8_t *raw, size_t raw_len,
                      uint8_t *disk, uint64_t disk_len)
{
    memset(d, 0, sizeof(*d));
    if (disk) {
        d->disk = disk;
        d->disk_len = disk_len;
        return;  /* file carries its own GPT; nothing to synthesise */
    }
    d->has_xbl = has_xbl;
    d->raw = raw;
    d->raw_len = raw_len;

    if (has_xbl) {
        uint8_t *e = d->entries;  /* entry 0 */
        memcpy(e, xbl_type_guid, 16);
        for (int i = 0; i < 16; i++) {
            e[16 + i] = i;        /* unique guid = 00..0f */
        }
        stq_le_p(e + 32, GPT_FIRST_LBA);
        stq_le_p(e + 40, GPT_LAST_LBA);
        /* name "xbl" in UTF-16LE at +56 */
        e[56] = 'x'; e[58] = 'b'; e[60] = 'l';
    }

    uint32_t n = GPT_ENTRY_BLOCKS;
    uint32_t last = GPT_SECTORS - 1;
    uint32_t prim_entries = 2;
    uint32_t first_usable = 2 + n;
    uint32_t last_usable = GPT_SECTORS - 1 - n - 1;
    uint32_t back_entries = GPT_SECTORS - 1 - n;
    uint32_t ecrc = sdc_crc32(d->entries, sizeof(d->entries));

    d->prim_entries_lba = prim_entries;
    d->back_entries_lba = back_entries;
    d->last_lba = last;
    emmc_build_header(d, d->prim_hdr, 1, last, prim_entries,
                      first_usable, last_usable, ecrc);
    emmc_build_header(d, d->back_hdr, last, 1, back_entries,
                      first_usable, last_usable, ecrc);
}

/* One block's worth of GPT, or NULL for an ordinary data block. */
static const uint8_t *emmc_special(Emmc *d, uint32_t lba)
{
    if (lba == 1) {
        return d->prim_hdr;
    }
    if (lba == d->last_lba) {
        return d->back_hdr;
    }
    if ((lba >= d->prim_entries_lba && lba < d->prim_entries_lba + GPT_ENTRY_BLOCKS) ||
        (lba >= d->back_entries_lba && lba < d->back_entries_lba + GPT_ENTRY_BLOCKS)) {
        uint32_t off = (lba - d->prim_entries_lba) % GPT_ENTRY_BLOCKS;
        return d->entries + off * SDC_BLOCK;
    }
    return NULL;
}

/* Read `size` bytes starting at block `lba` into `out` (zero-padded). */
static void emmc_read(Emmc *d, uint32_t lba, uint32_t size, uint8_t *out)
{
    if (getenv("PBL_SDC_TRACE")) {
        fprintf(stderr, "[SDC] read lba=%u (0x%x) size=%u\n", lba, lba, size);
    }
    if (d->disk) {
        uint64_t boff = (uint64_t)lba * SDC_BLOCK;
        memset(out, 0, size);
        if (boff < d->disk_len) {
            uint64_t avail = d->disk_len - boff;
            memcpy(out, d->disk + boff, avail < size ? avail : size);
        }
        return;
    }
    uint32_t done = 0;
    while (done < size) {
        uint8_t block[SDC_BLOCK];
        const uint8_t *src = emmc_special(d, lba);
        if (src == NULL) {
            memset(block, 0, SDC_BLOCK);
            uint64_t boff = (uint64_t)lba * SDC_BLOCK;
            if (d->raw && boff >= (uint64_t)GPT_FIRST_LBA * SDC_BLOCK) {
                uint64_t rel = boff - (uint64_t)GPT_FIRST_LBA * SDC_BLOCK;
                if (rel < d->raw_len) {
                    uint64_t avail = d->raw_len - rel;
                    memcpy(block, d->raw + rel, avail < SDC_BLOCK ? avail : SDC_BLOCK);
                }
            }
            src = block;
        }
        uint32_t take = size - done < SDC_BLOCK ? size - done : SDC_BLOCK;
        memcpy(out + done, src, take);
        done += take;
        lba++;
    }
}

/* --- controller ---------------------------------------------------------- */
typedef struct {
    hwaddr base;
    const char *name;
    Emmc img;
    uint32_t regs[SDC_WINDOW / 4];
    uint32_t status;
    uint32_t resp[4];
    int resp_n, resp_pos;
    uint8_t *data;          /* pending FIFO bytes */
    uint32_t data_len, data_pos;
    uint32_t cstate;        /* card state (bits 12:9 of R1) */
    uint32_t rca;
} Sdc;

static uint8_t sdc_ext_csd[SDC_BLOCK];  /* SEC_COUNT at [215:212] */

static void sdc_card_command(Sdc *s, uint32_t cmd, uint32_t arg, uint32_t data_len)
{
    uint32_t r1 = s->cstate | READY_FOR_DATA;
    s->resp_n = 0;
    s->resp_pos = 0;
    g_free(s->data);
    s->data = NULL;
    s->data_len = 0;
    s->data_pos = 0;

    bool ok = true, busy = false;
    switch (cmd) {
    case 0:  /* GO_IDLE_STATE */
        s->cstate = 0;
        s->resp_n = 0;
        break;
    case 1:  /* SEND_OP_COND */
        s->cstate = 1;
        s->resp[0] = EMMC_OCR; s->resp_n = 1;
        break;
    case 2:  /* ALL_SEND_CID */
        s->cstate = CARD_ST_STDBY;
        memcpy(s->resp, emmc_cid, sizeof(emmc_cid)); s->resp_n = 4;
        break;
    case 3:  /* SET_RELATIVE_ADDR */
        s->rca = arg >> 16;
        s->resp[0] = ((arg >> 16) << 16) |
                     (((s->cstate | READY_FOR_DATA) >> 8) & 0xff) | 0x5;
        s->resp_n = 1;
        break;
    case 6:  /* SWITCH (eMMC) */
        s->resp[0] = r1; s->resp_n = 1; busy = true;
        break;
    case 7:  /* SELECT/DESELECT_CARD: RCA match selects (->TRAN), else deselects (->STBY) */
        s->cstate = ((arg >> 16) == s->rca && s->rca) ? CARD_ST_TRAN : CARD_ST_STDBY;
        s->resp[0] = s->cstate | READY_FOR_DATA; s->resp_n = 1;
        break;
    case 8:  /* SEND_EXT_CSD */
        s->resp[0] = r1; s->resp_n = 1;
        {
            uint32_t len = data_len ? data_len : SDC_BLOCK;
            s->data = g_malloc0(len);
            memcpy(s->data, sdc_ext_csd, len < SDC_BLOCK ? len : SDC_BLOCK);
            s->data_len = len;
        }
        break;
    case 9:  /* SEND_CSD */
        memcpy(s->resp, emmc_csd, sizeof(emmc_csd)); s->resp_n = 4;
        break;
    case 10: /* SEND_CID */
        memcpy(s->resp, emmc_cid, sizeof(emmc_cid)); s->resp_n = 4;
        break;
    case 12: /* STOP_TRANSMISSION */
    case 13: /* SEND_STATUS */
    case 16: /* SET_BLOCKLEN */
        s->resp[0] = r1; s->resp_n = 1;
        break;
    case 17: /* READ_SINGLE_BLOCK */
    case 18: /* READ_MULTIPLE_BLOCK */
        s->resp[0] = r1; s->resp_n = 1;
        if (data_len) {
            s->data = g_malloc0(data_len);
            emmc_read(&s->img, arg, data_len, s->data);
            s->data_len = data_len;
        }
        break;
    case 24: /* WRITE_SINGLE_BLOCK: accept, ignore */
    case 25: /* WRITE_MULTIPLE_BLOCK */
        s->resp[0] = r1; s->resp_n = 1;
        break;
    default:
        ok = false;  /* no response -> command timeout */
        break;
    }

    if (!ok) {
        s->status |= ST_CMDTIMEOUT;
        return;
    }
    s->status |= ST_CMDSENT | ST_CMDREND;
    if (busy) {
        s->status |= ST_BUSY;
    }
    if (s->data_len) {
        s->status |= ST_RXFIFOHALFFULL;
    }
}

static uint64_t sdc_read(void *opaque, hwaddr off, unsigned size)
{
    Sdc *s = opaque;
    if (off == SDC_STATUS) {
        return s->status;
    }
    if (off == SDC_RESP0) {
        uint32_t v = (s->resp_pos < s->resp_n) ? s->resp[s->resp_pos] : 0;
        if (s->resp_pos < s->resp_n) {
            s->resp_pos++;
        }
        return v;
    }
    if ((off >= SDC_FIFO && off < SDC_FIFO + SDC_FIFO_WIN) ||
        (off >= SDC_FIFO_ALT && off < SDC_FIFO_ALT + SDC_FIFO_ALT_WIN)) {
        uint32_t v = 0;
        if (s->data && s->data_pos + 4 <= s->data_len) {
            v = ldl_le_p(s->data + s->data_pos);
            s->data_pos += 4;
        } else if (s->data && s->data_pos < s->data_len) {
            /* tail shorter than a word */
            uint8_t tmp[4] = {0};
            memcpy(tmp, s->data + s->data_pos, s->data_len - s->data_pos);
            v = ldl_le_p(tmp);
            s->data_pos = s->data_len;
        }
        if (!s->data || s->data_pos >= s->data_len) {
            s->status &= ~ST_RXFIFOHALFFULL;
        }
        return v;
    }
    if (off < SDC_WINDOW) {
        return s->regs[off / 4];
    }
    return 0;
}

static void sdc_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    Sdc *s = opaque;
    uint32_t v = (uint32_t)val;
    if (off >= SDC_WINDOW) {
        return;
    }
    if (off == SDC_CLK) {
        v &= ~(1u << 7);  /* bit7 self-clears */
    }
    s->regs[off / 4] = v;

    if (off == SDC_CMD) {
        uint32_t cmd = v & 0x3f;
        uint32_t arg = s->regs[SDC_ARG / 4];
        uint32_t ctrl = s->regs[SDC_DATACTRL / 4];
        uint32_t data_len = (ctrl & 1) ? s->regs[SDC_DATALEN / 4] : 0;
        if (getenv("PBL_SDC_TRACE")) {
            uint32_t lr = 0, pc = 0;
            if (current_cpu) {
                CPUARMState *env = &ARM_CPU(current_cpu)->env;
                lr = env->regs[14];
                pc = env->regs[15];
            }
            fprintf(stderr, "[SDC] %s CMD%u cmdreg=0x%08x arg=0x%08x dlen=%u pc=0x%08x lr=0x%08x\n",
                    s->name, cmd, v, arg, data_len, pc, lr);
        }
        if (v & MCI_CPSM_ENABLE) {
            sdc_card_command(s, cmd, arg, data_len);
            if (v & 0x800) {
                s->status |= ST_BUSY;  /* "wait for busy" commands */
            }
        }
    } else if (off == SDC_CLEAR) {
        s->status &= ~v;
    } else if (off == SDC_DATACTRL && !(v & 1)) {
        g_free(s->data);
        s->data = NULL;
        s->data_len = s->data_pos = 0;
        s->status &= ~ST_RXFIFOHALFFULL;
    }
}

static const MemoryRegionOps sdc_ops = {
    .read = sdc_read,
    .write = sdc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void sdc_create(MemoryRegion *sysmem, hwaddr base, const char *name,
                       bool has_xbl, uint8_t *raw, size_t raw_len,
                       uint8_t *disk, uint64_t disk_len)
{
    Sdc *s = g_new0(Sdc, 1);
    s->base = base;
    s->name = name;
    emmc_init(&s->img, has_xbl, raw, raw_len, disk, disk_len);

    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &sdc_ops, s, name, SDC_WINDOW);
    memory_region_add_subregion(sysmem, base, mr);  /* over the catch-all (-1) */
}
